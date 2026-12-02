//! The toolkit dialog as the broker's [`Consent`]: [`ToolkitConsent`] on the request's thread, and
//! [`UiThread`], which the process's first thread runs for as long as the broker lives.
//!
//! **Threads.** The toolkit's window loop must be on the thread the process started on, and can be
//! made once. So with the toolkit dialog chosen, `main` serves the pipe from a second thread and gives
//! its own to [`UiThread::run`], which sleeps until the first dialog is asked for and only then makes
//! the loop and the window. A broker that never asks never makes either.
//!
//! **One answer, and only from a dialog that was up.** A request puts one job at the desk and waits.
//! The window takes the job, says when it is on screen, and says how it ended; an answer is taken only
//! from the job that is at the desk and only once, and an approval only once the dialog was on
//! screen. Everything else is Cancel or the TaskDialog:
//!
//! | What happens | The request gets |
//! |---|---|
//! | The three font files cannot be read, or reading them panics ([`super::fonts`]) | the TaskDialog, for this dialog and every later one |
//! | The fonts cannot draw this dialog ([`super::fonts::sheet_for`] is `None`), or that check panics | the TaskDialog, for this dialog |
//! | The loop or the window cannot be made, the first measuring panics, the window does not come up within [`SHOW_WAIT`], or the window's thread died before the dialog was on screen | the TaskDialog, for this dialog and (when the thread died) every later one |
//! | The parent is gone or the pipe broke ([`Closer`]), before or while the dialog is up | [`Outcome::Declined`] at once; the window is told to take the dialog down |
//! | The window was cancelled before its dialog was on screen (Esc, Enter on Cancel, Alt+F4: a key reaches a window before its first frame does) | [`Outcome::Declined`], and no word that a dialog was shown |
//! | The window's thread died while the dialog was up | [`Outcome::Declined`]; the window is hidden and its thread stops |
//! | The user answered | that answer |
//!
//! The request never waits on the window to learn that the broker is ending: the closer wakes the
//! request itself. Nor does it wait on a window that died: that is a flag of its own, set without the
//! lock and looked at four times a second by every wait.
//!
//! **A panic on the window's thread stops that thread where it is** ([`UiThread::run`]): it does not
//! unwind. So that thread must never panic while it holds the lock of [`Core`], or every request
//! would wait for the lock for ever. It holds it only inside the [`Desk`] calls below, which call
//! nothing of the toolkit and do nothing that can fail.

use std::cell::Cell;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use mdshared_text::FixedFonts;
use mdshared_ui::gfx::{Gfx, Painter};
use mdshared_ui::host::{self, Proxy};
use mdshared_ui::platform;
use purge_rpc::methods::ConsentRenderer;
use purge_win::taskdialog::{Outcome, Page};
use purge_win::topwindow;

use super::super::sheet::Sheet;
use super::app::{ConsentApp, Desk, Msg, opening_size, window_config, work_height};
use super::draw::{MIN_HEIGHT, WIDTH};
use super::fonts;
use super::look::Look;
#[cfg(feature = "rig-panic")]
use super::rig::RigPanic;
use crate::lifetime::Closer;
use crate::serve::Consent;
use crate::wire::TaskDialogConsent;

/// How long a request waits for the toolkit window to show its dialog before it asks with the
/// TaskDialog instead.
pub const SHOW_WAIT: Duration = Duration::from_secs(10);

/// How long a wait sleeps at most before it looks again at whether the window died.
const LOOK_AGAIN: Duration = Duration::from_millis(250);

/// Where the window's thread is.
enum Ui {
    /// Not asked for yet: [`UiThread::run`] sleeps.
    Idle,
    /// Asked for; the loop is being made.
    Starting,
    /// The loop runs.
    Running(Proxy<Msg>),
    /// The loop ended or its thread died: the TaskDialog from here on. ([`Core::dead`] says so
    /// first; this follows when the lock can be had.)
    Dead,
}

/// How far the job at the desk is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Waiting for the window to take it.
    Posted,
    /// The window has it, and has not shown it yet.
    Taken,
    /// On screen.
    Shown,
    /// Cancelled in the window before it was on screen (review S2): Esc, Enter on Cancel or
    /// Alt+F4 reach a window before its first frame does. The request is declined, and is not
    /// told that a dialog was shown.
    Unseen,
    /// Answered, having been on screen.
    Done(Outcome),
    /// No longer wanted: the request has gone on without it.
    Dropped,
}

struct Job {
    id: u64,
    sheet: Arc<Sheet>,
    phase: Phase,
}

struct State {
    ui: Ui,
    next: u64,
    job: Option<Job>,
}

/// What the request's thread and the window's thread share.
pub(super) struct Core {
    state: Mutex<State>,
    changed: Condvar,
    /// The window's thread is gone. Set without the lock.
    dead: AtomicBool,
    /// The window's handle, 0 until there is one: what a panic on its thread hides (review S4).
    hwnd: AtomicIsize,
    /// The three font files the window draws with (TK-1), read once by the first request that
    /// asks for a dialog, before its job is posted; `None` when they could not be.
    fonts: OnceLock<Option<FixedFonts>>,
    /// What sees each drawn frame: set only by [`rehearse`] (the preview's `--service --shot`),
    /// never by the broker.
    frames: OnceLock<FrameHook>,
}

/// A watcher of the window's frames: the job's id, the painter, how long the dialog has been up.
type FrameHook = Box<dyn Fn(u64, &mut Painter, u128) + Send + Sync>;

impl Core {
    pub(super) fn new() -> Core {
        Core {
            state: Mutex::new(State {
                ui: Ui::Idle,
                next: 1,
                job: None,
            }),
            changed: Condvar::new(),
            dead: AtomicBool::new(false),
            hwnd: AtomicIsize::new(0),
            fonts: OnceLock::new(),
            frames: OnceLock::new(),
        }
    }

    /// The window's fonts, read on the first call ([`fonts::system`]). `None`, for good, when a
    /// file could not be read as a font (any error) or reading them panicked: the fonts the
    /// window would otherwise fall back to are the ones B1 is about, so it draws nothing.
    fn fonts(&self) -> Option<FixedFonts> {
        self.fonts
            .get_or_init(|| catch_unwind(fonts::system).ok().and_then(Result::ok))
            .clone()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The window's thread is gone, or never came to be. Callable from a panic on that thread,
    /// whatever it holds: the flag needs no lock, and the state follows only if the lock is free.
    pub(super) fn died(&self) {
        self.dead.store(true, Ordering::SeqCst);
        if let Ok(mut state) = self.state.try_lock() {
            state.ui = Ui::Dead;
        }
        self.changed.notify_all();
    }

    /// Whether the window's thread is gone.
    fn is_dead(&self) -> bool {
        self.dead.load(Ordering::SeqCst)
    }

    /// The request no longer wants job `id`: it is dropped unless it is answered already, and the
    /// window is told to take it down. Returns the phase the job had before, read under the same
    /// lock (`None`: no such job at the desk), so that a caller who gave up waiting sees what the
    /// window did meanwhile (review N1).
    fn drop_job(&self, id: u64) -> Option<Phase> {
        let mut guard = self.lock();
        let state = &mut *guard;
        let job = state.job.as_mut().filter(|j| j.id == id)?;
        let prior = job.phase;
        if matches!(prior, Phase::Done(_) | Phase::Unseen | Phase::Dropped) {
            return Some(prior);
        }
        job.phase = Phase::Dropped;
        if let Ui::Running(proxy) = &state.ui {
            proxy.send(Msg::Close(id));
        }
        drop(guard);
        self.changed.notify_all();
        Some(prior)
    }

    /// What a request that gave up waiting for its dialog to be on screen answers, from the phase
    /// the job had when it was dropped ([`Core::drop_job`]): `Err(())` (ask another way) only when
    /// the window never had it on screen and never cancelled it. A cancel in the window before
    /// the first frame (`Unseen`) is the user's answer and stands: asking again with the TaskDialog
    /// would ask twice. A dialog that reached the screen in the meantime was shown (`true`) and is
    /// declined: it was taken down by the drop, and an approval that raced the give-up is not
    /// taken, as one that races the closer is not.
    fn gave_up(prior: Option<Phase>) -> Result<(Outcome, bool), ()> {
        match prior {
            Some(Phase::Unseen) => Ok((Outcome::Declined, false)),
            Some(Phase::Shown | Phase::Done(_)) => Ok((Outcome::Declined, true)),
            Some(Phase::Posted | Phase::Taken | Phase::Dropped) | None => Err(()),
        }
    }

    /// Job `id` leaves the desk: what the window says of it from now on is nobody's.
    fn clear(&self, id: u64) {
        let mut state = self.lock();
        if state.job.as_ref().is_some_and(|j| j.id == id) {
            state.job = None;
        }
    }

    /// Posts a job and wakes the window. `None` when there is no window to ask.
    fn post(&self, sheet: Arc<Sheet>) -> Option<u64> {
        let mut guard = self.lock();
        let state = &mut *guard;
        if self.is_dead() || matches!(state.ui, Ui::Dead) {
            state.ui = Ui::Dead;
            return None;
        }
        let id = state.next;
        state.next += 1;
        state.job = Some(Job {
            id,
            sheet,
            phase: Phase::Posted,
        });
        // A window that is starting takes whatever waits when it starts; one that runs is told.
        let sent = match &state.ui {
            Ui::Running(proxy) => proxy.send(Msg::Show(id)),
            _ => true,
        };
        if matches!(state.ui, Ui::Idle) {
            state.ui = Ui::Starting;
        }
        if !sent {
            // The loop has ended without a word.
            state.ui = Ui::Dead;
            state.job = None;
        }
        drop(guard);
        self.changed.notify_all();
        sent.then_some(id)
    }

    /// Waits until `done` says so or `until` passes; answers what `done` found, `None` on the time.
    /// `done` is asked again at every change and at least every [`LOOK_AGAIN`], so that it sees
    /// [`Core::is_dead`] turn without being told.
    fn wait<T>(
        &self,
        until: Option<Instant>,
        mut done: impl FnMut(&State) -> Option<T>,
    ) -> Option<T> {
        let mut state = self.lock();
        loop {
            if let Some(found) = done(&state) {
                return Some(found);
            }
            let nap = match until {
                None => LOOK_AGAIN,
                Some(at) => {
                    let left = at.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return None;
                    }
                    left.min(LOOK_AGAIN)
                }
            };
            state = self
                .changed
                .wait_timeout(state, nap)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    fn phase_of(state: &State, id: u64) -> Phase {
        state
            .job
            .as_ref()
            .filter(|j| j.id == id)
            .map_or(Phase::Dropped, |j| j.phase)
    }

    /// Asks with the toolkit window. `Err(())`: it could not show the dialog, and nothing was
    /// shown or answered; the caller asks another way.
    fn ask(
        self: &Arc<Core>,
        sheet: &Sheet,
        closer: &Closer,
        shown: &(dyn Fn() + Sync),
    ) -> Result<Outcome, ()> {
        let Some(id) = self.post(Arc::new(sheet.clone())) else {
            return Err(());
        };
        let core = self.clone();
        closer.arm(move || {
            core.drop_job(id);
        });

        /// How the wait for the window ended.
        enum Up {
            Shown,
            Closed,
            Failed,
        }
        let up = self
            .wait(
                Some(Instant::now() + SHOW_WAIT),
                |state| match Core::phase_of(state, id) {
                    Phase::Shown | Phase::Done(_) => Some(Up::Shown),
                    Phase::Unseen | Phase::Dropped => Some(Up::Closed),
                    Phase::Posted | Phase::Taken => self.is_dead().then_some(Up::Failed),
                },
            )
            .unwrap_or(Up::Failed);
        let outcome = match up {
            Up::Failed => {
                // Not on screen by the time the wait ended: whatever the window does with the job
                // from now on is ignored. What it did between the end of the wait and the drop is
                // not (review N1).
                let prior = self.drop_job(id);
                closer.disarm();
                self.clear(id);
                let (outcome, was_shown) = Core::gave_up(prior)?;
                if was_shown {
                    shown();
                }
                return Ok(outcome);
            }
            Up::Closed => Outcome::Declined,
            Up::Shown => {
                shown();
                self.wait(None, |state| match Core::phase_of(state, id) {
                    Phase::Done(outcome) => Some(outcome),
                    Phase::Dropped => Some(Outcome::Declined),
                    _ => self.is_dead().then_some(Outcome::Declined),
                })
                .unwrap_or(Outcome::Declined)
            }
        };
        closer.disarm();
        // The job leaves the desk: an answer that arrives now is nobody's.
        self.drop_job(id);
        self.clear(id);
        Ok(outcome)
    }
}

impl Desk for Arc<Core> {
    fn started(&self, proxy: Proxy<Msg>) {
        let mut state = self.lock();
        if !self.is_dead() && !matches!(state.ui, Ui::Dead) {
            state.ui = Ui::Running(proxy);
        }
    }

    fn take(&self, id: Option<u64>) -> Option<(u64, Arc<Sheet>)> {
        if self.is_dead() {
            return None;
        }
        let mut state = self.lock();
        let job = state
            .job
            .as_mut()
            .filter(|j| j.phase == Phase::Posted && id.is_none_or(|id| id == j.id))?;
        job.phase = Phase::Taken;
        Some((job.id, job.sheet.clone()))
    }

    fn shown(&self, id: u64) {
        if self.is_dead() {
            return;
        }
        let mut state = self.lock();
        if let Some(job) = state
            .job
            .as_mut()
            .filter(|j| j.id == id && j.phase == Phase::Taken)
        {
            job.phase = Phase::Shown;
        }
        drop(state);
        self.changed.notify_all();
    }

    /// The only place an answer enters: for the job at the desk, once, and never from a window
    /// that was declared dead. An approval is taken only while the dialog is on screen. A cancel
    /// is taken from the moment the window has the dialog (review S2): the window acts on a
    /// cancel whenever it comes, so the request must hear of it, or it would wait out
    /// [`SHOW_WAIT`] for a dialog that is gone and then ask again with the TaskDialog.
    fn answered(&self, id: u64, outcome: Outcome) {
        if self.is_dead() {
            return;
        }
        let mut state = self.lock();
        if let Some(job) = state.job.as_mut().filter(|j| j.id == id) {
            match (job.phase, outcome) {
                (Phase::Shown, outcome) => job.phase = Phase::Done(outcome),
                (Phase::Taken, Outcome::Declined) => job.phase = Phase::Unseen,
                _ => {}
            }
        }
        drop(state);
        self.changed.notify_all();
    }

    fn window(&self, hwnd: isize) {
        self.hwnd.store(hwnd, Ordering::SeqCst);
    }

    fn frame(&self, id: u64, p: &mut Painter, open_for_ms: u128) {
        if let Some(hook) = self.frames.get() {
            hook(id, p, open_for_ms);
        }
    }
}

/// The broker's consent dialog drawn by the toolkit, with the TaskDialog behind it.
#[derive(Clone)]
pub struct ToolkitConsent {
    core: Arc<Core>,
    fallback: TaskDialogConsent,
}

/// The window's side of a [`ToolkitConsent`]: run it on the thread the process started on.
pub struct UiThread {
    core: Arc<Core>,
    /// The rig's panic (S-F, `super::rig`, feature `rig-panic`); `None` but in a rig run.
    #[cfg(feature = "rig-panic")]
    rig: Option<RigPanic>,
}

thread_local! {
    /// This thread runs the window: a panic on it ends the toolkit dialog for the process.
    static IS_UI: Cell<bool> = const { Cell::new(false) };
}

impl ToolkitConsent {
    /// The consent to wire into the broker, and what its first thread must run.
    pub fn new() -> (ToolkitConsent, UiThread) {
        let core = Arc::new(Core::new());
        (
            ToolkitConsent {
                core: core.clone(),
                fallback: TaskDialogConsent,
            },
            UiThread {
                core,
                #[cfg(feature = "rig-panic")]
                rig: None,
            },
        )
    }
}

impl Consent for ToolkitConsent {
    /// Without a sheet there is nothing for the toolkit to draw: the TaskDialog.
    fn ask(
        &self,
        pages: &[Page],
        primary: i32,
        closer: &Closer,
        shown: &(dyn Fn(ConsentRenderer) + Sync),
    ) -> io::Result<Outcome> {
        self.fallback.ask(pages, primary, closer, shown)
    }

    /// The toolkit window says it is the toolkit's; the TaskDialog that asks when the window
    /// could not show the dialog says it is the TaskDialog (review S10).
    fn ask_sheet(
        &self,
        sheet: &Sheet,
        pages: &[Page],
        primary: i32,
        closer: &Closer,
        shown: &(dyn Fn(ConsentRenderer) + Sync),
    ) -> io::Result<Outcome> {
        // The window draws with the three font files and nothing else (review B1, TK-1): without
        // them there is no toolkit dialog, now or later.
        let Some(fonts) = self.core.fonts() else {
            // The fonts are read before the first job is posted and never again, so when they are
            // `None` no window was ever made: marking the toolkit dead leaves nothing on screen.
            self.core.died();
            return self.fallback.ask(pages, primary, closer, shown);
        };
        // What they cannot draw is written as an escape, and fonts that cannot draw the dialog's
        // own words draw no dialog.
        let Some(sheet) = checked(|| fonts::sheet_for(&fonts, sheet)) else {
            return self.fallback.ask(pages, primary, closer, shown);
        };
        match self
            .core
            .ask(&sheet, closer, &|| shown(ConsentRenderer::Toolkit))
        {
            Ok(outcome) => Ok(outcome),
            Err(()) => self.fallback.ask(pages, primary, closer, shown),
        }
    }
}

/// The escape pass of a sheet, run on the serving thread: `None` when it says the window must not
/// draw the sheet, or when it panicked (it lays text out with the fonts' parsers). A panic here is
/// this dialog's fall back to the TaskDialog and nothing more (TK-1 review S3): it does not mark
/// the toolkit dead, because the window's loop may be running with another dialog up, and a dead
/// toolkit sends that dialog no `Msg::Close` when its request lets go of it.
fn checked(check: impl FnOnce() -> Option<Sheet>) -> Option<Sheet> {
    catch_unwind(AssertUnwindSafe(check)).ok().flatten()
}

impl UiThread {
    /// The rig's panic (S-F): the window's thread panics as [`RigPanic`] says. `None` changes
    /// nothing. The broker passes what [`RigPanic::read`] found beside it.
    #[cfg(feature = "rig-panic")]
    pub fn with_rig_panic(mut self, rig: Option<RigPanic>) -> UiThread {
        self.rig = rig;
        self
    }

    /// Sleeps until the first dialog is asked for, then makes the window and runs its loop for as
    /// long as the process lives. Returns only when the loop could not be made or ended: the
    /// broker then asks with the TaskDialog, and this thread has nothing left to do.
    ///
    /// Call it on the thread the process started on.
    pub fn run(self) {
        #[cfg(feature = "rig-panic")]
        let UiThread { core, rig } = self;
        #[cfg(not(feature = "rig-panic"))]
        let UiThread { core } = self;
        let first = core.wait(None, |state| match state.ui {
            Ui::Idle if !core.is_dead() => None,
            _ => Some(state.job.as_ref().map(|j| j.sheet.clone())),
        });
        // A job is posted only after the fonts were read; without them (or with the toolkit
        // already dead) there is no window to make.
        let fonts = match core.fonts.get() {
            Some(Some(fonts)) if !core.is_dead() => fonts.clone(),
            _ => {
                core.died();
                return;
            }
        };
        IS_UI.with(|f| f.set(true));
        stop_on_panic(core.clone());
        // Everything from here on is inside the catch (review S3): text is shaped with the fonts
        // (read by the serving thread, `Core::fonts`) before the loop is made, and a panic there
        // is this window's failure like any other. The hook above stops the thread before the
        // catch sees anything; the catch is for a panic hook that somebody replaced.
        let run = std::panic::AssertUnwindSafe(|| {
            let size = {
                let scale = platform::system_scale();
                let mut gfx = Gfx::with_fonts(&fonts);
                match first.flatten() {
                    Some(sheet) => opening_size(&mut gfx, &sheet, scale, work_height(scale)),
                    None => (WIDTH, MIN_HEIGHT),
                }
            };
            let look = Look::system(platform::system_high_contrast());
            let config = window_config(size, look.pal.dark, &fonts);
            let app = ConsentApp::new(core.clone(), None, &fonts);
            #[cfg(feature = "rig-panic")]
            let app = app.with_rig_panic(rig);
            let _ = host::run(config, app);
        });
        let _ = std::panic::catch_unwind(run);
        // The loop ended without a panic (it could not be made, or the window could not): there
        // is no window any more.
        core.hwnd.store(0, Ordering::SeqCst);
        core.died();
    }
}

/// Installs the panic hook of the window's thread (the threads that set [`IS_UI`]; every other
/// thread's panic goes to the hook that was there before). A panic on that thread, wherever it is
/// in its work (measuring the first dialog, making the loop, or inside it), ends the toolkit dialog
/// at once: the request waiting on it is answered Cancel (or asks with the TaskDialog when nothing
/// was on screen yet), and no later request waits on a window that is gone. Then the window is
/// hidden, so that the words of a dialog that is over do not stay on screen beside the TaskDialog
/// that asks next (review S4), and the thread stops for good where it is: it does not go back into
/// a loop that would spin on a window nobody answers for, and it does not unwind out of `main`,
/// which would end the broker in the middle of a request (review S3). Nor out of a window
/// procedure, which Rust cannot unwind through.
///
/// The hook never returns on that thread, so the read lock the standard library holds on the hook
/// while it runs is held for good: nothing in the process may call `set_hook` or `take_hook` after
/// a panic of the window's thread (the broker does not; it installs this once, before the loop).
fn stop_on_panic(core: Arc<Core>) {
    let before = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if !IS_UI.with(Cell::get) {
            return before(info);
        }
        core.died();
        before(info);
        let hwnd = core.hwnd.swap(0, Ordering::SeqCst);
        if hwnd != 0 {
            topwindow::hide(hwnd);
        }
        loop {
            std::thread::park();
        }
    }));
}

/// One dialog of a [`rehearse`].
pub struct Trial {
    /// What the report calls it.
    pub name: String,
    /// The dialog as the toolkit window draws it.
    pub sheet: Sheet,
    /// The same dialog as TaskDialog pages, for the fall back.
    pub pages: Vec<Page>,
    /// The id of the button that approves on the pages.
    pub primary: i32,
    /// Fire the dialog's [`Closer`] this long after it was asked for, as the broker does when its
    /// parent is gone or its pipe broke. `None`: the dialog waits for its answer.
    pub close_after: Option<Duration>,
}

/// Asks `trials` one after another through a real [`ToolkitConsent`], with the threads the broker
/// has under `--consent toolkit`: the calling thread, which must be the one the process started
/// on, becomes the window's, and a second one asks. `report` is told `shown: <name>` when a dialog
/// is on screen and `outcome: <name>: <answer>` when it ended; `gap` is waited between two
/// dialogs. The process ends after the last one.
///
/// For the preview harness (`examples/consent_preview.rs --service`): the broker's own path from
/// [`Consent::ask_sheet`] to the window and back, with no pipe and nothing to run. It is here
/// because a [`Closer`] can be made and fired only inside this crate.
pub fn rehearse(
    trials: Vec<Trial>,
    gap: Duration,
    shot: Option<std::path::PathBuf>,
    report: impl Fn(&str) + Send + Sync + 'static,
) -> ! {
    let (consent, window) = ToolkitConsent::new();
    let report = Arc::new(report);
    if let Some(path) = shot {
        // The first armed frame of each dialog, as the window drew it after `ask_sheet`: `path`
        // for one trial, `<stem>.<id>.png` beside it for several.
        let several = trials.len() > 1;
        let written = Mutex::new(Vec::<u64>::new());
        let said = report.clone();
        let _ = consent.core.frames.set(Box::new(move |id, p, open_for_ms| {
            if open_for_ms < super::state::ARM_DELAY.as_millis() {
                return;
            }
            let mut done = written.lock().unwrap_or_else(|e| e.into_inner());
            if done.contains(&id) {
                return;
            }
            done.push(id);
            let file = if several {
                let stem = path.file_stem().map(|s| s.to_string_lossy().into_owned());
                path.with_file_name(format!("{}.{id}.png", stem.unwrap_or_default()))
            } else {
                path.clone()
            };
            said(&match p.bmp.write_png(&file) {
                Ok(()) => format!("shot: {}", file.display()),
                Err(e) => format!("shot failed: {}: {e}", file.display()),
            });
        }));
    }
    let asking = std::thread::Builder::new()
        .name("consent-rehearsal".into())
        .spawn(move || {
            for (i, trial) in trials.iter().enumerate() {
                if i > 0 {
                    std::thread::sleep(gap);
                }
                let closer = Arc::new(Closer::new());
                if let Some(after) = trial.close_after {
                    let closer = closer.clone();
                    std::thread::spawn(move || {
                        std::thread::sleep(after);
                        closer.fire();
                    });
                }
                let name = &trial.name;
                let answer =
                    consent.ask_sheet(&trial.sheet, &trial.pages, trial.primary, &closer, &|ui| {
                        // The preview's probe reads the first two words; the renderer follows.
                        report(&format!("shown: {name} ({ui:?})"))
                    });
                report(&match answer {
                    Ok(outcome) => format!("outcome: {name}: {outcome:?}"),
                    Err(e) => format!("outcome: {name}: not shown ({e})"),
                });
            }
            std::process::exit(0);
        });
    if asking.is_ok() {
        window.run();
    }
    // The window's loop ended or never began; the asking thread ends the process.
    loop {
        std::thread::park();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::thread;

    use super::super::super::sheet::Block;
    use super::super::super::view::Icon;
    use super::*;

    fn sheet() -> Sheet {
        Sheet {
            title: "Purge security prompt".into(),
            icon: Icon::Shield,
            instruction: "Move 2 leftovers to quarantine?".into(),
            blocks: vec![Block::Summary("2 items".into())],
            verification: None,
            approve: "Move 2 items to quarantine".into(),
            footer: "Code A1B2-C3D4".into(),
        }
    }

    /// Waits, for at most ten seconds, until `done` says so.
    fn until(done: impl Fn() -> bool) {
        let end = Instant::now() + Duration::from_secs(10);
        while !done() {
            assert!(Instant::now() < end, "waited ten seconds");
            thread::sleep(Duration::from_millis(2));
        }
    }

    /// A window's thread played by the test: waits for a job to be posted, and takes it.
    fn take(core: &Arc<Core>) -> u64 {
        core.wait(Some(Instant::now() + Duration::from_secs(10)), |s| {
            s.job
                .as_ref()
                .filter(|j| j.phase == Phase::Posted)
                .map(|j| j.id)
        })
        .expect("a job is posted");
        Desk::take(core, None).expect("the job is handed out").0
    }

    fn ask(
        core: &Arc<Core>,
        closer: &Arc<Closer>,
    ) -> (thread::JoinHandle<Result<Outcome, ()>>, Arc<AtomicU32>) {
        let shown = Arc::new(AtomicU32::new(0));
        let (core, closer, count) = (core.clone(), closer.clone(), shown.clone());
        let handle = thread::spawn(move || {
            core.ask(&sheet(), &closer, &|| {
                count.fetch_add(1, Ordering::SeqCst);
            })
        });
        (handle, shown)
    }

    #[test]
    fn an_answer_is_taken_only_from_a_dialog_that_is_on_screen() {
        let core = Arc::new(Core::new());
        let closer = Arc::new(Closer::new());
        let (request, shown) = ask(&core, &closer);
        let id = take(&core);
        // Not on screen yet: an approval now is nobody's.
        core.answered(id, Outcome::Approved);
        assert_eq!(Core::phase_of(&core.lock(), id), Phase::Taken);
        // Another job's id is nobody's either.
        core.shown(id + 1);
        core.answered(id + 1, Outcome::Approved);
        core.shown(id);
        core.answered(id, Outcome::Approved);
        // The first answer stands.
        core.answered(id, Outcome::Declined);
        assert_eq!(request.join().unwrap(), Ok(Outcome::Approved));
        assert_eq!(shown.load(Ordering::SeqCst), 1);
        // The job has left the desk: nothing is handed out or answered twice.
        assert!(Desk::take(&core, Some(id)).is_none());
        core.answered(id, Outcome::Approved);
        assert!(core.lock().job.is_none());
    }

    /// Review S2: the window acts on a cancel whenever it comes, so the request hears of it.
    #[test]
    fn a_cancel_before_the_dialog_is_on_screen_declines_and_says_nothing_was_shown() {
        let core = Arc::new(Core::new());
        let closer = Arc::new(Closer::new());
        let (request, shown) = ask(&core, &closer);
        let id = take(&core);
        // An approval is still nobody's before the dialog is on screen; a cancel is taken.
        core.answered(id, Outcome::Approved);
        assert_eq!(Core::phase_of(&core.lock(), id), Phase::Taken);
        core.answered(id, Outcome::Declined);
        assert_eq!(request.join().unwrap(), Ok(Outcome::Declined));
        assert_eq!(shown.load(Ordering::SeqCst), 0, "no dialog was shown");
        // What the window says of it afterwards is nobody's.
        core.shown(id);
        core.answered(id, Outcome::Approved);
        assert!(core.lock().job.is_none());

        // Once cancelled so, nothing turns it into a shown or an approved dialog, even before
        // the request has looked.
        let core = Arc::new(Core::new());
        let id = core.post(Arc::new(sheet())).unwrap();
        assert_eq!(Desk::take(&core, Some(id)).map(|t| t.0), Some(id));
        core.answered(id, Outcome::Declined);
        core.shown(id);
        core.answered(id, Outcome::Approved);
        assert_eq!(Core::phase_of(&core.lock(), id), Phase::Unseen);

        // A job the window has not taken is not the window's to cancel.
        let core = Arc::new(Core::new());
        let id = core.post(Arc::new(sheet())).unwrap();
        core.answered(id, Outcome::Declined);
        assert_eq!(Core::phase_of(&core.lock(), id), Phase::Posted);
    }

    /// Review N1: `drop_job` tells what the window did before the drop, and a request that gave
    /// up waiting honours a cancel the window took (`Unseen`) instead of asking again.
    #[test]
    fn a_request_that_gives_up_honours_what_the_window_did_meanwhile() {
        // drop_job returns the phase before, and drops only what is not answered.
        let core = Arc::new(Core::new());
        assert_eq!(core.drop_job(7), None, "no such job");
        let id = core.post(Arc::new(sheet())).unwrap();
        assert_eq!(core.drop_job(id), Some(Phase::Posted));
        assert_eq!(core.drop_job(id), Some(Phase::Dropped));
        assert_eq!(Core::phase_of(&core.lock(), id), Phase::Dropped);

        let core = Arc::new(Core::new());
        let id = core.post(Arc::new(sheet())).unwrap();
        Desk::take(&core, Some(id)).unwrap();
        core.answered(id, Outcome::Declined);
        assert_eq!(core.drop_job(id), Some(Phase::Unseen));
        assert_eq!(Core::phase_of(&core.lock(), id), Phase::Unseen, "kept");

        let core = Arc::new(Core::new());
        let id = core.post(Arc::new(sheet())).unwrap();
        Desk::take(&core, Some(id)).unwrap();
        core.shown(id);
        core.answered(id, Outcome::Approved);
        assert_eq!(core.drop_job(id), Some(Phase::Done(Outcome::Approved)));

        // What the give-up answers for each.
        assert_eq!(Core::gave_up(None), Err(()));
        assert_eq!(Core::gave_up(Some(Phase::Posted)), Err(()));
        assert_eq!(Core::gave_up(Some(Phase::Taken)), Err(()));
        assert_eq!(Core::gave_up(Some(Phase::Dropped)), Err(()));
        assert_eq!(
            Core::gave_up(Some(Phase::Unseen)),
            Ok((Outcome::Declined, false)),
            "a cancel before the first frame stands, and nothing was shown"
        );
        assert_eq!(
            Core::gave_up(Some(Phase::Shown)),
            Ok((Outcome::Declined, true))
        );
        for outcome in [Outcome::Approved, Outcome::Declined] {
            assert_eq!(
                Core::gave_up(Some(Phase::Done(outcome))),
                Ok((Outcome::Declined, true)),
                "an answer that raced the give-up is a decline"
            );
        }
    }

    /// TK-1 review S3: a check that panics on the serving thread is that dialog's fall back, and
    /// leaves the toolkit alive: a dialog up meanwhile is still taken down by its own request.
    #[test]
    fn a_check_that_panics_falls_back_for_its_dialog_only() {
        let core = Arc::new(Core::new());
        let closer = Arc::new(Closer::new());
        let (request, shown) = ask(&core, &closer);
        let id = take(&core);
        core.shown(id);
        until(|| shown.load(Ordering::SeqCst) == 1);
        // Another request's check panics while that dialog is up.
        assert_eq!(checked(|| panic!("a font parser panicked")), None);
        assert_eq!(checked(|| Some(sheet())), Some(sheet()));
        assert!(!core.is_dead());
        assert!(!matches!(core.lock().ui, Ui::Dead));
        // The dialog up is still answered as before.
        core.answered(id, Outcome::Approved);
        assert_eq!(request.join().unwrap(), Ok(Outcome::Approved));
    }

    /// Review S4: the handle a panic on the window's thread hides.
    #[test]
    fn the_window_gives_its_handle_and_a_dead_loop_takes_it_back() {
        let core = Arc::new(Core::new());
        assert_eq!(core.hwnd.load(Ordering::SeqCst), 0);
        core.window(0x51);
        assert_eq!(core.hwnd.swap(0, Ordering::SeqCst), 0x51);
        assert_eq!(core.hwnd.load(Ordering::SeqCst), 0, "hidden once");
    }

    /// S-F without a window: the panic hook of the window's thread, on a thread of the test's
    /// that plays it with a dialog up. The request is declined (never asked again, never
    /// approved), the toolkit is dead for every later request, the window's handle is taken to
    /// be hidden, and the thread stops where it panicked: nothing after the panic runs, and it
    /// does not end. The VM run (`m3-consent -ConsentUi toolkit`, phases `sf-*`) shows the same
    /// with the toolkit's loop and a real window.
    ///
    /// It runs in a process of its own (this test binary again, this test alone): the hook stays
    /// installed and the stopped thread holds the standard library's hook lock for good, and a
    /// test process that returns from `main` so does not end. That process ends the way the
    /// broker does under `--consent toolkit` (the serving thread's `std::process::exit`), and must
    /// end so with the window's thread stopped in the hook.
    #[test]
    fn a_panic_on_the_window_thread_declines_hides_and_stops_that_thread() {
        const CHILD: &str = "PURGE_BROKER_TEST_PANIC_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let ok = catch_unwind(a_panic_on_the_window_thread).is_ok();
            // 42, not 0: a filter that matched no test would end with 0.
            std::process::exit(if ok { 42 } else { 3 });
        }
        let module = module_path!()
            .split_once("::")
            .map_or(module_path!(), |(_, rest)| rest);
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &format!(
                    "{module}::a_panic_on_the_window_thread_declines_hides_and_stops_that_thread"
                ),
                "--nocapture",
                "--test-threads",
                "1",
            ])
            .env(CHILD, "1")
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break Some(status);
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                break None;
            }
            thread::sleep(Duration::from_millis(50));
        };
        let status = status.expect("the process with the stopped window thread did not end");
        assert_eq!(
            status.code(),
            Some(42),
            "the test in its own process failed"
        );
    }

    fn a_panic_on_the_window_thread() {
        let core = Arc::new(Core::new());
        let closer = Arc::new(Closer::new());
        let (request, shown) = ask(&core, &closer);
        let id = take(&core);
        core.shown(id);
        until(|| shown.load(Ordering::SeqCst) == 1);
        // A handle that is no window of this process: hiding it fails, as a stale one would.
        core.window(0x51);
        stop_on_panic(core.clone());
        let after = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let window = {
            let (core, after) = (core.clone(), after.clone());
            thread::spawn(move || {
                IS_UI.with(|f| f.set(true));
                // The catch is never reached: the hook stops the thread before it unwinds.
                let _ = catch_unwind(|| -> () { panic!("the window's thread panics") });
                after.store(true, Ordering::SeqCst);
                core.answered(id, Outcome::Approved);
            })
        };
        assert_eq!(request.join().unwrap(), Ok(Outcome::Declined));
        assert_eq!(shown.load(Ordering::SeqCst), 1);
        assert!(core.is_dead());
        until(|| core.hwnd.load(Ordering::SeqCst) == 0);
        thread::sleep(Duration::from_millis(300));
        assert!(
            !window.is_finished(),
            "the window's thread stopped where it was"
        );
        assert!(!after.load(Ordering::SeqCst), "nothing after the panic ran");
        // Every later request asks with the TaskDialog.
        let (later, later_shown) = ask(&core, &closer);
        assert_eq!(later.join().unwrap(), Err(()));
        assert_eq!(later_shown.load(Ordering::SeqCst), 0);
        // A panic on any other thread is the hook's before it: it unwinds as always.
        assert!(thread::spawn(|| panic!("another thread")).join().is_err());
    }

    #[test]
    fn the_closer_declines_at_once_before_and_after_the_dialog_is_up() {
        // While the window has not even taken the job.
        let core = Arc::new(Core::new());
        let closer = Arc::new(Closer::new());
        let (request, shown) = ask(&core, &closer);
        until(|| core.lock().job.is_some());
        closer.fire();
        assert_eq!(request.join().unwrap(), Ok(Outcome::Declined));
        assert_eq!(shown.load(Ordering::SeqCst), 0);
        // A window that comes late finds nothing to show, and its answer is ignored.
        assert!(Desk::take(&core, None).is_none());

        // While the dialog is up: declined without a word from the window, and an approval that
        // races the close loses.
        let core = Arc::new(Core::new());
        let closer = Arc::new(Closer::new());
        let (request, shown) = ask(&core, &closer);
        let id = take(&core);
        core.shown(id);
        until(|| shown.load(Ordering::SeqCst) == 1);
        closer.fire();
        core.answered(id, Outcome::Approved);
        assert_eq!(request.join().unwrap(), Ok(Outcome::Declined));

        // A closer that fired before the request: declined, nothing shown.
        let core = Arc::new(Core::new());
        let closer = Arc::new(Closer::new());
        closer.fire();
        let (request, shown) = ask(&core, &closer);
        assert_eq!(request.join().unwrap(), Ok(Outcome::Declined));
        assert_eq!(shown.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_window_that_dies_falls_back_before_the_dialog_is_up_and_declines_after() {
        // Before it is on screen: the caller asks another way.
        let core = Arc::new(Core::new());
        let closer = Arc::new(Closer::new());
        let (request, shown) = ask(&core, &closer);
        let id = take(&core);
        core.died();
        assert_eq!(request.join().unwrap(), Err(()));
        assert_eq!(shown.load(Ordering::SeqCst), 0);
        // What the dead window says afterwards is ignored, and every later request fails fast.
        core.shown(id);
        core.answered(id, Outcome::Approved);
        let (request, _) = ask(&core, &closer);
        assert_eq!(request.join().unwrap(), Err(()));
        assert!(core.lock().job.is_none());

        // While it is on screen: Cancel, never the TaskDialog over a dialog the user saw.
        let core = Arc::new(Core::new());
        let (request, shown) = ask(&core, &closer);
        let id = take(&core);
        core.shown(id);
        until(|| shown.load(Ordering::SeqCst) == 1);
        core.died();
        assert_eq!(request.join().unwrap(), Ok(Outcome::Declined));
    }

    #[test]
    fn the_first_request_wakes_the_window_and_later_ones_get_new_ids() {
        let core = Arc::new(Core::new());
        assert!(matches!(core.lock().ui, Ui::Idle));
        assert!(!core.is_dead());
        let closer = Arc::new(Closer::new());
        let (first, _) = ask(&core, &closer);
        let a = take(&core);
        assert!(matches!(core.lock().ui, Ui::Starting));
        core.shown(a);
        core.answered(a, Outcome::Declined);
        assert_eq!(first.join().unwrap(), Ok(Outcome::Declined));
        let (second, _) = ask(&core, &closer);
        let b = take(&core);
        assert_ne!(a, b);
        // The first dialog's id cannot answer the second.
        core.shown(a);
        core.answered(a, Outcome::Approved);
        assert_eq!(Core::phase_of(&core.lock(), b), Phase::Taken);
        core.shown(b);
        core.answered(b, Outcome::Approved);
        assert_eq!(second.join().unwrap(), Ok(Outcome::Approved));
    }
}
