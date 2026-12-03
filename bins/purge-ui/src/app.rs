//! The application the host runs: it turns the host's events into changes of the model, and
//! draws the model. The toolkit's widgets call nothing back, so every reaction is here: a press
//! or a key finds the control it is for in the list the last frame declared, and `activate`
//! says what that control does.

use std::collections::HashSet;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use mdshared_app::backdrop::Backdrop;
use mdshared_ui::a11y::{self, accesskit};
use mdshared_ui::controls::number::Outcome as NumOutcome;
use mdshared_ui::cursor::Cursor;
use mdshared_ui::dropdown::Outcome as DdOutcome;
use mdshared_ui::focus::Focus;
use mdshared_ui::gfx::{Gfx, Painter, Rect, Rgb};
use mdshared_ui::host::{App, Button, Cx, Event, KeyPress};
use mdshared_ui::keys::{KeyName, Mods};
use mdshared_ui::palette::{Entry, Outcome as PaletteOutcome, Palette as CommandPalette};
use mdshared_ui::platform;
use mdshared_ui::rows::Nav;
use mdshared_ui::scroll;
use mdshared_ui::segments;
use mdshared_ui::select::TypeAhead;
use mdshared_ui::textfield::FieldOutcome;
use mdshared_ui::theme::Palette;
use mdshared_ui::tokens::{self, Tokens};

use purge_ui_model::programs::strings as program_strings;
use purge_ui_model::programs::{Filter, ProgramCommand};

use crate::link::{Link, Source};
use crate::look::{Choice, Design, Preset, ThemeChoice, Transition};
use crate::markers::{self, BenchUntil};
use purge_ui_model::keep::KeepRefused;
use purge_ui_model::leftovers::LeftoversPhase;

use crate::model::DeleteFlyout;
use crate::model::{Model, Page, Programs, SortKey, Tab};
use crate::prefs::{Prefs, Store};
use crate::screens::{self, NAV, nav_id};
use crate::script::Script;
use crate::ui::{Ctl, Id, Key, Look, Role, SCOPE, Ui, id};
use crate::view::{
    DD_ALL, DD_BACKDROP, DD_PRESET, DD_RESTORE, DD_SORT, DD_TRANSITION, EDIT_LABELS, LOOK_CHOICE,
    THEME_CHOICE, Toast, View,
};
use crate::winplace::Placer;
// UI-FULLFROST.
use crate::view::DD_COVERS;
use crate::view::{DD_AFTER, DD_PREF_RESTORE};

mod assist;

const MCP_BRIDGE_RETRY_TIMER: &str = "mcp-bridge-retry";
const LIST: Id = Id("ProgramList", 0);
const SEARCH: Id = Id("SearchBox", 0);

/// What the command line asked for.
pub struct Options {
    /// The look and theme to start with: the saved settings, with the command line's over them.
    pub prefs: Prefs,
    /// The settings as the file has them: a choice made on the command line is for this run.
    pub saved: Prefs,
    /// Where the settings are saved.
    pub store: Store,
    /// M4-LEFTOVERS-UI: where the "Always keep" rules are saved.
    pub keep: crate::keep_file::KeepFile,
    /// Put the window where it was last time and save where it goes (`winplace`): false for the
    /// walk, timed runs and the bench.
    pub remember_place: bool,
    /// The page to open on (`--page`).
    pub page: Page,
    /// `--bench-exit`: close once the launch markers are written.
    /// Close after this many seconds (for a run with nobody at the keyboard).
    pub seconds: Option<u64>,
    /// Run the built-in walk through the screens, by made-up events.
    pub script: bool,
    /// Where the walk writes a PNG of each step, if anywhere.
    pub shots: Option<PathBuf>,
    /// `--shot`: the PNG of the last frame of a `--seconds` run.
    pub shot_at_end: Option<PathBuf>,
    pub bench_exit: bool,
    /// `--bench-until`: the marker the bench ends at.
    pub bench_until: BenchUntil,
    /// Where the program list comes from.
    pub source: Source,
    /// `--broker-consent`: who draws the broker's consent dialog.
    pub broker_consent: purge_client::broker::ConsentUi,
    /// When `main` began, for the launch time.
    pub launched: Instant,
    /// UI-LEVEL: this run's arguments (without the program name), for "Restart normally".
    pub args: Vec<String>,
    /// UI-LEVEL: the bar the start's level check left for the Programs page (`main`).
    pub level: Option<purge_ui_model::level::LevelBar>,
}

/// One row of tabs while the accessibility tree is built: its tabs so far and the rectangle
/// around them.
struct TabRow {
    label: &'static str,
    author: &'static str,
    tabs: Vec<accesskit::NodeId>,
    rect: Rect,
}

impl TabRow {
    fn new(label: &'static str, author: &'static str) -> TabRow {
        TabRow {
            label,
            author,
            tabs: Vec::new(),
            rect: Rect::default(),
        }
    }

    fn add(&mut self, tab: accesskit::NodeId, r: Rect) {
        self.rect = if self.tabs.is_empty() {
            r
        } else {
            let (x0, y0) = (self.rect.x.min(r.x), self.rect.y.min(r.y));
            let (x1, y1) = (
                self.rect.right().max(r.right()),
                self.rect.bottom().max(r.bottom()),
            );
            Rect::new(x0, y0, x1 - x0, y1 - y0)
        };
        self.tabs.push(tab);
    }
}

pub struct PurgeApp {
    pub model: Model,
    pub view: View,
    pub focus: Focus<Id>,
    /// The controls the last frame declared.
    pub ctls: Vec<Ctl>,
    pub hover: Option<Id>,
    pub pressed: Option<Id>,
    /// The control the open overlay's focus scope started on (which dialog it was opened for).
    scope_start: Option<Id>,
    pub pal: Palette,
    pub hc: bool,
    link_ink: Option<Rgb>,
    pointer: (f32, f32),
    type_ahead: TypeAhead,
    /// What the last frame declared, as one number: the accessibility tree is asked for again
    /// when a frame declares something else.
    tree_sig: u64,
    until: Option<Instant>,
    launched: Instant,
    frames: u32,
    pub script: Option<Script>,
    /// The file the next frame is written to.
    pub shot: Option<PathBuf>,
    shot_at_end: Option<PathBuf>,
    /// For the script: the modifiers a made-up click is held with, and high contrast as if the
    /// system had switched it on.
    pub fake_mods: Option<Mods>,
    pub hc_forced: Option<bool>,
    /// For the script: what a step's act leaves for its check.
    pub note: String,
    /// For the script: the Windows page a hint's "Open Settings" would have opened (the walk
    /// opens nothing).
    pub opened_page: Option<&'static str>,
    /// A `--script` run (the script itself is taken out of `script` while a step acts).
    scripted: bool,
    pub visited: Vec<Id>,
    store: Store,
    /// M4-LEFTOVERS-UI: where the "Always keep" rules are saved.
    keep_file: crate::keep_file::KeepFile,
    saved: Prefs,
    /// Whether the window's place is remembered, and from the start on, its placer.
    remember_place: bool,
    place: Option<Placer>,
    bench_exit: bool,
    bench_until: BenchUntil,
    /// The first frame was drawn and `presented` is still to be marked.
    presented_due: bool,
    /// A frame with the first real rows was drawn after the first frame, and `names_visible` is
    /// still to be marked once it is presented.
    names_due: bool,
    /// The first real rows were drawn (`rows_set`, `first_row`).
    rows_drawn: bool,
    /// A frame whose rows on screen all had their icons settled was drawn (`icons_visible`).
    icons_drawn: bool,
    /// ... and `icons_visible` is still to be marked once it is presented.
    icons_due: bool,
    /// When the bench gives up waiting for its end marker (`bench_timeout`).
    bench_deadline: Option<Instant>,
    /// The end marker was written with `--bench-exit` while the icon load still ran: the window
    /// closes when it ends, or at this time.
    close_after_icons: Option<Instant>,
    /// The marker line was written.
    markers_written: bool,
    /// The engine link, from the host's start on.
    pub link: Option<Link>,
    source: Source,
    /// Who draws the broker's consent dialog (`--broker-consent`).
    broker_consent: purge_client::broker::ConsentUi,
    /// The system's accent, read at each change of theme.
    accent: Option<Rgb>,
    /// With `PURGE_TX_LOG` set: the cost of the frames drawn while no page switch runs.
    idle_draws: Vec<f64>,
    /// For the walk: whether `paint`'s boxes and gradients came out as the toolkit's, checked
    /// on the first frame.
    pub paint_check: Option<Result<usize, String>>,
    /// UI-FULLFROST: the keys of the look in force and what they were made for.
    glass_keys: Option<(
        Palette,
        crate::glass::GlassPrefs,
        crate::look::Design,
        crate::glass::Keys,
    )>,
    /// The folder the Windows folder dialog of a forced removal chose (M4 F2), handed over from
    /// the dialog's thread: `Some(None)` when it was cancelled.
    picked_folder: std::sync::Arc<std::sync::Mutex<Option<Option<PathBuf>>>>,
    /// UI-LEVEL: this run's arguments, handed to the copy "Restart normally" starts.
    args: Vec<String>,
    /// For the walk: what "Restart normally" answers instead of starting Purge again (`Ok`: the
    /// shell took it), and how often it was asked. The walk starts nothing and closes nothing.
    pub fake_relaunch: Result<(), String>,
    pub relaunch_asked: u32,
}

/// The folder field of a forced removal (M4 F2).
const FORCE_PATH: Id = screens::FORCE_PATH;

/// "Always keep" (M4 F6) when `keep.json` could not be read: it is left as it is.
const KEEP_UNREADABLE: &str = "keep.json could not be read, so Purge keeps it as it is and makes no rule. Fix or delete the file to make rules again.";
const KEEP_FULL: &str = "There are too many \"Always keep\" rules. Remove some in Settings first.";
const KEEP_NOT_SAVED: &str = "The rule applies now but could not be saved for next time.";

impl PurgeApp {
    pub fn new(o: Options) -> PurgeApp {
        let sample = matches!(o.source, Source::Sample { .. });
        // The fingerprint-store probe of the removed-program check and the records card (M4
        // F3); the sample's made-up records stand in for the store under `--sample`.
        let probe: std::rc::Rc<dyn Fn(&purge_model::ProgramId) -> bool> = if sample {
            std::rc::Rc::new(purge_client::sample::sample_has_record)
        } else {
            let dir = purge_client::fingerprint::default_directory();
            std::rc::Rc::new(move |id: &purge_model::ProgramId| {
                purge_client::fingerprint::may_have_record(id, dir.as_deref())
            })
        };
        let removed_probe = probe.clone();
        let mut programs = Programs::new(crate::clock::programs(), move |id| removed_probe(id));
        // The sort the user left the list in last time.
        if let Some((key, descending)) = o.prefs.sort {
            programs.restore_sort(key, descending);
        }
        let mut model = Model::new(o.prefs, programs, sample);
        if !sample {
            model.assist.settings = o.store.load_assistant();
        }
        model.assist.editing = model.assist.settings.active().map(|e| e.id);
        // The scripted walk starts with the one-time bar answered, so the Programs page's earlier
        // steps keep the layout they were written for; its records steps show it again
        // (`script_steps::records_steps`).
        model.records = crate::model::Records::new(
            crate::clock::now,
            move |id| probe(id),
            o.prefs.records_bar_seen || o.script,
        );
        model.page = o.page;
        model.level = o.level;
        // The Leftovers page applies Always keep rules and sends their digests when binding a plan.
        let keep = o.keep.load();
        model.flow.leftovers.set_keep_rules(keep);
        let mut view = View::new();
        if let Some(e) = model.assist.settings.active() {
            view.assist
                .edit(screens::assist::ADDRESS)
                .field
                .set_text(&e.address);
            view.assist
                .edit(screens::assist::MODEL)
                .field
                .set_text(&e.model);
            view.assist
                .edit(screens::assist::NAME)
                .field
                .set_text(&e.name);
        }
        view.dev |= o.script;
        PurgeApp {
            model,
            view,
            focus: Focus::new(),
            ctls: Vec::new(),
            hover: None,
            pressed: None,
            scope_start: None,
            pal: mdshared_ui::theme::LIGHT,
            hc: false,
            link_ink: None,
            pointer: (-1.0, -1.0),
            type_ahead: TypeAhead::new(),
            tree_sig: 0,
            until: o.seconds.map(|s| o.launched + Duration::from_secs(s)),
            launched: o.launched,
            frames: 0,
            script: o.script.then(|| Script::new(o.shots.clone())),
            shot: None,
            shot_at_end: o.shot_at_end,
            fake_mods: None,
            hc_forced: None,
            note: String::new(),
            opened_page: None,
            scripted: o.script,
            visited: Vec::new(),
            store: o.store,
            keep_file: o.keep,
            saved: o.saved,
            remember_place: o.remember_place,
            place: None,
            bench_exit: o.bench_exit,
            bench_until: o.bench_until,
            presented_due: false,
            names_due: false,
            rows_drawn: false,
            icons_drawn: false,
            icons_due: false,
            bench_deadline: None,
            close_after_icons: None,
            markers_written: false,
            link: None,
            source: o.source,
            broker_consent: o.broker_consent,
            accent: None,
            idle_draws: Vec::new(),
            paint_check: None,
            // UI-FULLFROST.
            glass_keys: None,
            picked_folder: Default::default(),
            args: o.args,
            fake_relaunch: Ok(()),
            relaunch_asked: 0,
        }
    }

    // ---- the level (UI-LEVEL) ----------------------------------------------------------------

    /// "Restart normally": asks the desktop shell to start Purge again at the user's level with
    /// this run's arguments, then closes this window. Nothing is handed over; the new copy starts
    /// fresh. When the shell does not take it, the Programs page's bar says so and offers it
    /// again. The walk starts nothing and closes nothing (`fake_relaunch`).
    pub fn restart_normally(&mut self, cx: &mut Cx<'_, ()>) {
        use purge_ui_model::level::LevelBar;
        let result = if self.scripted {
            self.relaunch_asked += 1;
            self.fake_relaunch.clone()
        } else {
            purge_client::level::relaunch_at_user_level(&self.args).map_err(|e| e.to_string())
        };
        match result {
            Ok(()) if self.scripted => self.note = "restarted".into(),
            Ok(()) => self.close(cx),
            Err(e) => {
                eprintln!("Purge: could not restart at your level: {e}");
                self.model.level = Some(LevelBar::RestartFailed);
                self.go(Page::Programs);
            }
        }
    }

    // ---- the look ----------------------------------------------------------------------------

    /// Makes the palette again from the system (light or dark, high contrast, the accent) and
    /// the user's choices: the colour preset in the theme mode, or under high contrast the
    /// system's own colours, with no backdrop.
    fn retheme(&mut self, cx: &mut Cx<'_, ()>) {
        let hc = self.hc_forced.unwrap_or(cx.high_contrast());
        let dark = self.model.prefs.theme.dark(platform::system_is_dark());
        self.accent = platform::system_accent();
        self.pal = if hc {
            Tokens::high_contrast_with(platform::system_contrast_colors().as_ref(), dark).palette
        } else {
            self.model.prefs.preset.palette(dark, self.accent)
        };
        self.hc = hc;
        // A contrast theme names its own colour for links.
        self.link_ink = if hc {
            platform::system_contrast_colors().map(|c| c.hot_light)
        } else {
            None
        };
        cx.set_dark(dark);
        let backdrop = tokens::allowed_backdrop(self.model.prefs.backdrop, hc);
        cx.set_backdrop(backdrop, &self.pal);
        cx.request_redraw_all();
    }

    /// Changes the user's choices, applies them at once and saves them.
    pub fn set_prefs(&mut self, cx: &mut Cx<'_, ()>, prefs: Prefs) {
        if self.model.prefs == prefs {
            return;
        }
        let old = self.model.prefs;
        let looks = (prefs.design, prefs.preset, prefs.theme, prefs.backdrop)
            != (old.design, old.preset, old.theme, old.backdrop);
        // Only what changed is written over the saved settings: what the command line chose
        // for this run stays this run's.
        let s = &mut self.saved;
        if prefs.design != old.design {
            s.design = prefs.design;
        }
        if prefs.preset != old.preset {
            s.preset = prefs.preset;
        }
        if prefs.theme != old.theme {
            s.theme = prefs.theme;
        }
        if prefs.transition != old.transition {
            s.transition = prefs.transition;
        }
        if prefs.backdrop != old.backdrop {
            s.backdrop = prefs.backdrop;
        }
        // UI-FULLFROST: each of the backdrop's two settings on its own.
        if prefs.glass.covers != old.glass.covers {
            s.glass.covers = prefs.glass.covers;
        }
        if prefs.glass.strength != old.glass.strength {
            s.glass.strength = prefs.glass.strength;
        }
        // M4-SETTINGS.
        if prefs.prefer_quiet != old.prefer_quiet {
            s.prefer_quiet = prefs.prefer_quiet;
        }
        if prefs.restore_point != old.restore_point {
            s.restore_point = prefs.restore_point;
        }
        if prefs.after_uninstall != old.after_uninstall {
            s.after_uninstall = prefs.after_uninstall;
        }
        if prefs.show_weak != old.show_weak {
            s.show_weak = prefs.show_weak;
        }
        if prefs.other_profiles != old.other_profiles {
            s.other_profiles = prefs.other_profiles;
        }
        self.model.prefs = prefs;
        let sample = self.model.sample();
        if prefs.start_values(sample) != old.start_values(sample) {
            self.model
                .flow
                .page
                .set_start_values(prefs.start_values(sample));
        }
        self.store.save(&self.saved);
        if looks {
            self.retheme(cx);
        }
        cx.request_redraw_all();
    }

    pub fn set_design(&mut self, cx: &mut Cx<'_, ()>, design: Design) {
        let p = Prefs {
            design,
            ..self.model.prefs
        };
        self.set_prefs(cx, p);
    }

    pub fn set_preset(&mut self, cx: &mut Cx<'_, ()>, preset: Preset) {
        let p = Prefs {
            preset,
            ..self.model.prefs
        };
        self.set_prefs(cx, p);
    }

    pub fn set_backdrop(&mut self, cx: &mut Cx<'_, ()>, backdrop: Backdrop) {
        let p = Prefs {
            backdrop,
            ..self.model.prefs
        };
        self.set_prefs(cx, p);
    }

    pub fn set_theme(&mut self, cx: &mut Cx<'_, ()>, theme: ThemeChoice) {
        let p = Prefs {
            theme,
            ..self.model.prefs
        };
        self.set_prefs(cx, p);
    }

    /// A new transition also plays itself in the Settings page's preview.
    pub fn set_transition(&mut self, cx: &mut Cx<'_, ()>, transition: Transition) {
        let p = Prefs {
            transition,
            ..self.model.prefs
        };
        if p != self.model.prefs {
            self.view.preview_b = !self.view.preview_b;
        }
        self.set_prefs(cx, p);
    }

    /// Opens `THIRD-PARTY-NOTICES.txt` beside Purge.exe (the setup installs it there) with the
    /// system's handler for text files, or says why it cannot.
    fn open_notices(&mut self, cx: &mut Cx<'_, ()>) {
        let path = std::env::current_exe()
            .ok()
            .and_then(|exe| Some(exe.parent()?.join("THIRD-PARTY-NOTICES.txt")));
        match path {
            Some(p) if p.is_file() => {
                if !platform::open_file(&p, &["txt"]) {
                    self.toast(cx, "Windows could not open THIRD-PARTY-NOTICES.txt.");
                }
            }
            _ => self.toast(
                cx,
                "THIRD-PARTY-NOTICES.txt is not beside Purge.exe. The setup installs it there.",
            ),
        }
    }

    pub fn toast(&mut self, cx: &mut Cx<'_, ()>, text: &str) {
        self.view.toast = Some(Toast {
            text: text.to_string(),
            until: cx.now() + Duration::from_millis(3200),
        });
        cx.request_redraw_all();
    }

    // ---- the controls of the last frame --------------------------------------------------------

    fn overlay(&self) -> bool {
        self.model.flow.dialog_open()
            || self.model.assist.dialog.is_some()
            || self.view.palette.is_some()
    }

    /// Whether a press, a release, a wheel turn or the pointer at `x, y` is passed over: it is
    /// on a page still coming in, which is a picture moving into place, not the controls the
    /// page declared. Not while something open over the page takes the pointer.
    fn blocked(&self, cx: &Cx<'_, ()>, x: f32, y: f32) -> bool {
        if !self.view.page_tx.running() || self.overlay() || self.view.dds.open().is_some() {
            return false;
        }
        let lk = Look::of(self.model.prefs.design);
        let (w, h) = cx.size();
        x >= lk.rail_w && y >= lk.title_h && x < w && y < h
    }

    /// Whether the page the switch lays declared `id` (no switch: no page held).
    fn on_page(&self, id: Option<Id>) -> bool {
        id.is_some_and(|id| self.view.page_ctls.iter().any(|c| c.id == id))
    }

    pub fn ctl(&self, id: Id) -> Option<&Ctl> {
        self.ctls.iter().rev().find(|c| c.id == id)
    }

    /// What the control `id` stood for when the last frame drew it (a row's candidate,
    /// session, op or expiry id).
    pub fn key_of(&self, id: Id) -> Option<Key> {
        self.ctl(id).and_then(|c| c.key.clone())
    }

    /// The place, among `now`, of what the control `id` showed when it was drawn.
    fn keyed(&self, id: Id, mut now: impl Iterator<Item = Key>) -> Option<usize> {
        let shown = self.key_of(id)?;
        now.position(|k| k == shown)
    }

    /// The control under a point: the last declared wins, and while something is open over the
    /// page only its own controls answer.
    fn hit(&self, x: f32, y: f32) -> Option<&Ctl> {
        let overlay = self.overlay();
        self.ctls.iter().rev().find(|c| {
            !c.disabled
                && !matches!(c.role, Role::Text | Role::Progress(_))
                && c.rect.contains(x, y)
                && (c.modal || !overlay)
        })
    }

    /// Keeps the focus scope in step with what is open over the page: opening the confirmation
    /// puts the keyboard on "Not now", and closing it gives the keyboard back to where it was.
    fn sync_scope(&mut self) {
        let want = self.overlay();
        let open = self.focus.scope() == Some(SCOPE);
        // The dialog shown (the palette draws over a dialog, so it goes first).
        let start = if self.view.palette.is_some() {
            None
        } else if self.model.flow.confirm.is_some() {
            Some(id("ConfirmNotNowButton"))
        } else if self.model.flow.elevation.showing().is_some() {
            Some(id("DialogPrimaryButton"))
        } else if self.model.flow.takeover.is_some() {
            Some(id("TakeoverNotNowButton"))
        } else if self.model.force_folder_open() {
            // M4 F2: the folder dialog starts in its field.
            Some(FORCE_PATH)
        } else if self.model.flow.force.is_some() || self.model.assist.dialog.is_some() {
            // M4 F1: "Not now" is where the keyboard starts, as in every dialog of Purge's.
            Some(id("DialogCloseButton"))
        } else {
            None
        };
        // One dialog directly after another: the keyboard starts over on the new one, never on
        // a control of the one before.
        if want && open && start != self.scope_start {
            self.focus.pop_scope();
        }
        let open = self.focus.scope() == Some(SCOPE);
        if want && !open {
            if start == Some(FORCE_PATH)
                && let Some(d) = &self.model.flow.force
            {
                // A folder dialog that opens starts with its text: empty, or the refused path.
                let _ = self.view.force_input.cancel();
                self.view.force_path.set_text(d.start_text());
                self.view.force_path.select_all();
            }
            match start {
                Some(on) => self.focus.push_scope_on(SCOPE, on),
                None => self.focus.push_scope(SCOPE),
            }
            self.scope_start = start;
        } else if !want && open {
            self.focus.pop_scope();
            self.scope_start = None;
        }
    }

    fn close_dropdowns(&mut self) -> bool {
        let mut any = false;
        for dd in DD_ALL {
            if let Some(d) = self.view.dds.get(dd) {
                any |= d.close();
            }
        }
        any
    }

    /// Lets go of every press in hand with no change where the pointer is: the button pressed,
    /// the strength slider's thumb (it follows `pressed`), the list's scroll thumb, the
    /// drop-downs, the palette (its rows, its scroll bar, its query box and the box's menu) and
    /// the search field (its drag and its menu). For a press the window lost, and a press passed
    /// over on a page coming in. True when anything was held.
    fn let_go(&mut self) -> bool {
        let mut ended = self.pressed.take().is_some();
        ended |= self.view.list.drag.take().is_some();
        for dd in DD_ALL {
            if let Some(d) = self.view.dds.get(dd) {
                ended |= d.cancel();
            }
        }
        if let Some(p) = &mut self.view.palette {
            ended |= p.cancel();
        }
        let dragging = self.view.search_input.is_dragging();
        ended |= self.view.search_input.cancel() || dragging;
        // M4 F2: the folder field of a forced removal.
        let dragging = self.view.force_input.is_dragging();
        ended |= self.view.force_input.cancel() || dragging;
        // The backdrop strength's number: its text field and a held step button.
        let dragging = self.view.strength_input.is_dragging();
        ended |= self.view.strength_input.cancel() || dragging;
        ended |= self.view.strength_num.cancel_press();
        ended |= self.view.assist.cancel();
        ended
    }

    /// Whether the force-remove dialog is the one shown (no other dialog over it).
    fn force_shown(&self) -> bool {
        let f = &self.model.flow;
        f.force.is_some()
            && f.confirm.is_none()
            && f.elevation.showing().is_none()
            && f.takeover.is_none()
    }

    /// Whether the folder field of a forced removal takes the pointer and the keys now.
    fn force_live(&self) -> bool {
        self.force_shown()
            && self.model.force_folder_open()
            && self.view.force_field.is_some()
            && self.view.palette.is_none()
    }

    /// Gives one event to the folder field's input, as [`Self::search_event`] does for the
    /// search field (AGENTS.md rule 2): every pointer event, the keys and text while it has the
    /// keyboard, and the losses that end its drag. True when the field took it.
    fn force_event(&mut self, cx: &mut Cx<'_, ()>, event: &Event) -> bool {
        let Some(area) = self.view.force_field else {
            return false;
        };
        if !self.force_live() {
            if self.view.force_input.cancel() {
                cx.request_redraw_all();
            }
            return false;
        }
        let focused = self.focus.is_focused(FORCE_PATH);
        let v = &mut self.view;
        let gfx = v.hit_gfx.get_or_insert_with(Gfx::new);
        let o = v
            .force_input
            .event(cx, &mut v.force_path, gfx, area, focused, event);
        if !o.taken() {
            return false;
        }
        match event {
            Event::PointerMove { x, y } => {
                let cursor = v.force_input.cursor_at(area, (*x, *y));
                cx.set_cursor(cursor.unwrap_or(Cursor::Default));
                self.pointer = (*x, *y);
            }
            Event::Press { x, y, .. } => {
                self.pointer = (*x, *y);
                self.close_dropdowns();
                self.focus.pointer_used();
                self.pressed = None;
            }
            Event::Key(_) => self.focus.key_used(),
            _ => {}
        }
        match o {
            FieldOutcome::Focus => {
                self.focus.focus(FORCE_PATH);
            }
            FieldOutcome::Edited => self.model.flow_force_edited(),
            _ => {}
        }
        cx.request_redraw_all();
        true
    }

    /// Whether the backdrop strength's number takes the pointer and the keys now: drawn usable
    /// on the Settings page, nothing open over it.
    fn strength_live(&self) -> bool {
        self.model.page == Page::Settings
            && self.view.strength_field.is_some()
            && !self.overlay()
            && self.view.palette.is_none()
            && self.view.dds.open().is_none()
    }

    /// What the number box's model answered: a new value applies at once, as the slider's does.
    fn strength_outcome(&mut self, cx: &mut Cx<'_, ()>, o: NumOutcome) {
        if let NumOutcome::Changed(v) = o {
            self.set_strength(cx, v.round().clamp(0.0, 100.0) as u8);
        }
        cx.request_redraw_all();
    }

    /// Commits typed text once the keyboard has left the number box, as the toolkit asks
    /// (`NumberField::commit` on blur).
    fn strength_blur(&mut self, cx: &mut Cx<'_, ()>) {
        if !self.focus.is_focused(screens::STRENGTH_VALUE) && !self.view.strength_num.is_committed()
        {
            let o = self.view.strength_num.commit();
            self.strength_outcome(cx, o);
        }
    }

    /// Gives one event to the backdrop strength's number box: its step buttons, its number keys
    /// (the arrows, Page Up and Down, Enter, Escape) and the wheel while it has the keyboard go
    /// to the `NumberField`; the rest of the text editing to its `FieldInput` (AGENTS.md rule
    /// 2), as [`Self::force_event`] does. True when it took the event.
    fn strength_event(&mut self, cx: &mut Cx<'_, ()>, event: &Event) -> bool {
        use mdshared_ui::controls::number::Hit;
        let Some((r, area)) = self.view.strength_field else {
            return false;
        };
        if !self.strength_live() {
            let held = self.view.strength_num.cancel_press();
            if self.view.strength_input.cancel() || held {
                cx.request_redraw_all();
            }
            return false;
        }
        let focused = self.focus.is_focused(screens::STRENGTH_VALUE);
        match event {
            Event::PointerMove { x, y } => {
                let hover = self.view.strength_num.hit(r, *x, *y);
                if hover != self.view.strength_hover {
                    self.view.strength_hover = hover;
                    self.view.page_dirty = true;
                    cx.request_redraw_all();
                }
            }
            Event::Press {
                x,
                y,
                button: Button::Left,
                ..
            } if self.view.strength_num.buttons_rect(r).contains(*x, *y) => {
                self.pointer = (*x, *y);
                self.close_dropdowns();
                self.focus.pointer_used();
                self.focus.focus(screens::STRENGTH_VALUE);
                self.pressed = None;
                let (_, o) = self.view.strength_num.press(r, *x, *y);
                self.strength_outcome(cx, o);
                return true;
            }
            Event::Release {
                button: Button::Left,
                ..
            } if self.view.strength_num.held() != Hit::Outside => {
                self.view.strength_num.release();
                cx.request_redraw_all();
                return true;
            }
            Event::Wheel { dy, .. }
                if focused && r.contains(self.pointer.0, self.pointer.1) && *dy != 0.0 =>
            {
                let o = self.view.strength_num.wheel(dy.signum());
                self.strength_outcome(cx, o);
                return true;
            }
            Event::Key(k) if focused => {
                let number_key = matches!(
                    k.name,
                    Some(
                        KeyName::Up
                            | KeyName::Down
                            | KeyName::PageUp
                            | KeyName::PageDown
                            | KeyName::Enter
                            | KeyName::Escape
                    )
                );
                if number_key && !self.view.strength_input.menu_open() {
                    let name = k.name.clone().unwrap_or(KeyName::Escape);
                    match self
                        .view
                        .strength_num
                        .key(&name, k.mods, None, false, k.repeat)
                    {
                        NumOutcome::Unused => {}
                        o => {
                            self.focus.key_used();
                            self.strength_outcome(cx, o);
                            return true;
                        }
                    }
                }
            }
            _ => {}
        }
        let v = &mut self.view;
        let gfx = v.hit_gfx.get_or_insert_with(Gfx::new);
        let o = v
            .strength_input
            .event(cx, v.strength_num.field_mut(), gfx, area, focused, event);
        if !o.taken() {
            return false;
        }
        match event {
            Event::PointerMove { x, y } => {
                let cursor = v.strength_input.cursor_at(area, (*x, *y));
                cx.set_cursor(cursor.unwrap_or(Cursor::Default));
                self.pointer = (*x, *y);
            }
            Event::Press { x, y, .. } => {
                self.pointer = (*x, *y);
                self.close_dropdowns();
                self.focus.pointer_used();
                self.pressed = None;
            }
            Event::Key(_) => self.focus.key_used(),
            _ => {}
        }
        if let FieldOutcome::Focus = o {
            self.focus.focus(screens::STRENGTH_VALUE);
        }
        cx.request_redraw_all();
        true
    }

    /// "Browse…" of the folder dialog: the Windows folder dialog, off the UI thread; its answer
    /// comes back through [`Self::take_picked_folder`].
    fn browse_folder(&mut self, cx: &mut Cx<'_, ()>) {
        let proxy = cx.proxy();
        let slot = self.picked_folder.clone();
        let started = platform::pick_folder_async(None, move |picked| {
            if let Ok(mut s) = slot.lock() {
                *s = Some(picked);
            }
            proxy.send(());
        });
        if !started {
            self.toast(cx, "A folder dialog is open already.");
        }
    }

    /// The folder the Windows dialog chose goes into the field, when the folder dialog is still
    /// open.
    fn take_picked_folder(&mut self) {
        let picked = self.picked_folder.lock().ok().and_then(|mut s| s.take());
        if let Some(Some(path)) = picked
            && self.model.force_folder_open()
        {
            let _ = self.view.force_input.cancel();
            self.view.force_path.set_text(&path.to_string_lossy());
            self.model.flow_force_edited();
            self.focus.focus(FORCE_PATH);
        }
    }

    /// The folder field's timers (its drag's edge scroll, its menu's delay), M4 F2.
    fn force_timer_fired(&mut self, cx: &mut Cx<'_, ()>, name: &str) {
        if !self.force_live() {
            let _ = self.view.force_input.cancel();
            return;
        }
        if let Some(area) = self.view.force_field {
            let v = &mut self.view;
            let gfx = v.hit_gfx.get_or_insert_with(Gfx::new);
            if v.force_input
                .timer_fired(cx, &mut v.force_path, gfx, area, name)
                .redraw()
            {
                cx.request_redraw_all();
            }
        }
    }

    /// "Force remove" of the open force-remove dialog, guarded as the confirmation's Uninstall:
    /// the button as last drawn must be enabled, and the box ticked and the delay passed now.
    fn force_confirm(&mut self, cx: &mut Cx<'_, ()>) {
        let primary = id("DialogPrimaryButton");
        if self.ctl(primary).is_none_or(|c| c.disabled) {
            return;
        }
        let text = self.view.force_path.text().to_string();
        if !self.model.flow_force_confirm(cx.now(), &text) && self.model.force_folder_open() {
            // A folder that failed the first check: the keyboard goes back to the field.
            self.focus.focus(FORCE_PATH);
        }
    }

    /// Whether the search field takes the pointer and the keys now: drawn on the Programs page,
    /// with nothing open over it.
    fn search_live(&self) -> bool {
        screens::search_live(&self.model, &self.view)
    }

    /// Ends the search field's drag and closes its menu when it is no longer live: a page or
    /// an overlay changed with no input event of its own (an accessibility action, the link's
    /// answer), which `search_event` would only see at the next event (review S2).
    fn search_settle(&mut self, cx: &mut Cx<'_, ()>) {
        if !self.search_live() && self.view.search_input.cancel() {
            self.view.page_dirty = true;
            cx.request_redraw_all();
        }
    }

    /// Gives one event to the search field's input (`textfield::FieldInput`): every pointer
    /// event, the keys and text while it has the keyboard, and the losses that end its drag.
    /// True when the field took it, so it goes nowhere else.
    fn search_event(&mut self, cx: &mut Cx<'_, ()>, event: &Event) -> bool {
        let Some(area) = self.view.search_field else {
            return false;
        };
        if !self.search_live() {
            // Covered or gone: its drag ends and its menu closes.
            if self.view.search_input.cancel() {
                cx.request_redraw_all();
            }
            return false;
        }
        let focused = self.focus.is_focused(SEARCH);
        let v = &mut self.view;
        let gfx = v.hit_gfx.get_or_insert_with(Gfx::new);
        let o = v
            .search_input
            .event(cx, &mut v.search, gfx, area, focused, event);
        if !o.taken() {
            return false;
        }
        if o.redraw() {
            v.page_dirty = true;
        }
        match event {
            Event::PointerMove { x, y } => {
                let cursor = v.search_input.cursor_at(area, (*x, *y));
                cx.set_cursor(cursor.unwrap_or(Cursor::Default));
                self.pointer = (*x, *y);
            }
            Event::Press { x, y, .. } => {
                self.pointer = (*x, *y);
                self.close_dropdowns();
                self.focus.pointer_used();
                self.pressed = None;
            }
            Event::Key(_) => self.focus.key_used(),
            _ => {}
        }
        match o {
            FieldOutcome::Focus => {
                self.focus.focus(SEARCH);
            }
            FieldOutcome::Edited => {
                let q = self.view.search.text().to_string();
                self.model.programs.set_query(&q);
                self.view.list.jump_top();
            }
            _ => {}
        }
        true
    }

    // ---- what a control does -----------------------------------------------------------------

    pub fn go(&mut self, page: Page) {
        if self.model.page != page {
            self.model.page = page;
            self.close_dropdowns();
            // Nothing held on the page left goes on over the next one: the list's scroll
            // thumb held through Ctrl+2, the search field's drag or its menu (review S2).
            self.let_go();
            self.view.page_scroll = scroll::SmoothScroll::new();
            // UI-PAGES2: History's and Quarantine's lists scroll with it too.
            self.view.left_scroll = scroll::SmoothScroll::new();
            self.view.assist.edit(screens::assist::KEY).field.clear();
            self.model.assist.scroll_to_settings = false;
        }
    }

    fn ask_uninstall(&mut self, cx: &mut Cx<'_, ()>) {
        if let Err(said) = self.model.ask_uninstall() {
            self.toast(cx, &said);
        }
    }

    /// "Force remove…" (M4 F1) and "Force remove a folder…" (M4 F2): their dialogs.
    fn ask_force(&mut self, cx: &mut Cx<'_, ()>, folder: bool) {
        let asked = if folder {
            self.model.ask_force_folder()
        } else {
            self.model.ask_force_remove()
        };
        if let Err(said) = asked
            && !said.is_empty()
        {
            self.toast(cx, &said);
        }
    }

    /// A click, or Enter or Space, on the control `id`.
    pub fn activate(&mut self, cx: &mut Cx<'_, ()>, id: Id) {
        if self.assist_action(cx, id) {
            return;
        }
        let n = id.1 as usize;
        if let Some((page, _)) = NAV.iter().find(|(_, name)| *name == id.0) {
            self.go(*page);
            cx.request_redraw_all();
            return;
        }
        match id.0 {
            "Minimize" => cx.minimize(),
            "Maximize" => cx.toggle_maximize(),
            "Close" => self.close(cx),

            // Programs.
            "TabApps" | "TabComponents" | "TabUnnamed" | "TabRecent" => {
                let tab = Tab::ALL[screens_tab_index(id.0)];
                self.model.programs.set_tab(tab);
                self.view.list.jump_top();
            }
            "SortName" | "SortSize" | "SortJunk" | "SortDate" => {
                let key = match id.0 {
                    "SortName" => SortKey::Name,
                    "SortSize" => SortKey::Size,
                    "SortJunk" => SortKey::Junk,
                    _ => SortKey::Date,
                };
                self.model.programs.sort_by(key);
                self.sort_changed();
            }
            "FilterButton" => {
                let on = !self.model.programs.only_junk;
                self.model.programs.set_filter(Filter::Leftovers, on);
                self.view.list.jump_top();
            }
            "UninstallButton" | "DUninstallButton" => self.ask_uninstall(cx),
            // M4 F1, F2: the force-remove dialogs.
            "DForceRemoveButton" => self.ask_force(cx, false),
            "ForceFolderButton" => self.ask_force(cx, true),
            "ForceUnderstandBox" if self.force_shown() => self.model.flow_force_toggle(),
            "ForceBrowseButton" if self.force_live() => self.browse_folder(cx),
            "DialogPrimaryButton" if self.force_shown() => self.force_confirm(cx),
            "DialogCloseButton" if self.force_shown() => self.model.flow_force_close(),
            // The page's other commands (folder, web search, refresh, the other filters) are in
            // the command palette, which the "..." button opens.
            "Commands" => self.open_palette(),
            "DLocationText" => self.model.programs.command(ProgramCommand::OpenFolder),
            "NoticeDismiss" => {
                self.model.programs.page.dismiss_notice();
                self.model.programs.sync();
            }
            // By the program the row showed (`Ctl::key`): Dismiss cannot be undone.
            "RemovedCheck" | "RemovedDismiss" => {
                let shown = match self.key_of(id) {
                    Some(Key::Program(p)) => Some(p),
                    _ => None,
                };
                let pr = &mut self.model.programs;
                let rows = pr.view.removed.as_ref().map(|g| g.rows.as_slice());
                let row = rows
                    .and_then(|rows| rows.iter().find(|r| Some(&r.program_id) == shown.as_ref()));
                if let Some(program_id) = row.map(|r| r.program_id.clone()) {
                    let r = if id.0 == "RemovedCheck" {
                        pr.page.check_removed(&program_id)
                    } else {
                        pr.page.dismiss_removed(&program_id)
                    };
                    pr.take(r);
                }
            }
            "Commands.Expander" => self.view.commands_open = !self.view.commands_open,

            // The confirmation and the first-elevation explanation (UI-FLOW).
            // The Uninstall waits a moment after the dialog appears (`screens::ARM_DELAY`), for
            // the keyboard and the reader too: a click or key meant for what was there lands
            // nowhere.
            // The delay is the clock's since the dialog was first drawn (`flow::Opened`), never
            // the last frame's control: a confirmation not drawn yet, or one that replaced the one
            // drawn, cannot be confirmed (review N5).
            "ConfirmUninstallButton"
                if self.ctl(id).is_none_or(|c| c.disabled)
                    || !self
                        .model
                        .flow
                        .confirm
                        .as_ref()
                        .is_some_and(|c| c.opened.armed(cx.now())) => {}
            "ConfirmUninstallButton" | "ConfirmCheckAgainButton" | "ConfirmNotNowButton" => {
                self.close_dropdowns();
                if let Some(button) = screens::confirm_button(id.0) {
                    self.model.flow_confirm(button);
                }
            }
            "QuietSwitch" => self.model.flow_quiet(),
            "DialogPrimaryButton" => self.model.flow_elevation(true),
            "DialogCloseButton" => self.model.flow_elevation(false),
            // "End it" waits ARM_DELAY too, with the same guard as the Uninstall.
            "TakeoverEndButton"
                if self.ctl(id).is_none_or(|c| c.disabled)
                    || !self
                        .model
                        .flow
                        .takeover
                        .as_ref()
                        .is_some_and(|t| t.opened.armed(cx.now())) => {}
            "TakeoverEndButton" | "TakeoverNotNowButton" => {
                self.model.flow_takeover(id.0 == "TakeoverEndButton");
            }

            // The Uninstall page.
            "NextButton" => self.model.flow_next(),
            "SkipButton" => self.model.flow_skip(),
            "RecheckButton" => self.model.flow_recheck(),
            // M4-EXT-UI: the Programs page's one-time bar about recording.
            "BarButton" if self.records_bar_shown() => {
                if let Some(bar) = self.model.records.page.programs_bar()
                    && let Some(action) = bar.action
                {
                    let r = self.model.records.page.programs_bar_action(action);
                    self.model.records.take(r);
                    // The card shows the run's progress.
                    self.go(Page::Settings);
                }
                self.records_bar_answered();
            }
            "BarClose" if self.records_bar_shown() => {
                self.model.records.page.close_programs_bar();
                self.records_bar_answered();
            }
            // The bars and groups act on what they showed (`Ctl::key`), never on a place.
            "BarButton" => {
                if let Some(shown @ Key::BarButton { action, .. }) = self.key_of(id) {
                    let bars = self.model.flow_bars();
                    if let Some(k) = bars.iter().position(|b| shown.on_bar(&b.title, &b.message)) {
                        if action == purge_ui_model::pipeline::page::BarAction::RestartNormally {
                            // UI-LEVEL: the engine refused the run because Purge is elevated.
                            if bars[k].buttons.iter().any(|b| b.action == action) {
                                self.restart_normally(cx);
                            }
                        } else {
                            self.model.flow_bar(k, action);
                        }
                    }
                }
            }
            // UI-LEVEL: the Programs page's level bar.
            "LevelRestartButton"
                if self
                    .model
                    .level
                    .is_some_and(purge_ui_model::level::LevelBar::can_restart) =>
            {
                self.restart_normally(cx)
            }
            "LevelDismissButton" => self.model.level = None,
            "BarClose" => {
                let bars = self.model.flow_bars();
                if let Some(k) = self.keyed(id, bars.iter().map(|b| Key::bar(&b.title, &b.message)))
                {
                    self.model.flow_close_bar(k);
                }
            }
            "GoPrograms" => self.go(Page::Programs),

            // Leftovers.
            "LBarButton" | "LBarClose" => {
                let bars = self.model.flow_leftovers_bars();
                if let Some(k) = self.keyed(id, bars.iter().map(|b| Key::bar(&b.title, &b.message)))
                {
                    if id.0 == "LBarButton" {
                        self.model.flow_lbar(k);
                    } else {
                        self.model.flow_close_lbar(k);
                    }
                }
            }
            "Group" | "GroupTick" => {
                let shown = self.key_of(id);
                let l = &mut self.model.flow.leftovers;
                // Only over the list the frame drew: a re-scan (or anything else that built the
                // list again) since then leaves the click acting on nothing (review N7).
                let group = match shown {
                    Some(Key::Group { name, list }) if list == l.list_version() => {
                        l.group_named(&name)
                    }
                    _ => None,
                };
                match group {
                    Some(g) if id.0 == "Group" => l.toggle_expanded(g),
                    Some(g) => l.toggle_group(g),
                    None => {}
                }
            }
            // The rows act on what they showed (`Ctl::key`), never on a place in the list.
            // A click, Space or Enter on a leftover row ticks or unticks it and keeps the other
            // ticks (the user's choice, 2026-12-02, as on the Programs list); a row that cannot be
            // ticked only comes into the detail pane. The arrows only move (`key`).
            "Item" => {
                if let Some(Key::Candidate(c)) = self.key_of(id) {
                    let r = self.model.flow.leftovers.click_row(c);
                    self.model.flow.ltake(r);
                }
            }
            // M4 F6: "Always keep this" in the detail pane.
            "KeepAlwaysButton" => self.keep_always(cx),
            // M4 F4: a report-only row's "Open Settings".
            "DHintSettingsLink" => {
                if let Some(uri) = self.model.flow.leftovers.detail().and_then(|d| d.hint_uri) {
                    self.open_windows_page(cx, uri);
                }
            }
            // M4 F6: the Settings card "Always keep".
            "KeepRuleRemove" if n > 0 => self.remove_keep_rule(cx, n - 1),
            "ItemTick" => {
                if let Some(Key::Candidate(c)) = self.key_of(id) {
                    let l = &mut self.model.flow.leftovers;
                    if let Some(on) = l.item(&c).map(|i| i.checked) {
                        l.set_checked(&c, !on);
                        let r = l.select(c);
                        self.model.flow.ltake(r);
                    }
                }
            }
            "ExpandButton" => self.model.flow.leftovers.expand_all(),
            "WeakButton" => self.model.flow.leftovers.toggle_weak(),
            "DeleteAfterBox" => {
                let l = &mut self.model.flow.leftovers;
                let on = !l.footer().delete_after;
                l.set_delete_after(on);
            }
            "MoveButton" if !self.model.assist.refreshing => {
                let r = self.model.flow.leftovers.click_move();
                self.view.left_scroll = scroll::SmoothScroll::new();
                self.view.page_scroll = scroll::SmoothScroll::new();
                self.model.flow.ltake(r);
            }
            "CloseLockersButton" | "RebootLockersButton" => {
                let calls = self
                    .model
                    .flow
                    .leftovers
                    .choose_lockers(id.0 == "CloseLockersButton");
                self.model.flow.ltake(calls);
            }
            "UndoAllButton" => {
                let r = self.model.flow.leftovers.click_undo_all();
                self.model.flow.ltake(r);
            }
            "RetryHeldButton" => {
                let r = self.model.flow.leftovers.retry_held();
                self.model.flow.ltake(r);
            }
            "DoneButton" => {
                let to = self.model.flow_done_page();
                self.go(to);
            }
            "OpenHistory" => self.go(Page::History),
            "OpenVault" => self.go(Page::Quarantine),

            // History and Quarantine (UI-PAGES2).
            name if self.pages_activate(cx, name, n) => {}

            // Settings.
            "ConfirmEach" => {
                // The confirmation cannot be switched off: the switch says so and stays on.
                self.toast(
                    cx,
                    "Purge always asks before an uninstall. This cannot be turned off.",
                );
            }
            "SendNothing" => self.toast(
                cx,
                "Purge sends nothing and has nothing to send: there is no switch.",
            ),
            "OpenQuarantine" => self.go(Page::Quarantine),
            // The segmented rows of Theme and Look: option n (from 1) of the choice's list.
            THEME_CHOICE if n > 0 => self.set_theme(cx, ThemeChoice::at(n - 1)),
            LOOK_CHOICE if n > 0 => self.set_design(cx, Design::at(n - 1)),
            // M4-SETTINGS: the switches.
            "PrefQuietSwitch" => {
                let p = Prefs {
                    prefer_quiet: !self.model.prefs.prefer_quiet,
                    ..self.model.prefs
                };
                self.set_prefs(cx, p);
            }
            "PrefWeakSwitch" => {
                let p = Prefs {
                    show_weak: !self.model.prefs.show_weak,
                    ..self.model.prefs
                };
                self.set_prefs(cx, p);
            }
            // M5-UI.
            "PrefWatchSwitch" => {
                let p = Prefs {
                    watch: !self.model.prefs.watch,
                    ..self.model.prefs
                };
                self.set_prefs(cx, p);
            }
            "PrefOtherProfilesSwitch" => {
                let p = Prefs {
                    other_profiles: !self.model.prefs.other_profiles,
                    ..self.model.prefs
                };
                self.set_prefs(cx, p);
            }
            // M4-EXT-UI: the records card.
            "RecordNowButton" => {
                let r = self.model.records.page.record_now();
                self.model.records.take(r);
                self.records_bar_answered();
            }
            "RecordCancelButton" => {
                let r = self.model.records.page.cancel();
                self.model.records.take(r);
            }
            "RecordBarClose" => self.model.records.page.close_notice(),
            "ThirdPartyNoticesLink" => self.open_notices(cx),
            "ColourSwatch" => self.set_preset(cx, Preset::at(n.saturating_sub(1))),
            "PreviewTransition" => self.view.preview_b = !self.view.preview_b,
            "MarkersExpander" => {
                self.model.settings.markers_open = !self.model.settings.markers_open
            }
            "PaletteButton" | "CommandField" => self.open_palette(),
            _ => {}
        }
        cx.request_redraw_all();
    }

    fn dropdown_changed(&mut self, cx: &mut Cx<'_, ()>, dd: Id, i: usize) {
        match dd {
            DD_SORT => {
                let key = SortKey::ALL[i.min(SortKey::ALL.len() - 1)];
                if self.model.programs.sort != key {
                    self.model.programs.sort_menu(key);
                    self.sort_changed();
                }
            }
            DD_TRANSITION => self.set_transition(cx, Transition::at(i)),
            DD_PRESET => self.set_preset(cx, Preset::at(i)),
            DD_BACKDROP => self.set_backdrop(cx, Backdrop::at(i)),
            // UI-FULLFROST.
            DD_COVERS => self.set_covers(cx, crate::look::Covers::at(i)),
            DD_RESTORE => self.model.flow_restore_point(i.min(2)),
            // M4-SETTINGS.
            DD_PREF_RESTORE => {
                let p = Prefs {
                    restore_point: crate::prefs::restore_at(i),
                    ..self.model.prefs
                };
                self.set_prefs(cx, p);
            }
            DD_AFTER => {
                let p = Prefs {
                    after_uninstall: crate::prefs::after_at(i),
                    ..self.model.prefs
                };
                self.set_prefs(cx, p);
            }
            _ => {}
        }
        cx.request_redraw_all();
    }

    // ---- the command palette ------------------------------------------------------------------

    pub fn open_palette(&mut self) {
        self.close_dropdowns();
        let mut p = CommandPalette::new();
        // AGENTS rule 4: the query box's edit menu speaks the app's words.
        p.set_edit_labels(EDIT_LABELS);
        p.set_placeholder("Type a command or a page");
        p.set_groups(vec![
            (0, "Go to".to_string()),
            (1, "Do".to_string()),
            (2, "Look".to_string()),
        ]);
        let mut entries: Vec<Entry> = Page::ALL
            .iter()
            .enumerate()
            .map(|(i, page)| {
                Entry::new(i as u32, page.title())
                    .group(0)
                    .hint(format!("Ctrl+{}", i + 1))
            })
            .collect();
        let n = self.model.programs.sel.len();
        entries.push(
            Entry::new(20, format!("Uninstall the {n} selected\u{2026}"))
                .group(1)
                .hint("Del")
                .enabled(n > 0),
        );
        entries.push(Entry::new(21, "Search programs").group(1).hint("Ctrl+F"));
        let c = &self.model.programs.view.commands;
        entries.push(
            Entry::new(26, "Open install folder")
                .group(1)
                .enabled(c.open_folder_enabled),
        );
        entries.push(
            Entry::new(27, "Search the web")
                .group(1)
                .enabled(c.web_enabled),
        );
        entries.push(Entry::new(28, "Refresh list").group(1));
        let f = self.model.programs.view.filters;
        let mark = |on: bool| if on { " (on)" } else { "" };
        for (no, text, on) in [
            (29, program_strings::FILTER_PER_USER, f.only_per_user),
            (30, program_strings::FILTER_32, f.only_32),
        ] {
            entries.push(Entry::new(no, format!("Filter: {text}{}", mark(on))).group(1));
        }
        entries.push(
            Entry::new(22, "Review leftovers")
                .group(1)
                .enabled(self.model.flow.leftovers.phase() == LeftoversPhase::Review),
        );
        entries.push(Entry::new(23, "Theme: light").group(1));
        entries.push(Entry::new(24, "Theme: dark").group(1));
        entries.push(Entry::new(25, "Theme: use system setting").group(1));
        for (i, d) in Design::ALL.iter().enumerate() {
            entries.push(Entry::new(10 + i as u32, format!("Look: {}", d.title())).group(2));
        }
        p.set_entries(entries);
        // The toolkit writes "Enter to choose  Esc to close" at the right of the footer itself.
        // It has room for about thirty characters before it is cut short.
        p.set_footer(Some("Uninstalling always asks first".to_string()));
        p.open("");
        self.view.palette = Some(p);
    }

    fn run_command(&mut self, cx: &mut Cx<'_, ()>, command: u32) {
        self.view.palette = None;
        match command {
            // Like Ctrl+1..6: focus goes with the page, so no ring stays on the page just left.
            0..=5 => {
                let page = Page::ALL[command as usize];
                self.go(page);
                // The palette's scope is closed first, or closing it later would put the
                // keyboard back where it was before the palette opened.
                self.sync_scope();
                self.focus.focus(nav_id(page));
            }
            10..=13 => self.set_design(cx, Design::at(command as usize - 10)),
            20 => {
                self.go(Page::Programs);
                self.ask_uninstall(cx);
            }
            21 => {
                self.go(Page::Programs);
                self.sync_scope();
                self.focus.focus(SEARCH);
                self.view.search.select_all();
            }
            // In the flow the review is part of the pipeline page while its run is still shown.
            22 if Look::of(self.model.prefs.design).flow
                && self.model.flow.page.target().is_some() =>
            {
                self.go(Page::Pipeline)
            }
            22 => self.go(Page::Leftovers),
            26..=28 => {
                self.go(Page::Programs);
                let command = [
                    ProgramCommand::OpenFolder,
                    ProgramCommand::Web,
                    ProgramCommand::Refresh,
                ][command as usize - 26];
                self.model.programs.command(command);
            }
            29 | 30 => {
                self.go(Page::Programs);
                let f = self.model.programs.view.filters;
                let (filter, on) = if command == 29 {
                    (Filter::PerUser, !f.only_per_user)
                } else {
                    (Filter::Bits32, !f.only_32)
                };
                self.model.programs.set_filter(filter, on);
                self.view.list.jump_top();
            }
            23..=25 => {
                let theme = [ThemeChoice::Light, ThemeChoice::Dark, ThemeChoice::System]
                    [command as usize - 23];
                self.set_theme(cx, theme);
            }
            _ => {}
        }
        cx.request_redraw_all();
    }

    fn palette_outcome(&mut self, cx: &mut Cx<'_, ()>, o: PaletteOutcome) {
        match o {
            PaletteOutcome::Chosen(c) => self.run_command(cx, c),
            PaletteOutcome::Closed => {
                self.view.palette = None;
                cx.request_redraw_all();
            }
            PaletteOutcome::None | PaletteOutcome::Unused => {}
            _ => cx.request_redraw_all(),
        }
    }

    // ---- the pointer -------------------------------------------------------------------------

    fn pointer_move(&mut self, cx: &mut Cx<'_, ()>, x: f32, y: f32) {
        self.pointer = (x, y);
        // UI-FULLFROST: the strength slider's thumb in hand follows the pointer.
        if self.slider_drag(cx, x, y) {
            return;
        }
        if let Some(p) = &mut self.view.palette {
            let gfx = self.view.hit_gfx.get_or_insert_with(Gfx::new);
            if p.pointer_motion((x, y), cx.now(), gfx) {
                cx.request_redraw_all();
            }
            cx.set_cursor(p.cursor_at((x, y)).unwrap_or(Cursor::Default));
            return;
        }
        if let Some(grip) = self.view.list.drag {
            if let Some((track, thumb)) = self.view.list.bar {
                let l = &mut self.view.list;
                let to = scroll::offset_for_thumb(track, thumb.h, y - grip, l.content(), l.area.h);
                l.scroll.jump_to(to, l.content(), l.area.h);
                cx.request_redraw_all();
            }
            return;
        }
        if let Some(open) = self.view.dds.open()
            && let Some(d) = self.view.dds.get(open)
            && d.pointer(x, y)
        {
            cx.request_redraw_all();
        }
        if self.blocked(cx, x, y) {
            // Over a page still coming in: nothing there is hot until it is in place (the
            // frame that ends the switch looks again). What the rail had hot no longer is.
            if self.hover.is_some() && !self.on_page(self.hover) {
                self.hover = None;
                cx.request_redraw_all();
            }
            cx.set_cursor(Cursor::Default);
            return;
        }
        let hit = self.hit(x, y).map(|c| (c.id, c.role.clone()));
        let hover = hit.as_ref().map(|h| h.0).or_else(|| {
            // The watch count has a hover hint but no pointer action.
            let status = id("TraceStatusText");
            (!self.overlay() && self.ctl(status).is_some_and(|c| c.rect.contains(x, y)))
                .then_some(status)
        });
        let over_list = hover == Some(LIST);
        let row = if over_list {
            self.view.list.row_at(x, y)
        } else {
            None
        };
        let bar = over_list
            && self
                .view
                .list
                .bar
                .is_some_and(|(track, _)| x >= track.x - 4.0);
        if hover != self.hover || row != self.view.list.hot || bar != self.view.list.bar_hot {
            if row != self.view.list.hot
                || bar != self.view.list.bar_hot
                || self.on_page(hover)
                || self.on_page(self.hover)
            {
                self.view.page_dirty = true;
            }
            self.hover = hover;
            self.view.list.hot = if bar { None } else { row };
            self.view.list.bar_hot = bar;
            cx.request_redraw_all();
        }
        cx.set_cursor(match hit {
            Some((_, Role::Edit(_))) => Cursor::Text,
            Some((_, Role::Link)) => Cursor::Hand,
            _ => Cursor::Default,
        });
    }

    fn press(&mut self, cx: &mut Cx<'_, ()>, x: f32, y: f32, clicks: u32) {
        self.pointer = (x, y);
        self.focus.pointer_used();
        cx.request_redraw_all();
        if let Some(p) = &mut self.view.palette {
            let gfx = self.view.hit_gfx.get_or_insert_with(Gfx::new);
            let o = p.pointer_press((x, y), cx.mods(), clicks.min(3) as u8, cx.now(), gfx);
            return self.palette_outcome(cx, o);
        }
        // An open menu takes the press: on a row it is remembered, elsewhere the menu closes.
        if let Some(open) = self.view.dds.open() {
            let field = self.ctl(open).map(|c| c.rect).unwrap_or_default();
            if let Some(d) = self.view.dds.get(open) {
                d.press(field, x, y);
            }
            self.pressed = Some(open);
            return;
        }
        let Some(c) = self.hit(x, y).cloned() else {
            // The title row: drag the window, or maximize it on a double click.
            if y < Look::of(self.model.prefs.design).title_h && !self.overlay() {
                if clicks == 2 {
                    cx.title_double_click();
                } else {
                    cx.drag_window();
                }
            }
            return;
        };
        if c.focusable {
            self.focus.focus(c.id);
        }
        self.pressed = Some(c.id);
        match c.role {
            Role::List if c.id == LIST => self.press_list(cx, x, y),
            Role::Combo { .. } => {
                if let Some(d) = self.view.dds.get(c.id) {
                    d.press(c.rect, x, y);
                }
            }
            // UI-FULLFROST.
            Role::Slider(_) => {
                self.slider_drag(cx, x, y);
            }
            // The search field's own presses are its input's (`search_event`), before this.
            _ => {}
        }
    }

    fn press_list(&mut self, cx: &mut Cx<'_, ()>, x: f32, y: f32) {
        let l = &mut self.view.list;
        if let Some((track, thumb)) = l.bar
            && x >= track.x - 4.0
        {
            if thumb.contains(x, y) || (y >= thumb.y && y <= thumb.bottom()) {
                l.drag = Some(y - thumb.y);
            } else {
                // A press on the track goes a page towards it.
                let page = l.area.h - l.row_h;
                let by = if y < thumb.y { -page } else { page };
                l.scroll.scroll_by(by, l.content(), l.area.h);
            }
            return;
        }
        let mods = self.fake_mods.unwrap_or(cx.mods());
        match l.row_at(x, y) {
            Some(row) => {
                // A click adds its row to the selection or takes it out, and the rows picked
                // before stay picked (the user's choice, 2026-12-02: several programs are picked
                // by clicking them one after another, no Ctrl needed). It is Ctrl+click, the
                // check box's own meaning, anywhere on the row; Shift+click adds the run from
                // the last click without dropping the rest. A press on empty space still clears.
                let mods = Mods { ctrl: true, ..mods };
                self.model.programs.click(row, mods);
            }
            None if !mods.ctrl && !mods.shift => self.model.programs.sel.clear(),
            None => {}
        }
    }

    fn release(&mut self, cx: &mut Cx<'_, ()>, x: f32, y: f32) {
        self.pointer = (x, y);
        cx.request_redraw_all();
        if let Some(p) = &mut self.view.palette {
            let gfx = self.view.hit_gfx.get_or_insert_with(Gfx::new);
            let o = p.pointer_release((x, y), cx.now(), gfx);
            return self.palette_outcome(cx, o);
        }
        self.view.list.drag = None;
        let Some(pressed) = self.pressed.take() else {
            return;
        };
        if DD_ALL.contains(&pressed) {
            let field = self.ctl(pressed).map(|c| c.rect).unwrap_or_default();
            if let Some(d) = self.view.dds.get(pressed)
                && let DdOutcome::Changed(i) = d.release(field, x, y)
            {
                self.dropdown_changed(cx, pressed, i);
            }
            return;
        }
        let over = self.hit(x, y).map(|c| (c.id, c.role.clone()));
        if let Some((over, role)) = over
            && over == pressed
            && matches!(
                role,
                Role::Button
                    | Role::Link
                    | Role::Check(_)
                    | Role::Switch(_)
                    | Role::Tab(_)
                    | Role::Expander(_)
                    | Role::Item(_)
                    | Role::Segment { .. }
            )
        {
            self.activate(cx, over);
        }
    }

    fn wheel(&mut self, cx: &mut Cx<'_, ()>, dy: f32) {
        let (x, y) = self.pointer;
        self.focus.pointer_used();
        if let Some(p) = &mut self.view.palette {
            if p.wheel(-dy) {
                cx.request_redraw_all();
            }
            return;
        }
        if let Some(open) = self.view.dds.open() {
            if let Some(d) = self.view.dds.get(open)
                && d.wheel(x, y, -dy)
            {
                cx.request_redraw_all();
            }
            return;
        }
        if self.assist_wheel(dy) {
            cx.request_redraw_all();
            return;
        }
        if self.overlay() {
            // The confirmation's body scrolls when it is taller than the window.
            let v = &mut self.view;
            if self.model.flow.confirm.is_some()
                && v.confirm_area.contains(x, y)
                && v.confirm_scroll
                    .scroll_by(-dy, v.confirm_content, v.confirm_area.h)
            {
                cx.request_redraw_all();
            }
            return;
        }
        let v = &mut self.view;
        let moved = if self.model.page == Page::Programs && v.list.area.contains(x, y) {
            let moved = v.list.wheel(dy);
            v.list.hot = None;
            moved
        } else if v.left_area.contains(x, y) {
            v.left_scroll.scroll_by(-dy, v.left_content, v.left_area.h)
        } else if v.page_area.contains(x, y) {
            v.page_scroll.scroll_by(-dy, v.page_content, v.page_area.h)
        } else {
            false
        };
        if moved {
            cx.request_redraw_all();
        }
    }

    // ---- the keyboard ------------------------------------------------------------------------

    fn key(&mut self, cx: &mut Cx<'_, ()>, k: KeyPress) {
        let Some(name) = k.name.clone() else {
            return;
        };
        let mods = k.mods;
        let plain = !mods.ctrl && !mods.alt && !mods.shift;
        cx.request_redraw_all();

        if let Some(p) = &mut self.view.palette {
            let gfx = self.view.hit_gfx.get_or_insert_with(Gfx::new);
            let o = p.key_with_menu(&name, mods, k.text.as_deref(), gfx);
            return self.palette_outcome(cx, o);
        }
        self.focus.key_used();
        if self.assist_modal_key(&name) {
            return;
        }

        // An open menu, or the drop-down the keyboard is on, takes its keys first.
        let dd = self
            .view
            .dds
            .open()
            .or(self.focus.focused().filter(|f| DD_ALL.contains(f)));
        if let Some(dd) = dd {
            let field = self.ctl(dd).map(|c| c.rect).unwrap_or_default();
            if let Some(d) = self.view.dds.get(dd) {
                let was_open = d.is_open();
                match d.key(field, &name, mods) {
                    DdOutcome::Changed(i) => return self.dropdown_changed(cx, dd, i),
                    DdOutcome::Unused if was_open && name == KeyName::Tab => {
                        d.close();
                    }
                    DdOutcome::Unused => {}
                    _ => return,
                }
            }
        }

        match name {
            KeyName::Escape => {
                if self.model.flow.confirm.is_some() {
                    self.close_dropdowns();
                    self.model
                        .flow_confirm(purge_ui_model::pipeline::page::ConfirmButton::NotNow);
                } else if self.model.flow.elevation.showing().is_some() {
                    self.model.flow_elevation(false);
                } else if self.model.flow.takeover.is_some() {
                    self.model.flow_takeover(false);
                } else if self.model.flow.force.is_some() {
                    // M4: "Not now"; the keyboard goes back to where it was.
                    self.model.flow_force_close();
                } else if self.model.assist.dialog.is_some() {
                    self.assist_close_dialog(cx, false);
                } else if self.focus.is_focused(SEARCH) {
                    if self.view.search.is_empty() {
                        self.focus.focus(LIST);
                    } else {
                        self.view.search.clear();
                        self.model.programs.set_query("");
                    }
                } else if self.model.page == Page::Programs && !self.model.programs.sel.is_empty() {
                    self.model.programs.sel.clear();
                } else if self.model.page == Page::Quarantine
                    && self.model.quarantine.flyout.take().is_some()
                {
                    // UI-PAGES2: Esc closes the "Delete now" choice, as it closed the flyout.
                    self.focus.focus(id("VDeleteNow"));
                }
                return;
            }
            KeyName::Tab if !mods.ctrl && !mods.alt => {
                self.focus.tab(mods.shift);
                return;
            }
            _ => {}
        }
        if !self.overlay() && mods.ctrl && !mods.alt && !mods.shift {
            match name {
                KeyName::Char('f') => {
                    self.go(Page::Programs);
                    self.focus.focus(SEARCH);
                    self.view.search.select_all();
                    return;
                }
                KeyName::Char('k') => return self.open_palette(),
                KeyName::Char(c @ '1'..='6') => {
                    let page = Page::ALL[c as usize - '1' as usize];
                    self.go(page);
                    self.focus.focus(nav_id(page));
                    return;
                }
                _ => {}
            }
        }

        let Some(fid) = self.focus.focused() else {
            // Nothing has the keyboard yet: the arrows go to the list on the Programs page.
            if self.model.page == Page::Programs
                && !self.overlay()
                && matches!(name, KeyName::Down | KeyName::Up)
            {
                self.focus.focus(LIST);
                self.list_key(cx, &name, mods, None);
            }
            return;
        };
        let Some(c) = self.ctl(fid).cloned() else {
            return;
        };
        let press = plain && matches!(name, KeyName::Enter | KeyName::Space);
        match c.role {
            // The folder field of a forced removal: Enter is the dialog's "Force remove".
            Role::Edit(_) if c.id == FORCE_PATH => {
                if plain && name == KeyName::Enter {
                    self.force_confirm(cx);
                }
            }
            // The editing keys were the field's input's (`search_event`); these are the rest.
            Role::Edit(_) if matches!(name, KeyName::Down | KeyName::Enter) => {
                // Down the list from the search field.
                self.focus.focus(LIST);
                if self.model.programs.sel.cursor().is_none()
                    && !self.model.programs.rows.is_empty()
                {
                    self.model.programs.sel.select_only(0);
                }
            }
            Role::Edit(_) => {}
            Role::List => self.list_key(cx, &name, mods, k.text.as_deref()),
            Role::Tab(_) if screens::programs_tab(c.id).is_some() => {
                let at = screens::programs_tab(c.id).map(Tab::index);
                if let Some(to) = segments::selector_key(at, Tab::ALL.len(), &name) {
                    let tab = Tab::ALL[to];
                    self.focus.focus(screens::programs_tab_id(tab));
                    self.model.programs.set_tab(tab);
                    self.view.list.jump_top();
                } else if press {
                    self.activate(cx, c.id);
                }
            }
            Role::Tab(_) => {
                // The rail: the arrows move along it, Enter or Space opens the page.
                let at = NAV.iter().position(|(_, n)| *n == c.id.0);
                match (at, &name) {
                    (Some(i), KeyName::Down) if i + 1 < NAV.len() => {
                        self.focus.focus(id(NAV[i + 1].1));
                    }
                    (Some(i), KeyName::Up) if i > 0 => {
                        self.focus.focus(id(NAV[i - 1].1));
                    }
                    _ if press => self.activate(cx, c.id),
                    _ => {}
                }
            }
            Role::Item(_) => {
                // A short list: the arrows move to the item before or after and select it.
                let step = match name {
                    KeyName::Down => Some(1i64),
                    KeyName::Up => Some(-1),
                    _ => None,
                };
                if let Some(step) = step {
                    let same: Vec<Id> = self
                        .ctls
                        .iter()
                        .filter(|o| o.id.0 == c.id.0 && matches!(o.role, Role::Item(_)))
                        .map(|o| o.id)
                        .collect();
                    if let Some(at) = same.iter().position(|o| *o == c.id) {
                        let to = at as i64 + step;
                        if to >= 0 && (to as usize) < same.len() {
                            let to = same[to as usize];
                            self.focus.focus(to);
                            if to.0 == "Item" {
                                // A leftover row: the arrows show it in the pane and tick
                                // nothing; Space or Enter ticks it.
                                if let Some(Key::Candidate(c)) = self.key_of(to) {
                                    let r = self.model.flow.leftovers.select(c);
                                    self.model.flow.ltake(r);
                                }
                            } else {
                                self.activate(cx, to);
                            }
                        }
                    }
                } else if press || (plain && name == KeyName::Char(' ')) {
                    self.activate(cx, c.id);
                }
            }
            Role::Segment { .. } => {
                // A segmented row: the arrows, Home and End choose the option and take the
                // keyboard there; Space and Enter choose the one the keyboard is on.
                let same: Vec<Id> = self
                    .ctls
                    .iter()
                    .filter(|o| o.id.0 == c.id.0 && matches!(o.role, Role::Segment { .. }))
                    .map(|o| o.id)
                    .collect();
                let at = same.iter().position(|o| *o == c.id);
                if plain && let Some(to) = segments::selector_key(at, same.len(), &name) {
                    self.focus.focus(same[to]);
                    self.activate(cx, same[to]);
                } else if press {
                    self.activate(cx, c.id);
                }
            }
            Role::Expander(open) => {
                if press
                    || (plain && name == KeyName::Right && !open)
                    || (plain && name == KeyName::Left && open)
                {
                    self.activate(cx, c.id);
                }
            }
            Role::Button | Role::Link | Role::Check(_) | Role::Switch(_) if press => {
                self.activate(cx, c.id);
            }
            // UI-FULLFROST.
            Role::Slider(_) if !mods.ctrl && !mods.alt => self.slider_key(cx, c.id, &name),
            _ => {}
        }
    }

    fn list_key(&mut self, cx: &mut Cx<'_, ()>, name: &KeyName, mods: Mods, typed: Option<&str>) {
        let rows = self.view.list.rows_at_target();
        let nav = match name {
            KeyName::Up => Some(Nav::Up),
            KeyName::Down => Some(Nav::Down),
            KeyName::Home => Some(Nav::Home),
            KeyName::End => Some(Nav::End),
            KeyName::PageUp => Some(Nav::PageUp),
            KeyName::PageDown => Some(Nav::PageDown),
            _ => None,
        };
        let pr = &mut self.model.programs;
        if let Some(nav) = nav {
            let to = if mods.ctrl && !mods.shift {
                // Ctrl with an arrow moves the cursor and selects nothing new.
                let to = rows.nav(pr.sel.cursor(), nav);
                if let Some(to) = to {
                    pr.sel.set_cursor(to);
                }
                to
            } else {
                pr.sel.nav(&rows, nav, mods.shift)
            };
            if let Some(to) = to {
                self.view.list.reveal(to);
            }
            return;
        }
        match name {
            KeyName::Space => {
                if let Some(c) = pr.sel.cursor() {
                    pr.sel.toggle(c);
                }
            }
            KeyName::Char('a') if mods.ctrl => pr.sel.select_all(pr.rows.len()),
            KeyName::Enter | KeyName::Delete if !mods.ctrl && !mods.alt => self.ask_uninstall(cx),
            KeyName::Char(_) if !mods.ctrl && !mods.alt => {
                // Typing a name goes to the first program that starts with it.
                let Some(ch) = typed
                    .and_then(|t| t.chars().next())
                    .filter(|c| !c.is_control())
                else {
                    return;
                };
                let all = &pr.all;
                let shown = &pr.rows;
                let to = self
                    .type_ahead
                    .key(ch, cx.now(), shown.len(), pr.sel.cursor(), |i| {
                        all[shown[i]].name.as_str()
                    });
                if let Some(to) = to {
                    pr.sel.move_to(to, false);
                    self.view.list.reveal(to);
                }
            }
            _ => {}
        }
    }

    /// With `PURGE_TX_LOG` set: a frame's cost goes to the switch that runs, or to the idle
    /// frames, whose line is printed every 10.
    fn log_draw(&mut self, ms: f64, switching: bool) {
        if self.view.page_tx.running() {
            self.view.page_tx.note_draw(ms, self.view.page_drawn);
            return;
        }
        if self.view.flow_tx.running() {
            self.view.flow_tx.note_draw(ms, true);
            return;
        }
        if switching {
            // The switch's last frame: it printed its line.
            return;
        }
        self.idle_draws.push(ms);
        if self.idle_draws.len() >= 10 {
            let v = std::mem::take(&mut self.idle_draws);
            let max = v.iter().copied().fold(0.0, f64::max);
            let avg = v.iter().sum::<f64>() / v.len() as f64;
            println!(
                "idle {:?}: {} frames, draw {avg:.2} avg / {max:.2} max ms",
                self.model.page,
                v.len()
            );
        }
    }

    // ---- timers ------------------------------------------------------------------------------

    /// Asks for the earliest of the times still to come: the host gives one wake-up.
    /// The window closes: its place is saved first.
    fn close(&mut self, cx: &mut Cx<'_, ()>) {
        if let Some(state) = self.place.as_mut().and_then(|p| p.close(cx)) {
            self.store.save_window(&self.saved, state);
        }
        cx.exit();
    }

    fn timers(&mut self, cx: &mut Cx<'_, ()>) {
        let wakes = [
            (self.presented_due || self.names_due || self.icons_due).then(|| cx.now()),
            self.bench_deadline,
            self.close_after_icons,
            self.until,
            self.view.toast.as_ref().map(|t| t.until),
            self.script.as_ref().and_then(|s| s.due()),
            self.place.as_ref().and_then(|p| p.due(cx.now())),
            // The palette's query box: a drag's edge scroll, its edit menu's delay.
            self.view.palette.as_ref().and_then(|p| p.text_deadline()),
        ];
        if let Some(at) = wakes.into_iter().flatten().min() {
            cx.wake_at(at);
        }
    }

    fn wake(&mut self, cx: &mut Cx<'_, ()>, now: Instant) {
        if let Some(p) = &mut self.view.palette
            && p.text_deadline().is_some_and(|at| at <= now)
        {
            let gfx = self.view.hit_gfx.get_or_insert_with(Gfx::new);
            if p.tick_text(now, gfx) {
                cx.request_redraw_all();
            }
        }
        if let Some(state) = self.place.as_mut().and_then(|p| p.wake(cx, now)) {
            self.store.save_window(&self.saved, state);
        }
        if self.until.is_some_and(|u| u <= now)
            && let Some(path) = self.shot_at_end.take()
        {
            // The last frame is drawn into the file first; the window closes just after.
            self.shot = Some(path);
            self.until = Some(now + Duration::from_millis(500));
            cx.request_redraw_all();
            return;
        }
        if self.until.is_some_and(|u| u <= now) {
            println!("Purge: closing after the time asked for");
            cx.exit();
            return;
        }
        // The WinUI app's approximation of "presented": the next DWM composition after the frame
        // was drawn. One composition serves every marker due now.
        let mut flushed = false;
        let mut flush = || {
            if !std::mem::replace(&mut flushed, true) {
                markers::dwm_flush();
            }
        };
        if std::mem::take(&mut self.presented_due) {
            flush();
            let at = markers::mark("presented");
            let names = self.rows_drawn && !self.names_due;
            if names {
                markers::record("names_visible", at);
            }
            if self.end_marker(cx, BenchUntil::Presented)
                || (names && self.end_marker(cx, BenchUntil::Names))
            {
                return;
            }
        } else if std::mem::take(&mut self.names_due) {
            flush();
            markers::mark("names_visible");
            if self.end_marker(cx, BenchUntil::Names) {
                return;
            }
        }
        // After `names_visible`: a frame with icons has its rows.
        if !self.presented_due && !self.names_due && std::mem::take(&mut self.icons_due) {
            flush();
            markers::mark("icons_visible");
            if self.end_marker(cx, BenchUntil::Icons) {
                return;
            }
        }
        if self.bench_deadline.is_some_and(|d| d <= now) {
            self.bench_deadline = None;
            markers::mark("bench_timeout");
            if self.end_marker(cx, self.bench_until) {
                return;
            }
        }
        if self.bench_close(cx, now) {
            return;
        }
        if self.view.toast.as_ref().is_some_and(|t| t.until <= now) {
            self.view.toast = None;
            cx.request_redraw_all();
        }
        if self
            .script
            .as_ref()
            .is_some_and(|s| s.due().is_some_and(|d| d <= now))
            && let Some(mut script) = self.script.take()
        {
            self.view.page_dirty = true;
            let go_on = script.step(self, cx, now);
            if go_on {
                self.script = Some(script);
            } else {
                cx.exit();
            }
        }
    }

    /// Hands what the selection did to the Programs model, then routes the engine's events and
    /// the models' requests (`link`). Called after each event and each wake of a client.
    pub fn pump(&mut self, cx: &mut Cx<'_, ()>) {
        self.model.programs.commit_sel();
        let Some(link) = &mut self.link else {
            return;
        };
        let had_assist_dialog = self.model.assist.dialog.is_some();
        if link.pump(&mut self.model) {
            self.view.page_dirty = true;
            cx.request_redraw_all();
        }
        if let Some(at) = link.outside_retry_at() {
            cx.timer_at(MCP_BRIDGE_RETRY_TIMER, at);
        } else {
            cx.cancel_timer(MCP_BRIDGE_RETRY_TIMER);
        }
        if had_assist_dialog && self.model.assist.dialog.is_none() {
            self.view.assist.reset_modal();
        }
        if std::mem::take(&mut self.model.assist.open_settings) {
            self.go(Page::Settings);
            self.model.assist.scroll_to_settings = true;
            self.view.assist.reveal_settings = false;
        }
        if let Some(id) = self.model.programs.scroll_to.take()
            && let Some(row) = self.model.programs.row_of(&id)
        {
            self.view.list.reveal(row);
        }
    }

    /// At the bench's end marker (`--bench-until`; `reached` is the one that came now) the
    /// marker line is written, once, and `--bench-exit` closes the window: at once, or with a
    /// live engine once its icon load ended (at most [`markers::ICONS_SAVE_WAIT`]), so its atlas
    /// is saved for the next launch. True when it closes now. Not read back from the markers,
    /// which are kept only with `PURGE_BENCH_OUT` (without it `--bench-exit` never closed).
    fn end_marker(&mut self, cx: &mut Cx<'_, ()>, reached: BenchUntil) -> bool {
        if self.markers_written || reached != self.bench_until {
            return false;
        }
        self.markers_written = true;
        self.bench_deadline = None;
        markers::flush();
        if !self.bench_exit {
            return false;
        }
        self.close_after_icons = Some(Instant::now() + markers::ICONS_SAVE_WAIT);
        self.bench_close(cx, Instant::now())
    }

    /// The bench's `icons_visible`: the data is the live engine's and every row the list shows
    /// at its scroll has its icon settled: drawn from the atlas or `icon.batch`, or answered
    /// without one (its tile is its look). The sample sends no icons, so it never counts.
    fn icons_on_screen(&self) -> bool {
        let Some(link) = self.link.as_ref().filter(|l| l.live()) else {
            return false;
        };
        let pr = &self.model.programs;
        let l = &self.view.list;
        if !(l.row_h > 0.0 && l.offset.is_finite()) {
            return false;
        }
        let first = (l.offset / l.row_h).floor().max(0.0) as usize;
        let end = ((l.offset + l.area.h) / l.row_h).ceil().max(0.0) as usize;
        let end = end.min(pr.rows.len());
        first < end
            && pr.rows[first..end].iter().all(|&i| {
                let p = &pr.all[i];
                p.icon.is_some() || link.icon_settled(&p.id)
            })
    }

    /// `--bench-exit` after the end marker: closes once no live icon load runs, or at its time.
    /// True when it closed.
    fn bench_close(&mut self, cx: &mut Cx<'_, ()>, now: Instant) -> bool {
        let Some(at) = self.close_after_icons else {
            return false;
        };
        let loading = self
            .link
            .as_ref()
            .is_some_and(|l| l.live() && l.icons_loading());
        if loading && now < at {
            return false;
        }
        self.close_after_icons = None;
        if let Some(link) = &mut self.link {
            link.save_icons();
        }
        cx.exit();
        true
    }

    // ---- accessibility -----------------------------------------------------------------------

    fn signature(&self) -> u64 {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        for c in &self.ctls {
            c.id.hash(&mut h);
            for v in [c.rect.x, c.rect.y, c.rect.w, c.rect.h] {
                v.to_bits().hash(&mut h);
            }
            c.label.hash(&mut h);
            format!("{:?}", c.role).hash(&mut h);
            (c.disabled, c.modal).hash(&mut h);
        }
        let pr = &self.model.programs;
        // The shown rows with their names and texts (a row's name changes with what the engine
        // learns of it: a late patch, its kind). Every row is in the tree, the ones scrolled out
        // of view too, so all of them count; the hash is made when they change (`sync`), not here.
        pr.tree_sig.hash(&mut h);
        for r in pr.sel.ranges() {
            (r.start, r.end).hash(&mut h);
        }
        pr.sel.cursor().hash(&mut h);
        self.view.list.offset.to_bits().hash(&mut h);
        self.focus.focused().hash(&mut h);
        h.finish()
    }

    fn node_of(c: &Ctl) -> accesskit::Node {
        let author = c.id.author();
        let (label, r) = (c.label.as_str(), c.rect);
        match &c.role {
            Role::Button => a11y::button(label, &author, r, c.disabled),
            Role::Link => a11y::link(label, &author, r, c.disabled),
            Role::Check(on) => a11y::check_box(label, &author, r, *on, c.disabled),
            Role::Switch(on) => a11y::switch(label, &author, r, *on, c.disabled),
            Role::Combo { value, open } => {
                let mut n = a11y::combo_box(label, &author, r, value, *open);
                // UI-FULLFROST: a drop-down that waits (the backdrop's cover, with none).
                if c.disabled {
                    n.set_disabled();
                    n.clear_actions();
                }
                n
            }
            // Its place in its row of tabs is set by `build_tree`, which knows the row.
            Role::Tab(on) => a11y::tab(label, &author, r, *on, 0),
            Role::Expander(open) => a11y::expander(label, &author, r, *open),
            Role::Text | Role::List => a11y::text(label, &author, r),
            Role::Edit(value) => {
                let mut node = a11y::text_input(label, &author, r, value, false);
                if c.id == screens::assist::KEY {
                    node.set_role(accesskit::Role::PasswordInput);
                }
                node
            }
            Role::Progress(f) => a11y::progress(label, &author, r, *f),
            // UI-FULLFROST.
            Role::Slider(v) => slider_node(label, &author, r, *v, c.disabled),
            // The strength's number box: the same range, a spin button.
            Role::Spin(v) => {
                let mut n = slider_node(label, &author, r, *v, c.disabled);
                n.set_role(accesskit::Role::SpinButton);
                n
            }
            Role::Segment { on, .. } => {
                let mut n = a11y::button(label, &author, r, c.disabled);
                n.set_role(accesskit::Role::RadioButton);
                n.set_toggled(if *on {
                    accesskit::Toggled::True
                } else {
                    accesskit::Toggled::False
                });
                n
            }
            Role::Item(on) => {
                let mut n = a11y::button(label, &author, r, c.disabled);
                n.set_role(accesskit::Role::ListBoxOption);
                n.set_selected(*on);
                n
            }
        }
    }

    /// Adds what the last frame declared to the host's tree and answers the node that has the
    /// keyboard. The host begins and ends the tree.
    fn build_tree(&self, tree: &mut a11y::Tree, title: &str, scale: f32) -> accesskit::NodeId {
        let overlay = self.overlay();
        let mut seen: HashSet<accesskit::NodeId> = HashSet::new();
        let mut top = Vec::new();
        let mut inside = Vec::new();
        let mut dialog_rect: Option<Rect> = None;
        let mut focus = tree.root();
        let focused = self.focus.focused();
        // The two rows of tabs: the rail's pages and the Programs page's filters. Each is one
        // tab list, which is where a reader's "2 of 6" comes from.
        let mut rows: [TabRow; 2] = [
            TabRow::new("Pages", "NavView"),
            TabRow::new("Show", "ProgramTabs"),
        ];
        // The segmented rows' radio groups (Settings: Look, Theme), in the order declared.
        let mut radios: Vec<TabRow> = Vec::new();
        for c in &self.ctls {
            let nid = a11y::id(&c.id.author());
            if !seen.insert(nid) {
                continue;
            }
            if c.role == Role::List && c.id == LIST {
                let pr = &self.model.programs;
                let l = a11y::List {
                    label: "Programs",
                    author: LIST.0,
                    area: c.rect,
                    row_h: self.view.list.row_h,
                    count: pr.rows.len(),
                    scroll: self.view.list.offset,
                    multiselect: true,
                };
                let list = a11y::list(tree, &l, |i| {
                    let g = &pr.all[pr.rows[i]];
                    a11y::Row {
                        key: pr.rows[i],
                        label: g.accessible.clone(),
                        author: String::new(),
                        selected: pr.sel.contains(i),
                    }
                });
                // Each row holds its two lines as one text, as the WinUI row's TextBlocks read
                // ("Name[  new]\nPublisher · Kind"): the rig finds a program's row by it.
                for (i, at) in pr.rows.iter().enumerate() {
                    let g = &pr.all[*at];
                    let row = a11y::item_id(list, *at);
                    let text = a11y::id(&format!("{}.Text.{at}", LIST.0));
                    let r = Rect::new(
                        c.rect.x,
                        c.rect.y + i as f32 * self.view.list.row_h,
                        c.rect.w,
                        self.view.list.row_h,
                    );
                    tree.add(text, a11y::text(&g.row_text, "", r));
                    if let Some(n) = tree.get_mut(row) {
                        n.push_child(text);
                    }
                }
                if overlay && let Some(n) = tree.get_mut(list) {
                    n.set_hidden();
                }
                if focused == Some(LIST) {
                    focus = match pr.sel.cursor().and_then(|r| pr.rows.get(r)) {
                        Some(key) => a11y::item_id(list, *key),
                        None => list,
                    };
                }
                top.push(list);
                continue;
            }
            let mut node = Self::node_of(c);
            if c.id == id("OutboxList") {
                node.set_role(accesskit::Role::List);
                node.set_children(
                    self.ctls
                        .iter()
                        .filter(|row| row.id.0 == "OutboxEntry")
                        .map(|row| a11y::id(&row.id.author()))
                        .collect::<Vec<_>>(),
                );
            }
            // M4 F1: a program whose uninstaller cannot run says why on its disabled Uninstall.
            if c.id == id("DUninstallButton")
                && let Some(why) = self.model.programs.view.commands.details_no_uninstaller
            {
                node.set_description(why);
            }
            if c.id == id("TraceStatusText")
                && let Some(hint) = self.model.flow.page.controller().watch().count_hint()
            {
                node.set_description(hint);
            }
            if focused == Some(c.id) {
                focus = nid;
            }
            if c.id.0 == "OutboxEntry" {
                tree.add(nid, node);
                continue;
            }
            if let Role::Segment { group, .. } = c.role {
                // A segmented row: one radio group, named by the row's title, its
                // AutomationId the options' name.
                let at = match radios.iter().position(|g| g.author == c.id.0) {
                    Some(at) => at,
                    None => {
                        top.push(a11y::id(c.id.0));
                        radios.push(TabRow::new(group, c.id.0));
                        radios.len() - 1
                    }
                };
                let g = &mut radios[at];
                node.set_position_in_set(g.tabs.len());
                if overlay {
                    node.set_hidden();
                }
                g.add(nid, c.rect);
                tree.add(nid, node);
                continue;
            }
            if matches!(c.role, Role::Tab(_)) && !c.modal {
                let row = &mut rows[usize::from(screens::programs_tab(c.id).is_some())];
                node.set_position_in_set(row.tabs.len());
                if overlay {
                    node.set_hidden();
                }
                if row.tabs.is_empty() {
                    // The row stands where its first tab was declared.
                    top.push(a11y::id(row.author));
                }
                row.add(nid, c.rect);
                tree.add(nid, node);
                continue;
            }
            if c.modal {
                dialog_rect = Some(match dialog_rect {
                    Some(d) => {
                        let (x0, y0) = (d.x.min(c.rect.x), d.y.min(c.rect.y));
                        let (x1, y1) = (
                            d.right().max(c.rect.right()),
                            d.bottom().max(c.rect.bottom()),
                        );
                        Rect::new(x0, y0, x1 - x0, y1 - y0)
                    }
                    None => c.rect,
                });
                inside.push(nid);
            } else {
                if overlay {
                    node.set_hidden();
                }
                top.push(nid);
            }
            tree.add(nid, node);
        }
        for row in rows {
            if row.tabs.is_empty() {
                continue;
            }
            let mut n = a11y::tab_list(row.label, row.author, row.rect, row.tabs);
            if overlay {
                n.set_hidden();
            }
            tree.add(a11y::id(row.author), n);
        }
        for g in radios {
            let mut n = accesskit::Node::new(accesskit::Role::RadioGroup);
            n.set_label(g.label);
            n.set_author_id(g.author);
            n.set_bounds(a11y::bounds(g.rect));
            n.set_orientation(accesskit::Orientation::Horizontal);
            n.set_size_of_set(g.tabs.len());
            n.set_children(g.tabs);
            if overlay {
                n.set_hidden();
            }
            tree.add(a11y::id(g.author), n);
        }
        if !inside.is_empty() {
            let what = if let Some(c) = &self.model.flow.confirm {
                c.dialog.title.clone()
            } else if self.model.flow.elevation.showing().is_some() {
                screens::ELEVATION_TITLE.to_string()
            } else if let Some(t) = &self.model.flow.takeover {
                screens::takeover_title(t)
            } else if let Some(t) = self.model.force_title() {
                t
            } else if self.model.assist.dialog.is_some() && self.view.palette.is_none() {
                screens::assist::dialog_title(&self.model.assist)
            } else {
                "Commands".to_string()
            };
            let did = a11y::id("ContentDialog");
            let r = dialog_rect.unwrap_or_default();
            tree.add(did, a11y::dialog(&what, "ContentDialog", r, true, inside));
            top.push(did);
        }
        let root = tree.root();
        tree.add(root, a11y::window(title, scale, top));
        focus
    }

    fn request(&mut self, cx: &mut Cx<'_, ()>, req: accesskit::ActionRequest) {
        let find = |app: &PurgeApp, node: accesskit::NodeId| {
            app.ctls
                .iter()
                .find(|c| a11y::id(&c.id.author()) == node)
                .cloned()
        };
        let row_of = |app: &PurgeApp, node: accesskit::NodeId| {
            let pr = &app.model.programs;
            let key = a11y::key_of(LIST.0, pr.all.len(), node)?;
            pr.rows.iter().position(|r| *r == key)
        };
        cx.request_redraw_all();
        match a11y::request(req) {
            a11y::Request::Click(node) => {
                if let Some(c) = find(self, node) {
                    if c.disabled || (self.overlay() && !c.modal) {
                        return;
                    }
                    if let Role::Combo { .. } = c.role {
                        if let Some(d) = self.view.dds.get(c.id) {
                            d.open_menu(c.rect);
                        }
                    } else {
                        self.activate(cx, c.id);
                    }
                } else if let Some(row) = row_of(self, node) {
                    // Select: that row only; a click on a selected row keeps it selected.
                    if !self.model.programs.sel.contains(row) {
                        self.model.programs.sel.select_only(row);
                    }
                    self.view.list.reveal(row);
                }
            }
            a11y::Request::Focus(node) => {
                if let Some(c) = find(self, node) {
                    if c.focusable {
                        self.focus.focus(c.id);
                    }
                } else if let Some(row) = row_of(self, node) {
                    self.focus.focus(LIST);
                    self.model.programs.sel.set_cursor(row);
                }
            }
            a11y::Request::ScrollIntoView(node) => {
                if let Some(row) = row_of(self, node) {
                    self.view.list.reveal(row);
                }
            }
            a11y::Request::Expand(node) | a11y::Request::Collapse(node) => {
                if let Some(c) = find(self, node) {
                    match c.role {
                        Role::Expander(_) => self.activate(cx, c.id),
                        Role::Combo { open, .. } => {
                            if let Some(d) = self.view.dds.get(c.id) {
                                if open {
                                    d.close();
                                } else {
                                    d.open_menu(c.rect);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            a11y::Request::SetValue(node, text)
                if a11y::id(&FORCE_PATH.author()) == node && self.force_live() =>
            {
                self.view.force_path.set_text(&text);
                self.model.flow_force_edited();
            }
            a11y::Request::SetValue(node, text) if a11y::id(&SEARCH.author()) == node => {
                self.view.search.set_text(&text);
                self.model.programs.set_query(&text);
                self.view.list.jump_top();
            }
            a11y::Request::SetValue(node, text) => {
                self.assist_set_value(node, &text);
            }
            // UI-FULLFROST: the strength slider's RangeValue.
            other => self.slider_request(cx, other),
        }
    }
}

fn screens_tab_index(name: &str) -> usize {
    screens::TAB_NAMES
        .iter()
        .position(|n| *n == name)
        .unwrap_or(0)
}

// ---- M4-EXT-UI: the records card and its one-time bar -------------------------------------------

impl PurgeApp {
    /// The one-time bar was answered ("Record now" or its close): it is saved, so it never shows
    /// again, also in a later run.
    /// Whether a `BarButton` or `BarClose` is the one-time bar's: it is the only bar of the
    /// Programs page that uses those ids (`screens::programs`).
    fn records_bar_shown(&self) -> bool {
        self.model.page == Page::Programs && self.model.records.page.programs_bar().is_some()
    }

    /// "Always keep this" (M4 F6): a rule for the row in the Leftovers detail pane, saved in
    /// `keep.json` and applied by the page at once. A file that could not be read is never
    /// written over, so no rule is made then.
    fn keep_always(&mut self, cx: &mut Cx<'_, ()>) {
        let l = &self.model.flow.leftovers;
        let Some(rule) = l.keep_rule_for_selected() else {
            return;
        };
        let mut list = l.keep_rules().clone();
        match list.add(rule) {
            Err(KeepRefused::Unreadable) => self.toast(cx, KEEP_UNREADABLE),
            Err(KeepRefused::Full) => self.toast(cx, KEEP_FULL),
            Ok(_) => {
                if !self.keep_file.save(&list) {
                    self.toast(cx, KEEP_NOT_SAVED);
                }
                self.model.flow.leftovers.set_keep_rules(list);
            }
        }
    }

    /// "Remove" of the rule at `index` on the Settings card "Always keep".
    fn remove_keep_rule(&mut self, cx: &mut Cx<'_, ()>, index: usize) {
        let l = &self.model.flow.leftovers;
        if !l.can_edit_keep_rules() {
            return;
        }
        let mut list = l.keep_rules().clone();
        match list.remove(index) {
            Err(_) => self.toast(cx, KEEP_UNREADABLE),
            Ok(None) => {}
            Ok(Some(_)) => {
                if !self.keep_file.save(&list) {
                    self.toast(cx, KEEP_NOT_SAVED);
                }
                self.model.flow.leftovers.set_keep_rules(list);
            }
        }
    }

    /// A report-only row's "Open Settings": one of the fixed Windows pages of
    /// `ReportHint::settings_uri`. The scripted walk opens nothing and notes the page.
    fn open_windows_page(&mut self, cx: &mut Cx<'_, ()>, uri: &'static str) {
        if self.scripted {
            self.opened_page = Some(uri);
            return;
        }
        if !crate::link::open_windows_page(uri) {
            self.toast(cx, "Windows could not open that page of Settings.");
        }
    }

    /// The Programs list's sort changed: it is saved, so the next run starts sorted the same way.
    fn sort_changed(&mut self) {
        let now = Some((self.model.programs.sort, self.model.programs.descending));
        if self.saved.sort != now {
            self.saved.sort = now;
            self.model.prefs.sort = now;
            self.store.save(&self.saved);
        }
    }

    fn records_bar_answered(&mut self) {
        if self.model.records.page.bar_seen() && !self.saved.records_bar_seen {
            self.saved.records_bar_seen = true;
            self.model.prefs.records_bar_seen = true;
            self.store.save(&self.saved);
        }
    }
}

// ---- UI-PAGES2: what the History and Quarantine pages' controls do -----------------------------

impl PurgeApp {
    /// A click on a control of the History or Quarantine page; false when `name` is not one.
    fn pages_activate(&mut self, cx: &mut Cx<'_, ()>, name: &'static str, n: usize) -> bool {
        // The rows act on what they showed when drawn (`Ctl::key`), not on a place in a list
        // that an answer may have changed since.
        let key = self.key_of(Id(name, n as u32));
        let h = &mut self.model.history;
        let q = &mut self.model.quarantine;
        match name {
            // History.
            "StripItem" | "Op" => {
                if let Some(Key::Session(id)) = key
                    && h.page.sessions().iter().any(|s| s.id == id)
                {
                    h.page.select(&id);
                    h.dismissed.clear();
                    self.view.page_scroll = scroll::SmoothScroll::new();
                }
            }
            "ShowItems" => {
                h.dismissed.clear();
                let r = h.page.show_items();
                h.take(r);
            }
            "DItemTick" => {
                let item = match key {
                    Some(Key::Op(op)) => h
                        .page
                        .items()
                        .and_then(|i| i.iter().find(|e| e.op == op))
                        .map(|e| (e.op, e.checked)),
                    _ => None,
                };
                if let Some((op, checked)) = item {
                    h.page.set_checked(op, !checked);
                }
            }
            "RestoreSelected" | "RestoreAll" => {
                h.dismissed.clear();
                let r = h.page.restore(name == "RestoreAll");
                h.take(r);
            }
            "CheckInterrupted" => {
                h.dismissed.clear();
                let r = h.page.check_interrupted();
                h.take(r);
            }
            "RecoverResume" | "RecoverRollBack" => {
                h.dismissed.clear();
                let r = h.page.recover(name == "RecoverRollBack");
                h.take(r);
            }
            "StateRetry" => {
                let r = h.page.load();
                h.take(r);
            }
            // By the bar it showed (`Ctl::key`), never by its place among the bars.
            "HBarClose" => {
                if let Some(Key::Bar(said)) = key
                    && h.page
                        .bars()
                        .iter()
                        .any(|b| format!("{} {}", b.title, b.message) == said)
                {
                    h.dismissed.push(said);
                }
            }

            // Quarantine.
            "Batch" => {
                let id = match key {
                    Some(Key::Session(id)) if q.page.batches().iter().any(|b| b.id == id) => {
                        Some(id)
                    }
                    _ => None,
                };
                if id.is_some() && id != q.selected {
                    q.selected = id;
                    q.flyout = None;
                    self.view.page_scroll = scroll::SmoothScroll::new();
                    if q.page.items_for() != q.selected.as_ref() {
                        q.page.close_items();
                    }
                }
            }
            "VRestore" => {
                if let Some(id) = q.selected.clone() {
                    let r = q.page.restore(&id);
                    q.take(r);
                }
            }
            "VChooseItems" => {
                if let Some(id) = q.selected.clone() {
                    let r = q.page.show_items(&id);
                    q.take(r);
                }
            }
            "VDeleteNow" => {
                q.flyout = match (&q.flyout, q.selected.clone()) {
                    (Some(_), _) | (_, None) => None,
                    (None, Some(session)) => Some(DeleteFlyout {
                        session,
                        also_backups: false,
                    }),
                };
            }
            "AlsoBackups" => {
                if let Some(f) = &mut q.flyout {
                    f.also_backups = !f.also_backups;
                }
            }
            "FlyoutContinue" => {
                if let Some(f) = q.flyout.take() {
                    let r = q.page.delete_now(&f.session, f.also_backups);
                    q.take(r);
                }
            }
            "FlyoutCancel" => q.flyout = None,
            "ItemsClose" => q.page.close_items(),
            "ItemDelete" => {
                // `delete_item_now` checks the id is still one of the items shown.
                if let Some(Key::Expiry(id)) = key {
                    let r = q.page.delete_item_now(id);
                    q.take(r);
                }
            }
            // M4-SETTINGS: everything the quarantine holds, through the broker's purge dialogs.
            "EmptyQuarantineButton" => {
                q.flyout = None;
                let r = q.page.empty_all();
                q.take(r);
            }
            "ReviewButton" | "BarReview" => {
                let r = q.page.review_expired();
                q.take(r);
            }
            "VDetails" | "BarOpenHistory" => self.go(Page::History),
            _ => return false,
        }
        cx.request_redraw_all();
        true
    }
}

impl App for PurgeApp {
    type Message = ();

    fn start(&mut self, cx: &mut Cx<'_, ()>) {
        markers::mark("window_ctor");
        // The engine starts with the window: its events wake the loop with an empty message.
        let proxy = cx.proxy();
        let mut link = Link::new(move || {
            proxy.send(());
        });
        link.broker.consent = self.broker_consent;
        link.start(&self.source);
        self.link = Some(link);
        self.view.blink = platform::caret_blink_time();
        self.retheme(cx);
        if self.remember_place {
            self.place = Some(Placer::start(cx, self.store.window()));
        }
        self.timers(cx);
    }

    fn message(&mut self, cx: &mut Cx<'_, ()>, _: ()) {
        self.take_picked_folder();
        self.pump(cx);
        // The link's answer may have opened a dialog or moved the flow off the page.
        self.search_settle(cx);
        self.assist_settle();
        // The bench's window waits for the icon load to end before it closes.
        if self.bench_close(cx, Instant::now()) {
            return;
        }
        // A dialog the link's answer opened or closed takes the keyboard now, not at the next
        // input event.
        self.sync_scope();
        self.timers(cx);
    }

    fn timer_fired(&mut self, cx: &mut Cx<'_, ()>, name: &str) {
        if name == MCP_BRIDGE_RETRY_TIMER {
            return self.pump(cx);
        }
        if self.assist_timer(cx, name) {
            return;
        }
        if name == crate::view::FORCE_PATH_TIMER {
            return self.force_timer_fired(cx, name);
        }
        if name == crate::view::STRENGTH_TIMER {
            if !self.strength_live() {
                let _ = self.view.strength_input.cancel();
                return;
            }
            if let Some((_, area)) = self.view.strength_field {
                let v = &mut self.view;
                let gfx = v.hit_gfx.get_or_insert_with(Gfx::new);
                if v.strength_input
                    .timer_fired(cx, v.strength_num.field_mut(), gfx, area, name)
                    .redraw()
                {
                    cx.request_redraw_all();
                }
            }
            return;
        }
        // The search field's input: a drag's edge scroll, its edit menu's delay. A field that
        // is covered or gone scrolls nothing: its drag ends instead (review N1).
        if !self.search_live() {
            self.search_settle(cx);
            return;
        }
        if let Some(area) = self.view.search_field {
            let v = &mut self.view;
            let gfx = v.hit_gfx.get_or_insert_with(Gfx::new);
            if v.search_input
                .timer_fired(cx, &mut v.search, gfx, area, name)
                .redraw()
            {
                v.page_dirty = true;
            }
        }
    }

    fn event(&mut self, cx: &mut Cx<'_, ()>, event: Event) {
        // What may change what the page shows has it drawn again while it comes in
        // (`View::page_dirty`): the pointer's moves and the timers say so themselves, the
        // modifiers alone change nothing, and the presses, releases and wheel turns on a page
        // still coming in are passed over (`blocked`).
        let blocked = match event {
            Event::PointerMove { .. } | Event::Wake(_) | Event::Modifiers(_) => false,
            Event::Press { x, y, .. } | Event::Release { x, y, .. } if self.blocked(cx, x, y) => {
                // Nothing pressed before goes on past a passed-over press or release: the
                // button, the list's drag (its scroll bar) and a drop-down's press all end here
                // (review N8), as when the window loses the focus.
                if self.let_go() {
                    self.view.page_dirty = true;
                    cx.request_redraw_all();
                }
                true
            }
            Event::Wheel { .. } if self.blocked(cx, self.pointer.0, self.pointer.1) => true,
            _ => {
                self.view.page_dirty = true;
                false
            }
        };
        // The search field's input sees every event first, wherever it happened: a press
        // elsewhere is what ends its drag and closes its menu.
        let taken = !blocked
            && (self.force_event(cx, &event)
                || self.assist_field_event(cx, &event)
                || self.strength_event(cx, &event)
                || self.search_event(cx, &event));
        match event {
            _ if blocked || taken => {}
            Event::PointerMove { x, y } => self.pointer_move(cx, x, y),
            Event::PointerLeave => {
                // Gone: the end of a page switch has nothing to look under.
                self.pointer = (-1.0, -1.0);
                if self.hover.is_some() || self.view.list.hot.is_some() {
                    self.hover = None;
                    self.view.list.hot = None;
                    self.view.list.bar_hot = false;
                    cx.request_redraw_all();
                }
            }
            Event::Press {
                x,
                y,
                button: Button::Left,
                clicks,
            } => self.press(cx, x, y, clicks),
            // The right button: the palette's query box has an edit menu.
            Event::Press {
                x,
                y,
                button: Button::Right,
                ..
            } => {
                if let Some(p) = &mut self.view.palette {
                    let gfx = self.view.hit_gfx.get_or_insert_with(Gfx::new);
                    let o = p.secondary_press((x, y), cx.now(), gfx);
                    self.palette_outcome(cx, o);
                }
            }
            Event::Release {
                x,
                y,
                button: Button::Left,
            } => self.release(cx, x, y),
            Event::Wheel { dy, .. } => self.wheel(cx, dy),
            Event::Key(k) => self.key(cx, k),
            // The search field's text was its input's (`search_event`).
            Event::Text(t) => {
                // Committed text is dropped while the query box's edit menu is open, as a
                // field's input drops it.
                if let Some(p) = &mut self.view.palette
                    && !p.edit_menu_open()
                {
                    let o = p.key(&KeyName::Char(' '), Mods::default(), Some(&t));
                    self.palette_outcome(cx, o);
                }
            }
            // winit sends no release when the window loses the mouse in the middle of a press
            // (Alt+Tab, a dialog): everything that holds one lets go where it is. The host follows
            // a `Focus(false)` with a `PressLost` for each button still down; both let go.
            Event::Focus(on) => {
                if !on {
                    self.let_go();
                }
                cx.request_redraw_all();
            }
            Event::PressLost { .. } => {
                if self.let_go() {
                    self.view.page_dirty = true;
                    cx.request_redraw_all();
                }
            }
            Event::Theme { .. } | Event::Contrast(_) => self.retheme(cx),
            Event::Wake(now) => self.wake(cx, now),
            Event::CloseRequested => self.close(cx),
            Event::Action(req) => self.request(cx, req),
            _ => {}
        }
        self.strength_blur(cx);
        self.pump(cx);
        // An action (UIA, Narrator) or the link's answer may have changed the page or opened
        // something over it, with no event the field saw.
        self.search_settle(cx);
        self.assist_settle();
        self.sync_scope();
        if let Some(place) = &mut self.place {
            place.watch(cx, cx.now());
        }
        self.timers(cx);
    }

    fn draw(&mut self, cx: &mut Cx<'_, ()>, p: &mut Painter, _damage: Rect) {
        let began = Instant::now();
        if let Some(place) = &mut self.place {
            place.drawn(cx);
        }
        let size = cx.size();
        // UI-FULLFROST: where this frame draws (`glass`).
        self.view.glass.begin(p);
        self.focus.begin_frame();
        let switching = self.view.page_tx.running();
        let ctls = {
            let mut ui = Ui {
                p: &mut *p,
                cx: &mut *cx,
                pal: self.pal,
                look: Look::of(self.model.prefs.design),
                hc: self.hc,
                link_ink: self.link_ink,
                focus: &mut self.focus,
                ctls: Vec::with_capacity(160),
                hover: self.hover,
                pressed: self.pressed,
                modal: false,
                size,
            };
            screens::draw(&mut ui, &self.model, &mut self.view);
            ui.ctls
        };
        self.focus.end_frame();
        if !self.ctls.iter().any(|c| c.id == id("RebootLockersButton")) {
            if let Some(choice) = ctls.iter().find(|c| {
                !c.disabled && matches!(c.id.0, "CloseLockersButton" | "RebootLockersButton")
            }) {
                self.focus.focus(choice.id);
            }
        }
        self.ctls = ctls;
        if self.script.is_some() && self.paint_check.is_none() {
            self.paint_check = Some(crate::paint::self_check(p));
        }
        // The pointer was not followed over the page while it came in (`blocked`): what is
        // under it now is hot.
        if switching && !self.view.page_tx.running() {
            let (x, y) = self.pointer;
            if x >= 0.0 && y >= 0.0 {
                self.pointer_move(cx, x, y);
            }
        }

        // The host reads the tree after the frame, so what this frame declared can be said
        // from here.
        let sig = self.signature();
        if sig != self.tree_sig {
            self.tree_sig = sig;
            cx.accessibility_changed();
        }
        if let Some(path) = self.shot.take() {
            if let Some(dir) = path.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            match p.bmp.write_png(&path) {
                Ok(()) => println!("shot: {}", path.display()),
                Err(e) => println!("shot failed: {}: {e}", path.display()),
            }
            if cx.frosted() {
                let over = path.with_extension("over-desktop.png");
                let mut shot = p.bmp.clone();
                let keys = self.glass_keys();
                over_desktop(&mut shot.pixels, shot.width as usize, &keys);
                match shot.write_png(&over) {
                    Ok(()) => println!("shot over a made-up desktop: {}", over.display()),
                    Err(e) => println!("shot failed: {}: {e}", over.display()),
                }
            } else if self.model.prefs.backdrop != Backdrop::Off && self.script.is_none() {
                println!("shot: the chrome was not frosted (no keyboard, or no backdrop here)");
            }
        }
        // UI-FULLFROST: the marked pixels keyed with the user's strength, the frame as drawn
        // kept for the next (`glass`). After the shot: it is the frame as drawn.
        let keys = cx.frosted().then(|| self.glass_keys());
        let lk = Look::of(self.model.prefs.design);
        let areas = crate::glass::areas(self.model.prefs.glass.covers, lk.title_h, lk.rail_w, size);
        let areas: Vec<Rect> = areas.into_iter().flatten().collect();
        self.view.glass.end(p, keys.as_ref(), &areas);
        if crate::transition::logging() {
            self.log_draw(began.elapsed().as_secs_f64() * 1000.0, switching);
        }
        self.frames += 1;
        // The launch markers at the moments they name: `first_tick` when the first frame is
        // drawn; `rows_set` and `first_row` when a frame first draws the list's rows (the first
        // frame itself when the list came first); `presented` on the next wake, once the host has
        // presented the first frame; `names_visible` once a frame with the rows is presented.
        // `icons_visible` (a live engine only) once a frame drew the rows on screen with their icons
        // settled. All of this before the first frame's deferred work below changes the model.
        let bench = markers::enabled() || self.bench_exit;
        let rows_now = !self.rows_drawn
            && self.model.programs.loaded
            && self.model.page == Page::Programs
            && !self.model.programs.rows.is_empty();
        let icons_now = bench
            && !self.icons_drawn
            && (self.rows_drawn || rows_now)
            && self.model.page == Page::Programs
            && self.icons_on_screen();
        if icons_now {
            self.icons_drawn = true;
            self.icons_due = true;
        }
        if self.frames == 1 {
            markers::mark("first_tick");
            self.presented_due = bench;
            // The launch bench (`PURGE_BENCH_OUT`) gets its line by the timeout too, with or
            // without `--bench-exit`.
            if bench && self.bench_until != BenchUntil::Presented {
                self.bench_deadline = Some(Instant::now() + markers::BENCH_TIMEOUT);
            }
            // The model's deferred work (sizes, icons, the removed group) waits for this frame.
            let r = self.model.programs.page.on_first_frame();
            self.model.programs.take(r);
            cx.request_redraw_all();
        }
        if rows_now {
            self.rows_drawn = true;
            let at = markers::mark("rows_set");
            markers::record("first_row", at);
            // Rows in the first frame are visible when it is presented; later ones need a
            // presentation of their own. Off the bench nothing waits for it.
            self.names_due = bench && self.frames > 1;
        }
        if self.frames == 1 {
            self.view.first_frame_ms = Some(self.launched.elapsed().as_secs_f64() * 1000.0);
            println!(
                "first-frame: {:.1} ms after main began ({} x {} at scale {})",
                self.launched.elapsed().as_secs_f64() * 1000.0,
                size.0,
                size.1,
                cx.scale()
            );
        }
        self.timers(cx);
    }

    fn accessibility(&mut self, cx: &mut Cx<'_, ()>, tree: &mut a11y::Tree) -> accesskit::NodeId {
        let title = cx.title().to_string();
        self.build_tree(tree, &title, cx.scale())
    }
}

/// `--shot`: what the compositor would show of a frosted frame laid over a desktop, for a look
/// at the chrome over a backdrop without one. The marked chrome is keyed out as the host does
/// when it presents (`frost::key_out`), then laid over a made-up "desktop": a smooth diagonal of
/// strong colours, about what Acrylic's blur makes of a busy screen behind the window (Mica's
/// tinted wallpaper is much flatter, so this is the harder case for it). `pixels` are BGRA.
/// UI-FULLFROST: keyed as the window is (`glass::Keys`: the user's strength, the whole window
/// when it covers it).
fn over_desktop(pixels: &mut [u8], width: usize, keys: &crate::glass::Keys) {
    if width == 0 {
        return;
    }
    let mut keyed = pixels.to_vec();
    crate::glass::key_copy(&mut keyed, keys);
    let px: Vec<u32> = keyed
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    let rows = px.len() / width;
    let span = (width + rows).max(1) as f32;
    for (i, (out, v)) in pixels.chunks_exact_mut(4).zip(px).enumerate() {
        let a = v >> 24;
        if a == 255 {
            continue;
        }
        let (x, y) = (i % width, i / width);
        let t = (x + y) as f32 / span;
        // Orange to teal, with a soft band across.
        let band = 0.5 + 0.5 * ((x as f32 / 90.0).sin() * (y as f32 / 70.0).cos());
        let d = [
            (230.0 * (1.0 - t) + 40.0 * t) * (0.8 + 0.2 * band),
            (120.0 * (1.0 - t) + 170.0 * t) * (0.8 + 0.2 * band),
            (40.0 * (1.0 - t) + 200.0 * t) * (0.8 + 0.2 * band),
        ];
        let keep = (255 - a) as f32 / 255.0;
        let c = [(v >> 16) & 0xff, (v >> 8) & 0xff, v & 0xff];
        let ch = |k: usize| (c[k] as f32 + keep * d[k]).round().min(255.0) as u8;
        out.copy_from_slice(&[ch(2), ch(1), ch(0), 255]);
    }
}

// ---- UI-FULLFROST: the backdrop's cover and strength ------------------------------------------

impl PurgeApp {
    /// The keys of the look in force (`glass::Keys`), made again when the palette or the
    /// setting changed.
    fn glass_keys(&mut self) -> crate::glass::Keys {
        let want = (self.pal, self.model.prefs.glass, self.model.prefs.design);
        match self.glass_keys {
            Some((pal, g, d, keys)) if (pal, g, d) == want => keys,
            _ => {
                let keys = crate::glass::Keys::new(&want.0, want.1.covers, want.2, want.1.strength);
                self.glass_keys = Some((want.0, want.1, want.2, keys));
                keys
            }
        }
    }

    pub fn set_covers(&mut self, cx: &mut Cx<'_, ()>, covers: crate::look::Covers) {
        let mut p = self.model.prefs;
        p.glass.covers = covers;
        self.set_prefs(cx, p);
    }

    pub fn set_strength(&mut self, cx: &mut Cx<'_, ()>, strength: u8) {
        let mut p = self.model.prefs;
        p.glass.strength = strength.min(100);
        self.set_prefs(cx, p);
    }

    /// The strength slider as the last frame declared it, if it can be used.
    fn strength_ctl(&self, id: Id) -> Option<Ctl> {
        self.ctl(id)
            .filter(|c| matches!(c.role, Role::Slider(_) | Role::Spin(_)) && !c.disabled)
            .cloned()
    }

    fn strength_slider(&self) -> mdshared_ui::slider::Slider {
        let v = f32::from(self.model.prefs.glass.strength);
        mdshared_ui::slider::Slider::new(0.0, 100.0, v).step(crate::glass::STEP)
    }

    /// With the slider's thumb in hand (pressed, or the press itself): the value under the
    /// pointer. False when no slider is held.
    fn slider_drag(&mut self, cx: &mut Cx<'_, ()>, x: f32, y: f32) -> bool {
        let Some(c) = self
            .pressed
            .and_then(|id| self.strength_ctl(id))
            .filter(|c| matches!(c.role, Role::Slider(_)))
        else {
            return false;
        };
        let v = self.strength_slider().value_at(c.rect, x, y);
        self.set_strength(cx, v.round() as u8);
        cx.request_redraw_all();
        true
    }

    /// The keys on the slider: the arrows a step of 5 %, Page Up and Down five steps, Home and
    /// End the ends.
    fn slider_key(&mut self, cx: &mut Cx<'_, ()>, id: Id, name: &KeyName) {
        use mdshared_ui::slider::Step;
        if self.strength_ctl(id).is_none() {
            return;
        }
        let step = match name {
            KeyName::Left | KeyName::Down => Step::Less,
            KeyName::Right | KeyName::Up => Step::More,
            KeyName::PageDown => Step::PageLess,
            KeyName::PageUp => Step::PageMore,
            KeyName::Home => Step::Min,
            KeyName::End => Step::Max,
            _ => return,
        };
        let mut s = self.strength_slider();
        if s.step_by(step) {
            self.set_strength(cx, s.value().round() as u8);
        }
    }

    /// What a reader asks of the slider: a value, or a step either way.
    fn slider_request(&mut self, cx: &mut Cx<'_, ()>, req: a11y::Request) {
        let (node, to) = match req {
            a11y::Request::SetNumber(node, v) => (node, Some(v)),
            a11y::Request::Other(r) => match r.action {
                accesskit::Action::Increment | accesskit::Action::Decrement => {
                    let mut s = self.strength_slider();
                    let up = r.action == accesskit::Action::Increment;
                    s.step_by(if up {
                        mdshared_ui::slider::Step::More
                    } else {
                        mdshared_ui::slider::Step::Less
                    });
                    (r.target_node, Some(f64::from(s.value())))
                }
                _ => return,
            },
            _ => return,
        };
        let usable = self
            .ctls
            .iter()
            .find(|c| a11y::id(&c.id.author()) == node)
            .and_then(|c| self.strength_ctl(c.id))
            .is_some();
        if let Some(v) = to.filter(|v| usable && v.is_finite()) {
            self.set_strength(cx, v.round().clamp(0.0, 100.0) as u8);
        }
    }
}

/// The slider's node: UIA RangeValue from 0 to 100 in steps of 5, settable, with Increment and
/// Decrement.
fn slider_node(label: &str, author: &str, r: Rect, value: f32, disabled: bool) -> accesskit::Node {
    let mut n = accesskit::Node::new(accesskit::Role::Slider);
    n.set_label(label);
    n.set_author_id(author);
    n.set_bounds(a11y::bounds(r));
    n.set_min_numeric_value(0.0);
    n.set_max_numeric_value(100.0);
    n.set_numeric_value_step(f64::from(crate::glass::STEP));
    n.set_numeric_value_jump(f64::from(crate::glass::STEP) * 5.0);
    n.set_numeric_value(f64::from(value));
    n.set_value(format!("{value:.0}%"));
    if disabled {
        n.set_disabled();
    } else {
        n.add_action(accesskit::Action::SetValue);
        n.add_action(accesskit::Action::Increment);
        n.add_action(accesskit::Action::Decrement);
        n.add_action(accesskit::Action::Focus);
    }
    n
}
