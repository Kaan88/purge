//! The application the host runs: it turns the host's events into changes of the model, and
//! draws the model. The toolkit's widgets call nothing back, so every reaction is here: a press
//! or a key finds the control it is for in the list the last frame declared, and `activate`
//! says what that control does.

use std::cell::RefCell;
use std::collections::HashSet;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use mdshared_ui::a11y::{self, accesskit};
use mdshared_ui::cursor::Cursor;
use mdshared_ui::dropdown::Outcome as DdOutcome;
use mdshared_ui::focus::Focus;
use mdshared_ui::gfx::{Gfx, Painter, Rect, Rgb};
use mdshared_ui::host::{App, Button, Cx, Event, KeyPress};
use mdshared_ui::keys::{KeyName, Mods};
use mdshared_ui::overlay::{Sheet, SheetOutcome};
use mdshared_ui::platform;
use mdshared_ui::rail::Outcome as RailOutcome;
use mdshared_ui::rows::Nav;
use mdshared_ui::scroll;
use mdshared_ui::segments;
use mdshared_ui::select::TypeAhead;
use mdshared_ui::textfield::FieldOutcome;
use mdshared_ui::theme::Palette;
use mdshared_ui::tokens::{self, Tokens};

use purge_ui_model::programs::{Filter, ProgramCommand};

use crate::link::{Link, Source};
use crate::look::{Choice, Preset, ThemeChoice};
use crate::markers::{self, BenchUntil};
use purge_ui_model::keep::KeepRefused;

use crate::model::DeleteFlyout;
use crate::model::{Dest, Model, Page, Programs, SortKey, Tab};
use crate::prefs::worker::{Done as SettingsDone, Work as SettingsWork, Worker as SettingsWorker};
use crate::prefs::{PrefChanges, Prefs, Store};
use crate::screens::{self, nav_id};
use crate::script::Script;
use crate::ui::{Ctl, Id, Key, Look, Role, SCOPE, Ui, id};
use crate::view::{DD_AFTER, DD_PREF_RESTORE};
use crate::view::{DD_ALL, DD_RESTORE, THEME_CHOICE, Toast, View};
use crate::winplace::Placer;

mod assist;
mod programs;
mod search;
use crate::search_bar::{self, FIELD as TITLE_SEARCH};
pub use programs::{SAMPLE_EXE, SAMPLE_LINK};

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
    pub timed_watchdog: Option<std::sync::Arc<crate::TimedWatchdog>>,
    /// Run the built-in walk through the screens, by made-up events.
    pub script: bool,
    /// Where the walk writes a PNG of each step, if anywhere.
    pub shots: Option<PathBuf>,
    /// `--shot`: the PNG of the last frame of a `--seconds` run.
    pub shot_at_end: Option<PathBuf>,
    /// `--shot-as`: each shot drawn again off screen at these logical sizes and scales.
    pub shot_as: Vec<ShotAs>,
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

/// The short lists of `Role::Item`s the accessibility tree gathers under a list box: the
/// items' id name, and the list's name.
const ITEM_LISTS: [(&str, &str); 4] = [
    ("SettingsSection", "Settings sections"),
    // Programs step 3: the Footprint's tiles (a list item each, TK-11), a list to inspect, and
    // the programs a dropped folder belongs to.
    ("Tile", "Disk footprint"),
    ("ListItem", "Programs"),
    ("SheetChoice", "Programs that use this folder"),
];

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

/// The press an open menu of the Programs page holds (`PurgeApp::pressed`).
const PAGE_MENU: Id = Id("PageMenu", 0);

pub struct PurgeApp {
    pub model: Model,
    pub view: View,
    pub focus: Focus<Id>,
    /// The controls the last frame declared.
    pub ctls: Vec<Ctl>,
    /// Their descriptions (`Ui::describe`).
    pub descs: Vec<(Id, String)>,
    /// The scrollbars the last frame drew, and the mouse on them (TK-4, `bars`).
    pub bars_drawn: Vec<crate::bars::Drawn>,
    pub bar_ptrs: crate::bars::Pointers,
    pub hover: Option<Id>,
    pub pressed: Option<Id>,
    pressed_copy_path: Option<Key>,
    pressed_removed_key: Option<Key>,
    menu_opening: u64,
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
    program_nodes: RefCell<programs::ProgramListNodes>,
    until: Option<Instant>,
    launched: Instant,
    frames: u32,
    pub script: Option<Script>,
    /// The file the next frame is written to.
    pub shot: Option<PathBuf>,
    shot_at_end: Option<PathBuf>,
    shot_as: Vec<ShotAs>,
    /// For the script: the modifiers a made-up click is held with, and high contrast as if the
    /// system had switched it on.
    pub fake_mods: Option<Mods>,
    pub hc_forced: Option<bool>,
    /// For the script: what a step's act leaves for its check.
    pub note: String,
    /// The last caret request sent to the host during a scripted walk.
    pub(crate) script_ime_focus: Option<Rect>,
    pub(crate) script_force_caret_mid: Option<Rect>,
    /// The exact request the Copy action would put on the Windows clipboard.
    pub(crate) script_copied_body: Option<String>,
    pub(crate) script_clipboard_ok: bool,
    pub(crate) script_hc_selection: bool,
    ime_editor: Option<Id>,
    /// The uninstall command a scripted More action would copy.
    pub(crate) script_copied_command: Option<String>,
    /// The URL a scripted program web search would open.
    pub(crate) script_web_search: Option<String>,
    /// The most recent composer shortcut result, separate from the walk's saved request body.
    pub(crate) script_review_shortcut_error: Option<&'static str>,
    pub(crate) script_history_frame: Option<(f32, f32, f32)>,
    pub(crate) script_history_capture: Option<f32>,
    pub(crate) script_saved_review: Option<purge_ui_model::leftovers::LeftoversModel>,
    /// For the script: the Windows page a hint's "Open Settings" would have opened (the walk
    /// opens nothing).
    pub opened_page: Option<&'static str>,
    /// A `--script` run (the script itself is taken out of `script` while a step acts).
    scripted: bool,
    pub visited: Vec<Id>,
    store: Store,
    settings_worker: Option<SettingsWorker>,
    /// M4-LEFTOVERS-UI: where the "Always keep" rules are saved.
    keep_file: crate::keep_file::KeepFile,
    saved: Prefs,
    /// Whether the window's place is remembered, and from the start on, its placer.
    remember_place: bool,
    place: Option<Placer>,
    shutdown: Option<Shutdown>,
    prefs_close_offered: bool,
    close_quiesced: bool,
    timed_watchdog: Option<std::sync::Arc<crate::TimedWatchdog>>,
    shutdown_notice_until: Option<Instant>,
    assist_settings_active: bool,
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
    pub history_contrast_check: Option<Result<String, String>>,
    pub review_bounds_check: Option<Result<(), String>>,
    /// Painted focus geometry for the scripted delete-checkbox checks.
    pub delete_outline_check: Option<Result<String, String>>,
    /// Painted hover fill check while hovering a Leftovers item or group checkbox.
    pub leftovers_hover_check: Option<Result<String, String>>,
    /// For the walk: the last frame's reading of the open title-row search (every text whole,
    /// the card inside the window, the contrast frame), from `script_steps::search_frame`.
    pub search_frame_check: Option<Result<String, String>>,
    /// Scripted wrap checks, including geometry and painted line ends in Details.
    pub details_wrap_check: Option<Result<String, String>>,
    /// Scripted measurements of Assistant cards drawn with a separate viewport.
    pub assistant_layout_check: Option<Result<String, String>>,
    pub(crate) script_prefs_retry: Option<bool>,
    pub(crate) script_prefs_frame: Option<Result<String, String>>,
    pub(crate) script_prefs_size: Option<(f32, f32)>,
    pub(crate) script_prefs_exit: Option<bool>,
    /// UI-FULLFROST: the keys of the look in force and what they were made for (the palette,
    /// Bold's wash).
    glass_keys: Option<(Palette, bool, crate::glass::Keys)>,
    /// The folder the Windows folder dialog of a forced removal chose (M4 F2), handed over from
    /// the dialog's thread: `Some(None)` when it was cancelled.
    picked_folder: std::sync::Arc<std::sync::Mutex<Option<Option<PathBuf>>>>,
    pub(crate) scripted_folder: Option<PathBuf>,
    /// The folder dialog was opened by "Scan a folder…" or the sheet's "Change…" (Programs
    /// step 3), not by the force dialog's "Browse…".
    picking_for_intake: bool,
    /// UI-LEVEL: this run's arguments, handed to the copy "Restart normally" starts.
    args: Vec<String>,
    /// For the walk: what "Restart normally" answers instead of starting Purge again (`Ok`: the
    /// shell took it), and how often it was asked. The walk starts nothing and closes nothing.
    pub fake_relaunch: Result<(), String>,
    pub relaunch_asked: u32,
    /// The answers of the updater's threads.
    update_answers: (
        std::sync::mpsc::Sender<crate::update::Msg>,
        std::sync::mpsc::Receiver<crate::update::Msg>,
    ),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shutdown {
    Waiting {
        deadline: Instant,
        interactive: bool,
    },
    Confirm,
    PrefsFailure,
    Exit,
}

#[derive(Default)]
struct PrefsShutdown {
    saving: bool,
    failed: bool,
}

impl Shutdown {
    fn advance(
        self,
        now: Instant,
        pending: bool,
        notice: Option<Instant>,
        prefs: PrefsShutdown,
    ) -> Self {
        match self {
            // The settings worker reports its bounded attempt even after the Assistant deadline.
            Self::Waiting {
                interactive: true, ..
            } if prefs.saving => self,
            Self::Waiting {
                interactive: true, ..
            } if prefs.failed => Self::PrefsFailure,
            Self::Waiting {
                deadline,
                interactive,
            } if pending && now >= deadline => {
                if interactive {
                    Self::Confirm
                } else {
                    Self::Exit
                }
            }
            Self::Waiting { deadline, .. }
                if !pending && (now >= deadline || notice.is_none_or(|until| now >= until)) =>
            {
                Self::Exit
            }
            state => state,
        }
    }

    fn choose(close: bool) -> Option<Self> {
        close.then_some(Self::Exit)
    }
}

#[cfg(test)]
mod shutdown_tests {
    use super::*;

    #[test]
    fn final_preference_failure_keeps_interactive_close_open_for_retry_or_exit() {
        use std::fs::{self, OpenOptions};
        use std::os::windows::fs::OpenOptionsExt;
        let temp = crate::mcp_bridge::tests::Profile::new();
        let path = temp.outbox().with_file_name("ui-settings.ini");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let old = Prefs::default();
        fs::write(&path, old.text()).unwrap();
        let changed = Prefs {
            backdrop: !old.backdrop,
            ..old
        };
        let blocked = OpenOptions::new()
            .read(true)
            .share_mode(0x3)
            .open(&path)
            .unwrap();
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path.with_extension("ini.lock"))
            .unwrap();
        lock.lock().unwrap();
        let (worker, thread) = SettingsWorker::start(Store::at(path.clone())).unwrap();
        worker.send(SettingsWork::Save(PrefChanges::between(&old, &changed)));
        let waiting = Shutdown::Waiting {
            deadline: Instant::now(),
            interactive: true,
        };
        let decision = |failed| {
            waiting.advance(
                Instant::now(),
                false,
                None,
                PrefsShutdown {
                    saving: worker.saving(),
                    failed,
                },
            )
        };
        assert_eq!(
            decision(false),
            waiting,
            "close must wait for the final save result"
        );
        drop(lock);
        let await_save = || {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if let Some(SettingsDone::Saved { result, .. }) = worker.completed().next() {
                    return result;
                }
                assert!(Instant::now() < deadline, "no final result");
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        assert!(await_save().is_err());
        assert_eq!(
            decision(true),
            Shutdown::PrefsFailure,
            "show the failure before closing"
        );
        assert_eq!(
            decision(false),
            Shutdown::Exit,
            "a second close can leave the failed save"
        );
        assert_eq!(Store::at(path.clone()).load(), old);
        drop(blocked);
        worker.send(SettingsWork::Retry);
        assert_eq!(decision(true), waiting);
        await_save().unwrap();
        assert_eq!(decision(false), Shutdown::Exit);
        assert_eq!(Store::at(path).load(), changed);
        drop(worker);
        thread.join().unwrap();
    }

    #[test]
    fn close_waits_for_save_or_clear_and_only_explicit_confirmation_can_exit_at_the_deadline() {
        let now = Instant::now();
        let deadline = now + Duration::from_secs(8);
        let waiting = Shutdown::Waiting {
            deadline,
            interactive: true,
        };
        assert_eq!(
            waiting.advance(now, true, None, PrefsShutdown::default()),
            waiting
        );
        let prompt = waiting.advance(deadline, true, None, PrefsShutdown::default());
        assert_eq!(prompt, Shutdown::Confirm);
        assert_eq!(
            prompt.advance(
                deadline + Duration::from_secs(1),
                true,
                None,
                PrefsShutdown::default()
            ),
            prompt
        );
        assert_eq!(Shutdown::choose(false), None);
        assert_eq!(Shutdown::choose(true), Some(Shutdown::Exit));
        assert_eq!(
            waiting.advance(now, false, None, PrefsShutdown::default()),
            Shutdown::Exit
        );
        let automatic = Shutdown::Waiting {
            deadline,
            interactive: false,
        };
        assert_eq!(
            automatic.advance(now, true, None, PrefsShutdown::default()),
            automatic
        );
        assert_eq!(
            automatic.advance(deadline, true, None, PrefsShutdown::default()),
            Shutdown::Exit
        );
    }
}

#[cfg(test)]
mod prefs_tests {
    use super::*;
    use purge_rpc::methods::RestorePoint;
    use purge_ui_model::pipeline::AfterUninstall;

    #[test]
    fn merge_changed_copies_each_field_and_preserves_unchanged_overrides() {
        let old = Prefs::default();
        // Keep this exhaustive: adding a field requires adding a case below.
        let Prefs {
            theme: _,
            preset: _,
            backdrop: _,
            sidebar_icons: _,
            kept: _,
            records_bar_seen: _,
            prefer_quiet: _,
            restore_point: _,
            after_uninstall: _,
            show_weak: _,
            other_profiles: _,
            watch: _,
            update_check: _,
            sort: _,
        } = old;
        type Change = (&'static str, fn(&mut Prefs));
        let changes: &[Change] = &[
            ("theme", |p| p.theme = ThemeChoice::Light),
            ("preset", |p| p.preset = Preset::Blue),
            ("backdrop", |p| p.backdrop = true),
            ("sidebar_icons", |p| p.sidebar_icons = Some(true)),
            ("kept", |p| p.kept.strength = Some(42)),
            ("records_bar_seen", |p| p.records_bar_seen = true),
            ("prefer_quiet", |p| p.prefer_quiet = false),
            ("restore_point", |p| p.restore_point = RestorePoint::Off),
            ("after_uninstall", |p| {
                p.after_uninstall = AfterUninstall::Ask
            }),
            ("show_weak", |p| p.show_weak = true),
            ("other_profiles", |p| p.other_profiles = true),
            ("watch", |p| p.watch = false),
            ("update_check", |p| p.update_check = false),
            ("sort", |p| p.sort = Some((SortKey::Size, true))),
        ];
        for (index, (name, change)) in changes.iter().enumerate() {
            let mut new = old;
            change(&mut new);
            assert_ne!(new, old, "{name} must differ from the default");
            let mut saved = old;
            for (other, (_, change_other)) in changes.iter().enumerate() {
                if other != index {
                    change_other(&mut saved);
                }
            }
            let mut expected = saved;
            change(&mut expected);
            PrefChanges::between(&old, &new).apply(&mut saved);
            assert_eq!(saved, expected, "{name}");
        }
    }

    #[test]
    fn watch_survives_store_reload_in_both_directions() {
        let profile = crate::mcp_bridge::tests::Profile::new();
        let path = profile.outbox().with_file_name("ui-settings.ini");
        let mut store = Store::at(path.clone());
        let mut old = store.load();
        assert!(old.watch);
        for expected in [false, true] {
            let mut new = old;
            new.watch = expected;
            store.save(PrefChanges::between(&old, &new)).unwrap();
            let mut unrelated = new;
            unrelated.show_weak = !new.show_weak;
            store.save(PrefChanges::between(&new, &unrelated)).unwrap();
            let mut fresh = Store::at(path.clone());
            let loaded = fresh.load();
            assert_eq!(loaded.watch, expected);
            assert_eq!(loaded.start_values(true).watch, Some(expected));
            old = loaded;
            store = fresh;
        }
        std::fs::remove_file(path).unwrap();
    }
}

/// The folder field of a forced removal (M4 F2).
const FORCE_PATH: Id = screens::FORCE_PATH;

/// "Always keep" (M4 F6) when `keep.json` could not be read: it is left as it is.
const KEEP_UNREADABLE: &str = "keep.json could not be read, so Purge keeps it as it is and makes no rule. Fix or delete the file to make rules again.";
const KEEP_FULL: &str = "There are too many \"Always keep\" rules. Remove some in Settings first.";
const KEEP_NOT_SAVED: &str = "The rule applies now but could not be saved for next time.";

impl PurgeApp {
    pub fn new(o: Options, settings_worker: Option<SettingsWorker>) -> PurgeApp {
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
            if let Ok(root) = o.store.assistant_directory() {
                model.assist.use_assistant_folder(root);
            }
            match o.store.read_assistant() {
                Ok(settings) => model.assist.settings = settings,
                Err(error) => model.assist.note_settings_failure(&error),
            }
            model.assist.persisted = Some(o.store.clone());
            Self::reconcile_assistant_at_start(o.store.clone());
        }
        // The scripted walk starts with the one-time bar answered, so the Programs page's earlier
        // steps keep the layout they were written for; its records steps show it again
        // (`script_steps::records_steps`).
        model.records = crate::model::Records::new(
            crate::clock::now,
            move |id| probe(id),
            o.prefs.records_bar_seen || o.script,
        );
        // The old Leftovers page is the Uninstall page's review (`go`).
        model.page = if o.page == Page::Leftovers {
            Page::Pipeline
        } else {
            o.page
        };
        model.level = o.level;
        // The Leftovers page applies Always keep rules and sends their digests when binding a plan.
        let keep = o.keep.load();
        model.flow.leftovers.set_keep_rules(keep);
        let mut view = View::new();
        view.scroll_page = Some(model.page);
        view.title_search.recent = o.store.load_recent_searches();
        if let Some(e) = model.assist.settings.active() {
            view.assist
                .edit(screens::assist::ADDRESS)
                .field
                .set_text(&e.address);
            view.assist.model_combo.set_text(&e.model);
            view.assist
                .edit(screens::assist::NAME)
                .field
                .set_text(&e.name);
        }
        view.dev |= o.script;
        PurgeApp {
            model,
            view,
            focus: Focus::new_indexed(),
            ctls: Vec::new(),
            descs: Vec::new(),
            bars_drawn: Vec::new(),
            bar_ptrs: crate::bars::Pointers::new(),
            hover: None,
            pressed: None,
            pressed_copy_path: None,
            pressed_removed_key: None,
            menu_opening: 0,
            scope_start: None,
            pal: mdshared_ui::theme::LIGHT,
            hc: false,
            link_ink: None,
            pointer: (-1.0, -1.0),
            type_ahead: TypeAhead::new(),
            tree_sig: 0,
            program_nodes: RefCell::default(),
            until: o.seconds.map(|s| o.launched + Duration::from_secs(s)),
            launched: o.launched,
            frames: 0,
            script: o.script.then(|| Script::new(o.shots.clone())),
            shot: None,
            shot_at_end: o.shot_at_end,
            shot_as: o.shot_as,
            fake_mods: None,
            hc_forced: None,
            note: String::new(),
            script_ime_focus: None,
            script_force_caret_mid: None,
            script_copied_body: None,
            script_clipboard_ok: true,
            script_hc_selection: false,
            ime_editor: None,
            script_copied_command: None,
            script_web_search: None,
            script_review_shortcut_error: None,
            script_history_frame: None,
            script_history_capture: None,
            script_saved_review: None,
            opened_page: None,
            scripted: o.script,
            visited: Vec::new(),
            store: o.store,
            keep_file: o.keep,
            saved: o.saved,
            settings_worker,
            remember_place: o.remember_place,
            place: None,
            shutdown: None,
            prefs_close_offered: false,
            close_quiesced: false,
            timed_watchdog: o.timed_watchdog,
            shutdown_notice_until: None,
            assist_settings_active: o.page == Page::Settings,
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
            history_contrast_check: None,
            review_bounds_check: None,
            delete_outline_check: None,
            leftovers_hover_check: None,
            search_frame_check: None,
            details_wrap_check: None,
            assistant_layout_check: None,
            script_prefs_retry: None,
            script_prefs_frame: None,
            script_prefs_size: None,
            script_prefs_exit: None,
            // UI-FULLFROST.
            glass_keys: None,
            picked_folder: Default::default(),
            scripted_folder: None,
            picking_for_intake: false,
            args: o.args,
            fake_relaunch: Ok(()),
            relaunch_asked: 0,
            update_answers: std::sync::mpsc::channel(),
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
        let backdrop =
            tokens::allowed_backdrop(crate::look::backdrop(self.model.prefs.backdrop), hc);
        cx.set_backdrop(backdrop, &self.pal);
        cx.request_redraw_all();
    }

    fn take_settings_results(&mut self, cx: &mut Cx<'_, ()>) {
        let Some(worker) = &self.settings_worker else {
            return;
        };
        let results: Vec<_> = worker.completed().collect();
        for result in results {
            match result {
                SettingsDone::Saved { result, .. } => self.prefs_save_result(cx, result.is_ok()),
                SettingsDone::Recent(result) => self.view.title_search.recent_read(result),
                SettingsDone::Remembered { query, result } => {
                    self.view.title_search.recent_remembered(query, result);
                }
                SettingsDone::Cleared(Ok(searches)) => {
                    self.view.title_search.recent_cleared(searches);
                    self.toast(cx, "Recent searches cleared.");
                }
                SettingsDone::Cleared(Err(error)) => {
                    eprintln!("Purge: recent searches could not be cleared ({error})");
                    self.toast(cx, "Could not clear recent searches.");
                }
            }
        }
    }

    pub(crate) fn prefs_save_result(&mut self, cx: &mut Cx<'_, ()>, saved: bool) {
        let failed = !saved;
        let was_failed = std::mem::replace(&mut self.view.prefs_save_failed, failed);
        if saved {
            self.prefs_close_offered = false;
            if self.focus.is_focused(id("PrefsRetry")) {
                self.focus.focus(nav_id(self.model.page.dest()));
            }
        } else if was_failed {
            self.toast(cx, "Still could not save your settings.");
        }
        if failed != was_failed {
            self.view.page_dirty = true;
            cx.request_redraw_all();
        }
    }

    fn retry_prefs(&mut self, cx: &mut Cx<'_, ()>) {
        self.prefs_close_offered = false;
        if let Some(worker) = &self.settings_worker {
            worker.send(SettingsWork::Retry);
        } else if self.scripted
            && let Some(saved) = self.script_prefs_retry.take()
        {
            self.prefs_save_result(cx, saved);
        }
    }

    /// Changes the user's choices, applies them at once and saves them.
    pub fn set_prefs(&mut self, cx: &mut Cx<'_, ()>, prefs: Prefs) {
        if self.model.prefs == prefs {
            return;
        }
        let old = self.model.prefs;
        let looks =
            (prefs.preset, prefs.theme, prefs.backdrop) != (old.preset, old.theme, old.backdrop);
        // Only what changed is written over the saved settings: what the command line chose
        // for this run stays this run's.
        let changes = PrefChanges::between(&old, &prefs);
        changes.apply(&mut self.saved);
        self.model.prefs = prefs;
        let sample = self.model.sample();
        if prefs.start_values(sample) != old.start_values(sample) {
            self.model
                .flow
                .page
                .set_start_values(prefs.start_values(sample));
        }
        if let Some(worker) = &self.settings_worker {
            self.prefs_close_offered = false;
            worker.send(SettingsWork::Save(changes));
        }
        if looks {
            self.retheme(cx);
        }
        cx.request_redraw_all();
    }

    pub fn set_preset(&mut self, cx: &mut Cx<'_, ()>, preset: Preset) {
        let p = Prefs {
            preset,
            ..self.model.prefs
        };
        self.set_prefs(cx, p);
    }

    pub fn set_backdrop(&mut self, cx: &mut Cx<'_, ()>, backdrop: bool) {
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

    /// The sidebar's collapse control: icons only, or labels; remembered from now on. The
    /// selection stays, and the keyboard stays on the control.
    pub fn toggle_sidebar(&mut self, cx: &mut Cx<'_, ()>) {
        let now = self.look_at(cx.size().0).rail_icons;
        let p = Prefs {
            sidebar_icons: Some(!now),
            ..self.model.prefs
        };
        self.set_prefs(cx, p);
    }

    /// The shell's measures at a window `width` wide (DIP): the theme's, with the sidebar as the
    /// user left it or, while they have not chosen, collapsed below 1200 (`ui::Look`).
    pub fn look_at(&self, width: f32) -> Look {
        let prefs = &self.model.prefs;
        Look::of(prefs.theme, Look::collapsed(prefs.sidebar_icons, width))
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
            || (self.view.pmodal.is_some() && self.model.page == Page::Programs)
            || (self.view.ask.is_some() && self.model.page.dest() == crate::model::Dest::Uninstall)
    }

    /// Whether a press, a release, a wheel turn or the pointer at `x, y` is passed over: it is
    /// on a page still coming in, which is a picture moving into place, not the controls the
    /// page declared. Not while something open over the page takes the pointer.
    fn blocked(&self, cx: &Cx<'_, ()>, x: f32, y: f32) -> bool {
        if !self.view.page_tx.running() || self.overlay() || self.view.dds.open().is_some() {
            return false;
        }
        let (w, h) = cx.size();
        let lk = self.look_at(w);
        let rail_w = self.view.shown_rail.unwrap_or(lk.rail_w);
        // The page's part of the content card: the status strip under it is chrome.
        x >= rail_w && y >= lk.title_h && x < w && y < h - screens::STRIP_H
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
    /// page only its own controls answer. Text takes no pointer, but for the sidebar's labels
    /// and tooltip, which hold themselves under the pointer and cover the page.
    pub(crate) fn hit(&self, x: f32, y: f32) -> Option<&Ctl> {
        let overlay = self.overlay();
        for c in self.ctls.iter().rev() {
            if !(c.rect.w > 0.0 && c.rect.h > 0.0 && c.rect.contains(x, y) && (c.modal || !overlay))
            {
                continue;
            }
            if c.disabled {
                // Disabled child action buttons on a removed row swallow the pointer so a click
                // never falls through to the row underneath and toggles its selection.
                if matches!(c.id.0, "RemovedCheck" | "RemovedDismiss") {
                    return None;
                }
                continue;
            }
            if screens::holds_pointer(c.id)
                || screens::shows_tip(c.id)
                || c.id.0 == "AssistServiceRow"
                || !matches!(c.role, Role::Text | Role::Live | Role::Progress(_))
            {
                return Some(c);
            }
        }
        None
    }

    /// Keeps the focus scope in step with what is open over the page: opening the confirmation
    /// puts the keyboard on "Not now", and closing it gives the keyboard back to where it was.
    fn sync_scope(&mut self) {
        self.close_stale_menu();
        let want = self.overlay();
        let open = self.focus.scope() == Some(SCOPE);
        // Whether what is open is the dropped-target sheet, whose scope is its `Sheet`'s (TK-14).
        let mut sheet = false;
        let start = if self.model.assist.shutdown_prompt() {
            Some(screens::assist::CLOSE)
        } else if self.model.flow.confirm.is_some() {
            Some(id("ConfirmNotNowButton"))
        } else if self.model.flow.elevation.showing().is_some() {
            Some(id("DialogCloseButton"))
        } else if self.model.flow.takeover.is_some() {
            Some(id("TakeoverNotNowButton"))
        } else if self.model.force_folder_open() {
            // M4 F2: the folder dialog starts in its field.
            Some(FORCE_PATH)
        } else if matches!(
            self.model.assist.dialog,
            Some(crate::link::assist::Dialog::ProviderPicker)
        ) && !self.model.flow.dialog_open()
        {
            Some(screens::assist::PICKER)
        } else if self.model.flow.force.is_some() || self.model.assist.dialog.is_some() {
            // M4 F1: "Not now" is where the keyboard starts, as in every dialog of Purge's.
            Some(id("DialogCloseButton"))
        } else if self.view.ask.is_some() {
            // Step 4: the Uninstall page's questions start on Cancel.
            Some(id("AskCancelButton"))
        } else {
            // Programs step 3: Back, Cancel or Close of what is open over the page.
            sheet = matches!(self.view.pmodal, Some(crate::view::ProgramsModal::Drop(_)));
            self.view
                .pmodal
                .as_ref()
                .map(crate::view::ProgramsModal::start)
        };
        // One dialog directly after another: the keyboard starts over on the new one, never on
        // a control of the one before.
        if want && open && start != self.scope_start {
            self.close_scope();
        }
        let open = self.focus.scope() == Some(SCOPE);
        if want && !open {
            if self.model.flow.force.is_some() {
                self.view.toast = None;
            }
            if start == Some(FORCE_PATH)
                && let Some(d) = &self.model.flow.force
            {
                // A folder dialog that opens starts with its text: empty, or the refused path.
                let _ = self.view.force_input.cancel();
                self.view.force_path.set_text(d.start_text());
                self.view.force_path.select_all();
            }
            if sheet {
                // TK-14: the sheet opens its scope (`flyout::open_scope`) on Cancel.
                self.view.sheet = Some(Sheet::open(&mut self.focus, SCOPE, start));
            } else {
                match start {
                    Some(on) => self.focus.push_scope_on(SCOPE, on),
                    None => self.focus.push_scope(SCOPE),
                }
            }
            self.scope_start = start;
        } else if !want && open {
            self.close_scope();
            self.scope_start = None;
        }
    }

    /// Closes the scope of what is open over the page, giving the keyboard back to where it was:
    /// the sheet's through its model (`flyout::close_scope`), any other dialog's directly.
    fn close_scope(&mut self) {
        let closed = match self.view.sheet.take() {
            Some(mut s) => s.close(&mut self.focus),
            None => false,
        };
        if !closed && self.focus.scope() == Some(SCOPE) {
            self.focus.pop_scope();
        }
    }

    /// The open sheet's model while the Programs page shows it (TK-14).
    fn sheet_mut(&mut self) -> Option<&mut Sheet<Id>> {
        if self.model.page == Page::Programs {
            self.view.sheet.as_mut()
        } else {
            None
        }
    }

    pub(crate) fn close_dropdowns(&mut self) -> bool {
        let mut any = false;
        for dd in DD_ALL {
            if let Some(d) = self.view.dds.get(dd) {
                any |= d.close();
            }
        }
        any
    }

    /// Lets go of every press in hand with no change where the pointer is: the button pressed,
    /// every pane's scrollbar (its thumb or its paging track), the
    /// drop-downs, the title row's search (its list's press, its field's drag and menu) and
    /// the Programs filter field (its drag and its menu). For a press the window lost, and a press passed
    /// over on a page coming in. True when anything was held.
    fn let_go(&mut self) -> bool {
        self.pressed_copy_path = None;
        self.pressed_removed_key = None;
        let mut ended = self.pressed.take().is_some();
        ended |= self.bar_ptrs.cancel();
        for dd in DD_ALL {
            if let Some(d) = self.view.dds.get(dd) {
                ended |= d.cancel();
            }
        }
        ended |= self.view.title_search.widget.cancel();
        ended |= self.view.title_search.input.cancel();
        let dragging = self.view.search_input.is_dragging();
        ended |= self.view.search_input.cancel() || dragging;
        // M4 F2: the folder field of a forced removal.
        let dragging = self.view.force_input.is_dragging();
        ended |= self.view.force_input.cancel() || dragging;
        ended |= self.view.assist.cancel();
        ended |= self.view.assist.release_body();
        // Plan step 5: the History timeline's press or pan.
        ended |= screens::history::cancel(&mut self.view);
        // TK-14: the sheet drops a press under way.
        ended |= self.view.sheet.as_mut().is_some_and(Sheet::cancel);
        // Programs step 3: an open menu closes with the press it might have held.
        ended |= self.close_menu(false);
        ended
    }

    /// Gives one event to the pointers of the scrollbars the last frame drew (TK-4,
    /// `scroll::BarPointer`): a press on a thumb takes it and a drag moves the pane at once, a
    /// press on a track pages it towards the press and, held, repeats on the bar's timer, and a
    /// lost press, the window's focus going or a new scale let go. True when the event was a
    /// bar's (`BarOutcome::over`): it reaches nothing under the bar, and the row under the
    /// pointer is no longer hot. A bar is live while what it was drawn in takes the pointer: a
    /// page's bars not while a dialog or a drop-down's menu is open over them, or
    /// once the page it was drawn on is gone; the bars of what is open over the page while it
    /// is (`Drawn::modal`). One that is not lets go of whatever it held.
    fn bar_event(&mut self, cx: &mut Cx<'_, ()>, event: &Event) -> bool {
        use crate::bars::Pane;
        use mdshared_ui::viewport::Viewport;
        if !matches!(
            event,
            Event::Press { .. }
                | Event::Release { .. }
                | Event::PointerMove { .. }
                | Event::PointerLeave
                | Event::Focus(false)
                | Event::PressLost { .. }
                | Event::Scale(_)
        ) {
            return false;
        }
        let mut taken = false;
        for pane in Pane::ALL {
            let live = self.live_bar(pane);
            let ptr = self.bar_ptrs.get_mut(pane);
            let Some(d) = live else {
                // A bar that is gone (its content fits now, a popup opened over it) still gets
                // the moves and the release of a press it held: the toolkit keeps a vanished
                // thumb's press, and takes no hover meanwhile, until the release (PR #262).
                // Any other event lets go.
                let redraw = if matches!(event, Event::Release { .. } | Event::PointerMove { .. }) {
                    let mut vp = Viewport::new((0.0, 0.0), (0.0, 0.0));
                    let out = ptr.input_event(cx, &mut vp, (None, None), event);
                    taken |= out.over;
                    out.redraw()
                } else {
                    ptr.cancel()
                };
                if redraw {
                    self.view.page_dirty = true;
                    cx.request_redraw_all();
                }
                continue;
            };
            let scroll = pane_scroll(&mut self.view, pane);
            let mut vp = Viewport::new((0.0, f64::from(d.content)), (0.0, f64::from(d.view)));
            vp.offset.1 = scroll.target_f64();
            let out = ptr.input_event(cx, &mut vp, d.bars, event);
            if out.scrolled {
                let to = vp.at().1;
                if ptr.dragging().is_some() {
                    scroll.jump_to(to, d.content, d.view);
                } else {
                    scroll.scroll_to(to, d.content, d.view);
                }
            }
            if out.redraw() {
                self.view.page_dirty = true;
            }
            taken |= out.over;
        }
        if taken && matches!(event, Event::PointerMove { .. }) {
            // The pointer is on a bar (or drags one): nothing beneath it is hot.
            if self.hover.is_some() || self.view.list.hot.is_some() {
                self.hover = None;
                self.view.list.hot = None;
                self.view.page_dirty = true;
                cx.request_redraw_all();
            }
            cx.set_cursor(Cursor::Default);
        }
        if taken && let Event::PointerMove { x, y } = event {
            self.pointer = (*x, *y);
        }
        taken
    }

    /// The bar of `pane` the last frame drew, while it is live (`bar_event`): not under a
    /// drop-down's or a page's menu, a page's bar only while no dialog is over it and its page
    /// is still the one shown, a dialog's only while a dialog is open.
    fn live_bar(&self, pane: crate::bars::Pane) -> Option<crate::bars::Drawn> {
        let popup = self.view.dds.open().is_some() || self.view.menu.is_some();
        let overlay = self.overlay();
        let page = self.model.page;
        self.bars_drawn
            .iter()
            .rev()
            .find(|d| d.pane == pane)
            .copied()
            .filter(|d| {
                !popup
                    && (if overlay {
                        d.modal
                    } else {
                        !d.modal && d.page == page
                    })
            })
    }

    /// Answers a bar's repeat timer (a held track pages again). True when `name` was one. A
    /// bar no longer live (`live_bar`: a popup or dialog opened, or the page changed while the
    /// track was held) lets go instead of paging what is now there.
    fn bar_timer(&mut self, cx: &mut Cx<'_, ()>, name: &str) -> bool {
        use crate::bars::Pane;
        use mdshared_ui::viewport::Viewport;
        let Some(pane) = Pane::ALL.into_iter().find(|p| p.timer() == name) else {
            return false;
        };
        let Some(d) = self.live_bar(pane) else {
            if self.bar_ptrs.get_mut(pane).cancel() {
                self.view.page_dirty = true;
                cx.request_redraw_all();
            }
            return true;
        };
        let scroll = pane_scroll(&mut self.view, pane);
        let mut vp = Viewport::new((0.0, f64::from(d.content)), (0.0, f64::from(d.view)));
        vp.offset.1 = scroll.target_f64();
        let out = self
            .bar_ptrs
            .get_mut(pane)
            .on_timer(cx, &mut vp, d.bars, name);
        if out.scrolled {
            scroll.scroll_to(vp.at().1, d.content, d.view);
        }
        if out.redraw() {
            self.view.page_dirty = true;
        }
        true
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
        self.force_shown() && self.model.force_folder_open() && self.view.force_field.is_some()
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
        if ime_owns_key(&v.force_path, &v.force_input, focused, event) {
            return true;
        }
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

    /// "Browse…" of the folder dialog: the Windows folder dialog, off the UI thread; its answer
    /// comes back through [`Self::take_picked_folder`].
    fn browse_folder(&mut self, cx: &mut Cx<'_, ()>) {
        if self.scripted {
            self.note = if self.picking_for_intake {
                "intake folder picker"
            } else {
                "force folder picker"
            }
            .into();
            // Deliver the scripted choice through the same result path as the native picker.
            if let Ok(mut slot) = self.picked_folder.lock() {
                *slot = Some(self.scripted_folder.take());
            }
            self.take_picked_folder();
            return;
        }
        let wake = self.worker_wake(cx);
        let slot = self.picked_folder.clone();
        let started = platform::pick_folder_async(None, move |picked| {
            if let Ok(mut s) = slot.lock() {
                *s = Some(picked);
            }
            wake();
        });
        if !started {
            self.toast(cx, "A folder dialog is open already.");
        }
    }

    /// The folder the Windows dialog chose goes into the field, when the folder dialog is still
    /// open.
    fn take_picked_folder(&mut self) {
        let picked = self.picked_folder.lock().ok().and_then(|mut s| s.take());
        if self.picking_for_intake && picked.is_some() {
            // "Scan a folder…" or the sheet's "Change…" (Programs step 3).
            self.picking_for_intake = false;
            if let Some(Some(path)) = picked {
                self.intake_picked(path);
            }
            return;
        }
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
        if ime_owns_key(&v.search, &v.search_input, focused, event) {
            return true;
        }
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

    /// The Programs page's own "Filter this list" field, its text selected (it has no shortcut:
    /// Ctrl+F is the title row's search).
    pub fn focus_filter(&mut self) {
        self.go(Page::Programs);
        self.focus.focus(SEARCH);
        self.view.search.select_all();
    }

    /// Opens `page`. The old Leftovers page is the Uninstall page's last step: it opens the
    /// current review there, or Uninstall's idle state (docs/DESIGN_1_0.md, "Shell and
    /// navigation"). Nothing of the run, the queue, the ticks or a selected point changes.
    pub fn go(&mut self, page: Page) {
        let page = if page == Page::Leftovers {
            Page::Pipeline
        } else {
            page
        };
        self.model.page = page;
        self.sync_navigation();
    }

    fn sync_navigation(&mut self) {
        if self.model.page == Page::Leftovers {
            self.model.page = Page::Pipeline;
        }
        let page = self.model.page;
        if let Some(from) = self.view.scroll_page.replace(page)
            && from != page
        {
            self.view.set_keep_error(&self.model, None);
            self.sync_assist_page();
            self.close_title_search(true);
            self.close_dropdowns();
            self.close_menu(false);
            // Nothing held on the page left goes on over the next one: the list's scroll
            // thumb held through Ctrl+2, the search field's drag or its menu (review S2).
            self.let_go();
            self.view.switch_scroll_page(from, page);
            self.view.page_dirty = true;
            self.view.left_area = Rect::default();
            self.view.page_area = Rect::default();
            self.view.ev_area = Rect::default();
            self.view.details_area = Rect::default();
            self.view.run.log_area = Rect::default();
            self.view.history_reveal = None;
            self.view.settings_anchor = None;
            // A question of the page left is not answered on the next one.
            self.view.ask = None;
            self.view.reveal_leftover = None;
            self.view.reveal_program = None;
            self.model.assist.scroll_to_settings = false;
        }
        if page == Page::History
            && let Some(session) = self.model.history.open_cleanup.take()
        {
            self.view.history_reveal = Some(session);
            self.view.page_dirty = true;
        }
    }

    fn sync_inspectors(&mut self) {
        use crate::bars::Pane;
        if self.model.page == Page::Programs {
            let program = self
                .model
                .programs
                .view
                .details
                .as_ref()
                .map(|d| &d.program_id)
                .or_else(|| {
                    screens::assist::open_program_scan(&self.model)
                        .and_then(|_| self.model.flow.leftovers.program_id())
                });
            if self.view.details_program.as_ref() != program {
                self.view.details_program = program.cloned();
                self.view.details_scroll = Default::default();
                self.view.details_paging_focus = None;
                self.bar_ptrs.get_mut(Pane::Details).cancel();
            }
        } else if self.model.page == Page::Pipeline {
            let leftovers = &self.model.flow.leftovers;
            let generation = leftovers.scan_generation();
            if self.view.review_scan != generation {
                self.view.review_scan = generation;
                self.view.left_scroll = Default::default();
                self.bar_ptrs.get_mut(Pane::Left).cancel();
            }
            let item = generation.zip(leftovers.selected().copied());
            if self.view.evidence_item != item {
                self.view.evidence_item = item;
                self.view.ev_scroll = Default::default();
                self.bar_ptrs.get_mut(Pane::Evidence).cancel();
            }
        }
    }

    fn open_history_top(&mut self) {
        self.go(Page::History);
        self.view.history_reveal = None;
        self.view.left_scroll = Default::default();
        self.view.page_scroll = Default::default();
        self.view.page_dirty = true;
    }

    fn open_history_cleanup(&mut self, session: purge_model::exec::session::SessionId) {
        self.open_history_top();
        self.history_select(&session);
        self.model.history.page.select_when_loaded(&session);
        self.view.history_reveal = Some(session);
    }

    fn ask_uninstall(&mut self, cx: &mut Cx<'_, ()>) {
        if let Err(said) = self.model.ask_uninstall(false) {
            self.toast(cx, &said);
        }
    }

    /// The details pane's Uninstall: the program the pane shows, not the ticked set.
    fn ask_uninstall_shown(&mut self, cx: &mut Cx<'_, ()>) {
        let page = &self.model.programs.page;
        if let Some(reason) = page.current().and_then(|id| page.no_uninstaller(id)) {
            self.toast(cx, reason);
        } else if let Err(said) = self.model.ask_uninstall(true) {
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
        if self.programs_activate(cx, id) {
            return;
        }
        if let Some(dest) = screens::nav_dest(id.0) {
            self.go(dest.page());
            self.view.rail_tip_hidden = None;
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
                self.sort_changed(cx);
            }
            "UninstallButton" => self.ask_uninstall(cx),
            "DUninstallButton" => self.ask_uninstall_shown(cx),
            "ForceUnderstandBox" if self.force_shown() => self.model.flow_force_toggle(),
            "ForceBrowseButton" if self.force_live() => self.browse_folder(cx),
            "DialogPrimaryButton" if self.force_shown() => self.force_confirm(cx),
            "DialogCloseButton" if self.force_shown() => self.model.flow_force_close(),
            "DLocationText" => self.model.programs.command(ProgramCommand::OpenFolder),
            "NoticeDismiss" => {
                self.model.programs.page.dismiss_notice();
                self.model.programs.sync();
            }
            "ListNotSavedDismiss" => {
                self.model.programs.page.dismiss_list_not_saved();
                self.model.programs.sync();
            }
            // By the program the row showed (`Ctl::key`): Dismiss cannot be undone.
            "RemovedCheck" | "RemovedDismiss" => {
                let shown = match self.key_of(id) {
                    Some(Key::Program(p)) => Some(p),
                    _ => None,
                };
                let pr = &mut self.model.programs;
                pr.commit_removed_sel();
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
            "StopWaitingButton" => self.model.flow_stop_waiting(),
            // Step 4: the run's header and the review's questions.
            "PauseQueueButton" | "ResumeQueueButton" => {
                let paused = !self.model.flow.page.queue_paused();
                let r = self.model.flow.page.set_queue_paused(paused);
                self.model.flow.take(r);
            }
            "CancelRemainingButton" => {
                let names = self.model.flow.page.remaining_names();
                if !names.is_empty() {
                    self.view.ask = Some(crate::view::Ask::CancelRemaining(names));
                }
            }
            "SkipReviewButton" => self.view.ask = Some(crate::view::Ask::SkipReview),
            "AskCancelButton" => self.view.ask = None,
            "AskOkButton" => match self.view.ask.take() {
                Some(crate::view::Ask::CancelRemaining(_)) => {
                    let r = self.model.flow.page.cancel_remaining();
                    self.model.flow.take(r);
                }
                Some(crate::view::Ask::SkipReview) => {
                    self.model.flow.leftovers.skip_review();
                }
                // Only for the row it named: a list changed under the question (a rescan, a
                // new scan) asks nothing of another item.
                Some(crate::view::Ask::KeepItem(row, name)) => {
                    let same = self
                        .model
                        .flow
                        .leftovers
                        .item(&row)
                        .is_some_and(|i| i.display_name == name);
                    if same {
                        self.keep_always(cx, &row);
                    }
                }
                None => {}
            },
            "BackToReview" => {
                self.model.flow.leftovers.back_to_review();
                self.focus.focus(crate::ui::id("MoveButton"));
            }
            "OpenFolderButton" => {
                if self.model.flow.leftovers.is_sample() {
                    self.toast(cx, "Sample data: there is no folder to open.");
                } else if let Some(path) = self.model.flow.leftovers.detail().map(|d| d.path) {
                    let _ =
                        mdshared_ui::platform::reveal_in_file_manager(std::path::Path::new(&path));
                }
            }
            "CopyPathButton" => {
                let leftovers = &self.model.flow.leftovers;
                if let Some(Key::CopyPath(scan, candidate)) = self.key_of(id)
                    && leftovers.scan_identity() == Some(scan)
                    && leftovers.selected() == Some(&candidate)
                    && let Some(path) = leftovers.detail().map(|d| d.path)
                {
                    let copied = assist::write_dialog_clipboard(
                        &path,
                        self.scripted.then_some(self.script_clipboard_ok),
                        &mut self.script_copied_body,
                    );
                    self.toast(
                        cx,
                        if copied {
                            "Path copied"
                        } else {
                            "Purge could not copy the path."
                        },
                    );
                }
            }
            "WeakShowLink" => self.model.flow.leftovers.set_show_weak(true),
            // M4-EXT-UI: the Programs page's one-time bar about recording.
            "BarButton" if self.records_bar_shown() => {
                if let Some(bar) = self.model.records.page.programs_bar()
                    && let Some(action) = bar.action
                {
                    let r = self.model.records.page.programs_bar_action(action);
                    self.model.records.take(r);
                    // The card shows the run's progress.
                    self.go(Page::Settings);
                    self.view.settings_anchor = Some(screens::Anchor::Records);
                }
                self.records_bar_answered(cx);
            }
            "BarClose" if self.records_bar_shown() => {
                self.model.records.page.close_programs_bar();
                self.records_bar_answered(cx);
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
            "UpdateButton" => {
                let installed =
                    mdshared_app::updater::installed_files(&crate::update::APP).is_some();
                let busy = self.model.working();
                let after = self.model.update.begin(installed, busy);
                self.update_answered(cx, after);
            }
            "UpdateClose" => self.model.update.updates.dismiss(),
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
                    Some(g) => {
                        // A group with hidden weak matches shows them first and ticks nothing;
                        // the next click includes them (DESIGN_1_0 "Group header").
                        if let purge_ui_model::leftovers::GroupTick::Revealed(n) = l.toggle_group(g)
                        {
                            let (title, body) = purge_ui_model::leftovers::text::weak_revealed(n);
                            self.toast(cx, &format!("{title}. {body}"));
                        }
                    }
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
            "KeepAlwaysButton" => {
                let l = &self.model.flow.leftovers;
                if let Some(row) = l.selected().cloned() {
                    let name = l
                        .item(&row)
                        .map(|i| i.display_name.clone())
                        .unwrap_or_default();
                    self.view.ask = Some(crate::view::Ask::KeepItem(row, name));
                }
            }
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
                // The holder choice's scroll is not the wait's or the receipt's.
                self.view.page_scroll = scroll::SmoothScroll::new();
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
                // With another program waiting, Done goes on with the queue (the user's click,
                // as "Uninstall next"); otherwise back to Programs.
                let env = self.model.flow_env();
                let next_ready = self
                    .model
                    .flow
                    .page
                    .view(env)
                    .next
                    .is_some_and(|n| n.enabled);
                // When the next one cannot start yet (the queue paused, a step still going), its
                // card says why and holds Resume queue; Done then goes to Programs, the queue
                // waiting on the Uninstall page (its badge) rather than a click that stays put.
                if next_ready {
                    self.model.flow_next();
                } else {
                    self.go(Page::Programs);
                }
            }
            "OpenHistory" => {
                if let Some(Key::Session(session)) = self.key_of(id) {
                    self.open_history_cleanup(session);
                } else {
                    self.open_history_top();
                }
            }
            "OpenVault" | "OpenStorage" => self.go(Page::Quarantine),

            // History and Quarantine (UI-PAGES2).
            name if self.pages_activate(cx, name, n) => {}

            // Settings.
            "OpenQuarantine" => self.go(Page::Quarantine),
            // The sidebar's collapse control: the keyboard stays on it.
            "NavCollapse" => self.toggle_sidebar(cx),
            // The segmented row of Theme: option n (from 1) of the choice's list.
            THEME_CHOICE if n > 0 => self.set_theme(cx, ThemeChoice::at(n - 1)),
            "BackdropSwitch" => self.set_backdrop(cx, !self.model.prefs.backdrop),
            "PrefsRetry" if self.view.prefs_save_failed => self.retry_prefs(cx),
            // The Settings page's index: its section into view.
            "SettingsSection" if n > 0 => self.view.settings_section = Some(n - 1),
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
            "PrefUpdateSwitch" => {
                let p = Prefs {
                    update_check: !self.model.prefs.update_check,
                    ..self.model.prefs
                };
                self.set_prefs(cx, p);
            }
            // The walk reaches nothing outside the window.
            "CheckUpdates" if self.scripted => self.note = "looked for updates".into(),
            "CheckUpdates" => self.model.update.check(true),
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
                self.records_bar_answered(cx);
            }
            "RecordCancelButton" => {
                let r = self.model.records.page.cancel();
                self.model.records.take(r);
            }
            "RecordBarClose" => self.model.records.page.close_notice(),
            "ThirdPartyNoticesLink" => self.open_notices(cx),
            "ColourSwatch" => self.set_preset(cx, Preset::at(n.saturating_sub(1))),
            "MarkersExpander" => {
                self.model.settings.markers_open = !self.model.settings.markers_open
            }
            "CommandField" => self.open_title_search(cx),
            "ClearRecentSearches" => self.clear_recent_searches(cx),
            _ => {}
        }
        cx.request_redraw_all();
    }

    fn dropdown_changed(&mut self, cx: &mut Cx<'_, ()>, dd: Id, i: usize) {
        match dd {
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

    // ---- the pointer -------------------------------------------------------------------------

    fn pointer_move(&mut self, cx: &mut Cx<'_, ()>, x: f32, y: f32) {
        self.pointer = (x, y);
        if let Some(open) = self.view.dds.open()
            && let Some(d) = self.view.dds.get(open)
            && d.pointer(x, y)
        {
            cx.request_redraw_all();
        }
        // An open menu has the pointer: its row under it is lit, nothing under it is hot.
        if let Some(pm) = &mut self.view.menu {
            if pm.menu.pointer(x, y) {
                cx.request_redraw_all();
            }
            cx.set_cursor(Cursor::Default);
            return;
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
        if hover != self.hover || row != self.view.list.hot {
            if row != self.view.list.hot || self.on_page(hover) || self.on_page(self.hover) {
                self.view.page_dirty = true;
            }
            self.hover = hover;
            self.view.list.hot = row;
            cx.request_redraw_all();
        }
        cx.set_cursor(match hit {
            Some((screens::assist::MODEL, Role::Edit(_)))
                if self
                    .view
                    .assist
                    .model_combo
                    .hit(self.view.assist.model_area, x, y)
                    == mdshared_ui::combo::Hit::Arrow =>
            {
                Cursor::Default
            }
            Some((_, Role::Edit(_))) => Cursor::Text,
            Some((_, Role::Link)) => Cursor::Hand,
            _ => Cursor::Default,
        });
    }

    fn press(&mut self, cx: &mut Cx<'_, ()>, x: f32, y: f32, clicks: u32) {
        self.pressed_copy_path = None;
        self.pressed_removed_key = None;
        self.pointer = (x, y);
        self.focus.pointer_used();
        cx.request_redraw_all();
        // An open menu of the page takes the press: on it the press is its, elsewhere the menu
        // closes and the press acts on nothing.
        if let Some(pm) = &mut self.view.menu {
            if pm.menu.contains(x, y) {
                pm.menu.pointer(x, y);
                self.pressed = Some(PAGE_MENU);
            } else {
                self.close_menu(false);
            }
            return;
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
        // TK-14: while the dropped-target sheet is open only a press on its card is the
        // content's. A press on the scrim is ignored (TOOLKIT_ANSWERS TK-14: a stray click must
        // not drop the decision; Escape and Cancel close it), and one beside it acts on nothing.
        if let Some(s) = self.sheet_mut()
            && s.press(x, y) != SheetOutcome::Inside
        {
            self.pressed = None;
            return;
        }
        let Some(c) = self.hit(x, y).cloned() else {
            // The title row: drag the window, or maximize it on a double click.
            if y < self.look_at(cx.size().0).title_h && !self.overlay() {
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
        } else if c.id.0 == "RemovedTick" {
            self.focus.focus(Id("RemovedRow", c.id.1));
        } else if let Role::Entry(list) = c.role
            && self.ctls.iter().any(|l| l.id == id(list) && l.focusable)
        {
            // A press on a line of a read-only list the keyboard reaches (the run's log) puts
            // the keyboard on the list.
            self.focus.focus(id(list));
        }
        self.pressed = Some(c.id);
        if c.id == id("CopyPathButton") {
            self.pressed_copy_path = c.key.clone();
        }
        if matches!(
            c.id.0,
            "RemovedRow" | "RemovedTick" | "RemovedCheck" | "RemovedDismiss"
        ) {
            self.pressed_removed_key = c.key.clone();
        }
        match c.role {
            Role::List if c.id == LIST => self.press_list(cx, x, y),
            Role::Combo { .. } => {
                if let Some(d) = self.view.dds.get(c.id) {
                    d.press(c.rect, x, y);
                }
            }
            // The search field's own presses are its input's (`search_event`), before this.
            _ => {}
        }
    }

    fn press_list(&mut self, cx: &mut Cx<'_, ()>, x: f32, y: f32) {
        // A press on the list's scrollbar was the bar's (`bar_event`), before this.
        if self.model.page != Page::Programs || self.view.footprint {
            return;
        }
        let l = &self.view.list;
        let mods = self.fake_mods.unwrap_or(cx.mods());
        let pr = &mut self.model.programs;
        match l.row_at(x, y) {
            Some(painted_row) => {
                let Some(row) = l.painted.get(painted_row).and_then(|id| pr.row_of(id)) else {
                    return;
                };
                if mods.shift && l.painted.iter().ne(pr.rows.iter().map(|&i| &pr.all[i].id)) {
                    return;
                }
                // A click adds its row to the selection or takes it out, and the rows picked
                // before stay picked (the user's choice, 2026-12-02: several programs are picked
                // by clicking them one after another, no Ctrl needed). It is Ctrl+click, the
                // check box's own meaning, anywhere on the row; Shift+click adds the run from
                // the last click without dropping the rest. A press on empty space still clears.
                let mods = Mods { ctrl: true, ..mods };
                pr.click(row, mods);
                // The row clicked is the one inspected, ticked or unticked (step 3).
                pr.inspect_row(row);
            }
            // A press under the last row clears; one on the group above the rows ("Needs
            // attention", the list's label) changes nothing.
            None if !mods.ctrl && !mods.shift && y > l.area.y + l.lead - l.offset => {
                self.model.programs.sel_mut().clear()
            }
            None => {}
        }
    }

    fn release(&mut self, cx: &mut Cx<'_, ()>, x: f32, y: f32) {
        let copy_path = self.pressed_copy_path.take();
        let removed_key = self.pressed_removed_key.take();
        self.pointer = (x, y);
        cx.request_redraw_all();
        // TK-14: a release is the sheet's content's only when its press began on the card.
        if let Some(s) = self.sheet_mut()
            && s.release(x, y) != SheetOutcome::Inside
        {
            self.pressed = None;
            return;
        }
        let Some(pressed) = self.pressed.take() else {
            return;
        };
        if pressed == PAGE_MENU {
            let chosen = self.view.menu.as_mut().and_then(|pm| {
                (pm.menu.contains(x, y) && {
                    pm.menu.pointer(x, y);
                    true
                })
                .then(|| pm.menu.chosen())
                .flatten()
            });
            if let Some(chosen) = chosen {
                self.choose_menu(cx, chosen);
            }
            return;
        }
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
            && (over != id("CopyPathButton")
                || copy_path.is_some() && copy_path == self.key_of(over))
            && (!matches!(
                over.0,
                "RemovedRow" | "RemovedTick" | "RemovedCheck" | "RemovedDismiss"
            ) || (removed_key.is_some() && removed_key == self.key_of(over)))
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

    fn wheel(&mut self, cx: &mut Cx<'_, ()>, dx: f32, dy: f32, precise: bool) {
        let (x, y) = self.pointer;
        self.focus.pointer_used();
        if let Some(open) = self.view.dds.open() {
            if let Some(d) = self.view.dds.get(open)
                && d.wheel(x, y, -dy)
            {
                cx.request_redraw_all();
            }
            return;
        }
        if let Some(pm) = &mut self.view.menu {
            if pm.menu.contains(x, y) && pm.menu.scroll_by(-dy) {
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
            // So does the list of a dialog over Programs.
            if v.pmodal.is_some()
                && v.pdialog_area.contains(x, y)
                && v.pdialog_scroll
                    .scroll_by(-dy, v.pdialog_content, v.pdialog_area.h)
            {
                cx.request_redraw_all();
            }
            return;
        }
        let v = &mut self.view;
        let on_strip = self.model.page == Page::History
            && v.page_area.contains(x, y)
            && v.hist.layout.is_some_and(|l| l.strip.contains(x, y));
        let timeline_moved = if on_strip {
            let moved = v.hist.tl.wheel(f64::from(dx), f64::from(dy));
            if precise {
                // The host forwards touchpad deltas without a gesture-end event.
                if moved || v.hist.wheel_deadline.is_some() {
                    v.hist.wheel_deadline = Some(cx.now() + Duration::from_millis(120));
                }
                moved
            } else {
                v.hist.wheel_deadline = None;
                v.hist.tl.finish_wheel() || moved
            }
        } else {
            false
        };
        let moved = if timeline_moved {
            true
        } else if self.model.page == Page::Programs && v.list.area.contains(x, y) {
            let moved = v.list.wheel(dy);
            v.list.hot = None;
            moved
        } else if v.run.log_area.contains(x, y) {
            // The run's log (a feed: toward its end follows the end again).
            v.run.feed.scroll_by(f64::from(-dy))
        } else if v.ev_area.contains(x, y) {
            v.ev_scroll.scroll_by(-dy, v.ev_content, v.ev_area.h)
        } else if v.left_area.contains(x, y) {
            v.left_scroll.scroll_by(-dy, v.left_content, v.left_area.h)
        } else if v.page_area.contains(x, y) {
            v.page_scroll.scroll_by(-dy, v.page_content, v.page_area.h)
        } else if self.model.page == Page::Programs && v.details_area.contains(x, y) {
            v.details_scroll
                .scroll_by(-dy, v.details_content, v.details_area.h)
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

        self.focus.key_used();
        if self.model.flow.elevation.showing().is_some() && k.repeat && name == KeyName::Enter {
            return;
        }
        // Programs step 3: an open menu has the keys.
        if self.menu_key(cx, &name) {
            return;
        }
        if name == KeyName::F(10) && mods.shift && !mods.ctrl && !mods.alt && self.object_menu(None)
        {
            return;
        }
        if self.assist_modal_key(&name) {
            return;
        }
        // TK-14: the open sheet has the keys, unless a dialog of the flow stands over it: Escape
        // is its `Close` (Cancel's), the rest go to its content.
        let over_sheet = self.model.flow.dialog_open() || self.model.assist.dialog.is_some();
        if !over_sheet
            && let Some(s) = self.sheet_mut()
            && s.key(&name) == SheetOutcome::Close
        {
            self.close_modal();
            return;
        }

        if plain
            && self.model.flow.confirm.is_some()
            && self.view.dds.open().is_none()
            && self.confirm_scroll_key(&name)
        {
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
                if self.model.assist.shutdown_prompt() {
                    self.assist_close_dialog(cx, false);
                } else if self.model.flow.confirm.is_some() {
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
                } else if self.view.pmodal.is_some() && self.model.page == Page::Programs {
                    // Programs step 3: Escape closes the dialog (the sheet's is above).
                    self.close_modal();
                } else if self.view.ask.is_some() {
                    // Step 4: Escape is the question's Cancel.
                    self.view.ask = None;
                } else if self.model.page.dest() == crate::model::Dest::Uninstall
                    && self.model.flow.leftovers.locker_offers().is_some()
                {
                    // Step 4: Escape at the holder choice is "Back to review": the same ticks,
                    // no request to the broker (DESIGN_1_0 step 8; audit 23).
                    self.model.flow.leftovers.back_to_review();
                    self.focus.focus(id("MoveButton"));
                } else if self.view.file_hover.is_hovering() {
                    // The drop overlay: Escape cancels it, and the drop then lands nowhere.
                    self.cancel_drop(cx);
                } else if self.model.page == Page::History && self.view.hist.tl.cancel() {
                    // The timeline's press or pan, dropped without choosing or paging.
                } else if let Some(t) = self.view.rail_tip_shown {
                    // A collapsed sidebar row's label, under the pointer or the ring, goes
                    // first (WCAG 1.4.13: dismissable without moving either).
                    self.view.rail_tip_hidden = Some(t);
                } else if let Some(t) = self.view.page_tip_shown {
                    // An accent swatch's name, the same.
                    self.view.page_tip_hidden = Some(t);
                } else if self.focus.is_focused(SEARCH) {
                    if self.view.search.is_empty() {
                        self.focus.focus(LIST);
                    } else {
                        self.view.search.clear();
                        self.model.programs.set_query("");
                    }
                } else if self.removed_group_shown()
                    && self.focus.focused().is_some_and(Self::is_removed_group_ctl)
                    && !self.model.programs.page.removed_selected().is_empty()
                {
                    self.model.programs.clear_removed_selection();
                } else if self.model.page == Page::Programs && !self.model.programs.sel().is_empty()
                {
                    self.model.programs.sel_mut().clear();
                } else if self.removed_group_shown()
                    && !self.model.programs.page.removed_selected().is_empty()
                {
                    self.model.programs.clear_removed_selection();
                } else if matches!(self.model.page, Page::History | Page::Quarantine)
                    && self
                        .ctl(id("DeleteNowFlyout"))
                        .is_some_and(|c| a11y::clip(c.rect, self.view.page_area).is_some())
                    && self.model.quarantine.flyout.take().is_some()
                {
                    let owner = if self.model.page == Page::History {
                        "HDeleteNow"
                    } else {
                        "VDeleteNow"
                    };
                    self.focus.focus(id(owner));
                }
                return;
            }
            KeyName::Tab if !mods.ctrl && !mods.alt => {
                let from = self.focus.focused();
                self.focus.tab(mods.shift);
                if let Some(next) = self.focus.focused().filter(|next| Some(*next) != from) {
                    self.reveal_control(next);
                    if next.0 == "RemovedRow" {
                        self.sync_removed_focus(next);
                    }
                }
                if self.focus.is_focused(TITLE_SEARCH) {
                    self.open_title_search_from(cx, from);
                } else if from == Some(TITLE_SEARCH) {
                    self.close_title_search(false);
                }
                // A sidebar label Esc dismissed on keyboard focus shows again once the keyboard
                // comes back to its row (unless the pointer still rests on it).
                if from.is_some()
                    && self.view.rail_tip_hidden == from
                    && self.focus.focused() != from
                    && self.hover != from
                {
                    self.view.rail_tip_hidden = None;
                }
                return;
            }
            _ => {}
        }
        // The four places; focus goes with the page. Ctrl+5 and Ctrl+6 (the old Quarantine and
        // Settings) have no place now. Ctrl+K and Ctrl+F, the title row's search, are taken
        // before this (`title_search_event`), on every page.
        if !self.overlay()
            && mods.ctrl
            && !mods.alt
            && !mods.shift
            && let KeyName::Char(c @ '1'..='4') = name
        {
            let dest = Dest::ALL[c as usize - '1' as usize];
            self.go(dest.page());
            self.focus.focus(nav_id(dest));
            return;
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
        let Some(c) = self.ctl(fid).filter(|c| !c.disabled).cloned() else {
            return;
        };
        let press = plain && matches!(name, KeyName::Enter | KeyName::Space);
        if press {
            self.reveal_control(c.id);
        }
        if plain && self.dialog_list_key(c.id, &name) {
            return;
        }
        if plain && self.reading_scroll_key(&c, &name) {
            return;
        }
        match c.role {
            Role::Edit(_) if c.id == TITLE_SEARCH => {
                if plain && name == KeyName::Enter {
                    self.open_title_search(cx);
                }
            }
            // The folder field of a forced removal: Enter is the dialog's "Force remove".
            Role::Edit(_) if c.id == FORCE_PATH => {
                if plain && name == KeyName::Enter {
                    self.force_confirm(cx);
                }
            }
            // The editing keys were the field's input's (`search_event`); these are the rest.
            Role::Edit(_) if c.id == SEARCH && matches!(name, KeyName::Down | KeyName::Enter) => {
                // Down the list from the search field.
                self.focus.focus(LIST);
                if self.model.programs.sel().cursor().is_none()
                    && !self.model.programs.rows.is_empty()
                {
                    self.model.programs.sel_mut().select_only(0);
                }
            }
            Role::Edit(_) => {}
            // The run's log: the keys scroll it (every line is in the tree either way).
            // The History timeline: Left, Right, Home, End, Page Up and Page Down choose a point.
            Role::List if c.id == screens::history::TIMELINE => {
                if let Some(layout) = self.view.hist.layout {
                    let o = self.view.hist.tl.key(&layout, name.clone(), mods);
                    if o == mdshared_ui::timeline::Outcome::Selected
                        && let Some(key) = self.view.hist.tl.selected_key().cloned()
                    {
                        self.history_select(&key);
                    }
                }
            }
            Role::List if c.id == id("RunLog") => {
                if plain {
                    self.log_key(&name);
                }
            }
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
            // The sidebar (TK-2): Up, Down, Home and End move along its rows, the collapse row
            // last, without wrapping and without choosing (`Rail::key`). Enter or Space opens the
            // page (the tabs below) or collapses, and Left and Right fold the collapse control
            // (the expander below), as before.
            Role::Tab(_) | Role::Expander(_)
                if crate::rail::row_of(c.id).is_some()
                    && matches!(
                        name,
                        KeyName::Up | KeyName::Down | KeyName::Home | KeyName::End
                    ) =>
            {
                let rail = &mut self.view.rail;
                rail.focus(crate::rail::row_of(c.id));
                let to = (rail.key(&name) == RailOutcome::Moved)
                    .then(|| rail.focused())
                    .flatten()
                    .and_then(crate::rail::ctl_of);
                rail.focus(None);
                if let Some(to) = to.filter(|to| *to != c.id) {
                    // The keyboard moved it: the ring (and a collapsed row's label) shows.
                    self.focus.focus(to);
                    self.focus.key_used();
                    self.view.rail_tip_hidden = None;
                }
            }
            Role::Tab(_) => {
                if press {
                    self.activate(cx, c.id);
                }
            }
            Role::Item(_) | Role::Button
                if (c.id.0 == screens::TILE || c.id == screens::TILE_REST)
                    && matches!(
                        name,
                        KeyName::Left | KeyName::Right | KeyName::Up | KeyName::Down
                    ) =>
            {
                // The Footprint: the arrows go to the nearest tile that way (TK-11).
                self.tile_key(c.id, &name);
            }
            Role::Item(_) if c.id.0 == screens::TILE => {
                if press {
                    self.activate(cx, c.id);
                }
            }
            Role::Item(_) if c.id.0 == "RemovedRow" => {
                self.removed_row_key(cx, c.id, &name, mods);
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
                            // The keyboard moved it: the ring stays.
                            self.focus.focus(to);
                            self.focus.key_used();
                            self.reveal_control(to);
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
                // A radio group: Up and Down move as Left and Right do.
                let along = match name {
                    KeyName::Up => KeyName::Left,
                    KeyName::Down => KeyName::Right,
                    _ => name.clone(),
                };
                if plain && let Some(to) = segments::selector_key(at, same.len(), &along) {
                    // The keyboard moved it: the ring stays.
                    self.focus.focus(same[to]);
                    self.focus.key_used();
                    self.reveal_control(same[to]);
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
            _ => {}
        }
    }

    fn reveal_control(&mut self, id: Id) -> Option<Rect> {
        self.reveal_control_rect(id, None)
    }

    fn reveal_control_rect(&mut self, id: Id, caret: Option<Rect>) -> Option<Rect> {
        use mdshared_ui::viewport::Viewport;
        let ctl = self.ctl(id)?;
        let mut rect = caret.unwrap_or(ctl.layout_rect);
        let targets = ctl.scroll_targets;
        for target in targets.into_iter().flatten() {
            let mut viewport = Viewport::new(
                (f64::from(target.view.w), f64::from(target.content)),
                (f64::from(target.view.w), f64::from(target.view.h)),
            );
            viewport.scroll_to((0.0, f64::from(target.offset)));
            let start = f64::from(rect.y - target.view.y + target.offset - 3.0);
            let offset = if target.pane == crate::bars::Pane::Details && rect.h > target.view.h {
                start.clamp(0.0, f64::from((target.content - target.view.h).max(0.0)))
            } else {
                viewport
                    .reveal((0.0, start), (0.0, f64::from(rect.h + 6.0)))
                    .1
            };
            let offset = offset as f32;
            if caret.is_none() || offset != target.offset {
                pane_scroll(&mut self.view, target.pane).jump_to(
                    offset,
                    target.content,
                    target.view.h,
                );
            }
            rect.y += target.offset - offset;
            rect = crate::ui::within(rect, target.view);
        }
        targets[0].map(|_| rect)
    }

    fn reading_scroll_key(&mut self, ctl: &Ctl, name: &KeyName) -> bool {
        use crate::bars::Pane;
        use purge_ui_model::leftovers::LeftoversPhase;
        if self.overlay()
            || !matches!(
                name,
                KeyName::PageUp | KeyName::PageDown | KeyName::Home | KeyName::End
            )
            || matches!(
                ctl.role,
                Role::Edit(_) | Role::Combo { .. } | Role::List | Role::Item(_)
            )
        {
            return false;
        }
        let v = &mut self.view;
        let (pane, content, height) = if self.model.page == Page::Programs
            && ctl
                .scroll_targets
                .iter()
                .flatten()
                .any(|target| target.pane == Pane::Details)
        {
            (Pane::Details, v.details_content, v.details_area.h)
        } else if self.model.page == Page::Pipeline
            && matches!(
                self.model.flow.leftovers.phase(),
                LeftoversPhase::Result | LeftoversPhase::Undone
            )
            && matches!(
                ctl.id.0,
                "ReceiptBody" | "OpenHistory" | "UndoAllButton" | "RetryHeldButton" | "DoneButton"
            )
        {
            (Pane::Page, v.page_content, v.page_area.h)
        } else {
            return false;
        };
        if height <= 0.0 || content <= height {
            return false;
        }
        if pane == Pane::Details {
            v.details_paging_focus = Some(ctl.id);
        }
        let scroll = pane_scroll(v, pane);
        let page = (height - 24.0).max(24.0);
        let to = match name {
            KeyName::PageUp => scroll.target() - page,
            KeyName::PageDown => scroll.target() + page,
            KeyName::Home => 0.0,
            _ => content,
        };
        scroll.jump_to(to, content, height);
        true
    }

    fn confirm_scroll_key(&mut self, name: &KeyName) -> bool {
        let view = self.view.confirm_area.h;
        let content = self.view.confirm_content;
        if content <= view {
            return false;
        }
        let scroll = &mut self.view.confirm_scroll;
        let page = (view - 24.0).max(24.0);
        let to = match name {
            KeyName::Up => scroll.target() - 24.0,
            KeyName::Down => scroll.target() + 24.0,
            KeyName::PageUp => scroll.target() - page,
            KeyName::PageDown => scroll.target() + page,
            KeyName::Home => 0.0,
            KeyName::End => content,
            _ => return false,
        };
        scroll.jump_to(to, content, view);
        true
    }

    /// The run's log ("What it is doing") has the keyboard: Up and Down scroll it by a line,
    /// Page Up and Page Down by a view, Home and End to its first and last line. Scrolled to its
    /// end it follows the end again (`Feed`).
    fn log_key(&mut self, name: &KeyName) {
        const LINE: f64 = 21.0;
        let feed = &mut self.view.run.feed;
        let page = (f64::from(feed.view()) - LINE).max(LINE);
        let dy = match name {
            KeyName::Up => -LINE,
            KeyName::Down => LINE,
            KeyName::PageUp => -page,
            KeyName::PageDown => page,
            KeyName::Home => f64::NEG_INFINITY,
            KeyName::End => f64::INFINITY,
            _ => return,
        };
        feed.scroll_by(dy);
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
            let to = if mods.shift {
                // Shift with an arrow adds the run from the anchor, as before.
                pr.with_sel(|s| s.nav(&rows, nav, true))
            } else {
                // The arrows inspect the row they reach and change no tick (DESIGN_1_0
                // "Programs and scan intake"); Space ticks it.
                let to = rows.nav(pr.sel().cursor(), nav);
                if let Some(to) = to {
                    pr.inspect_row(to);
                }
                to
            };
            if let Some(to) = to {
                self.view.list.reveal(to);
            }
            return;
        }
        match name {
            KeyName::Space => {
                if let Some(c) = pr.sel().cursor() {
                    pr.sel_mut().toggle(c);
                }
            }
            KeyName::Char('a') if mods.ctrl => {
                let count = pr.rows.len();
                pr.sel_mut().select_all(count);
            }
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
                    .key(ch, cx.now(), shown.len(), pr.sel().cursor(), |i| {
                        all[shown[i]].name.as_str()
                    });
                if let Some(to) = to {
                    // Like the arrows: inspect the row found, change no tick.
                    pr.inspect_row(to);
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
        self.start_close(cx, true);
    }

    fn start_close(&mut self, cx: &mut Cx<'_, ()>, interactive: bool) {
        if self.shutdown.is_none() {
            self.shutdown = Some(Shutdown::Waiting {
                deadline: cx.now() + Duration::from_secs(8),
                interactive,
            });
            self.until = None;
            self.close_quiesced = false;
            if self.view.prefs_save_failed && (!interactive || !self.prefs_close_offered) {
                self.retry_prefs(cx);
            }
            if interactive && self.prefs_saving() {
                self.toast(cx, "Saving settings before closing…");
            }
        }
        self.finish_close(cx);
    }

    fn assist_has_persistence(&self) -> bool {
        self.model.assist.saving || self.model.assist.history_clear.is_some()
    }

    fn prefs_saving(&self) -> bool {
        self.settings_worker
            .as_ref()
            .is_some_and(SettingsWorker::saving)
    }

    fn refresh_timed_watchdog(&self) {
        if let Some(watchdog) = &self.timed_watchdog {
            watchdog
                .pause(self.assist_has_persistence() || self.shutdown == Some(Shutdown::Confirm));
        }
    }

    fn finish_close(&mut self, cx: &mut Cx<'_, ()>) {
        let Some(mut current) = self.shutdown else {
            return;
        };
        // A preference failure can leave the window open. Wait for it before cancelling
        // an active Assistant request or clearing the service editor.
        let prefs = PrefsShutdown {
            saving: self.prefs_saving(),
            failed: self.view.prefs_save_failed && !self.prefs_close_offered,
        };
        let waiting_for_prefs = matches!(
            current,
            Shutdown::Waiting {
                interactive: true,
                ..
            }
        ) && (prefs.saving || prefs.failed);
        if !waiting_for_prefs && !std::mem::replace(&mut self.close_quiesced, true) {
            if let Some(link) = &mut self.link {
                link.quiesce_assist(&mut self.model.assist);
            }
            self.leave_assist_settings();
            if self.assist_has_persistence() {
                if let Shutdown::Waiting { interactive, .. } = current {
                    current = Shutdown::Waiting {
                        deadline: cx.now() + Duration::from_secs(8),
                        interactive,
                    };
                }
                self.toast(cx, purge_ui_model::assist::text::SAVING_BEFORE_CLOSE);
            }
        }
        let next = current.advance(
            cx.now(),
            self.assist_has_persistence(),
            self.shutdown_notice_until,
            prefs,
        );
        self.shutdown = Some(next);
        self.refresh_timed_watchdog();
        match next {
            Shutdown::Waiting { .. } => return,
            Shutdown::PrefsFailure => {
                self.shutdown = None;
                self.prefs_close_offered = true;
                self.toast(cx, "Settings could not be saved. Retry or close again.");
                if !self.overlay() {
                    self.focus.focus(id("PrefsRetry"));
                }
                return;
            }
            Shutdown::Confirm => {
                if matches!(current, Shutdown::Waiting { .. }) {
                    self.model.assist.dialog =
                        Some(crate::link::assist::Dialog::Shutdown(Default::default()));
                    self.view.assist.reset_modal();
                    self.close_dropdowns();
                    self.view.menu = None;
                    self.focus.focus(screens::assist::CLOSE);
                    self.view.page_dirty = true;
                    cx.request_redraw_all();
                }
                return;
            }
            Shutdown::Exit => {}
        }
        if let Some(state) = self.place.take().and_then(|mut p| p.close(cx))
            && let Some(worker) = &self.settings_worker
        {
            worker.send(SettingsWork::Place(self.saved, state));
        }
        // The walk observes the exit decision and then lets its own final step close the host.
        if let Some(exit) = &mut self.script_prefs_exit {
            *exit = true;
            self.shutdown = None;
        } else {
            cx.exit();
        }
    }

    fn choose_close_anyway(&mut self, cx: &mut Cx<'_, ()>, close: bool) {
        if !close && let Some(watchdog) = &self.timed_watchdog {
            watchdog.disarm();
        }
        self.shutdown = Shutdown::choose(close);
        self.shutdown_notice_until = None;
        self.finish_close(cx);
    }

    fn timers(&mut self, cx: &mut Cx<'_, ()>) {
        if let Some(Shutdown::Waiting {
            deadline,
            interactive,
        }) = self.shutdown
        {
            if interactive && deadline <= cx.now() && self.prefs_saving() {
                // Work::Notify posts the host message that reports the bounded save result.
                // As with the other close wait, page and animation timers stay suspended.
                return;
            }
            cx.wake_at(
                self.shutdown_notice_until
                    .map_or(deadline, |until| until.min(deadline)),
            );
            return;
        }
        let wakes = [
            (self.presented_due || self.names_due || self.icons_due).then(|| cx.now()),
            self.bench_deadline,
            self.view.hist.wheel_deadline,
            self.close_after_icons,
            self.until,
            self.view.toast.as_ref().map(|t| t.until),
            self.script.as_ref().and_then(|s| s.due()),
            self.place.as_ref().and_then(|p| p.due(cx.now())),
        ];
        if let Some(at) = wakes.into_iter().flatten().min() {
            cx.wake_at(at);
        }
    }

    fn wake(&mut self, cx: &mut Cx<'_, ()>, now: Instant) {
        if self.shutdown.is_some() {
            return;
        }
        if let Some(state) = self.place.as_mut().and_then(|p| p.wake(cx, now))
            && let Some(worker) = &self.settings_worker
        {
            worker.send(SettingsWork::Place(self.saved, state));
        }
        if self.view.hist.wheel_deadline.is_some_and(|at| at <= now) {
            self.view.hist.wheel_deadline = None;
            if self.view.hist.tl.finish_wheel() {
                self.view.page_dirty = true;
                cx.request_redraw_all();
            }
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
            self.start_close(cx, false);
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
                self.start_close(cx, false);
            }
        }
    }

    /// All worker messages share the same outstanding post. The window installs the link
    /// at startup, before any input that can start these workers.
    fn worker_wake(&self, cx: &Cx<'_, ()>) -> purge_client::Wake {
        self.link.as_ref().map_or_else(
            || {
                let proxy = std::sync::Mutex::new(cx.proxy());
                std::sync::Arc::new(move || {
                    if let Ok(proxy) = proxy.lock() {
                        proxy.send(());
                    }
                }) as purge_client::Wake
            },
            Link::worker_wake,
        )
    }

    /// Starts the updater's tasks and takes its threads' answers (`update`).
    fn pump_updates(&mut self, cx: &mut Cx<'_, ()>) {
        while self.shutdown.is_none()
            && let Ok(msg) = self.update_answers.1.try_recv()
        {
            let found = matches!(
                &msg,
                crate::update::Msg::Checked {
                    manual: true,
                    result: Ok(Some(_))
                }
            );
            let busy = self.model.working();
            let after = self.model.update.done(msg, busy);
            self.update_answered(cx, after);
            if found {
                // Its bar is on this page.
                self.go(Page::Programs);
            }
            self.view.page_dirty = true;
            cx.request_redraw_all();
        }
        for task in self.model.update.take_tasks() {
            let (answers, wake) = (self.update_answers.0.clone(), self.worker_wake(cx));
            std::thread::spawn(move || {
                let _ = answers.send(task.run(&crate::update::fetch));
                wake();
            });
        }
    }

    fn update_answered(&mut self, cx: &mut Cx<'_, ()>, after: crate::update::After) {
        match after {
            crate::update::After::Nothing => {}
            crate::update::After::Say(text) => self.toast(cx, &text),
            crate::update::After::Close => self.close(cx),
        }
    }

    /// Hands what the selection did to the Programs model, then routes the engine's events and
    /// the models' requests (`link`). Called after each event and each wake of a client.
    pub fn pump(&mut self, cx: &mut Cx<'_, ()>) {
        self.sync_navigation();
        self.take_assist_jobs(cx);
        self.pump_updates(cx);
        self.refresh_timed_watchdog();
        if self.shutdown.is_some() {
            self.finish_close(cx);
            return;
        }
        self.model.programs.commit_sel();
        self.model.programs.commit_removed_sel();
        if self.scripted {
            self.model.programs.out.retain(|req| {
                if let purge_ui_model::programs::ProgramsRequest::OpenWeb { url } = req {
                    self.script_web_search = Some(url.clone());
                    return false;
                }
                true
            });
        }
        let Some(link) = &mut self.link else {
            return;
        };
        let had_assist_dialog = self.model.assist.dialog.is_some();
        let changed = link.pump(&mut self.model);
        let outside_retry_at = link.outside_retry_at();
        self.sync_program_menu();
        let settings_reloaded = self.announce_assist_settings_reload(cx);
        self.sync_navigation();
        if changed || settings_reloaded {
            screens::pipeline::stamp_now(&self.model, &mut self.view);
            self.view.page_dirty = true;
            cx.request_redraw_all();
        }
        if let Some(at) = outside_retry_at {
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

    /// Navigation can come from the UI, a model action, or the broker pump.
    fn sync_assist_page(&mut self) {
        let in_settings = self.model.page == Page::Settings;
        if std::mem::replace(&mut self.assist_settings_active, in_settings) && !in_settings {
            self.leave_assist_settings();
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
        self.start_close(cx, false);
        true
    }

    // ---- accessibility -----------------------------------------------------------------------

    fn signature(&self) -> u64 {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        self.descs.hash(&mut h);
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
        for r in pr.sel().ranges() {
            (r.start, r.end).hash(&mut h);
        }
        pr.sel().cursor().hash(&mut h);
        self.view.list.offset.to_bits().hash(&mut h);
        if self.model.page == Page::History
            && let Some(layout) = self.view.hist.layout
        {
            layout.shown.to_bits().hash(&mut h);
            layout.column_w.to_bits().hash(&mut h);
            (layout.can_earlier, layout.can_later).hash(&mut h);
            let tl = &self.view.hist.tl;
            tl.selected().hash(&mut h);
            for point in tl.points() {
                (&point.key, &point.date, &point.title, &point.spoken).hash(&mut h);
            }
        }
        self.focus.focused().hash(&mut h);
        // An open popup's rows, their highlight and the search's text change no control:
        // while one is open the tree is built every frame (the update holds what changed only).
        if self.view.title_search.widget.is_open()
            || self.view.dds.open().is_some()
            || self.view.menu.is_some()
            || !self.edit_menus().is_empty()
        {
            self.frames.hash(&mut h);
        }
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
            Role::ScrollRegion => {
                let mut node = a11y::text(label, &author, r);
                node.set_role(accesskit::Role::Group);
                node
            }
            Role::Edit(value) => {
                let mut node = a11y::text_input(label, &author, r, value, false);
                if c.id == screens::assist::KEY {
                    node.set_role(accesskit::Role::PasswordInput);
                }
                node
            }
            Role::Progress(f) => a11y::progress(label, &author, r, *f),
            // UI-FULLFROST.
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
            Role::Entry(_) => {
                let mut n = a11y::text(label, &author, r);
                n.set_role(accesskit::Role::ListItem);
                n
            }
            Role::Live => a11y::live_text(label, &author, r),
            Role::Image => {
                let mut n = a11y::text(label, &author, r);
                n.set_role(accesskit::Role::Image);
                n
            }
        }
    }

    /// Adds what the last frame declared to the host's tree and answers the node that has the
    /// keyboard. The host begins and ends the tree.
    pub(crate) fn build_tree(
        &self,
        tree: &mut a11y::Tree,
        title: &str,
        scale: f32,
    ) -> accesskit::NodeId {
        let overlay = self.overlay();
        let mut seen: HashSet<accesskit::NodeId> = HashSet::new();
        let mut top = Vec::new();
        let mut inside = Vec::new();
        let mut dialog_rect: Option<Rect> = None;
        let mut focus = tree.root();
        let focused = self.focus.focused();
        // The Programs page's filters: one tab list, which is where a reader's "2 of 4" comes
        // from. The sidebar's pages are the rail's own tab list (`Rail::a11y`).
        let mut rows: [TabRow; 1] = [TabRow::new("Show", "ProgramTabs")];
        let mut rail_done = false;
        // The segmented rows' radio groups (Settings: Theme, Accent colour), in the order
        // declared.
        let mut radios: Vec<TabRow> = Vec::new();
        // Short lists whose items are declared one by one: a list box each, named.
        let mut lists: Vec<TabRow> = ITEM_LISTS
            .iter()
            .map(|(author, label)| TabRow::new(label, author))
            .collect();
        // Removed-outside-Purge rows: a multiselectable ListBox whose ListBoxOptions nest each
        // row's checkbox and text, matching the Programs list.
        let mut removed_list = TabRow::new("Removed outside Purge", "RemovedList");
        // Read-only lists (the stepper, the Safety net, the queue, the run's log): a UIA List
        // each, its items ListItems that say where they are.
        let mut plain: Vec<TabRow> = crate::ui::PLAIN_LISTS
            .iter()
            .map(|(author, label)| TabRow::new(label, author))
            .collect();
        for c in &self.ctls {
            let nid = a11y::id(&c.id.author());
            if !seen.insert(nid) {
                continue;
            }
            if c.id == TITLE_SEARCH && !overlay {
                let node = a11y::search_field(
                    &self.view.title_search.widget,
                    &c.label,
                    &c.id.author(),
                    c.rect,
                );
                tree.add(nid, node);
                top.push(nid);
                if focused == Some(c.id) {
                    focus = nid;
                }
                continue;
            }
            if c.id == screens::history::TIMELINE {
                // The History timeline (TK-22): its group of Earlier, the points and Later,
                // where the strip was declared. The selected point has accessible focus.
                if !overlay && let Some(layout) = self.view.hist.layout {
                    let (group, active) = screens::history::timeline_tree(
                        tree,
                        &self.view.hist.tl,
                        &layout,
                        self.view.page_area,
                    );
                    top.push(group);
                    if focused == Some(c.id) {
                        focus = active;
                    }
                }
                continue;
            }
            if let Some(row) = crate::rail::row_of(c.id) {
                // The sidebar (TK-2): the rail's tab list where its first row was declared, and
                // its collapse button beside it.
                if !rail_done {
                    rail_done = true;
                    top.extend(self.rail_tree(tree, overlay));
                }
                if focused == Some(c.id)
                    && let Some(n) = self.view.rail.a11y_node(crate::rail::LIST_AUTHOR, row)
                {
                    focus = n;
                }
                continue;
            }
            if c.role == Role::List && c.id == LIST {
                let pr = &self.model.programs;
                let scroll = self.view.list.offset - self.view.list.lead;
                let l = a11y::List {
                    label: "Programs",
                    author: LIST.0,
                    area: c.rect,
                    row_h: self.view.list.row_h,
                    count: pr.rows.len(),
                    scroll,
                    multiselect: true,
                };
                let mut nodes = self.program_nodes.borrow_mut();
                let list = a11y::list(tree, &l, |i| {
                    let g = &pr.all[pr.rows[i]];
                    a11y::Row {
                        key: nodes.key(&g.id),
                        label: g.accessible.clone(),
                        author: String::new(),
                        selected: pr.sel().contains(i),
                    }
                });
                // Each row holds its two lines as one text, as the WinUI row's TextBlocks read
                // ("Name[  new]\nPublisher · Kind"): the rig finds a program's row by it.
                for (i, at) in pr.rows.iter().enumerate() {
                    let g = &pr.all[*at];
                    let key = nodes.key(&g.id);
                    let row = a11y::item_id(list, key);
                    let text = a11y::id(&format!("{}.Text.{key}", LIST.0));
                    // In the list's own frame, as `a11y::list` places the row: the list node's
                    // transform moves its rows and their parts by the scroll together.
                    let r = Rect::new(
                        c.rect.x,
                        c.rect.y + i as f32 * self.view.list.row_h,
                        c.rect.w,
                        self.view.list.row_h,
                    );
                    tree.add(text, a11y::text(&g.row_text, "", r));
                    // The row's tick: a check box of its own, "Select <name>", whose Toggle adds
                    // or removes this one row (UI_TODO 24); the row's SelectionItem still selects
                    // it alone.
                    let tick = programs::ProgramListNodes::tick(key);
                    let mut t = a11y::check_box(
                        &format!("Select {}", g.name),
                        "",
                        r,
                        Some(pr.sel().contains(i)),
                        false,
                    );
                    if overlay {
                        t.set_hidden();
                    }
                    tree.add(tick, t);
                    if let Some(n) = tree.get_mut(row) {
                        n.push_child(text);
                        n.push_child(tick);
                    }
                }
                if overlay && let Some(n) = tree.get_mut(list) {
                    n.set_hidden();
                }
                if focused == Some(LIST) {
                    focus = match pr.sel().cursor().and_then(|r| pr.rows.get(r)) {
                        Some(&at) => a11y::item_id(list, nodes.key(&pr.all[at].id)),
                        None => list,
                    };
                }
                top.push(list);
                continue;
            }
            let mut node = if c.id == screens::assist::MODEL {
                let combo = &self.view.assist.model_combo;
                a11y::editable_combo_box(
                    &c.label,
                    &c.id.author(),
                    c.rect,
                    combo.text(),
                    combo.is_open(),
                )
            } else if matches!(c.id, screens::assist::PROMPT | screens::assist::ITEM_PROMPT) {
                a11y::text_area(
                    &c.label,
                    &c.id.author(),
                    c.rect,
                    self.view.assist.text(c.id),
                    false,
                )
            } else {
                Self::node_of(c)
            };
            if c.scroll_targets[0].is_some() {
                node.add_action(accesskit::Action::ScrollIntoView);
            }
            if c.focusable && matches!(c.id, screens::assist::BODY | Id("AssistFullAnswer", _)) {
                node.add_action(accesskit::Action::Focus);
            }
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
            // TK-7: the sorted column's header says its direction (UIA AriaProperties `sort=`).
            if let Some(k) = screens::SORT_NAMES.iter().position(|n| *n == c.id.0) {
                let pr = &self.model.programs;
                let key = screens::SORT_COLUMN_KEYS[k];
                let sorted =
                    pr.sort == key || (key == SortKey::Name && pr.sort == SortKey::Publisher);
                a11y::set_sort(&mut node, sorted.then_some(pr.descending));
            }
            // The tabs' counts are their descriptions, as drawn ("1,284"; TK-10).
            if let Some(tab) = screens::programs_tab(c.id) {
                let count = self.model.programs.count(tab) as u64;
                if let Some(text) = mdshared_ui::segments::Segment::new("")
                    .with_count(count)
                    .count_text()
                {
                    node.set_description(text);
                }
            }
            // The header's quarantine link and reclaimable figure say what their tooltip says.
            if let Some(tip) = screens::stat_description(&self.model, c.id) {
                node.set_description(tip.to_string());
            }
            // M4 F1: a program whose uninstaller cannot run says why on its disabled Uninstall.
            if c.id == id("DUninstallButton")
                && let Some(why) = self.model.programs.view.commands.details_no_uninstaller
            {
                node.set_description(why);
            }
            // A Needs attention row's Dismiss waits while its check runs, and says so.
            if c.id.0 == "RemovedDismiss" && c.disabled {
                node.set_description(
                    purge_ui_model::programs::overview::text::DISMISS_WAITS.to_string(),
                );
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
            if c.role == Role::List && plain.iter().any(|l| l.author == c.id.0) {
                // The list itself is made from its entries below.
                continue;
            }
            if let Some(d) = self.descs.iter().find(|(d, _)| *d == c.id) {
                node.set_description(d.1.clone());
            }
            if c.id.0 == "RemovedRow" && !c.modal {
                node.set_position_in_set(removed_list.tabs.len());
                if overlay {
                    node.set_hidden();
                }
                if removed_list.tabs.is_empty() {
                    top.push(a11y::id(removed_list.author));
                }
                removed_list.add(nid, c.rect);
                tree.add(nid, node);
                continue;
            }
            if matches!(c.id.0, "RemovedTick" | "RemovedName" | "RemovedLine") && !c.modal {
                if overlay {
                    node.set_hidden();
                }
                let parent = a11y::id(&Id("RemovedRow", c.id.1).author());
                tree.add(nid, node);
                if let Some(p) = tree.get_mut(parent) {
                    p.push_child(nid);
                } else {
                    top.push(nid);
                }
                continue;
            }
            if let Role::Entry(list) = c.role
                && let Some(l) = plain.iter_mut().find(|l| l.author == list)
            {
                node.set_position_in_set(l.tabs.len());
                if overlay {
                    node.set_hidden();
                }
                if l.tabs.is_empty() {
                    top.push(a11y::id(l.author));
                }
                l.add(nid, c.rect);
                tree.add(nid, node);
                continue;
            }
            if matches!(c.role, Role::Item(_))
                && !c.modal
                && let Some(l) = lists.iter_mut().find(|l| l.author == c.id.0)
            {
                node.set_position_in_set(l.tabs.len());
                if overlay {
                    node.set_hidden();
                }
                if l.tabs.is_empty() {
                    top.push(a11y::id(l.author));
                }
                l.add(nid, c.rect);
                tree.add(nid, node);
                continue;
            }
            if matches!(c.role, Role::Tab(_)) && !c.modal {
                let row = &mut rows[0];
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
        for l in lists {
            if l.tabs.is_empty() {
                continue;
            }
            let mut n = accesskit::Node::new(accesskit::Role::ListBox);
            n.set_label(l.label);
            n.set_author_id(l.author);
            n.set_bounds(a11y::bounds(l.rect));
            n.set_size_of_set(l.tabs.len());
            n.set_children(l.tabs);
            if overlay {
                n.set_hidden();
            }
            tree.add(a11y::id(l.author), n);
        }
        if !removed_list.tabs.is_empty() {
            let mut n = accesskit::Node::new(accesskit::Role::ListBox);
            n.set_label(removed_list.label);
            n.set_author_id(removed_list.author);
            n.set_bounds(a11y::bounds(removed_list.rect));
            n.set_size_of_set(removed_list.tabs.len());
            n.set_children(removed_list.tabs);
            n.set_multiselectable();
            if overlay {
                n.set_hidden();
            }
            tree.add(a11y::id(removed_list.author), n);
        }
        for l in plain {
            if l.tabs.is_empty() {
                continue;
            }
            let mut n = accesskit::Node::new(accesskit::Role::List);
            n.set_label(l.label);
            n.set_author_id(l.author);
            // A list the keyboard reaches (the run's log) says so.
            if self
                .ctls
                .iter()
                .any(|c| c.id.0 == l.author && c.role == Role::List && c.focusable)
            {
                n.add_action(accesskit::Action::Focus);
            }
            n.set_bounds(a11y::bounds(l.rect));
            n.set_size_of_set(l.tabs.len());
            n.set_children(l.tabs);
            if overlay {
                n.set_hidden();
            }
            tree.add(a11y::id(l.author), n);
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
        // TK-5: what is open over the page, as nodes a reader reads and a client chooses from.
        focus = self.popup_tree(tree, &mut top, &mut inside, focus);
        if !inside.is_empty() {
            let what = if self.model.assist.shutdown_prompt() {
                screens::assist::dialog_title(&self.model.assist)
            } else if let Some(c) = &self.model.flow.confirm {
                c.dialog.title.clone()
            } else if self.model.flow.elevation.showing().is_some() {
                screens::ELEVATION_TITLE.to_string()
            } else if let Some(t) = &self.model.flow.takeover {
                screens::takeover_title(t)
            } else if let Some(t) = self.model.force_title() {
                t
            } else if self.model.assist.dialog.is_some() {
                screens::assist::dialog_title(&self.model.assist)
            } else if let Some(pm) = &self.view.pmodal {
                // The dialog's name is its visible heading (TK-14 Final).
                pm.title()
            } else if let Some(a) = &self.view.ask {
                a.words().0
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

    /// The sidebar's nodes (TK-2): the rail's tab list, each tab with the AutomationId the rig
    /// finds it by (`NavPrograms`, `NavQueue`, ...), its shortcut and what its page holds
    /// (DESIGN_1_0 "Shell and navigation": what the collapsed icon's label shows); and the
    /// collapse row's button, named as the mockup names it, with its expanded state and the
    /// Expand and Collapse it takes. Hidden while something is open over the page. Gives the
    /// nodes to name in the window's children.
    fn rail_tree(&self, tree: &mut a11y::Tree, overlay: bool) -> Vec<accesskit::NodeId> {
        use crate::rail::{LIST_AUTHOR, NAV};
        let rail = &self.view.rail;
        let look = crate::rail::look(self.hc);
        let nodes = rail.a11y(tree, "Pages", LIST_AUTHOR, self.view.rail_rows, &look);
        for (k, (dest, name)) in NAV.iter().enumerate() {
            if let Some(n) = rail
                .a11y_node(LIST_AUTHOR, k as u32)
                .and_then(|nid| tree.get_mut(nid))
            {
                n.set_author_id(*name);
                n.set_keyboard_shortcut(dest.shortcut());
                n.set_description(screens::page_status(&self.model, *dest));
            }
        }
        if let Some(n) = nodes.collapse.and_then(|nid| tree.get_mut(nid)) {
            n.set_author_id(screens::NAV_COLLAPSE.0);
            n.set_label(crate::rail::COLLAPSE_NAME);
            n.add_action(accesskit::Action::Expand);
            n.add_action(accesskit::Action::Collapse);
        }
        let mut top = vec![nodes.list];
        top.extend(nodes.collapse);
        if overlay {
            for nid in &top {
                if let Some(n) = tree.get_mut(*nid) {
                    n.set_hidden();
                }
            }
        }
        top
    }

    /// The window's control a node stands for: by its AutomationId, or a sidebar row's node in
    /// the rail's tab list.
    fn ctl_of_node(&self, node: accesskit::NodeId) -> Option<Ctl> {
        let rail = self
            .view
            .rail
            .a11y_row(crate::rail::LIST_AUTHOR, node)
            .and_then(crate::rail::ctl_of);
        self.ctls
            .iter()
            .find(|c| Some(c.id) == rail || a11y::id(&c.id.author()) == node)
            .cloned()
    }

    /// The open popups' nodes (TK-5, `a11y`'s popup builders): a drop-down's open list, tied
    /// to its field (which keeps the keyboard, the list's current row its active descendant);
    /// a text field's edit menu, over everything, with nothing behind it reachable and its
    /// current row the focus; and the title row's search list (TK-23), not modal, tied to its
    /// field (which keeps the keyboard, the current result its active descendant). Gives the
    /// focus the frame ends with.
    fn popup_tree(
        &self,
        tree: &mut a11y::Tree,
        top: &mut Vec<accesskit::NodeId>,
        inside: &mut Vec<accesskit::NodeId>,
        mut focus: accesskit::NodeId,
    ) -> accesskit::NodeId {
        for dd in DD_ALL {
            let (Some(d), Some(c)) = (self.view.dds.get_ref(dd), self.ctl(dd)) else {
                continue;
            };
            let Some(n) = a11y::dropdown_list(tree, d, &c.label, &dd_list_author(dd)) else {
                continue;
            };
            let owner = a11y::id(&dd.author());
            a11y::set_controls(tree, owner, n.popup);
            a11y::set_active_descendant(tree, owner, n.active);
            if c.modal {
                inside.push(n.popup);
            } else {
                top.push(n.popup);
            }
        }
        if let Some(pm) = &self.view.menu {
            // Programs step 3: the open menu, tied to its button, with the keyboard in it.
            let n = a11y::menu(tree, &pm.menu, programs::menu_label(pm.kind), &pm.author);
            a11y::set_controls(tree, a11y::id(&pm.return_focus.author()), n.popup);
            if pm.kind == crate::view::MenuKind::AssistText {
                inside.push(n.popup);
            } else {
                top.push(n.popup);
            }
            focus = n.active.unwrap_or(n.popup);
        }
        if !self.overlay()
            && let Some(nodes) =
                a11y::combo_list(tree, &self.view.assist.model_combo, "Models", ASSIST_MODELS)
        {
            let field = a11y::id(&screens::assist::MODEL.author());
            a11y::set_controls(tree, field, nodes.popup);
            a11y::set_active_descendant(tree, field, nodes.active);
            top.push(nodes.popup);
        }
        if !self.overlay()
            && let Some(nodes) = a11y::search_list(
                tree,
                &self.view.title_search.widget,
                "Search results",
                search_bar::AUTHOR,
                &mut search::describe,
            )
        {
            let field = a11y::id(&TITLE_SEARCH.author());
            top.push(nodes.popup);
            a11y::set_controls(tree, field, nodes.popup);
            a11y::set_active_descendant(tree, field, nodes.active);
        }
        for prompt in &self.view.assist.prompts {
            if let Some(menu) = prompt.field.menu() {
                let n = a11y::cascade(tree, menu, EDIT_MENU_LABEL, &prompt_menu_author(prompt.id));
                top.push(n.popup);
                tree.hide_behind(n.popup);
                focus = n.active.unwrap_or(n.popup);
            }
        }
        for which in self.edit_menus() {
            let input = self.edit_input(which);
            let author = which.author();
            let n = if let Some(menu) = input.edit_menu() {
                a11y::cascade(tree, menu, EDIT_MENU_LABEL, &author)
            } else if let Some(menu) = input.menu() {
                a11y::cascade(tree, menu, EDIT_MENU_LABEL, &author)
            } else {
                continue;
            };
            top.push(n.popup);
            tree.hide_behind(n.popup);
            focus = n.active.unwrap_or(n.popup);
        }
        focus
    }

    /// The text fields whose edit menu is open.
    fn edit_menus(&self) -> Vec<EditMenu> {
        let mut out = Vec::new();
        if self.view.title_search.input.menu_open() && !self.overlay() {
            out.push(EditMenu::TitleSearch);
        }
        if self.view.search_input.menu_open() {
            out.push(EditMenu::Search);
        }
        if self.view.force_input.menu_open() {
            out.push(EditMenu::Force);
        }
        if self.view.assist.model_input.menu_open() {
            out.push(EditMenu::AssistModel);
        }
        for (i, e) in self.view.assist.edits.iter().enumerate() {
            if e.input.menu_open() {
                out.push(EditMenu::Assist(i));
            }
        }
        out
    }

    fn edit_input(&self, which: EditMenu) -> &mdshared_ui::textfield::FieldInput {
        match which {
            EditMenu::TitleSearch => &self.view.title_search.input,
            EditMenu::Search => &self.view.search_input,
            EditMenu::Force => &self.view.force_input,
            EditMenu::AssistModel => &self.view.assist.model_input,
            EditMenu::Assist(i) => &self.view.assist.edits[i].input,
        }
    }

    fn edit_input_mut(&mut self, which: EditMenu) -> &mut mdshared_ui::textfield::FieldInput {
        match which {
            EditMenu::TitleSearch => &mut self.view.title_search.input,
            EditMenu::Search => &mut self.view.search_input,
            EditMenu::Force => &mut self.view.force_input,
            EditMenu::AssistModel => &mut self.view.assist.model_input,
            EditMenu::Assist(i) => &mut self.view.assist.edits[i].input,
        }
    }

    /// A request for a row of an open popup (TK-5): the row is lit as the keys light it, and a
    /// click is the key that chooses it, so it does exactly what a click or Enter does. True
    /// when the node was a popup's.
    fn popup_request(&mut self, cx: &mut Cx<'_, ()>, r: &a11y::Request) -> bool {
        let node = r.node();
        let click = matches!(r, a11y::Request::Click(_));
        // An open page menu owns accessible actions. An outside request dismisses it.
        if let Some(pm) = &mut self.view.menu {
            if let Some(row) = a11y::key_of(&pm.author, pm.menu.items.len(), node) {
                let lit = pm.menu.highlight(row);
                if click
                    && lit
                    && let Some(chosen) = pm.menu.chosen()
                {
                    self.choose_menu(cx, chosen);
                }
            } else {
                self.close_menu(true);
            }
            cx.request_redraw_all();
            return true;
        }
        let overlay = self.overlay();
        let model_combo = &mut self.view.assist.model_combo;
        if !overlay
            && let Some(key) = a11y::key_of(ASSIST_MODELS, model_combo.suggestions().len(), node)
            && let Some(row) = model_combo.shown().iter().position(|&shown| shown == key)
            && let Some(menu) = model_combo.menu_mut()
        {
            if menu.highlight(row) && click {
                model_combo.choose(key);
                self.focus.focus(screens::assist::MODEL);
            }
            self.view.page_dirty = true;
            cx.request_redraw_all();
            return true;
        }
        // A drop-down's open list: the option is lit, then Enter chooses it.
        for dd in DD_ALL {
            if self.overlay() && !self.ctl(dd).is_some_and(|ctl| ctl.modal) {
                continue;
            }
            let field = self.ctl(dd).map(|c| c.rect).unwrap_or_default();
            let Some(d) = self.view.dds.get(dd) else {
                continue;
            };
            if !d.is_open() {
                continue;
            }
            let Some(row) = a11y::key_of(&dd_list_author(dd), d.len(), node) else {
                continue;
            };
            if let Some(m) = d.menu_mut() {
                m.highlight(row);
            }
            cx.request_redraw_all();
            if click && let DdOutcome::Changed(i) = d.key(field, &KeyName::Enter, Mods::default()) {
                self.dropdown_changed(cx, dd, i);
            }
            return true;
        }
        // A text field's edit menu: the row is lit, then Enter (or Right, for a submenu) goes
        // to the field's input as the key would. Nothing behind it is acted on while it is open.
        if let Some(prompt) = self
            .view
            .assist
            .prompts
            .iter_mut()
            .find(|p| p.field.menu_open())
        {
            if let Some(menu) = prompt.field.menu_mut()
                && let Some((level, row)) =
                    a11y::cascade_row(&prompt_menu_author(prompt.id), menu, node)
            {
                if menu.highlight(level, row) {
                    self.edit_menu_action(cx, r);
                }
            }
            return true;
        }
        let menus = self.edit_menus();
        for which in menus.iter().copied() {
            let author = which.author();
            let input = self.edit_input_mut(which);
            let matched = if let Some(menu) = input.edit_menu_mut() {
                Self::highlight_edit_row(menu, &author, node)
            } else if let Some(menu) = input.menu_mut() {
                Self::highlight_edit_row(menu, &author, node)
            } else {
                false
            };
            if matched {
                self.edit_menu_action(cx, r);
                return true;
            }
        }
        !menus.is_empty()
    }

    fn highlight_edit_row<T: Copy>(
        menu: &mut mdshared_ui::submenu::Cascade<T>,
        author: &str,
        node: a11y::accesskit::NodeId,
    ) -> bool {
        a11y::cascade_row(author, menu, node).is_some_and(|(level, row)| menu.highlight(level, row))
    }

    fn edit_menu_action(&mut self, cx: &mut Cx<'_, ()>, r: &a11y::Request) {
        cx.request_redraw_all();
        let key = match r {
            a11y::Request::Click(_) => Some(KeyName::Enter),
            a11y::Request::Expand(_) => Some(KeyName::Right),
            _ => None,
        };
        if let Some(name) = key {
            self.event(
                cx,
                Event::Key(KeyPress {
                    name: Some(name),
                    mods: Mods::default(),
                    text: None,
                    repeat: false,
                }),
            );
        }
    }

    fn request(&mut self, cx: &mut Cx<'_, ()>, req: accesskit::ActionRequest) {
        if self.close_stale_menu() {
            cx.request_redraw_all();
        }
        let req = a11y::request(req);
        // Nothing behind an open popup or dialog, and nothing of an older frame, is acted on
        // (TK-5). The host's tree is the one an assistive technology was last given; the walk
        // sends its actions with none connected, when that tree is the first frame's, so it
        // relies on the refusals below and in `popup_request` alone.
        if !self.scripted && !cx.accessibility_accepts(req.node()) {
            if self.close_menu(true) {
                cx.request_redraw_all();
            }
            return;
        }
        if self.popup_request(cx, &req) || self.title_search_request(cx, &req) {
            return;
        }
        if self.overlay() && !self.ctl_of_node(req.node()).is_some_and(|ctl| ctl.modal) {
            return;
        }
        let find = |app: &PurgeApp, node: accesskit::NodeId| app.ctl_of_node(node);
        let row_of = |app: &PurgeApp, node| app.program_row_for_node(node, false);
        cx.request_redraw_all();
        // The History timeline's points and its two buttons (TK-22's own nodes).
        if let (Some(layout), Page::History) = (self.view.hist.layout, self.model.page)
            && !self.overlay()
            && matches!(
                req,
                a11y::Request::Click(_)
                    | a11y::Request::Focus(_)
                    | a11y::Request::ScrollIntoView(_)
            )
            && let Some(hit) = self
                .view
                .hist
                .tl
                .a11y_target(screens::history::TL_AUTHOR, req.node())
        {
            use mdshared_ui::timeline::Hit;
            match hit {
                Hit::Point(i) => {
                    if let Some(key) = self.view.hist.tl.points().get(i).map(|p| p.key.clone()) {
                        self.view.hist.tl.select(i);
                        self.history_select(&key);
                        self.focus.focus(screens::history::TIMELINE);
                    }
                }
                Hit::Earlier if matches!(req, a11y::Request::Click(_)) => {
                    self.view.hist.tl.earlier(&layout);
                }
                Hit::Later if matches!(req, a11y::Request::Click(_)) => {
                    self.view.hist.tl.later(&layout);
                }
                _ => {}
            }
            return;
        }
        match req {
            a11y::Request::Click(node) => {
                if !self.overlay()
                    && let Some(row) = self.program_row_for_node(node, true)
                {
                    self.model.programs.with_sel(|s| s.toggle(row));
                } else if let Some(c) = find(self, node) {
                    if c.disabled || (self.overlay() && !c.modal) {
                        return;
                    }
                    let rect = self.reveal_control(c.id).unwrap_or(c.rect);
                    if matches!(c.id.0, "RemovedRow" | "RemovedTick") {
                        // UIA Click/Toggle never reads live keyboard modifiers: treat as plain toggle.
                        self.toggle_removed_ctl(c.id, Mods::default());
                    } else if let Role::Combo { .. } = c.role {
                        if let Some(d) = self.view.dds.get(c.id) {
                            d.open_menu(rect);
                        }
                    } else {
                        self.activate(cx, c.id);
                    }
                } else if let Some(row) = row_of(self, node)
                    && !self.overlay()
                {
                    // Select: that row only; a click on a selected row keeps it selected. Not
                    // behind a dialog (UI_TODO 25).
                    if !self.model.programs.sel().contains(row) {
                        self.model.programs.sel_mut().select_only(row);
                    }
                    self.view.list.reveal(row);
                }
            }
            a11y::Request::Focus(node) => {
                if let Some(c) = find(self, node) {
                    if c.focusable {
                        self.reveal_control(c.id);
                        self.focus.focus(c.id);
                        if c.id.0 == "RemovedRow" {
                            self.sync_removed_focus(c.id);
                        }
                    }
                } else if let Some(row) =
                    row_of(self, node).or_else(|| self.program_row_for_node(node, true))
                {
                    self.focus.focus(LIST);
                    self.model.programs.sel_mut().set_cursor(row);
                }
            }
            a11y::Request::ScrollIntoView(node) => {
                if let Some(c) = find(self, node) {
                    self.reveal_control(c.id);
                } else if let Some(row) = row_of(self, node) {
                    self.view.list.reveal(row);
                }
            }
            a11y::Request::Expand(node) | a11y::Request::Collapse(node) => {
                // UIA's ExpandCollapse asks for a state, not a toggle: an Expand of what is
                // already open (or a Collapse of what is shut) does nothing.
                let expand = matches!(req, a11y::Request::Expand(_));
                if let Some(c) = find(self, node) {
                    if c.disabled {
                        return;
                    }
                    if c.id == screens::assist::MODEL {
                        if !self.assist_fields_live()
                            || self.model.assist.saving
                            || self.view.assist.model_combo.is_open() == expand
                        {
                            return;
                        }
                        let rect = self.reveal_control(c.id).unwrap_or(c.rect);
                        self.focus.focus(c.id);
                        if expand {
                            self.view.assist.model_combo.open(rect);
                        } else {
                            self.view.assist.model_combo.close();
                        }
                        return;
                    }
                    let rect = self.reveal_control(c.id).unwrap_or(c.rect);
                    match c.role {
                        Role::Expander(open) if open != expand => self.activate(cx, c.id),
                        Role::Combo { open, .. } if open != expand => {
                            if let Some(d) = self.view.dds.get(c.id) {
                                if open {
                                    d.close();
                                } else {
                                    d.open_menu(rect);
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
            a11y::Request::SetValue(node, text)
                if a11y::id(&SEARCH.author()) == node && self.search_live() =>
            {
                self.view.search.set_text(&text);
                self.model.programs.set_query(&text);
                self.view.list.jump_top();
            }
            a11y::Request::SetValue(node, text) => {
                self.assist_set_value(node, &text);
            }
            _ => {}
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
    fn keep_always(&mut self, cx: &mut Cx<'_, ()>, row: &purge_rpc::methods::CandidateRef) {
        let l = &self.model.flow.leftovers;
        let Some(rule) = l.keep_rule_for(row) else {
            return;
        };
        let mut list = l.keep_rules().clone();
        let error = match list.add(rule) {
            Err(KeepRefused::Unreadable) => Some(KEEP_UNREADABLE),
            Err(KeepRefused::Full) => Some(KEEP_FULL),
            Ok(_) => {
                let saved = self.keep_file.save(&list);
                self.model.flow.leftovers.set_keep_rules(list);
                (!saved).then_some(KEEP_NOT_SAVED)
            }
        };
        self.view.set_keep_error(&self.model, error);
        cx.request_redraw_all();
    }

    /// "Remove" of the rule at `index` on the Settings card "Always keep".
    fn remove_keep_rule(&mut self, cx: &mut Cx<'_, ()>, index: usize) {
        let l = &self.model.flow.leftovers;
        if !l.can_edit_keep_rules() {
            return;
        }
        let mut list = l.keep_rules().clone();
        let error = match list.remove(index) {
            Err(_) => Some(KEEP_UNREADABLE),
            Ok(None) => return,
            Ok(Some(_)) => {
                let saved = self.keep_file.save(&list);
                self.model.flow.leftovers.set_keep_rules(list);
                (!saved).then_some("The rule was removed for this run. Purge could not save the change for next time.")
            }
        };
        self.view.set_keep_error(&self.model, error);
        cx.request_redraw_all();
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
    fn sort_changed(&mut self, cx: &mut Cx<'_, ()>) {
        let sort = Some((self.model.programs.sort, self.model.programs.descending));
        self.set_prefs(
            cx,
            Prefs {
                sort,
                ..self.model.prefs
            },
        );
    }

    fn records_bar_answered(&mut self, cx: &mut Cx<'_, ()>) {
        if self.model.records.page.bar_seen() {
            self.set_prefs(
                cx,
                Prefs {
                    records_bar_seen: true,
                    ..self.model.prefs
                },
            );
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
        let idle = self.model.pages_idle();
        let h = &mut self.model.history;
        let q = &mut self.model.quarantine;
        match name {
            // History.
            "Op" => {
                if let Some(Key::Session(id)) = key {
                    self.history_select(&id);
                }
            }
            // Timeline | List.
            screens::history::VIEW if n > 0 => self.view.hist.list = n == 2,
            // "Delete now…" of the cleanup shown: the quarantine's own choice, opened under
            // its actions (it asks again in the Purge security prompt, as it always did).
            "HDeleteNow" if idle => {
                if let Some(s) = h.page.selected().filter(|s| !s.interrupted)
                    && q.page.delete_now_choice(&s.id).is_some()
                {
                    q.flyout = match &q.flyout {
                        Some(f) if f.session == s.id => None,
                        _ => Some(DeleteFlyout {
                            session: s.id.clone(),
                            also_backups: false,
                        }),
                    };
                }
            }
            "ShowItems" if idle => {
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
            "RestoreSelected" | "RestoreAll" if idle => {
                h.dismissed.clear();
                let r = h.page.restore(name == "RestoreAll");
                h.take(r);
            }
            "CheckInterrupted" if idle => {
                h.dismissed.clear();
                let r = h.page.check_interrupted();
                h.take(r);
            }
            "RecoverResume" | "RecoverRollBack" if idle => {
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
                    if q.page.items_for() != q.selected.as_ref() {
                        q.page.close_items();
                    }
                }
            }
            "VRestore" if idle => {
                if let Some(id) = q.selected.clone() {
                    let r = q.page.restore(&id);
                    q.take(r);
                }
            }
            "VChooseItems" if idle => {
                if let Some(id) = q.selected.clone() {
                    let r = q.page.show_items(&id);
                    q.take(r);
                }
            }
            "VDeleteNow" if idle => {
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
            "FlyoutContinue" if idle => {
                if let Some(f) = q.flyout.take() {
                    let r = q.page.delete_now(&f.session, f.also_backups);
                    q.take(r);
                }
            }
            "FlyoutCancel" => q.flyout = None,
            "ItemsClose" => q.page.close_items(),
            "ItemDelete" if idle => {
                // `delete_item_now` checks the id is still one of the items shown.
                if let Some(Key::Expiry(id)) = key {
                    let r = q.page.delete_item_now(id);
                    q.take(r);
                }
            }
            // M4-SETTINGS: everything the quarantine holds, through the broker's purge dialogs.
            "EmptyQuarantineButton" if idle => {
                q.flyout = None;
                let r = q.page.empty_all();
                q.take(r);
            }
            "ReviewButton" | "BarReview" if idle => {
                let r = q.page.review_expired();
                q.take(r);
            }
            "VDetails" => {
                if let Some(Key::Session(session)) = key {
                    self.open_history_cleanup(session);
                }
            }
            "BarOpenHistory" => self.open_history_top(),
            _ => return false,
        }
        cx.request_redraw_all();
        true
    }
}

impl PurgeApp {
    /// Chooses the cleanup `id` on History (the strip, the list, the keyboard or a reader): its
    /// items are read again for it, and the "Delete now" choice stays only on its own cleanup.
    pub(crate) fn history_select(&mut self, id: &purge_model::exec::session::SessionId) {
        let h = &mut self.model.history;
        if !h.page.sessions().iter().any(|s| &s.id == id) {
            return;
        }
        if h.page.selected().map(|s| &s.id) != Some(id) {
            h.page.select(id);
            h.dismissed.clear();
        }
        let q = &mut self.model.quarantine;
        if q.flyout.as_ref().is_some_and(|f| &f.session != id) {
            q.flyout = None;
        }
    }

    /// The pointer on the History timeline (TK-22): a press on a point, the strip or one of its
    /// two buttons, a move while it is held (a pan) and its release; the hover of a pointer with
    /// no button down. True when the event was the strip's. A lost press is `let_go`'s.
    fn history_event(&mut self, cx: &mut Cx<'_, ()>, event: &Event) -> bool {
        use mdshared_ui::timeline::{Hit, Outcome};
        if self.model.page != Page::History
            || self.overlay()
            || self.view.menu.is_some()
            || self.view.dds.open().is_some()
        {
            return false;
        }
        let Some(layout) = self.view.hist.layout else {
            return false;
        };
        let viewport = self.view.page_area;
        let tl = &mut self.view.hist.tl;
        match *event {
            Event::PointerMove { x, y } => {
                if tl.pressed() != Hit::Nothing {
                    self.pointer = (x, y);
                    let o = tl.move_to(&layout, x, y);
                    let left = !viewport.contains(x, y) && tl.leave();
                    if left || matches!(o, Outcome::Redraw | Outcome::Scrolled) {
                        self.view.page_dirty = true;
                        cx.request_redraw_all();
                    }
                    return o != Outcome::Unused;
                }
                let changed = if viewport.contains(x, y) {
                    tl.hover(&layout, x, y)
                } else {
                    tl.leave()
                };
                if changed {
                    self.view.page_dirty = true;
                    cx.request_redraw_all();
                }
                false
            }
            Event::PointerLeave => {
                if tl.leave() {
                    self.view.page_dirty = true;
                    cx.request_redraw_all();
                }
                false
            }
            Event::Press {
                x,
                y,
                button: Button::Left,
                ..
            } => {
                if !viewport.contains(x, y) {
                    return false;
                }
                let hit = tl.press(&layout, x, y);
                if tl.take_scrolled() {
                    self.view.page_dirty = true;
                    cx.request_redraw_all();
                }
                if hit == Hit::Nothing {
                    return false;
                }
                self.pointer = (x, y);
                self.focus.focus(screens::history::TIMELINE);
                self.view.page_dirty = true;
                cx.request_redraw_all();
                true
            }
            Event::Release {
                x,
                y,
                button: Button::Left,
            } => {
                if !viewport.contains(x, y) {
                    let held = tl.cancel();
                    let left = tl.leave();
                    if held || left {
                        self.view.page_dirty = true;
                        cx.request_redraw_all();
                    }
                    return held;
                }
                let o = tl.release(&layout, x, y);
                if o == Outcome::Unused {
                    return false;
                }
                if o == Outcome::Selected
                    && let Some(key) = tl.selected_key().cloned()
                {
                    self.history_select(&key);
                }
                self.view.page_dirty = true;
                cx.request_redraw_all();
                true
            }
            _ => false,
        }
    }
}

impl App for PurgeApp {
    type Message = ();

    fn start(&mut self, cx: &mut Cx<'_, ()>) {
        markers::mark("window_ctor");
        // All workers wake the loop through the link's coalesced empty message.
        let proxy = cx.proxy();
        let mut link = Link::new(move || {
            proxy.send(());
        });
        if let Some(worker) = &self.settings_worker {
            let wake = link.worker_wake();
            worker.send(SettingsWork::Notify(Box::new(move || {
                wake();
            })));
        }
        link.broker.consent = self.broker_consent;
        link.scripted = self.scripted;
        link.start(&self.source);
        self.link = Some(link);
        self.view.blink = platform::caret_blink_time();
        self.retheme(cx);
        if self.remember_place {
            self.place = Some(Placer::start(cx, self.store.window()));
            // Only a run a person sees, on the real engine.
            if !matches!(self.source, Source::Sample { .. }) {
                self.model.update.start(self.model.prefs.update_check);
                self.pump_updates(cx);
            }
        }
        self.timers(cx);
    }

    fn message(&mut self, cx: &mut Cx<'_, ()>, _: ()) {
        if let Some(link) = &self.link {
            link.acknowledge_wake();
        }
        self.take_picked_folder();
        self.take_settings_results(cx);
        self.pump(cx);
        // The link's answer may have opened a dialog or moved the flow off the page.
        self.title_search_settle(cx);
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
        if matches!(name, search_bar::TIMER | search_bar::TIP_TIMER) {
            return self.title_search_timer(cx, name);
        }
        if self.bar_timer(cx, name) {
            return;
        }
        if self.assist_timer(cx, name) {
            return;
        }
        if name == crate::view::FORCE_PATH_TIMER {
            return self.force_timer_fired(cx, name);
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
        self.sync_navigation();
        self.sync_inspectors();
        if matches!(
            self.shutdown,
            Some(Shutdown::Waiting { .. } | Shutdown::Exit)
        ) {
            self.pump(cx);
            self.timers(cx);
            return;
        }
        match event {
            Event::PointerMove { .. } => self.view.pointer_newer = true,
            Event::Key(_) => self.view.pointer_newer = false,
            _ => {}
        }
        // What may change what the page shows has it drawn again while it comes in
        // (`View::page_dirty`): the pointer's moves and the timers say so themselves, the
        // modifiers alone change nothing, and the presses, releases and wheel turns on a page
        // still coming in are passed over (`blocked`).
        let title_taken = self.title_search_event(cx, &event);
        let blocked = match event {
            _ if title_taken => false,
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
        // Then the scrollbars: a press on one, and everything while one is held, is the bar's
        // and reaches nothing under it (TK-4).
        let body_drag = self.view.assist.body_drag;
        let menu_closed = self.close_stale_menu();
        let stale_menu_key = menu_closed && matches!(event, Event::Key(_) | Event::MenuKey { .. });
        let mut menu_right_press = false;
        let mut outside_menu_closed = false;
        if !blocked
            && let Event::Press {
                x,
                y,
                button: Button::Right,
                ..
            } = event
            && let Some(pm) = &self.view.menu
        {
            menu_right_press = pm.menu.contains(x, y);
            if !menu_right_press {
                outside_menu_closed = self.close_menu(false);
            }
        }
        if menu_closed || outside_menu_closed {
            self.view.page_dirty = true;
            cx.request_redraw_all();
        }
        let taken = title_taken
            || stale_menu_key
            || menu_right_press
            || !blocked
                && (self.force_event(cx, &event)
                    || self.assist_field_event(cx, &event)
                    || self.search_event(cx, &event)
                    || (body_drag && self.assist_text_event(cx, &event))
                    || self.bar_event(cx, &event)
                    || (!body_drag && self.assist_text_event(cx, &event))
                    || self.history_event(cx, &event));
        match event {
            _ if blocked || taken => {}
            Event::PointerMove { x, y } => self.pointer_move(cx, x, y),
            Event::PointerLeave => {
                // Gone: the end of a page switch has nothing to look under.
                self.pointer = (-1.0, -1.0);
                if self.hover.is_some() || self.view.list.hot.is_some() {
                    self.hover = None;
                    self.view.list.hot = None;
                    cx.request_redraw_all();
                }
            }
            Event::Press {
                x,
                y,
                button: Button::Left,
                clicks,
            } => self.press(cx, x, y, clicks),
            Event::Press {
                x,
                y,
                button: Button::Right,
                ..
            } => {
                if self.object_menu(Some((x, y))) {
                    cx.request_redraw_all();
                }
            }
            Event::Release {
                x,
                y,
                button: Button::Left,
            } => self.release(cx, x, y),
            Event::Wheel { dx, dy, precise } => self.wheel(cx, dx, dy, precise),
            Event::Key(k) => self.key(cx, k),
            Event::MenuKey { .. } => {
                self.focus.key_used();
                if self.object_menu(None) {
                    cx.request_redraw_all();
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
            // TK-13: the drop on the whole window.
            Event::FileHovered(path) => self.file_hovered(cx, &path),
            Event::FileHoverCancelled => self.file_hover_ended(cx),
            Event::FileDropped(path) => self.file_dropped(cx, path),
            _ => {}
        }
        self.pump(cx);
        // An action (UIA, Narrator) or the link's answer may have changed the page or opened
        // something over it, with no event the field saw.
        self.title_search_settle(cx);
        self.search_settle(cx);
        self.assist_settle();
        self.sync_scope();
        self.sync_edit_ime(cx);
        if let Some(place) = &mut self.place {
            place.watch(cx, cx.now());
        }
        self.timers(cx);
    }

    fn draw(&mut self, cx: &mut Cx<'_, ()>, p: &mut Painter, _damage: Rect) {
        let began = Instant::now();
        // TK-13: the files of a drop come one event each with nothing marking the last; the
        // frame after them takes them together.
        self.take_drop(cx);
        self.sync_navigation();
        self.sync_inspectors();
        self.view.clear_stale_keep_error(&self.model);
        if let Some(place) = &mut self.place {
            place.drawn(cx);
        }
        let size = cx.size();
        self.view.drawn_size = size;
        // UI-FULLFROST: where this frame draws (`glass`).
        self.view.glass.begin(p);
        self.focus.begin_frame();
        let switching = self.view.page_tx.running();
        let look = self.look_at(size.0);
        self.view.list.bar_held = self
            .bar_ptrs
            .get(crate::bars::Pane::Programs)
            .held()
            .is_some();
        let previous_prompt_areas = self
            .view
            .assist
            .prompts
            .each_ref()
            .map(|prompt| prompt.area);
        let previous_body_area = self.view.assist.body_area;
        let ctls = {
            let mut ui = Ui {
                p: &mut *p,
                cx: &mut *cx,
                pal: self.pal,
                look,
                hc: self.hc,
                link_ink: self.link_ink,
                focus: &mut self.focus,
                ctls: Vec::with_capacity(160),
                descs: Vec::new(),
                hover: self.hover,
                pressed: self.pressed,
                modal: false,
                size,
                bars: Vec::new(),
                bar_active: self.bar_ptrs.active(),
                page: self.model.page,
                hit_clip: None,
                measuring_body: false,
            };
            screens::draw(&mut ui, &self.model, &mut self.view);
            self.bars_drawn = std::mem::take(&mut ui.bars);
            self.descs = std::mem::take(&mut ui.descs);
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
        if self.view.assist.body_drag
            && previous_body_area != self.view.assist.body_area
            && self.drag_assist_body_with(p)
        {
            self.view.page_dirty = true;
            cx.request_redraw_all();
        }
        if self.model.page == Page::History
            && self
                .script_history_capture
                .is_some_and(|height| size.1 >= height)
            && let Some(target) = self
                .ctls
                .iter()
                .flat_map(|c| c.scroll_targets)
                .flatten()
                .find(|t| t.pane == crate::bars::Pane::Page)
        {
            self.script_history_frame = Some((
                target.offset,
                (target.content - target.view.h).max(0.0),
                self.view.page_scroll.target(),
            ));
            self.script_history_capture = None;
        }
        self.assist_prompts_drawn(cx, previous_prompt_areas);
        self.sync_edit_ime(cx);
        if self.script.is_some() && self.force_live() && self.view.force_rising {
            if let Some(caret) = self.script_ime_focus.filter(|rect| rect.h > 0.0) {
                self.script_force_caret_mid = Some(caret);
            }
        }
        if self.script.is_some() && self.paint_check.is_none() {
            self.paint_check = Some(crate::paint::self_check(p));
        }
        if self.script.is_some() && self.hc && self.model.page == Page::Programs {
            self.script_hc_selection = crate::script_steps::field_selection_frame(self, p);
        }
        if self.script.is_some() && self.hc && self.model.page == Page::History {
            self.history_contrast_check =
                Some(crate::script_steps::history_contrast_frame(self, p));
        }
        if self.script.is_some() && self.model.page == Page::Quarantine {
            self.review_bounds_check = crate::script_steps::quarantine_review_bounds(self, p);
        }
        if self.script.is_some() {
            self.delete_outline_check = crate::script_steps::delete_outline_frame(self, p);
            self.leftovers_hover_check = crate::script_steps::leftovers_hover_frame(self, p);
        }
        if self.script.is_some() && self.view.prefs_save_failed {
            self.script_prefs_frame = Some(crate::script_steps::prefs_notice_frame(self, p));
        }
        if self.script.is_some() && self.view.title_search.widget.is_open() {
            self.search_frame_check = Some(crate::script_steps::search_frame(self, p));
        }
        if self.script.is_some() {
            self.details_wrap_check = crate::script_steps::layout::details_frame(self, p);
            self.assistant_layout_check =
                crate::script_steps::layout::assistant_frame(&self.note, cx, p, self.pal, look);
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
            } else if self.model.prefs.backdrop && self.script.is_none() {
                println!("shot: the chrome was not frosted (no keyboard, or no backdrop here)");
            }
            if !self.shot_as.is_empty() {
                self.shoot_as(cx, p, &path);
            }
        }
        // UI-FULLFROST: the marked pixels keyed at the fixed strength, the frame as drawn kept
        // for the next (`glass`). After the shot: it is the frame as drawn.
        let keys = cx.frosted().then(|| self.glass_keys());
        let lk = self.look_at(size.0);
        // The sidebar as this frame drew it: its width moves while it collapses (TK-2).
        let rail_w = self.view.shown_rail.unwrap_or(lk.rail_w);
        let areas = crate::glass::areas(crate::glass::FIXED.0, lk.title_h, rail_w, size);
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

// ---- UI-FULLFROST: the backdrop's keys ---------------------------------------------------------

impl PurgeApp {
    /// The keys of the look in force (`glass::Keys`, at 1.0's fixed cover and strength), made
    /// again when the palette or the theme's wash changed.
    fn glass_keys(&mut self) -> crate::glass::Keys {
        let wash = self.model.prefs.theme.bold() && !self.hc;
        let want = (self.pal, wash);
        match self.glass_keys {
            Some((pal, w, keys)) if (pal, w) == want => keys,
            _ => {
                let (covers, strength) = crate::glass::FIXED;
                let keys = crate::glass::Keys::new(&want.0, covers, want.1, strength);
                self.glass_keys = Some((want.0, want.1, keys));
                keys
            }
        }
    }
}

/// The offset a pane's scrollbar moves (`bars::Pane`).
fn pane_scroll(v: &mut View, pane: crate::bars::Pane) -> &mut scroll::SmoothScroll {
    use crate::bars::Pane;
    match pane {
        Pane::Programs => &mut v.list.scroll,
        Pane::Left => &mut v.left_scroll,
        Pane::Page => &mut v.page_scroll,
        Pane::Confirm => &mut v.confirm_scroll,
        Pane::AssistCards => &mut v.assist.cards,
        Pane::AssistModal => &mut v.assist.modal,
        Pane::Details => &mut v.details_scroll,
        Pane::ProgramsDialog => &mut v.pdialog_scroll,
        Pane::Evidence => &mut v.ev_scroll,
    }
}

/// What a text field's edit menu is called to a reader.
const EDIT_MENU_LABEL: &str = "Edit";
const ASSIST_MODELS: &str = "AssistModelList";

/// The AutomationId of a drop-down's open list: its field's, with "List".
fn dd_list_author(dd: Id) -> String {
    format!("{}List", dd.author())
}

fn prompt_menu_author(id: Id) -> String {
    if id == screens::assist::PROMPT {
        "AssistEditMenu0".to_owned()
    } else {
        "AssistEditMenu5".to_owned()
    }
}

/// A text field with an edit menu (`textfield::FieldInput`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum EditMenu {
    TitleSearch,
    Search,
    Force,
    AssistModel,
    Assist(usize),
}

impl EditMenu {
    /// The menu's AutomationId.
    fn author(self) -> String {
        match self {
            EditMenu::TitleSearch => "TitleSearchEditMenu".to_string(),
            EditMenu::Search => "SearchEditMenu".to_string(),
            EditMenu::Force => "ForcePathEditMenu".to_string(),
            EditMenu::AssistModel => "AssistModelEditMenu".to_string(),
            EditMenu::Assist(i) => format!("AssistEditMenu{}", i + 1),
        }
    }
}

/// `--shot-as`: one more picture of each shot, the frame drawn again off screen at this logical
/// size and scale (the host has no DPI switch: the audit of text at 125 and 150 % and at the
/// compact size, user findings 2026-12-04).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ShotAs {
    pub size: (f32, f32),
    pub scale: f32,
}

impl ShotAs {
    /// "1080x700@1.5": a logical size and a scale (1 when left out).
    pub fn parse(s: &str) -> Option<ShotAs> {
        let (size, scale) = s.split_once('@').unwrap_or((s, "1"));
        let (w, h) = size.split_once('x')?;
        let shot = ShotAs {
            size: (w.trim().parse().ok()?, h.trim().parse().ok()?),
            scale: scale.trim().parse().ok()?,
        };
        let ok = |v: f32, lo: f32, hi: f32| v.is_finite() && (lo..=hi).contains(&v);
        (ok(shot.size.0, 320.0, 4000.0)
            && ok(shot.size.1, 240.0, 3000.0)
            && ok(shot.scale, 0.5, 3.0))
        .then_some(shot)
    }

    fn tag(self) -> String {
        format!("{}x{}@{}", self.size.0, self.size.1, self.scale)
    }
}

#[test]
fn shot_as_reads_a_size_and_a_scale() {
    assert_eq!(
        ShotAs::parse("1080x700@1.5"),
        Some(ShotAs {
            size: (1080.0, 700.0),
            scale: 1.5
        })
    );
    assert_eq!(ShotAs::parse("1360x860").map(|s| s.scale), Some(1.0));
    assert_eq!(
        ShotAs::parse("1360x860@1.25").map(ShotAs::tag).as_deref(),
        Some("1360x860@1.25")
    );
    assert_eq!(ShotAs::parse("10x10"), None);
    assert_eq!(ShotAs::parse("1360x860@9"), None);
    assert_eq!(ShotAs::parse("wide"), None);
}

impl PurgeApp {
    /// `--shot-as`: the frame just shot drawn again off screen at each size and scale, written
    /// beside `path` (`01-name.1080x700@1.5.png`). The window's own frame is drawn again after,
    /// so its controls and focus are its own.
    fn shoot_as(&mut self, cx: &mut Cx<'_, ()>, p: &mut Painter, path: &std::path::Path) {
        for shot in self.shot_as.clone() {
            let (w, h) = shot.size;
            // The toolkit names no bitmap type of its own: the window's, emptied to the size.
            let mut bmp = p.bmp.clone();
            bmp.width = (w * shot.scale).round() as u32;
            bmp.height = (h * shot.scale).round() as u32;
            bmp.pixels = vec![0; bmp.width as usize * bmp.height as usize * 4];
            {
                let mut q = Painter::new(&mut bmp, &mut *p.gfx, shot.scale);
                self.focus.begin_frame();
                let mut ui = Ui {
                    p: &mut q,
                    cx: &mut *cx,
                    pal: self.pal,
                    look: self.look_at(w),
                    hc: self.hc,
                    link_ink: self.link_ink,
                    focus: &mut self.focus,
                    ctls: Vec::with_capacity(160),
                    descs: Vec::new(),
                    hover: self.hover,
                    pressed: self.pressed,
                    modal: false,
                    size: shot.size,
                    bars: Vec::new(),
                    bar_active: self.bar_ptrs.active(),
                    page: self.model.page,
                    hit_clip: None,
                    measuring_body: false,
                };
                screens::draw(&mut ui, &self.model, &mut self.view);
                self.focus.end_frame();
            }
            let out = path.with_extension(format!("{}.png", shot.tag()));
            match bmp.write_png(&out) {
                Ok(()) => println!("shot: {}", out.display()),
                Err(e) => println!("shot failed: {}: {e}", out.display()),
            }
        }
        cx.request_redraw_all();
    }
}

fn ime_owns_key(
    field: &mdshared_ui::textfield::TextField,
    input: &mdshared_ui::textfield::FieldInput,
    focused: bool,
    event: &Event,
) -> bool {
    // The IME reports the resulting commit or cancel separately. The edit menu takes priority.
    focused
        && !input.menu_open()
        && field.preedit().is_some()
        && matches!(event, Event::Key(k) if matches!(k.name, Some(KeyName::Enter | KeyName::Escape)))
}
