//! `Purge.exe`, the window (docs/UI_RUST_PLAN.md), on the shared Rust toolkit `mdshared-ui`. Its
//! look is the approved mockup's (`mockup/rust-ui`, 1225d9a): one combined design and Bold, the
//! colour presets in light and dark, the page transitions, high contrast.
//!
//! The shell (UI-SHELL) is the host loop, the accessibility tree, the title row, the rail, the
//! pages, the settings and the launch markers. The Programs page is fed by the engine
//! (`purge-engine.exe` beside this exe) through `link` (UI-WIRE); the other pages wait for wave 2
//! (`model`).
#![windows_subsystem = "windows"]

use std::path::PathBuf;
use std::sync::{
    Arc,
    atomic::{AtomicU8, Ordering},
};
use std::time::{Duration, Instant};

use mdshared_ui::host::{self, Config};
use mdshared_ui::platform;

mod app;
mod bars;
mod clock;
mod flow;
// UI-FULLFROST.
mod glass;
mod icons;
mod keep_file;
mod link;
mod look;
mod markers;
mod mcp_bridge;
mod model;
mod paint;
mod prefs;
mod rail;
mod sample_broker;
mod screens;
mod script;
mod script_steps;
mod search_bar;
mod transition;
mod ui;
mod update;
mod view;
mod winplace;

use app::{Options, PurgeApp};
use look::{Choice, Design, Preset, ThemeChoice};
use markers::BenchUntil;
use model::Page;
use prefs::Store;
use purge_client::broker::ConsentUi;
use purge_ui_model::level::{self, LevelBar, Start};

const HELP: &str = "Purge: uninstalls programs and what they leave behind.

  --theme <name>       system, light, dark or bold, for this run (the saved choice is kept)
  --look <name>        before 1.0's themes: bold is the Bold theme, standard keeps --theme
  --colour <name>      windows, blue, teal, violet, amber, rose or graphite, for this run
  --backdrop <name>    on or off (mica and acrylic are on), for this run
  --page <key>         open on programs, uninstall, history or settings (also the older
                       queue and leftovers: Uninstall; vault: History's quarantine)
  --transition, --backdrop-covers, --backdrop-strength
                       older builds' settings: each takes its value and is passed over
  --sample             show the sample data without starting the engine
  --broker-consent <n> who draws the administrator part's security prompt, for this run:
                       taskdialog (Windows) or toolkit (Purge's own look, the release default)
  --bench-stub         the launch bench's sample engine: 300 rows, no engine started
  --bench-exit         close once the launch markers are written (PURGE_BENCH_OUT)
  --bench-until <m>    the marker the bench waits for: presented, names_visible (the
                       default: the program names are in a presented frame) or icons_visible
                       (the rows on screen show their icons; a live engine only)
  --seconds <n>        close by itself after n seconds
  --shot <file>        with --seconds: write a PNG of the last frame before closing
  --script             walk through the screens by made-up events on the sample data,
                       print what was checked, close; starts from the default settings and
                       saves nothing
  --shots <dir>        with --script: write a PNG of the frame after each step
  --size <w>x<h>       with --script or --seconds: the window's client size in DIP instead of
                       1360x860, no smaller than 1080x700 (the compact acceptance walks at
                       1080x700, the supported minimum)
  --shot-as <list>     with --shots or --shot: also draw each shot off screen at these
                       logical sizes and scales, as 1080x700@1,1360x860@1.5
  --timeout <n>        end the process after n seconds, whatever it is doing
                       (implicit limit: 1800 with --script, n + 15 with --seconds)

In the window: Ctrl+1..4 opens Programs, Uninstall, History or Settings; Ctrl+K or Ctrl+F
opens the search.";

/// The full 789-step hidden walk takes about 600 seconds (597 s at 1360x860 on 2026-12-11); see DECISIONS 2026-12-11.
const SCRIPT_LIMIT_S: u64 = 1800;
const TIMED_WATCHDOG_GRACE: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(crate) struct TimedWatchdog(AtomicU8);

impl TimedWatchdog {
    const RUNNING: u8 = 0;
    const PAUSED: u8 = 1;
    const DISARMED: u8 = 2;

    pub(crate) fn pause(&self, pause: bool) {
        let value = if pause { Self::PAUSED } else { Self::RUNNING };
        // Only the UI thread changes the state. The watchdog thread only reads it.
        if self.0.load(Ordering::Relaxed) != Self::DISARMED {
            self.0.store(value, Ordering::Release);
        }
    }

    pub(crate) fn disarm(&self) {
        self.0.store(Self::DISARMED, Ordering::Release);
    }

    /// Called after the implicit limit elapses. Return whether the watchdog should exit.
    fn await_running(&self, deadline: Instant, wait: impl Fn()) -> bool {
        loop {
            match self.0.load(Ordering::Acquire) {
                Self::DISARMED => return false,
                Self::PAUSED if Instant::now() < deadline => wait(),
                _ => return true,
            }
        }
    }
}

/// Whether this run compares its level with the desktop's (UI-LEVEL): only a run of the real
/// engine that a person uses. `--sample`, `--bench-stub`, `--script`, the launch bench, a timed
/// run and its shot do not: they start no uninstaller, and the walk and the bench must not start
/// another Purge.
fn checks_level(
    script: bool,
    source_given: bool,
    bench: bool,
    seconds: Option<u64>,
    shot: bool,
) -> bool {
    !script && !source_given && !bench && seconds.is_none() && !shot
}

/// The start's level check (`purge_ui_model::level::decide`): `None` to start as usual, or the
/// bar the Programs page shows. When Purge was started as administrator by the user the desktop
/// runs as, it asks the shell to start it again at the user's level and ends here; if the shell
/// does not take it, it starts as usual with the bar that offers "Restart normally".
fn level_at_start(argv: &[String], restarted: bool) -> Option<LevelBar> {
    let token = |f: &purge_client::level::TokenFacts| level::Token {
        user_sid: f.user_sid.clone(),
        elevated: f.elevated,
    };
    let (own, shell) = match purge_client::level::facts() {
        Ok(facts) => facts,
        Err(e) => {
            // Not read: the engine's own check still refuses, and its bar says the same.
            eprintln!("Purge: could not compare its level with the desktop's: {e}");
            return None;
        }
    };
    match level::decide(&token(&own), shell.as_ref().map(token).as_ref(), restarted) {
        Start::Run => None,
        Start::Bar(bar) => Some(bar),
        Start::Relaunch => match purge_client::level::relaunch_at_user_level(argv) {
            Ok(()) => std::process::exit(0),
            Err(e) => {
                eprintln!("Purge: could not restart at your level: {e}");
                Some(LevelBar::Elevated)
            }
        },
    }
}

/// A value of a choice on the command line, or the end of the run with a usage message.
fn choice<C: Choice>(flag: &str, value: Option<String>) -> C {
    match value.as_deref().and_then(C::parse) {
        Some(v) => v,
        None => {
            eprintln!("Purge: {flag} takes one of {}", C::names());
            std::process::exit(2);
        }
    }
}

/// The theme of this run from the saved one and the command line: `--theme` names it, `bold`
/// too; the older `--look bold` is the Bold theme, `--look standard` the plain `--theme` (or,
/// without one, the saved theme, unless that is Bold: then the system's light or dark).
fn run_theme(
    saved: ThemeChoice,
    theme: Option<ThemeChoice>,
    design: Option<Design>,
) -> ThemeChoice {
    match (design, theme) {
        (Some(Design::Bold), _) => ThemeChoice::Bold,
        (_, Some(t)) => t,
        (Some(Design::Standard), None) if saved == ThemeChoice::Bold => ThemeChoice::System,
        _ => saved,
    }
}

fn main() {
    let launched = Instant::now();
    markers::mark("main");
    let mut theme: Option<ThemeChoice> = None;
    let mut design: Option<Design> = None;
    let mut preset: Option<Preset> = None;
    let mut backdrop: Option<bool> = None;
    let mut page = Page::Programs;
    let mut seconds: Option<u64> = None;
    let mut script = false;
    let mut shots: Option<PathBuf> = None;
    let mut shot_at_end: Option<PathBuf> = None;
    let mut shot_as = Vec::new();
    let mut fixed_size: Option<(f32, f32)> = None;
    let mut bench_exit = false;
    let mut bench_until = BenchUntil::Names;
    let mut source: Option<link::Source> = None;
    let mut timeout: Option<u64> = None;
    let mut broker_consent = ConsentUi::default();
    let mut restarted = false;
    // UI-LEVEL: kept whole for "Restart normally", which starts Purge again with them.
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let mut args = argv.iter().cloned();
    while let Some(a) = args.next() {
        match a.as_str() {
            "--theme" => theme = Some(choice("--theme", args.next())),
            "--look" | "--design" => design = Some(choice("--look", args.next())),
            "--colour" | "--color" => preset = Some(choice("--colour", args.next())),
            "--backdrop" => match args.next().as_deref().and_then(look::parse_backdrop) {
                Some(on) => backdrop = Some(on),
                None => {
                    eprintln!("Purge: --backdrop takes on or off");
                    std::process::exit(2);
                }
            },
            // Older builds' settings, which 1.0 does not have: the value is taken and passed
            // over, never refused (docs/DESIGN_1_0.md, the settings' migration).
            "--transition" | "--backdrop-covers" | "--backdrop-strength" => {
                let _ = args.next();
                eprintln!("Purge: {a} is an older build's setting; passed over");
            }
            "--page" => match args.next().as_deref().and_then(Page::parse_key) {
                Some(p) => page = p,
                None => {
                    eprintln!(
                        "Purge: --page takes programs, uninstall, history or settings (or queue, leftovers, vault)"
                    );
                    std::process::exit(2);
                }
            },
            "--sample" => source = Some(link::Source::Sample { bench_rows: 0 }),
            // This command-line option applies to one run. The toolkit consent dialog is
            // the release default.
            "--broker-consent" => match args.next().as_deref().and_then(ConsentUi::parse) {
                Some(c) => broker_consent = c,
                None => {
                    eprintln!("Purge: --broker-consent takes taskdialog or toolkit");
                    std::process::exit(2);
                }
            },
            // The WinUI bench's stub: hello and 300 rows, answered at once.
            "--bench-stub" => source = Some(link::Source::Sample { bench_rows: 300 }),
            "--bench-exit" => bench_exit = true,
            "--bench-until" => match args.next().as_deref().and_then(BenchUntil::parse) {
                Some(u) => bench_until = u,
                None => {
                    eprintln!(
                        "Purge: --bench-until takes presented, names_visible or icons_visible"
                    );
                    std::process::exit(2);
                }
            },
            // UI-LEVEL: this copy was started by a relaunch at the user's level; it never
            // relaunches on its own again.
            purge_client::level::RESTARTED_FLAG => restarted = true,
            "--seconds" => seconds = args.next().and_then(|s| s.parse().ok()),
            "--script" => script = true,
            "--timeout" => timeout = args.next().and_then(|s| s.parse().ok()),
            "--shots" => shots = args.next().map(PathBuf::from),
            "--shot" => shot_at_end = args.next().map(PathBuf::from),
            "--size" => {
                // One meaning for the compact walk and for an audit at another size: the
                // client size in DIP (a scale after `@` is passed over).
                fixed_size = args
                    .next()
                    .and_then(|s| app::ShotAs::parse(&s.to_ascii_lowercase()))
                    .map(|s| s.size);
            }
            "--shot-as" => {
                shot_as = args
                    .next()
                    .unwrap_or_default()
                    .split(',')
                    .filter_map(app::ShotAs::parse)
                    .collect();
            }
            "--help" | "-h" | "/?" => {
                println!("{HELP}");
                return;
            }
            // Like the WinUI app, a switch this build does not know is passed over: the bench
            // and the rig give switches of their own.
            other => eprintln!("Purge: {other} is not a switch of this build; passed over"),
        }
    }
    // A panic inside the event loop's callback was seen not to end the process (the loop went
    // on spinning at full CPU). So a panic prints what it has to say and ends the process here.
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        default_hook(info);
        std::process::exit(101);
    }));
    // A run with nobody at the keyboard never outlives its limit, whatever the loop does: the
    // watchdog is a thread of its own and asks nothing of the event loop.
    let limit = timeout.or(match (script, seconds) {
        (true, _) => Some(SCRIPT_LIMIT_S),
        (false, Some(s)) => Some(s + 15),
        (false, None) => None,
    });
    let timed_watchdog = (timeout.is_none() && !script && seconds.is_some())
        .then(|| Arc::new(TimedWatchdog::default()));
    if let Some(limit) = limit {
        let watchdog = timed_watchdog.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(limit));
            if watchdog.is_some_and(|watchdog| {
                !watchdog.await_running(Instant::now() + TIMED_WATCHDOG_GRACE, || {
                    std::thread::sleep(Duration::from_millis(50));
                })
            }) {
                return;
            }
            eprintln!("Purge: still running after {limit} s, the limit: ending the process");
            std::process::exit(124);
        });
    }

    // The walk starts from the defaults and writes no settings file.
    let mut store = if script { Store::none() } else { Store::user() };
    let saved = store.load();
    let mut prefs = saved;
    prefs.theme = run_theme(prefs.theme, theme, design);
    prefs.preset = preset.unwrap_or(prefs.preset);
    prefs.backdrop = backdrop.unwrap_or(prefs.backdrop);

    // The window's place is remembered only in a run a person sees: the walk, a timed run (and its
    // shot) and the launch bench keep a fixed size and the system's position, and neither read
    // nor write the saved place (`winplace`).
    let bench = bench_exit
        || std::env::var_os("PURGE_BENCH_OUT").is_some_and(|v| !v.is_empty())
        || matches!(source, Some(link::Source::Sample { bench_rows }) if bench_rows > 0);
    let remember_place = !script && !bench && seconds.is_none() && shot_at_end.is_none();

    // UI-LEVEL: before the engine is started (it inherits this token), Purge's level against the
    // desktop's. A run on sample data or with nobody at the keyboard does not check.
    let level = if checks_level(
        script,
        source.is_some(),
        bench,
        seconds,
        shot_at_end.is_some(),
    ) {
        level_at_start(&argv, restarted)
    } else {
        None
    };
    let size = if remember_place {
        winplace::DEFAULT
    } else {
        // `--size`: the walk or a timed run at another size than the fixed one (the compact
        // acceptance walk, an audit at the compact size); never under the smallest.
        fixed_size
            .map(|s| (s.0.max(winplace::MIN.0), s.1.max(winplace::MIN.1)))
            .unwrap_or(winplace::FIXED)
    };
    let config = Config::new("Purge")
        .size(size.0, size.1)
        .min_size(winplace::MIN.0, winplace::MIN.1)
        .app_id("Purge")
        .icon_png(include_bytes!("../assets/Purge.png"))
        .dark(prefs.theme.dark(platform::system_is_dark()));
    let o = Options {
        prefs,
        saved,
        store,
        remember_place,
        page,
        bench_exit,
        bench_until,
        // The walk checks what it knows: the sample data.
        source: if script {
            link::Source::Sample { bench_rows: 0 }
        } else {
            source.unwrap_or_else(|| link::Source::beside_exe(bench_exit))
        },
        broker_consent,
        // The walk starts with no rule and writes no keep.json.
        keep: if script {
            keep_file::KeepFile::none()
        } else {
            keep_file::KeepFile::user()
        },
        seconds,
        timed_watchdog,
        script,
        shots,
        shot_at_end,
        shot_as,
        launched,
        args: argv,
        level,
    };
    let (settings, settings_thread) = prefs::worker::Worker::start(o.store.clone()).unzip();
    let result = host::run(config, PurgeApp::new(o, settings));
    // The window and event loop are closed. Finish any queued saves before exiting.
    if let Some(thread) = settings_thread {
        let _ = thread.join();
    }
    if let Err(e) = result {
        eprintln!("Purge: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Design, Instant, TIMED_WATCHDOG_GRACE, ThemeChoice, TimedWatchdog, checks_level, run_theme,
    };

    #[test]
    fn the_timed_watchdog_waits_for_persistence_and_respects_keep_open() {
        let watchdog = TimedWatchdog::default();
        watchdog.pause(true);
        let deadline = Instant::now() + TIMED_WATCHDOG_GRACE;
        assert!(watchdog.await_running(deadline, || watchdog.pause(false)));
        watchdog.pause(true);
        assert!(watchdog.await_running(Instant::now(), || panic!("the grace expired")));
        assert!(!watchdog.await_running(deadline, || watchdog.disarm()));
        watchdog.pause(false);
        assert!(!watchdog.await_running(deadline, || panic!("Keep open disarmed the watchdog")));
    }

    #[test]
    fn the_old_look_switch_still_chooses_a_theme() {
        use ThemeChoice::*;
        assert_eq!(run_theme(Light, None, None), Light, "the saved one");
        assert_eq!(run_theme(Light, Some(Bold), None), Bold);
        assert_eq!(run_theme(Dark, None, Some(Design::Bold)), Bold);
        assert_eq!(run_theme(Bold, Some(Light), Some(Design::Bold)), Bold);
        assert_eq!(run_theme(Bold, Some(Dark), Some(Design::Standard)), Dark);
        assert_eq!(run_theme(Light, None, Some(Design::Standard)), Light);
        assert_eq!(run_theme(Bold, None, Some(Design::Standard)), System);
    }

    #[test]
    fn only_a_run_a_person_uses_checks_its_level() {
        assert!(checks_level(false, false, false, None, false));
        // --script, --sample or --bench-stub, the bench, --seconds, --shot.
        assert!(!checks_level(true, false, false, None, false));
        assert!(!checks_level(false, true, false, None, false));
        assert!(!checks_level(false, false, true, None, false));
        assert!(!checks_level(false, false, false, Some(5), false));
        assert!(!checks_level(false, false, false, None, true));
    }
}
