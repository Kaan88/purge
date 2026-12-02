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
use std::time::{Duration, Instant};

use mdshared_ui::host::{self, Config};
use mdshared_ui::platform;

mod app;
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
mod sample_broker;
mod screens;
mod script;
mod script_steps;
mod transition;
mod ui;
mod view;
mod winplace;

use app::{Options, PurgeApp};
use look::{Choice, Design, Preset, ThemeChoice, Transition};
use markers::BenchUntil;
use mdshared_app::backdrop::Backdrop;
use model::Page;
use prefs::Store;
use purge_client::broker::ConsentUi;
use purge_ui_model::level::{self, LevelBar, Start};

const HELP: &str = "Purge: uninstalls programs and what they leave behind.

  --theme <name>       system, light or dark, for this run (the saved choice is kept)
  --look <name>        standard or bold, for this run
  --colour <name>      windows, blue, teal, violet, amber, rose or graphite, for this run
  --transition <name>  none, fade, slide, slide-side, flow, slide-up, scale or depth, for this run
  --backdrop <name>    off, mica or acrylic, for this run
  --backdrop-covers <c> chrome (the title row and the rail) or window (the whole window),
                       for this run
  --backdrop-strength <n>  0 to 100: how much of the backdrop shows, for this run
  --page <key>         open on programs, queue, leftovers, history, vault or settings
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
  --timeout <n>        end the process after n seconds, whatever it is doing
                       (default: 240 with --script, n + 15 with --seconds, none otherwise)

In the window: Ctrl+F searches, Ctrl+1..6 opens a page, Ctrl+K opens the command palette.";

/// The hard limit of a `--script` run, in seconds: the walk itself takes about 300 (M5-UI).
const SCRIPT_LIMIT_S: u64 = 420;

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

fn main() {
    let launched = Instant::now();
    markers::mark("main");
    let mut theme: Option<ThemeChoice> = None;
    let mut design: Option<Design> = None;
    let mut preset: Option<Preset> = None;
    let mut transition: Option<Transition> = None;
    let mut backdrop: Option<Backdrop> = None;
    // UI-FULLFROST.
    let mut covers: Option<look::Covers> = None;
    let mut strength: Option<u8> = None;
    let mut page = Page::Programs;
    let mut seconds: Option<u64> = None;
    let mut script = false;
    let mut shots: Option<PathBuf> = None;
    let mut shot_at_end: Option<PathBuf> = None;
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
            "--transition" => transition = Some(choice("--transition", args.next())),
            "--backdrop" => backdrop = Some(choice("--backdrop", args.next())),
            // UI-FULLFROST.
            "--backdrop-covers" => covers = Some(choice("--backdrop-covers", args.next())),
            "--backdrop-strength" => match args.next().as_deref().and_then(glass::parse_strength) {
                Some(n) => strength = Some(n),
                None => {
                    eprintln!("Purge: --backdrop-strength takes a number from 0 to 100");
                    std::process::exit(2);
                }
            },
            "--page" => match args.next().as_deref().and_then(Page::parse_key) {
                Some(p) => page = p,
                None => {
                    eprintln!(
                        "Purge: --page takes programs, queue, leftovers, history, vault or settings"
                    );
                    std::process::exit(2);
                }
            },
            "--sample" => source = Some(link::Source::Sample { bench_rows: 0 }),
            // The command line only, for one run, and not a saved setting: until the toolkit
            // dialog has passed its review and the VM test, the TaskDialog is what a start of
            // Purge shows unless this run asked otherwise (M3_DESIGN 8.3).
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
    if let Some(limit) = limit {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(limit));
            eprintln!("Purge: still running after {limit} s, the limit: ending the process");
            std::process::exit(124);
        });
    }

    // The walk starts from the defaults and writes no settings file.
    if !script && !matches!(source, Some(link::Source::Sample { .. })) {
        mcp_bridge::clear_stale_at_start();
    }
    let mut store = if script { Store::none() } else { Store::user() };
    let saved = store.load();
    let mut prefs = saved;
    prefs.theme = theme.unwrap_or(prefs.theme);
    prefs.design = design.unwrap_or(prefs.design);
    prefs.preset = preset.unwrap_or(prefs.preset);
    prefs.transition = transition.unwrap_or(prefs.transition);
    prefs.backdrop = backdrop.unwrap_or(prefs.backdrop);
    // UI-FULLFROST.
    prefs.glass.covers = covers.unwrap_or(prefs.glass.covers);
    prefs.glass.strength = strength.unwrap_or(prefs.glass.strength);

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
        winplace::FIXED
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
        script,
        shots,
        shot_at_end,
        launched,
        args: argv,
        level,
    };
    if let Err(e) = host::run(config, PurgeApp::new(o)) {
        eprintln!("Purge: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::checks_level;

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
