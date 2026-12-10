//! Runs on the host's main thread, with a real Cx and an isolated settings file.

use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use mdshared_ui::gfx::{Painter, Rect};
use mdshared_ui::host::{self, App, Config, Cx, Event};

use crate::app::{Options, PurgeApp};
use crate::link::Source;
use crate::model::Page;
use crate::prefs::Store;
use crate::ui::id;

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn app(path: &Path) -> PurgeApp {
    let mut store = Store::at(path.to_owned());
    let saved = store.load();
    PurgeApp::new(Options {
        prefs: saved,
        saved,
        store,
        keep: crate::keep_file::KeepFile::none(),
        remember_place: false,
        page: Page::Settings,
        seconds: None,
        timed_watchdog: None,
        script: false,
        shots: None,
        shot_at_end: None,
        shot_as: Vec::new(),
        bench_exit: false,
        bench_until: crate::markers::BenchUntil::Names,
        source: Source::Sample { bench_rows: 0 },
        broker_consent: Default::default(),
        launched: Instant::now(),
        args: Vec::new(),
        level: None,
    })
}

fn check(app: &PurgeApp, expected: bool) {
    assert_eq!(app.model.prefs.watch, expected, "reloaded switch value");
    assert_eq!(app.model.prefs.start_values(true).watch, Some(expected));
    assert_eq!(
        app.model.flow.page.controller().start_values().watch,
        Some(expected)
    );
}

struct WatchPersistence(PathBuf);

impl App for WatchPersistence {
    type Message = ();

    fn start(&mut self, cx: &mut Cx<'_, ()>) {
        let mut first = app(&self.0);
        check(&first, true);
        first.activate(cx, id("PrefWatchSwitch"));
        first.activate(cx, id("PrefWeakSwitch"));
        check(&first, false);
        drop(first);

        let mut second = app(&self.0);
        check(&second, false);
        second.activate(cx, id("PrefWatchSwitch"));
        second.activate(cx, id("PrefWeakSwitch"));
        check(&second, true);
        drop(second);

        check(&app(&self.0), true);
        println!("prefs_watch_survives_restart: ok");
        cx.exit();
    }

    fn event(&mut self, _: &mut Cx<'_, ()>, _: Event) {}

    fn draw(&mut self, _: &mut Cx<'_, ()>, _: &mut Painter, _: Rect) {}
}

pub fn run() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = TempDir(
        std::env::temp_dir().join(format!("purge-watch-host-{}-{nonce}", std::process::id())),
    );
    std::fs::create_dir(&dir.0).unwrap();
    host::run(
        Config::new("Purge watch persistence test").background(true),
        WatchPersistence(dir.0.join("ui-settings.ini")),
    )
    .unwrap();
}
