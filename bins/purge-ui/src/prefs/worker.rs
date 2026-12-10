//! Ordered settings I/O. The UI applies preference changes before sending them here.

use std::cell::Cell;
use std::io;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::{self, JoinHandle};

use super::{PrefChanges, Prefs, RecentSearch, Store, WindowState};

pub(crate) enum Work {
    Notify(Box<dyn Fn() + Send>),
    Save(PrefChanges),
    Retry,
    Place(Prefs, WindowState),
    Remember(String),
    ClearRecent,
    RefreshRecent,
}

pub(crate) enum Done {
    Saved {
        requests: usize,
        result: io::Result<()>,
    },
    Remembered {
        query: String,
        result: io::Result<Vec<String>>,
    },
    Recent(io::Result<Vec<String>>),
    Cleared(io::Result<Vec<String>>),
}

pub(crate) struct Worker {
    jobs: Sender<Work>,
    done: Receiver<Done>,
    saving: Cell<usize>,
}

impl Worker {
    pub(crate) fn start(store: Store) -> Option<(Self, JoinHandle<()>)> {
        if !store.writable {
            return None;
        }
        let (send, jobs) = mpsc::channel();
        let (results, done) = mpsc::channel();
        let thread = thread::spawn(move || run(store, jobs, results));
        Some((
            Self {
                jobs: send,
                done,
                saving: Cell::new(0),
            },
            thread,
        ))
    }

    pub(crate) fn send(&self, work: Work) {
        let saving = matches!(work, Work::Save(_) | Work::Retry);
        if self.jobs.send(work).is_ok() && saving {
            self.saving.set(self.saving.get() + 1);
        }
    }

    pub(crate) fn saving(&self) -> bool {
        self.saving.get() > 0
    }

    pub(crate) fn completed(&self) -> impl Iterator<Item = Done> + '_ {
        self.done.try_iter().inspect(|done| {
            if let Done::Saved { requests, .. } = done {
                self.saving.set(self.saving.get() - requests);
            }
        })
    }
}

fn run(store: Store, jobs: Receiver<Work>, results: Sender<Done>) {
    let mut pending: Option<PrefChanges> = None;
    let mut next = None;
    let mut wake: Box<dyn Fn() + Send> = Box::new(|| {});
    while let Some(work) = next.take().or_else(|| jobs.recv().ok()) {
        let done = |result| {
            let _ = results.send(result);
            wake();
        };
        match work {
            Work::Notify(notify) => wake = notify,
            Work::Save(_) | Work::Retry => {
                // Coalesce only adjacent edits or retries, preserving each explicit change
                // even when a later edit puts a value back to where it started.
                next = Some(work);
                let mut requests = 0;
                loop {
                    match next.take() {
                        Some(Work::Save(changes)) => {
                            requests += 1;
                            pending
                                .get_or_insert_with(PrefChanges::default)
                                .extend(changes);
                        }
                        Some(Work::Retry) => requests += 1,
                        other => {
                            next = other;
                            break;
                        }
                    }
                    next = jobs.try_recv().ok();
                }
                let result = pending.map_or(Ok(()), |changes| store.save(changes));
                match &result {
                    Ok(()) => pending = None,
                    Err(error) => eprintln!("Purge: the settings could not be saved ({error})"),
                }
                done(Done::Saved { requests, result });
            }
            Work::Place(prefs, state) => {
                if let Err(error) = store.save_window(&prefs, state) {
                    eprintln!("Purge: the window's place could not be saved ({error})");
                }
            }
            Work::Remember(query) => {
                let result = store.change_recent_searches(RecentSearch::Remember(query.clone()));
                done(Done::Remembered { query, result });
            }
            Work::ClearRecent => done(Done::Cleared(
                store.change_recent_searches(RecentSearch::Clear),
            )),
            Work::RefreshRecent => done(Done::Recent(store.read_recent_searches())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::look::{Preset, ThemeChoice};
    use crate::mcp_bridge::tests::Profile;
    use std::fs::{self, OpenOptions};
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::Path;
    use std::time::Duration;

    const WAIT: Duration = Duration::from_secs(10);

    fn initial_file(path: &Path) -> Prefs {
        let prefs = Prefs {
            preset: Preset::Teal,
            ..Prefs::default()
        };
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, prefs.text_with(None)).unwrap();
        prefs
    }

    fn saved(worker: &Worker) -> io::Result<()> {
        match worker.done.recv_timeout(WAIT).unwrap() {
            Done::Saved { requests, result } => {
                worker.saving.set(worker.saving.get() - requests);
                result
            }
            _ => panic!("expected a preference save result"),
        }
    }

    #[test]
    fn unreadable_preferences_do_not_block_dispatch_and_retry_rereads() {
        let profile = Profile::new();
        let path = profile.outbox().with_file_name("ui-settings.ini");
        let stored = initial_file(&path);
        let blocked = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&path)
            .unwrap();

        let (send, dispatched) = mpsc::channel();
        let dispatch = thread::spawn(move || {
            let (worker, io_thread) = Worker::start(Store::at(path.clone())).unwrap();
            let initial = Prefs::default();
            let changed = Prefs {
                prefer_quiet: false,
                ..initial
            };
            worker.send(Work::Save(PrefChanges::between(&initial, &changed)));
            // The next input can be handled while the first save waits for its disk read.
            let next = Prefs {
                theme: ThemeChoice::Light,
                ..changed
            };
            send.send(()).unwrap();
            (worker, io_thread, path, changed, next)
        });
        let responsive = dispatched.recv_timeout(Duration::from_secs(1));
        let (worker, io_thread, path, changed, next) = dispatch.join().unwrap();
        assert!(
            responsive.is_ok(),
            "the caller stalled on the settings read"
        );
        assert!(
            saved(&worker).is_err(),
            "an unreadable file must fail the save"
        );

        drop(blocked);
        assert_eq!(Store::at(path.clone()).load(), stored);
        // A later edit joins the failed change, and Retry also rereads the file.
        let blocked = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&path)
            .unwrap();
        worker.send(Work::Save(PrefChanges::between(&changed, &next)));
        assert!(saved(&worker).is_err());
        drop(blocked);
        worker.send(Work::Retry);
        saved(&worker).unwrap();
        drop(worker);
        io_thread.join().unwrap();
        assert_eq!(
            Store::at(path).load(),
            Prefs {
                preset: stored.preset,
                ..next
            }
        );
    }

    #[test]
    fn failed_atomic_replace_is_reported_and_can_be_retried() {
        let profile = Profile::new();
        let path = profile.outbox().with_file_name("ui-settings.ini");
        let stored = initial_file(&path);
        // Share reads/writes but deny delete/replace of the destination.
        let readable = OpenOptions::new()
            .read(true)
            .share_mode(0x3)
            .open(&path)
            .unwrap();
        assert_eq!(Store::at(path.clone()).load(), stored);
        let (worker, io_thread) = Worker::start(Store::at(path.clone())).unwrap();
        let changed = Prefs {
            theme: ThemeChoice::Dark,
            ..stored
        };
        worker.send(Work::Save(PrefChanges::between(&stored, &changed)));
        assert!(
            saved(&worker).is_err(),
            "replacement failure must reach the UI"
        );
        assert_eq!(Store::at(path.clone()).load(), stored);
        drop(readable);

        worker.send(Work::Retry);
        saved(&worker).unwrap();
        drop(worker);
        io_thread.join().unwrap();
        assert_eq!(Store::at(path).load(), changed);
    }
    #[test]
    fn sidecar_timeout_reports_failure_and_retains_the_edit_for_retry() {
        let profile = Profile::new();
        let path = profile.outbox().with_file_name("ui-settings.ini");
        let stored = initial_file(&path);
        let lock = held_sidecar(&path);
        let (worker, io_thread) = Worker::start(Store::at(path.clone())).unwrap();
        let changed = Prefs {
            theme: ThemeChoice::Light,
            ..stored
        };
        worker.send(Work::Save(PrefChanges::between(&stored, &changed)));
        assert_eq!(saved(&worker).unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(Store::at(path.clone()).load(), stored);
        drop(lock);
        worker.send(Work::Retry);
        saved(&worker).unwrap();
        drop(worker);
        io_thread.join().unwrap();
        assert_eq!(Store::at(path).load(), changed);
    }

    fn held_sidecar(path: &Path) -> fs::File {
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path.with_extension("ini.lock"))
            .unwrap();
        lock.lock().unwrap();
        lock
    }

    fn placement() -> WindowState {
        WindowState::from_setting(r"x=10;y=20;w=900;h=700;max=0;scale=1;mon=\\.\DISPLAY2;monx=2560;mony=0;monw=1920;monh=1080").unwrap()
    }

    #[test]
    fn dropping_the_worker_flushes_placement_and_join_is_bounded_when_locked() {
        let state = placement();
        for locked in [false, true] {
            let profile = Profile::new();
            let path = profile.outbox().with_file_name("ui-settings.ini");
            let stored = initial_file(&path);
            let lock = locked.then(|| held_sidecar(&path));
            let (worker, io_thread) = Worker::start(Store::at(path.clone())).unwrap();
            worker.send(Work::Place(stored, state.clone()));
            drop(worker);
            let (finished, joined) = mpsc::channel();
            thread::spawn(move || {
                let _ = finished.send(io_thread.join());
            });
            joined
                .recv_timeout(WAIT)
                .expect("placement kept the worker alive")
                .unwrap();
            let mut fresh = Store::at(path.clone());
            fresh.load();
            assert_eq!(fresh.window(), (!locked).then(|| state.clone()));
            drop(lock);
        }
    }

    #[test]
    fn coalescing_keeps_an_explicit_reversal_and_stops_at_placement() {
        let profile = Profile::new();
        let path = profile.outbox().with_file_name("ui-settings.ini");
        let stored = initial_file(&path);
        let a = Prefs {
            theme: ThemeChoice::Light,
            ..stored
        };
        let b = Prefs {
            theme: ThemeChoice::Dark,
            ..stored
        };
        let later = Prefs {
            prefer_quiet: false,
            ..a
        };
        let state = placement();
        let (send, jobs) = mpsc::channel();
        let (done, results) = mpsc::channel();
        for work in [
            Work::Save(PrefChanges::between(&a, &b)),
            Work::Save(PrefChanges::between(&b, &a)),
            Work::Place(stored, state.clone()),
            Work::Save(PrefChanges::between(&a, &later)),
        ] {
            send.send(work).unwrap();
        }
        drop(send);
        run(Store::at(path.clone()), jobs, done);
        let batches: Vec<_> = results
            .into_iter()
            .map(|done| match done {
                Done::Saved { requests, result } => {
                    result.unwrap();
                    requests
                }
                _ => panic!("expected a save result"),
            })
            .collect();
        assert_eq!(batches, [2, 1], "Place must separate the two batches");
        let mut fresh = Store::at(path);
        assert_eq!(
            fresh.load(),
            later,
            "the explicit reversal to A must be saved"
        );
        assert_eq!(fresh.window(), Some(state));
    }

    #[test]
    fn recent_search_survives_a_denied_replace_in_this_session() {
        let profile = Profile::new();
        let path = profile.outbox().with_file_name("ui-settings.ini");
        initial_file(&path);
        let history = path.with_file_name("recent-searches.json");
        fs::write(&history, r#"["previous"]"#).unwrap();
        let readable = OpenOptions::new()
            .read(true)
            .share_mode(0x3)
            .open(&history)
            .unwrap();
        let store = Store::at(path);
        let mut search = crate::search_bar::TitleSearch::new();
        search.recent_read(store.read_recent_searches());
        let (worker, io_thread) = Worker::start(store.clone()).unwrap();
        worker.send(Work::Remember("session".into()));
        match worker.done.recv_timeout(WAIT).unwrap() {
            Done::Remembered { query, result } => {
                assert!(result.is_err());
                search.recent_remembered(query, result);
            }
            _ => panic!("expected Remember result"),
        }
        assert_eq!(search.recent, ["session", "previous"]);
        assert_eq!(store.read_recent_searches().unwrap(), ["previous"]);
        drop(readable);
        let unreadable = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&history)
            .unwrap();
        let result = store.read_recent_searches();
        assert!(result.is_err());
        search.recent_read(result);
        assert_eq!(search.recent, ["session", "previous"]);
        drop(unreadable);
        store.change_recent_searches(RecentSearch::Clear).unwrap();
        search.recent_read(store.read_recent_searches());
        assert_eq!(search.recent, ["session"]);
        drop(worker);
        io_thread.join().unwrap();
    }
}
