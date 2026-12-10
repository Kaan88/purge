//! Ordered settings I/O. The UI applies preference changes before sending them here.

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
    Saved(io::Result<()>),
    Recent(io::Result<Vec<String>>),
    Cleared(io::Result<Vec<String>>),
}

pub(crate) struct Worker {
    jobs: Sender<Work>,
    done: Receiver<Done>,
}

impl Worker {
    pub(crate) fn start(store: Store) -> Option<(Self, JoinHandle<()>)> {
        if !store.writable {
            return None;
        }
        let (send, jobs) = mpsc::channel();
        let (results, done) = mpsc::channel();
        let thread = thread::spawn(move || run(store, jobs, results));
        Some((Self { jobs: send, done }, thread))
    }

    pub(crate) fn send(&self, work: Work) {
        let _ = self.jobs.send(work);
    }

    pub(crate) fn completed(&self) -> impl Iterator<Item = Done> + '_ {
        self.done.try_iter()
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
                loop {
                    match next.take() {
                        Some(Work::Save(changes)) => {
                            pending
                                .get_or_insert_with(PrefChanges::default)
                                .extend(changes);
                        }
                        Some(Work::Retry) => {}
                        other => {
                            next = other;
                            break;
                        }
                    }
                    next = jobs.try_recv().ok();
                }
                if let Some(changes) = pending {
                    let result = store.save(changes);
                    if result.is_ok() {
                        pending = None;
                    }
                    done(Done::Saved(result));
                }
            }
            Work::Place(prefs, state) => {
                if let Err(error) = store.save_window(&prefs, state) {
                    eprintln!("Purge: the window's place could not be saved ({error})");
                }
            }
            Work::Remember(query) => done(Done::Recent(
                store.change_recent_searches(RecentSearch::Remember(query)),
            )),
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
            Done::Saved(result) => result,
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
}
