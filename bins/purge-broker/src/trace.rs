//! The controller owns the ETW stop call, the consumer owns the reducer, and the request only
//! waits for the session within the start and stop budgets.

use std::io;
use std::mem;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender};
use std::sync::{Arc, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use purge_exec::storage::{DocDir, StorageRoots, WriterLock};
use purge_inventory::runner::{JobId, LiveHost, ProcessHost, SpawnContext, WaitEnd};
use purge_model::{FileTime, TraceDoc, TraceReason, TraceRoute, TraceTarget};

use purge_trace::{Config, Guid, RawEvent, Reducer, Root, Rules};
use purge_win::etw::{self, EtwError};
use purge_win::process::{QueryProcessHandle, snapshot_processes};

const START: Duration = Duration::from_millis(500);
const STOP: Duration = Duration::from_secs(2);
const ROOT_WAIT: Duration = Duration::from_secs(5);
const LIMIT: Duration = Duration::from_secs(60 * 60);
const MARKER: &str = "trace-session.txt";
const MARKER_TEMP: &str = "trace-session.tmp";

/// The three providers and keyword masks shared by the broker and the VM recorder.
pub const PROVIDERS: [etw::Provider; 3] =
    [etw::KERNEL_PROCESS, etw::KERNEL_FILE, etw::KERNEL_REGISTRY];

pub(crate) struct Hint {
    pub root: RootHint,
    pub roots: Vec<String>,
}

pub(crate) enum RootHint {
    Broker {
        image: String,
    },
    Medium {
        image: String,
        client: u32,
        created: u64,
    },
}

impl RootHint {
    fn route(&self) -> TraceRoute {
        match self {
            Self::Broker { .. } => TraceRoute::Broker,
            Self::Medium { .. } => TraceRoute::Medium,
        }
    }
}

pub(crate) type Identity = (u32, FileTime);
pub(crate) type RootReporter = Sender<Identity>;
pub(crate) type ResultOf<T> = Result<T, TraceReason>;

/// Only the live implementation opens ETW. Tests replay the same reducer input from a recording.
pub(crate) trait Tracer: Send + Sync + 'static {
    fn start(self: Arc<Self>, client: &ClientWatch, hint: Hint) -> ResultOf<Running> {
        client.start(self, hint)
    }

    fn open(&self, hint: Hint, aborted: &AtomicBool) -> ResultOf<Capture>;
}

pub(crate) struct Capture {
    pub stop: Box<dyn FnOnce() -> ResultOf<()> + Send>,
    pub run: Box<dyn FnOnce(Receiver<Identity>) -> ResultOf<Captured> + Send>,
}

pub(crate) struct Captured(pub Reducer, pub u64);

enum Stop {
    Finish(Instant),
    Abort,
    ConsumerEnded,
}

struct Active {
    stop: Sender<Stop>,
    aborted: AtomicBool,
}

impl Active {
    fn abort(&self) {
        self.aborted.store(true, Ordering::Release);
        let _ = self.stop.send(Stop::Abort);
    }
}

/// One authenticated connection. An active worker that times out keeps its slot until it exits.
#[derive(Default)]
pub(crate) struct ClientWatch(Mutex<ClientState>);

#[derive(Default)]
struct ClientState {
    active: Weak<Active>,
    closed: Option<Instant>,
}

impl ClientWatch {
    fn start<T: Tracer + ?Sized>(&self, tracer: Arc<T>, hint: Hint) -> ResultOf<Running> {
        let started_at = Instant::now();
        let deadline = started_at + START;
        let route = hint.root.route();
        let (stop, commands) = mpsc::channel();
        let active = Arc::new(Active {
            stop,
            aborted: AtomicBool::new(false),
        });
        {
            let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
            if state.closed.is_some() {
                return Err(TraceReason::Failed);
            }
            if state.active.upgrade().is_some() {
                return Err(TraceReason::TooManySessions);
            }
            state.active = Arc::downgrade(&active);
        }
        let (root, identity) = mpsc::channel();
        let (ready, started) = mpsc::sync_channel(1);
        let (result, finished) = mpsc::sync_channel(1);
        let worker = Arc::clone(&active);
        thread::Builder::new()
            .name("purge-watch-control".into())
            .spawn(move || {
                let captured = guarded(|| {
                    control(
                        &*tracer,
                        hint,
                        &worker,
                        commands,
                        identity,
                        ready,
                        started_at + LIMIT,
                    )
                });
                drop(worker);
                let _ = result.send(captured);
            })
            .map_err(|_| TraceReason::Failed)?;
        let running = Running {
            route,
            active: Arc::downgrade(&active),
            root: Some(root),
            finished,
            stopping: None,
        };
        drop(active);
        receive(&started, deadline)??;
        Ok(running)
    }

    pub fn close(&self) {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed.is_none() {
            state.closed = Some(Instant::now());
            if let Some(active) = state.active.upgrade() {
                active.abort();
            }
        }
    }

    pub fn wait_closed(&self) {
        self.close();
        let (active, deadline) = {
            let state = self.0.lock().unwrap_or_else(|e| e.into_inner());
            (
                state.active.clone(),
                state.closed.unwrap_or_else(Instant::now) + STOP,
            )
        };
        while active.strong_count() != 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
    }
}

pub(crate) struct Running {
    route: TraceRoute,
    active: Weak<Active>,
    root: Option<RootReporter>,
    finished: Receiver<ResultOf<Captured>>,
    stopping: Option<Instant>,
}

impl Running {
    pub fn reporter(&mut self) -> Option<RootReporter> {
        self.root.take()
    }

    pub fn begin_stop(&mut self) -> Instant {
        // No root will arrive after the run; wake a consumer still waiting for it.
        drop(self.root.take());
        *self.stopping.get_or_insert_with(|| {
            let deadline = Instant::now() + STOP;
            if let Some(active) = self.active.upgrade() {
                let _ = active.stop.send(Stop::Finish(deadline));
            }
            deadline
        })
    }

    pub fn finish(mut self, exists: impl Fn(&TraceTarget) -> bool) -> TraceDoc {
        let deadline = self.begin_stop();
        let doc = guarded(|| {
            let Captured(reducer, lost) = receive(&self.finished, deadline)??;
            // The ETW worker has joined. Probing the removed names is outside the stop budget.
            Ok(reducer.finish(lost, &exists))
        });
        match doc {
            Ok(doc) if doc.route == self.route && doc.validate().is_ok() => doc,
            Ok(_) => TraceDoc::not_watched(self.route, TraceReason::Failed),
            Err(why) => TraceDoc::not_watched(self.route, why),
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(active) = self.active.upgrade() {
            active.abort();
        }
    }
}

fn receive<T>(receiver: &Receiver<T>, deadline: Instant) -> ResultOf<T> {
    receiver
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .map_err(|err| match err {
            RecvTimeoutError::Timeout => TraceReason::TimedOut,
            RecvTimeoutError::Disconnected => TraceReason::Failed,
        })
}

fn guarded<T>(work: impl FnOnce() -> ResultOf<T>) -> ResultOf<T> {
    match catch_unwind(AssertUnwindSafe(work)) {
        Ok(result) => result,
        Err(payload) => {
            // A panic payload can itself panic on drop.
            mem::forget(payload);
            Err(TraceReason::Failed)
        }
    }
}

fn control(
    tracer: &(impl Tracer + ?Sized),
    hint: Hint,
    active: &Arc<Active>,
    commands: Receiver<Stop>,
    identity: Receiver<Identity>,
    ready: SyncSender<ResultOf<()>>,
    lifetime: Instant,
) -> ResultOf<Captured> {
    let Capture { stop, run } = match guarded(|| tracer.open(hint, &active.aborted)) {
        Ok(capture) => capture,
        Err(why) => {
            let _ = ready.send(Err(why));
            return Err(why);
        }
    };
    if active.aborted.load(Ordering::Acquire) {
        let _ = guarded(stop);
        return Err(TraceReason::Failed);
    }

    let worker = Arc::clone(active);
    let thread = thread::Builder::new()
        .name("purge-watch-consumer".into())
        .spawn(move || {
            let done = guarded(|| run(identity));
            let _ = worker.stop.send(Stop::ConsumerEnded);
            done
        });
    let thread = match thread {
        Ok(thread) => thread,
        Err(_) => {
            let _ = guarded(stop);
            let _ = ready.send(Err(TraceReason::Failed));
            return Err(TraceReason::Failed);
        }
    };
    let (deadline, reason) = if ready.send(Ok(())).is_err() {
        (Instant::now() + STOP, Some(TraceReason::TimedOut))
    } else {
        match receive(&commands, lifetime) {
            Ok(Stop::Finish(deadline)) if Instant::now() < lifetime => (deadline, None),
            Ok(Stop::Abort | Stop::ConsumerEnded) => {
                (Instant::now() + STOP, Some(TraceReason::Failed))
            }
            _ => (Instant::now() + STOP, Some(TraceReason::TimedOut)),
        }
    };
    // Windows' stop flushes the session. The caller times out even if the stop call stalls.
    let stopped = guarded(stop);
    let consumed = join_until(thread, deadline);
    if active.aborted.load(Ordering::Acquire) {
        return Err(TraceReason::Failed);
    }
    stopped?;
    if let Some(why) = reason {
        return Err(why);
    }
    consumed
}

fn join_until(thread: JoinHandle<ResultOf<Captured>>, deadline: Instant) -> ResultOf<Captured> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(TraceReason::TimedOut);
        }
        if thread.is_finished() {
            return thread.join().unwrap_or_else(|payload| {
                mem::forget(payload);
                Err(TraceReason::Failed)
            });
        }
        thread::sleep(remaining.min(Duration::from_millis(5)));
    }
}

struct PendingRoot {
    image: String,
    identity: Receiver<Identity>,
    devices: Vec<(String, String)>,
    rules: Rules,
}

/// The sink parses nothing on the broker route until the runner gives it the retained job root.
pub(crate) struct Sink {
    pending: Option<PendingRoot>,
    reducer: Option<Reducer>,
    since: Option<FileTime>,
}

impl Sink {
    pub fn new(
        hint: RootHint,
        identity: Receiver<Identity>,
        devices: Vec<(String, String)>,
        rules: Rules,
        running: Vec<(u32, u32)>,
    ) -> Self {
        match hint {
            RootHint::Broker { image } => Self {
                pending: Some(PendingRoot {
                    image,
                    identity,
                    devices,
                    rules,
                }),
                reducer: None,
                since: None,
            },
            RootHint::Medium { image, client, .. } => Self {
                pending: None,
                reducer: Some(Reducer::new(Config {
                    route: TraceRoute::Medium,
                    root: Root::Find {
                        image,
                        client,
                        running,
                    },
                    devices,
                    rules,
                })),
                since: None,
            },
        }
    }

    fn establish_root(&mut self) {
        if let Some(PendingRoot {
            image,
            identity,
            devices,
            rules,
        }) = self.pending.take()
            && let Ok((pid, start)) = identity.recv_timeout(ROOT_WAIT)
        {
            self.since = Some(start);
            self.reducer = Some(Reducer::new(Config {
                route: TraceRoute::Broker,
                root: Root::Known { pid, start, image },
                devices,
                rules,
            }));
        }
    }

    pub fn push(&mut self, event: &RawEvent<'_>) {
        self.establish_root();
        if self.since.is_none_or(|start| event.time.0 >= start.0)
            && let Some(reducer) = &mut self.reducer
        {
            reducer.push(event);
        }
    }

    pub fn captured(mut self, lost: u64) -> ResultOf<Captured> {
        self.establish_root();
        self.reducer
            .map(|r| Captured(r, lost))
            .ok_or(TraceReason::RootNotFound)
    }
}

pub(crate) struct LiveTracer(pub StorageRoots);

impl LiveTracer {
    fn lease(&self) -> ResultOf<(DocDir, WriterLock)> {
        let fp = self.0.fp_dir().map_err(|_| TraceReason::StartRefused)?;
        let lock = fp
            .try_lock_trace()
            .map_err(|_| TraceReason::StartRefused)?
            .ok_or(TraceReason::TooManySessions)?;
        Ok((fp, lock))
    }

    pub fn sweep_at_start(self) {
        // A slow ETW API or store cannot prevent the pipe from serving an unwatched run.
        let _ = thread::Builder::new()
            .name("purge-watch-sweep".into())
            .spawn(move || {
                if let Ok((fp, _lock)) = self.lease() {
                    let _ = sweep_store(&fp);
                }
            });
    }
}

impl Tracer for LiveTracer {
    fn open(&self, hint: Hint, aborted: &AtomicBool) -> ResultOf<Capture> {
        let (fp, lock) = self.lease()?;
        sweep_store(&fp)?;
        let name = etw::new_session_name().map_err(|_| TraceReason::StartRefused)?;
        fp.replace(MARKER, MARKER_TEMP, name.as_bytes())
            .map_err(|_| TraceReason::StartRefused)?;
        let devices = etw::device_map();
        let system_root = purge_win::known_folders::system_windows_dir()
            .ok()
            .and_then(|p| p.into_os_string().into_string().ok())
            .unwrap_or_default();
        if aborted.load(Ordering::Acquire) {
            return Err(TraceReason::Failed);
        }
        let session = etw::start(&name, &PROVIDERS, &etw::Config::default()).map_err(|error| {
            if error.is_too_many_sessions() {
                TraceReason::TooManySessions
            } else {
                TraceReason::StartRefused
            }
        })?;
        let running = match &hint.root {
            RootHint::Broker { .. } => Vec::new(),
            RootHint::Medium {
                client, created, ..
            } => client_descendants(*client, *created),
        };
        let rules = Rules {
            roots: hint.roots,
            system_root,
        };
        let stopper = session.stopper();
        let lock = Arc::new(lock);
        let stop_lock = Arc::clone(&lock);
        Ok(Capture {
            stop: Box::new(move || {
                let _lock = stop_lock;
                stopper.stop().map_err(|_| TraceReason::Failed)
            }),
            run: Box::new(move |identity| {
                let _lock = lock;
                let mut sink = Sink::new(hint.root, identity, devices, rules, running);
                let stats = session
                    .run(&mut |event| sink.push(&raw_event(event)))
                    .map_err(|_| TraceReason::Failed)?;
                sink.captured(stats.events_lost.saturating_add(stats.buffers_lost))
            }),
        })
    }
}

fn sweep_store(fp: &DocDir) -> ResultOf<()> {
    let persisted = fp.read(MARKER, 64);
    let marker = persisted
        .as_ref()
        .ok()
        .and_then(|bytes| bytes.as_deref())
        .and_then(|b| std::str::from_utf8(b).ok());
    let swept = sweep(
        marker,
        || etw::sessions_named(etw::SESSION_PREFIX),
        etw::stop_named,
    );
    persisted.map_err(|_| TraceReason::StartRefused)?;
    swept
}

pub(crate) fn sweep(
    marker: Option<&str>,
    list: impl FnOnce() -> Result<Vec<String>, EtwError>,
    stop: impl Fn(&str) -> Result<(), EtwError>,
) -> ResultOf<()> {
    // Do this even if enumeration fails or is incomplete. A stale marker is safe to retry.
    let stop = |name: &str| {
        if !etw::is_session_name(name) {
            return Ok(());
        }
        match stop(name) {
            Ok(()) | Err(EtwError::InvalidName(_)) => Ok(()),
            Err(_) => Err(TraceReason::StartRefused),
        }
    };
    let mut result = marker.map_or(Ok(()), stop);
    match list() {
        Ok(names) | Err(EtwError::ListIncomplete(names)) => {
            for name in names.iter().filter(|name| Some(name.as_str()) != marker) {
                result = result.and(stop(name));
            }
        }
        Err(_) => result = Err(TraceReason::StartRefused),
    }
    result
}

/// A child older than its apparent parent has a stale Toolhelp parent PID. The broker already
/// holds the checked client's handle, and only links within two steps can seed the root finder.
fn client_descendants(client: u32, created: u64) -> Vec<(u32, u32)> {
    let before_snapshot = crate::purge::system_now().0;
    let Ok(snapshot) = snapshot_processes() else {
        return Vec::new();
    };
    let mut links = Vec::new();
    let newer = |pid, parent_time| {
        QueryProcessHandle::open(pid)
            .ok()?
            .creation_time()
            .ok()
            .filter(|t| (parent_time..=before_snapshot).contains(t))
    };
    for entry in snapshot
        .iter()
        .filter(|p| p.parent_pid == client && p.pid != client)
    {
        if let Some(time) = newer(entry.pid, created) {
            links.push((entry.pid, client));
            for child in snapshot
                .iter()
                .filter(|p| p.parent_pid == entry.pid && p.pid != entry.pid)
            {
                if child.pid != client && newer(child.pid, time).is_some() {
                    links.push((child.pid, entry.pid));
                }
            }
        }
    }
    links
}

/// Borrows the payload. Only the pure reducer decides whether to decode it.
pub fn raw_event<'a>(event: &etw::RawEvent<'a>) -> RawEvent<'a> {
    RawEvent {
        provider: Guid::from_u128(event.provider.0),
        id: event.id,
        version: event.version,
        opcode: event.opcode,
        pid: event.pid,
        tid: event.tid,
        time: FileTime(event.time),
        pointer_size: event.pointer_size,
        payload: event.payload,
    }
}

/// One broker-route watch. The runner's callbacks bracket its normal clock and process wait.
pub(crate) struct RunWatch {
    pub client: Arc<ClientWatch>,
    pub tracer: Option<Arc<dyn Tracer>>,
    pub hint: Option<Hint>,
    pub running: ResultOf<Running>,
    pub started: Option<Box<dyn FnOnce()>>,
}

impl RunWatch {
    pub fn start(&mut self) {
        if let Some(hint) = self.hint.take()
            && let Some(tracer) = self.tracer.take()
        {
            self.running = guarded(|| tracer.start(&self.client, hint));
        }
    }

    pub fn root(&mut self, identity: Identity) {
        if let Ok(running) = &mut self.running
            && let Some(reporter) = running.reporter()
            && reporter.send(identity).is_ok()
            && let Some(notify) = self.started.take()
        {
            notify();
        }
    }

    pub fn end(&mut self, end: WaitEnd) {
        if let Ok(running) = &mut self.running {
            match end {
                WaitEnd::TimedOut => self.running = Err(TraceReason::TimedOut),
                WaitEnd::NotStarted => self.running = Err(TraceReason::Failed),
                WaitEnd::Settled | WaitEnd::ArpStayed => {
                    running.begin_stop();
                }
            }
        }
    }
}

/// Observes the exact job the real host started. All runner operations are delegated.
pub(crate) struct WatchingHost<'a> {
    pub host: LiveHost,
    pub watch: Option<&'a mut RunWatch>,
}

impl ProcessHost for WatchingHost<'_> {
    fn before_spawn(&mut self) {
        if let Some(watch) = &mut self.watch {
            watch.start();
        }
    }

    fn spawn_in_job(&mut self, command_line: &str, context: SpawnContext<'_>) -> io::Result<JobId> {
        let job = self.host.spawn_in_job(command_line, context)?;
        if let Some(watch) = &mut self.watch
            && watch.running.is_ok()
            && let Some(root) = self.host.job_root(job)
        {
            watch.root(root);
        }
        Ok(job)
    }

    fn after_wait(&mut self, end: WaitEnd) {
        if let Some(watch) = &mut self.watch {
            watch.end(end);
        }
    }

    fn job_active_pids(&mut self, job: JobId) -> io::Result<Vec<u32>> {
        self.host.job_active_pids(job)
    }

    fn job_exit_code(&mut self, job: JobId) -> io::Result<Option<u32>> {
        self.host.job_exit_code(job)
    }

    fn process_info(&mut self, pid: u32) -> Option<purge_model::ProcessSeen> {
        self.host.process_info(pid)
    }

    fn running_processes(&mut self) -> io::Result<Vec<purge_model::ProcessSeen>> {
        self.host.running_processes()
    }

    fn mutex_exists(&mut self, name: &str) -> io::Result<bool> {
        self.host.mutex_exists(name)
    }

    fn now(&self) -> FileTime {
        self.host.now()
    }

    fn sleep(&mut self, duration: Duration) {
        self.host.sleep(duration);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use purge_trace::record::{Header, RecordedStats, Writer};

    use crate::testkit::{ReplayTracer, SECS};

    fn replay() -> (ReplayTracer, Hint) {
        let recording = Writer::new(Vec::new(), &Header::new(Vec::new()))
            .unwrap()
            .finish(RecordedStats::default())
            .unwrap();
        let hint = Hint {
            root: RootHint::Medium {
                image: r"C:\test.exe".into(),
                client: 100,
                created: 1,
            },
            roots: Vec::new(),
        };
        (ReplayTracer::new(recording), hint)
    }

    #[test]
    fn a_dropped_watch_requests_stop_without_an_observation() {
        let (tracer, hint) = replay();
        let client = ClientWatch::default();
        let running = Arc::new(tracer.clone()).start(&client, hint).unwrap();
        drop(running);
        assert!(tracer.stopped.wait(SECS));
        client.wait_closed();
    }

    #[test]
    fn controller_enforces_the_hard_watch_deadline_without_requests() {
        let (tracer, hint) = replay();
        let (stop, commands) = mpsc::channel();
        let active = Arc::new(Active {
            stop,
            aborted: AtomicBool::new(false),
        });
        let (_root_sender, root) = mpsc::channel();
        let (ready, started) = mpsc::sync_channel(1);
        let result = control(
            &tracer,
            hint,
            &active,
            commands,
            root,
            ready,
            Instant::now(),
        );
        assert_eq!(started.try_recv().unwrap(), Ok(()));
        assert!(tracer.stopped.is_open());
        assert!(matches!(result, Err(TraceReason::TimedOut)));
    }
}
