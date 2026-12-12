//! The CLI of ENGINE_PLAN.md §3.4: argument parsing ([`args`]), the M1a verbs over the
//! [`pipeline`](crate::pipeline), output files ([`output`]), `plan show` ([`show`]) and the local
//! baseline verbs ([`baseline`]).
//!
//! # Streams
//!
//! Documents go to the `-o` file, or to stdout when a verb allows that (`inventory --json`, `harvest`
//! and `uninstall` without `-o`). Everything else goes to stderr: progress lines, each prefixed with the
//! seconds since the start (the first one is written before any work), `warning:` lines, and short
//! summaries. `plan show` prints its table to stdout.
//!
//! # Exit codes
//!
//! | Code | [`Exit`] | When |
//! |---|---|---|
//! | 0 | `Ok` | success |
//! | 1 | `NotImplemented` | `kb lint --baselines`: the conflict check against baselines (after 1.0) |
//! | 2 | `Usage` | a usage error or a broken precondition (unknown program id, unreadable input file, a knowledge pack that fails `kb lint`, `--mode post` without an uninstall window, no quiet uninstall command; an unknown session, a store that is not installed, a malformed fault or clock variable) |
//! | 3 | `Runtime` | a runtime error (an output file cannot be written) |
//! | 4 | `UninstallFailed` | the uninstaller failed, was cancelled or timed out (`run.json` is still written) |
//! | 5 | `NeedsConsent` | an executor verb (`exec`, `undo`, `journal`, `quarantine`, `plan from-targets`) in a build without `rig-exec`: it needs the consent dialog of a later version |
//! | 6 | `PlanRefused` | the plan was refused before a session existed: plan hash, sidecar, selection, order or confirmation; an undo of items the session does not hold or under another plan hash |
//! | 7 | `NeedsElevation` | `exec`, `undo`, `journal resume` / `rollback` / `retry-held`, `quarantine purge` run unelevated |
//! | 8 | `NeedsRecovery` | an interrupted session must be resumed or rolled back first |
//! | 9 | `StoreIntegrity` | the store or a journal failed its integrity check |
//! | 10 | `Partial` | the run did not commit, or an item did not end done; a purge item was not deleted (the document is written) |
//! | 11 | `UndoConflicts` | an undo (or a rollback) ended with conflicts or failures (the document is written) |
//! | 12 | `Unrecorded` | the session was not closed (a later recovery finishes it), or its report or index entry could not be written; a purge whose index entry was not updated (the document is written) |
//!
//!
//! When several apply, the higher code is returned: 12 takes precedence over 10 and 11. The document
//! still states the outcome (the run's state and item outcomes, the undo's counts, each purge result),
//! and a `warning:` line on stderr names the code 12 hides.
//!
//! Being unelevated is never an error for the M1a verbs: `harvest` and `scan` warn and go on with what
//! they can read.
//!
//! # Executor verbs
//!
//! They are parsed in every build ([`args::ExecVerb`]). Only a `rig-exec` build compiles `cli::exec`, the one
//! module that links `purge-exec`; any other build answers [`Exit::NeedsConsent`] and touches nothing.

pub mod args;
pub mod baseline;
#[cfg(feature = "rig-exec")]
pub mod exec;
pub mod output;
pub mod show;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use purge_identity::kbdata::Kb;
use purge_inventory::runner::{ProcessHost, RunOptions};
use purge_model::{Fingerprint, InventoryDoc, Plan};
use purge_plan::emit::ScanDoc;
use purge_source::metered::{Meter, MeterSnapshot};

use crate::pipeline::{self, PipelineError, Scanned, Settings, Sources};
use args::{
    ExecVerb, HarvestArgs, InventoryArgs, Invocation, KbLintArgs, PlanShowArgs, ScanArgs, ScanFrom,
    USAGE, UninstallArgs, WalkFloorArgs,
};

/// The process exit code of a CLI run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// 0: success.
    Ok,
    /// 1: the command belongs to a later milestone.
    NotImplemented,
    /// 2: a usage error or a broken precondition.
    Usage,
    /// 3: a runtime error.
    Runtime,
    /// 4: the uninstaller failed, was cancelled or timed out.
    UninstallFailed,
    /// 5: an executor verb in a build without `rig-exec`; it needs the consent dialog.
    NeedsConsent,
    /// 6: the plan was refused before a session existed.
    PlanRefused,
    /// 7: the verb needs an elevated process.
    NeedsElevation,
    /// 8: an interrupted session must be recovered first.
    NeedsRecovery,
    /// 9: the store or a journal failed its integrity check.
    StoreIntegrity,
    /// 10: the run, recovery or purge did not end every item done.
    Partial,
    /// 11: the undo ended with conflicts or failures.
    UndoConflicts,
    /// 12: the session was not closed, or its report or index entry was not written.
    Unrecorded,
}

impl Exit {
    /// Every exit code, in numeric order.
    pub const ALL: [Exit; 13] = [
        Exit::Ok,
        Exit::NotImplemented,
        Exit::Usage,
        Exit::Runtime,
        Exit::UninstallFailed,
        Exit::NeedsConsent,
        Exit::PlanRefused,
        Exit::NeedsElevation,
        Exit::NeedsRecovery,
        Exit::StoreIntegrity,
        Exit::Partial,
        Exit::UndoConflicts,
        Exit::Unrecorded,
    ];

    /// The numeric exit code.
    pub fn code(self) -> u8 {
        match self {
            Exit::Ok => 0,
            Exit::NotImplemented => 1,
            Exit::Usage => 2,
            Exit::Runtime => 3,
            Exit::UninstallFailed => 4,
            Exit::NeedsConsent => 5,
            Exit::PlanRefused => 6,
            Exit::NeedsElevation => 7,
            Exit::NeedsRecovery => 8,
            Exit::StoreIntegrity => 9,
            Exit::Partial => 10,
            Exit::UndoConflicts => 11,
            Exit::Unrecorded => 12,
        }
    }

    /// What the code means, as the exit-code table of `--help` words it.
    pub fn meaning(self) -> &'static str {
        match self {
            Exit::Ok => "ok",
            Exit::NotImplemented => "not implemented yet",
            Exit::Usage => "usage error or broken precondition",
            Exit::Runtime => "runtime error",
            Exit::UninstallFailed => "uninstall failed, cancelled or timed out",
            Exit::NeedsConsent => "needs the consent dialog (executor verbs of a normal build)",
            Exit::PlanRefused => {
                "plan refused: hash, selection, order or confirmation; nothing was done"
            }
            Exit::NeedsElevation => "needs elevation",
            Exit::NeedsRecovery => {
                "needs recovery first: an interrupted session is pending (journal recover)"
            }
            Exit::StoreIntegrity => "store or journal integrity failure",
            Exit::Partial => "partial: not every item ended done (the document is still written)",
            Exit::UndoConflicts => {
                "undo ended with conflicts or failures (the document is still written)"
            }
            Exit::Unrecorded => {
                "session not closed, or its report or index entry not written (the document is still written; takes precedence over 10 and 11, which stderr then names)"
            }
        }
    }
}

impl From<&PipelineError> for Exit {
    fn from(e: &PipelineError) -> Self {
        match e {
            PipelineError::Precondition(_) => Exit::Usage,
            PipelineError::Runtime(_) => Exit::Runtime,
        }
    }
}

/// Everything a CLI run touches: the machine (sources and process host), the engine's settings, and
/// the two output streams.
pub struct Env<'a> {
    /// The machine the verbs read.
    pub sources: Sources<'a>,
    /// Starts and watches the uninstaller.
    pub host: &'a mut dyn ProcessHost,
    /// Baseline directory and Purge's own directories.
    pub settings: Settings,
    /// How long and how often `uninstall` waits.
    pub run_options: RunOptions,
    /// Documents and `plan show` tables.
    pub stdout: &'a mut dyn Write,
    /// Progress, warnings and errors.
    pub stderr: &'a mut dyn Write,
}

impl Env<'_> {
    fn error(&mut self, message: &str) {
        let _ = writeln!(self.stderr, "purge-engine: error: {message}");
    }

    fn warnings(&mut self, warnings: &[String]) {
        for w in warnings {
            let _ = writeln!(self.stderr, "warning: {w}");
        }
    }

    fn note(&mut self, line: &str) {
        let _ = writeln!(self.stderr, "{line}");
    }

    /// Writes a document to `out`, or to stdout when there is none.
    fn emit(&mut self, out: Option<&Path>, text: &str, what: &str) -> Exit {
        match out {
            None => match self.stdout.write_all(text.as_bytes()) {
                Ok(()) => Exit::Ok,
                Err(e) => {
                    self.error(&format!("cannot write the {what} to stdout: {e}"));
                    Exit::Runtime
                }
            },
            Some(path) => self.write_file(path, text, what),
        }
    }

    fn write_file(&mut self, path: &Path, text: &str, what: &str) -> Exit {
        match output::write_atomic(path, text) {
            Ok(()) => {
                self.note(&format!("wrote the {what} to {}", path.display()));
                Exit::Ok
            }
            Err(e) => {
                self.error(&format!(
                    "cannot write the {what} to {}: {e}",
                    path.display()
                ));
                Exit::Runtime
            }
        }
    }

    fn pipeline_error(&mut self, e: &PipelineError) -> Exit {
        self.error(&e.to_string());
        Exit::from(e)
    }
}

/// Writes progress lines to a stream, each with the seconds since `started`. When a source meter is
/// installed (`PURGE_TIMING`, see `main.rs`), each line is followed by a `timing:` line with the source
/// calls made since the line before.
fn progress_line(stderr: &mut dyn Write, started: Instant, line: &str) {
    let _ = writeln!(stderr, "[{:7.3}s] {line}", started.elapsed().as_secs_f64());
    if let Some(meter) = purge_source::metered::installed() {
        timing_line(stderr, meter);
    }
}

/// The meter's counters at the last [`timing_line`].
static LAST_TIMING: Mutex<Option<MeterSnapshot>> = Mutex::new(None);

/// Writes the source calls made since the previous call (nothing when there were none).
fn timing_line(stderr: &mut dyn Write, meter: &Meter) {
    let now = meter.snapshot();
    let mut last = LAST_TIMING.lock().unwrap_or_else(PoisonError::into_inner);
    let delta = match last.as_ref() {
        Some(before) => now.since(before),
        None => now.clone(),
    };
    *last = Some(now);
    let summary = delta.summary();
    if !summary.is_empty() {
        let _ = writeln!(stderr, "timing:   {summary}");
    }
}

/// Runs one command line (without the program name) and returns its exit code. In a `rig-exec` build
/// the executor verbs run against the installed store and the live machine (`exec::run_live`).
pub fn run(args: &[String], env: &mut Env<'_>) -> Exit {
    run_inner(args, env, &mut executor)
}

/// Runs one command line like [`run`], with the executor verbs working through `host` (the store, the
/// elevation answer and the system backends), so tests can drive them with a relaxed store and fakes.
#[cfg(feature = "rig-exec")]
pub fn run_with_exec<R>(
    args: &[String],
    env: &mut Env<'_>,
    host: &mut exec::ExecHost<'_, R>,
) -> Exit
where
    R: purge_exec::prepare::RestorePointBackend + Clone,
{
    run_inner(args, env, &mut |verb, env| exec::run(verb, env, host))
}

/// An executor verb in a build without `rig-exec`: refused, nothing read or written.
#[cfg(not(feature = "rig-exec"))]
fn executor(verb: ExecVerb, env: &mut Env<'_>) -> Exit {
    let cmd = verb.command();
    let why = if cmd.is_rig_tool() {
        "is a test tool of the VM rig and exists only in rig-exec builds"
    } else {
        "needs the consent dialog, which comes with a later version; only rig-exec builds of the VM rig \
         run it headless"
    };
    let _ = writeln!(
        env.stderr,
        "purge-engine {}: {why}. Nothing was done.",
        cmd.name()
    );
    Exit::NeedsConsent
}

/// An executor verb in a `rig-exec` build: run against the live machine.
#[cfg(feature = "rig-exec")]
fn executor(verb: ExecVerb, env: &mut Env<'_>) -> Exit {
    exec::run_live(verb, env)
}

/// Runs a pipeline verb as one engine start (BASELINE_LOCAL_DESIGN.md §5, W4): when the settings
/// name a local baseline cache (the live engine), the background build of this machine's local
/// baseline is started first ([`pipeline::start_local_build`]; nothing on a Windows with an exact
/// shipped baseline, nothing unelevated), the verb runs without waiting for it, and the process then
/// stays until the build it started has ended, at normal priority, so that the next run finds the
/// cache. The build reads the live machine: a cache directory belongs in the settings of the live
/// engine only.
fn with_local_build(env: &mut Env<'_>, verb: impl FnOnce(&mut Env<'_>) -> Exit) -> Exit {
    if env.settings.local_baseline_dir.is_none() {
        return verb(env);
    }
    let local = purge_source::live::LiveLocal::new();
    let sources = env.sources;
    std::thread::scope(|scope| {
        let build = pipeline::start_local_build(scope, sources, &env.settings, &local, || {
            purge_win::sxs::find_base().map_err(|e| e.to_string())
        });
        env.settings.local_build = build.clone();
        let exit = verb(env);
        if let Some(build) = build {
            finish_local_build(env, &build);
        }
        exit
    })
}

/// Waits for the background build this process started and says how it ended.
fn finish_local_build(env: &mut Env<'_>, build: &pipeline::LocalBuild) {
    use purge_rpc::BaselineBuild;
    if build.in_progress() {
        env.note(
            "baseline: finishing the local baseline build this run started (later runs use it)",
        );
        build.raise_priority();
    }
    match build.wait() {
        BaselineBuild::Done { rescan: true } => {
            env.note("baseline: this PC's local baseline is built; scan again to use it");
        }
        BaselineBuild::Done { rescan: false } => {
            env.note("baseline: this PC's local baseline is built");
        }
        BaselineBuild::Failed { reason } => {
            env.warnings(&[format!(
                "baseline: the local baseline build failed: {reason}"
            )]);
        }
        BaselineBuild::None { .. } | BaselineBuild::Checking | BaselineBuild::Building { .. } => {}
    }
}

fn run_inner(
    args: &[String],
    env: &mut Env<'_>,
    executor: &mut dyn FnMut(ExecVerb, &mut Env<'_>) -> Exit,
) -> Exit {
    let invocation = match args::parse(args) {
        Ok(i) => i,
        Err(e) => {
            let _ = writeln!(env.stderr, "purge-engine: {e}\n\n{USAGE}");
            return Exit::Usage;
        }
    };
    let started = Instant::now();
    match invocation {
        Invocation::Version => {
            let _ = writeln!(env.stdout, "purge-engine {}", env!("CARGO_PKG_VERSION"));
            #[cfg(feature = "rig-exec")]
            let _ = writeln!(env.stdout, "{}", exec::BUILD_MARKER);
            Exit::Ok
        }
        Invocation::Help => {
            let _ = write!(env.stdout, "{USAGE}");
            Exit::Ok
        }
        Invocation::NotImplemented(cmd, _) => {
            let _ = writeln!(
                env.stderr,
                "purge-engine {}: not implemented yet (milestone {})",
                cmd.name(),
                cmd.milestone()
            );
            Exit::NotImplemented
        }
        Invocation::Inventory(a) => inventory(&a, env, started),
        Invocation::Harvest(a) => with_local_build(env, |env| harvest(&a, env, started)),
        Invocation::Uninstall(a) => with_local_build(env, |env| uninstall(&a, env, started)),
        Invocation::Scan(a) => with_local_build(env, |env| scan(&a, env, started)),
        Invocation::PlanShow(a) => plan_show(&a, env),
        Invocation::KbLint(a) => kb_lint(&a, env),
        Invocation::BaselineBuild(a) => baseline::build_verb(
            &a,
            env,
            &purge_source::live::LiveLocal::new(),
            purge_win::sxs::find_base().map_err(|e| e.to_string()),
            started,
        ),
        Invocation::BaselineInfo(a) => baseline::info_verb(&a, env),
        Invocation::Hello => hello(env),
        Invocation::WalkFloor(a) => walk_floor(&a, env),
        Invocation::Stdio => run_stdio(env),
        Invocation::Executor(verb) => executor(verb, env),
    }
}

/// `--stdio`: the medium engine's JSON-RPC server until stdin ends. Read-only plus `UserRun`; it
/// writes only the stored program list under `%LOCALAPPDATA%\Purge`.
fn run_stdio(env: &mut Env<'_>) -> Exit {
    let sources = env.sources;
    let settings = env.settings.clone();
    match crate::stdio::serve_stdio(sources, settings, &mut *env.stdout) {
        Ok(()) => Exit::Ok,
        Err(e) => {
            env.error(&format!("stdio: {e}"));
            Exit::Runtime
        }
    }
}

/// `hello`: the result of `engine.hello` ([`pipeline::hello`]) as JSON on stdout. Read-only: no
/// build is started and nothing is written. What lowered the baseline's trust goes to stderr as
/// warnings, as in a scan.
fn hello(env: &mut Env<'_>) -> Exit {
    let mut warnings = Vec::new();
    let hello = pipeline::hello(env.sources, &env.settings, &mut warnings);
    env.warnings(&warnings);
    env.emit(None, &output::json_text(&hello), "hello")
}

/// The schema of the `walk-floor` document.
pub const WALK_FLOOR_SCHEMA: &str = "purge.walk-floor/1";

/// `walk-floor`: how long the registry itself takes for the walk a harvest makes on this machine
/// (M3_DESIGN.md 9.1, gate G12: the harvest's time is held against this floor, measured in the same
/// run on the same machine). The scope is the one the harvest's reference scan walks for the
/// interactive user ([`purge_harvest::refsnap::scope_for_sids`]), read by
/// [`purge_index::refscan::bare_walk`]: the scan's own walk, with no value tested. Read-only: no
/// build is started and, without `-o`, nothing is written.
///
/// The document: the scope's roots, the threads, one record per walk (`ms` and what was read) and
/// `floor_ms`, the shortest walk (a floor is a lower bound, and the first walk may also pay for
/// hive pages that are not in memory yet).
fn walk_floor(a: &WalkFloorArgs, env: &mut Env<'_>) -> Exit {
    let Sources { reg, sys, .. } = env.sources;
    let sids: Vec<String> = sys.user_sid().ok().into_iter().collect();
    let mut warnings = Vec::new();
    let scope = purge_harvest::refsnap::scope_for_sids(reg, &sids, &mut warnings);
    if sids.is_empty() {
        warnings
            .push("walk-floor: the interactive user is unknown; no user hive was walked".into());
    }
    if purge_source::metered::installed().is_some() {
        warnings.push(
            "walk-floor: PURGE_TIMING is set; a metered walk is slower than the floor".into(),
        );
    }
    let mut runs = Vec::new();
    let mut threads = 0;
    for _ in 0..a.runs {
        let started = Instant::now();
        let walk = purge_index::refscan::bare_walk(reg, &scope);
        let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        threads = walk.threads;
        let s = walk.stats;
        runs.push(serde_json::json!({
            "ms": ms,
            "keys": s.keys_visited,
            "values": s.values_tested,
            "pruned": s.pruned,
            "links_skipped": s.links_skipped,
            "unreadable": s.unreadable_total,
            "roots_missing": s.roots_missing,
        }));
    }
    let floor = runs.iter().filter_map(|r| r["ms"].as_u64()).min();
    let doc = serde_json::json!({
        "schema": WALK_FLOOR_SCHEMA,
        "engine": env!("CARGO_PKG_VERSION"),
        "elevated": sys.elevated(),
        "user_sids": sids,
        "roots": scope.roots(),
        "threads": threads,
        "runs": runs,
        "floor_ms": floor,
    });
    env.warnings(&warnings);
    env.emit(a.out.as_deref(), &output::json_text(&doc), "walk floor")
}

fn inventory(a: &InventoryArgs, env: &mut Env<'_>, started: Instant) -> Exit {
    progress_line(
        env.stderr,
        started,
        "inventory: reading the Uninstall keys and MSI",
    );
    let inv = pipeline::inventory(env.sources);
    let warnings: Vec<String> = inv
        .warnings
        .iter()
        .map(|w| format!("inventory: {w}"))
        .collect();
    env.warnings(&warnings);
    progress_line(
        env.stderr,
        started,
        &format!(
            "inventory: {} entries, {} MSI-only products",
            inv.doc.entries.len(),
            inv.doc.msi_only.len()
        ),
    );
    if a.json || a.out.is_some() {
        env.emit(a.out.as_deref(), &output::json_text(&inv.doc), "inventory")
    } else {
        let table = inventory_table(&inv.doc);
        env.emit(None, &table, "inventory")
    }
}

/// The inventory as a tab-separated table: program id, name, version, installer kind.
fn inventory_table(doc: &InventoryDoc) -> String {
    let mut out = String::from("program_id\tdisplay_name\tversion\tkind\n");
    for e in &doc.entries {
        out.push_str(&format!(
            "{}\t{}\t{}\t{:?}\n",
            e.program_id,
            e.display_name,
            e.version.as_deref().unwrap_or(""),
            e.installer_kind
        ));
    }
    out
}

fn harvest(a: &HarvestArgs, env: &mut Env<'_>, started: Instant) -> Exit {
    progress_line(
        env.stderr,
        started,
        &format!("harvest {}: starting", a.program_id),
    );
    let sources = env.sources;
    let settings = env.settings.clone();
    let result = {
        let stderr = &mut *env.stderr;
        let mut progress = |line: &str| progress_line(stderr, started, line);
        pipeline::harvest(
            sources,
            &a.program_id,
            Kb::shipped(),
            &settings,
            &mut progress,
        )
    };
    let harvested = match result {
        Ok(h) => h,
        Err(e) => return env.pipeline_error(&e),
    };
    env.warnings(&harvested.warnings);
    let report = &harvested.report;
    let fp = &report.fingerprint;
    let fp_warnings: Vec<String> = fp.warnings.iter().map(|w| format!("fp: {w}")).collect();
    env.warnings(&fp_warnings);
    let inno = match &report.inno.log_path {
        Some(log) if report.inno.parsed => format!(
            "Inno log {log}: {} of {} records kept",
            report.inno.records, report.inno.raw_records
        ),
        Some(log) => format!("Inno log {log}: not parsed"),
        None => "no Inno log".to_owned(),
    };
    let summary = format!(
        "harvest: {} ({}); {} root(s), {} rejected; {inno}; {} co-product candidate(s){}; reference \
         snapshot {}",
        fp.app.display_name,
        fp.app.program_id,
        fp.roots.len(),
        report.rejected_roots.len(),
        report.co_candidates.len(),
        if report.co_candidates.is_empty() {
            String::new()
        } else {
            format!(
                " ({})",
                report
                    .co_candidates
                    .iter()
                    .map(|c| c.app.display_name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        },
        if report.refsnap_complete {
            "complete"
        } else {
            "incomplete"
        }
    );
    env.note(&summary);
    env.emit(
        a.out.as_deref(),
        &purge_harvest::harvest::to_json(fp),
        "fingerprint",
    )
}

fn uninstall(a: &UninstallArgs, env: &mut Env<'_>, started: Instant) -> Exit {
    progress_line(
        env.stderr,
        started,
        &format!("uninstall {}: starting", a.program_id),
    );
    let mut fp: Option<Fingerprint> = match &a.fp {
        None => None,
        Some(path) => match output::read_json::<Fingerprint>(path) {
            Ok(fp) => Some(fp),
            Err(e) => {
                env.error(&format!("cannot read the fingerprint: {e}"));
                return Exit::Usage;
            }
        },
    };
    let sources = env.sources;
    let run_options = env.run_options;
    let result = {
        let stderr = &mut *env.stderr;
        let mut progress = |line: &str| progress_line(stderr, started, line);
        pipeline::uninstall(
            sources,
            &mut *env.host,
            &a.program_id,
            fp.as_mut(),
            &run_options,
            &mut progress,
        )
    };
    let done = match result {
        Ok(d) => d,
        Err(e) => return env.pipeline_error(&e),
    };
    env.warnings(&done.warnings);
    let routing = done.report.routing;
    env.note(&format!(
        "uninstall: ran as {:?}; should run at medium integrity: {}; wait ended {:?}; command {}",
        routing.ran_as, routing.should_run_medium, done.report.wait_end, done.report.doc.cmd
    ));
    let mut exit = env.emit(
        a.out.as_deref(),
        &output::json_text(&done.report.doc),
        "run record",
    );
    if let (Some(path), Some(fp)) = (&a.fp, &fp) {
        let wrote = env.write_file(path, &purge_harvest::harvest::to_json(fp), "fingerprint");
        if exit == Exit::Ok {
            exit = wrote;
        }
    }
    if exit != Exit::Ok {
        return exit;
    }
    if done.failed() {
        env.error(&format!(
            "the uninstaller did not succeed: {:?}",
            done.report.doc.outcome
        ));
        return Exit::UninstallFailed;
    }
    Exit::Ok
}

fn scan(a: &ScanArgs, env: &mut Env<'_>, started: Instant) -> Exit {
    progress_line(env.stderr, started, "scan: starting");
    let sources = env.sources;
    let settings = env.settings.clone();
    let result = match &a.from {
        ScanFrom::Fingerprint {
            fp,
            mode,
            #[cfg(feature = "rig-exec")]
            no_uninstaller,
        } => {
            let fp: Fingerprint = match output::read_json(fp) {
                Ok(fp) => fp,
                Err(e) => {
                    env.error(&format!("cannot read the fingerprint: {e}"));
                    return Exit::Usage;
                }
            };
            let stderr = &mut *env.stderr;
            let mut progress = |line: &str| progress_line(stderr, started, line);
            #[cfg(feature = "rig-exec")]
            let scanned = if *no_uninstaller {
                pipeline::scan_without_uninstaller(
                    sources,
                    &fp,
                    a.app.as_deref(),
                    &settings,
                    &mut progress,
                )
            } else {
                pipeline::scan(
                    sources,
                    &fp,
                    *mode,
                    a.app.as_deref(),
                    &settings,
                    &mut progress,
                )
            };
            #[cfg(not(feature = "rig-exec"))]
            let scanned = pipeline::scan(
                sources,
                &fp,
                *mode,
                a.app.as_deref(),
                &settings,
                &mut progress,
            );
            scanned
        }
        ScanFrom::Path(dir) => {
            let stderr = &mut *env.stderr;
            let mut progress = |line: &str| progress_line(stderr, started, line);
            pipeline::scan_path(
                sources,
                dir,
                a.app.as_deref(),
                Kb::shipped(),
                &settings,
                &mut progress,
            )
        }
    };
    let scanned = match result {
        Ok(s) => s,
        Err(e) => return env.pipeline_error(&e),
    };
    let lines: Vec<String> = scanned.warnings.iter().map(ToString::to_string).collect();
    env.warnings(&lines);
    env.note(&scan_summary(&scanned));
    let exit = env.write_file(&a.out, &output::json_text(&scanned.built.plan), "plan");
    if exit != Exit::Ok {
        return exit;
    }
    let sidecar: PathBuf = output::sidecar_path(&a.out);
    env.write_file(&sidecar, &sidecar_json(&scanned), "scan sidecar")
}

/// Serialises the `.scan.json` sidecar. In release builds this is `scanned.built.scan` unchanged;
/// under `rig-exec`, each item in `items` and `absorbed` also carries `"uncapped": { "band", "preselected" }`
/// showing what policy would decide without the M4 I5 unvalidated-scanner cap.
#[cfg(not(feature = "rig-exec"))]
fn sidecar_json(scanned: &Scanned) -> String {
    output::json_text(&scanned.built.scan)
}

#[cfg(feature = "rig-exec")]
fn sidecar_json(scanned: &Scanned) -> String {
    let mut doc =
        serde_json::to_value(&scanned.built.scan).expect("ScanDoc serialises to JSON value");
    for list in ["items", "absorbed"] {
        if let Some(arr) = doc.get_mut(list).and_then(serde_json::Value::as_array_mut) {
            for item in arr {
                let uncapped = item
                    .get("target")
                    .and_then(|t| scanned.rig_uncapped.get(&pipeline::rig_target_key(t)))
                    .copied()
                    .or_else(|| {
                        let d = item.get("decision")?;
                        let band: purge_model::Band =
                            serde_json::from_value(d.get("band")?.clone()).ok()?;
                        let preselected = d.get("preselected")?.as_bool()?;
                        Some(pipeline::UncappedDecision { band, preselected })
                    });
                if let (Some(obj), Some(u)) = (item.as_object_mut(), uncapped)
                    && let Ok(val) = serde_json::to_value(u)
                {
                    obj.insert("uncapped".to_owned(), val);
                }
            }
        }
    }
    output::json_text(&doc)
}

/// One line: items per band and the plan hash.
fn scan_summary(scanned: &Scanned) -> String {
    let plan = &scanned.built.plan;
    let count = |band| plan.items.iter().filter(|i| i.band == band).count();
    use purge_model::Band;
    format!(
        "scan: {} candidate(s) from the scanners; plan {} item(s): {} Safe ({} preselected), {} Likely, \
         {} Weak, {} Blocked; {} absorbed; hash {}",
        scanned.candidates.len(),
        plan.items.len(),
        count(Band::Safe),
        plan.items.iter().filter(|i| i.preselected).count(),
        count(Band::Likely),
        count(Band::Weak),
        count(Band::Blocked),
        scanned.built.scan.absorbed.len(),
        scanned.built.scan.plan_hash
    )
}

fn plan_show(a: &PlanShowArgs, env: &mut Env<'_>) -> Exit {
    let plan: Plan = match output::read_json(&a.plan) {
        Ok(p) => p,
        Err(e) => {
            env.error(&format!("cannot read the plan: {e}"));
            return Exit::Usage;
        }
    };
    let sidecar_path = output::sidecar_path(&a.plan);
    let sidecar: Result<ScanDoc, String> = if sidecar_path.exists() {
        output::read_json(&sidecar_path)
    } else {
        Err(format!("no sidecar {}", sidecar_path.display()))
    };
    let text = show::render(&plan, sidecar.as_ref().map_err(Clone::clone));
    env.emit(None, &text, "plan table")
}

/// The largest pack file `kb lint` reads; a pack is a few kilobytes.
const MAX_PACK_BYTES: u64 = 1 << 20;

/// `kb lint`: each file is parsed and linted (`purge_kb::lint_json`) against the deny list of a sample
/// system (`GuardEnv::sample`), so the verdict is the same on every machine and in CI; the guard checks
/// the real system's facts again at scan time. One line per file on stdout (`ok <file>: <id> v<n>`),
/// one line per problem on stderr. A pack that fails is a broken precondition, exit code 2 like an
/// unreadable file: the exit-code table is mirrored in vm/RIG.md §11.7, which M4 does not edit. The file is read here, never by `purge-kb`, and nothing it holds
/// becomes part of a pack set a scan uses (I6).
fn kb_lint(a: &KbLintArgs, env: &mut Env<'_>) -> Exit {
    let deny = purge_guard::deny::DenyList::compile(&purge_guard::canon::GuardEnv::sample());
    let mut failed = false;
    for path in &a.packs {
        let text = match read_pack(path) {
            Ok(text) => text,
            Err(e) => {
                env.error(&format!("cannot read {}: {e}", path.display()));
                return Exit::Usage;
            }
        };
        match purge_kb::lint_json(&text, &deny) {
            Ok(pack) => {
                let _ = writeln!(
                    env.stdout,
                    "ok {}: {} v{}",
                    path.display(),
                    pack.id,
                    pack.version
                );
            }
            Err(errors) => {
                failed = true;
                for e in errors {
                    let _ = writeln!(env.stderr, "{}: {e}", path.display());
                }
            }
        }
    }
    if failed { Exit::Usage } else { Exit::Ok }
}

fn read_pack(path: &Path) -> Result<String, String> {
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("not a file".into());
    }
    if meta.len() > MAX_PACK_BYTES {
        return Err(format!("larger than {MAX_PACK_BYTES} bytes"));
    }
    std::fs::read_to_string(path).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use purge_source::fixture::Fixture;

    /// A host that must never be used.
    struct NoHost;

    impl ProcessHost for NoHost {
        fn spawn_in_job(
            &mut self,
            _: &str,
            _: purge_inventory::runner::SpawnContext<'_>,
        ) -> std::io::Result<purge_inventory::runner::JobId> {
            panic!("no process may be started")
        }
        fn job_active_pids(
            &mut self,
            _: purge_inventory::runner::JobId,
        ) -> std::io::Result<Vec<u32>> {
            unreachable!()
        }
        fn job_exit_code(
            &mut self,
            _: purge_inventory::runner::JobId,
        ) -> std::io::Result<Option<u32>> {
            unreachable!()
        }
        fn process_info(&mut self, _: u32) -> Option<purge_model::ProcessSeen> {
            unreachable!()
        }
        fn running_processes(&mut self) -> std::io::Result<Vec<purge_model::ProcessSeen>> {
            Ok(Vec::new())
        }
        fn mutex_exists(&mut self, _: &str) -> std::io::Result<bool> {
            unreachable!()
        }
        fn now(&self) -> purge_model::FileTime {
            purge_model::FileTime(0)
        }
        fn sleep(&mut self, _: std::time::Duration) {}
    }

    fn run_line(line: &str) -> (Exit, String, String) {
        run_args(line.split_whitespace().map(String::from).collect())
    }

    /// [`run_line`] with the arguments given one by one (a path may hold a space).
    fn run_args(args: Vec<String>) -> (Exit, String, String) {
        let fixture = Fixture::new();
        let mut host = NoHost;
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let exit = run(
            &args,
            &mut Env {
                sources: Sources::of(&fixture),
                host: &mut host,
                settings: Settings::default(),
                run_options: RunOptions::default(),
                stdout: &mut out,
                stderr: &mut err,
            },
        );
        (
            exit,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    #[test]
    fn exit_codes_are_the_documented_numbers() {
        let codes: Vec<u8> = Exit::ALL.iter().map(|e| e.code()).collect();
        assert_eq!(codes, (0..=12).collect::<Vec<u8>>());
        // The help prints the same table, one code per line.
        for exit in Exit::ALL {
            let line = format!("{:>4}  {}\n", exit.code(), exit.meaning());
            assert!(USAGE.contains(&line), "{line:?} is not in the help");
        }
        assert_eq!(
            Exit::from(&PipelineError::Precondition(String::new())),
            Exit::Usage
        );
        assert_eq!(
            Exit::from(&PipelineError::Runtime(String::new())),
            Exit::Runtime
        );
    }

    /// `walk-floor` walks the scope a harvest walks for the interactive user, as often as asked,
    /// counts what it read and reports the shortest walk; it tests no value and writes nothing but
    /// its document.
    #[test]
    fn walk_floor_reads_the_harvest_scope_and_reports_the_shortest_walk() {
        const SID: &str = "S-1-5-21-1-2-3-1001";
        let mut fixture = Fixture::builder()
            .os("Professional", 26340, 9882)
            .user_sid(SID)
            .sz(r"HKLM\SOFTWARE\Vendor\App", "Path", r"C:\Program Files\App")
            .sz(r"HKLM\SOFTWARE\Vendor\App", "Other", "x")
            .sz(r"HKLM\SOFTWARE\Classes\Installer\Products\P", "pruned", "x")
            .sz(r"HKLM\SYSTEM\ControlSet001\Services\Svc", "ImagePath", "x")
            .sz(r"HKLM\SYSTEM\ControlSet001\Control\Other", "outside", "x")
            .sz(&format!(r"HKU\{SID}\Software\Vendor"), "a", "b")
            .sz(&format!(r"HKU\{SID}_Classes\.app"), "", "App.File")
            .sz(
                r"HKU\S-1-5-21-1-2-3-1002\Software\Vendor",
                "another user",
                "x",
            )
            .build();
        fixture.system_mut().elevated = true;
        let mut host = NoHost;
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let exit = run(
            &["walk-floor".to_owned(), "--runs".to_owned(), "2".to_owned()],
            &mut Env {
                sources: Sources::of(&fixture),
                host: &mut host,
                settings: Settings::default(),
                run_options: RunOptions::default(),
                stdout: &mut out,
                stderr: &mut err,
            },
        );
        assert_eq!(exit, Exit::Ok, "{}", String::from_utf8_lossy(&err));
        let doc: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(doc["schema"], WALK_FLOOR_SCHEMA);
        assert_eq!(doc["elevated"], true);
        assert_eq!(doc["user_sids"], serde_json::json!([SID]));
        assert_eq!(
            doc["roots"],
            serde_json::json!([
                r"HKLM\SOFTWARE",
                r"HKLM\SYSTEM\ControlSet001\Services",
                r"HKLM\SYSTEM\ControlSet001\Control\Session Manager\Environment",
                format!(r"HKU\{SID}\Software"),
                format!(r"HKU\{SID}\Environment"),
                format!(r"HKU\{SID}_Classes"),
            ])
        );
        let runs = doc["runs"].as_array().unwrap();
        assert_eq!(runs.len(), 2);
        for walk in runs {
            // The five values inside the scope: not the pruned store, the key outside the roots or
            // the other user's hive.
            assert_eq!(walk["values"], 5, "{walk}");
            assert_eq!(walk["pruned"], 1, "{walk}");
            assert_eq!(walk["unreadable"], 0, "{walk}");
            assert!(walk["keys"].as_u64().unwrap() >= 7, "{walk}");
        }
        assert_eq!(runs[0]["keys"], runs[1]["keys"]);
        let shortest = runs.iter().map(|w| w["ms"].as_u64().unwrap()).min();
        assert_eq!(doc["floor_ms"].as_u64(), shortest);
    }

    /// `hello` prints the result of `engine.hello`: with the shipped baseline of the machine's
    /// Windows the trust is Exact, without a baseline directory it is None; a shipped directory a
    /// standard user can write is not used by an elevated engine, and `hello` says so (the case the
    /// VM rig must catch, review BL-R1 M1).
    #[test]
    fn hello_reports_the_baseline_trust() {
        let shipped = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../kb/baselines");
        let hello = |fixture: &Fixture, settings: Settings| {
            let mut host = NoHost;
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let exit = run(
                &["hello".to_owned()],
                &mut Env {
                    sources: Sources::of(fixture),
                    host: &mut host,
                    settings,
                    run_options: RunOptions::default(),
                    stdout: &mut out,
                    stderr: &mut err,
                },
            );
            assert_eq!(exit, Exit::Ok, "{}", String::from_utf8_lossy(&err));
            let hello: purge_rpc::EngineHello = serde_json::from_slice(&out).unwrap();
            let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
            (hello, json, String::from_utf8(err).unwrap())
        };
        let machine = |elevated: bool| {
            let mut f = Fixture::builder()
                .os("Professional", 26340, 9882)
                .user_sid("S-1-5-21-1-2-3-1001")
                .build();
            f.system_mut().elevated = elevated;
            f
        };
        let with = |check: bool| Settings {
            baseline_dir: Some(shipped.clone()),
            check_shipped_dir: check,
            ..Settings::default()
        };

        let (h, json, err) = hello(&machine(true), with(false));
        assert_eq!(h.baseline.baseline_trust, purge_model::BaselineTrust::Exact);
        assert!(h.baseline.baseline_available && h.elevated);
        assert_eq!(
            (h.edition.as_str(), h.build, h.ubr),
            ("Professional", 26340, 9882)
        );
        assert_eq!(h.user_sid, "S-1-5-21-1-2-3-1001");
        assert_eq!(h.policy_version, purge_policy::band::POLICY_VERSION);
        // The field the rig reads, as it is spelled on the wire.
        assert_eq!(json["baseline_trust"], "Exact");
        assert_eq!(json["baseline_view"]["name"], "Professional-26340.9882");
        assert!(err.is_empty(), "{err}");

        // No baseline directory.
        let (h, json, _) = hello(&machine(true), Settings::default());
        assert_eq!(h.baseline.baseline_trust, purge_model::BaselineTrust::None);
        assert!(!h.baseline.baseline_available);
        assert_eq!(json["baseline_trust"], "None");
        assert!(json["baseline_view"].is_null());

        // The directory rule: the fixture's file system does not vouch for the shipped directory, so
        // an elevated engine that checks uses no shipped baseline; one that is not elevated does.
        let (h, json, err) = hello(&machine(true), with(true));
        assert_ne!(h.baseline.baseline_trust, purge_model::BaselineTrust::Exact);
        assert_eq!(json["baseline_available"], false);
        assert!(err.contains("no shipped baseline is used"), "{err}");
        let (h, _, _) = hello(&machine(false), with(true));
        assert_eq!(h.baseline.baseline_trust, purge_model::BaselineTrust::Exact);
        assert!(!h.elevated);
    }

    #[test]
    fn later_milestones_report_not_implemented() {
        let line = "kb lint a.json --baselines vm/baselines";
        let (exit, out, err) = run_line(line);
        assert_eq!(exit, Exit::NotImplemented, "{line}");
        assert!(out.is_empty(), "{line}");
        assert!(err.contains("not implemented yet"), "{line}: {err}");
    }

    /// `kb lint` passes a good pack, names each problem of a bad one with its file, and refuses a
    /// file it cannot read as a usage error.
    #[test]
    fn kb_lint_checks_each_file() {
        let dir = std::env::temp_dir().join(format!("purge-kb-lint-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let good = dir.join("good.json");
        let bad = dir.join("bad.json");
        std::fs::write(
            &good,
            r#"{"id":"good-app","version":2,"title":"Good","match":[{"program":"Good","arp_name":"Good App*"}],"leftovers":[{"at":"%APPDATA%\\Good App"}],"max_weight":4}"#,
        )
        .unwrap();
        std::fs::write(
            &bad,
            r#"{"id":"bad-app","version":1,"title":"Bad","match":[{"program":"Bad","arp_name":"Bad App*"}],"leftovers":[{"at":"%APPDATA%\\Microsoft\\Protect"},{"at":"%USERPROFILE%\\.ssh"}],"max_weight":8,"tier":"A"}"#,
        )
        .unwrap();
        let g = good.display().to_string();
        let b = bad.display().to_string();

        let lint = |files: &[&String]| {
            let mut args = vec!["kb".to_owned(), "lint".to_owned()];
            args.extend(files.iter().map(|f| (*f).clone()));
            run_args(args)
        };
        let (exit, out, err) = lint(&[&g]);
        assert_eq!(exit, Exit::Ok, "{err}");
        assert_eq!(out, format!("ok {g}: good-app v2\n"));

        let (exit, _, err) = lint(&[&b]);
        assert_eq!(exit, Exit::Usage, "{err}");
        assert!(err.contains("unknown field \"tier\""), "{err}");

        // Without the unknown field, every rule problem is named.
        let text = std::fs::read_to_string(&bad)
            .unwrap()
            .replace(r#","tier":"A""#, "");
        std::fs::write(&bad, text).unwrap();
        let (exit, out, err) = lint(&[&g, &b]);
        assert_eq!(exit, Exit::Usage, "{err}");
        assert!(out.contains("good-app v2"), "{out}");
        assert!(err.contains("secrets store"), "{err}");
        assert!(err.contains(".ssh"), "{err}");
        assert!(err.contains("max_weight 8"), "{err}");
        assert!(err.lines().all(|l| l.starts_with(&b)), "{err}");

        let missing = dir.join("missing.json").display().to_string();
        let (exit, _, err) = lint(&[&missing]);
        assert_eq!(exit, Exit::Usage, "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Without `rig-exec`, every executor verb is refused with its own code before anything is read.
    #[cfg(not(feature = "rig-exec"))]
    #[test]
    fn executor_verbs_need_the_consent_dialog() {
        for line in [
            "exec --plan p.json --confirm abc",
            "undo --session s1",
            "journal recover",
            "journal resume",
            "journal rollback --session s1",
            "journal show --session s1",
            "journal retry-held --session s1",
            "quarantine expiring",
            "quarantine purge --ids s/1 --yes-irreversible",
        ] {
            let (exit, out, err) = run_line(line);
            assert_eq!(exit, Exit::NeedsConsent, "{line}");
            assert!(out.is_empty(), "{line}");
            assert!(err.contains("needs the consent dialog"), "{line}: {err}");
        }
        for line in ["plan from-targets t.json -o p.json", "journal fault-points"] {
            let (exit, _, err) = run_line(line);
            assert_eq!(exit, Exit::NeedsConsent, "{line}");
            assert!(err.contains("test tool of the VM rig"), "{line}: {err}");
        }
        // A usage error is still a usage error.
        assert_eq!(run_line("exec --plan p.json").0, Exit::Usage);
    }

    #[test]
    fn version_help_and_usage_errors() {
        let (exit, out, _) = run_line("--version");
        assert_eq!(exit, Exit::Ok);
        assert!(out.starts_with("purge-engine "));
        let (exit, out, _) = run_line("--help");
        assert_eq!(exit, Exit::Ok);
        assert!(out.contains("plan show <plan.json>"));
        let (exit, out, err) = run_line("harvest");
        assert_eq!(exit, Exit::Usage);
        assert!(out.is_empty());
        assert!(
            err.contains("missing <program_id>") && err.contains("usage:"),
            "{err}"
        );
    }

    #[test]
    fn inventory_of_an_empty_machine() {
        let (exit, out, err) = run_line("inventory --json");
        assert_eq!(exit, Exit::Ok);
        let doc: InventoryDoc = serde_json::from_str(&out).unwrap();
        assert!(doc.entries.is_empty());
        // The first progress line comes before any work.
        assert!(
            err.starts_with("[") && err.contains("inventory: reading"),
            "{err}"
        );
        let (exit, out, _) = run_line("inventory");
        assert_eq!(exit, Exit::Ok);
        assert_eq!(out, "program_id\tdisplay_name\tversion\tkind\n");
    }

    #[test]
    fn unknown_program_ids_and_missing_files_are_preconditions() {
        let (exit, _, err) = run_line("harvest HKLM|64|Nothing");
        assert_eq!(exit, Exit::Usage);
        assert!(err.contains("no inventory entry"), "{err}");
        let (exit, _, err) = run_line("uninstall Nothing --quiet");
        assert_eq!(exit, Exit::Usage, "{err}");
        let missing = std::env::temp_dir().join("purge-engine-no-such-file.json");
        let (exit, _, err) = run_line(&format!("scan --fp {} -o x.json", missing.display()));
        assert_eq!(exit, Exit::Usage);
        assert!(err.contains("cannot read the fingerprint"), "{err}");
        let (exit, _, err) = run_line(&format!("plan show {}", missing.display()));
        assert_eq!(exit, Exit::Usage);
        assert!(err.contains("cannot read the plan"), "{err}");
    }

    #[cfg(feature = "rig-exec")]
    #[test]
    fn scan_no_uninstaller_runs_scan_without_uninstaller() {
        const SID: &str = "S-1-5-21-1-2-3-1001";
        let dir =
            std::env::temp_dir().join(format!("purge-cli-no-uninstaller-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let arp = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ForceTool";
        let install_dir = r"C:\Program Files\ForceTool";
        let fixture = Fixture::builder()
            .os("Professional", 26340, 9882)
            .user_sid(SID)
            .env("SYSTEMDRIVE", "C:")
            .env("WINDIR", r"C:\Windows")
            .env("PROGRAMFILES", r"C:\Program Files")
            .env("PROGRAMDATA", r"C:\ProgramData")
            .profile(SID, r"C:\Users\tester")
            .sz(
                r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList",
                "ProfilesDirectory",
                r"C:\Users",
            )
            .volume(r"C:\", Some(0x1234_5678), true, "NTFS")
            .dir(install_dir)
            .file(&format!(r"{install_dir}\forcetool.exe"), 400_000)
            .sz(arp, "DisplayName", "ForceTool")
            .sz(arp, "Publisher", "Force Makers")
            .sz(arp, "InstallLocation", install_dir)
            .sz(arp, "DisplayIcon", &format!(r"{install_dir}\forcetool.exe"))
            .sz(
                arp,
                "UninstallString",
                &format!(r"{install_dir}\uninst.exe"),
            )
            .key(&format!(r"HKU\{SID}\Software"))
            .build();
        let fp_path = dir.join("fp.json");
        let plan_forced = dir.join("plan-forced.json");
        let plan_no_uninst = dir.join("plan-no-uninst.json");
        let invoke = |args: Vec<String>| -> (Exit, String) {
            let mut host = NoHost;
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let exit = run(
                &args,
                &mut Env {
                    sources: Sources::of(&fixture),
                    host: &mut host,
                    settings: Settings::default(),
                    run_options: RunOptions::default(),
                    stdout: &mut out,
                    stderr: &mut err,
                },
            );
            (exit, String::from_utf8(err).unwrap())
        };
        let (exit, err) = invoke(vec![
            "harvest".into(),
            "ForceTool".into(),
            "-o".into(),
            fp_path.display().to_string(),
        ]);
        assert_eq!(exit, Exit::Ok, "{err}");

        let (exit, err) = invoke(vec![
            "scan".into(),
            "--fp".into(),
            fp_path.display().to_string(),
            "--mode".into(),
            "forced".into(),
            "-o".into(),
            plan_forced.display().to_string(),
        ]);
        assert_eq!(exit, Exit::Ok, "{err}");
        let (exit, err) = invoke(vec![
            "scan".into(),
            "--fp".into(),
            fp_path.display().to_string(),
            "--no-uninstaller".into(),
            "-o".into(),
            plan_no_uninst.display().to_string(),
        ]);
        assert_eq!(exit, Exit::Ok, "{err}");

        let p_forced: Plan = output::read_json(&plan_forced).unwrap();
        let p_no_uninst: Plan = output::read_json(&plan_no_uninst).unwrap();
        assert_eq!(p_forced.mode, purge_model::ScanMode::Forced);
        assert_eq!(p_no_uninst.mode, purge_model::ScanMode::Forced);
        assert!(
            p_no_uninst
                .items
                .iter()
                .all(|i| i.band != purge_model::Band::Safe && !i.preselected),
            "forced-mode rules still apply: {:?}",
            p_no_uninst.items
        );
        let s_forced: ScanDoc = output::read_json(&output::sidecar_path(&plan_forced)).unwrap();
        let s_no_uninst: ScanDoc =
            output::read_json(&output::sidecar_path(&plan_no_uninst)).unwrap();
        let has_not_gone = |s: &ScanDoc| {
            s.items
                .iter()
                .find(|c| c.scanner == "FS-INSTALLDIR")
                .map(|c| c.blockers.contains(&purge_model::Blocker::NotGone))
        };
        assert_eq!(has_not_gone(&s_forced), Some(true));
        assert_eq!(has_not_gone(&s_no_uninst), Some(false));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sidecar_uncapped_is_written_only_under_rig_exec() {
        use purge_guard::canon::GuardEnv;
        use purge_guard::deny::DenyList;
        use purge_model::{
            Action, AppRef, BaselineTrust, Candidate, CandidateId, Category, Evidence,
            EvidenceKind, Facts, Harm, Origin, ProgramId, ResidueBaselineView, Reversibility,
            ScanMode, Scope, SourceTrust, Target, Tier, VerifyGone, View,
        };
        use purge_plan::decide::DecideCtx;
        use purge_plan::emit::build;

        let deny = DenyList::compile(&GuardEnv::sample());
        let decide = DecideCtx {
            deny: &deny,
            mode: ScanMode::Post,
            verify_gone: VerifyGone::new(true, true, true),
            user_sid: Some("S-1-5-21-1-2-3-1000"),
            long_names_resolved: false,
            limits: purge_plan::decide::Limits::default(),
            m1b: purge_plan::decide::M1bDecide::default(),
            baseline_trust: BaselineTrust::Exact,
        };
        let owner = AppRef {
            program_id: ProgramId::machine(View::K64, "DemoApp").unwrap(),
            display_name: "DemoApp".into(),
        };
        let tier_a_file =
            |id: &str, scanner: &str, path: &str, cat: Category, ev_kind: EvidenceKind| Candidate {
                id: CandidateId(id.into()),
                target: Target::Path { path: path.into() },
                action: Action::Quarantine,
                owner: owner.clone(),
                origin: Origin::Scanner,
                scanner: scanner.into(),
                category: cat,
                evidence: vec![Evidence {
                    kind: ev_kind,
                    tier: Tier::A,
                    scope: Scope::Path,
                    weight: 8,
                    trust: SourceTrust::AdminOnly,
                    source: format!("src:{id}").into(),
                    detail: Facts::default(),
                }],
                blockers: Vec::new(),
                harm: Harm::Low,
                reversibility: Reversibility::Full,
                children: Vec::new(),
                size_bytes: None,
                child_count: None,
                path_kind: None,
                decision: None,
                item_fp: None,
                object_fp: None,
                display_name: None,
                owner_program: None,
            };
        let candidates = vec![
            // M4 unvalidated scanner with strong Tier A evidence -> capped Likely, uncapped Safe+preselected.
            tier_a_file(
                "m4-prefetch",
                "FS-PREFETCH",
                r"C:\Windows\Prefetch\DEMOAPP.EXE-12345678.pf",
                Category::AppData,
                EvidenceKind::InsideInstallRoot,
            ),
            // UserData from M4 scanner -> stays Likely & unticked even uncapped.
            tier_a_file(
                "m4-userdata",
                "FS-DOTFILES",
                r"C:\ProgramData\DemoApp\userdata.dat",
                Category::UserData,
                EvidenceKind::InsideInstallRoot,
            ),
            // X-TRACE stays capped even under rig-exec uncapped (not M4 I5).
            tier_a_file(
                "m5-trace",
                "X-TRACE",
                r"C:\ProgramData\DemoApp\traced.dat",
                Category::AppData,
                EvidenceKind::InsideInstallRoot,
            ),
            // I6 KnowledgeRule stays capped even under rig-exec uncapped.
            tier_a_file(
                "m4-kb",
                "X-KB",
                r"C:\ProgramData\DemoApp\kb.dat",
                Category::AppData,
                EvidenceKind::KnowledgeRule,
            ),
            // Older validated scanner with M4 location stamp (REG-PRIVACY/M4) -> capped Likely, uncapped Safe+preselected.
            {
                let mut c = tier_a_file(
                    "m4-loc",
                    "REG-PRIVACY",
                    r"C:\ProgramData\DemoApp\loc.dat",
                    Category::AppData,
                    EvidenceKind::InsideInstallRoot,
                );
                c.evidence[0].detail.0.insert(
                    purge_plan::decide::SCANNER_KEY.into(),
                    "REG-PRIVACY/M4".into(),
                );
                c
            },
        ];
        let built = build("demo", candidates.clone(), &decide);
        let scanned = Scanned {
            #[cfg(feature = "rig-exec")]
            rig_uncapped: pipeline::compute_rig_uncapped(&candidates, &decide),
            candidates,
            built,
            per_scanner: Vec::new(),
            residue: purge_model::ResidueDoc {
                schema: purge_model::ResidueSchema,
                scan_id: String::new(),
                baseline_view: ResidueBaselineView {
                    name: "test".into(),
                    trust: BaselineTrust::Exact,
                },
                items: Vec::new(),
                omitted: 0,
            },
            warnings: Vec::new(),
            baseline_trust: BaselineTrust::Exact,
            context: None,
        };
        let text = sidecar_json(&scanned);
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        // ScanDoc must still deserialize cleanly (no unknown-field breakage).
        let _parsed: ScanDoc = serde_json::from_str(&text).unwrap();
        let by_id = |id: &str| {
            doc["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|it| it["id"] == id)
                .unwrap()
        };
        let pf = by_id("m4-prefetch");
        assert_eq!(pf["decision"]["band"], "Likely");
        assert_eq!(pf["decision"]["preselected"], false);
        #[cfg(feature = "rig-exec")]
        {
            assert_eq!(pf["uncapped"]["band"], "Safe");
            assert_eq!(pf["uncapped"]["preselected"], true);
            assert_eq!(by_id("m4-loc")["decision"]["band"], "Likely");
            assert_eq!(by_id("m4-loc")["uncapped"]["band"], "Safe");
            assert_eq!(by_id("m4-loc")["uncapped"]["preselected"], true);
            assert_eq!(by_id("m4-userdata")["uncapped"]["band"], "Likely");
            assert_eq!(by_id("m4-userdata")["uncapped"]["preselected"], false);
            assert_eq!(by_id("m5-trace")["uncapped"]["band"], "Likely");
            assert_eq!(by_id("m5-trace")["uncapped"]["preselected"], false);
            assert_eq!(by_id("m4-kb")["uncapped"]["band"], "Likely");
            assert_eq!(by_id("m4-kb")["uncapped"]["preselected"], false);
            // The plan itself is never uncapped.
            let plan_pf = scanned
                .built
                .plan
                .items
                .iter()
                .find(|i| i.scanner == "FS-PREFETCH")
                .unwrap();
            assert_eq!(plan_pf.band, purge_model::Band::Likely);
            assert!(!plan_pf.preselected);
        }
        #[cfg(not(feature = "rig-exec"))]
        {
            assert!(pf.get("uncapped").is_none());
        }
    }
}
