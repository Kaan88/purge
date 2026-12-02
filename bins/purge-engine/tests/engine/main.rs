//! Pipeline and CLI integration tests on committed mini-fixtures (ENGINE_PLAN.md §3.4, §10.1).
//!
//! Each machine is a `purge.fixture/1` JSON (`tests/fixtures/<name>.before.json`) plus what its
//! uninstaller removes (`<name>.uninstall.json`). The fake process host "runs" the uninstaller by
//! switching the machine to its "after" state; no test starts a real process.
//!
//! - `inno`: an Inno Setup app with an uninstall log, end to end through the CLI (inventory, harvest,
//!   uninstall, scan, plan show), with golden plan and table;
//! - `nsis`: an NSIS app that takes a co-product with it while a sibling product of the same vendor
//!   stays, through the pipeline functions, with a golden plan;
//! - `exit_codes`: failed, cancelled and timed-out uninstalls, broken preconditions, write errors and
//!   `scan --path`;
//! - `m1b_exec` (`rig-exec` builds): `exec --fp` and `undo` of a service, a scheduled task and a
//!   firewall rule over in-memory object backends, and their exit codes;
//! - `m1b_scan`: the M1b scanners through harvest and scan (MSI remnants, system objects, COM, Burn,
//!   diagnostics), with the hostile shapes of R3a;
//! - `m3_stdio`: the medium engine's `--stdio` server over NDJSON streams (programs, sizes, changes,
//!   history, hello, cancel) with fixture sources;
//! - `m4_preharvest`: `harvest_many` (the records of `fingerprints.refresh`) over one reference walk.
//! - `m4_traps`: the installer-built traps of ENGINE_PLAN.md §10.2 in fixture form (M4_PLAN.md package
//!   17): no Safe row outside the app and no user data ticked.

mod common;
mod exit_codes;
mod inno;
#[cfg(feature = "rig-exec")]
mod m1b_exec;
mod m1b_scan;
mod m3_stdio;
mod m4_preharvest;
mod m4_traps;
mod nsis;
