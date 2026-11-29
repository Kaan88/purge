//! M4-SCAN-REG2: the REG-ACTIVESETUP, REG-NMH, REG-OFFICEADDIN and REG-BROWSEREXT scanners and the M4
//! places of REG-PRIVACY (FeatureUsage by AUMID or known folder, `Search\JumplistData`) and REG-DIAG
//! (event publishers, heap-leak and audio records), run through the sealing driver as the pipeline
//! runs them. Every source is a fixture; the shared data is read over it as the pipeline reads it, and
//! the real policy bands what the scanners return.
//!
//! - `activesetup.rs`: components by their `StubPath`, users' records, another program's command.
//! - `nmh.rs`: hosts by their manifest's path, Defender's host, the deny-listed Mozilla list.
//! - `addins.rs`: Office add-ins (VSTO manifest, COM class) and browser extensions (Chromium, Firefox).
//! - `privacy.rs`, `diag.rs`: the M4 places of the two M1b scanners, and their M1b places unchanged.
//! - `common.rs`: the common list of docs/M4_PLAN.md §5.2 for all six.
//!
//! Every new item any test sees is checked by `World::check`: never Safe nor ticked in any mode, the
//! `NewScanner` row mark, an action of the existing executor pairs, no structural container as a key.

mod activesetup;
mod addins;
mod common;
mod diag;
mod nmh;
mod privacy;
mod world;
