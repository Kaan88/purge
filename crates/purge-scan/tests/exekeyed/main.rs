//! M4-SCAN-REG1: the REG-EXEKEYED and REG-NOTIFY scanners, run through the sealing driver as the
//! pipeline runs them. Every source is a fixture; the shared data is read over it as the pipeline
//! reads it, and the real policy bands what the scanners return.
//!
//! - `exekeyed.rs`: the places REG-EXEKEYED reads, the unique-name rule and the by-path matches.
//! - `notify.rs`: REG-NOTIFY's AUMID and path matches and the package-gone rule.
//! - `common.rs`: the common list of docs/M4_PLAN.md §5.2 for both scanners.
//!
//! Every candidate any test sees is checked by `World::check`: never Safe nor ticked in any mode, the
//! `NewScanner` row mark, an action of the existing executor pairs, no structural container as a key.

mod common;
mod exekeyed;
mod notify;
mod world;
