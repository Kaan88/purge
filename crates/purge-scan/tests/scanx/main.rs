//! M4-SCAN-X: the X-SQUIRREL, X-CLICKONCE, SYS-DEFENDER, SYS-NETWORK and X-SYSTIDY scanners, run
//! through the sealing driver as the pipeline runs them. Every source is a fixture; the shared data is
//! read over it as the pipeline reads it, and the real policy bands what the scanners return.
//!
//! - `squirrel.rs`: Squirrel's items only under a root of the fingerprint; electron-builder's cache
//!   and `appId` key only by harvested token.
//! - `clickonce.rs`, `defender.rs`, `network.rs`: report-only rows; a policy's row says so.
//! - `tidy.rs`: empty, unclaimed, non-structural skeleton keys as unticked tidy-up rows.
//!
//! Each file holds the common list of docs/M4_PLAN.md §5.2 for its scanner. Every item any test sees
//! is checked by `world::check`: never Safe nor ticked in any mode, baseline trust or verify-gone
//! state (also with Tier A evidence added), the `NewScanner` row mark, an action of the existing
//! executor pairs, no structural container as a key, and the deny-list passed by what is offered.

mod clickonce;
mod defender;
mod network;
mod squirrel;
mod tidy;
mod world;

use crate::world::*;

/// All five on an empty machine find nothing.
#[test]
fn nothing_on_an_empty_machine() {
    let world = World::new(machine());
    assert!(world.everything().is_empty());
}
