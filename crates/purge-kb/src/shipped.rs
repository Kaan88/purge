//! The packs compiled into this build: one [`ShippedPack`] per file of `kb/packs`, in file-name order.
//!
//! Adding a pack is adding its file under `kb/packs` and a line here; `tests/shipped.rs` fails when the
//! two disagree, and when any listed pack fails the lint. Packs are written by M4-KB-MATCH
//! (docs/M4_PLAN.md §4.2 package 12); M4-KB-CORE ships the format with no pack.

use crate::set::ShippedPack;

/// The shipped packs.
pub const SHIPPED: &[ShippedPack] = &[];
