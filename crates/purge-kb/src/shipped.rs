//! The packs compiled into this build: one [`ShippedPack`] per file of `kb/packs`, in file-name order.
//!
//! Adding a pack is adding its file under `kb/packs` and a line here; `tests/shipped.rs` fails when the
//! two disagree, and when any listed pack fails the lint. The first packs are M4-KB-MATCH's
//! (docs/M4_PLAN.md §4.2 package 12); `kb/packs/README.md` names the source of every rule.

use crate::set::ShippedPack;

/// One entry of [`SHIPPED`]: the file name and its text, compiled in.
macro_rules! pack {
    ($file:literal) => {
        ShippedPack {
            file: $file,
            json: include_str!(concat!("../../../kb/packs/", $file)),
        }
    };
}

/// The shipped packs.
pub const SHIPPED: &[ShippedPack] = &[
    pack!("git.json"),
    pack!("mozilla-firefox.json"),
    pack!("notepad-plus-plus.json"),
    pack!("vscode-insiders.json"),
    pack!("vscode.json"),
];
