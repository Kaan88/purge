//! M4-SCAN-FS: the scanners FS-PREFETCH, FS-TEMP, FS-DOTFILES, FS-DANGLINGLINKS and FS-INSTALLERICONS
//! (docs/M4_PLAN.md package 9), run through the sealing driver over fixtures, with the real policy
//! banding what they return. Each file holds one scanner's tests; `common.rs` holds the common list of
//! M4_PLAN §5.2 over all five. Item (8) of that list (Rule T for a scanner reading a user hive) does not
//! apply: none of the five reads a user hive for evidence (FS-PREFETCH's unique-name rule reads the
//! user's `App Paths` only to refuse a name).

mod common;
mod dotfiles;
mod icons;
mod links;
mod prefetch;
mod temp;
mod world;
