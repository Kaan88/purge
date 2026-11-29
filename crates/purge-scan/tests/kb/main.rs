//! M4-KB-MATCH: X-KB, the knowledge-pack matcher (docs/M4_PLAN.md §4.2 package 12, invariants I2, I5,
//! I6 and I8), over fixtures. Every source is a fixture; the shared data is read over it as the
//! pipeline reads it, the catalog runs as the pipeline runs it, and the real policy bands what comes
//! out.
//!
//! - `rules`: a pack applies only when its `match` holds; no pack rule is Safe or ticked in any mode;
//!   `user_data` marks and `protect` blocks the rows of any scanner; a pack adds rows, it never
//!   changes another scanner's;
//! - `firefox`: the shipped Mozilla pack on a Firefox machine (only this install's update folder,
//!   `profiles.ini` and `installs.ini` unticked user data, never Blocked);
//! - `vscode`: the VS Code and VS Code Insiders packs never touch each other's folders;
//! - `common`: the common test list of a scanner (§5.2);
//! - `shipped`: every shipped pack passes the lint and names only places X-KB declares.

mod common;
mod firefox;
mod rules;
mod shipped;
mod vscode;
mod world;
