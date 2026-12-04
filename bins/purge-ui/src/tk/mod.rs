//! TK-n seams: the toolkit pieces Programs step 3 draws with whose pull requests are not merged
//! at the pin (`dc4e428`), each with the API its pull request (or, for TK-11, its request and
//! TOOLKIT_ANSWERS' "Final") gives, made here from parts the pin has. A later pin move replaces
//! each module's body by a re-export of the toolkit's item and deletes what is left; nothing
//! outside these files may depend on how they are made (AGENTS.md rule 1: the real fix is the
//! toolkit's, and Purge opens no pull request against it).
//!
//! | Seam | Toolkit | State at `dc4e428` |
//! |---|---|---|
//! | [`tk7`] | `check::draw_tick_state`, `checkbox::State::toggled`, `a11y::set_sort` | PR #225 open |
//! | [`tk9`] | `controls::display::StatusBadge`, `draw_status_badge` | PR #228 open |
//! | [`tk10`] | `segments::Segment::with_count`, `draw_selector_animated_with` | PR #230 open |
//! | [`tk11`] | `treemap::Layout::Balanced { flip }`, the Rest tile | no PR yet |
//! | [`tk14`] | `overlay::sheet::{draw_scrim, scrim_alpha, sheet_card}` | PR #232 open |
//! | [`tk19`] | `controls::display::{AvatarLook, Radius, draw_avatar_with, initial}` | PR #233 open |
//!
//! TK-8 (`slider::draw_progress_with`) and TK-12 (`gfx::Hatch`, `Painter::frame_dashed`) are
//! merged and used from the toolkit directly.

pub mod tk10;
pub mod tk11;
pub mod tk14;
pub mod tk19;
pub mod tk7;
pub mod tk9;
