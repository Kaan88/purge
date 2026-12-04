//! TK-n seams: the toolkit pieces Programs step 3 draws with whose pull requests are not merged
//! at the pin (`d94c7f2`), each with the API its pull request gives, made here from parts the pin
//! has. A later pin move replaces
//! each module's body by a re-export of the toolkit's item and deletes what is left; nothing
//! outside these files may depend on how they are made (AGENTS.md rule 1: the real fix is the
//! toolkit's, and Purge opens no pull request against it).
//!
//! | Seam | Toolkit | State at `d94c7f2` |
//! |---|---|---|
//! | [`tk10`] | `segments::Segment::with_count`, `draw_selector_animated_with` | PR #230 open |
//! | [`tk19`] | `controls::display::{AvatarLook, Radius, draw_avatar_with, initial}` | PR #233 open |
//!
//! TK-7 (`table::draw_header_check`, `a11y::set_sort`), TK-8 (`slider::draw_progress_with`),
//! TK-9 (`controls::display::StatusBadge`), TK-11 (`treemap`), TK-12 (`gfx::Hatch`,
//! `Painter::frame_dashed`) and TK-14 (`overlay::Sheet`, `draw_scrim`) are merged and used from
//! the toolkit directly.

pub mod tk10;
pub mod tk19;
