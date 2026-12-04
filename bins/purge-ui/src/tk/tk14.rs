//! TK-14 seam (toolkit PR #232, "overlay scrim and Sheet"): the scrim a sheet lays over the page
//! body (the page colour at 0.80 in a light palette, 0.85 in a dark one, times its presence) and
//! the sheet's card centred in the scrimmed area. The card is `flyout::draw_card` (no footer
//! band; TOOLKIT_ANSWERS TK-14 Final); the focus scope, Tab cycling and Escape are Purge's modal
//! rules (`app::sync_scope`), as the PR's `Sheet` would keep them.

use mdshared_ui::gfx::{Painter, Rect};
use mdshared_ui::overlay::dialog_card;
use mdshared_ui::theme::Palette;

/// The page colour over a light palette.
pub const SCRIM_LIGHT: f32 = 0.80;
/// The page colour over a dark palette.
pub const SCRIM_DARK: f32 = 0.85;

/// How strongly the scrim dims once it is there.
pub fn scrim_alpha(pal: &Palette) -> f32 {
    if pal.dark { SCRIM_DARK } else { SCRIM_LIGHT }
}

/// The scrim of a sheet that is `t` present over `area`.
pub fn draw_scrim(p: &mut Painter, pal: &Palette, area: Rect, radius: f32, t: f32) {
    let t = if t.is_nan() || t >= 1.0 { 1.0 } else { t };
    if t > 0.0 && area.w > 0.0 && area.h > 0.0 {
        p.rbox_a(area, radius.max(0.0), pal.page, scrim_alpha(pal) * t);
    }
}

/// A `cw` by `ch` card in the middle of `area`, shrunk to fit.
pub fn sheet_card(area: Rect, cw: f32, ch: f32) -> Rect {
    let c = dialog_card(cw, ch, area.w, area.h);
    Rect::new(c.x + area.x, c.y + area.y, c.w, c.h)
}
