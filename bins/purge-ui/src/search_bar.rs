//! TK-23 seam: the search field in the title row (docs/TOOLKIT_REQUESTS.md TK-23,
//! docs/DESIGN_1_0.md "Search"). Replace this module with the toolkit's `search` when the pin has
//! it.
//!
//! Until then (plan step 2) the field is drawn as 1.0 draws it, centred in the title row, and it
//! opens the toolkit's command palette (`palette::Palette`, `app::PurgeApp::open_palette`) on a
//! click, Ctrl+K or Ctrl+F: typing, the grouped results with their actions and the footer come
//! with the toolkit's search in plan step 6. The palette's outcomes are read through
//! [`outcome`], in the shape of the toolkit's `Outcome`.
//!
//! The field is a registered control, so a press on it never drags the window (`app::press`
//! drags only where no control is): the drag exclusion TK-23 asks the host for.

use mdshared_ui::gfx::{Face, Rect, mix};
use mdshared_ui::palette::Outcome as PaletteOutcome;

use crate::ui::{Id, Role, Ui, id};

/// The field's automation id (the command field's, which the rig and the walk press).
pub const FIELD: Id = id("CommandField");

/// The field's placeholder (DESIGN_1_0 "Wording").
pub const PLACEHOLDER: &str = "Search programs, history, settings\u{2026}";

/// The field's measures: 28 high, fully round, between 220 and 460 wide.
const H: f32 = 28.0;
const MIN_W: f32 = 220.0;
const MAX_W: f32 = 460.0;

/// What the search reports, as the toolkit's `search::Outcome` will: a result's action to run,
/// the list closed, or nothing for the caller (but a redraw).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Outcome {
    /// Run `action` of result `result` (the palette: its one action, 0).
    Run {
        result: u32,
        action: u32,
    },
    Closed,
    /// It changed itself (its text, the current row): draw again. (The toolkit's
    /// `Outcome::Query(text)` stands here; the palette filters its entries itself.)
    Changed,
    None,
}

/// The palette's outcome as the search's.
pub fn outcome(o: PaletteOutcome) -> Outcome {
    match o {
        PaletteOutcome::Chosen(c) => Outcome::Run {
            result: c,
            action: 0,
        },
        PaletteOutcome::Closed => Outcome::Closed,
        PaletteOutcome::None | PaletteOutcome::Unused => Outcome::None,
        _ => Outcome::Changed,
    }
}

/// Where the field goes in a title row `w` wide: centred, as wide as the row's middle column
/// (`1fr minmax(220px, 460px) 1fr`), never over the brand (which ends at `after`) or the
/// caption buttons (which start at `before`). `None` when even 220 does not fit.
pub fn rect(w: f32, title_h: f32, after: f32, before: f32) -> Option<Rect> {
    // Each side column is as wide as the wider of the two sides' contents.
    let side = after.max(w - before);
    let fw = (w - 2.0 * side).min(MAX_W);
    if fw < MIN_W {
        return None;
    }
    let x = ((w - fw) / 2.0).round();
    Some(Rect::new(x, ((title_h - H) / 2.0).round(), fw.round(), H))
}

/// Draws the field at `r` and declares it. `open`: the search (the palette) is open: the edge
/// turns the accent with a ring of it, and the keycaps say Esc.
pub fn draw(ui: &mut Ui, r: Rect, open: bool) {
    let pal = ui.pal;
    // A Tab stop, first in the window as the mockup's input is: Enter or Space opens the
    // search, as Ctrl+K does.
    ui.reg(FIELD, r, Role::Button, PLACEHOLDER, true);
    let edge = if open { pal.accent } else { pal.line };
    if open {
        // The edge reads as 2 DIP of the accent: 1 of border and 1 of ring outside it.
        ui.p.rbox(crate::ui::grow(r, 1.0), H / 2.0 + 1.0, pal.accent);
    }
    crate::paint::frame(ui.p, r, H / 2.0, pal.field, edge);
    ui.p.icon(
        mdshared_ui::glyph::SEARCH,
        14.0,
        r.x + 19.0,
        r.cy(),
        pal.muted,
    );
    let keys: &[&str] = if open { &["Esc"] } else { &["Ctrl", "K"] };
    let caps_w = keycaps(ui, r, keys);
    ui.p.text(
        Face::Ui,
        13.0,
        r.x + 34.0,
        r.cy(),
        PLACEHOLDER,
        pal.muted,
        (r.w - 34.0 - caps_w - 14.0).max(0.0),
    );
    ui.ring(FIELD, r, H / 2.0);
}

/// The shortcut as small keycaps inside the field's right end (the mockup's `kbd`: 11 px text,
/// 18 high with its border, a `popup_line` edge, the dialog button's fill, `muted` text, 8 apart,
/// 6 from the end). Returns how wide they are together.
fn keycaps(ui: &mut Ui, field: Rect, keys: &[&str]) -> f32 {
    let h = 18.0;
    let end = field.right() - 6.0;
    let mut x = end;
    let y = (field.cy() - h / 2.0).round();
    for (i, key) in keys.iter().rev().enumerate() {
        if i > 0 {
            x -= 8.0;
        }
        x -= keycap_w(ui, key);
        keycap(ui, x, y, key);
    }
    end - x
}

/// A keycap's width (the mockup's `kbd`: 11 px words, padding 0 5).
pub(crate) fn keycap_w(ui: &mut Ui, key: &str) -> f32 {
    (ui.p.measure(Face::Ui, 11.0, key) + 12.0).max(18.0).round()
}

/// One keycap, 18 high, its left at `x` and top at `y` (the mockup's `kbd`: the `--pline` edge,
/// radius 4, the button fill and the muted ink). Returns its width.
pub(crate) fn keycap(ui: &mut Ui, x: f32, y: f32, key: &str) -> f32 {
    let pal = ui.pal;
    let size = 11.0;
    // The toolkit's dialog button fill (`overlay::draw_dialog_button`).
    let fill = mix(pal.popup, pal.text, 0.04);
    let tw = ui.p.measure(Face::Ui, size, key);
    let w = keycap_w(ui, key);
    let cap = Rect::new(x, y, w, 18.0);
    crate::paint::frame(ui.p, cap, 4.0, fill, pal.popup_line);
    // Capitals and letters: their middle sits about a pixel above the line box's.
    ui.p.text(
        Face::Ui,
        size,
        (cap.x + (w - tw) / 2.0).round(),
        cap.cy() - 0.5,
        key,
        pal.muted,
        tw + 2.0,
    );
    w
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_field_is_centred_between_220_and_460() {
        // 1360 wide: the brand ends near 90, the captions start at 1360 - 150.
        let r = rect(1360.0, 48.0, 90.0, 1210.0).unwrap();
        assert_eq!((r.w, r.h, r.y), (460.0, 28.0, 10.0));
        assert_eq!(r.x + r.w / 2.0, 680.0, "centred");
        // At the smallest window, 1080: still 460.
        assert_eq!(rect(1080.0, 48.0, 90.0, 930.0).unwrap().w, 460.0);
        // Narrower: the middle column shrinks to 220, then the field goes.
        let r = rect(560.0, 48.0, 90.0, 410.0).unwrap();
        assert_eq!(r.w, 260.0);
        assert!(rect(500.0, 48.0, 90.0, 350.0).is_none());
    }

    #[test]
    fn the_palettes_outcomes_read_as_the_searchs() {
        assert_eq!(
            outcome(PaletteOutcome::Chosen(7)),
            Outcome::Run {
                result: 7,
                action: 0
            }
        );
        assert_eq!(outcome(PaletteOutcome::Closed), Outcome::Closed);
        assert_eq!(outcome(PaletteOutcome::None), Outcome::None);
    }
}
