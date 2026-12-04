//! The Programs page's Footprint view (mockup rev 4, mockup 09; docs/DESIGN_1_0.md, "Programs and
//! scan intake"): the visible programs as a treemap of their measured bytes (TK-11's balanced
//! split, `tk::tk11`), the share their expected leftovers would keep hatched at each tile's foot
//! (TK-12), the "N smaller programs" tile last, and the legend with the programs whose size is
//! not measured listed apart. A tile inspects its program; it never ticks.

use mdshared_ui::cover::contrast;
use mdshared_ui::focus::draw_ring;
use mdshared_ui::gfx::{Face, Hatch, Rect, Rgb, mix};

use crate::model::Model;
use crate::tk::tk11;
use crate::ui::{Id, Key, Role, Ui, id, tile_colour};
use crate::view::View;

/// The legend row under the map.
const LEGEND_H: f32 = 30.0;

/// The tile ids: `Id(TILE, k)` in size order; the smaller programs' tile is [`REST`].
pub const TILE: &str = "Tile";
pub const REST: Id = Id("TileRest", 0);
pub const UNKNOWN: Id = Id("UnknownSizes", 0);

/// Draws the view; returns each tile's hover label (the mockup's `title`, "<name> · <size>").
pub fn draw(ui: &mut Ui, m: &Model, v: &mut View, card: Rect) -> Vec<super::Tip> {
    let pal = ui.pal;
    let pr = &m.programs;
    ui.card(card);
    let f = pr.footprint();
    let area = Rect::new(
        card.x + 8.0,
        card.y + 8.0,
        card.w - 16.0,
        (card.h - 16.0 - LEGEND_H).max(0.0),
    );
    ui.reg(id("Footprint"), area, Role::Text, "Disk footprint", false);
    let mut weights: Vec<f64> = f.tiles.iter().map(|t| t.bytes as f64).collect();
    if let Some(rest) = &f.rest {
        weights.push(rest.bytes as f64);
    }
    let cells = tk11::layout(
        &weights,
        area,
        tk11::Layout::Balanced { flip: 1.7 },
        ui.p.scale,
    );
    v.tiles.clear();
    let mut tips = Vec::new();
    if cells.iter().all(Option::is_none) {
        let t = if pr.loaded {
            "No measured sizes yet. The list shows every program meanwhile."
        } else {
            "Reading the installed programs\u{2026}"
        };
        let tw = ui.p.measure(Face::Ui, 13.0, t).min(area.w - 24.0);
        ui.text(
            id("FootprintEmpty"),
            Face::Ui,
            13.0,
            area.cx() - tw / 2.0,
            area.y + (area.h / 2.0).min(120.0),
            t,
            pal.muted,
            area.w - 24.0,
        );
    }
    let old = ui.clip(area);
    let card_fill = ui.card_fill();
    let current = pr.current().map(|i| pr.all[i].id.clone());
    for (k, t) in f.tiles.iter().enumerate() {
        let Some(cell) = cells.get(k).copied().flatten() else {
            continue;
        };
        v.tiles.push(cell);
        let tid = Id(TILE, k as u32);
        let on = current.as_ref() == Some(&t.id);
        ui.reg(tid, cell, Role::Item(on), &t.accessible, true);
        ui.key(tid, Key::Program(t.id.clone()));
        let labelled = tk11::labelled(cell, area);
        // A tile too small for its words says them on keyboard focus too, as an icon-only
        // control does.
        tips.push(super::Tip {
            id: tid,
            at: cell,
            text: t.tooltip.clone(),
            on_focus: !labelled,
        });
        let fill = mix(card_fill, tile_colour(&t.publisher), 0.78);
        let label = labelled.then_some((t.name.as_str(), t.size.as_str()));
        tile(ui, cell, fill, t.hatch, label, on, ui.ringed(tid));
    }
    if let (Some(rest), Some(Some(cell))) = (&f.rest, cells.get(f.tiles.len())) {
        v.tiles.push(*cell);
        let said = format!("{}, {}", rest.label, rest.size);
        ui.reg(REST, *cell, Role::Button, &said, true);
        let labelled = tk11::labelled(*cell, area);
        if !labelled {
            tips.push(super::Tip {
                id: REST,
                at: *cell,
                text: said,
                on_focus: true,
            });
        }
        let fill = mix(card_fill, pal.muted, 0.55);
        let label = labelled.then_some((rest.label.as_str(), rest.size.as_str()));
        tile(ui, *cell, fill, 0.0, label, false, ui.ringed(REST));
    }
    ui.p.restore(old);

    // The legend: the key and its words; the unknown sizes at the right, a link to their list.
    let ly = card.bottom() - 10.0 - 10.0;
    let key = Rect::new(card.x + 12.0, ly - 5.0, 22.0, 10.0);
    let muted = pal.muted;
    ui.p.frame(key, 2.0, ui.card_fill(), muted);
    ui.p.hatch(
        key.inset(1.0),
        1.0,
        Hatch::new(muted).stroke(2.0).pitch(6.0).rising(true),
    );
    let legend = purge_ui_model::programs::footprint::LEGEND;
    ui.text(
        id("FootprintLegend"),
        Face::Ui,
        12.0,
        key.right() + 6.0,
        ly,
        legend,
        muted,
        card.w - 60.0,
    );
    if let Some(u) = f.unknown_text() {
        let tw = ui.p.measure(Face::Ui, 12.0, &u);
        ui.link(UNKNOWN, card.right() - 12.0 - tw - 4.0, ly - 10.0, &u);
    }
    tips
}

const WHITE: Rgb = [255, 255, 255];

/// A tile label's ink (TOOLKIT_ANSWERS TK-11 Final): the mockup's white where it reaches 4.5 : 1
/// on the fill; otherwise the dark ink, or black where even that falls short (the Light card's
/// 78 % mix of #C4314B gives #1B1B1B only 4.3 : 1). Whichever of the three is best when none
/// reaches it.
pub(crate) fn label_ink(fill: Rgb) -> Rgb {
    let inks = [WHITE, [0x1B, 0x1B, 0x1B], [0, 0, 0]];
    inks.iter()
        .copied()
        .find(|&i| contrast(i, fill) >= 4.5)
        .unwrap_or_else(|| {
            if contrast(WHITE, fill) >= contrast([0, 0, 0], fill) {
                WHITE
            } else {
                [0, 0, 0]
            }
        })
}

/// One tile: its fill inside a 1.5 DIP edge of the card colour, the hatched band at its foot,
/// its name and size where they fit, and the inspected tile's 2 DIP accent outline.
fn tile(
    ui: &mut Ui,
    cell: Rect,
    fill: Rgb,
    hatch: f32,
    label: Option<(&str, &str)>,
    on: bool,
    ringed: bool,
) {
    let pal = ui.pal;
    let r = cell.inset(1.5);
    if r.w <= 0.0 || r.h <= 0.0 {
        return;
    }
    if ui.hc {
        ui.p.frame(r, 5.0, pal.page, pal.text);
    } else {
        ui.p.rbox(r, 5.0, fill);
    }
    if hatch > 0.0 {
        // The band: black at 13 %, a white line at its top at 53 %, white stripes at 27 %
        // (`repeating-linear-gradient(135deg, #fff4 0 1.5px, transparent 1.5px 7px)`).
        let h = (r.h * hatch.min(1.0)).max(2.0);
        let band = Rect::new(r.x, r.bottom() - h, r.w, h);
        let old = ui.p.clip(band);
        let ink = if ui.hc { pal.text } else { [255, 255, 255] };
        if !ui.hc {
            ui.p.rbox_a(r, 5.0, [0, 0, 0], 0.133);
        }
        ui.p.hatch(
            r,
            5.0,
            Hatch::new(ink)
                .alpha(0.267)
                .stroke(1.5)
                .pitch(7.0)
                .rising(true),
        );
        ui.p.restore(old);
        let px = ui.p.px();
        ui.p.rbox_a(Rect::new(band.x, band.y, band.w, px), 0.0, ink, 0.53);
    }
    if let Some((name, size)) = label {
        let ink = if ui.hc { pal.text } else { label_ink(fill) };
        let w = r.w - 18.0;
        if w > 24.0 && r.h >= 7.0 + 32.0 {
            let n = ui.p.elide(Face::Semibold, 12.0, name, w);
            let lines = [
                (Face::Semibold, r.y + 7.0 + 8.0, n.as_str()),
                (Face::Ui, r.y + 7.0 + 24.0, size),
            ];
            if ink == WHITE && !ui.hc {
                // The mockup's `text-shadow: 0 1px 2px #0009`, decoration only: the same words
                // 1 DIP lower in black, faded to 60 % as one layer.
                let under = ui.p.snapshot(r);
                for (face, cy, t) in lines {
                    ui.p.text(face, 12.0, r.x + 9.0, cy + 1.0, t, [0, 0, 0], w);
                }
                ui.p.fade(&under, 0.6);
            }
            for (face, cy, t) in lines {
                ui.p.text(face, 12.0, r.x + 9.0, cy, t, ink, w);
            }
        }
    }
    if on {
        // The mockup's `outline: 2px solid var(--acc); outline-offset: -2px`: the outer 2 DIP of
        // the leaf's box, over its 1.5 DIP card edge.
        ui.p.frame_dashed(cell, 5.0, 2.0, 1.0, 0.0, pal.accent);
    }
    if ringed {
        draw_ring(ui.p, &pal, r, 5.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_tile_label_reaches_four_and_a_half_to_one() {
        // The Light card (#ECEBF1) and a dark one, each mixed 78 % with every tile colour.
        for card in [[0xEC, 0xEB, 0xF1], [0x2B, 0x2A, 0x30]] {
            for c in crate::ui::TILES {
                let tone = [(c >> 16) as u8, (c >> 8) as u8, c as u8];
                let fill = mix(card, tone, 0.78);
                let ink = label_ink(fill);
                assert!(
                    contrast(ink, fill) >= 4.5,
                    "{c:06X} on {card:?}: {:?} gives {}",
                    ink,
                    contrast(ink, fill)
                );
            }
        }
    }
}
