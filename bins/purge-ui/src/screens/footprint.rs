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

pub fn draw(ui: &mut Ui, m: &Model, v: &mut View, card: Rect) {
    let pal = ui.pal;
    let pr = &m.programs;
    ui.card(card);
    let f = pr.page.footprint();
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
        let fill = mix(card_fill, tile_colour(&t.publisher), 0.78);
        let label = tk11::labelled(cell, area).then_some((t.name.as_str(), t.size.as_str()));
        tile(ui, cell, fill, t.hatch, label, on, ui.ringed(tid));
    }
    if let (Some(rest), Some(Some(cell))) = (&f.rest, cells.get(f.tiles.len())) {
        v.tiles.push(*cell);
        let said = format!("{}, {}", rest.label, rest.size);
        ui.reg(REST, *cell, Role::Button, &said, true);
        let fill = mix(card_fill, pal.muted, 0.55);
        let label =
            tk11::labelled(*cell, area).then_some((rest.label.as_str(), rest.size.as_str()));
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
        // White with the toolkit's 4.5 : 1 rule winning where white fails on the fill.
        let white = [255, 255, 255];
        let ink = if ui.hc {
            pal.text
        } else if contrast(white, fill) >= 4.5 {
            white
        } else {
            [0x1B, 0x1B, 0x1B]
        };
        let w = r.w - 18.0;
        if w > 24.0 && r.h >= 7.0 + 32.0 {
            let n = ui.p.elide(Face::Semibold, 12.0, name, w);
            ui.p.text(Face::Semibold, 12.0, r.x + 9.0, r.y + 7.0 + 8.0, &n, ink, w);
            ui.p.text(Face::Ui, 12.0, r.x + 9.0, r.y + 7.0 + 24.0, size, ink, w);
        }
    }
    if on {
        ui.p.frame_dashed(cell.inset(2.0), 5.0, 2.0, 1.0, 0.0, pal.accent);
    }
    if ringed {
        draw_ring(ui.p, &pal, r, 5.0);
    }
}
