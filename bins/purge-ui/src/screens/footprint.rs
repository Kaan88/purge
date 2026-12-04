//! The Programs page's Footprint view (mockup rev 4, mockup 09; docs/DESIGN_1_0.md, "Programs and
//! scan intake"): the visible programs as a treemap of their measured bytes (the toolkit's
//! `treemap`, TK-11, with mockup 09's balanced split), the share their expected leftovers would keep
//! hatched at each tile's foot, the "N smaller programs" tile last, and the legend with the programs
//! whose size is not measured listed apart. A tile inspects its program; it never ticks.

use mdshared_ui::focus::draw_ring;
use mdshared_ui::gfx::{Face, Hatch, Rect, mix};
use mdshared_ui::treemap::{self, Layout, Options, REST_KEY, Tile, TileLook};

use crate::model::Model;
use crate::ui::{Id, Key, Role, Ui, grow, id, tile_colour};
use crate::view::View;

/// The legend row under the map.
const LEGEND_H: f32 = 30.0;
/// The mockup's tile: a 1.5 DIP border of the card colour, so tiles are 3 apart and 1.5 from the
/// map's edge; corners of 5; no label under 9 % of the map either way (`w<9||h<9`).
const BORDER: f32 = 1.5;
const RADIUS: f32 = 5.0;
const LABEL_SHARE: f32 = 0.09;

/// The tile ids: `Id(TILE, k)` for the program `k` of the Footprint's tiles; the smaller
/// programs' tile is [`REST`].
pub const TILE: &str = "Tile";
pub const REST: Id = Id("TileRest", 0);
pub const UNKNOWN: Id = Id("UnknownSizes", 0);

/// The control id of a laid-out tile.
pub fn tile_id(t: &Tile) -> Id {
    match t.key {
        Some(k) => Id(TILE, k as u32),
        None => REST,
    }
}

/// The index among `tiles` of the tile `id` names.
pub fn tile_index(tiles: &[Tile], id: Id) -> Option<usize> {
    if id == REST {
        treemap::position(tiles, Some(REST_KEY))
    } else if id.0 == TILE {
        treemap::position(tiles, Some(id.1 as usize))
    } else {
        None
    }
}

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
    // The tiles in the model's order (largest first), then the smaller programs' members: the
    // toolkit forms the Rest tile from exactly those (`Footprint::group_below`) and puts it last.
    let n = f.tiles.len();
    let mut items: Vec<(usize, f64)> = f
        .tiles
        .iter()
        .enumerate()
        .map(|(k, t)| (k, t.bytes as f64))
        .collect();
    if let Some(rest) = &f.rest {
        items.extend(
            rest.each
                .iter()
                .enumerate()
                .map(|(j, b)| (n + j, *b as f64)),
        );
    }
    let opts = Options::new()
        .layout(Layout::Balanced { flip: 1.7 })
        .gap(2.0 * BORDER)
        .group_below(f.group_below)
        .snap(1.0 / ui.p.scale);
    v.tiles = treemap::layout(area.inset(BORDER), &items, &opts);
    v.tiles_labelled.clear();
    let mut tips = Vec::new();
    if v.tiles.is_empty() {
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
    let tiles = std::mem::take(&mut v.tiles);
    for tile in &tiles {
        let tid = tile_id(tile);
        let (fill, hatch, label, value, said, tip, on) = match tile.key {
            Some(k) if k < n => {
                let t = &f.tiles[k];
                let on = current.as_ref() == Some(&t.id);
                (
                    mix(card_fill, tile_colour(&t.publisher), 0.78),
                    t.hatch,
                    t.name.as_str(),
                    t.size.as_str(),
                    t.accessible.clone(),
                    t.tooltip.clone(),
                    on,
                )
            }
            Some(_) => {
                // Not one of the model's tiles (the two disagree on the smaller programs, which
                // `grouping` rules out): drawn as nothing, as a tile with no room.
                v.tiles_labelled.push(false);
                continue;
            }
            None => {
                let Some(rest) = &f.rest else {
                    v.tiles_labelled.push(false);
                    continue;
                };
                let said = format!("{}, {}", rest.label, rest.size);
                (
                    mix(card_fill, pal.muted, 0.55),
                    0.0,
                    rest.label.as_str(),
                    rest.size.as_str(),
                    said.clone(),
                    said,
                    false,
                )
            }
        };
        if !tile.has_room() {
            v.tiles_labelled.push(false);
            continue;
        }
        if tile.is_rest() {
            ui.reg(REST, tile.rect, Role::Button, &said, true);
        } else {
            ui.reg(tid, tile.rect, Role::Item(on), &said, true);
            ui.key(tid, Key::Program(f.tiles[tile.key.unwrap_or(0)].id.clone()));
        }
        let look = TileLook::new(fill)
            .hatch(hatch)
            .label(label)
            .value(value)
            .high_contrast(ui.hc)
            .radius(RADIUS)
            .min_label_share(LABEL_SHARE);
        let labelled = treemap::draw_tile(ui.p, &pal, tile, &look);
        v.tiles_labelled.push(labelled);
        // A tile too small for its words says them on keyboard focus too, as an icon-only
        // control does; the smaller programs' tile says itself only then.
        if !tile.is_rest() || !labelled {
            tips.push(super::Tip {
                id: tid,
                at: tile.rect,
                text: tip,
                on_focus: !labelled,
            });
        }
        if on {
            // The mockup's `outline: 2px solid var(--acc); outline-offset: -2px`: the outer 2 DIP
            // of the leaf's box, over its 1.5 DIP card edge (the toolkit's selected ring is in
            // the label's ink, inside the tile).
            ui.p.frame_dashed(grow(tile.rect, BORDER), RADIUS, 2.0, 1.0, 0.0, pal.accent);
        }
        if ui.ringed(tid) {
            draw_ring(ui.p, &pal, tile.rect, RADIUS);
        }
    }
    v.tiles = tiles;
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

#[cfg(test)]
mod tests {
    use super::*;
    use mdshared_ui::cover::contrast;
    use mdshared_ui::gfx::Rgb;
    use mdshared_ui::theme::{DARK, LIGHT};

    #[test]
    fn the_toolkit_groups_exactly_the_models_smaller_programs() {
        use purge_ui_model::programs::footprint::{MAX_TILES, grouping};
        // Seeded sizes of many shapes: a few large and many tiny, more than MAX_TILES of falling
        // sizes, runs of equal sizes across the cap, one size alone, sizes near the share.
        let mut seed = 0x2545_f491_u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut cases: Vec<Vec<i64>> = vec![
            vec![5_000_000],
            vec![1_000_000_000, 1_000_000_000, 1000, 999],
            (0..45).map(|k| 1_000_000 - k * 1000).collect(),
            (0..60).map(|_| 7_777).collect(),
            (0..80)
                .map(|k| if k < 38 { 9_000_000 } else { 4_000_000 })
                .collect(),
        ];
        for _ in 0..300 {
            let n = 1 + (next() % 160) as usize;
            let mut v: Vec<i64> = (0..n)
                .map(|_| match next() % 4 {
                    0 => 1 + (next() % 1_000) as i64,
                    1 => 1 + (next() % 50_000_000) as i64,
                    2 => 4_000_000,
                    _ => 1 + (next() % 9_000_000_000) as i64,
                })
                .collect();
            v.sort_by_key(|b| std::cmp::Reverse(*b));
            cases.push(v);
        }
        let area = Rect::new(10.0, 20.0, 900.0, 600.0);
        for sizes in cases {
            let (small, share) = grouping(&sizes);
            let items: Vec<(usize, f64)> = sizes
                .iter()
                .enumerate()
                .map(|(k, b)| (k, *b as f64))
                .collect();
            let opts = Options::new()
                .layout(Layout::Balanced { flip: 1.7 })
                .gap(3.0)
                .group_below(share)
                .snap(1.0 / 1.5);
            let tiles = treemap::layout(area, &items, &opts);
            let members: Vec<usize> = tiles
                .iter()
                .find(|t| t.is_rest())
                .map(|t| t.members.clone())
                .unwrap_or_default();
            let want: Vec<usize> = (0..sizes.len()).filter(|k| small[*k]).collect();
            assert_eq!(members, want, "{sizes:?}");
            // The other tiles keep the model's order, the Rest tile last.
            let keys: Vec<usize> = tiles.iter().filter_map(|t| t.key).collect();
            let order: Vec<usize> = (0..sizes.len()).filter(|k| !small[*k]).collect();
            assert_eq!(keys, order);
            // More than MAX_TILES tiles only for a run of equal sizes across the cap.
            if keys.len() > MAX_TILES {
                assert!(
                    sizes[MAX_TILES - 1..keys.len()]
                        .windows(2)
                        .all(|w| w[0] == w[1]),
                    "{sizes:?}"
                );
            }
        }
    }

    #[test]
    fn every_tile_label_reaches_four_and_a_half_to_one() {
        // The Light card (#ECEBF1) and a dark one, each mixed 78 % with every tile colour: the
        // toolkit's ink (white first, then the palette's text, page or black) reads on the fill.
        for (pal, card) in [(LIGHT, [0xEC, 0xEB, 0xF1]), (DARK, [0x2B, 0x2A, 0x30])] {
            for c in crate::ui::TILES {
                let tone = [(c >> 16) as u8, (c >> 8) as u8, c as u8];
                let fill: Rgb = mix(card, tone, 0.78);
                let ink = treemap::ink_on(&pal, &[fill]);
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
