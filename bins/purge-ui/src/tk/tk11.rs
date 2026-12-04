//! TK-11 seam (TOOLKIT_REQUESTS TK-11; TOOLKIT_ANSWERS TK-11 "Final, after check": no pull
//! request yet): the treemap's `Layout::Balanced { flip }`, mockup 09's balanced binary split.
//! The items come in the order they are laid out (the caller sorts them largest first and puts the
//! Rest tile, "N smaller programs", last without re-sorting); each split grows the first part
//! while that brings it nearer half the weight (strict `<`); the part goes left of the rest when
//! `w * flip >= h` in coordinates normalised to the area (so the first split is always side by
//! side, as in the mockup), otherwise above it. Edges are snapped to device pixels. The tiles'
//! look (gap, inset, radius, fill, label rule, hatch) is the caller's (`screens::footprint`).

use mdshared_ui::gfx::Rect;

/// How the treemap splits.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Layout {
    /// Mockup 09's balanced binary split, flipping to a stack when the normalised width times
    /// `flip` falls under the height.
    Balanced { flip: f32 },
}

/// The tiles of `weights` in `area`, in the same order: `None` for a weight that is zero,
/// negative or not finite. Each rectangle is the tile's whole cell; the caller insets it.
pub fn layout(weights: &[f64], area: Rect, layout: Layout, scale: f32) -> Vec<Option<Rect>> {
    let Layout::Balanced { flip } = layout;
    let mut out = vec![None; weights.len()];
    let items: Vec<(usize, f64)> = weights
        .iter()
        .copied()
        .enumerate()
        .filter(|(_, w)| w.is_finite() && *w > 0.0)
        .collect();
    if items.is_empty() || !(area.w > 0.0 && area.h > 0.0) {
        return out;
    }
    // In percent of the area, as the mockup lays out; then to the area.
    let mut unit = Vec::with_capacity(items.len());
    divide(&items, (0.0, 0.0, 100.0, 100.0), f64::from(flip), &mut unit);
    let snap = |v: f64| {
        let s = f64::from(scale.max(0.01));
        (v * s).round() / s
    };
    for (i, (x, y, w, h)) in unit {
        let x0 = snap(f64::from(area.x) + x / 100.0 * f64::from(area.w));
        let y0 = snap(f64::from(area.y) + y / 100.0 * f64::from(area.h));
        let x1 = snap(f64::from(area.x) + (x + w) / 100.0 * f64::from(area.w));
        let y1 = snap(f64::from(area.y) + (y + h) / 100.0 * f64::from(area.h));
        out[i] = Some(Rect::new(
            x0 as f32,
            y0 as f32,
            (x1 - x0).max(0.0) as f32,
            (y1 - y0).max(0.0) as f32,
        ));
    }
    out
}

/// A cell in percent of the area: x, y, w, h.
type Cell = (f64, f64, f64, f64);

/// The cells of `items` in percent, (index, cell).
fn divide(items: &[(usize, f64)], r: Cell, flip: f64, out: &mut Vec<(usize, Cell)>) {
    let (x, y, w, h) = r;
    match items {
        [] => {}
        [one] => out.push((one.0, r)),
        _ => {
            let sum: f64 = items.iter().map(|i| i.1).sum();
            let half = sum / 2.0;
            let mut k = 1;
            let mut part = items[0].1;
            while k < items.len() - 1 && (part + items[k].1 - half).abs() < (part - half).abs() {
                part += items[k].1;
                k += 1;
            }
            let f = part / sum;
            if w * flip >= h {
                divide(&items[..k], (x, y, w * f, h), flip, out);
                divide(&items[k..], (x + w * f, y, w * (1.0 - f), h), flip, out);
            } else {
                divide(&items[..k], (x, y, w, h * f), flip, out);
                divide(&items[k..], (x, y + h * f, w, h * (1.0 - f)), flip, out);
            }
        }
    }
}

/// Whether a tile shows its label: at least 9 % of the area each way (the mockup's `w<9||h<9`
/// in percent), and the caller's real-font fit check.
pub fn labelled(tile: Rect, area: Rect) -> bool {
    area.w > 0.0 && area.h > 0.0 && tile.w / area.w * 100.0 >= 9.0 && tile.h / area.h * 100.0 >= 9.0
}

/// The tile nearest `from` in the direction of an arrow (dx, dy of -1, 0 or 1): the next one
/// whose middle lies that way, nearest first, the cross-axis distance weighing double.
pub fn nav(tiles: &[Rect], from: usize, dx: i32, dy: i32) -> Option<usize> {
    let a = tiles.get(from)?;
    let (ax, ay) = (a.cx(), a.cy());
    tiles
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != from)
        .filter_map(|(i, t)| {
            let (ex, ey) = (t.cx() - ax, t.cy() - ay);
            let along = ex * dx as f32 + ey * dy as f32;
            if along <= 0.5 {
                return None;
            }
            let across = (ex * dy as f32).abs() + (ey * dx as f32).abs();
            Some((i, along + 2.0 * across))
        })
        .min_by(|a, b| a.1.total_cmp(&b.1))
        .map(|(i, _)| i)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn area(r: &Rect) -> f32 {
        r.w * r.h
    }

    #[test]
    fn areas_are_proportional_and_the_first_split_is_side_by_side() {
        let weights = [50.0, 25.0, 15.0, 10.0];
        let a = Rect::new(0.0, 0.0, 400.0, 600.0);
        let r: Vec<Rect> = layout(&weights, a, Layout::Balanced { flip: 1.7 }, 1.0)
            .into_iter()
            .map(|r| r.expect("a tile"))
            .collect();
        let total: f32 = r.iter().map(area).sum();
        assert!(
            (total - a.w * a.h).abs() < 1.0 * (a.w + a.h),
            "tiles cover the area"
        );
        for (w, t) in weights.iter().zip(&r) {
            let want = *w as f32 / 100.0 * a.w * a.h;
            assert!((area(t) - want).abs() <= a.w.max(a.h), "{t:?} for {w}");
        }
        // The largest is the left half, in a tall area too (the flip test is normalised).
        assert_eq!((r[0].x, r[0].y, r[0].w, r[0].h), (0.0, 0.0, 200.0, 600.0));
        for i in 0..r.len() {
            for j in i + 1..r.len() {
                let (p, q) = (r[i], r[j]);
                let overlap =
                    p.x < q.right() && q.x < p.right() && p.y < q.bottom() && q.y < p.bottom();
                assert!(!overlap, "{p:?} {q:?}");
            }
        }
    }

    #[test]
    fn bad_weights_get_no_tile_and_one_item_fills_the_area() {
        let a = Rect::new(10.0, 10.0, 100.0, 50.0);
        let r = layout(
            &[0.0, f64::NAN, 3.0, -1.0],
            a,
            Layout::Balanced { flip: 1.7 },
            1.0,
        );
        assert_eq!(r[0], None);
        assert_eq!(r[1], None);
        assert_eq!(r[2], Some(a));
        assert_eq!(r[3], None);
    }

    #[test]
    fn the_greedy_split_is_strict() {
        // 2, 1, 1: part 2 is exactly half; adding 1 is no nearer, so the split is 2 | 1 1.
        let a = Rect::new(0.0, 0.0, 100.0, 100.0);
        let r = layout(&[2.0, 1.0, 1.0], a, Layout::Balanced { flip: 1.7 }, 1.0);
        assert_eq!(r[0].map(|t| t.w), Some(50.0));
    }

    #[test]
    fn arrows_go_to_the_nearest_tile_that_way() {
        let t = [
            Rect::new(0.0, 0.0, 50.0, 100.0),
            Rect::new(50.0, 0.0, 50.0, 50.0),
            Rect::new(50.0, 50.0, 50.0, 50.0),
        ];
        assert_eq!(nav(&t, 0, 1, 0), Some(1));
        assert_eq!(nav(&t, 1, 0, 1), Some(2));
        assert_eq!(nav(&t, 2, -1, 0), Some(0));
        assert_eq!(nav(&t, 0, -1, 0), None);
        assert!(labelled(t[0], Rect::new(0.0, 0.0, 100.0, 100.0)));
        assert!(!labelled(
            Rect::new(0.0, 0.0, 8.0, 50.0),
            Rect::new(0.0, 0.0, 100.0, 100.0)
        ));
    }
}
