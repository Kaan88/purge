//! TK-21 seam (toolkit PR #244, `controls::stackbar`, not merged at the pin `26d957a`): a stacked
//! bar whose parts are in proportion to their weights, over a track, and its wrapping legend.
//! The API is the pull request's (`Part::new(weight, fill, label, value).hatched()`,
//! `StackLook::default().track(..).whole(..).high_contrast(..)`, `draw_with`, `legend`,
//! `draw_legend`, `describe`); the drawing is made from what the pin has (`layout::Flex`,
//! `Painter::hatch`, `tokens::hatch_ink`). A later pin move replaces this file's body by a
//! re-export of `mdshared_ui::controls::stackbar` (TOOLKIT_REQUESTS "Follow-ups at `26d957a`").
//!
//! Look (TOOLKIT_ANSWERS TK-21 Final; mockup rev 4 `.bar`): 8 DIP high, round outer ends and
//! square inner edges, a 2 DIP gap showing the track, a 3 DIP least part, a hatched part as
//! stripes at 135 degrees over the track; under high contrast the track is the page (Canvas),
//! every part has a 1 device px text-colour edge, and a bar with bare track left is outlined.

// The seam keeps its pull request's API whole, used or not, so a pin move is a swap.
#![allow(dead_code)]

use mdshared_ui::gfx::{Face, Hatch, Painter, Rect, Rgb, mix};
use mdshared_ui::layout::{Flex, Item};
use mdshared_ui::theme::Palette;
use mdshared_ui::tokens::hatch_ink;

/// The space between two parts.
pub const GAP: f32 = 2.0;
/// The least width of a live part.
pub const MIN_PART: f32 = 3.0;
/// The legend's marker dot.
pub const MARKER: f32 = 8.0;
const MARKER_GAP: f32 = 6.0;
const LABEL_GAP: f32 = 4.0;
/// The legend's text size and line height.
pub const LEGEND_TEXT: f32 = 12.0;
pub const LEGEND_LINE: f32 = 16.0;
const LEGEND_GAP_X: f32 = 16.0;
const LEGEND_GAP_Y: f32 = 4.0;
const SNAP_SLACK: f32 = 1.0;
const HATCH_PITCH: f32 = 5.0;
const HATCH_STROKE: f32 = 2.0;

fn sane(r: Rect) -> bool {
    r.w > 0.0
        && r.h > 0.0
        && [r.x, r.y, r.w, r.h, r.right(), r.bottom()]
            .into_iter()
            .all(f32::is_finite)
}

/// One part of a stacked bar.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Part<'a> {
    pub weight: f32,
    pub fill: Rgb,
    pub hatch: bool,
    pub label: &'a str,
    pub value: &'a str,
}

impl<'a> Part<'a> {
    /// A solid part.
    pub const fn new(weight: f32, fill: Rgb, label: &'a str, value: &'a str) -> Part<'a> {
        Part {
            weight,
            fill,
            hatch: false,
            label,
            value,
        }
    }

    /// The same part drawn as stripes over the track.
    pub const fn hatched(mut self) -> Part<'a> {
        self.hatch = true;
        self
    }

    fn live(&self) -> bool {
        self.weight.is_finite() && self.weight > 0.0
    }
}

/// How [`draw_with`] draws a bar.
#[derive(Clone, Copy, Debug, PartialEq, Default)]
pub struct StackLook {
    pub high_contrast: bool,
    pub track: Option<Rgb>,
    pub whole: Option<f32>,
}

impl StackLook {
    pub const fn high_contrast(mut self, on: bool) -> StackLook {
        self.high_contrast = on;
        self
    }

    pub const fn track(mut self, track: Rgb) -> StackLook {
        self.track = Some(track);
        self
    }

    pub const fn whole(mut self, whole: f32) -> StackLook {
        self.whole = Some(whole);
        self
    }
}

/// Where each live part goes in `r` at `scale` (`None` for a part that is not live).
pub fn bar_rects_with(
    r: Rect,
    parts: &[Part],
    scale: f32,
    whole: Option<f32>,
) -> Vec<Option<Rect>> {
    let mut out = vec![None; parts.len()];
    if !sane(r) {
        return out;
    }
    let live: Vec<usize> = (0..parts.len()).filter(|&i| parts[i].live()).collect();
    if live.is_empty() {
        return out;
    }
    let top = live
        .iter()
        .map(|&i| f64::from(parts[i].weight))
        .fold(0.0, f64::max);
    let sum: f64 = live.iter().map(|&i| f64::from(parts[i].weight)).sum();
    let share = match whole {
        Some(w) if w.is_finite() && w > 0.0 && f64::from(w) > sum => sum / f64::from(w),
        _ => 1.0,
    };
    let step = if scale.is_finite() && scale > 0.0 {
        1.0 / scale
    } else {
        1.0
    };
    let area = Rect::new(r.x, r.y, (f64::from(r.w) * share) as f32, r.h);
    let items: Vec<Item> = live
        .iter()
        .map(|&i| Item::flex((f64::from(parts[i].weight) / top) as f32).min(MIN_PART))
        .collect();
    let rects = Flex::row().gap(GAP).snap(step).layout(area, &items);
    for (k, &i) in live.iter().enumerate() {
        let c = rects[k];
        let right = c.right().min(r.right());
        let x = c.x.min(r.right());
        out[i] = Some(Rect::new(x, c.y, (right - x).max(0.0), c.h));
    }
    out
}

/// Draws the bar.
pub fn draw_with(p: &mut Painter, pal: &Palette, r: Rect, parts: &[Part], look: &StackLook) {
    if !sane(r) {
        return;
    }
    let hc = look.high_contrast;
    let radius = r.h / 2.0;
    let track = if hc {
        pal.page
    } else {
        look.track.unwrap_or_else(|| mix(pal.line, pal.text, 0.18))
    };
    p.rbox(r, radius, track);
    let rects = bar_rects_with(r, parts, p.scale, look.whole);
    let mut any = false;
    for (part, rect) in parts.iter().zip(&rects) {
        let Some(rect) = *rect else { continue };
        any = true;
        let old = p.clip(rect);
        if part.hatch {
            let h = hatch_ink(
                pal,
                hc,
                Hatch::new(part.fill)
                    .pitch(HATCH_PITCH)
                    .stroke(HATCH_STROKE),
            );
            p.hatch(r, radius, h);
        } else {
            p.rbox(r, radius, part.fill);
        }
        if hc {
            p.outline(r, radius, pal.text);
            let (x0, _, x1, _) = p.dev_rect(rect);
            let (bx0, by0, bx1, by1) = p.dev_rect(r);
            if x0 > bx0 {
                p.fill_dev(x0, by0, x0 + 1, by1, pal.text, 1.0);
            }
            if x1 < bx1 {
                p.fill_dev(x1 - 1, by0, x1, by1, pal.text, 1.0);
            }
        }
        p.restore(old);
    }
    let sum: f64 = parts
        .iter()
        .filter(|part| part.live())
        .map(|part| f64::from(part.weight))
        .sum();
    let remainder = matches!(look.whole, Some(w) if w.is_finite() && f64::from(w) > sum);
    if hc && (!any || remainder) {
        p.outline(r, radius, pal.text);
    }
}

/// Where the legend's pieces are.
#[derive(Clone, Debug, PartialEq)]
pub struct Legend {
    pub caption: Option<Rect>,
    pub items: Vec<Rect>,
    pub height: f32,
}

fn value_width(p: &mut Painter, part: &Part) -> f32 {
    p.measure(Face::Semibold, LEGEND_TEXT, part.value)
}

/// Lays the legend out in `area` (its x, y and width): an optional caption, then one item per
/// part, wrapping.
pub fn legend(p: &mut Painter, area: Rect, caption: Option<&str>, parts: &[Part]) -> Legend {
    let caption = caption.filter(|c| !c.is_empty());
    if !(area.w > 0.0 && [area.x, area.y, area.w].iter().all(|v| v.is_finite())) {
        return Legend {
            caption: caption.map(|_| Rect::default()),
            items: vec![Rect::default(); parts.len()],
            height: 0.0,
        };
    }
    let mut items = Vec::with_capacity(parts.len() + 1);
    if let Some(c) = caption {
        let w = p.measure(Face::Ui, LEGEND_TEXT, c);
        items.push(Item::fixed(w).shrink(1.0).cross(LEGEND_LINE));
    }
    for part in parts {
        let value_w = value_width(p, part);
        let mut natural = MARKER + MARKER_GAP + p.measure(Face::Ui, LEGEND_TEXT, part.label);
        if !part.value.is_empty() {
            natural += LABEL_GAP + value_w;
        }
        items.push(
            Item::fixed(natural)
                .shrink(1.0)
                .min((MARKER + MARKER_GAP + value_w).min(area.w))
                .cross(LEGEND_LINE),
        );
    }
    let scale = if p.scale.is_finite() && p.scale > 0.0 {
        p.scale
    } else {
        1.0
    };
    let flex = Flex::row()
        .wrap(true)
        .gap(LEGEND_GAP_X)
        .line_gap(LEGEND_GAP_Y)
        .snap(1.0 / scale);
    let mut rects = flex.layout(area, &items);
    let height = flex.cross_extent(area.w, &items);
    let caption_rect = caption.map(|_| rects.remove(0));
    Legend {
        caption: caption_rect,
        items: rects,
        height,
    }
}

/// Draws a legend [`legend`] laid out.
pub fn draw_legend(
    p: &mut Painter,
    pal: &Palette,
    legend: &Legend,
    caption: Option<&str>,
    parts: &[Part],
    hc: bool,
) {
    if let (Some(c), Some(rect)) = (caption.filter(|c| !c.is_empty()), legend.caption)
        && rect.w > 0.0
    {
        p.text(
            Face::Ui,
            LEGEND_TEXT,
            rect.x,
            rect.cy(),
            c,
            pal.muted,
            rect.w + SNAP_SLACK,
        );
    }
    for (part, item) in parts.iter().zip(&legend.items) {
        if !sane(*item) {
            continue;
        }
        let ink = if hc { pal.text } else { part.fill };
        let marker = Rect::new(item.x, item.cy() - MARKER / 2.0, MARKER, MARKER);
        if part.hatch {
            p.outline(marker, MARKER / 2.0, ink);
        } else {
            p.rbox(marker, MARKER / 2.0, ink);
        }
        let value_w = value_width(p, part);
        let gap = if part.value.is_empty() {
            0.0
        } else {
            LABEL_GAP
        };
        let x = item.x + MARKER + MARKER_GAP;
        let room = (item.w - MARKER - MARKER_GAP - value_w - gap + SNAP_SLACK).max(0.0);
        let label = p.elide(Face::Ui, LEGEND_TEXT, part.label, room);
        let drawn = p.text(Face::Ui, LEGEND_TEXT, x, item.cy(), &label, pal.muted, room);
        let value_x = x + drawn + if drawn > 0.0 { gap } else { 0.0 };
        let value_room = (value_w + 2.0).min((item.right() - value_x + SNAP_SLACK).max(0.0));
        p.text(
            Face::Semibold,
            LEGEND_TEXT,
            value_x,
            item.cy(),
            part.value,
            pal.text,
            value_room,
        );
    }
}

/// The bar's accessible name: "Caption: Label value, Label value".
pub fn describe(caption: Option<&str>, parts: &[Part]) -> String {
    let list: Vec<String> = parts
        .iter()
        .filter_map(
            |part| match (part.label.is_empty(), part.value.is_empty()) {
                (true, true) => None,
                (false, true) => Some(part.label.to_string()),
                (true, false) => Some(part.value.to_string()),
                (false, false) => Some(format!("{} {}", part.label, part.value)),
            },
        )
        .collect();
    let list = list.join(", ");
    match caption.filter(|c| !c.is_empty()) {
        Some(c) if list.is_empty() => c.to_string(),
        Some(c) => format!("{c}: {list}"),
        None => list,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_tile_the_bar_with_gaps_and_a_least_width() {
        let r = Rect::new(0.0, 0.0, 200.0, 8.0);
        let parts = [
            Part::new(100.0, [0, 0, 0], "Safe", "8"),
            Part::new(0.01, [0, 0, 0], "Weak", "1").hatched(),
            Part::new(0.0, [0, 0, 0], "Protected", "0"),
        ];
        let rects = bar_rects_with(r, &parts, 1.0, None);
        let a = rects[0].expect("live");
        let b = rects[1].expect("live");
        assert!(rects[2].is_none(), "a part with no weight has no rectangle");
        assert!(b.w >= MIN_PART - 0.01, "the least width: {b:?}");
        assert!((b.x - a.right() - GAP).abs() < 0.01);
        assert!((b.right() - r.right()).abs() < 0.01);
        assert_eq!(
            describe(Some("Whole scan"), &parts),
            "Whole scan: Safe 8, Weak 1, Protected 0"
        );
    }
}
