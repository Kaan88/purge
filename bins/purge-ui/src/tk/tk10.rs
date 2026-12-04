//! TK-10 seam (toolkit PR #230, "counts on selector-bar options"): a selector bar whose options
//! carry a count after the label, at weight 400, faded 0.2 toward the ground where that still
//! reads at 4.5 : 1, in a slot as wide as its digits at their widest (proportional digits that do
//! not jump the label). The tab's UIA name stays the bare label and the count its description.
//! The drawing is `segments::draw_selector_animated`'s, with the count painted in.

use mdshared_ui::anim::{Animator, AsId, Id, fluent};
use mdshared_ui::cover::contrast;
use mdshared_ui::gfx::{Face, Painter, Rect, Rgb, mix};
use mdshared_ui::segments::segment_rects;
use mdshared_ui::theme::Palette;

const SEGMENT_TEXT: f32 = 13.0;
/// The mockup's `.seg button{padding:0 13px}` (the toolkit's `SEGMENT_PAD` is 14), its bar's
/// radius 5 and an option's 4 (the toolkit draws 6 and 5): "Segments 5" in DESIGN_1_0 "Tokens".
/// A look option the toolkit's TK-10 does not have yet; DECISIONS 2026-12-04 step 3 fix round 1.
const SEGMENT_PAD: f32 = 13.0;
const BAR_RADIUS: f32 = 5.0;
const OPTION_RADIUS: f32 = 4.0;
const COUNT_GAP: f32 = 6.0;
const COUNT_FADE: f32 = 0.2;
const COUNT_CONTRAST: f32 = 4.5;

/// One option: its label and, when given, its count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment<'a> {
    label: &'a str,
    count: Option<u64>,
}

impl<'a> Segment<'a> {
    pub fn new(label: &'a str) -> Self {
        Segment { label, count: None }
    }

    pub fn with_count(self, n: u64) -> Self {
        Segment {
            count: Some(n),
            ..self
        }
    }

    pub fn label(&self) -> &'a str {
        self.label
    }

    /// The count as drawn and said: "1,204".
    pub fn count_text(&self) -> Option<String> {
        self.count.map(mdshared_app::fmt::count)
    }
}

fn count_slot(p: &mut Painter, text: &str) -> f32 {
    let widest = ('0'..='9')
        .map(|d| (d, p.measure(Face::Ui, SEGMENT_TEXT, &d.to_string())))
        .fold(('0', f32::MIN), |a, b| if b.1 > a.1 { b } else { a })
        .0;
    let slot: String = text
        .chars()
        .map(|c| if c.is_ascii_digit() { widest } else { c })
        .collect();
    p.measure(Face::Ui, SEGMENT_TEXT, &slot)
}

fn widths(p: &mut Painter, segs: &[Segment]) -> Vec<f32> {
    segs.iter()
        .map(|s| {
            let mut w = p.measure(Face::Semibold, SEGMENT_TEXT, s.label) + 2.0 * SEGMENT_PAD;
            if let Some(text) = s.count_text() {
                w += COUNT_GAP + count_slot(p, &text);
            }
            w
        })
        .collect()
}

fn count_ink(ink: Rgb, ground: Rgb) -> Rgb {
    let faded = mix(ink, ground, COUNT_FADE);
    if contrast(ink, ground) < COUNT_CONTRAST {
        return ink;
    }
    if contrast(faded, ground) >= COUNT_CONTRAST {
        return faded;
    }
    let (mut lo, mut hi) = (0.0f32, COUNT_FADE);
    for _ in 0..16 {
        let mid = (lo + hi) / 2.0;
        if contrast(mix(ink, ground, mid), ground) >= COUNT_CONTRAST {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    mix(ink, ground, lo)
}

fn draw_one(p: &mut Painter, face: Face, seg: Rect, s: &Segment, ink: Rgb, count: Rgb) {
    let Some(text) = s.count_text() else {
        p.text_center(face, SEGMENT_TEXT, seg, s.label, ink);
        return;
    };
    let slot = count_slot(p, &text);
    let lw = p.measure(face, SEGMENT_TEXT, s.label);
    let (x0, label_room) = if lw + COUNT_GAP + slot <= seg.w {
        (seg.x + (seg.w - (lw + COUNT_GAP + slot)) / 2.0, lw)
    } else {
        let room = seg.w - COUNT_GAP - slot;
        if room.is_nan() || room < p.measure(face, SEGMENT_TEXT, "\u{2026}") {
            p.text_center(face, SEGMENT_TEXT, seg, s.label, ink);
            return;
        }
        (seg.x, room)
    };
    let cy = seg.cy();
    let drawn = p.text(face, SEGMENT_TEXT, x0, cy, s.label, ink, label_room);
    let x = if label_room == lw {
        x0 + lw
    } else {
        x0 + drawn
    };
    p.text(
        Face::Ui,
        SEGMENT_TEXT,
        x + COUNT_GAP,
        cy,
        &text,
        count,
        slot,
    );
}

/// The width a bar of these options wants.
pub fn bar_width_with(p: &mut Painter, segments: &[Segment]) -> f32 {
    widths(p, segments).iter().sum()
}

/// The PR's `draw_selector_animated_with`: `segments::draw_selector_animated` with counts.
#[allow(clippy::too_many_arguments)] // the toolkit's arguments, the animator and a name
pub fn draw_selector_animated_with(
    p: &mut Painter,
    pal: &Palette,
    anim: &mut Animator,
    id: impl AsId,
    r: Rect,
    segments: &[Segment],
    selected: Option<usize>,
    hovered: Option<usize>,
) -> Vec<Rect> {
    if segments.is_empty() {
        return Vec::new();
    }
    let id = Id::new(id);
    let rects = segment_rects(r, &widths(p, segments));
    p.frame(r, BAR_RADIUS, pal.popup, pal.popup_line);
    for (k, seg) in rects.iter().enumerate() {
        let on = hovered == Some(k) && selected != Some(k);
        let hover = anim.toggle(id.with(("hover", k)), on, fluent::FADE);
        if hover > 0.0 {
            p.rbox_a(seg.inset(1.0), OPTION_RADIUS, pal.hover, hover);
        }
    }
    let chosen = selected.filter(|&k| k < rects.len());
    let there = anim.toggle(id.with("chosen"), chosen.is_some(), fluent::FADE);
    let place = id.with("fill");
    let fill = match chosen {
        Some(k) => {
            let at = rects[k].inset(1.0);
            let rest = Rect::new(at.x - r.x, at.y - r.y, at.w, at.h);
            Some(anim.value(place, rest, fluent::MOVE))
        }
        None if there > 0.0 => {
            anim.keep(place);
            anim.get::<Rect>(place)
        }
        None => None,
    }
    .map(|rel| Rect::new(r.x + rel.x, r.y + rel.y, rel.w, rel.h));
    if let Some(fill) = fill {
        p.rbox_a(fill, OPTION_RADIUS, pal.accent, there);
    }
    for (s, seg) in segments.iter().zip(&rects) {
        let covered = fill.map_or(0.0, |f| {
            let inner = seg.inset(1.0);
            let overlap = f.right().min(inner.right()) - f.x.max(inner.x);
            if inner.w > 0.0 {
                (overlap / inner.w).clamp(0.0, 1.0) * there
            } else {
                0.0
            }
        });
        let face = if covered >= 0.5 {
            Face::Semibold
        } else {
            Face::Ui
        };
        let colour = mix(pal.text, pal.on_accent, covered);
        let ground = mix(pal.popup, pal.accent, covered);
        draw_one(p, face, *seg, s, colour, count_ink(colour, ground));
    }
    rects
}
