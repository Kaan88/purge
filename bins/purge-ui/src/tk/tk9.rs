//! TK-9 seam (toolkit PR #228, "a status chip with a tone and a glyph"): the mockup's `.chip`,
//! 20 high, radius 10, padding 0 8, 11.5 px words, a 12 px glyph 4 before them, a 1 px edge, in
//! six tones. The caller gives the UIA text. Made from the painter and `infobar`'s severity
//! colours (the toolkit's own Information fill, interim until TK-25: DECISIONS 2026-12-04).

use mdshared_ui::gfx::{Face, Painter, Rect, Rgb};
use mdshared_ui::infobar::{Severity, severity_colors_in};
use mdshared_ui::theme::Palette;

/// The chip's height.
pub const STATUS_BADGE_H: f32 = 20.0;
const PAD: f32 = 8.0;
const TEXT: f32 = 11.5;
const GLYPH: f32 = 12.0;
const GAP: f32 = 4.0;

/// The tones of the mockup's chips.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusTone {
    /// The default chip: `hover` fill, `line` edge, `muted` words.
    Neutral,
    /// `page` fill, `pline` edge, `muted` words.
    Outline,
    /// The accent's words on the information fill.
    Info,
    /// ok.
    Success,
    /// warn.
    Warning,
    /// bad.
    Error,
}

/// A chip: its words, its tone and an optional glyph.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StatusBadge<'a> {
    pub label: &'a str,
    pub tone: StatusTone,
    pub glyph: Option<&'static str>,
}

impl<'a> StatusBadge<'a> {
    pub fn new(label: &'a str, tone: StatusTone) -> Self {
        StatusBadge {
            label,
            tone,
            glyph: None,
        }
    }

    pub fn glyph(self, g: &'static str) -> Self {
        StatusBadge {
            glyph: Some(g),
            ..self
        }
    }
}

/// The fill, edge and ink of a tone (high contrast: the page with the text's edge and ink).
pub fn status_colors(pal: &Palette, tone: StatusTone, hc: bool) -> (Rgb, Rgb, Rgb) {
    if hc {
        return (pal.page, pal.text, pal.text);
    }
    let sev = |s| {
        let c = severity_colors_in(s, pal, false);
        (c.fill, c.line, c.ink)
    };
    match tone {
        StatusTone::Neutral => (pal.hover, pal.line, pal.muted),
        StatusTone::Outline => (pal.page, pal.popup_line, pal.muted),
        StatusTone::Info => {
            let (fill, line, _) = sev(Severity::Info);
            (fill, line, pal.accent)
        }
        StatusTone::Success => sev(Severity::Success),
        StatusTone::Warning => sev(Severity::Warning),
        StatusTone::Error => sev(Severity::Error),
    }
}

/// How wide the chip is.
pub fn status_badge_width(p: &mut Painter, b: &StatusBadge) -> f32 {
    let g = if b.glyph.is_some() { GLYPH + GAP } else { 0.0 };
    p.measure(Face::Ui, TEXT, b.label) + 2.0 * PAD + g
}

/// Draws the chip in `r` (its height [`STATUS_BADGE_H`], centred on `r`'s middle).
pub fn draw_status_badge(p: &mut Painter, pal: &Palette, r: Rect, b: &StatusBadge, hc: bool) {
    let (fill, line, ink) = status_colors(pal, b.tone, hc);
    let r = Rect::new(r.x, r.cy() - STATUS_BADGE_H / 2.0, r.w, STATUS_BADGE_H);
    p.frame(r, STATUS_BADGE_H / 2.0, fill, line);
    let mut x = r.x + PAD;
    if let Some(g) = b.glyph {
        p.icon(g, GLYPH, x + GLYPH / 2.0, r.cy(), ink);
        x += GLYPH + GAP;
    }
    let room = (r.right() - PAD - x).max(0.0);
    let text = p.elide(Face::Ui, TEXT, b.label, room);
    p.text(Face::Ui, TEXT, x, r.cy(), &text, ink, room);
}
