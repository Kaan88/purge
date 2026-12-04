//! TK-19 seam (toolkit PR #233, "avatar look"): a program tile as a rounded square (radius a
//! share of its side, 23 % for Purge), its fill and the initial's ink given, the initial from
//! [`initial`]; a contrast theme draws the page framed in the text colour. An icon is drawn in
//! the square instead. Made from the painter; the PR also brings `Painter::text_ink_center`.

use mdshared_ui::gfx::{Face, Painter, Rect, Rgb};
use mdshared_ui::theme::Palette;

/// A corner radius.
#[derive(Clone, Copy, Debug, PartialEq, Default)]
#[allow(dead_code)] // the PR's API whole: Purge uses `Share`
pub enum Radius {
    /// Half the side: a circle.
    #[default]
    Round,
    /// A share of the side.
    Share(f32),
    /// Logical px.
    Px(f32),
}

impl Radius {
    pub fn px(self, side: f32) -> f32 {
        if !(side.is_finite() && side > 0.0) {
            return 0.0;
        }
        let half = side / 2.0;
        let v = match self {
            Self::Round => half,
            Self::Share(s) => side * s,
            Self::Px(v) => v,
        };
        if v.is_finite() {
            v.clamp(0.0, half)
        } else {
            half
        }
    }
}

/// How a tile looks.
#[derive(Clone, Copy, Debug, PartialEq, Default)]
pub struct AvatarLook {
    pub radius: Radius,
    pub fill: Option<Rgb>,
    pub ink: Option<Rgb>,
    pub high_contrast: bool,
}

impl AvatarLook {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn radius(self, radius: Radius) -> Self {
        Self { radius, ..self }
    }
    pub fn fill(self, fill: Rgb) -> Self {
        Self {
            fill: Some(fill),
            ..self
        }
    }
    pub fn ink(self, ink: Rgb) -> Self {
        Self {
            ink: Some(ink),
            ..self
        }
    }
    pub fn high_contrast(self, high_contrast: bool) -> Self {
        Self {
            high_contrast,
            ..self
        }
    }
}

/// What a tile shows.
pub enum Avatar<'a> {
    /// A letter on the fill.
    Initials(&'a str),
    /// A straight-alpha RGBA picture, `px` square (turned from the engine's BGRA once).
    Picture { rgba: &'a [u8], px: u32 },
}

/// Draws the tile in the square centred in `r`.
pub fn draw_avatar_with(
    p: &mut Painter,
    pal: &Palette,
    r: Rect,
    avatar: Avatar<'_>,
    look: AvatarLook,
) {
    let d = r.w.min(r.h);
    if !(d.is_finite() && d > 0.0) {
        return;
    }
    let square = Rect::new(r.cx() - d / 2.0, r.cy() - d / 2.0, d, d);
    let rad = look.radius.px(d);
    match avatar {
        Avatar::Initials(text) => {
            let ink = if look.high_contrast {
                p.frame(square, rad, pal.page, pal.text);
                pal.text
            } else {
                p.rbox(square, rad, look.fill.unwrap_or(pal.accent));
                look.ink.unwrap_or(pal.on_accent)
            };
            // The mockup's 13 px on 28, 11 on 22, 18 on 40.
            let size = if d <= 24.0 {
                11.0
            } else if d <= 32.0 {
                13.0
            } else {
                (d * 0.45).round()
            };
            p.text_center(Face::Semibold, size, square, text, ink);
        }
        Avatar::Picture { rgba, px } => p.image(rgba, px, px, square, 0.0, 1.0),
    }
}

/// The tile's letter: the first letter or digit, upper case (a leading digit stays a digit);
/// empty for a name with neither.
pub fn initial(name: &str) -> String {
    let Some(c) = name.chars().find(|c| c.is_alphanumeric()) else {
        return String::new();
    };
    let upper: String = c.to_uppercase().collect();
    if upper.chars().count() == 1 {
        upper
    } else {
        c.to_string()
    }
}
