//! The look the user chooses (docs/DESIGN_1_0.md, "Shell and navigation", "Tokens" and
//! "Where everything lives", Settings → Appearance): the theme, the accent preset and the window
//! backdrop. Three choices, each kept in the settings file by its `name`, and the palette they make
//! together.
//!
//! - **Theme.** One shell, one set of measures, three looks of colour: Light and Dark are flat;
//!   Bold is Dark with a wash of the accent down the sidebar and behind the page title, and
//!   outlined cards. "Use Windows setting" is Light or Dark, never Bold. Bold is the default.
//! - **Accent preset.** An accent and a faint tint of the surfaces, for light and for dark; or the
//!   Windows accent on the toolkit's own surfaces. Violet is the default. In Bold it also colours
//!   the wash.
//! - **Use window backdrop.** On asks for Mica behind the title row and the sidebar, at a fixed
//!   strength (`glass`); a `bool` in `prefs`.
//!
//! High contrast is none of these: under a contrast theme the system's colours replace every
//! preset (`app::PurgeApp::retheme`), Bold has no wash and no band, and the backdrop is off.
//!
//! Before 1.0 the look had five choices: a design (`Standard`, `Bold`), a page transition, the
//! preset, a theme mode (system, light, dark) and a backdrop with its cover and strength.
//! [`Design`], [`Transition`] and [`Covers`] stay here only to read an older settings file
//! (`prefs`, the migration) and the old command-line switches (`main`).
//!
//! Deliberately not here: the drawing (`ui`, `screens`) and the motion itself (`transition`).

use mdshared_app::backdrop::Backdrop;
use mdshared_ui::gfx::{Rgb, mix, rgb};
use mdshared_ui::theme::Palette;
use mdshared_ui::tokens::Tokens;

/// A choice of a few named values, kept in the settings file by its name.
pub trait Choice: Copy + PartialEq + 'static {
    /// Every value, in the order a drop-down lists them.
    const ALL: &'static [Self];
    /// The name in the settings file and on the command line.
    fn name(self) -> &'static str;
    /// What the Settings page shows.
    fn title(self) -> &'static str;

    /// The value named `s` (any case), if any.
    fn parse(s: &str) -> Option<Self> {
        let s = s.trim().to_ascii_lowercase();
        Self::ALL.iter().copied().find(|v| v.name() == s)
    }

    /// Its place in [`Choice::ALL`].
    fn index(self) -> usize {
        Self::ALL.iter().position(|v| *v == self).unwrap_or(0)
    }

    /// The value at `i`, the last one for an index past the end.
    fn at(i: usize) -> Self {
        Self::ALL[i.min(Self::ALL.len() - 1)]
    }

    /// The names, for a usage message.
    fn names() -> String {
        Self::ALL
            .iter()
            .map(|v| v.name())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

// ---- the old choices, read from an older settings file -------------------------------------

/// The two designs before 1.0 (settings `design=`, `--look`). Bold becomes the Bold theme; with
/// Standard the saved theme mode is kept (`prefs::Prefs::parse`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Design {
    Standard,
    Bold,
}

impl Choice for Design {
    const ALL: &'static [Design] = &[Design::Standard, Design::Bold];

    fn name(self) -> &'static str {
        match self {
            Design::Standard => "standard",
            Design::Bold => "bold",
        }
    }

    fn title(self) -> &'static str {
        match self {
            Design::Standard => "Standard",
            Design::Bold => "Bold",
        }
    }
}

/// The page transition before 1.0 (settings `transition=`). 1.0 has one entrance
/// (`transition::ENTRANCE`); the old value is only kept in the file for an older build.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Transition {
    None,
    Fade,
    Slide,
    SlideSide,
    Flow,
    SlideUp,
    Scale,
    Depth,
}

impl Choice for Transition {
    const ALL: &'static [Transition] = &[
        Transition::None,
        Transition::Fade,
        Transition::Slide,
        Transition::SlideSide,
        Transition::Flow,
        Transition::SlideUp,
        Transition::Scale,
        Transition::Depth,
    ];

    fn name(self) -> &'static str {
        match self {
            Transition::None => "none",
            Transition::Fade => "fade",
            Transition::Slide => "slide",
            Transition::SlideSide => "slide-side",
            Transition::Flow => "flow",
            Transition::SlideUp => "slide-up",
            Transition::Scale => "scale",
            Transition::Depth => "depth",
        }
    }

    fn title(self) -> &'static str {
        self.name()
    }
}

/// What the backdrop covered before 1.0 (settings `backdrop_covers=`). 1.0's backdrop is behind
/// the title row and the sidebar only (`Chrome`); `Window` is still the `glass` module's other
/// area, which no setting reaches.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Covers {
    Chrome,
    Window,
}

impl Choice for Covers {
    const ALL: &'static [Covers] = &[Covers::Chrome, Covers::Window];

    fn name(self) -> &'static str {
        match self {
            Covers::Chrome => "chrome",
            Covers::Window => "window",
        }
    }

    fn title(self) -> &'static str {
        match self {
            Covers::Chrome => "Title and sidebar",
            Covers::Window => "Whole window",
        }
    }
}

// ---- colour preset -----------------------------------------------------------------------------

/// An accent and the tint of the surfaces, for light and dark.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Preset {
    /// The Windows accent on the toolkit's own surfaces (the toolkit's blue when Windows names
    /// none).
    Windows,
    Blue,
    Teal,
    Violet,
    Amber,
    Rose,
    Graphite,
}

impl Choice for Preset {
    const ALL: &'static [Preset] = &[
        Preset::Windows,
        Preset::Blue,
        Preset::Teal,
        Preset::Violet,
        Preset::Amber,
        Preset::Rose,
        Preset::Graphite,
    ];

    fn name(self) -> &'static str {
        match self {
            Preset::Windows => "windows",
            Preset::Blue => "blue",
            Preset::Teal => "teal",
            Preset::Violet => "violet",
            Preset::Amber => "amber",
            Preset::Rose => "rose",
            Preset::Graphite => "graphite",
        }
    }

    fn title(self) -> &'static str {
        match self {
            Preset::Windows => "Windows accent",
            Preset::Blue => "Blue",
            Preset::Teal => "Teal",
            Preset::Violet => "Violet (default)",
            Preset::Amber => "Amber",
            Preset::Rose => "Rose",
            Preset::Graphite => "Graphite",
        }
    }
}

impl Preset {
    /// Its name, for a swatch's accessible name (its title is the tooltip: "Violet (default)").
    pub fn label(self) -> &'static str {
        match self {
            Preset::Windows => "Windows",
            Preset::Blue => "Blue",
            Preset::Teal => "Teal",
            Preset::Violet => "Violet",
            Preset::Amber => "Amber",
            Preset::Rose => "Rose",
            Preset::Graphite => "Graphite",
        }
    }

    /// The accent in light and in dark, and how far the surfaces lean towards it. `None` for
    /// the Windows accent.
    fn spec(self) -> Option<(u32, u32, f32)> {
        Some(match self {
            Preset::Windows => return None,
            Preset::Blue => (0x0F6CBD, 0x60CDFF, 0.0),
            Preset::Teal => (0x037F82, 0x4FD8CB, 0.035),
            // D3's own violet.
            Preset::Violet => (0x6B4DE6, 0xB8A2FF, 0.04),
            Preset::Amber => (0xA85300, 0xFFB547, 0.035),
            Preset::Rose => (0xBF2A4F, 0xFF8FA8, 0.035),
            Preset::Graphite => (0x4A5866, 0xB4C0CC, 0.03),
        })
    }

    /// The accent this preset shows on a swatch, before it is made legible on the page.
    pub fn swatch(self, dark: bool, system_accent: Option<Rgb>) -> Rgb {
        match self.spec() {
            Some((light, dark_c, _)) => rgb(if dark { dark_c } else { light }),
            None => system_accent.unwrap_or(Tokens::new(dark).palette.accent),
        }
    }

    /// The palette of this preset in light or dark. `system_accent` is Windows' accent, for
    /// [`Preset::Windows`].
    pub fn palette(self, dark: bool, system_accent: Option<Rgb>) -> Palette {
        let base = Tokens::new(dark);
        let Some((_, _, tint)) = self.spec() else {
            return match system_accent {
                Some(a) => base.with_accent(a).palette,
                None => base.palette,
            };
        };
        let accent = self.swatch(dark, None);
        let mut pal = base.palette;
        if tint > 0.0 {
            // The surfaces lean towards the accent; text keeps its own colour, and the lean is
            // small enough that every pair the toolkit chose still reads (see the tests).
            let lean = |c: Rgb, k: f32| mix(c, accent, tint * k);
            pal.page = lean(pal.page, 1.0);
            pal.title = lean(pal.title, 1.4);
            pal.bar = lean(pal.bar, 1.2);
            pal.pane = lean(pal.pane, 1.2);
            pal.field = lean(pal.field, 0.8);
            pal.popup = lean(pal.popup, 0.8);
            pal.hover = lean(pal.hover, 1.2);
            pal.press = lean(pal.press, 1.2);
            pal.line = lean(pal.line, 1.5);
        }
        let mut pal = Tokens {
            palette: pal,
            ..base
        }
        .with_accent(accent)
        .palette;
        // The selected fill is always made from the accent (DESIGN_1_0 "Tokens": `on` is
        // `mix(pane, accent, 0.16 light / 0.28 dark)`). The toolkit keeps its own palette's `on`
        // when the accent is its own (Blue in Dark), which is a different tint.
        pal.on = mix(pal.pane, pal.accent, if dark { 0.28 } else { 0.16 });
        pal
    }
}

// ---- Bold --------------------------------------------------------------------------------------

/// Bold's wash down the sidebar: the accent's share in the title colour at the sidebar's top and
/// at its foot (docs/DESIGN_1_0.md, "Tokens": `mix(title, accent, 0.22 → 0)`). Over a backdrop it
/// is `glass::RAIL_TINT` instead.
pub const WASH: (f32, f32) = (0.22, 0.0);

/// The secondary text's colour over Bold's wash (the Programs count, the collapse control): muted
/// lifted halfway to the body text. `muted` itself reads only 3.0 : 1 at the flat wash's top with
/// Teal and Amber, under it with some Windows accents, and over a backdrop the glass's clamp
/// would have no room left (`glass::grounds`).
pub fn wash_muted(pal: &Palette) -> Rgb {
    mix(pal.muted, pal.text, 0.5)
}

/// The secondary ink the sidebar's rows are given over a wash whose ends are `top` and `bottom`
/// (the toolkit's rail lifts its muted ink against the window's title colour when it does not
/// draw the wash itself, TOOLKIT_REQUESTS TK-2d): [`wash_muted`], lifted until it reads on both
/// ends. What the glass's clamp counts as drawn there (`glass::grounds`).
pub fn rail_muted(pal: &Palette, top: Rgb, bottom: Rgb) -> Rgb {
    // Each end bare and with a hovered or pressed row on it (the text at 10 %, which covers 6 %).
    [top, bottom]
        .into_iter()
        .flat_map(|end| [end, mix(end, pal.text, 0.10)])
        .fold(wash_muted(pal), |m, ground| legible_muted(pal, m, ground))
}

/// Secondary text's least contrast: WCAG AA for text of its size (docs/DESIGN_1_0.md, "Tokens":
/// every text/background pair 4.5 : 1).
pub const SECONDARY_CONTRAST: f32 = 4.5;

/// Secondary text in `base` (`muted`, or [`wash_muted`]) that reads at [`SECONDARY_CONTRAST`]
/// on `ground`: `base` itself when it does, else lifted toward the body text in twentieths only
/// as far as it needs (the body text itself at most).
pub fn legible_muted(pal: &Palette, base: Rgb, ground: Rgb) -> Rgb {
    use mdshared_ui::cover::contrast;
    (0..=20)
        .map(|i| mix(base, pal.text, i as f32 / 20.0))
        .find(|c| contrast(*c, ground) >= SECONDARY_CONTRAST)
        .unwrap_or(pal.text)
}

/// Bold's band behind the page title: the accent's share in the page colour at its top; it
/// fades to the page over [`BAND_H`].
pub const BAND: f32 = 0.20;

/// The band's height.
pub const BAND_H: f32 = 78.0;

// ---- backdrop ---------------------------------------------------------------------------------

/// The window backdrop as the settings file and `--backdrop` give it: `on`, or before 1.0 `mica`
/// or `acrylic`, is On (any enabled backdrop becomes On, docs/DESIGN_1_0.md); `off` is Off.
pub fn parse_backdrop(s: &str) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "on" | "mica" | "acrylic" => Some(true),
        "off" => Some(false),
        _ => None,
    }
}

/// What the toolkit is asked for: Mica, or nothing.
pub fn backdrop(on: bool) -> Backdrop {
    if on { Backdrop::Mica } else { Backdrop::Off }
}

// ---- theme ---------------------------------------------------------------------------------------

/// Light, dark, what Windows uses, or Bold.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ThemeChoice {
    System,
    Light,
    Dark,
    /// Dark's palette, the accent's wash down the sidebar and behind the page title, outlined
    /// cards.
    Bold,
}

impl Choice for ThemeChoice {
    const ALL: &'static [ThemeChoice] = &[
        ThemeChoice::System,
        ThemeChoice::Light,
        ThemeChoice::Dark,
        ThemeChoice::Bold,
    ];

    fn name(self) -> &'static str {
        match self {
            ThemeChoice::System => "system",
            ThemeChoice::Light => "light",
            ThemeChoice::Dark => "dark",
            ThemeChoice::Bold => "bold",
        }
    }

    fn title(self) -> &'static str {
        match self {
            ThemeChoice::System => "Use Windows setting",
            ThemeChoice::Light => "Light",
            ThemeChoice::Dark => "Dark",
            ThemeChoice::Bold => "Bold",
        }
    }
}

impl ThemeChoice {
    /// Dark or not, with `system_dark` for [`ThemeChoice::System`]. Bold is always dark.
    pub fn dark(self, system_dark: bool) -> bool {
        match self {
            ThemeChoice::System => system_dark,
            ThemeChoice::Light => false,
            ThemeChoice::Dark | ThemeChoice::Bold => true,
        }
    }

    /// Bold's accent wash, band and outlined cards (never under a contrast theme: the caller
    /// checks that).
    pub fn bold(self) -> bool {
        self == ThemeChoice::Bold
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mdshared_ui::cover::contrast;

    #[test]
    fn names_parse_back() {
        fn round<C: Choice + std::fmt::Debug>() {
            for v in C::ALL {
                assert_eq!(C::parse(v.name()), Some(*v), "{v:?}");
                assert_eq!(C::parse(&v.name().to_uppercase()), Some(*v), "{v:?}");
                assert_eq!(C::at(v.index()), *v);
            }
            assert_eq!(C::parse("no such thing"), None);
        }
        round::<Design>();
        round::<Transition>();
        round::<Preset>();
        round::<ThemeChoice>();
        round::<Covers>();
    }

    #[test]
    fn bold_is_dark_and_windows_never_gives_bold() {
        assert!(ThemeChoice::Bold.dark(false));
        assert!(ThemeChoice::Bold.dark(true));
        assert!(ThemeChoice::Bold.bold());
        for t in [ThemeChoice::System, ThemeChoice::Light, ThemeChoice::Dark] {
            assert!(!t.bold(), "{t:?}");
        }
        assert!(!ThemeChoice::System.dark(false));
        assert!(ThemeChoice::System.dark(true));
        let titles: Vec<&str> = ThemeChoice::ALL.iter().map(|t| t.title()).collect();
        assert_eq!(titles, ["Use Windows setting", "Light", "Dark", "Bold"]);
    }

    /// The Violet preset's roles as docs/DESIGN_1_0.md ("Tokens") lists them, and Bold's wash and
    /// band made from them (`screens::chrome`, `screens::page`).
    #[test]
    fn violet_matches_the_spec() {
        let hex = |c: Rgb| format!("{:02X}{:02X}{:02X}", c[0], c[1], c[2]);
        for (dark, want) in [
            (
                false,
                [
                    "E2E0E9", "F5F4FA", "EEEDF4", "FAF9FE", "F7F6FB", "D5D3DD", "DCDBE2", "D1CFD7",
                    "6B4DE6",
                ],
            ),
            (
                true,
                [
                    "36343A", "262529", "302F33", "222124", "303033", "403E44", "403F43", "4A494D",
                    "B8A2FF",
                ],
            ),
        ] {
            let p = Preset::Violet.palette(dark, None);
            let got = [
                p.title, p.page, p.bar, p.field, p.popup, p.line, p.hover, p.press, p.accent,
            ]
            .map(hex);
            assert_eq!(got, want, "dark={dark}");
        }
        let p = Preset::Violet.palette(true, None);
        assert_eq!(
            hex(mix(p.title, p.accent, WASH.0)),
            "534C65",
            "the wash's top"
        );
        assert_eq!(
            hex(mix(p.title, p.accent, WASH.1)),
            "36343A",
            "the wash's foot"
        );
        assert_eq!(hex(mix(p.page, p.accent, BAND)), "433E54", "the band's top");
    }

    /// Every preset's surfaces in Light and Dark (Bold is Dark's) and Bold's wash and band, as
    /// the mockup's `palette()` makes them from the raw accents (docs/DESIGN_1_0.md "Tokens"):
    /// title, page, bar, field, popup, line, hover, press, the selected fill (`on`), the wash's
    /// top and the band's top; each channel within 1 of the table. Follow Windows has no table:
    /// it is the system's accent.
    #[test]
    fn every_preset_matches_the_mockups_palette() {
        let hex = |c: Rgb| format!("{:02X}{:02X}{:02X}", c[0], c[1], c[2]);
        let near = |a: Rgb, b: &str| {
            let b = rgb(u32::from_str_radix(b, 16).unwrap());
            (0..3).all(|i| a[i].abs_diff(b[i]) <= 1)
        };
        #[rustfmt::skip]
        let light = [
            (Preset::Blue, ["E9E9E9", "FBFBFB", "F5F5F5", "FFFFFF", "FCFCFC", "DCDCDC", "E2E2E2", "D6D6D6", "CFDDEA"]),
            (Preset::Teal, ["DEE4E4", "F2F7F7", "EBF0F0", "F8FBFC", "F5F9F9", "D1D7D7", "D9DEDE", "CDD2D2", "C4DCDD"]),
            (Preset::Violet, ["E2E0E9", "F5F4FA", "EEEDF4", "FAF9FE", "F7F6FB", "D5D3DD", "DCDBE2", "D1CFD7", "D7D2F0"]),
            (Preset::Amber, ["E6E2DE", "F8F5F2", "F2EEEB", "FDFAF8", "FAF7F5", "D9D5D0", "E0DCD9", "D4D0CD", "E4D4C4"]),
            (Preset::Rose, ["E7E0E1", "F9F4F5", "F3ECEE", "FDF9FA", "FAF6F7", "DAD3D5", "E1DADC", "D5CFD0", "E9CCD3"]),
            (Preset::Graphite, ["E2E3E3", "F6F6F7", "EFEFF0", "FBFBFB", "F8F8F8", "D5D6D7", "DDDDDE", "D1D1D2", "D3D5D8"]),
        ];
        #[rustfmt::skip]
        let dark = [
            (Preset::Blue, ["2E2E2E", "202020", "292929", "1D1D1D", "2C2C2C", "383838", "3A3A3A", "444444", "365563"]),
            (Preset::Teal, ["303636", "222626", "2B3030", "1E2222", "2D3130", "394040", "3B4140", "444A4A", "335D59"]),
            (Preset::Violet, ["36343A", "262529", "302F33", "222124", "303033", "403E44", "403F43", "4A494D", "544D6A"]),
            (Preset::Amber, ["38352F", "282521", "322F2A", "23211E", "32302D", "423F39", "423F3B", "4C4944", "695230"]),
            (Preset::Rose, ["383334", "282425", "322D2E", "232021", "322F2F", "423D3E", "423E3F", "4C4748", "69464E"]),
            (Preset::Graphite, ["343435", "242525", "2E2E2F", "212121", "2F3030", "3E3E3F", "3E3F3F", "484849", "515559"]),
        ];
        #[rustfmt::skip]
        let bold = [
            (Preset::Blue, ["39515C", "2D434D"]),
            (Preset::Teal, ["375A57", "2B4A47"]),
            (Preset::Violet, ["534C65", "433E54"]),
            (Preset::Amber, ["645134", "534229"]),
            (Preset::Rose, ["64474E", "53393F"]),
            (Preset::Graphite, ["505356", "414446"]),
        ];
        let mut wrong = Vec::new();
        for (is_dark, table) in [(false, &light), (true, &dark)] {
            for (preset, want) in table {
                let p = preset.palette(is_dark, None);
                let (on, _) = mdshared_ui::tokens::selected(&p, false);
                let got = [
                    p.title, p.page, p.bar, p.field, p.popup, p.line, p.hover, p.press, on,
                ];
                for (k, (g, w)) in got.iter().zip(want).enumerate() {
                    if !near(*g, w) {
                        wrong.push(format!(
                            "{preset:?} dark={is_dark} role {k}: {} not {w}",
                            hex(*g)
                        ));
                    }
                }
            }
        }
        for (preset, [wash, band]) in bold {
            let p = preset.palette(true, None);
            let got = [mix(p.title, p.accent, WASH.0), mix(p.page, p.accent, BAND)];
            for (g, w) in got.iter().zip([wash, band]) {
                if !near(*g, w) {
                    wrong.push(format!("{preset:?} bold: {} not {w}", hex(*g)));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn any_enabled_backdrop_is_on() {
        for (s, on) in [
            ("on", Some(true)),
            ("mica", Some(true)),
            ("ACRYLIC", Some(true)),
            ("off", Some(false)),
            ("glass", None),
            ("", None),
        ] {
            assert_eq!(parse_backdrop(s), on, "{s}");
        }
        assert_eq!(backdrop(true), Backdrop::Mica);
        assert_eq!(backdrop(false), Backdrop::Off);
    }

    #[test]
    fn every_preset_reads_in_light_and_dark() {
        for p in Preset::ALL {
            for dark in [false, true] {
                let pal = p.palette(dark, Some(rgb(0xE81123)));
                assert_eq!(pal.dark, dark, "{p:?}");
                for (what, c, ground) in [
                    ("text on page", pal.text, pal.page),
                    ("text on bar", pal.text, pal.bar),
                    ("text on field", pal.text, pal.field),
                    ("text on popup", pal.text, pal.popup),
                ] {
                    let r = contrast(c, ground);
                    assert!(r >= 4.5, "{p:?} dark={dark}: {what} is {r:.2}");
                }
                let r = contrast(pal.accent, pal.page);
                assert!(r >= 4.5, "{p:?} dark={dark}: accent on page is {r:.2}");
                let r = contrast(pal.on_accent, pal.accent);
                assert!(r >= 4.5, "{p:?} dark={dark}: text on accent is {r:.2}");
            }
        }
    }

    /// Bold (always dark): the sidebar's labels read over the flat wash, its secondary text
    /// ([`wash_muted`], lifted by [`legible_muted`]) at 4.5 : 1 on the row as it is (plain,
    /// hovered, pressed, current), from the wash's top to its foot; the page's title and its
    /// summary (`Ui::heading`, lifted the same way) read over the band.
    #[test]
    fn bolds_wash_and_band_read_in_every_preset() {
        for p in Preset::ALL {
            for accent in [None, Some(rgb(0xE81123)), Some(rgb(0x0078D4))] {
                let pal = p.palette(true, accent);
                for i in 0..=20 {
                    let t = WASH.0 + (WASH.1 - WASH.0) * i as f32 / 20.0;
                    let ground = mix(pal.title, pal.accent, t);
                    let text = contrast(pal.text, ground);
                    assert!(
                        text >= 4.5,
                        "{p:?} {accent:?} wash at {t:.2}: text {text:.2}"
                    );
                    for row in rows(&pal, ground) {
                        let c = legible_muted(&pal, wash_muted(&pal), row);
                        let muted = contrast(c, row);
                        assert!(
                            muted >= 4.5,
                            "{p:?} {accent:?} wash at {t:.2}: secondary {muted:.2}"
                        );
                    }
                }
                let band = mix(pal.page, pal.accent, BAND);
                let text = contrast(pal.text, band);
                let muted = contrast(legible_muted(&pal, pal.muted, band), band);
                assert!(
                    text >= 4.5 && muted >= 4.5,
                    "{p:?} {accent:?} band: text {text:.2}, muted {muted:.2}"
                );
            }
        }
    }

    /// Over the backdrop (`glass::RAIL_TINT`) the rail is given `glass::rail_muted`: a count
    /// reads at 4.5 : 1 on the tint from its top to its foot, plain, hovered and pressed.
    #[test]
    fn the_frosted_sidebars_counts_read_on_every_unselected_row_state() {
        use mdshared_ui::cover::contrast;
        for p in Preset::ALL {
            for accent in [None, Some(rgb(0xE81123)), Some(rgb(0x0078D4))] {
                let pal = p.palette(true, accent);
                let muted = crate::glass::rail_muted(&pal);
                let (top, bottom) = crate::glass::RAIL_TINT;
                for i in 0..=20 {
                    let t = top + (bottom - top) * i as f32 / 20.0;
                    let ground = mix(pal.title, pal.accent, t);
                    for row in &rows(&pal, ground)[..3] {
                        let r = contrast(muted, *row);
                        assert!(r >= 4.5, "{p:?} {accent:?} tint at {t:.2}: {r:.2}");
                    }
                }
            }
        }
    }

    /// What a sidebar row's text can lie on over `ground`: the ground, hovered (the text at
    /// 6 %), pressed (10 %), and the current row's fill.
    fn rows(pal: &Palette, ground: Rgb) -> [Rgb; 4] {
        [
            ground,
            mix(ground, pal.text, 0.06),
            mix(ground, pal.text, 0.10),
            mdshared_ui::tokens::selected(pal, false).0,
        ]
    }

    /// Light and Dark (flat): the sidebar's secondary text (the Programs count, the collapse
    /// control) reads at 4.5 : 1 on every row state, and is plain `muted` where that already
    /// does (the mockup's colour).
    #[test]
    fn the_flat_sidebars_secondary_text_reads_in_every_preset() {
        for p in Preset::ALL {
            for dark in [false, true] {
                for accent in [None, Some(rgb(0xE81123)), Some(rgb(0x0078D4))] {
                    let pal = p.palette(dark, accent);
                    for row in rows(&pal, pal.title) {
                        let c = legible_muted(&pal, pal.muted, row);
                        let r = contrast(c, row);
                        assert!(r >= 4.5, "{p:?} dark={dark} {accent:?}: {r:.2}");
                        if contrast(pal.muted, row) >= 4.5 {
                            assert_eq!(c, pal.muted);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn presets_differ_and_windows_follows_the_system() {
        let red = rgb(0xC50F1F);
        let accents: Vec<Rgb> = Preset::ALL
            .iter()
            .map(|p| p.palette(false, Some(red)).accent)
            .collect();
        for (i, a) in accents.iter().enumerate() {
            for b in &accents[i + 1..] {
                assert_ne!(a, b);
            }
        }
        assert_eq!(Preset::Windows.palette(false, Some(red)).accent, red);
        assert_eq!(
            Preset::Windows.palette(true, None),
            Tokens::new(true).palette,
            "no system accent: the toolkit's own"
        );
    }
}
