//! TK-2 seam: the sidebar that collapses from labels to icons (docs/TOOLKIT_REQUESTS.md TK-2,
//! docs/DESIGN_1_0.md "Shell and navigation"). Replace this module with the toolkit's `rail` when
//! the pin has it; until then it is the request's API, made of parts the pin has: the row fills
//! (`pane::draw_row_fill`'s colours), the painter's gradient for Bold's wash, its keycaps
//! (`overlay::draw_keycaps`) and a tooltip beside a rectangle (`overlay::Bubble::tip_beside`).
//!
//! What the placeholder leaves to the window (`screens::chrome`, `app`) and the toolkit's rail
//! will take over: the controls' declaration (`Ui::reg`, a tab each, the collapse row an
//! expander), the pointer and the keys (the window's own press, release and focus handling, the
//! arrows through [`Rail::step`]), and the accessibility tree (a tab list, `app::build_tree`).
//! The width jumps between the two measures: the toolkit's rail animates it (and jumps under
//! reduced motion); here a width that moved would move the content card under a page switch's
//! held picture, so the window cancels the switch instead (`screens::draw`).

use mdshared_ui::gfx::{Along, Face, Painter, Rect, Rgb, mix};
use mdshared_ui::overlay::{Bubble, Side, draw_keycaps};
use mdshared_ui::theme::Palette;

/// A row's number: a muted count (Programs), or a filled accent badge (Uninstall while a run is
/// live).
#[derive(Clone, Debug, PartialEq)]
pub enum Badge {
    Count(String),
    Filled(String),
}

impl Badge {
    fn text(&self) -> &str {
        match self {
            Badge::Count(s) | Badge::Filled(s) => s,
        }
    }
}

/// One row of the rail.
#[derive(Clone, Debug, PartialEq)]
pub struct Item {
    pub id: &'static str,
    pub glyph: &'static str,
    pub label: &'static str,
    /// Its keys, for the label beside a collapsed icon ("Ctrl+1").
    pub shortcut: String,
    /// What it holds now, in a few words, for that label ("27 entries · 2 selected").
    pub status: String,
    pub badge: Option<Badge>,
    /// Pinned to the foot of the rail, above the collapse row.
    pub foot: bool,
}

impl Item {
    pub fn new(id: &'static str, glyph: &'static str, label: &'static str) -> Item {
        Item {
            id,
            glyph,
            label,
            shortcut: String::new(),
            status: String::new(),
            badge: None,
            foot: false,
        }
    }

    pub fn badge(mut self, badge: Option<Badge>) -> Item {
        self.badge = badge;
        self
    }

    pub fn at_foot(mut self) -> Item {
        self.foot = true;
        self
    }

    pub fn shortcut(mut self, keys: String) -> Item {
        self.shortcut = keys;
        self
    }

    pub fn status(mut self, status: String) -> Item {
        self.status = status;
        self
    }

    /// Its accessible name: the label and the badge ("Programs, 27").
    pub fn name(&self) -> String {
        match &self.badge {
            Some(b) => format!("{}, {}", self.label, b.text()),
            None => self.label.to_string(),
        }
    }
}

/// The collapse row at the foot: its id and its words.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Collapse {
    pub id: &'static str,
    /// What the row says with labels ("Collapse").
    pub label: &'static str,
    /// Its accessible name ("Collapse or expand sidebar").
    pub name: &'static str,
}

impl Collapse {
    /// Its tooltip: what a press does now.
    pub fn tip(collapsed: bool) -> &'static str {
        if collapsed {
            "Expand sidebar"
        } else {
            "Collapse sidebar"
        }
    }
}

/// What lies behind the rows: the title colour, or Bold's wash from `top` to `bottom`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Background {
    Flat(Rgb),
    Wash { top: Rgb, bottom: Rgb },
}

impl Background {
    /// The colour at `y` of `area`.
    fn at(self, area: Rect, y: f32) -> Rgb {
        match self {
            Background::Flat(c) => c,
            Background::Wash { top, bottom } => {
                let t = ((y - area.y) / area.h.max(1.0)).clamp(0.0, 1.0);
                mix(top, bottom, t)
            }
        }
    }
}

/// The rail's measures (DESIGN_1_0 "Tokens", Shell).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RailLook {
    pub labelled_w: f32,
    pub icons_w: f32,
    pub row_h: f32,
    pub radius: f32,
    /// The collapse row's height.
    pub fold_h: f32,
    /// Padding: top, sides, bottom; and the gap between rows.
    pub pad_top: f32,
    pub pad_side: f32,
    pub pad_bottom: f32,
    pub gap: f32,
}

impl Default for RailLook {
    fn default() -> RailLook {
        RailLook {
            labelled_w: 200.0,
            icons_w: 64.0,
            row_h: 36.0,
            radius: 6.0,
            fold_h: 30.0,
            pad_top: 4.0,
            pad_side: 8.0,
            pad_bottom: 8.0,
            gap: 2.0,
        }
    }
}

/// How the window shows a row this frame.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct RowState {
    pub hot: bool,
    pub down: bool,
    /// The keyboard is on it, with the ring showing.
    pub ringed: bool,
}

/// Where a key moves the selection to ([`Rail::step`]).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Step {
    Up,
    Down,
    Home,
    End,
}

/// The rail: its rows, which is selected, and whether it shows icons only.
#[derive(Clone, Debug)]
pub struct Rail {
    items: Vec<Item>,
    collapse: Option<Collapse>,
    collapsed: bool,
    selected: Option<&'static str>,
}

impl Rail {
    pub fn new(items: Vec<Item>) -> Rail {
        Rail {
            items,
            collapse: None,
            collapsed: false,
            selected: None,
        }
    }

    /// The one optional collapse row, last at the foot.
    pub fn with_collapse(mut self, c: Collapse) -> Rail {
        self.collapse = Some(c);
        self
    }

    pub fn set_collapsed(&mut self, collapsed: bool) {
        self.collapsed = collapsed;
    }

    pub fn collapsed(&self) -> bool {
        self.collapsed
    }

    /// Its width. The toolkit's rail moves it on the animator; this one jumps (module note).
    pub fn width(&self, look: &RailLook) -> f32 {
        if self.collapsed {
            look.icons_w
        } else {
            look.labelled_w
        }
    }

    pub fn selected(&self) -> Option<&'static str> {
        self.selected
    }

    pub fn set_selected(&mut self, id: &'static str) {
        if self.items.iter().any(|i| i.id == id) {
            self.selected = Some(id);
        }
    }

    pub fn items(&self) -> &[Item] {
        &self.items
    }

    pub fn collapse(&self) -> Option<Collapse> {
        self.collapse
    }

    /// Each row's place in `area` (the rail under the title row), in the rows' order, then the
    /// collapse row's: the top rows from the top, the foot rows above the collapse row at the
    /// foot.
    pub fn layout(&self, area: Rect, look: &RailLook) -> Vec<(&'static str, Rect)> {
        let x = area.x + look.pad_side;
        let w = (area.w - 2.0 * look.pad_side).max(0.0);
        let mut out = Vec::with_capacity(self.items.len() + 1);
        let mut y = area.y + look.pad_top;
        for i in self.items.iter().filter(|i| !i.foot) {
            out.push((i.id, Rect::new(x, y, w, look.row_h)));
            y += look.row_h + look.gap;
        }
        let mut foot = area.bottom() - look.pad_bottom;
        let fold = self.collapse.map(|c| {
            foot -= look.fold_h;
            let r = (c.id, Rect::new(x, foot, w, look.fold_h));
            foot -= look.gap;
            r
        });
        let feet: Vec<&Item> = self.items.iter().filter(|i| i.foot).collect();
        let mut at = foot - feet.len() as f32 * (look.row_h + look.gap) + look.gap;
        for i in feet {
            out.push((i.id, Rect::new(x, at, w, look.row_h)));
            at += look.row_h + look.gap;
        }
        out.extend(fold);
        out
    }

    /// The row (or the collapse row) at `x, y`. The window hit-tests its declared controls in
    /// this placeholder (module note); the toolkit's rail answers this itself.
    #[allow(dead_code)]
    pub fn hit(&self, area: Rect, look: &RailLook, x: f32, y: f32) -> Option<&'static str> {
        self.layout(area, look)
            .into_iter()
            .find(|(_, r)| r.contains(x, y))
            .map(|(id, _)| id)
    }

    /// The row a key moves to from `from`: the rows in the order they are drawn (the foot rows
    /// last), Home and End to the ends; `None` past an end.
    pub fn step(&self, from: &str, step: Step) -> Option<&'static str> {
        let order: Vec<&'static str> = self
            .items
            .iter()
            .filter(|i| !i.foot)
            .chain(self.items.iter().filter(|i| i.foot))
            .map(|i| i.id)
            .collect();
        let at = order.iter().position(|id| *id == from)?;
        match step {
            Step::Up => at.checked_sub(1).map(|i| order[i]),
            Step::Down => order.get(at + 1).copied(),
            Step::Home => order.first().copied(),
            Step::End => order.last().copied(),
        }
    }

    /// Draws the rows (`layout`'s) over `bg` (laid already, [`Rail::draw_background`]): `state`
    /// says how the window shows each row; `hc` is a contrast theme (the selected row in its
    /// own colours).
    #[allow(clippy::too_many_arguments)] // the toolkit's draw(p, pal, area, look) and the seam's
    pub fn draw(
        &self,
        p: &mut Painter,
        pal: &Palette,
        area: Rect,
        look: &RailLook,
        bg: Background,
        rows: &[(&'static str, Rect)],
        state: impl Fn(&'static str) -> RowState,
        hc: bool,
    ) {
        // Secondary text over Bold's wash is lifted to stay legible (`look::wash_muted`).
        let muted = match bg {
            Background::Flat(_) => pal.muted,
            Background::Wash { .. } => crate::look::wash_muted(pal),
        };
        for (id, r) in rows {
            let s = state(id);
            let under = bg.at(area, r.cy());
            if let Some(item) = self.items.iter().find(|i| i.id == *id) {
                self.draw_item(p, pal, *r, item, s, (under, muted), look, hc);
            } else if let Some(c) = self.collapse.filter(|c| c.id == *id) {
                self.draw_fold(p, pal, *r, c, s, (under, muted), look, hc);
            }
        }
    }

    /// Fills the rail's background.
    pub fn draw_background(p: &mut Painter, area: Rect, bg: Background) {
        match bg {
            Background::Flat(c) => p.fill(area, c),
            Background::Wash { top, bottom } => {
                p.fill(area, bottom);
                p.gradient(area, 0.0, top, bottom, Along::Y, 1.0);
            }
        }
    }

    #[allow(clippy::too_many_arguments)] // one row's place, state and colours
    fn draw_item(
        &self,
        p: &mut Painter,
        pal: &Palette,
        r: Rect,
        item: &Item,
        s: RowState,
        (bg, muted): (Rgb, Rgb),
        look: &RailLook,
        hc: bool,
    ) {
        let on = self.selected == Some(item.id);
        let (on_fill, on_ink) = mdshared_ui::tokens::selected(pal, hc);
        let ground = if on {
            p.rbox(r, look.radius, on_fill);
            // The 3 DIP accent rule at the leading edge, inset 9 above and below.
            let rule = Rect::new(r.x, r.y + 9.0, 3.0, (r.h - 18.0).max(0.0));
            p.rbox(rule, 1.5, if hc { on_ink } else { pal.accent });
            on_fill
        } else {
            hover(p, pal, r, bg, s, look, hc)
        };
        let ink = if on { on_ink } else { pal.text };
        if self.collapsed {
            p.icon(item.glyph, 16.0, r.cx(), r.cy(), ink);
        } else {
            p.icon(item.glyph, 16.0, r.x + 20.0, r.cy(), ink);
            let face = if on { Face::Semibold } else { Face::Ui };
            let badge_w = match &item.badge {
                Some(b) => p.measure(Face::Semibold, 11.5, b.text()) + 24.0,
                None => 0.0,
            };
            p.text(
                face,
                13.5,
                r.x + 40.0,
                r.cy(),
                item.label,
                ink,
                (r.w - 52.0 - badge_w).max(0.0),
            );
            match &item.badge {
                Some(Badge::Count(n)) => {
                    // Muted on the current row too (mockup `.rail .badge`), lifted only as far
                    // as 4.5 : 1 on what is under it; a contrast theme's selected row has one ink.
                    let c = if on && hc {
                        on_ink
                    } else {
                        crate::look::legible_muted(pal, muted, ground)
                    };
                    p.text_right(Face::Ui, 11.5, r.right() - 12.0, r.cy(), n, c);
                }
                Some(Badge::Filled(n)) => {
                    // The mockup's `.badge.live`: 11.5 px at line-height 1.4, padding 0 6.
                    let w = (p.measure(Face::Semibold, 11.5, n) + 12.0)
                        .max(BADGE_H)
                        .round();
                    let b = Rect::new(
                        r.right() - 12.0 - w,
                        (r.cy() - BADGE_H / 2.0).round(),
                        w,
                        BADGE_H,
                    );
                    p.rbox(b, BADGE_H / 2.0, pal.accent);
                    p.text_center(Face::Semibold, 11.5, b, n, pal.on_accent);
                }
                None => {}
            }
        }
        if s.ringed {
            mdshared_ui::focus::draw_ring(p, pal, r, look.radius);
        }
    }

    #[allow(clippy::too_many_arguments)] // one row's place, state and colours
    fn draw_fold(
        &self,
        p: &mut Painter,
        pal: &Palette,
        r: Rect,
        c: Collapse,
        s: RowState,
        (bg, muted): (Rgb, Rgb),
        look: &RailLook,
        hc: bool,
    ) {
        let ground = hover(p, pal, r, bg, s, look, hc);
        // Text: 4.5 : 1 on what is under it, like the count.
        let muted = crate::look::legible_muted(pal, muted, ground);
        let glyph = mdshared_ui::glyph::SIDEBAR;
        if self.collapsed {
            p.icon(glyph, 15.0, r.cx(), r.cy(), muted);
        } else {
            p.icon(glyph, 15.0, r.x + 19.5, r.cy(), muted);
            p.text(
                Face::Ui,
                13.5,
                r.x + 39.0,
                r.cy(),
                c.label,
                muted,
                (r.w - 51.0).max(0.0),
            );
        }
        if s.ringed {
            mdshared_ui::focus::draw_ring(p, pal, r, look.radius);
        }
    }

    /// The label beside a collapsed row: its name, its shortcut and what it holds now, and the
    /// row it stands beside. `None` with labels shown, or for no such row.
    pub fn tip(&self, id: &str, rows: &[(&'static str, Rect)]) -> Option<Tip> {
        if !self.collapsed {
            return None;
        }
        let item = self.items.iter().find(|i| i.id == id)?;
        let anchor = rows.iter().find(|(r, _)| *r == id)?.1;
        Some(Tip {
            title: item.label,
            shortcut: item.shortcut.clone(),
            status: item.status.clone(),
            anchor,
        })
    }
}

/// The filled badge's height (mockup `.rail .badge.live`: 11.5 px text at line-height 1.4).
const BADGE_H: f32 = 16.0;

/// A row's hover (or press) under the pointer, drawn over `bg`; gives what its text now lies on.
/// The text colour at 6 % (10 % pressed); under a contrast theme, where so faint a tint would not
/// show, an outline in the system's Highlight colour (the toolkit's menu uses Highlight too).
fn hover(
    p: &mut Painter,
    pal: &Palette,
    r: Rect,
    bg: Rgb,
    s: RowState,
    look: &RailLook,
    hc: bool,
) -> Rgb {
    if !s.hot {
        return bg;
    }
    if hc {
        p.frame(r, look.radius, bg, pal.accent);
        return bg;
    }
    let fill = mix(bg, pal.text, if s.down { 0.10 } else { 0.06 });
    p.rbox(r, look.radius, fill);
    fill
}

/// What [`Rail::tip`] gives: the toolkit's rail hands these to `Bubble::tip_beside`.
#[derive(Clone, Debug, PartialEq)]
pub struct Tip {
    pub title: &'static str,
    pub shortcut: String,
    pub status: String,
    pub anchor: Rect,
}

impl Tip {
    /// The card beside the row: the name with its keycaps, and under it what the page holds.
    /// Returns the card's rectangle. `within` is where it may go (under the title row).
    pub fn draw(&self, p: &mut Painter, pal: &Palette, within: Rect) -> Rect {
        let tw = p.measure(Face::Semibold, 13.0, self.title);
        let sw = p.measure(Face::Ui, 12.0, &self.status);
        let w = (tw + 86.0).max(sw + 28.0).max(190.0);
        let h = 54.0;
        let y = (self.anchor.cy() - h / 2.0).clamp(within.y + 4.0, within.bottom() - h - 8.0);
        let r = Rect::new(self.anchor.right() + 12.0, y.round(), w.ceil(), h);
        p.shadow(r, 8.0, pal.dark);
        p.frame(r, 8.0, pal.popup, pal.popup_line);
        p.text(
            Face::Semibold,
            13.0,
            r.x + 14.0,
            r.y + 18.0,
            self.title,
            pal.text,
            tw + 2.0,
        );
        p.text(
            Face::Ui,
            12.0,
            r.x + 14.0,
            r.y + 37.0,
            &self.status,
            crate::look::legible_muted(pal, pal.muted, pal.popup),
            r.w - 28.0,
        );
        draw_keycaps(
            p,
            pal,
            Rect::new(r.x, r.y + 7.0, r.w - 2.0, 22.0),
            &self.shortcut,
        );
        r
    }

    /// What a reader says of it.
    pub fn said(&self) -> String {
        format!("{}: {}. {}", self.title, self.status, self.shortcut)
    }
}

/// The collapse row's tooltip, beside it ("Expand sidebar"), as the toolkit's tooltip. Returns
/// where it is.
pub fn fold_tip(
    p: &mut Painter,
    pal: &Palette,
    anchor: Rect,
    within: Rect,
    collapsed: bool,
    t: f32,
) -> Rect {
    let tip = Bubble::tip_beside(
        p,
        Collapse::tip(collapsed),
        anchor,
        within,
        240.0,
        Side::Right,
        8.0,
    );
    tip.draw_presence(p, pal, t);
    tip.rect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rail() -> Rail {
        let mut r = Rail::new(vec![
            Item::new("A", "", "Programs").badge(Some(Badge::Count("27".into()))),
            Item::new("B", "", "Uninstall").badge(Some(Badge::Filled("2".into()))),
            Item::new("C", "", "History"),
            Item::new("D", "", "Settings").at_foot(),
        ])
        .with_collapse(Collapse {
            id: "F",
            label: "Collapse",
            name: "Collapse or expand sidebar",
        });
        r.set_selected("A");
        r
    }

    #[test]
    fn rows_stack_at_the_top_and_the_foot() {
        let r = rail();
        let look = RailLook::default();
        let area = Rect::new(0.0, 48.0, 200.0, 652.0);
        let rows = r.layout(area, &look);
        let ids: Vec<&str> = rows.iter().map(|(id, _)| *id).collect();
        assert_eq!(ids, ["A", "B", "C", "D", "F"]);
        assert_eq!(rows[0].1, Rect::new(8.0, 52.0, 184.0, 36.0));
        assert_eq!(rows[1].1.y, 90.0, "36 and a gap of 2");
        // The collapse row 30 high, 8 above the foot; Settings 2 above it.
        assert_eq!(rows[4].1, Rect::new(8.0, 700.0 - 8.0 - 30.0, 184.0, 30.0));
        assert_eq!(rows[3].1.bottom(), rows[4].1.y - 2.0);
        assert_eq!(r.hit(area, &look, 100.0, 70.0), Some("A"));
        assert_eq!(r.hit(area, &look, 100.0, 89.0), None, "the gap");
        assert_eq!(r.hit(area, &look, 100.0, 680.0), Some("F"));
    }

    #[test]
    fn collapsing_keeps_the_selection_and_narrows_the_rows() {
        let mut r = rail();
        let look = RailLook::default();
        assert_eq!(r.width(&look), 200.0);
        r.set_collapsed(true);
        assert_eq!(r.width(&look), 64.0);
        assert_eq!(r.selected(), Some("A"));
        let rows = r.layout(Rect::new(0.0, 48.0, 64.0, 652.0), &look);
        assert!(rows.iter().all(|(_, row)| row.w == 48.0));
        r.set_selected("nothing");
        assert_eq!(r.selected(), Some("A"), "an unknown id changes nothing");
    }

    #[test]
    fn keys_walk_the_rows_in_drawn_order() {
        let r = rail();
        assert_eq!(r.step("A", Step::Down), Some("B"));
        assert_eq!(r.step("C", Step::Down), Some("D"), "on to the foot");
        assert_eq!(r.step("D", Step::Down), None);
        assert_eq!(r.step("A", Step::Up), None);
        assert_eq!(r.step("C", Step::Home), Some("A"));
        assert_eq!(r.step("A", Step::End), Some("D"));
        assert_eq!(
            r.step("F", Step::Down),
            None,
            "the collapse row is not a tab"
        );
    }

    #[test]
    fn names_carry_the_badge_and_tips_only_when_collapsed() {
        let mut r = rail();
        assert_eq!(r.items()[0].name(), "Programs, 27");
        assert_eq!(r.items()[2].name(), "History");
        let area = Rect::new(0.0, 48.0, 64.0, 652.0);
        let rows = r.layout(area, &RailLook::default());
        assert_eq!(r.tip("A", &rows), None);
        r.set_collapsed(true);
        let tip = r.tip("A", &rows).expect("a tip");
        assert_eq!(tip.title, "Programs");
        assert_eq!(tip.anchor, rows[0].1);
        assert_eq!(r.tip("F", &rows), None);
        assert_eq!(Collapse::tip(true), "Expand sidebar");
        assert_eq!(Collapse::tip(false), "Collapse sidebar");
    }

    #[test]
    fn the_wash_runs_from_top_to_bottom() {
        let bg = Background::Wash {
            top: [100, 0, 0],
            bottom: [0, 0, 0],
        };
        let area = Rect::new(0.0, 48.0, 64.0, 100.0);
        assert_eq!(bg.at(area, 48.0), [100, 0, 0]);
        assert_eq!(bg.at(area, 148.0), [0, 0, 0]);
        assert_eq!(Background::Flat([1, 2, 3]).at(area, 70.0), [1, 2, 3]);
    }
}
