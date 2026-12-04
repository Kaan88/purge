//! The sidebar (docs/DESIGN_1_0.md "Shell and navigation"): the toolkit's navigation rail
//! (`mdshared_ui::rail`, TK-2) drawn in 1.0's approved look.
//!
//! The toolkit's [`Rail`] is the model: the four places and the collapse row, the selected
//! place, the collapsed state, the rows' places ([`Rail::layout`]), the keyboard's walk along
//! them ([`Rail::key`]), the width that moves between 200 and 64 on the animator and jumps under
//! reduced motion ([`Rail::width`]), what a collapsed row's label says and where it stands
//! ([`Rail::tip`]), and the tab list a screen reader reads ([`Rail::a11y`]). One rail lives in
//! the view for the whole run (its width's animation is named by it); each frame [`sync`] gives
//! it the selected page, the counts and the collapsed state from the model.
//!
//! The toolkit draws the rows (`Rail::draw` with the TK-2b `Look` opt-ins, [`look`]); Purge hands
//! it how the window shows each row this frame (hot, held, ringed: `screens::chrome`).
//!
//! What stays Purge's here, and why:
//! - **Which row is hot, held or ringed.** The rows are declared as the window's controls
//!   (`screens::chrome`), so the pointer, the Tab order and the one-at-a-time labels of a
//!   collapsed rail (`screens::rail_tips`, DECISIONS step 2 fix rounds 1 to 3) work as for every
//!   other control; the rail is told the result before it draws.
//! - **The sidebar's background over a frosted window** ([`draw_background`]): the toolkit's rail
//!   draws its background and its rows in one call, but the frost mark must come between them
//!   (it marks what lies under the rows), so while the window is frosted Purge lays the
//!   background itself and the rail draws rows only (TOOLKIT_REQUESTS TK-2d).
//! - **The label card beside a collapsed row** ([`Card`]): the toolkit's `Tip` has the label and
//!   the shortcut; 1.0's card also says what the page holds, a second line (the toolkit's
//!   `docs/features/purge-tk2-rail.md` leaves that line to the caller).

use mdshared_ui::gfx::{Face, Painter, Rect};
use mdshared_ui::overlay::{Bubble, Side, draw_keycaps};
use mdshared_ui::rail::{self, COLLAPSE, Item, Rail};
use mdshared_ui::theme::Palette;

pub use mdshared_ui::rail::Background;

use crate::model::{Dest, Model};
use crate::ui::{Id, id};

/// The collapse row's words while the rail is labelled and while it is collapsed: its tooltip,
/// and what [`Rail::tip`] gives for it.
pub const COLLAPSE_TIP: &str = "Collapse sidebar";
pub const EXPAND_TIP: &str = "Expand sidebar";
/// What the collapse row says beside its glyph, with labels (mockup `.fold`).
pub const COLLAPSE_LABEL: &str = "Collapse";
/// The same row's label while the sidebar is collapsed (the toolkit names it for its tip).
pub const EXPAND_LABEL: &str = "Expand";
/// Its accessible name (the mockup's `aria-label`); the expanded state says which way it is.
pub const COLLAPSE_NAME: &str = "Collapse or expand sidebar";
/// The author of the rail's tab list in the accessibility tree (its AutomationId).
pub const LIST_AUTHOR: &str = "NavView";

/// The sidebar's four places and their automation ids, in the rail's order: a place's row id
/// in the toolkit's rail is its index here. Uninstall keeps the old pipeline page's id; the old
/// Leftovers and Quarantine pages are parts of Uninstall and History now, reached by their
/// places' own buttons, `--page` and the palette's aliases.
pub const NAV: [(Dest, &str); 4] = [
    (Dest::Programs, "NavPrograms"),
    (Dest::Uninstall, "NavQueue"),
    (Dest::History, "NavHistory"),
    (Dest::Settings, "NavSettings"),
];

/// The sidebar's collapse control.
pub const NAV_COLLAPSE: Id = id("NavCollapse");

/// The rail's row id of the window's control `c` (a place's tab or the collapse control).
pub fn row_of(c: Id) -> Option<u32> {
    if c == NAV_COLLAPSE {
        return Some(COLLAPSE);
    }
    NAV.iter().position(|(_, n)| c == id(n)).map(|k| k as u32)
}

/// The window's control for the rail's row `row`.
pub fn ctl_of(row: u32) -> Option<Id> {
    if row == COLLAPSE {
        return Some(NAV_COLLAPSE);
    }
    NAV.get(row as usize).map(|(_, n)| id(n))
}

/// A place's glyph.
pub fn icon(dest: Dest) -> &'static str {
    use mdshared_ui::glyph;
    match dest {
        Dest::Programs => glyph::OUTLINE,
        Dest::Uninstall => glyph::DELETE,
        Dest::History => glyph::RECENT,
        Dest::Settings => glyph::GEAR,
    }
}

/// The rail of the four places, Settings at the foot, and the collapse row.
pub fn new() -> Rail {
    let items = NAV
        .iter()
        .enumerate()
        .map(|(k, (dest, _))| {
            let item = Item::new(k as u32, icon(*dest), dest.title()).shortcut(dest.shortcut());
            if *dest == Dest::Settings {
                item.at_foot()
            } else {
                item
            }
        })
        .collect();
    Rail::new(items)
        .collapse_row(COLLAPSE_LABEL, EXPAND_LABEL)
        .with_id("purge.rail")
}

/// The rail's measures: the toolkit's defaults (200 and 64 wide, rows 36 high at radius 6 with
/// gaps of 2, the collapse row 30, 8 in from the sides and the foot) with 1.0's 16 px icons and
/// 13.5 px labels, and the mockup's `.rail` through the toolkit's opt-ins (TK-2b): the icon 12 in,
/// 4 above the first row, a hover that is the text colour at 6 % over the wash (an outline under
/// a contrast theme), counts and the collapse row lifted to 4.5 : 1, an 18 high rule, a 16 high
/// pill and 11.5 px counts, a 15 px collapse glyph. `hc`: a contrast theme, whose selected row
/// is the accent pair. The background is not here: [`with_background`].
pub fn look(hc: bool) -> rail::Look {
    rail::Look {
        icon: 16.0,
        text: 13.5,
        high_contrast: hc,
        ..rail::Look::default()
    }
    .with_icon_inset(12.0)
    .with_pad_top(4.0)
    .with_translucent_hover()
    .with_muted_floor(4.5)
    .with_rule_inset(9.0)
    .with_pill_h(16.0)
    .with_count_text(11.5)
    .with_fold_icon(15.0)
}

/// `look` with the background the rail itself draws: `bg` unless the window is `frosted`, where
/// the sidebar's background is Purge's (see the module's notes) and the rail draws rows only.
pub fn with_background(mut look: rail::Look, bg: Background, frosted: bool) -> rail::Look {
    look.background = if frosted { Background::None } else { bg };
    look
}

/// Gives the rail what this frame shows: the page selected, the counts and the collapsed state.
pub fn sync(r: &mut Rail, m: &Model, collapsed: bool) {
    for (k, (dest, _)) in NAV.iter().enumerate() {
        let badge = m.badge(*dest).map(|(n, filled)| {
            if filled {
                rail::Badge::accent(n)
            } else {
                rail::Badge::muted(n)
            }
        });
        if r.items().get(k).map(Item::badge_of) != Some(badge) {
            r.set_badge(k as u32, badge);
        }
    }
    r.set_selected(m.page.dest().index() as u32);
    if r.collapsed() != collapsed {
        r.set_collapsed(collapsed);
    }
}

/// Fills the sidebar's background (the toolkit's rail draws the same gradient).
pub fn draw_background(p: &mut Painter, area: Rect, bg: Background) {
    if let Background::Flat(c) = bg {
        p.fill(area, c);
    } else if let Background::Wash { top, bottom } = bg {
        p.fill(area, bottom);
        p.gradient(area, 0.0, top, bottom, mdshared_ui::gfx::Along::Y, 1.0);
    }
}

/// The card beside a collapsed row: the toolkit's tip (the row's place and shortcut) with the
/// place's name as the title and, under it, what the page holds now.
#[derive(Clone, Debug, PartialEq)]
pub struct Card {
    pub title: &'static str,
    pub shortcut: String,
    pub status: String,
    /// The toolkit's anchor: the row stretched to the rail's edge.
    pub anchor: Rect,
}

impl Card {
    /// The card for the place `dest` from the rail's tip of its row.
    pub fn of(tip: rail::Tip, dest: Dest, status: String) -> Card {
        Card {
            title: dest.title(),
            shortcut: tip.shortcut,
            status,
            anchor: tip.anchor,
        }
    }

    /// Draws the card 4 right of the rail's edge (12 beyond the row, as step 2 placed it): the
    /// name with its keycaps, and under it what the page holds. Returns the card's rectangle.
    /// `within` is where it may go (under the title row).
    pub fn draw(&self, p: &mut Painter, pal: &Palette, within: Rect) -> Rect {
        let tw = p.measure(Face::Semibold, 13.0, self.title);
        let sw = p.measure(Face::Ui, 12.0, &self.status);
        let w = (tw + 86.0).max(sw + 28.0).max(190.0);
        let h = 54.0;
        let y = (self.anchor.cy() - h / 2.0).clamp(within.y + 4.0, within.bottom() - h - 8.0);
        let r = Rect::new(self.anchor.right() + 4.0, y.round(), w.ceil(), h);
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

/// The collapse row's tooltip `text` beside the row `anchor` (what a press does, the rail's tip
/// of the row). Returns where it is.
pub fn fold_tip(
    p: &mut Painter,
    pal: &Palette,
    text: &str,
    anchor: Rect,
    within: Rect,
    t: f32,
) -> Rect {
    let tip = Bubble::tip_beside(p, text, anchor, within, 240.0, Side::Right, 8.0);
    tip.draw_presence(p, pal, t);
    tip.rect()
}

/// The collapse row's tooltip while the rail is `collapsed` or not: what a press does.
pub fn fold_words(collapsed: bool) -> &'static str {
    if collapsed { EXPAND_TIP } else { COLLAPSE_TIP }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rail() -> Rail {
        let mut r = new();
        r.set_selected(0);
        r.set_badge(0, Some(rail::Badge::muted(27)));
        r
    }

    #[test]
    fn rows_stack_where_the_mockup_has_them() {
        let r = rail();
        let look = look(false);
        let area = Rect::new(0.0, 48.0, 200.0, 652.0);
        let at = area;
        let rows = r.layout(at, &look);
        assert_eq!(rows.len(), 5);
        // 4 below the title row, 8 in from the sides, 36 high with gaps of 2.
        assert_eq!(rows[0], Rect::new(8.0, 52.0, 184.0, 36.0));
        assert_eq!(rows[1].y, 90.0, "36 and a gap of 2");
        // The collapse row 30 high, 8 above the foot; Settings 2 above it.
        assert_eq!(rows[4], Rect::new(8.0, 700.0 - 8.0 - 30.0, 184.0, 30.0));
        assert_eq!(rows[3].bottom(), rows[4].y - 2.0);
        assert_eq!(r.id_at(3), Some(3), "Settings, at the foot");
        assert_eq!(r.id_at(4), Some(COLLAPSE));
        assert_eq!(r.hit(at, &look, 100.0, 70.0), Some(0));
        assert_eq!(r.hit(at, &look, 100.0, 89.0), None, "the gap");
        assert_eq!(r.hit(at, &look, 100.0, 680.0), Some(COLLAPSE));
    }

    #[test]
    fn rows_and_controls_map_both_ways() {
        for (k, (_, name)) in NAV.iter().enumerate() {
            assert_eq!(row_of(id(name)), Some(k as u32));
            assert_eq!(ctl_of(k as u32), Some(id(name)));
        }
        assert_eq!(row_of(NAV_COLLAPSE), Some(COLLAPSE));
        assert_eq!(ctl_of(COLLAPSE), Some(NAV_COLLAPSE));
        assert_eq!(row_of(id("SortButton")), None);
    }

    #[test]
    fn collapsing_keeps_the_selection_and_the_rest_width() {
        let mut r = rail();
        let look = look(false);
        assert_eq!(r.rest_width(&look), 200.0);
        r.set_collapsed(true);
        assert_eq!(r.rest_width(&look), 64.0);
        assert_eq!(r.selected(), Some(0));
        let rows = r.layout(Rect::new(0.0, 48.0, 64.0, 652.0), &look);
        assert!(rows.iter().all(|row| row.w == 48.0));
        assert!(!r.set_selected(COLLAPSE), "the collapse row is no place");
        assert_eq!(r.selected(), Some(0));
    }

    #[test]
    fn keys_walk_every_row_and_the_collapse_row_last() {
        use mdshared_ui::keys::KeyName;
        use mdshared_ui::rail::Outcome;
        let mut r = rail();
        r.focus(Some(2));
        assert_eq!(r.key(&KeyName::Down), Outcome::Moved);
        assert_eq!(r.focused(), Some(3), "on to the foot");
        assert_eq!(r.key(&KeyName::Down), Outcome::Moved);
        assert_eq!(r.focused(), Some(COLLAPSE));
        assert_eq!(r.key(&KeyName::Down), Outcome::Moved);
        assert_eq!(r.focused(), Some(COLLAPSE), "no wrap");
        assert_eq!(r.key(&KeyName::Home), Outcome::Moved);
        assert_eq!(r.focused(), Some(0));
        assert_eq!(r.selected(), Some(0), "the arrows choose nothing");
    }

    #[test]
    fn tips_only_when_collapsed_and_the_card_keeps_the_place() {
        let mut r = rail();
        let look = look(false);
        let area = Rect::new(0.0, 48.0, 64.0, 652.0);
        assert_eq!(r.tip(area, &look, 0), None);
        r.set_collapsed(true);
        let tip = r.tip(area, &look, 0).expect("a tip");
        assert_eq!(tip.label, "Programs, 27");
        assert_eq!(tip.shortcut, "Ctrl+1");
        let card = Card::of(tip, Dest::Programs, "27 entries".into());
        assert_eq!(card.title, "Programs");
        assert_eq!(
            card.anchor.right(),
            64.0,
            "the anchor reaches the rail's edge"
        );
        let fold = r.tip(area, &look, COLLAPSE).expect("the collapse row's");
        assert_eq!(
            fold.label, EXPAND_LABEL,
            "the row's own words; the tooltip is fold_words"
        );
        assert_eq!(fold_words(true), "Expand sidebar");
        assert_eq!(fold_words(false), "Collapse sidebar");
    }
}
