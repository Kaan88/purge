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
//! What stays Purge's here, and why:
//! - **The rows' drawing** ([`draw`]). `Rail::draw` at `56dbab1` differs from the approved
//!   mockup (rev 4, `.rail`) and from step 2's review decisions: it sets the icon at the
//!   collapsed centre in both states (the mockup: 12 DIP in, so icon and label sit 4 DIP further
//!   left with labels), pads the top by its one `pad` (the mockup: 4 above, 8 at the sides), fills
//!   a hovered row with the palette's opaque `hover` (the mockup: the text colour at 6 % over
//!   whatever is beneath, Bold's wash included; under a contrast theme step 2 outlines it in
//!   Highlight), draws the counts and the collapse row in plain `muted` (step 2 lifts them to
//!   4.5 : 1 over what lies beneath, `look::legible_muted`), and its accent rule, filled count and
//!   collapse glyph differ by a pixel or two (18 high, a 16 high pill, a 15 px glyph in the
//!   mockup). Until the toolkit has those as `Look` opt-ins, Purge reads the rail's state and
//!   paints the rows as approved; the places come from the toolkit's layout.
//! - **Which row is hot, held or ringed.** The rows are declared as the window's controls
//!   (`screens::chrome`), so the pointer, the Tab order and the one-at-a-time labels of a
//!   collapsed rail (`screens::rail_tips`, DECISIONS step 2 fix rounds 1 to 3) work as for every
//!   other control; the rail's own press and hover are not used.
//! - **The label card beside a collapsed row** ([`Card`]): the toolkit's `Tip` has the label and
//!   the shortcut; 1.0's card also says what the page holds, a second line (the toolkit's
//!   `docs/features/purge-tk2-rail.md` leaves that line to the caller).

use mdshared_ui::gfx::{Face, Painter, Rect, Rgb, mix};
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
        .collapse_row(COLLAPSE_TIP, EXPAND_TIP)
        .with_id("purge.rail")
}

/// The rail's measures: the toolkit's defaults (200 and 64 wide, rows 36 high at radius 6 with
/// gaps of 2, the collapse row 30, 8 in from the sides and the foot) with 1.0's 16 px icons and
/// 13.5 px labels. `hc`: a contrast theme, whose selected row is the accent pair.
pub fn look(hc: bool) -> rail::Look {
    rail::Look {
        icon: 16.0,
        text: 13.5,
        high_contrast: hc,
        ..rail::Look::default()
    }
}

/// The mockup pads the rail 4 above the first row (`padding: 4px 8px 8px`); the toolkit's look
/// pads the top as the sides, 8. The rail is laid out in the sidebar raised by those 4, so the
/// rows come where the mockup has them and the foot stays where it is.
pub const TOP_PAD: f32 = 4.0;

/// Where the rail is laid out for the sidebar `area` (under the title row): see [`TOP_PAD`].
pub fn rows_area(area: Rect, look: &rail::Look) -> Rect {
    let lift = (look.pad - TOP_PAD).max(0.0);
    Rect::new(area.x, area.y - lift, area.w, area.h + lift)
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

/// The colour of `bg` at `y` in `area`; `None` for no background.
pub fn ground_at(bg: Background, area: Rect, y: f32) -> Option<Rgb> {
    match bg {
        Background::None => None,
        Background::Flat(c) => Some(c),
        Background::Wash { top, bottom } => {
            let t = ((y - area.y) / area.h.max(1.0)).clamp(0.0, 1.0);
            Some(mix(top, bottom, t))
        }
    }
}

/// Fills the sidebar's background (the toolkit's rail draws the same gradient).
pub fn draw_background(p: &mut Painter, area: Rect, bg: Background) {
    match bg {
        Background::None => {}
        Background::Flat(c) => p.fill(area, c),
        Background::Wash { top, bottom } => {
            p.fill(area, bottom);
            p.gradient(area, 0.0, top, bottom, mdshared_ui::gfx::Along::Y, 1.0);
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

/// Draws the rail's rows (`rows`, its layout this frame) over `bg` (laid already in `area`, the
/// sidebar): `state` says how the window shows each row (by the rail's row id); `hc` is a
/// contrast theme. Labels show while the sidebar is wider than half way between its two
/// widths, as the toolkit's rail draws them.
#[allow(clippy::too_many_arguments)] // the toolkit's draw(p, pal, area, look) and the window's state
pub fn draw(
    p: &mut Painter,
    pal: &Palette,
    r: &Rail,
    area: Rect,
    look: &rail::Look,
    bg: Background,
    rows: &[Rect],
    state: impl Fn(u32) -> RowState,
    hc: bool,
) {
    // Secondary text over Bold's wash is lifted to stay legible (`look::wash_muted`).
    let muted = match bg {
        Background::Wash { .. } => crate::look::wash_muted(pal),
        _ => pal.muted,
    };
    let labels = area.w > (look.wide + look.narrow) / 2.0;
    for (k, row) in rows.iter().enumerate() {
        let Some(rid) = r.id_at(k) else { break };
        let ctx = Row {
            r: *row,
            s: state(rid),
            under: ground_at(bg, area, row.cy()).unwrap_or(pal.title),
            muted,
            labels,
            // The collapsed row's centre, kept while the width animates, so an icon does not
            // jump when the labels go or come (the toolkit's rail keeps a fixed inset too).
            icon_x: row.x + look.narrow / 2.0 - look.pad,
            radius: look.radius,
            hc,
        };
        match r.items().get(k) {
            Some(item) => draw_item(p, pal, r, item, ctx),
            None if rid == COLLAPSE => draw_fold(p, pal, ctx),
            None => {}
        }
    }
}

/// One row's place, state and colours.
#[derive(Clone, Copy)]
struct Row {
    r: Rect,
    s: RowState,
    /// What lies beneath it.
    under: Rgb,
    muted: Rgb,
    labels: bool,
    /// Where the icon's centre sits without labels: the collapsed row's centre.
    icon_x: f32,
    radius: f32,
    hc: bool,
}

fn draw_item(p: &mut Painter, pal: &Palette, rail: &Rail, item: &Item, row: Row) {
    let r = row.r;
    let on = rail.selected() == Some(item.id());
    let (on_fill, on_ink) = mdshared_ui::tokens::selected(pal, row.hc);
    let ground = if on {
        p.rbox(r, row.radius, on_fill);
        // The 3 DIP accent rule at the leading edge, inset 9 above and below.
        let rule = Rect::new(r.x, r.y + 9.0, 3.0, (r.h - 18.0).max(0.0));
        p.rbox(rule, 1.5, if row.hc { on_ink } else { pal.accent });
        on_fill
    } else {
        hover(p, pal, row)
    };
    let ink = if on { on_ink } else { pal.text };
    let glyph = NAV
        .get(item.id() as usize)
        .map_or(mdshared_ui::glyph::SIDEBAR, |(d, _)| icon(*d));
    if !row.labels {
        p.icon(glyph, 16.0, row.icon_x, r.cy(), ink);
    } else {
        p.icon(glyph, 16.0, r.x + 20.0, r.cy(), ink);
        let face = if on { Face::Semibold } else { Face::Ui };
        // The counts as the mockup writes them (`P.length`): digits only.
        let badge = item.badge_of().map(|b| (b.count.to_string(), b.filled));
        let badge_w = match &badge {
            Some((n, _)) => p.measure(Face::Semibold, 11.5, n) + 24.0,
            None => 0.0,
        };
        p.text(
            face,
            13.5,
            r.x + 40.0,
            r.cy(),
            item.label(),
            ink,
            (r.w - 52.0 - badge_w).max(0.0),
        );
        match &badge {
            Some((n, false)) => {
                // Muted on the current row too (mockup `.rail .badge`), lifted only as far as
                // 4.5 : 1 on what is under it; a contrast theme's selected row has one ink.
                let c = if on && row.hc {
                    on_ink
                } else {
                    crate::look::legible_muted(pal, row.muted, ground)
                };
                p.text_right(Face::Ui, 11.5, r.right() - 12.0, r.cy(), n, c);
            }
            Some((n, true)) => {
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
    if row.s.ringed {
        mdshared_ui::focus::draw_ring(p, pal, r, row.radius);
    }
}

fn draw_fold(p: &mut Painter, pal: &Palette, row: Row) {
    let r = row.r;
    let ground = hover(p, pal, row);
    // Text: 4.5 : 1 on what is under it, like the count.
    let muted = crate::look::legible_muted(pal, row.muted, ground);
    let glyph = mdshared_ui::glyph::SIDEBAR;
    if !row.labels {
        p.icon(glyph, 15.0, row.icon_x, r.cy(), muted);
    } else {
        p.icon(glyph, 15.0, r.x + 19.5, r.cy(), muted);
        p.text(
            Face::Ui,
            13.5,
            r.x + 39.0,
            r.cy(),
            COLLAPSE_LABEL,
            muted,
            (r.w - 51.0).max(0.0),
        );
    }
    if row.s.ringed {
        mdshared_ui::focus::draw_ring(p, pal, r, row.radius);
    }
}

/// The filled badge's height (mockup `.rail .badge.live`: 11.5 px text at line-height 1.4).
const BADGE_H: f32 = 16.0;

/// A row's hover (or press) under the pointer, drawn over what is beneath; gives what its text
/// now lies on. The text colour at 6 % (10 % pressed); under a contrast theme, where so faint a
/// tint would not show, an outline in the system's Highlight colour (the toolkit's menu uses
/// Highlight too).
fn hover(p: &mut Painter, pal: &Palette, row: Row) -> Rgb {
    let (r, s, bg) = (row.r, row.s, row.under);
    if !s.hot {
        return bg;
    }
    if row.hc {
        p.frame(r, row.radius, bg, pal.accent);
        return bg;
    }
    let fill = mix(bg, pal.text, if s.down { 0.10 } else { 0.06 });
    p.rbox(r, row.radius, fill);
    fill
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
        let at = rows_area(area, &look);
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
        assert_eq!(fold.label, fold_words(true));
        assert_eq!(fold_words(true), "Expand sidebar");
        assert_eq!(fold_words(false), "Collapse sidebar");
    }

    #[test]
    fn the_wash_runs_from_top_to_bottom() {
        let bg = Background::Wash {
            top: [100, 0, 0],
            bottom: [0, 0, 0],
        };
        let area = Rect::new(0.0, 48.0, 64.0, 100.0);
        assert_eq!(ground_at(bg, area, 48.0), Some([100, 0, 0]));
        assert_eq!(ground_at(bg, area, 148.0), Some([0, 0, 0]));
        assert_eq!(
            ground_at(Background::Flat([1, 2, 3]), area, 70.0),
            Some([1, 2, 3])
        );
        assert_eq!(ground_at(Background::None, area, 70.0), None);
    }
}
