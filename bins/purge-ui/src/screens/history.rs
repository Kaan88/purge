//! The History page (docs/DESIGN_1_0.md "History and retention", 1.0 UI plan step 5; mockup rev 4
//! `historyPage`): the header, the quarantine's storage as one compact card, the notices, the
//! Timeline | List choice, the timeline of the cleanups (the toolkit's TK-22) or their list, and
//! under it the items of the selected cleanup beside its "Restore from this point" pane.
//!
//! Fed by `purge-ui-model`'s `HistoryModel` (the cleanups, their items, the restore) and
//! `VaultModel` (what the quarantine holds, per volume, and what is past its retention).
//! The body under the header scrolls as one page (`View::page_scroll`); the items card scrolls
//! inside it when it is longer than its row.

use mdshared_ui::a11y::{self, accesskit};
use mdshared_ui::controls::display::{
    STATUS_BADGE_H, StatusBadge, StatusTone, draw_status_badge, status_badge_width,
};
use mdshared_ui::controls::stackbar;
use mdshared_ui::gfx::{Face, Painter, Rect};
use mdshared_ui::glyph;
use mdshared_ui::infobar::{InfoFill, Severity as InfoSeverity, severity_colors_with};
use mdshared_ui::pane::draw_row_fill;
use mdshared_ui::segments;
use mdshared_ui::theme::Palette;
use mdshared_ui::timeline::{self, Hit as TlHit, Layout, Parts, Point, Timeline};
use purge_model::exec::session::SessionId;
use purge_rpc::methods::ItemKind;
use purge_ui_model::history::{HistoryChip, HistoryEntry, HistoryRow, HistorySession, text};
use purge_ui_model::info_bar::{InfoBar as ModelBar, Severity};
use purge_ui_model::leftovers::format_size;
use purge_ui_model::vault::VaultBarAction;
use purge_ui_model::vault::text as vte;

use super::model_bars;
use crate::bars::Pane;
use crate::model::Model;
use crate::ui::{BUTTON_H, Id, Key, Role, Style, Ui, id, within};
use crate::view::View;
use std::time::Instant;

/// The timeline's one focus stop (the strip; its Earlier and Later buttons are for the pointer
/// and for UI Automation, as the toolkit leaves the keyboard to the strip).
pub const TIMELINE: Id = Id("HTimeline", 0);
/// The Timeline | List choice: `Id(VIEW, 1)` is Timeline, `2` List.
pub const VIEW: &str = "HView";
/// The author id the toolkit's timeline nodes are named from.
pub const TL_AUTHOR: &str = "History";

const ROW_H: f32 = 48.0;
const ITEM_H: f32 = 46.0;
const ITEM_ALERT_H: f32 = 18.0;
/// The mockup's `.split` columns: the items beside the pane, 330 wide (290 below 900, stacked
/// below 640, as its container queries say).
const PANE_W: f32 = 330.0;
const PANE_W_NARROW: f32 = 290.0;
/// The least height of the row of items and pane (`min-height: 230px`).
const SPLIT_MIN_H: f32 = 230.0;
/// The timeline card's padding (`padding: 8px 10px`).
const TL_PAD_X: f32 = 10.0;
const TL_PAD_Y: f32 = 8.0;

/// What the History page keeps between frames: the toolkit's timeline, the points it was last
/// given, where it was drawn, the chosen view and the pane's height.
pub struct HistState {
    pub tl: Timeline<SessionId>,
    pub wheel_deadline: Option<Instant>,
    points: Vec<Point<SessionId>>,
    /// The timeline as the last frame laid it out (with the glide applied): what a pointer event
    /// is judged by. `None` while the page shows the list or no cleanups.
    pub layout: Option<Layout>,
    /// The list instead of the timeline.
    pub list: bool,
    /// The pane's own height as the last frame drew it: the row of items and pane is at least
    /// that tall, so the pane is never cut (one frame behind a change of its content).
    pane_h: f32,
}

impl HistState {
    pub fn new() -> HistState {
        HistState {
            tl: Timeline::new()
                .snap_to_columns(true)
                .button_names("Earlier", "Later"),
            wheel_deadline: None,
            points: Vec::new(),
            layout: None,
            list: false,
            pane_h: 0.0,
        }
    }
}

impl Default for HistState {
    fn default() -> HistState {
        HistState::new()
    }
}

/// Adds the toolkit's nodes and clips their bounds to the page as well as the strip.
/// Keep the options in the tree so a reader can still reveal them.
pub fn timeline_tree(
    tree: &mut a11y::Tree,
    tl: &Timeline<SessionId>,
    layout: &Layout,
    viewport: Rect,
) -> (accesskit::NodeId, accesskit::NodeId) {
    let group = tl.a11y(tree, layout, "Cleanup points", TL_AUTHOR);
    let list = a11y::id(&format!("{TL_AUTHOR}List"));
    let mut nodes = vec![group];
    let mut focus = list;
    let clip = a11y::bounds(viewport);
    while let Some(id) = nodes.pop() {
        if let Some(node) = tree.get_mut(id) {
            nodes.extend_from_slice(node.children());
            if node.is_selected() == Some(true) {
                focus = id;
            }
            if let Some(bounds) = node.bounds() {
                let visible = bounds.intersect(clip);
                if visible.is_empty() {
                    node.clear_bounds();
                } else {
                    node.set_bounds(visible);
                }
            }
        }
    }
    (group, focus)
}

fn chip_tone(chip: HistoryChip) -> StatusTone {
    match chip {
        HistoryChip::Undoable => StatusTone::Info,
        HistoryChip::Caution => StatusTone::Warning,
        HistoryChip::Neutral => StatusTone::Neutral,
    }
}

/// The mockup's `stateChip` words: a cleanup that can be put back is "Available".
fn chip_word(s: &HistorySession) -> &str {
    if s.state == text::UNDOABLE {
        "Available"
    } else {
        s.state
    }
}

/// The chip's glyph, so the state never rests on colour: the warning for an interrupted
/// cleanup, the half mark for a partly put back one, the undo arrow for one that can be put back.
fn chip_icon(s: &HistorySession) -> &'static str {
    if s.interrupted {
        glyph::WARN
    } else if s.state == text::STATE_PARTLY_PUT_BACK {
        glyph::HALF
    } else if s.chip == HistoryChip::Undoable {
        glyph::UNDO
    } else {
        glyph::CHECK
    }
}

fn history_badge(s: &HistorySession) -> (StatusBadge<'_>, &'static str) {
    let icon = chip_icon(s);
    (
        StatusBadge::new(chip_word(s), chip_tone(s.chip)).glyph(icon),
        icon,
    )
}

pub(crate) fn draw_history_badge(
    p: &mut Painter,
    pal: &Palette,
    rect: Rect,
    badge: StatusBadge<'_>,
    icon: Option<&str>,
    high_contrast: bool,
) {
    if badge.tone() != StatusTone::Info || high_contrast {
        draw_status_badge(p, pal, rect, badge, high_contrast);
        return;
    }

    // Keep the fixed Information token until StatusBadge accepts InfoFill.
    let colours = severity_colors_with(InfoSeverity::Info, pal, false, InfoFill::Fixed);
    p.frame(rect, rect.h / 2.0, colours.fill, colours.line);
    let old = p.clip(rect);
    let mut x = rect.x + 8.0;
    if let Some(icon) = icon {
        p.icon(icon, 12.0, x + 6.0, rect.cy(), colours.ink);
        x += 16.0;
    }
    p.text(
        Face::Ui,
        11.5,
        x,
        rect.cy(),
        badge.label(),
        colours.ink,
        (rect.right() - 8.0 - x).max(0.0),
    );
    p.restore(old);
}

/// A chip with its glyph and words, centred in `room` (the timeline's chip row), or the words
/// alone when the glyph does not fit.
fn state_chip(ui: &mut Ui, room: Rect, s: &HistorySession) {
    let (mut badge, icon) = history_badge(s);
    let mut icon = Some(icon);
    let mut width = status_badge_width(ui.p, badge);
    if width > room.w {
        badge = StatusBadge::new(badge.label(), badge.tone());
        icon = None;
        width = status_badge_width(ui.p, badge).min(room.w);
    }
    let rect = Rect::new(
        room.cx() - width / 2.0,
        room.cy() - STATUS_BADGE_H / 2.0,
        width,
        STATUS_BADGE_H,
    );
    draw_history_badge(ui.p, &ui.pal, rect, badge, icon, ui.hc);
}

/// "1 cleanup", "6 cleanups".
fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The day a point is dated by: "1 Dec", with the year once it is not this one.
fn point_date(s: &HistorySession, this_year: i64) -> String {
    if s.local.year == this_year {
        s.local.d_mmm()
    } else {
        s.local.d_mmm_yyyy()
    }
}

/// What a reader says for a cleanup: when, what, how it stands.
fn spoken(s: &HistorySession) -> String {
    format!(
        "{} {}, {}, {}",
        s.local.d_mmmm(),
        s.time,
        s.name,
        chip_word(s)
    )
}

/// The cleanups, oldest first: the order of the timeline and of the list.
fn chronological(m: &Model) -> Vec<usize> {
    let sessions = m.history.page.sessions();
    let mut order: Vec<usize> = (0..sessions.len()).collect();
    order.sort_by_key(|&i| (sessions[i].started, i));
    order
}

/// Gives the timeline the cleanups as points when they changed, and the page's selection.
fn sync_points(m: &Model, st: &mut HistState, order: &[usize]) {
    let page = &m.history.page;
    let this_year = m.history.clock.today().year;
    let points: Vec<Point<SessionId>> = order
        .iter()
        .filter_map(|&i| page.sessions().get(i))
        .map(|s| {
            Point::new(s.id.clone(), point_date(s, this_year), s.name.clone()).spoken(spoken(s))
        })
        .collect();
    if st.points != points {
        st.tl.set_points(points.clone());
        st.points = points;
    }
    if let Some(sel) = page.selected()
        && st.tl.selected_key() != Some(&sel.id)
    {
        st.tl.select_key(&sel.id);
    }
}

pub fn draw(ui: &mut Ui, m: &Model, v: &mut View, content: Rect) {
    let lk = ui.look;
    let h = &m.history;
    let page = &h.page;
    let left = content.x + lk.margin;
    let right = content.right() - lk.margin;
    let w = right - left;

    let y = content.y + super::HEAD_CY;
    let sessions = page.sessions();
    let label = if sessions
        .iter()
        .any(|s| s.held && s.holds_files.is_none() && s.holds_backups.is_none())
    {
        "Refresh retention and recovery"
    } else {
        "Check for interrupted cleanups"
    };
    let bw = ui.button_w(label, Some(glyph::RELOAD));
    let sub = if sessions.is_empty() {
        String::new()
    } else {
        format!(
            "{} \u{b7} {} can be put back",
            count(sessions.len(), "cleanup", "cleanups"),
            h.undoable()
        )
    };
    ui.heading(
        left,
        y,
        m.page.title(),
        id("SubtitleText"),
        &sub,
        w - bw - 16.0,
    );
    ui.button(
        id("CheckInterrupted"),
        Rect::new(right - bw, y - BUTTON_H / 2.0, bw, BUTTON_H),
        label,
        Style::Subtle,
        Some(glyph::RELOAD),
        m.pages_idle(),
    );

    let top = content.y + super::BODY_TOP;
    let view = Rect::new(
        content.x,
        top,
        content.w,
        (content.bottom() - 8.0 - top).max(0.0),
    );
    v.hist.layout = None;
    v.left_area = Rect::default();
    if let Some((title, detail, retry)) = page.state_panel() {
        let y = bars(ui, m, left, top, w);
        state_panel(
            ui,
            Rect::new(left, y, w, content.bottom() - 16.0 - y),
            title,
            &detail,
            retry,
        );
        v.page_area = Rect::default();
        return;
    }

    // The body: one page that scrolls under the header. Its height is the one the last frame
    // measured, so a change of content settles on the frame after.
    v.page_area = view;
    let first = ui.ctls.len();
    let off = v
        .page_scroll
        .offset(ui.cx.anim(), "history-page-scroll", v.page_content, view.h);
    let saved = ui.hit_clip.replace(view);
    let old = ui.clip(view);
    let order = chronological(m);
    sync_points(m, &mut v.hist, &order);
    let mut tips: Vec<super::Tip> = Vec::new();
    let mut y = top - off;
    y = storage(ui, m, left, y, w) + 10.0;
    y = bars(ui, m, left, y, w);
    y = toolbar(ui, v, left, y, w) + 10.0;
    y = if v.hist.list {
        list_card(ui, m, v, Rect::new(left, y, w, 0.0), &order) + 14.0
    } else {
        timeline_card(ui, m, v, Rect::new(left, y, w, 0.0), &mut tips) + 14.0
    };
    // The row of items and pane fills what is left of the view, and is never shorter than its
    // own minimum or than the pane it holds.
    let room = (view.bottom() - 12.0 - y).max(0.0);
    let split_h = room.max(SPLIT_MIN_H).max(v.hist.pane_h);
    let (end, choice) = split(ui, m, v, Rect::new(left, y, w, split_h));
    y += split_h + 12.0;
    ui.p.restore(old);
    ui.hit_clip = saved;
    let content_h = (y - split_h + end + 12.0).max(y) - (top - off);
    if (content_h - v.page_content).abs() > 0.5 {
        v.page_content = content_h;
        ui.cx.request_redraw_all();
    }
    if (end - v.hist.pane_h).abs() > 0.5 {
        v.hist.pane_h = end;
        ui.cx.request_redraw_all();
    }
    super::reveal_ringed(ui, first, view, off, &mut v.page_scroll, v.page_content);
    super::quarantine::reveal_delete_choice(ui, m, v, choice, off);
    ui.scrollbar(
        Pane::Page,
        "history-page-bar",
        Rect::new(view.x, view.y + 2.0, view.w - 3.0, view.h - 4.0),
        v.page_content,
        view.h,
        off,
        false,
    );
    super::choose_tip(ui, v, &tips);
}

/// Loading, empty, or the error with Retry: the page's state instead of the list.
fn state_panel(ui: &mut Ui, r: Rect, title: &str, detail: &str, retry: bool) {
    let pal = ui.pal;
    let x = r.x + 24.0;
    let w = r.w - 48.0;
    let dh = if detail.is_empty() {
        0.0
    } else {
        ui.p.paragraph_height(Face::Ui, 13.0, w, detail) + 12.0
    };
    let card_h = 70.0 + dh + if retry { BUTTON_H + 12.0 } else { 0.0 };
    let card = Rect::new(r.x, r.y, r.w, card_h);
    ui.card(card);
    ui.reg(id("StatePanel"), card, Role::Text, title, false);
    let loading = title == text::READING_HISTORY;
    let ty = card.y + 36.0;
    if loading {
        ui.progress(
            id("LoadingRing"),
            Rect::new(x, card.y + 16.0, w.min(240.0), 3.0),
            None,
            title,
        );
    } else {
        ui.p.icon(glyph::RECENT, 18.0, x + 9.0, ty, pal.muted);
    }
    let tx = if loading { x } else { x + 28.0 };
    ui.text(
        id("StateTitle"),
        Face::Semibold,
        15.0,
        tx,
        ty,
        title,
        pal.text,
        w,
    );
    let mut dy = ty + 18.0;
    if !detail.is_empty() {
        let dh = ui.p.paragraph(Face::Ui, 13.0, x, dy, w, detail, pal.muted);
        ui.reg(
            id("StateDetail"),
            Rect::new(x, dy, w, dh),
            Role::Text,
            detail,
            false,
        );
        dy += dh + 12.0;
    }
    if retry {
        let bw = ui.button_w("Retry", None);
        ui.button(
            id("StateRetry"),
            Rect::new(x, dy, bw, BUTTON_H),
            "Retry",
            Style::Standard,
            None,
            true,
        );
    }
}

// ---- the quarantine's storage ---------------------------------------------------------------

/// What the storage line says of what is held, from the quarantine model: the bold figure and
/// the rest of the line.
fn storage_line(m: &Model) -> (String, String) {
    use purge_ui_model::programs::overview::VaultFacts;
    match m.quarantine.facts() {
        VaultFacts::Ready {
            bytes,
            cleanups,
            reclaimable,
        } => {
            let eligible = if reclaimable > 0 {
                format!("{} eligible for deletion", format_size(reclaimable))
            } else {
                "nothing eligible for deletion".to_string()
            };
            (
                format_size(bytes),
                format!(
                    " held \u{b7} {} \u{b7} {eligible}",
                    count(cleanups, "cleanup", "cleanups")
                ),
            )
        }
        VaultFacts::Busy => (
            "\u{2026}".to_string(),
            " the quarantine is being changed".into(),
        ),
        VaultFacts::Reading => ("\u{2026}".to_string(), " reading what is held".into()),
        VaultFacts::Unreadable => (
            "\u{2013}".to_string(),
            " what is held could not be read".into(),
        ),
    }
}

/// The bytes a cleanup holds on the volume with this root.
fn on_volume(b: &purge_ui_model::vault::VaultBatch, root: &str) -> u64 {
    b.usage
        .iter()
        .filter(|u| u.root.eq_ignore_ascii_case(root))
        .fold(0u64, |sum, u| sum.saturating_add(u.bytes))
}

/// One volume's line of the storage card: its words, its parts (held, past retention, other)
/// as weights and its cap.
struct Drive {
    label: String,
    parts: [f32; 3],
    cap: f32,
}

/// The one compact storage card (`store` in the mockup): held bytes, cleanups and what is
/// eligible for deletion, each volume against its cap, and the ways into the store. Opening it
/// changes nothing: every action asks in the Purge security prompt. Returns the y under it.
fn storage(ui: &mut Ui, m: &Model, x: f32, y: f32, w: f32) -> f32 {
    let pal = ui.pal;
    let q = &m.quarantine;
    let page = &q.page;
    let (big, rest) = storage_line(m);
    let cap_w = ui.p.measure(Face::Semibold, 11.0, "QUARANTINE STORAGE");
    let big_w = ui.p.measure(Face::Semibold, 18.0, &big);
    let rest_w = ui.p.measure(Face::Ui, 13.0, &rest);
    let left_w = cap_w.max(big_w + 4.0 + rest_w);

    // Each volume: its icon, "C: 1.2 MB of 10.0 GB limit" and its bar, the held part solid, the
    // part past retention hatched, the rest of the cap bare track.
    let drives: Vec<Drive> = page
        .volumes()
        .iter()
        .map(|vol| {
            let mut held = 0u64;
            let mut eligible = 0u64;
            for b in page.batches() {
                let bytes = on_volume(b, &vol.root);
                if b.expired {
                    eligible = eligible.saturating_add(bytes);
                } else {
                    held = held.saturating_add(bytes);
                }
            }
            let other = vol.used.saturating_sub(held.saturating_add(eligible));
            Drive {
                label: format!("{} {}", vol.root.trim_end_matches('\\'), vol.used_text),
                parts: [held as f32, eligible as f32, other as f32],
                cap: vol.cap as f32,
            }
        })
        .collect();
    let text_w = drives
        .iter()
        .map(|d| ui.p.measure(Face::Ui, 12.0, &d.label))
        .fold(0.0_f32, f32::max);
    let drives_w = if drives.is_empty() {
        0.0
    } else {
        22.0 + 8.0 + text_w + 8.0 + 110.0
    };
    let drives_h = if drives.is_empty() {
        0.0
    } else {
        drives.len() as f32 * 22.0 + (drives.len() - 1) as f32 * 3.0
    };

    let idle = m.pages_idle();
    let review = page.review_button();
    let list = [
        (
            id("ReviewButton"),
            "Review eligible items",
            Style::Standard,
            Some(glyph::CLOCK),
            review.enabled && idle,
        ),
        (
            id("EmptyQuarantineButton"),
            purge_ui_model::vault::text::EMPTY_QUARANTINE,
            Style::Standard,
            Some(glyph::DELETE),
            page.can_empty() && idle,
        ),
        (
            id("OpenStorage"),
            "Quarantined items\u{2026}",
            Style::Subtle,
            Some(glyph::BOX),
            true,
        ),
    ];
    let widths: Vec<f32> = list.iter().map(|b| ui.button_w(b.1, b.3)).collect();
    let actions_w: f32 = widths.iter().sum::<f32>() + 8.0 * (list.len() - 1) as f32;

    // One row when it all fits, else the actions wrap to their own row (`flex-wrap`).
    let inner = w - 32.0;
    let gaps = 20.0 * (1 + usize::from(!drives.is_empty())) as f32;
    let one_row = left_w + drives_w + actions_w + gaps <= inner;
    let row1_h = 44.0_f32.max(drives_h);
    let h = 20.0
        + if one_row {
            row1_h.max(BUTTON_H)
        } else {
            row1_h + 10.0 + BUTTON_H
        };
    let card = Rect::new(x, y, w, h);
    ui.card(card);
    ui.reg(
        id("StorageCard"),
        card,
        Role::Text,
        &format!("Quarantine storage: {big}{rest}"),
        false,
    );
    let (cx, cy) = (card.x + 16.0, card.y + 10.0);
    ui.p.text(
        Face::Semibold,
        11.0,
        cx,
        cy + 7.0,
        "QUARANTINE STORAGE",
        pal.muted,
        left_w,
    );
    let bw =
        ui.p.text(Face::Semibold, 18.0, cx, cy + 28.0, &big, pal.text, left_w);
    ui.p.text(
        Face::Ui,
        13.0,
        cx + bw + 4.0,
        cy + 29.0,
        &rest,
        pal.muted,
        (left_w - bw - 4.0).max(0.0),
    );
    let dx = cx + left_w + 20.0;
    for (k, d) in drives.iter().enumerate() {
        let ry = cy + k as f32 * 25.0 + 11.0;
        ui.p.icon(glyph::DRIVE, 14.0, dx + 7.0, ry, pal.muted);
        ui.p.text(
            Face::Ui,
            12.0,
            dx + 30.0,
            ry,
            &d.label,
            pal.muted,
            text_w + 2.0,
        );
        let bar_h = 4.0;
        let bar = Rect::new(dx + 30.0 + text_w + 8.0, ry - bar_h / 2.0, 110.0, bar_h);
        let names = ["Held", "Eligible for deletion", "Other"];
        let values = d.parts.map(|b| format_size(b as u64));
        let fills = [pal.accent, pal.warn, pal.muted];
        let sp: Vec<stackbar::Part> = (0..3)
            .map(|i| {
                let part = stackbar::Part::new(d.parts[i], fills[i], names[i], &values[i]);
                if i == 1 { part.hatched() } else { part }
            })
            .collect();
        // The cap is the whole bar: what is not held is bare track, which with the text
        // ("1.2 MB of 10.0 GB limit") says how much room is left; a contrast theme outlines it.
        let look = stackbar::StackLook::default()
            .height(bar_h)
            .track(pal.hover)
            .high_contrast(ui.hc)
            .whole(d.cap.max(1.0));
        stackbar::draw_with(ui.p, &pal, bar, &sp, &look);
        ui.reg(
            Id("StorageBar", k as u32 + 1),
            bar,
            Role::Image,
            &format!("{}. {}", d.label, stackbar::describe(None, &sp)),
            false,
        );
    }
    let (ax, ay) = if one_row {
        (
            card.right() - 16.0 - actions_w,
            card.y + (h - BUTTON_H) / 2.0,
        )
    } else {
        (card.x + 16.0, card.y + 10.0 + row1_h + 10.0)
    };
    let mut bx = ax;
    for ((bid, label, style, icon, enabled), bw) in list.into_iter().zip(widths) {
        ui.button(
            bid,
            Rect::new(bx, ay, bw, BUTTON_H),
            label,
            style,
            icon,
            enabled,
        );
        bx += bw + 8.0;
    }
    let review_tip = if idle {
        review.tooltip
    } else {
        Some(vte::REVIEW_WAIT)
    };
    if let Some(tip) = review_tip
        && let Some(c) = ui
            .ctls
            .iter_mut()
            .rev()
            .find(|c| c.id == id("ReviewButton"))
    {
        // A disabled button says why in its name: it shows no tooltip.
        c.label = format!("Review eligible items, {tip}");
    }
    card.bottom()
}

/// The retention notice (the mockup's "Expiring item" and "Past retention" scenes): what is
/// eligible for deletion and since when, never a deadline for putting back, and that nothing is
/// deleted without the user's approval. `None` when nothing is past or near its retention.
fn retention_notice(m: &Model) -> Option<ModelBar<VaultBarAction>> {
    let q = &m.quarantine;
    let page = &q.page;
    if page.busy() {
        return None;
    }
    let day = |t| q.clock.local(t).d_mmm();
    let expired: Vec<_> = page.expired_batches().collect();
    let bar = |title: String, body: String| ModelBar::new(Severity::Warning, title, body, false);
    if let [b] = expired.as_slice() {
        let mut dates = Vec::new();
        if b.holds_files == Some(true) && b.file_days == 0 {
            dates.push(format!("Files became eligible on {}.", day(b.file_expiry)));
        }
        if b.holds_backups == Some(true) && b.backup_days == 0 {
            dates.push(format!(
                "Undo backups became eligible on {}.",
                day(b.backup_expiry)
            ));
        }
        let title = if dates.is_empty() {
            format!("{} · check what is eligible for deletion", b.name)
        } else {
            format!("{} · eligible for deletion", b.name)
        };
        dates.push(
            "Held items remain available for recovery. Purge asks before deleting anything.".into(),
        );
        return Some(bar(title, dates.join(" ")));
    }
    if expired.len() > 1 {
        return Some(bar(
            format!("Review deletion eligibility for {} cleanups", expired.len()),
            "Held items remain available for recovery. Review eligible items checks what is due, and Purge asks before deleting anything.".to_string(),
        ));
    }
    let (b, kind, expiry) = page
        .batches()
        .iter()
        .filter(|b| b.expiring)
        .flat_map(|b| {
            [
                (b.holds_files, b, "files", b.file_expiry, b.file_days),
                (
                    b.holds_backups,
                    b,
                    "undo backups",
                    b.backup_expiry,
                    b.backup_days,
                ),
            ]
        })
        .filter(|(held, _, _, _, days)| {
            *held == Some(true) && *days <= purge_ui_model::vault::WARN_DAYS
        })
        .map(|(_, b, kind, expiry, _)| (b, kind, expiry))
        .min_by_key(|(_, _, expiry)| *expiry)?;
    Some(bar(
        format!(
            "{} · {kind} become eligible for deletion on {}",
            b.name,
            day(expiry)
        ),
        "Held items remain available for recovery. Purge asks before deleting anything.".into(),
    ))
}

/// The notices under the storage card: the retention notice, the quarantine's own (reading, an
/// error, a prompt waited for, a result) and the history's (a restore's answer, an error). The
/// recovery of an interrupted cleanup is that cleanup's own pane. Returns the y under them.
fn bars(ui: &mut Ui, m: &Model, left: f32, mut y: f32, w: f32) -> f32 {
    let h = &m.history;
    let mut shown = 0u32;
    for (k, bar) in h.page.bars().iter().enumerate() {
        let said = format!("{} {}", bar.title, bar.message);
        if bar.action.is_some() || (bar.closable && h.dismissed.contains(&said)) {
            continue;
        }
        let host = Id("InfoBarHost", shown);
        shown += 1;
        // Its own ids: "BarClose" is the Uninstall page's (UI-REVIEW1 S3).
        let close = Some(Id("HBarClose", k as u32 + 1));
        y = model_bars::bar(ui, host, left, y, w, bar, close, &[]) + 8.0;
        if let Some(cid) = close {
            ui.key(cid, Key::Bar(said));
        }
    }
    // Another cleanup was interrupted: its chip says so in the strip, and this says what to do.
    let q = &m.quarantine.page;
    let selected_interrupted = h.page.selected().is_some_and(|s| s.interrupted);
    let mut notices: Vec<ModelBar<VaultBarAction>> = Vec::new();
    if q.interrupted() > 0 && !selected_interrupted {
        notices.push(ModelBar::new(
            Severity::Warning,
            vte::INTERRUPTED_TITLE,
            "Choose it in the timeline to resume it or roll it back. Both ask in the Purge security prompt first.",
            false,
        ));
    }
    notices.extend(retention_notice(m));
    for bar in notices.iter().chain(q.bars().iter().filter(|b| {
        !matches!(
            b.action,
            Some(VaultBarAction::OpenHistory | VaultBarAction::Review)
        )
    })) {
        let host = Id("InfoBarHost", shown);
        shown += 1;
        y = model_bars::bar(ui, host, left, y, w, bar, None, &[]) + 8.0;
    }
    y
}

// ---- the view choice and the timeline -------------------------------------------------------

/// "Cleanups" and the Timeline | List choice (`toolbar`). Returns the y under it.
fn toolbar(ui: &mut Ui, v: &View, left: f32, y: f32, w: f32) -> f32 {
    let pal = ui.pal;
    let views = [
        segments::Segment::new("Timeline"),
        segments::Segment::new("List"),
    ];
    let vw = segments::bar_width_with(ui.p, &views);
    let cy = y + segments::SEGMENT_H / 2.0;
    ui.text(
        id("CleanupsTitle"),
        Face::Semibold,
        13.5,
        left,
        cy,
        "Cleanups",
        pal.text,
        200.0,
    );
    let hovered = (1..=2).position(|k| ui.hot(Id(VIEW, k)));
    let chosen = usize::from(v.hist.list);
    let rects = segments::draw_selector_animated_with(
        ui.p,
        &pal,
        ui.cx.anim(),
        "history-view",
        Rect::new(left + w - vw, y, vw, segments::SEGMENT_H),
        &views,
        Some(chosen),
        hovered,
    );
    for (k, r) in rects.iter().enumerate() {
        let vid = Id(VIEW, k as u32 + 1);
        ui.reg(
            vid,
            *r,
            Role::Segment {
                on: k == chosen,
                group: "View",
            },
            views[k].label(),
            true,
        );
        ui.ring(vid, *r, 4.0);
    }
    y + segments::SEGMENT_H
}

/// A cleanup's tile: the program's own icon when the inventory has it, else its initial.
fn session_tile(ui: &mut Ui, m: &Model, r: Rect, name: &str) {
    match m.programs.all.iter().find(|p| p.name == name) {
        Some(p) => super::programs::icon_tile(ui, r, p, false),
        None => super::programs::name_tile(ui, r, name, ""),
    }
}

/// The timeline card: the toolkit's strip of dated points, one per cleanup, each with the
/// program's tile on the line and its state chip beneath. A title longer than its column is cut
/// by the strip; its whole is the point's accessible name and, under the pointer, a tip.
/// Returns the y under the card.
fn timeline_card(ui: &mut Ui, m: &Model, v: &mut View, r: Rect, tips: &mut Vec<super::Tip>) -> f32 {
    let pal = ui.pal;
    let card = Rect::new(r.x, r.y, r.w, timeline::HEIGHT + 2.0 * TL_PAD_Y);
    ui.card(card);
    let mut area = Rect::new(
        card.x + TL_PAD_X,
        card.y + TL_PAD_Y,
        card.w - 2.0 * TL_PAD_X,
        timeline::HEIGHT,
    );
    // Size the viewport in whole columns so both edges align after the toolkit snaps.
    let columns = v.hist.tl.points().len();
    let whole =
        ((area.w - Timeline::<SessionId>::width_for(0)) / timeline::MIN_COLUMN).floor() as usize;
    if whole > 0 && whole < columns {
        let width = Timeline::<SessionId>::width_for(whole);
        let centred = area.x + (area.w - width) / 2.0;
        area.x = (centred * ui.p.scale).round() / ui.p.scale;
        area.w = width;
    }
    let layout = v.hist.tl.layout(area);
    let layout = v.hist.tl.glided(layout, ui.cx.anim(), "history-strip");
    v.hist.layout = Some(layout);
    ui.reg(TIMELINE, layout.strip, Role::List, "Cleanup points", true);
    let look = timeline::Look {
        focused: ui.ringed(TIMELINE),
        high_contrast: ui.hc,
    };
    let card_fill = ui.card_fill();
    let mut drawn: Vec<(usize, Parts)> = Vec::new();
    timeline::draw_timeline(
        ui.p,
        &pal,
        &v.hist.tl,
        &layout,
        card_fill,
        look,
        |_, i, parts| drawn.push((i, *parts)),
    );
    // The tile on each marker and the chip under each title, clipped to the strip as the
    // toolkit's own drawing is.
    let old = ui.clip(Rect::new(
        layout.strip.x,
        layout.strip.y - 4.0,
        layout.strip.w,
        layout.strip.h + 8.0,
    ));
    let sessions = m.history.page.sessions();
    for (i, parts) in &drawn {
        let Some(point) = v.hist.tl.points().get(*i) else {
            continue;
        };
        let Some(s) = sessions.iter().find(|s| s.id == point.key) else {
            continue;
        };
        session_tile(ui, m, parts.marker, &s.name);
        state_chip(ui, parts.chip, s);
    }
    ui.p.restore(old);
    // The whole name of a point whose title the column cut, and the names of the two buttons,
    // under the pointer.
    let mut tip: Option<(Id, Rect, String)> = None;
    match v.hist.tl.hovered() {
        TlHit::Point(i) => {
            if let Some(point) = v.hist.tl.points().get(i) {
                let parts = layout.parts(i);
                if ui.p.measure(Face::Semibold, 12.5, &point.title) > parts.title.w + 0.5 {
                    tip = Some((
                        Id("HPointTip", i as u32 + 1),
                        within(parts.column, layout.strip),
                        point.title.clone(),
                    ));
                }
            }
        }
        TlHit::Earlier => tip = Some((Id("HEarlierTip", 0), layout.earlier, "Earlier".into())),
        TlHit::Later => tip = Some((Id("HLaterTip", 0), layout.later, "Later".into())),
        _ => {}
    }
    if let Some((tid, at, words)) = tip
        && let Some(at) = a11y::clip(at, v.page_area)
    {
        tips.push(super::Tip {
            id: tid,
            at,
            text: words,
            on_focus: false,
        });
        // The timeline took the pointer: the tip's control is the hot one for this frame.
        ui.hover = Some(tid);
    }
    card.bottom()
}

// ---- the list --------------------------------------------------------------------------------

/// The chronological list of the same cleanups (`srow`): the keyboard and screen-reader
/// equivalent of the strip. Returns the y under the card.
fn list_card(ui: &mut Ui, m: &Model, v: &mut View, r: Rect, order: &[usize]) -> f32 {
    let _ = v;
    let pal = ui.pal;
    let h = &m.history;
    let page = &h.page;
    let card = Rect::new(r.x, r.y, r.w, 6.0 + order.len() as f32 * ROW_H + 6.0);
    ui.card(card);
    ui.reg(id("Ops"), card, Role::Text, "Cleanups", false);
    let selected = h.selected_at();
    let area = ui.hit_clip.unwrap_or(card);
    for (n, &i) in order.iter().enumerate() {
        let Some(s) = page.sessions().get(i) else {
            continue;
        };
        let row = Rect::new(
            card.x + 6.0,
            card.y + 6.0 + n as f32 * ROW_H,
            card.w - 12.0,
            ROW_H,
        );
        let on = Some(i) == selected;
        let oid = Id("Op", i as u32 + 1);
        // Every row is declared (a reader and the keyboard reach the ones below the fold, which
        // the page then scrolls to); only the ones in view are drawn.
        ui.reg(
            oid,
            row,
            Role::Item(on),
            &page.row_name(&HistoryRow::Session(i)),
            true,
        );
        ui.key(oid, Key::Session(s.id.clone()));
        if row.bottom() < area.y || row.y > area.bottom() {
            continue;
        }
        if on {
            let fill = super::programs::rowsel(ui);
            ui.p.rbox(row, 5.0, fill);
            ui.p.rbox(
                Rect::new(row.x, row.y + 10.0, 3.0, row.h - 20.0),
                2.0,
                pal.accent,
            );
        } else {
            draw_row_fill(ui.p, &pal, row, ui.hot(oid), ui.down(oid), false);
        }
        let cy = row.cy();
        session_tile(
            ui,
            m,
            Rect::new(row.x + 10.0, cy - 14.0, 28.0, 28.0),
            &s.name,
        );
        // From the right: the first known eligibility date, then the state.
        let until = if s.interrupted {
            "Needs recovery".to_string()
        } else if !s.held {
            "Nothing held".to_string()
        } else if let Some((day, past)) = s.first_eligible() {
            let when = if past { "since" } else { "on" };
            format!("Eligible for deletion {when} {day}")
        } else {
            "Retention details unavailable".to_owned()
        };
        let uw =
            ui.p.text_right(Face::Ui, 12.0, row.right() - 10.0, cy, &until, pal.muted);
        let (badge, icon) = history_badge(s);
        let cw = status_badge_width(ui.p, badge);
        let chip_x = row.right() - 10.0 - uw.max(190.0) - 10.0 - cw;
        let chip = Rect::new(chip_x, cy - STATUS_BADGE_H / 2.0, cw, STATUS_BADGE_H);
        draw_history_badge(ui.p, &pal, chip, badge, Some(icon), ui.hc);
        let tx = row.x + 48.0;
        let tw = (chip_x - 12.0 - tx).max(0.0);
        let name = ui.p.elide(Face::Ui, 13.5, &s.name, tw);
        ui.p.text(Face::Ui, 13.5, tx, cy - 8.0, &name, pal.text, tw);
        let line = format!("{} \u{b7} {}", s.local.d_mmm(), s.detail);
        let line = ui.p.elide(Face::Ui, 12.0, &line, tw);
        ui.p.text(Face::Ui, 12.0, tx, cy + 9.0, &line, pal.muted, tw);
        ui.ring(oid, row, 5.0);
    }
    card.bottom()
}

// ---- the items and the pane ------------------------------------------------------------------

/// The row of the items card and the "Restore from this point" pane; stacked below 640 DIP.
/// Returns the height the pane's own content needs, from the row's top.
fn split(ui: &mut Ui, m: &Model, v: &mut View, r: Rect) -> (f32, Option<Rect>) {
    if r.w < 640.0 {
        let items_r = Rect::new(r.x, r.y, r.w, SPLIT_MIN_H);
        items(ui, m, v, items_r);
        let pane = Rect::new(
            r.x,
            r.y + SPLIT_MIN_H + 14.0,
            r.w,
            (r.h - SPLIT_MIN_H - 14.0).max(0.0),
        );
        return pane_card(ui, m, pane, r.y);
    }
    let pane_w = if r.w <= 900.0 { PANE_W_NARROW } else { PANE_W };
    let items_r = Rect::new(r.x, r.y, r.w - pane_w - 14.0, r.h);
    let pane = Rect::new(r.right() - pane_w, r.y, pane_w, r.h);
    items(ui, m, v, items_r);
    pane_card(ui, m, pane, r.y)
}

fn kind_glyph(kind: ItemKind) -> &'static str {
    match kind {
        ItemKind::Folder => glyph::FOLDER,
        ItemKind::RegistryKey | ItemKind::RegistryValue | ItemKind::RegistryData => glyph::KEY,
        ItemKind::Task => glyph::CLOCK,
        ItemKind::Service => glyph::GEAR,
        ItemKind::Package => glyph::BOX,
        _ => glyph::DOC,
    }
}

fn item_h(item: &HistoryEntry) -> f32 {
    if item.alert_text.is_some() {
        ITEM_H + ITEM_ALERT_H
    } else {
        ITEM_H
    }
}

/// The items card: "Items moved in this cleanup", each with its tick (only an item that can be
/// put back can be ticked), once "Choose items…" read them.
fn items(ui: &mut Ui, m: &Model, v: &mut View, r: Rect) {
    let pal = ui.pal;
    let page = &m.history.page;
    ui.card(r);
    let items = page.items().unwrap_or(&[]);
    let heading = if page.items().is_some() {
        format!("Items moved in this cleanup \u{b7} {} shown", items.len())
    } else {
        "Items moved in this cleanup".to_string()
    };
    ui.reg(id("DItems"), r, Role::Text, &heading, false);
    ui.p.text(
        Face::Semibold,
        11.0,
        r.x + 14.0,
        r.y + 19.0,
        &heading.to_uppercase(),
        pal.muted,
        r.w - 28.0,
    );
    if page.selected().is_none() {
        ui.para(
            Face::Ui,
            13.0,
            r.x + 14.0,
            r.y + 40.0,
            r.w - 28.0,
            "Select a cleanup to see what it moved.",
            pal.muted,
        );
        return;
    }
    if page.items().is_none() {
        let line =
            "Choose items\u{2026} reads what this cleanup moved, so you can put back some of it.";
        ui.para(
            Face::Ui,
            13.0,
            r.x + 14.0,
            r.y + 40.0,
            r.w - 28.0,
            line,
            pal.muted,
        );
        return;
    }
    let view = Rect::new(r.x + 6.0, r.y + 34.0, r.w - 12.0, (r.h - 40.0).max(0.0));
    let content: f32 = items.iter().map(item_h).sum();
    let overflow = content > view.h + 0.5;
    if overflow {
        v.left_area = view;
        v.left_content = content;
    }
    let off = v
        .left_scroll
        .offset(ui.cx.anim(), "history-items-scroll", content, view.h);
    let first = ui.ctls.len();
    let clipped = within(view, ui.hit_clip.unwrap_or(view));
    let saved = ui.hit_clip.replace(clipped);
    let old = ui.clip(view);
    let mut y = view.y - off;
    for (k, item) in items.iter().enumerate() {
        let row = Rect::new(view.x, y, view.w, item_h(item));
        y += row.h;
        if row.bottom() < view.y || row.y > view.bottom() {
            continue;
        }
        item_row(ui, row, k, item);
    }
    ui.p.restore(old);
    ui.hit_clip = saved;
    if overflow {
        super::reveal_ringed(ui, first, view, off, &mut v.left_scroll, content);
        ui.scrollbar(
            Pane::Left,
            "history-items-bar",
            Rect::new(view.x, view.y + 2.0, r.right() - 3.0 - view.x, view.h - 4.0),
            content,
            view.h,
            off,
            false,
        );
    }
}

/// One item (`hrow`): its tick, its kind's glyph, its name over its place, and what it is and
/// how it ended; the reconcile alert under it when there is one.
fn item_row(ui: &mut Ui, r: Rect, k: usize, item: &HistoryEntry) {
    let pal = ui.pal;
    let tid = Id("DItemTick", k as u32 + 1);
    let cy = r.y + 22.0;
    let place = item.display_name.clone();
    ui.tick(
        tid,
        r.x + 14.0,
        cy,
        Some(item.checked),
        item.selectable,
        &format!("{place}, {}", item.outcome_text),
    );
    ui.key(tid, Key::Op(item.op));
    ui.p.icon(
        kind_glyph(item.source.kind),
        14.0,
        r.x + 42.0,
        cy,
        pal.muted,
    );
    let tx = r.x + 60.0;
    let tw = (r.w - 60.0 - 10.0).max(0.0);
    let (name, parent) = match place.rfind('\\') {
        Some(at) if at + 1 < place.len() => (&place[at + 1..], &place[..at]),
        _ => (place.as_str(), item.kind_text),
    };
    let name = ui.p.elide(Face::Ui, 13.0, name, tw);
    ui.p.text(Face::Ui, 13.0, tx, cy - 8.0, &name, pal.text, tw);
    let parent = ui.p.elide(Face::Mono, 11.5, parent, tw);
    ui.p.text(Face::Mono, 11.5, tx, cy + 8.0, &parent, pal.muted, tw);
    let what = format!("{} \u{b7} {}", item.kind_text, item.outcome_text);
    let ink = if item.is_deleted && !ui.hc {
        pal.faint
    } else {
        pal.muted
    };
    let room = tw * 0.45;
    let what = ui.p.elide(Face::Ui, 11.5, &what, room);
    ui.p.text_right(Face::Ui, 11.5, r.right() - 10.0, cy - 8.0, &what, ink);
    if let Some(alert) = &item.alert_text {
        let ink = if ui.hc { pal.text } else { pal.warn };
        ui.p.icon(glyph::WARN, 11.0, tx + 5.0, r.y + ITEM_H + 6.0, ink);
        let a = ui.p.elide(Face::Ui, 12.0, alert, tw - 18.0);
        ui.p.text(
            Face::Ui,
            12.0,
            tx + 16.0,
            r.y + ITEM_H + 6.0,
            &a,
            ink,
            tw - 18.0,
        );
        ui.reg(
            Id("DItemAlert", k as u32 + 1),
            Rect::new(tx, r.y + ITEM_H - 2.0, tw, 16.0),
            Role::Text,
            alert,
            false,
        );
    }
}

/// What the pane's note says for a cleanup's state.
fn note_of(s: &HistorySession) -> &'static str {
    if s.interrupted {
        text::RECOVERY_TEXT
    } else if s.held && s.holds_files.is_none() && s.holds_backups.is_none() {
        "Use Refresh retention and recovery to read the dates for this cleanup. Items stay here until you approve deletion."
    } else if s.held {
        "Items stay here until you approve deletion. Putting back affects this cleanup only; an item whose place is taken is listed, never overwritten."
    } else {
        "Nothing of this cleanup is held any more: it was put back or rolled back, or what Purge kept of it was deleted."
    }
}

/// A retention date for the pane's facts: the day, "eligible for deletion" once it has passed.
fn until_text(day: &str, days_left: i32) -> String {
    if days_left <= 0 {
        format!("{day} \u{b7} eligible for deletion")
    } else {
        format!("Eligible for deletion on {day}")
    }
}

/// The pane "Restore from this point": the cleanup's tile and name, its state, its facts (when it
/// ran, until when its files and its backups are kept, where), what its state means, and its
/// actions. Returns the height its content needs, from `top` (the row's top).
fn pane_card(ui: &mut Ui, m: &Model, r: Rect, top: f32) -> (f32, Option<Rect>) {
    let pal = ui.pal;
    let h = &m.history;
    let page = &h.page;
    ui.card(r);
    let x = r.x + 16.0;
    let w = r.w - 32.0;
    let (Some(s), Some(d)) = (page.selected(), page.detail(&h.clock)) else {
        ui.para(
            Face::Ui,
            13.0,
            x,
            r.y + 16.0,
            w,
            "Select a cleanup to restore from it.",
            pal.muted,
        );
        return (r.y + 60.0 - top, None);
    };
    let mut y = r.y + 14.0;
    session_tile(ui, m, Rect::new(x, y, 40.0, 40.0), &s.name);
    let nw = w - 50.0;
    ui.p.text(
        Face::Ui,
        12.0,
        x + 50.0,
        y + 6.0,
        "Restore from this point",
        pal.muted,
        nw,
    );
    let name_h = ui.p.paragraph_height(Face::Semibold, 16.0, nw, &s.name);
    ui.p.paragraph(
        Face::Semibold,
        16.0,
        x + 50.0,
        y + 16.0,
        nw,
        &s.name,
        pal.text,
    );
    ui.reg(
        id("DTitle"),
        Rect::new(x + 50.0, y + 16.0, nw, name_h),
        Role::Text,
        &d.title,
        false,
    );
    y += (16.0 + name_h).max(40.0) + 10.0;

    // Its state, as a chip with its glyph (and the alert mark when a reconcile found one).
    let (badge, icon) = history_badge(s);
    let cw = status_badge_width(ui.p, badge);
    let chip = Rect::new(x, y, cw, STATUS_BADGE_H);
    draw_history_badge(ui.p, &pal, chip, badge, Some(icon), ui.hc);
    ui.reg(id("DState"), chip, Role::Text, s.state, false);
    if s.has_alert {
        let ink = if ui.hc { pal.text } else { pal.warn };
        ui.p.icon(glyph::WARN, 13.0, x + cw + 14.0, y + 10.0, ink);
    }
    y += 20.0 + 10.0;

    let when = format!(
        "{} \u{b7} {}",
        h.clock.local(s.started).d_mmm_yyyy_hh_mm(),
        s.detail
    );
    let q = &m.quarantine;
    let stored = q
        .page
        .batch(&s.id)
        .map(|b| b.volume.clone())
        .filter(|vol| !vol.is_empty());
    let mut facts = vec![("DFactCleanup", "Cleanup", when)];
    for (fid, label, held, day, days) in [
        (
            "DFactFiles",
            "Files",
            s.holds_files,
            s.file_until(),
            s.file_days,
        ),
        (
            "DFactBackups",
            "Undo backups",
            s.holds_backups,
            s.backup_until(),
            s.backup_days,
        ),
    ] {
        if !s.interrupted && s.held && held == Some(true) {
            facts.push((fid, label, until_text(day, days)));
        }
    }
    if let Some(vol) = stored {
        facts.push(("DFactStored", "Stored on", vol));
    }
    for (fid, label, value) in &facts {
        y = ui.fact(id(fid), x, y, 86.0 + 10.0, w, label, value);
    }
    y += 4.0;

    // The M5 watch of the uninstaller and what the lockers did, once the items are read.
    if let Some(trace) = &d.trace {
        let th =
            ui.p.paragraph(Face::Ui, 12.0, x + 18.0, y, w - 18.0, trace, pal.muted);
        ui.p.icon(glyph::INFO, 12.0, x + 6.0, y + 8.0, pal.muted);
        ui.reg(
            id("HTraceText"),
            Rect::new(x + 18.0, y, w - 18.0, th),
            Role::Text,
            trace,
            false,
        );
        y += th + 6.0;
    }
    for (index, line) in d.locker_outcomes.iter().enumerate() {
        let lh = ui.p.paragraph(Face::Ui, 12.5, x, y, w, line, pal.text);
        ui.reg(
            Id("HLockerOutcomeText", index as u32 + 1),
            Rect::new(x, y, w, lh),
            Role::Text,
            line,
            false,
        );
        y += lh + 4.0;
    }

    let note = note_of(s);
    let nh = ui.p.paragraph(Face::Ui, 12.0, x, y, w, note, pal.muted);
    ui.reg(id("DNote"), Rect::new(x, y, w, nh), Role::Text, note, false);
    y += nh + 10.0;

    // The actions, wrapping line by line (`.actions`).
    let mut buttons: Vec<(Id, String, Style, Option<&str>, bool)> = Vec::new();
    let idle = m.pages_idle();
    let delete_choice = q.page.delete_now_choice(&s.id);
    if s.interrupted {
        buttons.push((
            id("RecoverResume"),
            format!("{}\u{2026}", text::RESUME),
            Style::Accent,
            None,
            idle,
        ));
        buttons.push((
            id("RecoverRollBack"),
            format!("{}\u{2026}", text::ROLL_BACK),
            Style::Standard,
            None,
            idle,
        ));
    } else {
        if page.checked_count() > 0 {
            buttons.push((
                id("RestoreSelected"),
                format!("{}\u{2026}", d.restore_selected_text),
                Style::Accent,
                Some(glyph::UNDO),
                d.restore_selected_enabled && idle,
            ));
            buttons.push((
                id("RestoreAll"),
                "Put back all\u{2026}".to_string(),
                Style::Standard,
                Some(glyph::UNDO),
                d.restore_all_enabled && idle,
            ));
        } else {
            buttons.push((
                id("RestoreAll"),
                "Put back all\u{2026}".to_string(),
                Style::Accent,
                Some(glyph::UNDO),
                d.restore_all_enabled && idle,
            ));
        }
        if d.show_items_visible {
            buttons.push((
                id("ShowItems"),
                "Choose items\u{2026}".to_string(),
                Style::Standard,
                None,
                d.show_items_enabled && idle,
            ));
        }
        buttons.push((
            id("HDeleteNow"),
            "Delete now\u{2026}".to_string(),
            Style::Subtle,
            Some(glyph::DELETE),
            delete_choice.is_some() && idle,
        ));
    }
    let mut bx = x;
    let mut by = y;
    for (bid, label, style, icon, enabled) in &buttons {
        let bw = ui.button_w(label, *icon);
        if bx > x && bx + bw > x + w {
            bx = x;
            by += BUTTON_H + 8.0;
        }
        ui.button(
            *bid,
            Rect::new(bx, by, bw, BUTTON_H),
            label,
            *style,
            *icon,
            *enabled,
        );
        bx += bw + 8.0;
    }
    y = by + BUTTON_H;

    // "Delete now…": what it deletes, the opt-in for the registry backups, and on to the prompt.
    let mut choice_rect = None;
    if !s.interrupted
        && let (Some(f), Some(c)) = (
            q.flyout.as_ref().filter(|f| f.session == s.id),
            delete_choice,
        )
    {
        y += 10.0;
        let fh = super::quarantine::delete_choice_h(ui, w, &c);
        let r = Rect::new(x, y, w, fh);
        choice_rect = Some(r);
        y = super::quarantine::delete_choice(ui, r, f.also_backups, &c, idle);
    }
    y += 14.0;
    (y - top, choice_rect)
}

/// Lets go of what the page holds a press on: the timeline's.
pub fn cancel(v: &mut View) -> bool {
    v.hist.tl.cancel()
}
