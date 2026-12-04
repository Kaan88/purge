//! TK-7 seam (toolkit PR #225, "a tri-state check in the table header"): the tick drawn from a
//! three-way [`State`], with the mixed bar snapped to device pixels at every scale, and a node's
//! sort direction. Made from `check::draw_tick` and the painter's device fill.

use mdshared_ui::a11y::accesskit::{Node, SortDirection};
use mdshared_ui::check::{Tick, draw_tick};
use mdshared_ui::gfx::{Painter, Rect, mix};
use mdshared_ui::theme::Palette;

pub use mdshared_ui::controls::checkbox::State;

/// The state a click gives: checked and mixed go to unchecked, unchecked to checked (the PR's
/// `State::toggled`).
#[allow(dead_code)] // the PR's API whole: the header tick's click is `PurgeApp`'s
pub fn toggled(s: State) -> State {
    match s {
        State::Unchecked => State::Checked,
        State::Checked | State::Mixed => State::Unchecked,
    }
}

/// The state of a box over `on` of `of` rows: none, all, or some.
pub fn of_count(on: usize, of: usize) -> State {
    if on == 0 || of == 0 {
        State::Unchecked
    } else if on >= of {
        State::Checked
    } else {
        State::Mixed
    }
}

/// The PR's `mixed_bar`: 8 by 2 in a 16 box.
fn mixed_bar(m: Rect) -> Rect {
    let size = m.w * 0.72;
    Rect::new(m.cx() - size / 3.0, m.cy() - 1.0, size * 2.0 / 3.0, 2.0)
}

/// The PR's `draw_tick_mixed`: the accent box with a bar whose edges are whole device pixels.
pub fn draw_tick_mixed(p: &mut Painter, pal: &Palette, r: Rect, tick: Tick) {
    let fill = if tick.enabled {
        pal.accent
    } else {
        mix(pal.field, pal.accent, 0.4)
    };
    p.rbox(r, 3.0, fill);
    if tick.focused && tick.enabled {
        p.frame(r.inset(1.0), 3.0, fill, mix(pal.accent, pal.on_accent, 0.6));
    }
    let ink = if tick.enabled {
        pal.on_accent
    } else {
        pal.faint
    };
    let bar = mixed_bar(r);
    let (x0, y0, x1, y1) = p.dev_rect(r);
    let (dw, dh) = (x1.saturating_sub(x0), y1.saturating_sub(y0));
    if dw <= 0 || dh <= 0 {
        return;
    }
    let w = ((bar.w * p.scale).round() as i32).clamp(0, dw);
    let h = ((bar.h * p.scale).round() as i32).clamp(0, dh);
    if w == 0 || h == 0 {
        return;
    }
    let (bx, by) = (x0 + (dw - w) / 2, y0 + (dh - h) / 2);
    p.fill_dev(bx, by, bx + w, by + h, ink, 1.0);
}

/// The PR's `draw_tick_state`.
pub fn draw_tick_state(p: &mut Painter, pal: &Palette, r: Rect, state: State, tick: Tick) {
    match state {
        State::Mixed => draw_tick_mixed(p, pal, r, tick),
        State::Checked | State::Unchecked => draw_tick(
            p,
            pal,
            r,
            Tick {
                on: state == State::Checked,
                ..tick
            },
        ),
    }
}

/// The PR's `a11y::set_sort`: `Some(true)` is descending, `None` clears it.
pub fn set_sort(n: &mut Node, descending: Option<bool>) {
    match descending {
        Some(false) => n.set_sort_direction(SortDirection::Ascending),
        Some(true) => n.set_sort_direction(SortDirection::Descending),
        None => n.clear_sort_direction(),
    }
}
