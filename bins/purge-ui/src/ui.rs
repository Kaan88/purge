//! What every screen draws with: the frame's painter and host, the list of controls the frame
//! declares (one list serves the pointer's hits, the Tab order and the accessibility tree), and
//! the small pieces the toolkit has no widget for (see GAPS.md).

use mdshared_ui::check::{TICK, Tick, draw_tick_animated};
use mdshared_ui::chrome;
use mdshared_ui::controls::display::StatusTone;
use mdshared_ui::dropdown::{self, Dropdown, draw_dropdown_animated};
use mdshared_ui::focus::{Focus, draw_ring};
use mdshared_ui::gfx::{Face, Painter, Rect, Rgb, mix, rgb};
use mdshared_ui::host::Cx;
use mdshared_ui::infobar::{
    self, Hit, InfoBar, InfoFill, Severity, draw_infobar_with, severity_colors,
    severity_colors_with,
};
use mdshared_ui::link::{self, draw_link};
use mdshared_ui::overlay::dialog_button_w;
use mdshared_ui::slider;
use mdshared_ui::theme::Palette;
use mdshared_ui::toggle::{self, TOGGLE_H, TOGGLE_W, Toggle, draw_toggle_animated};

/// The height of a push button.
pub const BUTTON_H: f32 = 32.0;

// ---- ids and controls ------------------------------------------------------------------------

/// A control's name: the AutomationId Purge's XAML gives it, and a number for the controls a
/// list repeats. It names the control to the pointer, the keyboard focus, the animator and the
/// accessibility tree alike.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Id(pub &'static str, pub u32);

pub const fn id(name: &'static str) -> Id {
    Id(name, 0)
}

impl Id {
    /// The AutomationId: the name, with the number after it for a repeated control.
    pub fn author(self) -> String {
        if self.1 == 0 {
            self.0.to_string()
        } else {
            format!("{}_{}", self.0, self.1)
        }
    }
}

/// What a control is, with the part of its state a screen reader says.
#[derive(Clone, Debug, PartialEq)]
pub enum Role {
    Button,
    Link,
    /// Ticked, not ticked, or `None` for some of its group.
    Check(Option<bool>),
    Switch(bool),
    Combo {
        value: String,
        open: bool,
    },
    /// One tab of a row of tabs, or one page of the rail; selected or not.
    Tab(bool),
    Expander(bool),
    /// Text a test reads (a result's title, a count). Takes no keyboard.
    Text,
    /// A labelled reading region that takes the keyboard for scrolling.
    ScrollRegion,
    Edit(String),
    Progress(Option<f32>),
    /// A list whose rows the application adds to the tree itself (`Ctl::rect` is its viewport).
    List,
    /// One row of a short list, selected or not.
    Item(bool),
    /// One option of a segmented row, chosen or not: a radio button in a radio group named
    /// `group` (the row's title), whose AutomationId is the option's id name.
    Segment {
        on: bool,
        group: &'static str,
    },
    /// One item of a read-only list (UIA List / ListItem, `a11y::plain_list`'s shape): the list
    /// is named by [`PLAIN_LISTS`] and its AutomationId is `list`; the items say "3 of 6".
    Entry(&'static str),
    /// Text a reader announces when it changes (`a11y::live_text`): the stepper's one status
    /// line.
    Live,
    /// A picture with a name (the stacked bar of the scan).
    Image,
}

/// The read-only lists whose items are declared one by one ([`Role::Entry`]): (AutomationId,
/// name). A `Role::List` control with the same id stands for the list itself.
pub const PLAIN_LISTS: [(&str, &str); 5] = [
    ("StepperHost", "Uninstall steps"),
    ("SafetyNet", "Safety net"),
    ("QueueList", "Queue"),
    ("RunLog", "What it is doing"),
    ("EvidenceList", "Evidence"),
];

/// What a row's control stands for, kept with the control when it is drawn (UI-REVIEW1 S7): a
/// click is resolved by this, never by the row's place in a list that may have changed since the
/// frame the user saw.
#[derive(Clone, Debug, PartialEq)]
pub enum Key {
    /// A leftovers item.
    Candidate(purge_rpc::methods::CandidateRef),
    CopyPath(
        (purge_rpc::methods::ScanId, u64),
        purge_rpc::methods::CandidateRef,
    ),
    /// A cleanup (History) or a batch of it (Quarantine).
    Session(purge_model::exec::session::SessionId),
    /// An item of the cleanup History shows.
    Op(purge_model::exec::op::OpId),
    /// A quarantined item.
    Expiry(purge_rpc::methods::ExpiryId),
    /// A program (the rows of the removed-programs group).
    Program(purge_model::ProgramId),
    /// An info bar, by what it says ([`Key::bar`]).
    Bar(String),
    /// A button of an Uninstall page bar: the bar by what it says, the button by what it does
    /// ([`Key::bar_button`]), never by its place among the bar's buttons (review N6).
    BarButton {
        bar: String,
        action: purge_ui_model::pipeline::page::BarAction,
    },
    /// A group of the Leftovers list, by its name and the list it was drawn from
    /// ([`purge_ui_model::leftovers::LeftoversModel::list_version`]): a click after a re-scan
    /// built the list again acts on nothing (review N7).
    Group { name: String, list: u64 },
}

impl Key {
    /// The key of the bar that says `title` and `message`.
    pub fn bar(title: &str, message: &str) -> Self {
        Key::Bar(bar_text(title, message))
    }

    /// The key of the button that does `action` on the bar that says `title` and `message`.
    pub fn bar_button(
        title: &str,
        message: &str,
        action: purge_ui_model::pipeline::page::BarAction,
    ) -> Self {
        Key::BarButton {
            bar: bar_text(title, message),
            action,
        }
    }

    /// Whether this is the key of a button of the bar that says `title` and `message`.
    pub fn on_bar(&self, title: &str, message: &str) -> bool {
        matches!(self, Key::BarButton { bar, .. } if *bar == bar_text(title, message))
    }
}

fn bar_text(title: &str, message: &str) -> String {
    format!("{title}\n{message}")
}

#[derive(Clone, Debug)]
pub struct Ctl {
    pub id: Id,
    /// What the control stands for, when it is a row's ([`Ui::key`]).
    pub key: Option<Key>,
    pub rect: Rect,
    /// Layout before pointer clipping, and the viewports that can reveal it (inside first).
    pub layout_rect: Rect,
    pub scroll_targets: [Option<ScrollTarget>; 2],
    pub role: Role,
    pub label: String,
    /// Tab reaches it and a click focuses it.
    pub focusable: bool,
    pub disabled: bool,
    /// Declared by the dialog (or sheet, or palette) that is open over the page.
    pub modal: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct ScrollTarget {
    pub pane: crate::bars::Pane,
    pub view: Rect,
    pub offset: f32,
    pub content: f32,
}

// ---- the look ----------------------------------------------------------------------------------

/// The shell's measures and the theme's colour treatment (docs/DESIGN_1_0.md, "Shell and
/// navigation", "Tokens"): one set of measures for every theme. The screens read these and never
/// the theme's name.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Look {
    pub title_h: f32,
    /// The sidebar's width: 200 with labels, 64 with icons only.
    pub rail_w: f32,
    /// The sidebar shows icons only.
    pub rail_icons: bool,
    /// The page's side margin: 32, 20 with the sidebar collapsed.
    pub margin: f32,
    /// The size of a page's title.
    pub h1: f32,
    /// The corner radius of a card.
    pub radius: f32,
    /// The height of a row of the programs list.
    pub row_h: f32,
    /// The rail's pill moves; rows fade their hover.
    pub motion: bool,
    /// The pages' quiet layout (the former Standard's): set for every theme. The card's outline is
    /// [`Look::outlined`].
    pub soft: bool,
    /// The former Bold design's layouts (rings, the band, its own columns): off in 1.0; the
    /// branches go as steps 3 to 5 redo the pages.
    pub hero: bool,
    /// The Uninstall page is the whole uninstall, the review of its leftovers included.
    pub flow: bool,
    /// Bold: the accent's wash down the sidebar and the band behind the page title (never under
    /// a contrast theme: `Ui::hc`).
    pub wash: bool,
    /// Bold: a card is the bar colour framed with a line; otherwise a fill with no outline.
    pub outlined: bool,
}

/// Below this width (DIP) the sidebar starts collapsed, until the user toggles it.
pub const COLLAPSE_BELOW: f32 = 1200.0;

impl Look {
    /// The sidebar's two widths.
    pub const RAIL_LABELLED: f32 = 200.0;
    pub const RAIL_ICONS: f32 = 64.0;

    pub fn of(theme: crate::look::ThemeChoice, rail_icons: bool) -> Look {
        let bold = theme.bold();
        Look {
            title_h: 48.0,
            rail_w: if rail_icons {
                Look::RAIL_ICONS
            } else {
                Look::RAIL_LABELLED
            },
            rail_icons,
            margin: if rail_icons { 20.0 } else { 32.0 },
            h1: 30.0,
            radius: 12.0,
            row_h: 46.0,
            motion: true,
            soft: true,
            hero: false,
            flow: true,
            wash: bold,
            outlined: bold,
        }
    }

    /// Whether the sidebar shows icons only: as the user left it, or below
    /// [`COLLAPSE_BELOW`] while they have not chosen.
    pub fn collapsed(saved: Option<bool>, width: f32) -> bool {
        saved.unwrap_or(width < COLLAPSE_BELOW)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Style {
    Accent,
    Standard,
    /// No fill and no border until hovered.
    Subtle,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tone {
    Good,
    Caution,
    Bad,
    Neutral,
    Accent,
    Outline,
}

impl From<Tone> for StatusTone {
    fn from(tone: Tone) -> Self {
        match tone {
            Tone::Good => Self::Success,
            Tone::Caution => Self::Warning,
            Tone::Bad => Self::Error,
            Tone::Neutral => Self::Neutral,
            Tone::Accent => Self::Info,
            Tone::Outline => Self::Outline,
        }
    }
}

/// The colours of the program tiles, picked by publisher as Purge picks them.
pub(crate) const TILES: [u32; 10] = [
    0x0F6CBD, 0x8764B8, 0xC239B3, 0xCA5010, 0x498205, 0x038387, 0x986F0B, 0x4F6BED, 0x3B3B3B,
    0xC4314B,
];

pub fn tile_colour(publisher: &str) -> Rgb {
    let hash = publisher.bytes().fold(0x811c_9dc5_u32, |h, b| {
        (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
    });
    rgb(TILES[hash as usize % TILES.len()])
}

pub fn grow(r: Rect, d: f32) -> Rect {
    Rect::new(r.x - d, r.y - d, r.w + 2.0 * d, r.h + 2.0 * d)
}

/// The part of `a` inside `b`; a rectangle with no area when they do not meet.
pub fn within(a: Rect, b: Rect) -> Rect {
    let (x0, y0) = (a.x.max(b.x), a.y.max(b.y));
    let (x1, y1) = (a.right().min(b.right()), a.bottom().min(b.bottom()));
    Rect::new(x0, y0, (x1 - x0).max(0.0), (y1 - y0).max(0.0))
}

pub fn ok_ink(pal: &Palette) -> Rgb {
    severity_colors(Severity::Success, pal).ink
}

pub fn bad_ink(pal: &Palette) -> Rgb {
    severity_colors(Severity::Error, pal).ink
}

// ---- the frame -------------------------------------------------------------------------------

/// One frame's drawing: the painter, the host, the palette, the pointer's state, and the
/// controls declared so far.
pub struct Ui<'a, 'p, 'c> {
    pub p: &'a mut Painter<'p>,
    pub cx: &'a mut Cx<'c, ()>,
    pub pal: Palette,
    pub look: Look,
    /// High contrast is on: colour alone must carry nothing, and fills that are tints of the
    /// page are replaced by frames.
    pub hc: bool,
    /// The colour of a link when the palette's accent is not it (a contrast theme's own).
    pub link_ink: Option<Rgb>,
    pub focus: &'a mut Focus<Id>,
    pub ctls: Vec<Ctl>,
    /// Descriptions (UIA FullDescription) of controls this frame declared ([`Ui::describe`]).
    pub descs: Vec<(Id, String)>,
    pub hover: Option<Id>,
    pub pressed: Option<Id>,
    /// The controls being declared belong to what is open over the page.
    pub modal: bool,
    /// The window, logical px.
    pub size: (f32, f32),
    /// The scrollbars this frame draws, for the pointer (`bars`).
    pub bars: Vec<crate::bars::Drawn>,
    /// Which panes' bars are hovered or held, by `bars::Pane::ALL`'s order.
    pub bar_active: [bool; 9],
    /// The page this frame draws.
    pub page: crate::model::Page,
    /// While set, the controls declared take the pointer only inside it: the viewport of a
    /// scrolled pane (DESIGN_1_0 "Input and access": targets are clipped to the painted view).
    pub hit_clip: Option<Rect>,
    /// A scrollable body is measuring its extent before painting.
    pub measuring_body: bool,
}

impl Ui<'_, '_, '_> {
    /// Get the current extent before clamping a scrolled inspector. At the top the extent
    /// cannot affect the offset, so the real drawing pass can measure it on its own.
    pub fn measure_scrolled_body(
        &mut self,
        scroll: mdshared_ui::scroll::SmoothScroll,
        anim: &'static str,
        layout: impl FnOnce(&mut Self) -> f32,
    ) -> f32 {
        if scroll.target() == 0.0 && scroll.current(self.cx.anim(), anim) == 0.0 {
            return 0.0;
        }
        self.measure_body(layout)
    }

    pub fn measure_body(&mut self, layout: impl FnOnce(&mut Self) -> f32) -> f32 {
        let old = self.p.clip(Rect::default());
        let first = self.ctls.len();
        let descriptions = self.descs.len();
        let hit_clip = self.hit_clip;
        self.measuring_body = true;
        let height = layout(self);
        self.measuring_body = false;
        self.ctls.truncate(first);
        self.descs.truncate(descriptions);
        self.hit_clip = hit_clip;
        self.p.restore(old);
        height
    }

    /// Whether any of this rectangle is in the active viewport.
    pub fn visible(&self, rect: Rect) -> bool {
        self.hit_clip
            .is_none_or(|clip| mdshared_ui::a11y::clip(rect, clip).is_some())
    }

    /// Draws the scrollbar of `pane` for the view `area` (`scroll::scrollbar`: the track along
    /// its right edge) of `content` scrolled to `offset`, and records it for the pointer (TK-4):
    /// its thumb drags and its track pages. Thin at rest and wider while hovered or held, its
    /// motion named `anim` in the animator; `wide` draws it wide always (the assistant's cards
    /// and dialog). Nothing when everything fits.
    #[allow(clippy::too_many_arguments)] // the pane, its look, and scroll::scrollbar's four
    pub fn scrollbar(
        &mut self,
        pane: crate::bars::Pane,
        anim: &'static str,
        area: Rect,
        content: f32,
        view: f32,
        offset: f32,
        wide: bool,
    ) -> Option<(Rect, Rect)> {
        let bar = mdshared_ui::scroll::scrollbar(area, content, view, offset)?;
        let (track, thumb) = bar;
        let active = self.bar_active[crate::bars::Pane::ALL
            .iter()
            .position(|p| *p == pane)
            .unwrap_or(0)];
        if wide {
            mdshared_ui::scroll::draw_scrollbar(self.p, &self.pal, track, thumb, true);
        } else {
            mdshared_ui::scroll::draw_scrollbar_animated(
                self.p,
                &self.pal,
                self.cx.anim(),
                anim,
                track,
                thumb,
                active,
            );
        }
        self.bars.push(crate::bars::Drawn {
            pane,
            bars: (Some(bar), None),
            content,
            view,
            modal: self.modal,
            page: self.page,
        });
        Some(bar)
    }

    // -- declaring controls --

    /// Declares a control: it takes the pointer where `rect` is, and the keyboard when
    /// `focusable`.
    pub fn reg(&mut self, id: Id, rect: Rect, role: Role, label: &str, focusable: bool) {
        let layout_rect = rect;
        let rect = match self.hit_clip {
            Some(c) => within(rect, c),
            None => rect,
        };
        if focusable && !self.measuring_body {
            if self.modal {
                self.focus.add_in(SCOPE, id);
            } else {
                self.focus.add(id);
            }
        }
        self.ctls.push(Ctl {
            id,
            key: None,
            rect,
            layout_rect,
            scroll_targets: [None; 2],
            role,
            label: label.to_string(),
            focusable,
            disabled: false,
            modal: self.modal,
        });
    }

    /// Declares a control that is there but cannot be used.
    pub fn reg_disabled(&mut self, id: Id, rect: Rect, role: Role, label: &str) {
        let layout_rect = rect;
        let rect = match self.hit_clip {
            Some(c) => within(rect, c),
            None => rect,
        };
        self.ctls.push(Ctl {
            id,
            key: None,
            rect,
            layout_rect,
            scroll_targets: [None; 2],
            role,
            label: label.to_string(),
            focusable: false,
            disabled: true,
            modal: self.modal,
        });
    }

    /// Keep logical controls in Tab and automation order, clipping only their hit rectangles.
    /// A parent scroller records its viewport after its nested scroller does.
    pub fn scroll_targets(&mut self, first: usize, target: ScrollTarget) {
        for control in &mut self.ctls[first..] {
            control.rect = within(control.rect, target.view);
            if !control.disabled
                && (control.focusable || matches!(control.role, Role::Segment { .. }))
                && let Some(slot) = control
                    .scroll_targets
                    .iter_mut()
                    .find(|slot| slot.is_none())
            {
                *slot = Some(target);
            }
        }
    }

    /// Gives the control `id` declared last what it stands for: its clicks act on `key`.
    pub fn key(&mut self, id: Id, key: Key) {
        if let Some(c) = self.ctls.iter_mut().rev().find(|c| c.id == id) {
            c.key = Some(key);
        }
    }

    pub fn hot(&self, id: Id) -> bool {
        self.hover == Some(id)
    }

    pub fn down(&self, id: Id) -> bool {
        self.pressed == Some(id)
    }

    pub fn ringed(&self, id: Id) -> bool {
        self.focus.ring_visible(id)
    }

    /// The focus ring round `r` when the keyboard is on `id`.
    pub fn ring(&mut self, id: Id, r: Rect, radius: f32) {
        if self.focus.ring_visible(id) {
            draw_ring(self.p, &self.pal, r, radius);
        }
    }

    /// Restricts drawing to `r` within the clip there already is, and returns that one for
    /// `Painter::restore`. The toolkit intersects the requested rectangle with the current clip.
    pub fn clip(&mut self, r: Rect) -> (i32, i32, i32, i32) {
        self.p.clip(r)
    }

    // -- text --

    /// Text a test can read by its AutomationId. Returns its width.
    #[allow(clippy::too_many_arguments)] // a place, a style and a name
    pub fn text(
        &mut self,
        id: Id,
        face: Face,
        size: f32,
        x: f32,
        cy: f32,
        text: &str,
        c: Rgb,
        max: f32,
    ) -> f32 {
        let w = self.p.text(face, size, x, cy, text, c, max);
        let r = Rect::new(x, cy - size * 0.7, w.max(1.0), size * 1.4);
        self.reg(id, r, Role::Text, text, false);
        w
    }

    /// Gives the control declared last `text` as its description (UIA FullDescription): a
    /// step's detail, a disabled control's reason.
    pub fn describe(&mut self, text: &str) {
        if let Some(c) = self.ctls.last() {
            let id = c.id;
            self.descs.retain(|(d, _)| *d != id);
            self.descs.push((id, text.to_string()));
        }
    }

    /// Gives the control declared last the whole of `text` as its name, for text drawn elided:
    /// a reader says the whole name, and a test matches it exactly. The drawing is unchanged.
    pub fn say_whole(&mut self, text: &str) {
        if let Some(c) = self.ctls.last_mut() {
            c.label = text.to_string();
        }
    }

    /// A paragraph; returns the y under it.
    #[allow(clippy::too_many_arguments)] // a place, a width and a style
    pub fn para(
        &mut self,
        face: Face,
        size: f32,
        x: f32,
        y: f32,
        w: f32,
        text: &str,
        c: Rgb,
    ) -> f32 {
        y + self.p.paragraph(face, size, x, y, w, text, c)
    }

    /// A paragraph whose every line is centred in the column `x..x + w` (CSS `text-align:center`):
    /// the lines break where [`Painter::paragraph`] would break them. Returns the y under it.
    #[allow(clippy::too_many_arguments)] // a place, a width and a style
    pub fn para_center(
        &mut self,
        face: Face,
        size: f32,
        x: f32,
        y: f32,
        w: f32,
        text: &str,
        c: Rgb,
    ) -> f32 {
        let lines = self.p.paragraph_lines(face, size, w, text, c);
        let h = lines.last().map_or(0.0, |l| l.y + l.height);
        for l in &lines {
            let piece = text.get(l.range.clone()).unwrap_or("").trim_end();
            self.p
                .text_center(face, size, Rect::new(x, y + l.y, w, l.height), piece, c);
        }
        y + h
    }

    /// A page title with its summary beside it on one row (1.0's page header, DESIGN_1_0 "Shell
    /// and navigation"): the summary in `muted`, on the title's baseline.
    pub fn heading(&mut self, x: f32, cy: f32, title: &str, sub_id: Id, sub: &str, max: f32) {
        let pal = self.pal;
        let h1 = self.look.h1;
        let w = self.p.text(Face::Semibold, h1, x, cy, title, pal.text, max);
        // Over Bold's band the summary is lifted to read at 4.5 : 1 on the band's strongest
        // tint (the band only fades to the page from there).
        let ink = if self.look.wash && !self.hc {
            let band = mix(pal.page, pal.accent, crate::look::BAND);
            crate::look::legible_muted(&pal, pal.muted, band)
        } else {
            pal.muted
        };
        if !sub.is_empty() {
            let room = (max - w - 14.0).max(0.0);
            let s = self.p.elide(Face::Ui, 13.0, sub, room);
            self.text(
                sub_id,
                Face::Ui,
                13.0,
                x + w + 14.0,
                cy + h1 * 0.2,
                &s,
                ink,
                room,
            );
        }
    }

    // -- buttons --

    /// A small button's width (`.btn.sm`: padding 0 10, 12 px words, a 13 px glyph 7 before).
    pub fn small_button_w(&mut self, label: &str, icon: Option<&str>) -> f32 {
        self.p.measure(Face::Ui, 12.0, label) + 20.0 + if icon.is_some() { 20.0 } else { 0.0 }
    }

    pub fn button_w(&mut self, label: &str, icon: Option<&str>) -> f32 {
        dialog_button_w(self.p, label).max(self.p.measure(Face::Semibold, 13.0, label) + 28.0)
            + if icon.is_some() { 22.0 } else { 0.0 }
    }

    /// A push button (the mockup's `.btn`, drawn by [`push_face`]), with an icon in front when
    /// given.
    pub fn button(
        &mut self,
        id: Id,
        r: Rect,
        label: &str,
        style: Style,
        icon: Option<&str>,
        enabled: bool,
    ) {
        let pal = self.pal;
        if enabled {
            self.reg(id, r, Role::Button, label, true);
        } else {
            self.reg_disabled(id, r, Role::Button, label);
        }
        if !self.visible(r) {
            return;
        }
        let (hot, down) = (enabled && self.hot(id), enabled && self.down(id));
        push_face(self.p, &pal, r, style, hot, down, enabled, self.hc);
        let ink = if enabled {
            push_ink(&pal, style, hot, self.hc)
        } else {
            pal.faint
        };
        let face = if style == Style::Accent {
            Face::Semibold
        } else {
            Face::Ui
        };
        // A small button (26 high, the mockup's `.btn.sm`) has 12 px words and a 13 px glyph.
        let (size, glyph) = if r.h < 30.0 {
            (12.0, 13.0)
        } else {
            (13.0, 15.0)
        };
        let tw = self.p.measure(face, size, label);
        let iw = if icon.is_some() {
            if label.is_empty() { 16.0 } else { glyph + 7.0 }
        } else {
            0.0
        };
        let x = r.x + ((r.w - tw - iw) / 2.0).max(4.0);
        if let Some(g) = icon {
            self.p.icon(g, glyph, x + glyph / 2.0, r.cy(), ink);
        }
        if !label.is_empty() {
            self.p
                .text(face, size, x + iw, r.cy(), label, ink, r.w - iw);
        }
        if enabled {
            self.ring(id, r, 4.0);
        }
    }

    /// A square button that shows only an icon; `label` is what a screen reader says.
    pub fn icon_button(&mut self, id: Id, r: Rect, glyph: &str, label: &str, style: Style) {
        let pal = self.pal;
        self.reg(id, r, Role::Button, label, true);
        let (hot, down) = (self.hot(id), self.down(id));
        push_face(self.p, &pal, r, style, hot, down, true, self.hc);
        let ink = push_ink(&pal, style, hot, self.hc);
        let size = if r.w < 30.0 { 14.0 } else { 16.0 };
        self.p.icon(glyph, size, r.cx(), r.cy(), ink);
        self.ring(id, r, 4.0);
    }

    /// [`Ui::icon_button`] that may be disabled: drawn quiet, its glyph faint, and it takes
    /// neither the pointer nor the keyboard.
    pub fn icon_button_enabled(
        &mut self,
        id: Id,
        r: Rect,
        glyph: &str,
        label: &str,
        style: Style,
        enabled: bool,
    ) {
        if enabled {
            return self.icon_button(id, r, glyph, label, style);
        }
        let pal = self.pal;
        self.reg_disabled(id, r, Role::Button, label);
        push_face(self.p, &pal, r, style, false, false, false, self.hc);
        let size = if r.w < 30.0 { 14.0 } else { 16.0 };
        self.p.icon(glyph, size, r.cx(), r.cy(), pal.faint);
    }

    /// Buttons laid from `right` leftwards; returns the left edge of the leftmost.
    pub fn buttons_right(
        &mut self,
        right: f32,
        y: f32,
        list: &[(Id, &str, Style, Option<&str>, bool)],
    ) -> f32 {
        // Measured first, then drawn left to right: the order they are declared in is the
        // order Tab visits them.
        let widths: Vec<f32> = list.iter().map(|b| self.button_w(b.1, b.3)).collect();
        let total: f32 = widths.iter().sum::<f32>() + 8.0 * list.len().saturating_sub(1) as f32;
        let left = right - total;
        let mut x = left;
        for (&(id, label, style, icon, enabled), w) in list.iter().zip(widths) {
            self.button(
                id,
                Rect::new(x, y, w, BUTTON_H),
                label,
                style,
                icon,
                enabled,
            );
            x += w + 8.0;
        }
        left
    }

    // -- the toolkit's small widgets, declared and drawn in one call --

    /// A tick box whose middle is at `cy`. `on` is `None` for a box some of whose group is
    /// ticked, which the toolkit's `Tick` cannot show: that state is drawn here.
    pub fn tick(&mut self, id: Id, x: f32, cy: f32, on: Option<bool>, enabled: bool, label: &str) {
        let r = Rect::new(x, cy - TICK / 2.0, TICK, TICK);
        if enabled {
            self.reg(id, grow(r, 5.0), Role::Check(on), label, true);
        } else {
            self.reg_disabled(id, grow(r, 5.0), Role::Check(on), label);
        }
        if self.visible(grow(r, 5.0)) {
            self.tick_mark(id, r, on, enabled, self.ringed(id));
        }
    }

    /// A checkbox and its caption share the supplied target and focus outline.
    pub fn labelled_tick(
        &mut self,
        id: Id,
        target: Rect,
        cy: f32,
        on: bool,
        enabled: bool,
        label: &str,
    ) {
        if enabled {
            self.reg(id, target, Role::Check(Some(on)), label, true);
        } else {
            self.reg_disabled(id, target, Role::Check(Some(on)), label);
        }
        let mark = Rect::new(target.x + 1.0, cy - TICK / 2.0, TICK, TICK);
        self.tick_mark(id, mark, Some(on), enabled, false);
        self.ring(id, target, 4.0);
    }

    fn tick_mark(&mut self, id: Id, r: Rect, on: Option<bool>, enabled: bool, ringed: bool) {
        let pal = self.pal;
        match on {
            Some(v) => {
                let mut t = if enabled {
                    Tick::new(v)
                } else {
                    Tick::disabled(v)
                };
                if ringed {
                    t = t.with_focus();
                }
                draw_tick_animated(self.p, &pal, self.cx.anim(), id, r, t);
            }
            None => {
                self.p.rbox(r, 3.0, pal.accent);
                self.p.fill(
                    Rect::new(r.x + 4.0, r.cy() - 1.0, r.w - 8.0, 2.0),
                    pal.on_accent,
                );
                if ringed {
                    draw_ring(self.p, &pal, r, 3.0);
                }
            }
        }
    }

    /// A switch whose middle is at `cy`, with its left edge at `x`.
    pub fn switch(&mut self, id: Id, x: f32, cy: f32, on: bool, label: &str) {
        self.switch_enabled(id, x, cy, on, true, label);
    }

    /// [`Ui::switch`] that may be disabled (it still says its position).
    pub fn switch_enabled(
        &mut self,
        id: Id,
        x: f32,
        cy: f32,
        on: bool,
        enabled: bool,
        label: &str,
    ) {
        let pal = self.pal;
        let r = Rect::new(x, cy - TOGGLE_H / 2.0, TOGGLE_W, TOGGLE_H);
        if enabled {
            self.reg(id, grow(r, 4.0), Role::Switch(on), label, true);
        } else {
            self.reg_disabled(id, grow(r, 4.0), Role::Switch(on), label);
        }
        if !self.visible(grow(r, 4.0)) {
            return;
        }
        let look = toggle::Look {
            hovered: self.hot(id),
            pressed: self.down(id),
            focused: self.ringed(id),
            disabled: !enabled,
        };
        draw_toggle_animated(self.p, &pal, self.cx.anim(), id, r, &Toggle::new(on), look);
    }

    /// A link with its top-left at `(x, y)`; returns its rectangle.
    pub fn link(&mut self, id: Id, x: f32, y: f32, text: &str) -> Rect {
        let pal = self.pal;
        let r = link::link_rect(self.p, x, y, text);
        self.reg(id, r, Role::Link, text, true);
        if !self.visible(r) {
            return r;
        }
        let look = link::Look {
            hovered: self.hot(id),
            pressed: self.down(id),
            focused: self.ringed(id),
            disabled: false,
            // A contrast theme has a colour of its own for links; its accent is the selection's.
            ink: self.link_ink,
        };
        draw_link(self.p, &pal, r, text, look);
        r
    }

    /// The field of a drop-down. Its menu is drawn over everything else, at the frame's end.
    pub fn dropdown(&mut self, id: Id, r: Rect, dd: &Dropdown<usize>, label: &str) {
        let pal = self.pal;
        self.reg(
            id,
            r,
            Role::Combo {
                value: dd.selected_label().to_string(),
                open: dd.is_open(),
            },
            label,
            true,
        );
        if !self.visible(r) {
            return;
        }
        let look = dropdown::Look {
            hovered: self.hot(id),
            focused: self.ringed(id),
            disabled: false,
        };
        draw_dropdown_animated(self.p, &pal, self.cx.anim(), id, r, dd, look);
    }

    /// The toolkit's info bar at `(x, y)`, `w` wide; returns the y under it. `close` names the
    /// close button of a bar that can be closed.
    pub fn infobar(
        &mut self,
        host: Id,
        x: f32,
        y: f32,
        w: f32,
        bar: &InfoBar,
        close: Option<Id>,
    ) -> f32 {
        self.infobar_with(host, x, y, w, bar, close, &[])
    }

    /// [`Ui::infobar`] with action buttons: `actions[k]` names the bar's action `k` (its
    /// [`infobar::Action::id`] is `k`).
    #[allow(clippy::too_many_arguments)] // a place, the bar and its controls' names
    pub fn infobar_with(
        &mut self,
        host: Id,
        x: f32,
        y: f32,
        w: f32,
        bar: &InfoBar,
        close: Option<Id>,
        actions: &[Id],
    ) -> f32 {
        let pal = self.pal;
        let h = bar.height(self.p, w);
        let r = Rect::new(x, y, w, h);
        let label = format!("{} {}", bar.title(), bar.message());
        self.reg(host, r, Role::Text, label.trim(), false);
        let parts = bar.parts(self.p, r);
        let mut look = infobar::Look {
            high_contrast: self.hc,
            ..infobar::Look::default()
        };
        for (k, (aid, ar)) in parts.actions.iter().enumerate() {
            let Some(&cid) = actions.get(*aid as usize) else {
                continue;
            };
            let text = bar
                .actions()
                .get(k)
                .map_or("", |a| a.label.as_str())
                .to_owned();
            self.reg(cid, *ar, Role::Button, &text, true);
            if self.hot(cid) {
                look.hover = Some(Hit::Action(*aid));
            }
            if self.down(cid) {
                look.pressed = Some(Hit::Action(*aid));
            }
            if self.ringed(cid) {
                look.focused = Some(Hit::Action(*aid));
            }
        }
        if let (Some(cid), Some(cr)) = (close, parts.close) {
            self.reg(cid, cr, Role::Button, "Close", true);
            // Which bar it closes, when a page shows more than one.
            self.describe(label.trim());
            if self.hot(cid) {
                look.hover = Some(Hit::Close);
            }
            if self.down(cid) {
                look.pressed = Some(Hit::Close);
            }
            if self.ringed(cid) {
                look.focused = Some(Hit::Close);
            }
        }
        draw_infobar_with(self.p, &pal, r, bar, look);
        y + h
    }

    /// The toolkit's progress bar: `fraction` full, or running to and fro for `None`.
    pub fn progress(&mut self, id: Id, r: Rect, fraction: Option<f32>, label: &str) {
        let pal = self.pal;
        self.reg(id, r, Role::Progress(fraction), label, false);
        match fraction {
            Some(f) => slider::draw_progress(self.p, &pal, r, f),
            None => slider::draw_progress_indeterminate(self.p, &pal, self.cx.anim(), id, r),
        }
    }

    /// A label and its value on one line, as the details panes list their facts. Returns the y
    /// of the next line.
    #[allow(clippy::too_many_arguments)] // a place, two texts and a name
    pub fn fact(
        &mut self,
        id: Id,
        x: f32,
        y: f32,
        label_w: f32,
        w: f32,
        label: &str,
        value: &str,
    ) -> f32 {
        let pal = self.pal;
        // The mockup's `.fact`: label and value both 12.5.
        self.p
            .text(Face::Ui, 12.5, x, y + 9.0, label, pal.muted, label_w);
        let h = self
            .p
            .paragraph(Face::Ui, 12.5, x + label_w, y, w - label_w, value, pal.text);
        self.reg(
            id,
            Rect::new(x + label_w, y, w - label_w, h),
            Role::Text,
            value,
            false,
        );
        y + h.max(18.0) + 6.0
    }

    // -- pieces the toolkit has no widget for --

    /// The fill of a card in this theme: Light and Dark a shade off the page, Bold the bar
    /// colour (docs/DESIGN_1_0.md, "Tokens", card).
    pub fn card_fill(&self) -> Rgb {
        let pal = self.pal;
        if !self.look.outlined && !self.hc {
            mix(pal.page, pal.text, if pal.dark { 0.07 } else { 0.04 })
        } else if pal.dark {
            pal.bar
        } else {
            pal.field
        }
    }

    pub fn card(&mut self, r: Rect) {
        let pal = self.pal;
        let fill = self.card_fill();
        let radius = self.look.radius;
        if !self.look.outlined && !self.hc {
            // Light and Dark: no outline. A contrast theme keeps it: there a shade says nothing.
            self.p.rbox(r, radius, fill);
        } else {
            crate::paint::frame(self.p, r, radius, fill, pal.line);
        }
    }

    /// A sunken box inside a card, for a group of facts: the mockup's `.well`, radius 8 with a
    /// 1 DIP `line` edge in every theme, the page's colour in Light and the field's in Dark and
    /// Bold (`.window.dark .well`).
    pub fn well(&mut self, r: Rect) {
        let pal = self.pal;
        let fill = if pal.dark && !self.hc {
            pal.field
        } else {
            pal.page
        };
        crate::paint::frame(self.p, r, 8.0, fill, pal.line);
    }

    pub fn divider(&mut self, x: f32, y: f32, w: f32) {
        let px = self.p.px();
        let line = self.pal.line;
        self.p.fill(Rect::new(x, y, w, px), line);
    }

    pub fn chip_w(&mut self, label: &str) -> f32 {
        self.p.measure(Face::Ui, 11.5, label) + 16.0
    }

    /// A small labelled pill; returns its width.
    pub fn chip(&mut self, x: f32, cy: f32, label: &str, tone: Tone) -> f32 {
        let pal = self.pal;
        let w = self.chip_w(label);
        let r = Rect::new(x, cy - 10.0, w, 20.0);
        let (fill, line, ink) = match tone {
            Tone::Good | Tone::Caution | Tone::Accent | Tone::Bad => {
                // TK-25: Information is the mockup's fixed #EEF5FC / #1B2A33, not the accent's tint.
                let c = severity_colors_with(
                    match tone {
                        Tone::Good => Severity::Success,
                        Tone::Caution => Severity::Warning,
                        Tone::Bad => Severity::Error,
                        _ => Severity::Info,
                    },
                    &pal,
                    self.hc,
                    InfoFill::Fixed,
                );
                (c.fill, c.line, c.ink)
            }
            Tone::Neutral => (pal.hover, pal.line, pal.muted),
            Tone::Outline => (pal.page, pal.popup_line, pal.muted),
        };
        if self.hc {
            // A tint of the page says nothing in a contrast theme: the frame and the words do.
            self.p.frame(r, 10.0, pal.page, pal.text);
            self.p.text_center(Face::Ui, 11.5, r, label, pal.text);
        } else {
            self.p.frame(r, 10.0, fill, line);
            self.p.text_center(Face::Ui, 11.5, r, label, ink);
        }
        w
    }

    /// A rounded square with the first letter of a name.
    pub fn tile(&mut self, r: Rect, name: &str, publisher: &str) {
        let first = name.chars().find(|c| c.is_alphanumeric()).unwrap_or('?');
        let initial: String = first.to_uppercase().collect();
        if self.hc {
            let pal = self.pal;
            self.p.frame(r, r.w * 0.23, pal.page, pal.text);
            self.p
                .text_center(Face::Semibold, r.w * 0.48, r, &initial, pal.text);
        } else {
            self.p.rbox(r, r.w * 0.23, tile_colour(publisher));
            self.p
                .text_center(Face::Semibold, r.w * 0.48, r, &initial, [255, 255, 255]);
        }
    }

    /// A bar of several colours: each part's share of `r` is its share of the parts' sum.
    pub fn parts_bar(&mut self, r: Rect, parts: &[(f32, Rgb)]) {
        let pal = self.pal;
        let total: f32 = parts.iter().map(|p| p.0.max(0.0)).sum();
        self.p.rbox(r, r.h / 2.0, pal.hover);
        if total <= 0.0 {
            return;
        }
        let old = self.p.clip(r);
        let mut x = r.x;
        let live: Vec<&(f32, Rgb)> = parts.iter().filter(|p| p.0 > 0.0).collect();
        for (i, (v, c)) in live.iter().enumerate() {
            let w = r.w * v / total;
            let gap = if i + 1 < live.len() { 2.0 } else { 0.0 };
            self.p
                .rbox(Rect::new(x, r.y, (w - gap).max(1.0), r.h), r.h / 2.0, *c);
            x += w;
        }
        self.p.restore(old);
        if self.hc {
            self.p.stroke_path(
                &mdshared_ui::gfx::Path::polygon(&[
                    (r.x, r.y),
                    (r.right(), r.y),
                    (r.right(), r.bottom()),
                    (r.x, r.bottom()),
                ]),
                1.0,
                pal.text,
                1.0,
            );
        }
    }

    /// A ring that is `fraction` full, with `text` in its middle: the days an item has left.
    pub fn ring_gauge(&mut self, cx: f32, cy: f32, radius: f32, fraction: f32, text: &str, c: Rgb) {
        let pal = self.pal;
        let width = (radius * 0.22).max(2.5);
        self.p.ring(cx, cy, radius, width, pal.hover, 1.0);
        // The toolkit's arc takes turns clockwise from twelve o'clock, not radians.
        let f = fraction.clamp(0.0, 1.0);
        if f > 0.0 {
            self.p.arc(cx, cy, radius, width, 0.0, f, c, 1.0);
        }
        let r = Rect::new(cx - radius, cy - radius, radius * 2.0, radius * 2.0);
        self.p
            .text_center(Face::Semibold, (radius * 0.62).max(10.0), r, text, pal.text);
    }

    /// A ring of several colours: each part's share of the ring is its share of the parts' sum.
    /// A small gap parts them, so that a contrast theme, where they may be one colour, still
    /// shows how many there are.
    pub fn donut(&mut self, cx: f32, cy: f32, radius: f32, width: f32, parts: &[(f32, Rgb)]) {
        let pal = self.pal;
        self.p.ring(cx, cy, radius, width, pal.hover, 1.0);
        let live: Vec<&(f32, Rgb)> = parts.iter().filter(|p| p.0 > 0.0).collect();
        let total: f32 = live.iter().map(|p| p.0).sum();
        if total <= 0.0 {
            return;
        }
        // In turns clockwise from twelve o'clock, as the toolkit's arc takes them. Its ends are
        // round and reach half the width past each end, so the gap is that and a little more.
        let gap = if live.len() > 1 && radius > 0.0 {
            (width / radius + 0.06) / std::f32::consts::TAU
        } else {
            0.0
        };
        let mut from = 0.0_f32;
        for (v, c) in live {
            let sweep = v / total;
            if sweep > gap * 1.5 {
                self.p.arc(
                    cx,
                    cy,
                    radius,
                    width,
                    from + gap / 2.0,
                    from + sweep - gap / 2.0,
                    *c,
                    1.0,
                );
            } else {
                // Too small a share for a part with gaps: a dot where its middle is.
                let mid = from + sweep / 2.0;
                self.p
                    .arc(cx, cy, radius, width, mid - 0.002, mid + 0.002, *c, 1.0);
            }
            from += sweep;
        }
    }
}

/// The focus scope of whatever is open over the page (the dialog, the palette, the sheet).
pub const SCOPE: Id = Id("Overlay", 0);

/// A push button's face, the mockup's `.btn`: radius 4 (DESIGN_1_0 Tokens > Shape) with the
/// `--pline` (`popup_line`) edge; `.primary` fills and edges with the accent. `.btn:disabled`
/// swaps the fill for `field` and keeps the edge and the radius, so a disabled primary keeps its
/// accent edge and a button does not change shape when it becomes usable. A subtle button has
/// neither fill nor edge at rest (nor when disabled). A standard button's fill is `hover`
/// while hovered and `press` while held (`.btn:hover`, `.btn:active`); a primary's whole face
/// is the accent at `brightness(.93)` while hovered, held or not (`.btn.primary:hover`; its
/// `background` outranks `.btn:active`), in every theme ([`PRIMARY_HOVER`], and its words and
/// glyph with it, [`push_ink`]). The words and glyph are the caller's.
/// The mockup's `.btn.primary:hover{filter:brightness(.93)}`.
pub const PRIMARY_HOVER: f32 = 0.93;

/// `c` through CSS `brightness(k)`: each channel times `k`, as the browser applies the filter
/// to the sRGB values.
pub fn brightness(c: Rgb, k: f32) -> Rgb {
    c.map(|v| (f32::from(v) * k).round().clamp(0.0, 255.0) as u8)
}

/// The words and glyph of an enabled push button: the primary's `on_accent`, filtered with its
/// face while hovered; the text colour on the others. In high contrast a primary keeps the
/// system's pair (Highlight / HighlightText) hovered or not: a filtered colour is no system
/// colour.
fn push_ink(pal: &Palette, style: Style, hot: bool, hc: bool) -> Rgb {
    match style {
        Style::Accent if hot && !hc => brightness(pal.on_accent, PRIMARY_HOVER),
        Style::Accent => pal.on_accent,
        Style::Standard | Style::Subtle => pal.text,
    }
}

/// An enabled primary's face and, when it has one, the frame inside its edge. The mockup's
/// `brightness(.93)` while hovered; in high contrast Highlight stays the face (a filtered colour
/// is no system colour) and hovering or holding shows as a HighlightText frame inside it.
fn primary_face(pal: &Palette, hot: bool, hc: bool) -> (Rgb, Option<Rgb>) {
    match (hot, hc) {
        (true, true) => (pal.accent, Some(pal.on_accent)),
        (false, true) | (false, false) => (pal.accent, None),
        (true, false) => (brightness(pal.accent, PRIMARY_HOVER), None),
    }
}

#[allow(clippy::too_many_arguments)] // the place, the style and the button's four states
fn push_face(
    p: &mut Painter,
    pal: &Palette,
    r: Rect,
    style: Style,
    hot: bool,
    down: bool,
    enabled: bool,
    hc: bool,
) {
    const RADIUS: f32 = 4.0;
    let press = down && hot;
    match style {
        Style::Subtle => {
            if enabled && let Some(fill) = chrome::button_fill(pal, hot, press, false, false) {
                p.rbox(r, RADIUS, fill);
            }
        }
        Style::Accent if !enabled => crate::paint::frame(p, r, RADIUS, pal.field, pal.accent),
        Style::Standard if !enabled => crate::paint::frame(p, r, RADIUS, pal.field, pal.popup_line),
        Style::Accent => {
            let (fill, frame) = primary_face(pal, hot || press, hc);
            p.rbox(r, RADIUS, fill);
            if let Some(line) = frame {
                crate::paint::frame(p, r.inset(1.0), RADIUS - 1.0, fill, line);
            }
        }
        Style::Standard => {
            let fill = if press {
                pal.press
            } else if hot {
                pal.hover
            } else {
                mix(pal.popup, pal.text, 0.04)
            };
            crate::paint::frame(p, r, RADIUS, fill, pal.popup_line);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mdshared_ui::theme::{DARK, LIGHT};

    #[test]
    fn a_hovered_primary_darkens_as_the_mockups_brightness_filter_in_every_theme() {
        // `.btn.primary:hover{filter:brightness(.93)}`: the accent's channels times 0.93.
        assert_eq!(brightness([0x71, 0x60, 0xE8], 0.93), [105, 89, 216]);
        assert_eq!(brightness([255, 255, 255], 0.93), [237, 237, 237]);
        for pal in [LIGHT, DARK] {
            let h = brightness(pal.accent, PRIMARY_HOVER);
            let lum = |c: Rgb| c.iter().map(|v| u32::from(*v)).sum::<u32>();
            assert!(lum(h) < lum(pal.accent), "{:?} to {h:?}", pal.accent);
            assert_eq!(
                push_ink(&pal, Style::Accent, true, false),
                brightness(pal.on_accent, 0.93)
            );
            assert_eq!(push_ink(&pal, Style::Accent, false, false), pal.on_accent);
            assert_eq!(push_ink(&pal, Style::Standard, true, false), pal.text);
        }
    }

    #[test]
    fn in_high_contrast_a_hovered_primary_keeps_the_systems_colour_pair() {
        // Reviewer nit (step 4 task b): no filtered, non-system colour under high contrast.
        for pal in [LIGHT, DARK] {
            assert_eq!(push_ink(&pal, Style::Accent, true, true), pal.on_accent);
            assert_eq!(push_ink(&pal, Style::Accent, false, true), pal.on_accent);
            assert_eq!(push_ink(&pal, Style::Standard, true, true), pal.text);
            // The face: Highlight, and a HighlightText frame while hovered; never the filter.
            assert_eq!(
                primary_face(&pal, true, true),
                (pal.accent, Some(pal.on_accent))
            );
            assert_eq!(primary_face(&pal, false, true), (pal.accent, None));
            assert_eq!(
                primary_face(&pal, true, false),
                (brightness(pal.accent, PRIMARY_HOVER), None)
            );
        }
    }
}
