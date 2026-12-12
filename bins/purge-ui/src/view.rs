//! The window's own state: what the toolkit's widgets keep between frames (a text field's
//! caret, a table's column widths, a scroll offset on its way, an open drop-down), and where the
//! last frame put the things the pointer can take hold of. None of it is the application's data:
//! that is `model`.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use mdshared_ui::dropdown::Dropdown;
use mdshared_ui::gfx::{Gfx, Rect};
use mdshared_ui::rows::Rows;
use mdshared_ui::scroll::SmoothScroll;
use mdshared_ui::table::{Align, Column, Table};
use mdshared_ui::textfield::{EditLabels, FieldArea, FieldInput, TextField};
use purge_model::ProgramId;

use crate::look::ThemeChoice;
use crate::model::{Model, Page};
use crate::transition::PageSwitch;
use crate::ui::{Ctl, Id};

fn ordinary_field() -> TextField {
    let mut field = TextField::new();
    field.set_undo(true);
    field
}

/// A list of rows of one height, scrolled: the scroll on its way and the last frame's place.
pub struct ListView {
    pub scroll: SmoothScroll,
    /// The viewport, as last drawn.
    pub area: Rect,
    pub row_h: f32,
    /// Program identities in the order drawn by the last frame.
    pub painted: Vec<ProgramId>,
    pub painted_cursor: Option<ProgramId>,
    pub painted_inventory: u64,
    /// The offset the last frame drew at.
    pub offset: f32,
    /// The scrollbar's track and thumb, as last drawn (its pointer: `bars::Pane::Programs`).
    pub bar: Option<(Rect, Rect)>,
    /// The scrollbar is held (its thumb dragged or its track paging): no row is hot meanwhile.
    pub bar_held: bool,
    /// The row under the pointer.
    pub hot: Option<usize>,
    /// What scrolls above the first row: the "Needs attention" group and the list's label
    /// (Programs step 3). The rows start this far down the content.
    pub lead: f32,
}

impl ListView {
    pub fn new() -> ListView {
        ListView {
            scroll: SmoothScroll::new(),
            area: Rect::default(),
            row_h: 40.0,
            painted: Vec::new(),
            painted_cursor: None,
            painted_inventory: 0,
            offset: 0.0,
            bar: None,
            bar_held: false,
            hot: None,
            lead: 0.0,
        }
    }

    pub fn content(&self) -> f32 {
        self.lead + self.painted.len() as f32 * self.row_h
    }

    /// The rows as the last frame drew them: their scroll is the list's less the lead, so a row's
    /// rectangle and the row under a point are where the frame drew them.
    pub fn rows(&self) -> Rows {
        Rows {
            row_h: self.row_h,
            view: self.area.h,
            count: self.painted.len(),
            scroll: self.offset - self.lead,
        }
    }

    /// The rows the viewport shows, with the lead above them.
    pub fn visible(&self) -> std::ops::Range<usize> {
        let count = self.painted.len();
        if count == 0 || self.row_h <= 0.0 {
            return 0..0;
        }
        let top = (self.offset - self.lead).max(0.0);
        let bottom = self.offset + self.area.h - self.lead;
        if bottom <= 0.0 {
            return 0..0;
        }
        let first = ((top / self.row_h).floor() as usize).min(count);
        let end = ((bottom / self.row_h).ceil() as usize).clamp(first, count);
        first..end
    }

    /// The rows where the scroll is going, for the keys: a second arrow press while the list
    /// still glides counts from where it will stop.
    pub fn rows_at_target(&self) -> Rows {
        Rows {
            scroll: self.scroll.target(),
            ..self.rows()
        }
    }

    pub fn row_at(&self, x: f32, y: f32) -> Option<usize> {
        if !self.area.contains(x, y) {
            return None;
        }
        self.rows().row_at(self.area, x, y)
    }

    pub fn wheel(&mut self, dy: f32) -> bool {
        self.scroll.scroll_by(-dy, self.content(), self.area.h)
    }

    pub fn reveal(&mut self, row: usize) {
        let top = self.lead + row as f32 * self.row_h;
        let bottom = top + self.row_h;
        let now = self.scroll.target();
        let to = if top < now {
            top
        } else if bottom > now + self.area.h {
            bottom - self.area.h
        } else {
            now
        };
        self.scroll.scroll_to(to, self.content(), self.area.h);
    }

    /// [`ListView::reveal`] without the glide: the row is wholly in view at once, and the place
    /// the last frame drew at says so (a scripted click that follows aims at the row where the
    /// next frame draws it).
    pub fn jump_reveal(&mut self, row: usize) {
        self.reveal(row);
        let to = self.scroll.target();
        self.scroll.jump_to(to, self.content(), self.area.h);
        self.offset = self.scroll.target();
    }

    pub fn jump_top(&mut self) {
        self.scroll.jump_to(0.0, self.content(), self.area.h);
    }
}

/// What the Uninstall page stamps on what the model tells it, which has no clock: when each
/// line of the run's log was first shown, how long the uninstaller has run, when the program was
/// confirmed gone, how long the scan took and when a restore point was seen made; and the log's
/// feed (`mdshared_ui::feed`, which follows its end while the user is at it).
pub struct RunStamps {
    /// The program the stamps are for ("" before one).
    pub program: String,
    /// "HH:MM:SS" of each line of the log, as first shown.
    pub log: Vec<String>,
    /// When the uninstaller step became busy; `None` while it is not.
    pub run_since: Option<std::time::Instant>,
    /// When the post-exit ARP grace wait began; `None` outside that wait.
    pub wait_since: Option<std::time::Instant>,
    /// "HH:MM" when the program was confirmed gone.
    pub gone_at: Option<String>,
    /// When the scan began, and how long it took in seconds.
    pub scan_since: Option<std::time::Instant>,
    pub scan_took: Option<f32>,
    /// "HH:MM" when the move's restore point was seen made.
    pub restore_at: Option<String>,
    /// The log's feed and the width its heights were measured at.
    pub feed: mdshared_ui::feed::Feed,
    pub feed_w: f32,
    /// Where the log's lines are (the wheel scrolls the feed there).
    pub log_area: Rect,
}

impl RunStamps {
    pub fn new() -> RunStamps {
        RunStamps {
            program: String::new(),
            log: Vec::new(),
            run_since: None,
            wait_since: None,
            gone_at: None,
            scan_since: None,
            scan_took: None,
            restore_at: None,
            feed: mdshared_ui::feed::Feed::new(0.0).with_gap(3.0),
            feed_w: 0.0,
            log_area: Rect::default(),
        }
    }
}

impl Default for RunStamps {
    fn default() -> Self {
        Self::new()
    }
}

/// A question the Uninstall page asks before it acts (mockup rev 4's `confirm` dialogs): its
/// Cancel has the keyboard first, Escape is Cancel, and the primary does the act.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ask {
    /// "Cancel the remaining queue?", naming the programs it drops.
    CancelRemaining(Vec<String>),
    /// "Skip this review?"
    SkipReview,
    /// "Always keep this item?", for the row it was asked about (its id and its name).
    KeepItem(purge_rpc::methods::CandidateRef, String),
}

impl Ask {
    /// Its title, body, Cancel's and the primary's words.
    pub fn words(&self) -> (String, String, &'static str, &'static str) {
        use purge_ui_model::leftovers::text as lt;
        use purge_ui_model::pipeline::strings as ps;
        match self {
            Ask::CancelRemaining(names) => (
                ps::CANCEL_REMAINING_TITLE.to_owned(),
                ps::cancel_remaining_body(names),
                "Cancel",
                ps::CANCEL_REMAINING_OK,
            ),
            Ask::SkipReview => (
                lt::SKIP_TITLE.to_owned(),
                lt::SKIP_BODY.to_owned(),
                "Cancel",
                lt::SKIP_OK,
            ),
            Ask::KeepItem(_, name) => (
                lt::KEEP_ASK_TITLE.to_owned(),
                lt::keep_ask_body(name),
                "Cancel",
                lt::KEEP_ASK_OK,
            ),
        }
    }
}

/// The drop-downs. Each holds indices; the model holds what they mean.
pub struct Dropdowns {
    pub restore: Dropdown<usize>,
    /// M4-SETTINGS: where the restore-point box starts, and scan or ask.
    pub pref_restore: Dropdown<usize>,
    pub after: Dropdown<usize>,
}

/// The id of the programs table's check column (the other columns' ids are the sort keys').
pub const CHECK_COLUMN: u32 = 5;

/// The segmented row of Theme: each option is `Id(name, n)`, n from 1 in
/// [`crate::look::Choice::ALL`] order, in a radio group named by `name` (the AutomationId the
/// drop-down had).
pub const THEME_CHOICE: &str = "ThemeChoice";
pub const DD_RESTORE: Id = Id("RestorePointBox", 0);
// M4-SETTINGS.
pub const DD_PREF_RESTORE: Id = Id("PrefRestorePoint", 0);
pub const DD_AFTER: Id = Id("PrefAfterUninstall", 0);
pub const DD_ALL: [Id; 3] = [DD_PREF_RESTORE, DD_AFTER, DD_RESTORE];

pub const RESTORE_MODES: [&str; 3] = ["Off", "High-risk changes only (default)", "Always"];

impl Dropdowns {
    fn new() -> Dropdowns {
        let of = |labels: Vec<String>| Dropdown::new(labels.into_iter().enumerate(), 0);
        Dropdowns {
            restore: of(RESTORE_MODES.iter().map(|s| s.to_string()).collect()),
            pref_restore: of(RESTORE_MODES.iter().map(|s| s.to_string()).collect()),
            after: of(crate::screens::AFTER_TITLES
                .iter()
                .map(|s| s.to_string())
                .collect()),
        }
    }

    pub fn get(&mut self, id: Id) -> Option<&mut Dropdown<usize>> {
        match id {
            DD_RESTORE => Some(&mut self.restore),
            DD_PREF_RESTORE => Some(&mut self.pref_restore),
            DD_AFTER => Some(&mut self.after),
            _ => None,
        }
    }

    /// The drop-down `id`, to read.
    pub fn get_ref(&self, id: Id) -> Option<&Dropdown<usize>> {
        match id {
            DD_RESTORE => Some(&self.restore),
            DD_PREF_RESTORE => Some(&self.pref_restore),
            DD_AFTER => Some(&self.after),
            _ => None,
        }
    }

    /// The drop-down whose menu is open, if any.
    pub fn open(&self) -> Option<Id> {
        [
            (DD_RESTORE, &self.restore),
            (DD_PREF_RESTORE, &self.pref_restore),
            (DD_AFTER, &self.after),
        ]
        .into_iter()
        .find(|(_, d)| d.is_open())
        .map(|(id, _)| id)
    }

    /// Shows what the model holds: the model changes by a key or a shortcut too.
    pub fn sync(&mut self, m: &Model) {
        let set = |d: &mut Dropdown<usize>, i: usize| {
            if d.selected() != Some(i) {
                d.select(i);
            }
        };
        set(&mut self.restore, m.flow_restore_index());
        set(
            &mut self.pref_restore,
            crate::prefs::restore_index(m.prefs.restore_point),
        );
        set(
            &mut self.after,
            crate::prefs::after_index(m.prefs.after_uninstall),
        );
    }
}

/// The host timer of the search field's input (its edge scroll and its menu's delay).
pub const SEARCH_TIMER: &str = "purge.search-field";

/// The edit menus' words: Purge speaks English.
pub const EDIT_LABELS: EditLabels = EditLabels::ENGLISH;
/// The timer of the folder field of a forced removal (M4 F2), as [`SEARCH_TIMER`] is the search
/// field's.
pub const FORCE_PATH_TIMER: &str = "purge.force-path-field";

/// Which of the Programs page's menus is open (TK-15 glyph rows).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MenuKind {
    /// The page's More: Force remove a folder, Refresh, Record now, and the sort.
    PageMore,
    /// The details pane's More: the web, the uninstall command, Force remove.
    DetailMore,
    /// Filter: the three filters and Clear all.
    Filter,
    /// Edit, rename, or remove one saved assistant service.
    AssistService(u32),
    /// Copy or select the body of an Assistant dialog.
    AssistText,
}

pub enum MenuPlacement {
    Pointer(f32, f32),
    Anchor(Rect),
    Button(Rect),
}

/// The open toolkit menu and the control to return focus to when it closes.
pub struct PageMenu {
    pub author: String,
    pub kind: MenuKind,
    pub service_history: Option<purge_ui_model::assist::settings::ServiceSettingsIdentity>,
    pub row_inventory: Option<u64>,
    /// The program the details pane's More button belonged to when opened.
    pub program: Option<ProgramId>,
    pub menu: mdshared_ui::menu::Menu<u32>,
    pub return_focus: Id,
}

/// What is open over the Programs page: a dialog or a sheet of its own.
pub enum ProgramsModal {
    /// "Selected programs": every ticked program by name.
    Selected,
    /// The dropped-target sheet (or Scan a folder...).
    Drop(Box<purge_ui_model::programs::intake::DropPlan>),
    /// A list of programs to inspect: the Footprint's smaller programs or unknown sizes.
    Programs {
        title: String,
        ids: Vec<purge_model::ProgramId>,
    },
}

impl ProgramsModal {
    /// The dialog's name, its visible heading.
    pub fn title(&self) -> String {
        match self {
            ProgramsModal::Selected => {
                purge_ui_model::programs::overview::dialog::TITLE.to_string()
            }
            ProgramsModal::Drop(p) => p.heading.to_string(),
            ProgramsModal::Programs { title, .. } => title.clone(),
        }
    }

    /// Where the keyboard starts in it.
    pub fn start(&self) -> Id {
        match self {
            ProgramsModal::Selected => Id("SelectedBack", 0),
            ProgramsModal::Drop(_) => Id("SheetCancel", 0),
            ProgramsModal::Programs { .. } => Id("ListClose", 0),
        }
    }
}

/// What the last frame drew of the shell (`View::shell`).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Shell {
    pub rail: Option<crate::rail::Background>,
    pub band: bool,
    pub field_open: bool,
}

/// A short message at the bottom of the page that goes away by itself.
pub struct Toast {
    pub text: String,
    pub until: Instant,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct KeepErrorContext {
    page: Page,
    scan: Option<purge_ui_model::leftovers::ScanInfo>,
    phase: purge_ui_model::leftovers::LeftoversPhase,
    selected: Option<purge_rpc::methods::CandidateRef>,
}

impl KeepErrorContext {
    fn of(model: &Model) -> Self {
        let leftovers = &model.flow.leftovers;
        Self {
            page: model.page,
            scan: leftovers.scan().copied(),
            phase: leftovers.phase(),
            selected: leftovers.selected().copied(),
        }
    }
}

#[test]
fn keep_error_expires_when_the_item_scan_or_page_changes() {
    use purge_model::ScanMode;
    use purge_rpc::methods::ScanId;

    let mut model = Model::new(
        Default::default(),
        crate::model::Programs::new(crate::clock::programs(), |_| false),
        true,
    );
    model.page = Page::Pipeline;
    model.flow.leftovers.load_sample("Fixture", 3);
    let first = model.flow.leftovers.items()[0].candidate_id;
    let _ = model.flow.leftovers.select(first);
    let mut view = View::new();

    view.set_keep_error(&model, Some("Keep failed"));
    view.clear_stale_keep_error(&model);
    assert_eq!(view.keep_error(), Some("Keep failed"));
    let row = model.flow.leftovers.items()[1].candidate_id;
    let _ = model.flow.leftovers.select(row);
    view.clear_stale_keep_error(&model);
    assert_eq!(view.keep_error(), None);

    view.set_keep_error(&model, Some("Keep failed"));
    let _ = model
        .flow
        .leftovers
        .show_scan(ScanId::from_bits(1), ScanMode::Post, "Fixture", None);
    view.clear_stale_keep_error(&model);
    assert_eq!(view.keep_error(), None);

    model.page = Page::Settings;
    view.set_keep_error(&model, Some("Remove failed"));
    model.page = Page::History;
    view.clear_stale_keep_error(&model);
    assert_eq!(view.keep_error(), None);
}

pub struct View {
    pub assist: crate::screens::assist::AssistView,
    pub search: TextField,
    pub search_ime_caret: Option<Rect>,
    pub script_search_window_focused: bool,
    /// All of the search field's input (`textfield::FieldInput`): click, drag with edge
    /// scrolling, double and triple click, Shift+click, the right-click edit menu, the keys, and
    /// letting go of a lost press.
    pub search_input: FieldInput,
    /// The search field's frame and text as the last frame drew them; `None` until it is drawn.
    pub search_field: Option<FieldArea>,
    /// The search field's text area, as last drawn.
    pub search_area: Rect,
    /// The folder field of a forced removal (`ForcePathField`, M4 F2), wired whole like the
    /// search field (AGENTS.md rule 2): its text, all its input, and its frame as last drawn.
    pub force_path: TextField,
    pub force_ime_caret: Option<Rect>,
    pub force_rising: bool,
    pub force_input: FieldInput,
    pub force_field: Option<FieldArea>,
    /// The fonts and glyph caches the pointer's hits on text are measured with outside a draw
    /// (the search field's and the palette's query box). Made on first use; shaping uses the
    /// thread's one font collection, the one the window draws with.
    pub hit_gfx: Option<Gfx>,
    pub blink: Option<Duration>,
    pub table: Table,
    pub list: ListView,
    /// Program shown by the last frame's details pane.
    pub painted_details: Option<ProgramId>,
    /// Monotonic 0-based control/UIA keys assigned per removed `ProgramId` so an old control or
    /// UIA node can never address a different program after a row leaves.
    removed_keys: HashMap<ProgramId, u32>,
    pub dds: Dropdowns,
    /// "Commands and registry key" in the details pane.
    pub commands_open: bool,
    /// The leftovers list's scroll.
    pub left_scroll: SmoothScroll,
    pub left_area: Rect,
    pub left_content: f32,
    /// Which scan owns the review list offset, including while a move is pending.
    pub review_scan: Option<u64>,
    pub reveal_leftover: Option<purge_rpc::methods::CandidateRef>,
    /// A search result to reveal once the Programs list has its new layout.
    pub reveal_program: Option<purge_model::ProgramId>,
    /// A page's own scroll (Settings, History's detail), by page.
    pub page_scroll: SmoothScroll,
    /// The list and body offsets of pages other than the one currently open.
    page_scrolls: HashMap<Page, (SmoothScroll, SmoothScroll)>,
    pub scroll_page: Option<Page>,
    pub storage_session: Option<purge_model::exec::session::SessionId>,
    pub history_reveal: Option<purge_model::exec::session::SessionId>,
    pub prefs_save_failed: bool,
    keep_error: Option<(KeepErrorContext, &'static str)>,
    pub page_area: Rect,
    pub page_content: f32,
    /// The History page's timeline and view (plan step 5).
    pub hist: crate::screens::history::HistState,
    /// The cleanup whose quarantined items the Quarantine side pane has brought into view: the
    /// list opens below the pane's actions, at 1080 x 700 below its bottom, and is scrolled to
    /// once, on the first frame that shows it (DESIGN_1_0: reveal before focusing or invoking).
    pub items_revealed: Option<purge_model::exec::session::SessionId>,
    /// The delete choice already brought into view on the current page.
    pub delete_revealed: Option<(
        crate::model::Page,
        purge_model::exec::session::SessionId,
        bool,
    )>,
    /// The full card bounds before the scrolling viewport clips the controls.
    pub delete_choice_rect: Option<Rect>,
    /// The Uninstall run's stamps and log feed.
    pub run: RunStamps,
    /// A question open over the Uninstall page.
    pub ask: Option<Ask>,
    /// The leftovers review's evidence pane scrolls on its own (audit P1 12).
    pub ev_scroll: SmoothScroll,
    pub ev_area: Rect,
    pub ev_content: f32,
    pub evidence_item: Option<(u64, purge_rpc::methods::CandidateRef)>,
    /// The page and theme the last frame drew, to start the entrance when the page changes.
    pub shown: Option<(Page, ThemeChoice)>,
    /// The sidebar's width the last frame drew: while it moves, a page switch ends.
    pub shown_rail: Option<f32>,
    /// The window's client size (DIP) the last frame drew at.
    pub drawn_size: (f32, f32),
    /// The sidebar's model: the toolkit's navigation rail (TK-2, `crate::rail`), given the
    /// model's page, counts and collapsed state each frame.
    pub rail: mdshared_ui::rail::Rail,
    /// Where the last frame laid the rail out (the sidebar itself, `screens::rail_layout`), for its accessible tab list.
    pub rail_rows: Rect,
    /// What the last frame drew of the shell, for the walk's checks: the sidebar's background,
    /// whether Bold's band was laid behind the page's title, and whether the search field was
    /// drawn open.
    pub shell: Shell,
    /// How long a page's entrance takes: `transition::ENTRANCE_TIME`; the walk slows it down to
    /// act in the middle of one.
    pub entrance: Duration,
    /// The collapsed sidebar row whose label Esc dismissed, until neither the pointer (on the
    /// row or its label) nor the keyboard's ring is on it.
    pub rail_tip_hidden: Option<Id>,
    /// The collapsed sidebar row whose label the last frame showed: Esc dismisses it, and the
    /// pointer on the label keeps it.
    pub rail_tip_shown: Option<Id>,
    /// The page's one tooltip this frame (an accent swatch's name in Settings, a Programs
    /// control's label): the control, where it is, the words, and whether the pointer (not the
    /// ring) shows it; drawn over the page after it (`screens::page_tip`). Not kept across frames
    /// the page is not drawn in.
    pub page_tip: Option<(Id, Rect, String, bool)>,
    /// The pointer moved since the last key: of the collapse row's tooltip under the pointer and
    /// a ringed row's label, the later one shows (`screens::rail_tips`).
    pub pointer_newer: bool,
    /// The control whose tooltip the last frame showed: Esc dismisses it, and the pointer on it
    /// keeps it.
    pub page_tip_shown: Option<Id>,
    /// The control whose tooltip Esc dismissed, until neither the pointer nor the ring is on it.
    pub page_tip_hidden: Option<Id>,
    /// Settings: the section its index asked for, scrolled into view by the next frame; and the
    /// one it last chose with where that left the scroll (it stays current while the view is
    /// there).
    pub script_assistant_card: Rect,
    pub settings_section: Option<usize>,
    pub settings_pick: Option<(usize, f32)>,
    /// Settings: the part a link asked for (`screens::settings::Anchor`), scrolled to the top of
    /// the view by the next frame.
    pub settings_anchor: Option<crate::screens::Anchor>,
    pub page_tx: PageSwitch,
    /// How many page entrances have begun, for the walk: a stage of the Uninstall page plays
    /// none (`screens::enters`).
    pub entrances: u32,
    /// While a page comes in (`page_tx`), the page is drawn once and laid over the old one
    /// from then on: what it shows changed since (an event, the engine), so the next frame
    /// draws it again; whether the last frame drew it; and the controls it declared when it
    /// was drawn, which stand for it in the frames that lay it.
    pub page_dirty: bool,
    pub page_drawn: bool,
    pub page_ctls: Vec<Ctl>,
    pub page_descs: Vec<(Id, String)>,
    /// UI-FULLFROST: the frame as drawn while the window shows it keyed (`glass`).
    pub glass: crate::glass::Glass,
    /// A development run (a debug build, or `--script`): the launch markers' expander shows.
    pub dev: bool,
    pub toast: Option<Toast>,
    pub title_search: crate::search_bar::TitleSearch,
    pub search_read_history: bool,
    /// When the dialog over the page opened, to let it rise into place.
    pub dialog_opened: bool,
    /// The confirmation's body: its scroll, area and height, while it is open. (When it was
    /// first drawn is the dialog's own, `flow::Confirm::opened`.)
    pub confirm_scroll: SmoothScroll,
    pub confirm_area: Rect,
    pub confirm_content: f32,
    /// The launch marker: ms from the start of `main` to the first frame drawn.
    pub first_frame_ms: Option<f64>,
    /// Programs step 3: the open menu.
    pub menu: Option<PageMenu>,
    /// What is open over the Programs page.
    pub pmodal: Option<ProgramsModal>,
    /// The Footprint view (else the list).
    pub footprint: bool,
    /// The files dragged over the window (TK-13), and what the overlay says of the first.
    pub file_hover: mdshared_ui::dnd::FileHover,
    pub drag_target: Option<(String, Option<String>)>,
    /// The files dropped since the last frame took them.
    pub dropped: Vec<std::path::PathBuf>,
    /// Escape cancelled the overlay of the drag under way: its drop is not taken. The next drag
    /// over the window (or the drag leaving it) ends this. During a real system drag Windows runs
    /// its own OLE loop and the window gets no keys: the drag source takes Escape there, which
    /// arrives as `FileHoverCancelled`. This covers a key that does reach the window (the walk's
    /// synthetic events); it is harmless otherwise.
    pub drop_cancelled: bool,
    /// The Footprint's tiles as laid out (TK-11, `treemap::layout`), in size order with the
    /// smaller programs' tile last, for the arrows; and whether each showed its words.
    pub tiles: Vec<mdshared_ui::treemap::Tile>,
    pub tiles_labelled: Vec<bool>,
    /// The details pane's own scroll, its viewport and its content's height.
    pub details_scroll: SmoothScroll,
    /// The Details control that last paged the pane, until keyboard focus moves.
    pub details_paging_focus: Option<Id>,
    pub details_area: Rect,
    pub details_content: f32,
    pub details_program: Option<ProgramId>,
    /// The list of the dialog open over Programs ("Selected programs", a list of programs to
    /// inspect): its offset, where it shows and how tall its rows are together.
    pub pdialog_scroll: SmoothScroll,
    pub pdialog_area: Rect,
    pub pdialog_content: f32,
    /// The dropped-target sheet's model while it is open (TK-14, `overlay::Sheet`): its focus
    /// scope, its scrim and card, and the press under way.
    pub sheet: Option<mdshared_ui::overlay::Sheet<Id>>,
    /// The list's columns are the compact set (no Installed).
    pub table_compact: bool,
    /// The details pane is drawn (the list takes the width at a narrow window with nothing
    /// inspected).
    pub pane_shown: bool,
}

impl View {
    pub fn switch_scroll_page(&mut self, from: Page, to: Page) {
        self.page_scrolls.insert(
            from,
            (
                std::mem::take(&mut self.left_scroll),
                std::mem::take(&mut self.page_scroll),
            ),
        );
        if let Some((left, body)) = self.page_scrolls.remove(&to) {
            self.left_scroll = left;
            self.page_scroll = body;
        }
    }

    pub fn set_keep_error(&mut self, model: &Model, message: Option<&'static str>) {
        self.keep_error = message.map(|message| (KeepErrorContext::of(model), message));
    }

    pub fn clear_stale_keep_error(&mut self, model: &Model) {
        if self
            .keep_error
            .is_some_and(|(context, _)| context != KeepErrorContext::of(model))
        {
            self.keep_error = None;
        }
    }

    pub fn keep_error(&self) -> Option<&'static str> {
        self.keep_error.map(|(_, message)| message)
    }

    pub fn new() -> View {
        let table = program_table(false);
        View {
            assist: crate::screens::assist::AssistView::default(),
            search: ordinary_field(),
            search_ime_caret: None,
            script_search_window_focused: false,
            search_input: FieldInput::new()
                .undo_rows(true)
                .labels(EDIT_LABELS)
                .timer_name(SEARCH_TIMER),
            search_field: None,
            force_path: ordinary_field(),
            force_ime_caret: None,
            force_rising: false,
            force_input: FieldInput::new()
                .undo_rows(true)
                .labels(EDIT_LABELS)
                .timer_name(FORCE_PATH_TIMER),
            force_field: None,
            search_area: Rect::default(),
            hit_gfx: None,
            blink: None,
            table,
            list: ListView::new(),
            painted_details: None,
            removed_keys: HashMap::new(),
            dds: Dropdowns::new(),
            commands_open: true,
            left_scroll: SmoothScroll::new(),
            review_scan: None,
            left_area: Rect::default(),
            left_content: 0.0,
            reveal_leftover: None,
            reveal_program: None,
            page_scroll: SmoothScroll::new(),
            page_scrolls: HashMap::new(),
            scroll_page: None,
            storage_session: None,
            history_reveal: None,
            prefs_save_failed: false,
            keep_error: None,
            items_revealed: None,
            delete_revealed: None,
            delete_choice_rect: None,
            run: RunStamps::new(),
            ask: None,
            ev_scroll: SmoothScroll::new(),
            evidence_item: None,
            ev_area: Rect::default(),
            ev_content: 0.0,
            page_area: Rect::default(),
            page_content: 0.0,
            hist: crate::screens::history::HistState::new(),
            shown: None,
            shown_rail: None,
            drawn_size: crate::winplace::FIXED,
            rail: crate::rail::new(),
            rail_rows: Rect::default(),
            shell: Shell::default(),
            entrance: crate::transition::ENTRANCE_TIME,
            rail_tip_hidden: None,
            rail_tip_shown: None,
            page_tip: None,
            pointer_newer: false,
            page_tip_shown: None,
            page_tip_hidden: None,
            script_assistant_card: Rect::default(),
            settings_section: None,
            settings_pick: None,
            settings_anchor: None,
            page_tx: PageSwitch::new("page"),
            entrances: 0,
            page_dirty: false,
            page_drawn: true,
            page_ctls: Vec::new(),
            page_descs: Vec::new(),
            glass: crate::glass::Glass::default(),
            dev: cfg!(debug_assertions),
            toast: None,
            title_search: crate::search_bar::TitleSearch::new(),
            search_read_history: false,
            dialog_opened: false,
            confirm_scroll: SmoothScroll::new(),
            confirm_area: Rect::default(),
            confirm_content: 0.0,
            first_frame_ms: None,
            menu: None,
            pmodal: None,
            footprint: false,
            file_hover: mdshared_ui::dnd::FileHover::new(),
            drag_target: None,
            dropped: Vec::new(),
            drop_cancelled: false,
            tiles: Vec::new(),
            tiles_labelled: Vec::new(),
            details_scroll: SmoothScroll::new(),
            details_paging_focus: None,
            details_program: None,
            details_area: Rect::default(),
            details_content: 0.0,
            pdialog_scroll: SmoothScroll::new(),
            pdialog_area: Rect::default(),
            pdialog_content: 0.0,
            sheet: None,
            table_compact: false,
            pane_shown: true,
        }
    }

    /// Monotonic 0-based key for a removed program, kept stable across refreshes and removals.
    pub fn removed_key(&mut self, id: &ProgramId) -> u32 {
        if let Some(&key) = self.removed_keys.get(id) {
            return key;
        }
        let key = self.removed_keys.len() as u32;
        self.removed_keys.insert(id.clone(), key);
        key
    }

    /// Existing monotonic key for a removed program, if one has been assigned.
    pub fn removed_key_of(&self, id: &ProgramId) -> Option<u32> {
        self.removed_keys.get(id).copied()
    }
}

/// The list's columns (mockup rev 4 `.cols`): the tick 38, the icon 36, the name the rest (at
/// least 150), Size 104, Expected leftovers 148 and Installed 96; `compact` (the container 900
/// wide or less) is 38, 36, the name (at least 120), 84 and 132, with no Installed.
pub fn program_table(compact: bool) -> Table {
    let mut cols = vec![
        Column::new(CHECK_COLUMN, "", 38.0)
            .min(38.0)
            .unsortable()
            .fixed(),
        Column::new(0, "", 36.0).min(36.0).unsortable().fixed(),
        Column::new(1, "Name", 220.0)
            .min(if compact { 120.0 } else { 150.0 })
            .flex(1.0),
        Column::new(2, "Size", if compact { 84.0 } else { 104.0 })
            .align(Align::Right)
            .fixed(),
        Column::new(3, "Expected leftovers", if compact { 132.0 } else { 148.0 }).fixed(),
    ];
    if !compact {
        cols.push(Column::new(4, "Installed", 96.0).fixed());
    }
    Table::new(cols)
}
