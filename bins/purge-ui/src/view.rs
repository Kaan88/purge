//! The window's own state: what the toolkit's widgets keep between frames (a text field's
//! caret, a table's column widths, a scroll offset on its way, an open drop-down), and where the
//! last frame put the things the pointer can take hold of. None of it is the application's data:
//! that is `model`.

use std::time::{Duration, Instant};

use mdshared_ui::controls::number::NumberField;
use mdshared_ui::dropdown::Dropdown;
use mdshared_ui::gfx::{Gfx, Rect};
use mdshared_ui::palette::Palette as CommandPalette;
use mdshared_ui::rows::Rows;
use mdshared_ui::scroll::SmoothScroll;
use mdshared_ui::table::{self, Align, Column, Table};
use mdshared_ui::textfield::{EditLabels, FieldArea, FieldInput, TextField};

use mdshared_app::backdrop::Backdrop;

use crate::look::{Choice, Covers, Design, Preset, Transition};
use crate::model::{Model, Page, SortKey};
use crate::transition::PageSwitch;
use crate::ui::{Ctl, Id};

/// A list of rows of one height, scrolled: the scroll on its way and the last frame's place.
pub struct ListView {
    pub scroll: SmoothScroll,
    /// The viewport, as last drawn.
    pub area: Rect,
    pub row_h: f32,
    pub count: usize,
    /// The offset the last frame drew at.
    pub offset: f32,
    /// The scrollbar's track and thumb, as last drawn.
    pub bar: Option<(Rect, Rect)>,
    /// The thumb is held: how far below its top.
    pub drag: Option<f32>,
    /// The row under the pointer.
    pub hot: Option<usize>,
    pub bar_hot: bool,
}

impl ListView {
    pub fn new() -> ListView {
        ListView {
            scroll: SmoothScroll::new(),
            area: Rect::default(),
            row_h: 40.0,
            count: 0,
            offset: 0.0,
            bar: None,
            drag: None,
            hot: None,
            bar_hot: false,
        }
    }

    pub fn content(&self) -> f32 {
        self.count as f32 * self.row_h
    }

    /// The rows as the last frame drew them.
    pub fn rows(&self) -> Rows {
        Rows {
            row_h: self.row_h,
            view: self.area.h,
            count: self.count,
            scroll: self.offset,
        }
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
        let to = self.rows_at_target().reveal(row);
        self.scroll.scroll_to(to, self.content(), self.area.h);
    }

    pub fn jump_top(&mut self) {
        self.scroll.jump_to(0.0, self.content(), self.area.h);
    }
}

/// The drop-downs. Each holds indices; the model holds what they mean.
pub struct Dropdowns {
    pub sort: Dropdown<usize>,
    pub transition: Dropdown<usize>,
    pub preset: Dropdown<usize>,
    pub backdrop: Dropdown<usize>,
    /// UI-FULLFROST: what the backdrop covers.
    pub covers: Dropdown<usize>,
    pub restore: Dropdown<usize>,
    /// M4-SETTINGS: where the restore-point box starts, and scan or ask.
    pub pref_restore: Dropdown<usize>,
    pub after: Dropdown<usize>,
}

/// The id of the programs table's check column (the other columns' ids are the sort keys').
pub const CHECK_COLUMN: u32 = 5;

pub const DD_SORT: Id = Id("SortButton", 0);
/// The segmented rows of Theme and Look: each option is `Id(name, n)`, n from 1 in
/// [`crate::look::Choice::ALL`] order, in a radio group named by `name` (the AutomationId the
/// drop-downs had).
pub const THEME_CHOICE: &str = "ThemeChoice";
pub const LOOK_CHOICE: &str = "LookChoice";
pub const DD_TRANSITION: Id = Id("TransitionChoice", 0);
pub const DD_PRESET: Id = Id("ColourChoice", 0);
pub const DD_BACKDROP: Id = Id("BackdropChoice", 0);
// UI-FULLFROST.
pub const DD_COVERS: Id = Id("BackdropCoversChoice", 0);
pub const DD_RESTORE: Id = Id("RestorePointBox", 0);
// M4-SETTINGS.
pub const DD_PREF_RESTORE: Id = Id("PrefRestorePoint", 0);
pub const DD_AFTER: Id = Id("PrefAfterUninstall", 0);
pub const DD_ALL: [Id; 8] = [
    DD_PREF_RESTORE,
    DD_AFTER,
    DD_SORT,
    DD_TRANSITION,
    DD_PRESET,
    DD_BACKDROP,
    DD_COVERS,
    DD_RESTORE,
];

/// The titles of a choice, for its drop-down.
fn titles<C: Choice>() -> Vec<String> {
    C::ALL.iter().map(|c| c.title().to_string()).collect()
}

pub const RESTORE_MODES: [&str; 3] = ["Off", "High-risk changes only (default)", "Always"];

impl Dropdowns {
    fn new() -> Dropdowns {
        let of = |labels: Vec<String>| Dropdown::new(labels.into_iter().enumerate(), 0);
        Dropdowns {
            sort: of(SortKey::ALL
                .iter()
                .map(|s| format!("Sort: {}", s.title()))
                .collect()),
            transition: of(titles::<Transition>()),
            preset: of(titles::<Preset>()),
            backdrop: of(titles::<Backdrop>()),
            covers: of(titles::<Covers>()),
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
            DD_SORT => Some(&mut self.sort),
            DD_TRANSITION => Some(&mut self.transition),
            DD_PRESET => Some(&mut self.preset),
            DD_BACKDROP => Some(&mut self.backdrop),
            DD_COVERS => Some(&mut self.covers),
            DD_RESTORE => Some(&mut self.restore),
            DD_PREF_RESTORE => Some(&mut self.pref_restore),
            DD_AFTER => Some(&mut self.after),
            _ => None,
        }
    }

    /// The drop-down whose menu is open, if any.
    pub fn open(&self) -> Option<Id> {
        [
            (DD_SORT, &self.sort),
            (DD_TRANSITION, &self.transition),
            (DD_PRESET, &self.preset),
            (DD_BACKDROP, &self.backdrop),
            (DD_COVERS, &self.covers),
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
        set(&mut self.sort, m.programs.sort.index());
        set(&mut self.transition, m.prefs.transition.index());
        set(&mut self.preset, m.prefs.preset.index());
        set(&mut self.backdrop, Choice::index(m.prefs.backdrop));
        set(&mut self.covers, m.prefs.glass.covers.index());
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
/// The timer of the backdrop strength's number field, as [`SEARCH_TIMER`] is the search field's.
pub const STRENGTH_TIMER: &str = "purge.strength-field";
pub const FORCE_PATH_TIMER: &str = "purge.force-path-field";

/// A short message at the bottom of the page that goes away by itself.
pub struct Toast {
    pub text: String,
    pub until: Instant,
}

pub struct View {
    pub assist: crate::screens::assist::AssistView,
    pub search: TextField,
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
    pub force_input: FieldInput,
    pub force_field: Option<FieldArea>,
    /// The backdrop strength's number beside its slider (toolkit `NumberField`), its text
    /// field's input (AGENTS.md rule 2), and its box with the field's area as last drawn while
    /// it can be used (`None` otherwise).
    pub strength_num: NumberField,
    pub strength_input: FieldInput,
    pub strength_field: Option<(Rect, FieldArea)>,
    /// What of the number box the pointer is over.
    pub strength_hover: mdshared_ui::controls::number::Hit,
    /// The fonts and glyph caches the pointer's hits on text are measured with outside a draw
    /// (the search field's and the palette's query box). Made on first use; shaping uses the
    /// thread's one font collection, the one the window draws with.
    pub hit_gfx: Option<Gfx>,
    pub blink: Option<Duration>,
    pub table: Table,
    pub list: ListView,
    pub dds: Dropdowns,
    /// "Commands and registry key" in the details pane.
    pub commands_open: bool,
    /// The leftovers list's scroll.
    pub left_scroll: SmoothScroll,
    pub left_area: Rect,
    pub left_content: f32,
    /// A page's own scroll (Settings, History's detail), by page.
    pub page_scroll: SmoothScroll,
    pub page_area: Rect,
    pub page_content: f32,
    /// The page and design the last frame drew, to start a transition when they change.
    pub shown: Option<(Page, Design)>,
    pub page_tx: PageSwitch,
    /// While a page comes in (`page_tx`), the page is drawn once and laid over the old one
    /// from then on: what it shows changed since (an event, the engine), so the next frame
    /// draws it again; whether the last frame drew it; and the controls it declared when it
    /// was drawn, which stand for it in the frames that lay it.
    pub page_dirty: bool,
    pub page_drawn: bool,
    pub page_ctls: Vec<Ctl>,
    /// D2: the stage of the flow the last frame drew, and the push from one stage to the next.
    pub flow_shown: Option<usize>,
    pub flow_tx: PageSwitch,
    /// Settings: the transition's preview tile, which of its two pages it shows, and its switch.
    pub preview_b: bool,
    pub preview_shown: Option<bool>,
    pub preview_tx: PageSwitch,
    /// UI-FULLFROST: the frame as drawn while the window shows it keyed (`glass`).
    pub glass: crate::glass::Glass,
    /// A development run (a debug build, or `--script`): the launch markers' expander shows.
    pub dev: bool,
    pub toast: Option<Toast>,
    /// D3's command palette, while open.
    pub palette: Option<CommandPalette>,
    /// When the dialog over the page opened, to let it rise into place.
    pub dialog_opened: bool,
    /// The confirmation's body: its scroll, area and height, while it is open. (When it was
    /// first drawn is the dialog's own, `flow::Confirm::opened`.)
    pub confirm_scroll: SmoothScroll,
    pub confirm_area: Rect,
    pub confirm_content: f32,
    /// The launch marker: ms from the start of `main` to the first frame drawn.
    pub first_frame_ms: Option<f64>,
}

impl View {
    pub fn new() -> View {
        let table = Table::new(vec![
            // The selection's tick box (the toolkit's check column), then the program's icon.
            table::check_column(CHECK_COLUMN),
            Column::new(0, "", 36.0).min(36.0).unsortable().fixed(),
            Column::new(1, "Name", 220.0).min(160.0).flex(1.0),
            Column::new(2, "Size", 100.0).align(Align::Right).fixed(),
            Column::new(3, "Expected leftovers", 214.0).fixed(),
            Column::new(4, "Installed", 108.0).fixed(),
        ]);
        View {
            assist: crate::screens::assist::AssistView::default(),
            search: TextField::new(),
            search_input: FieldInput::new()
                .labels(EDIT_LABELS)
                .timer_name(SEARCH_TIMER),
            search_field: None,
            force_path: TextField::new(),
            force_input: FieldInput::new()
                .labels(EDIT_LABELS)
                .timer_name(FORCE_PATH_TIMER),
            force_field: None,
            strength_num: NumberField::new(
                0.0,
                100.0,
                f64::from(crate::glass::STEP),
                f64::from(crate::glass::STRENGTH_DEFAULT),
            )
            .page_steps(5),
            strength_input: FieldInput::new()
                .labels(EDIT_LABELS)
                .timer_name(STRENGTH_TIMER),
            strength_field: None,
            strength_hover: Default::default(),
            search_area: Rect::default(),
            hit_gfx: None,
            blink: None,
            table,
            list: ListView::new(),
            dds: Dropdowns::new(),
            commands_open: true,
            left_scroll: SmoothScroll::new(),
            left_area: Rect::default(),
            left_content: 0.0,
            page_scroll: SmoothScroll::new(),
            page_area: Rect::default(),
            page_content: 0.0,
            shown: None,
            page_tx: PageSwitch::new("page"),
            page_dirty: false,
            page_drawn: true,
            page_ctls: Vec::new(),
            flow_shown: None,
            flow_tx: PageSwitch::new("flow"),
            preview_b: false,
            preview_shown: None,
            preview_tx: PageSwitch::new("preview"),
            glass: crate::glass::Glass::default(),
            dev: cfg!(debug_assertions),
            toast: None,
            palette: None,
            dialog_opened: false,
            confirm_scroll: SmoothScroll::new(),
            confirm_area: Rect::default(),
            confirm_content: 0.0,
            first_frame_ms: None,
        }
    }
}

/// The table's column for a sort key.
pub fn column_of(key: SortKey) -> u32 {
    match key {
        // Publisher has no column: the Name column (its second line) shows the arrow.
        SortKey::Name | SortKey::Publisher => 1,
        SortKey::Size => 2,
        SortKey::Junk => 3,
        SortKey::Date => 4,
    }
}
