//! The window's state: the page shown, and one model per page, with the rules that
//! change them. Nothing here draws, measures text or knows a rectangle;
//! `mdshared_ui::select::Selection` is the toolkit's own selection model (ranges of row
//! numbers), used so that the rules of click, Ctrl, Shift and the arrow keys are the toolkit's.
//!
//! **The Programs page is real (UI-WIRE).** [`Programs`] is `purge-ui-model`'s Programs model,
//! fed by the engine (or the sample engine) through `link`.
//!
//! **History and Quarantine are still the mockup's sample pages.**
//! [`History`] and [`Quarantine`] hold sample data that changes nothing: they are drawn only while
//! the window shows sample data ([`Model::sample`]); with the real engine those pages say they are
//! not available yet in this preview. Each page draws from one struct of its own, and the screens
//! read only those structs' fields and methods. That is the seam for the rest of wave 2
//! (UI-PAGES): each struct is fed from `purge-ui-model`'s view state and `purge-client`'s events,
//! and the drawing in `screens` stays as it is. The Uninstall and Leftovers pages are wired
//! (UI-FLOW, [`crate::flow`]): their entry is [`Model::open_uninstall`]. Their rules that
//! guard safety (Likely and Protected start unticked, nothing reaches the pipeline without the
//! confirmation) are the ones the real models must keep; the tests below say so.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use mdshared_ui::keys::Mods;
use mdshared_ui::select::Selection;
use purge_model::{InstallerKind, ProgramId};
use purge_ui_model::pipeline::UninstallTarget;
use purge_ui_model::programs::page::ProgramsRequest;
use purge_ui_model::programs::row::BAR_MAX;
use purge_ui_model::programs::strings as program_strings;
use purge_ui_model::programs::{
    Clock, EngineState, Filter, ProgramCommand, ProgramIcon, ProgramRow, ProgramTab, ProgramsModel,
    ProgramsPageView, SortKey as ModelSort,
};

use purge_model::exec::session::{RetentionClass, SessionId};
use purge_ui_model::history::{HistoryCall, HistoryModel};
use purge_ui_model::local_time::Clock as LocalClock;
use purge_ui_model::records::{RecordsCall, RecordsModel};
use purge_ui_model::vault::{VaultCall, VaultModel};

use crate::icons::AtlasIcon;
use crate::prefs::Prefs;

// ---- pages -----------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Page {
    Programs,
    Pipeline,
    Leftovers,
    History,
    Quarantine,
    Settings,
}

impl Page {
    pub const ALL: [Page; 6] = [
        Page::Programs,
        Page::Pipeline,
        Page::Leftovers,
        Page::History,
        Page::Quarantine,
        Page::Settings,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Page::Programs => "Programs",
            Page::Pipeline => "Uninstall",
            Page::Leftovers => "Leftovers",
            Page::History => "History",
            Page::Quarantine => "Quarantine",
            Page::Settings => "Settings",
        }
    }

    /// The sidebar's destination this page is shown under: the Uninstall page holds the run and
    /// the leftovers review; History holds the quarantine's storage (docs/DESIGN_1_0.md, "Where
    /// everything lives").
    pub fn dest(self) -> Dest {
        match self {
            Page::Programs => Dest::Programs,
            Page::Pipeline | Page::Leftovers => Dest::Uninstall,
            Page::History | Page::Quarantine => Dest::History,
            Page::Settings => Dest::Settings,
        }
    }

    /// The WinUI app's key for the page (`--page`, the rail's tags).
    pub fn key(self) -> &'static str {
        match self {
            Page::Programs => "programs",
            Page::Pipeline => "queue",
            Page::Leftovers => "leftovers",
            Page::History => "history",
            Page::Quarantine => "vault",
            Page::Settings => "settings",
        }
    }

    /// The page with this key (any case): the WinUI app's keys, and `uninstall` for the
    /// Uninstall page (whose old key is `queue`). The old Leftovers page opens Uninstall's review
    /// (`app::PurgeApp::go`); `vault` is History's quarantine.
    pub fn parse_key(s: &str) -> Option<Page> {
        let s = s.trim().to_ascii_lowercase();
        if s == "uninstall" {
            return Some(Page::Pipeline);
        }
        Page::ALL.into_iter().find(|p| p.key() == s)
    }
}

/// The four places of the sidebar (docs/DESIGN_1_0.md, "Shell and navigation"), Ctrl+1 to
/// Ctrl+4 in this order. Each opens a [`Page`]; a page keeps the routing (the links that load and
/// close the History and Quarantine models, the flow's hand-offs) that the destinations share.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Dest {
    Programs,
    Uninstall,
    History,
    Settings,
}

impl Dest {
    pub const ALL: [Dest; 4] = [
        Dest::Programs,
        Dest::Uninstall,
        Dest::History,
        Dest::Settings,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Dest::Programs => "Programs",
            Dest::Uninstall => "Uninstall",
            Dest::History => "History",
            Dest::Settings => "Settings",
        }
    }

    /// The page it opens.
    pub fn page(self) -> Page {
        match self {
            Dest::Programs => Page::Programs,
            Dest::Uninstall => Page::Pipeline,
            Dest::History => Page::History,
            Dest::Settings => Page::Settings,
        }
    }

    pub fn index(self) -> usize {
        Dest::ALL.iter().position(|d| *d == self).unwrap_or(0)
    }

    /// Its shortcut: "Ctrl+1" to "Ctrl+4".
    pub fn shortcut(self) -> String {
        format!("Ctrl+{}", self.index() + 1)
    }
}

// ---- programs --------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Tab {
    Apps,
    Components,
    Unnamed,
    Recent,
}

impl Tab {
    pub const ALL: [Tab; 4] = [Tab::Apps, Tab::Components, Tab::Unnamed, Tab::Recent];

    pub fn title(self) -> &'static str {
        match self {
            Tab::Apps => "Apps",
            Tab::Components => "Components",
            Tab::Unnamed => "Unnamed",
            Tab::Recent => "Recent",
        }
    }

    pub fn index(self) -> usize {
        Tab::ALL.iter().position(|t| *t == self).unwrap_or(0)
    }

    fn of(tab: ProgramTab) -> Tab {
        match tab {
            ProgramTab::Apps => Tab::Apps,
            ProgramTab::Components => Tab::Components,
            ProgramTab::Unnamed => Tab::Unnamed,
            ProgramTab::Recent => Tab::Recent,
        }
    }

    fn model(self) -> ProgramTab {
        match self {
            Tab::Apps => ProgramTab::Apps,
            Tab::Components => ProgramTab::Components,
            Tab::Unnamed => ProgramTab::Unnamed,
            Tab::Recent => ProgramTab::Recent,
        }
    }
}

/// The list's sort: the Sort menu's items, in its order (the WinUI app's, with Publisher).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum SortKey {
    Name,
    Publisher,
    Size,
    Junk,
    Date,
}

impl SortKey {
    pub const ALL: [SortKey; 5] = [
        SortKey::Name,
        SortKey::Publisher,
        SortKey::Size,
        SortKey::Junk,
        SortKey::Date,
    ];

    pub fn title(self) -> &'static str {
        program_strings::SORT_MENU[self.index()]
    }

    pub fn index(self) -> usize {
        SortKey::ALL.iter().position(|t| *t == self).unwrap_or(0)
    }

    fn of(key: ModelSort) -> SortKey {
        match key {
            ModelSort::Name => SortKey::Name,
            ModelSort::Publisher => SortKey::Publisher,
            ModelSort::Size => SortKey::Size,
            ModelSort::Junk => SortKey::Junk,
            ModelSort::Date => SortKey::Date,
        }
    }

    fn model(self) -> ModelSort {
        ModelSort::MENU[self.index()]
    }

    /// The word the settings file keeps for the key (`sort=`).
    pub fn name(self) -> &'static str {
        match self {
            SortKey::Name => "name",
            SortKey::Publisher => "publisher",
            SortKey::Size => "size",
            SortKey::Junk => "leftovers",
            SortKey::Date => "date",
        }
    }

    /// The key a settings-file word names; `None` for any other word.
    pub fn parse(word: &str) -> Option<SortKey> {
        SortKey::ALL.into_iter().find(|k| k.name() == word)
    }
}

/// One row of the list as the drawing reads it: the texts `purge-ui-model`'s row made, and the
/// facts the details pane and the (sample) pipeline show.
#[derive(Clone, Debug)]
pub struct Program {
    pub id: ProgramId,
    pub name: String,
    pub publisher: String,
    /// The second line of the name cell: "Publisher · Kind".
    pub sub: String,
    /// The measured size in MB; 0 until measured.
    pub size_mb: f32,
    /// "312 MB"; empty until measured.
    pub size: String,
    /// The size bar's share of the largest program, 0 to 1.
    pub bar: f32,
    /// The Expected leftovers chip: its words and tone (Programs step 3).
    pub chip: purge_ui_model::programs::LeftoverChip,
    /// "5 Nov 2026", or empty.
    pub installed: String,
    pub location: String,
    pub uninstall: String,
    pub quiet: bool,
    /// The program's own icon, once the atlas or the engine gave it, as it sent it: straight-alpha BGRA.
    pub icon: Option<Rc<AtlasIcon>>,
    /// Gone from the list after a (pretend) uninstall of the sample data.
    pub removed: bool,
    /// The row's text for the accessibility tree: "Name[  new]\nsub line", the WinUI row's.
    pub row_text: String,
    /// The row's name for a reader: name, sub line, size, expected leftovers and install date
    /// (`ProgramRow::list_said`); it starts as the WinUI row's did ("Name, ").
    pub accessible: String,
}

impl Program {
    fn of(r: &ProgramRow, icon: Option<Rc<AtlasIcon>>, removed: bool) -> Program {
        let e = &r.entry().entry;

        Program {
            id: r.id().clone(),
            name: r.name().to_string(),
            publisher: r.publisher().to_string(),
            sub: r.sub_line().to_string(),
            size_mb: r.size_bytes().map_or(0.0, |b| b as f32 / 1_048_576.0),
            size: r.size_text().to_string(),
            bar: (r.bar_width / BAR_MAX) as f32,
            chip: r.leftover_chip(),
            installed: r.installed_text().to_string(),
            location: e.install_location.clone().unwrap_or_default(),
            uninstall: e.uninstall_string.clone().unwrap_or_default(),
            quiet: e.quiet_uninstall_string.is_some() || e.installer_kind == InstallerKind::Msi,
            icon,
            removed,
            row_text: format!("{}{}\n{}", r.name(), r.new_tag(), r.sub_line()),
            accessible: r.list_said(),
        }
    }
}

/// The Programs page: `purge-ui-model`'s [`ProgramsModel`] with what the shell's drawing reads of
/// it. Every change goes through the model; [`Programs::sync`] then copies its view into the
/// fields the screens read (`all`, `rows`, `sel`, `view`), and the model's requests wait in `out`
/// for the window to send (`link`).
///
/// The list's selection is the toolkit's [`Selection`] (row numbers of `rows`), so click, Ctrl,
/// Shift and the arrow keys keep the toolkit's rules; what it selects is handed to the model as
/// ticked programs ([`Programs::with_sel`]), and drawn back from the model's `selected`.
pub struct Programs {
    pub page: ProgramsModel,
    /// The model's view after the last change.
    pub view: ProgramsPageView,
    /// Every row, in list-reply order.
    pub all: Vec<Program>,
    /// The shown rows, in order: indices into `all`.
    pub rows: Vec<usize>,
    /// The selection, in row numbers of `rows`.
    sel: Selection,
    /// The cursor before the first pending selection write. The outer option marks pending work.
    sel_before_cursor: Option<Option<ProgramId>>,
    /// The selection of shown "removed outside Purge" rows, in row numbers of `removed_rows`.
    removed_sel: Selection,
    removed_sel_dirty: bool,
    /// Shown removed program identities in the order `removed_sel` indices refer to.
    removed_rows: Vec<ProgramId>,
    #[cfg(test)]
    pub(crate) sel_reconciliations: usize,
    #[cfg(test)]
    pub(crate) sync_count: usize,
    pub tab: Tab,
    pub query: String,
    pub sort: SortKey,
    pub descending: bool,
    /// "Would leave leftovers", the Filter button's one switch (the other two filters are
    /// commands of the title row's search).
    pub only_junk: bool,
    /// The list reply is in (from the engine or the sample).
    pub loaded: bool,
    /// The requests the model made, for the window to send.
    pub out: Vec<ProgramsRequest>,
    /// The model asked for this program to be scrolled into view.
    pub scroll_to: Option<ProgramId>,
    /// A hash of what the accessibility tree reads of the list: the shown rows, in order, with
    /// each one's name and text. Made in [`Programs::sync`], the one place they change, so a
    /// frame's check for a changed tree (`app::signature`) does not hash every row again.
    pub tree_sig: u64,
    icons: HashMap<ProgramId, Rc<AtlasIcon>>,
    by_id: HashMap<ProgramId, usize>,
    /// Programs a pretend uninstall of the sample data took off the list.
    gone: HashSet<ProgramId>,
    /// The "past retention" rows of "Needs attention" dismissed this session, by name.
    pub attn_dismissed: Vec<String>,
}

impl Programs {
    pub fn new(clock: Clock, may_have_record: impl Fn(&ProgramId) -> bool + 'static) -> Programs {
        let page = ProgramsModel::new(clock, EngineState::default(), may_have_record);
        let view = page.view();
        Programs {
            page,
            view,
            all: Vec::new(),
            rows: Vec::new(),
            sel: Selection::new(),
            sel_before_cursor: None,
            removed_sel: Selection::new(),
            removed_sel_dirty: false,
            removed_rows: Vec::new(),
            #[cfg(test)]
            sel_reconciliations: 0,
            #[cfg(test)]
            sync_count: 0,
            tab: Tab::Apps,
            query: String::new(),
            sort: SortKey::Name,
            descending: false,
            only_junk: false,
            loaded: false,
            out: Vec::new(),
            scroll_to: None,
            tree_sig: 0,
            icons: HashMap::new(),
            by_id: HashMap::new(),
            gone: HashSet::new(),
            attn_dismissed: Vec::new(),
        }
    }

    /// Takes the requests of a model call and copies the model's view.
    pub fn take(&mut self, requests: Vec<ProgramsRequest>) {
        self.out.extend(requests);
        self.sync();
    }

    /// Copies the model's view into what the screens read, preserving the cursor and Shift
    /// anchor by program identity when the shown rows change.
    pub fn sync(&mut self) {
        #[cfg(test)]
        {
            self.sync_count += 1;
        }
        self.view = self.page.view();
        let icons = &self.icons;
        let gone = &self.gone;
        let all = self
            .page
            .rows()
            .iter()
            .map(|r| Program::of(r, icons.get(r.id()).cloned(), gone.contains(r.id())))
            .collect();
        let old_all = std::mem::replace(&mut self.all, all);
        self.by_id = self
            .all
            .iter()
            .enumerate()
            .map(|(i, p)| (p.id.clone(), i))
            .collect();
        let by_id = &self.by_id;
        let rows: Vec<usize> = self
            .view
            .shown
            .iter()
            .filter(|id| !gone.contains(*id))
            .filter_map(|id| by_id.get(id).copied())
            .collect();
        let row_of: HashMap<usize, usize> = rows.iter().enumerate().map(|(r, i)| (*i, r)).collect();
        let new_row = |id: &ProgramId| by_id.get(id).and_then(|i| row_of.get(i).copied());
        let ticked = self.page.ticked();
        let want: Vec<usize> = rows
            .iter()
            .enumerate()
            .filter(|(_, i)| ticked.contains(&self.all[**i].id))
            .map(|(r, _)| r)
            .collect();
        let old_rows = &self.rows;
        let same_rows = old_rows
            .iter()
            .map(|&i| &old_all[i].id)
            .eq(rows.iter().map(|&i| &self.all[i].id));
        if !same_rows {
            self.sel.remap(|r| new_row(&old_all[*old_rows.get(r)?].id));
        }
        self.rows = rows;
        self.tree_sig = {
            use std::hash::{Hash, Hasher};
            let mut h = std::collections::hash_map::DefaultHasher::new();
            self.rows.hash(&mut h);
            for &i in &self.rows {
                self.all[i].id.hash(&mut h);
                self.all[i].accessible.hash(&mut h);
                self.all[i].row_text.hash(&mut h);
            }
            h.finish()
        };
        if !same_rows || self.sel.iter().ne(want.iter().copied()) {
            let cursor = self
                .sel
                .cursor()
                .or_else(|| self.page.current().and_then(new_row))
                .or_else(|| want.last().copied());
            self.sel.clear();
            for r in want {
                self.sel.toggle(r);
            }
            if let Some(c) = cursor {
                self.sel.set_cursor(c);
            }
        }
        let new_removed: Vec<ProgramId> = self
            .view
            .removed
            .as_ref()
            .map(|g| g.rows.iter().map(|r| r.program_id.clone()).collect())
            .unwrap_or_default();
        let same_removed = self.removed_rows == new_removed;
        if !same_removed {
            let pos: HashMap<&ProgramId, usize> = new_removed
                .iter()
                .enumerate()
                .map(|(i, id)| (id, i))
                .collect();
            let old = &self.removed_rows;
            self.removed_sel
                .remap(|r| old.get(r).and_then(|id| pos.get(id).copied()));
        }
        self.removed_rows = new_removed;
        let want_removed: Vec<usize> = self
            .view
            .removed
            .as_ref()
            .map(|g| {
                g.rows
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| r.selected)
                    .map(|(i, _)| i)
                    .collect()
            })
            .unwrap_or_default();
        if !same_removed || self.removed_sel.iter().ne(want_removed.iter().copied()) {
            if self.removed_rows.is_empty() {
                self.removed_sel.reset();
            } else {
                let cursor = self
                    .removed_sel
                    .cursor()
                    .filter(|&c| c < self.removed_rows.len());
                let anchor = self
                    .removed_sel
                    .anchor()
                    .filter(|&a| a < self.removed_rows.len());
                self.removed_sel = rebuild_selection(&want_removed, cursor, anchor);
            }
        }
        let v = &self.view;
        self.tab = v
            .tabs
            .iter()
            .find(|t| t.selected)
            .map_or(Tab::Apps, |t| Tab::of(t.tab));
        self.query = v.query.clone();
        self.sort = SortKey::of(v.sort.key);
        self.descending = v.sort.descending;
        self.only_junk = v.filters.only_leftovers;
        // The sample's pretend uninstalls are off the list, so the list's label and the status
        // strip count what is listed, as the tab and the sidebar do (`Programs::count`).
        if !self.gone.is_empty() {
            use purge_ui_model::programs::{rules, strings};
            let tab = self.tab.model();
            let size: i64 = self
                .view
                .shown
                .iter()
                .filter(|id| !self.gone.contains(*id))
                .filter_map(|id| self.page.row(id))
                .map(|r| r.size_bytes().unwrap_or(0))
                .sum();
            self.view.all_label = strings::all_label(tab, self.rows.len());
            self.view.status_left =
                strings::status_left(self.rows.len(), tab, &rules::format_size(size));
        }
    }

    fn cursor_id(&self) -> Option<ProgramId> {
        self.sel
            .cursor()
            .and_then(|c| self.rows.get(c))
            .map(|i| self.all[*i].id.clone())
    }

    /// Tells the model what the toolkit's selection ticked and unticked since the model last
    /// said (the row under the cursor last, so the details pane follows it). The window calls it
    /// after each event; every change of the model calls it first. Ticked rows that are not
    /// shown stay ticked ("1 not shown").
    pub fn commit_sel(&mut self) {
        let Some(before_cursor) = self.sel_before_cursor.take() else {
            return;
        };
        #[cfg(test)]
        {
            self.sel_reconciliations += 1;
        }
        let after: HashSet<usize> = self.sel.iter().filter(|r| *r < self.rows.len()).collect();
        let ticked = self.page.ticked();
        let mut added: Vec<ProgramId> = self
            .sel
            .iter()
            .filter_map(|r| self.rows.get(r))
            .map(|i| &self.all[*i].id)
            .filter(|id| !ticked.contains(*id))
            .cloned()
            .collect();
        let removed: Vec<ProgramId> = self
            .rows
            .iter()
            .enumerate()
            .filter(|(r, _)| !after.contains(r))
            .map(|(_, i)| &self.all[*i].id)
            .filter(|id| ticked.contains(*id))
            .cloned()
            .collect();
        let cursor = self.cursor_id();
        if let Some(c) = &cursor
            && let Some(at) = added.iter().position(|id| id == c)
        {
            let c = added.remove(at);
            added.push(c);
        }
        // Follow an actual cursor move onto the only shown tick. A write that leaves the
        // cursor in place must keep a program explicitly inspected outside the filter.
        let moved = added.is_empty()
            && removed.is_empty()
            && cursor != before_cursor
            && self.sel.cursor().is_some_and(|r| after.contains(&r))
            && cursor.as_ref() != self.page.current()
            && after.len() == 1;
        if moved && let Some(c) = cursor {
            added.push(c);
        }
        if !added.is_empty() || !removed.is_empty() {
            let r = self.page.on_selection_changed(&added, &removed);
            self.take(r);
        }
    }

    pub fn sel(&self) -> &Selection {
        &self.sel
    }

    /// Marks user changes for reconciliation against the program IDs in the current list.
    pub fn sel_mut(&mut self) -> &mut Selection {
        if self.sel_before_cursor.is_none() {
            self.sel_before_cursor = Some(self.cursor_id());
        }
        &mut self.sel
    }

    /// Changes the selection by the toolkit's rules and tells the model.
    pub fn with_sel<R>(&mut self, f: impl FnOnce(&mut Selection) -> R) -> R {
        self.commit_sel();
        let out = f(self.sel_mut());
        self.commit_sel();
        out
    }

    /// Reconciles pending `removed_sel` changes against `ProgramsModel`'s removed selection.
    /// Hidden removed rows behind "Show all" keep their selection untouched.
    pub fn commit_removed_sel(&mut self) {
        if !self.removed_sel_dirty {
            return;
        }
        self.removed_sel_dirty = false;
        let after: HashSet<usize> = self
            .removed_sel
            .iter()
            .filter(|r| *r < self.removed_rows.len())
            .collect();
        let selected = self.page.removed_selected();
        let added: Vec<ProgramId> = self
            .removed_sel
            .iter()
            .filter_map(|r| self.removed_rows.get(r))
            .filter(|id| !selected.contains(*id))
            .cloned()
            .collect();
        let removed: Vec<ProgramId> = self
            .removed_rows
            .iter()
            .enumerate()
            .filter(|(r, _)| !after.contains(r))
            .map(|(_, id)| id)
            .filter(|id| selected.contains(*id))
            .cloned()
            .collect();
        if !added.is_empty() || !removed.is_empty() {
            self.page.on_removed_selection_changed(&added, &removed);
            self.sync();
        }
    }

    pub fn removed_sel(&self) -> &Selection {
        &self.removed_sel
    }

    pub fn removed_sel_mut(&mut self) -> &mut Selection {
        self.removed_sel_dirty = true;
        &mut self.removed_sel
    }

    pub fn with_removed_sel<R>(&mut self, f: impl FnOnce(&mut Selection) -> R) -> R {
        self.commit_removed_sel();
        let out = f(self.removed_sel_mut());
        self.commit_removed_sel();
        out
    }

    /// The index of `id` in the currently shown removed-outside-Purge rows.
    pub fn removed_row_of(&self, id: &ProgramId) -> Option<usize> {
        self.removed_rows.iter().position(|r| r == id)
    }

    /// How many removed-outside-Purge rows are currently shown.
    pub fn removed_shown_len(&self) -> usize {
        self.removed_rows.len()
    }

    /// The program id at shown removed-row index `row`.
    pub fn removed_id_at(&self, row: usize) -> Option<&ProgramId> {
        self.removed_rows.get(row)
    }

    /// Moves both cursor and anchor to `row` while preserving the selected rows (for plain
    /// keyboard navigation, Tab focus, and UIA Focus).
    pub fn focus_removed_row(&mut self, row: usize) {
        if row >= self.removed_rows.len() {
            return;
        }
        self.commit_removed_sel();
        let keep: Vec<usize> = self.removed_sel.iter().collect();
        self.removed_sel = rebuild_selection(&keep, Some(row), Some(row));
    }

    /// Keyboard navigation over the shown removed rows, using `Rows::nav` and `Selection::nav`
    /// just like the Programs list (`list_key`): plain arrows move cursor and anchor without
    /// changing ticks; Shift+arrows replace the range from the anchor via `Selection::nav`.
    pub fn nav_removed(
        &mut self,
        rows: &mdshared_ui::rows::Rows,
        from_row: usize,
        nav: mdshared_ui::rows::Nav,
        extend: bool,
    ) -> Option<usize> {
        use mdshared_ui::rows::Nav;
        let count = self.removed_rows.len();
        if count == 0 || from_row >= count {
            return None;
        }
        if self.removed_sel.cursor() != Some(from_row) {
            self.focus_removed_row(from_row);
        }
        let raw = rows.nav(self.removed_sel.cursor(), nav)?;
        let dismissable = |idx: usize| {
            self.view
                .removed
                .as_ref()
                .and_then(|g| g.rows.get(idx))
                .is_some_and(|r| r.can_dismiss)
        };
        let target = if dismissable(raw) {
            raw
        } else {
            let forward = matches!(nav, Nav::Down | Nav::PageDown | Nav::Home);
            if forward {
                (raw + 1..count)
                    .find(|&i| dismissable(i))
                    .or_else(|| (0..raw).rev().find(|&i| dismissable(i)))
            } else {
                (0..raw)
                    .rev()
                    .find(|&i| dismissable(i))
                    .or_else(|| (raw + 1..count).find(|&i| dismissable(i)))
            }?
        };
        if extend {
            if target == raw {
                self.with_removed_sel(|s| s.nav(rows, nav, true))
            } else {
                self.with_removed_sel(|s| {
                    s.move_to(target, true);
                    Some(target)
                })
            }
        } else {
            self.focus_removed_row(target);
            Some(target)
        }
    }

    /// Plain-click multi-select toggle (and Shift+click range add) on a removed row, reusing the
    /// same `Selection::click` rule as the Programs list.
    pub fn click_removed(&mut self, row: usize, mods: Mods) {
        let Some(r) = self.view.removed.as_ref().and_then(|g| g.rows.get(row)) else {
            return;
        };
        if !mods.shift && !r.can_dismiss {
            return;
        }
        let mods = Mods { ctrl: true, ..mods };
        self.with_removed_sel(|s| s.click(row, mods));
    }

    /// Selects every dismissable removed program in the group (including rows behind "Show all").
    pub fn select_all_removed(&mut self) {
        self.commit_removed_sel();
        self.page.select_all_removed();
        self.sync();
    }

    /// Selects every dismissable removed program currently shown (for Ctrl+A inside the list,
    /// matching the Programs list).
    pub fn select_shown_removed(&mut self) {
        let count = self.removed_rows.len();
        if count > 0 {
            self.with_removed_sel(|s| s.select_all(count));
        }
    }

    /// Clears the selection of removed programs and resets cursor and anchor.
    pub fn clear_removed_selection(&mut self) {
        self.commit_removed_sel();
        self.removed_sel.reset();
        self.page.clear_removed_selection();
        self.sync();
    }

    /// Dismisses every selected removed program in one `inventory.forget` batch write.
    pub fn dismiss_selected_removed(&mut self) {
        self.commit_removed_sel();
        let r = self.page.dismiss_selected_removed();
        self.take(r);
    }
    /// The index into `all` of a program.
    pub fn index_of(&self, id: &ProgramId) -> Option<usize> {
        self.by_id.get(id).copied()
    }

    /// The row number of a program in the shown list.
    pub fn row_of(&self, id: &ProgramId) -> Option<usize> {
        let i = self.index_of(id)?;
        self.rows.iter().position(|r| *r == i)
    }

    /// The count a tab shows (with a search or a filter on: how many of its programs match).
    pub fn count(&self, tab: Tab) -> usize {
        let n = self
            .view
            .tabs
            .iter()
            .find(|t| t.tab == tab.model())
            .map_or(0, |t| t.count);
        // The sample's pretend uninstalls are off the list: off the count too, as far as the
        // search and the filters would have shown them (UI_TODO 3: the list's own predicate).
        let gone = self
            .page
            .rows()
            .iter()
            .filter(|r| {
                self.gone.contains(r.id()) && r.in_tab(tab.model()) && self.page.passes_list(r)
            })
            .count();
        n.saturating_sub(gone)
    }

    /// How many programs a tab has, whatever the search and the filters (the list's label says
    /// "1 of 27").
    pub fn tab_total(&self, tab: Tab) -> usize {
        self.page
            .rows()
            .iter()
            .filter(|r| r.in_tab(tab.model()) && !self.gone.contains(r.id()))
            .count()
    }

    /// The Footprint of the rows the list shows (the sample's pretend uninstalls are not there).
    pub fn footprint(&self) -> purge_ui_model::programs::footprint::Footprint {
        let rows: Vec<&ProgramRow> = self
            .rows
            .iter()
            .filter_map(|i| self.page.row(&self.all[*i].id))
            .collect();
        purge_ui_model::programs::footprint::footprint(&rows)
    }

    /// Shows the program of row `row` in the details pane, ticks unchanged (the arrows).
    pub fn inspect_row(&mut self, row: usize) {
        let Some(id) = self.rows.get(row).map(|i| self.all[*i].id.clone()) else {
            return;
        };
        self.inspect(&id);
    }

    /// Shows a program in the details pane, ticks unchanged (a Footprint tile, a list dialog).
    pub fn inspect(&mut self, id: &ProgramId) {
        self.commit_sel();
        let r = self.page.inspect(id);
        self.take(r);
        if let Some(row) = self.row_of(id) {
            self.sel.set_cursor(row);
        }
    }

    /// Unticks a program, shown or hidden ("Selected programs").
    pub fn untick(&mut self, id: &ProgramId) {
        self.commit_sel();
        let r = self.page.untick(id);
        self.take(r);
    }

    /// The empty list's Clear filters: no search, no filter, Apps.
    pub fn clear_filters(&mut self) {
        self.commit_sel();
        let r = self.page.clear_filters();
        self.take(r);
    }

    pub fn set_tab(&mut self, tab: Tab) {
        if self.tab != tab {
            self.commit_sel();
            let r = self.page.select_tab(tab.model());
            self.take(r);
        }
    }

    pub fn set_query(&mut self, q: &str) {
        self.commit_sel();
        let r = self.page.set_search(q);
        self.take(r);
    }

    /// A click on a column: the same column turns the order round, another starts as Purge
    /// starts it (size, leftovers and date with the largest or newest).
    pub fn sort_by(&mut self, key: SortKey) {
        self.commit_sel();
        let r = self.page.sort_by_header(key.model());
        self.take(r);
    }

    /// The sort saved by an earlier run (`Prefs::sort`), put back at start.
    pub fn restore_sort(&mut self, key: SortKey, descending: bool) {
        self.commit_sel();
        let r = self.page.restore_sort(key.model(), descending);
        self.take(r);
    }

    /// An item of the Sort menu.
    pub fn sort_menu(&mut self, key: SortKey) {
        self.commit_sel();
        let r = self.page.sort_by_menu(key.model());
        self.take(r);
    }

    pub fn set_filter(&mut self, filter: Filter, on: bool) {
        self.commit_sel();
        let r = self.page.set_filter(filter, on);
        self.take(r);
    }

    pub fn click(&mut self, row: usize, mods: Mods) {
        if row < self.rows.len() {
            self.with_sel(|s| s.click(row, mods));
        }
    }

    pub fn command(&mut self, command: ProgramCommand) {
        self.commit_sel();
        let r = self.page.run_command(command);
        self.take(r);
    }

    /// The programs selected, as indices into `all`, in the order shown.
    pub fn selected(&self) -> Vec<usize> {
        self.sel
            .iter()
            .filter_map(|r| self.rows.get(r).copied())
            .collect()
    }

    /// The program the details pane shows.
    pub fn current(&self) -> Option<usize> {
        self.view
            .details
            .as_ref()
            .and_then(|d| self.index_of(&d.program_id))
    }

    /// A pretend uninstall of the sample data took the program off the list.
    pub fn pretend_removed(&mut self, at: usize) {
        let Some(p) = self.all.get(at) else { return };
        let id = p.id.clone();
        self.gone.insert(id.clone());
        let r = self.page.on_selection_changed(&[], &[id]);
        self.take(r);
    }

    /// An icon the atlas or the engine gave.
    pub fn set_icon(&mut self, generation: u64, icon: ProgramIcon) {
        if let Some(bgra) = &icon.bgra {
            // Kept as the engine sent it, BGRA; the one turn to the toolkit's RGBA is
            // `screens::programs::icon_picture`.
            self.icons.insert(
                icon.program_id.clone(),
                Rc::new(AtlasIcon {
                    px: icon.px,
                    bgra: bgra.clone(),
                }),
            );
        }
        self.page.on_icon(generation, icon);
    }
}

/// Rebuilds a [`Selection`] with exact `(runs, cursor, anchor)` without fabricating a cursor
/// or anchor when either was `None`.
fn rebuild_selection(want: &[usize], cursor: Option<usize>, anchor: Option<usize>) -> Selection {
    let mut s = Selection::new();
    if let Some(a) = anchor {
        s.click(
            a,
            Mods {
                ctrl: true,
                ..Mods::default()
            },
        );
        s.clear();
    }
    for &r in want {
        s.toggle(r);
    }
    match cursor {
        Some(c) => s.set_cursor(c),
        None if s.cursor().is_some() => {
            let sentinel = want
                .iter()
                .copied()
                .chain(anchor)
                .max()
                .map_or(0, |m| m + 1);
            s.set_cursor(sentinel);
            s.remap(|i| (i != sentinel).then_some(i));
        }
        None => {}
    }
    s
}

// ---- history (UI-PAGES2) ---------------------------------------------------------------------

/// The History page: `purge-ui-model`'s [`HistoryModel`], its requests waiting for `link`, and
/// the clock its dates are read with.
pub struct History {
    pub page: HistoryModel,
    /// What the page asked for and `link` has not sent yet.
    pub out: Vec<HistoryCall>,
    pub open_cleanup: Option<SessionId>,
    /// The clock of the last answer; read again from `now` at each answer.
    pub clock: LocalClock,
    now: fn() -> LocalClock,
    /// The closable bars the user closed ("title message"); shown again after the next action.
    pub dismissed: Vec<String>,
}

impl History {
    pub fn new(now: fn() -> LocalClock) -> History {
        History {
            page: HistoryModel::new(),
            out: Vec::new(),
            open_cleanup: None,
            clock: now(),
            now,
            dismissed: Vec::new(),
        }
    }

    /// Keeps the model's requests for `link`.
    pub fn take(&mut self, calls: Vec<HistoryCall>) {
        self.out.extend(calls);
    }

    /// Reads the clock again (before an answer is handed to the model, and before a frame).
    pub fn tick_clock(&mut self) -> LocalClock {
        self.clock = (self.now)();
        self.clock
    }

    /// The position of the selected session in the model's list.
    pub fn selected_at(&self) -> Option<usize> {
        let id = &self.page.selected()?.id;
        self.page.sessions().iter().position(|s| &s.id == id)
    }

    /// The number of sessions that still hold something to put back.
    pub fn undoable(&self) -> usize {
        self.page.sessions().iter().filter(|s| s.held).count()
    }
}

// ---- quarantine (UI-PAGES2) ------------------------------------------------------------------

/// The "Delete now" choice open under a cleanup: whose, and whether its registry backups go too
/// (off each time it opens).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteFlyout {
    pub session: SessionId,
    pub also_backups: bool,
}

/// The Quarantine page: `purge-ui-model`'s [`VaultModel`], its requests waiting for `link`, the
/// cleanup shown in the side pane and the "Delete now" choice while it is open.
pub struct Quarantine {
    pub page: VaultModel,
    pub out: Vec<VaultCall>,
    pub clock: LocalClock,
    now: fn() -> LocalClock,
    /// The cleanup the side pane shows.
    pub selected: Option<SessionId>,
    pub flyout: Option<DeleteFlyout>,
    /// Days a quarantined file is kept (the engine's retention, `RetentionClass::Quarantine`).
    pub keep_days: u32,
}

impl Quarantine {
    pub fn new(now: fn() -> LocalClock) -> Quarantine {
        Quarantine {
            page: VaultModel::new(),
            out: Vec::new(),
            clock: now(),
            now,
            selected: None,
            flyout: None,
            keep_days: RetentionClass::Quarantine.days(),
        }
    }

    pub fn take(&mut self, calls: Vec<VaultCall>) {
        self.out.extend(calls);
        self.sync();
    }

    pub fn tick_clock(&mut self) -> LocalClock {
        self.clock = (self.now)();
        self.clock
    }

    /// Keeps the selection on a listed cleanup (the first when it is gone), and closes a choice
    /// whose cleanup is no longer listed.
    pub fn sync(&mut self) {
        let batches = self.page.batches();
        let listed = |id: &SessionId| batches.iter().any(|b| &b.id == id);
        if !self.selected.as_ref().is_some_and(listed) {
            self.selected = batches.first().map(|b| b.id.clone());
        }
        if self
            .flyout
            .as_ref()
            .is_some_and(|f| !listed(&f.session) || self.page.busy())
        {
            self.flyout = None;
        }
    }

    /// The position of the selected cleanup in the model's list.
    pub fn selected_at(&self) -> Option<usize> {
        let id = self.selected.as_ref()?;
        self.page.batches().iter().position(|b| &b.id == id)
    }

    pub fn total_items(&self) -> u32 {
        self.page.batches().iter().map(|b| b.items).sum()
    }

    /// What the Programs header says of the store (DESIGN_1_0: a held or busy store gives a
    /// reason, not a stale figure).
    pub fn facts(&self) -> purge_ui_model::programs::overview::VaultFacts {
        use purge_ui_model::programs::overview::VaultFacts;
        use purge_ui_model::vault::VaultPhase;
        if self.page.busy() {
            return VaultFacts::Busy;
        }
        match self.page.phase() {
            VaultPhase::Loading => VaultFacts::Reading,
            VaultPhase::Error => VaultFacts::Unreadable,
            VaultPhase::Empty | VaultPhase::Ready => VaultFacts::Ready {
                bytes: self.total_bytes(),
                cleanups: self.page.batches().len(),
                reclaimable: self
                    .page
                    .expired_batches()
                    .fold(0u64, |sum, b| sum.saturating_add(b.bytes)),
            },
        }
    }

    /// The cleanups past retention, for "Needs attention".
    pub fn past_retention(&self) -> Vec<purge_ui_model::programs::overview::PastRetention> {
        if self.page.busy() {
            return Vec::new();
        }
        self.page
            .expired_batches()
            .map(|b| purge_ui_model::programs::overview::PastRetention {
                name: b.name.clone(),
                bytes: b.bytes,
                days: self.keep_days,
            })
            .collect()
    }

    pub fn total_bytes(&self) -> u64 {
        self.page
            .batches()
            .iter()
            .fold(0u64, |sum, b| sum.saturating_add(b.bytes))
    }
}

// ---- records (M4-EXT-UI, docs/M4_PLAN.md F3) ----------------------------------------------------

/// The Settings card "Programs Purge has recorded" and the Programs page's one-time bar:
/// `purge-ui-model`'s [`RecordsModel`], its requests waiting for `link`, and the clock its date is
/// read with.
pub struct Records {
    pub page: RecordsModel,
    pub out: Vec<RecordsCall>,
    pub clock: LocalClock,
    now: fn() -> LocalClock,
    /// The programs list the card's line was last counted from (its length), so it is counted
    /// again when the list changes.
    pub counted: Option<usize>,
}

impl Records {
    /// `probe` is the fingerprint-store probe (`purge_client::fingerprint`); `bar_seen` the saved
    /// answer to the one-time bar.
    pub fn new(
        now: fn() -> LocalClock,
        probe: impl Fn(&ProgramId) -> bool + 'static,
        bar_seen: bool,
    ) -> Records {
        Records {
            page: RecordsModel::new(probe, bar_seen),
            out: Vec::new(),
            clock: now(),
            now,
            counted: None,
        }
    }

    /// Keeps the model's requests for `link`, and reads the clock again.
    pub fn take(&mut self, calls: Vec<RecordsCall>) {
        self.out.extend(calls);
        self.clock = (self.now)();
    }
}

// ---- settings --------------------------------------------------------------------------------

/// What the Settings page shows besides the look (`prefs::Prefs`), which is saved; this is not.
pub struct Settings {
    /// The launch markers' expander is open.
    pub markers_open: bool,
    pub facts: Facts,
    /// M4-LEFTOVERS-UI: the knowledge packs of the engine (`kb.list`), for the card `CardPacks`.
    pub packs: Packs,
}

/// What the "Knowledge packs" card knows of the engine's packs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Packs {
    /// `kb.list` has not answered yet.
    Reading,
    /// The packs compiled into the engine.
    Listed(Vec<purge_rpc::methods::KbPackInfo>),
    /// `kb.list` failed, with the reason.
    Failed(String),
}

/// The versions the About line names: `engine` and `policy` come from the engine's hello; while
/// they are `None` the window shows the sample data and says so.
pub struct Facts {
    /// This build's version: the workspace version, which is also the exe's FILEVERSION.
    pub version: &'static str,
    pub engine: Option<String>,
    pub policy: Option<String>,
    /// M4 F7: what `engine.hello` says of the Windows baseline, as the About card's second
    /// line; `None` before it answered and after an engine failure.
    pub baseline: Option<String>,
}

// ---- the whole model -------------------------------------------------------------------------

/// The confirmation before an uninstall: which programs it is for.
pub struct Model {
    /// The look and the theme the user chose, as saved (`prefs`).
    pub prefs: Prefs,
    pub page: Page,
    pub programs: Programs,
    /// The Uninstall and Leftovers pages (UI-FLOW), with the confirmation and the
    /// first-elevation explanation.
    pub flow: crate::flow::Flow,
    pub history: History,
    pub quarantine: Quarantine,
    pub settings: Settings,
    pub assist: crate::link::assist::AssistantUi,
    /// M4-EXT-UI: the records card and the one-time bar.
    pub records: Records,
    /// Where the window's data comes from (`link` sets it once the startup has answered).
    pub mode: Mode,
    /// UI-LEVEL: the Programs page's bar about Purge's level against the desktop's (started as
    /// administrator, another account, no desktop), until "Dismiss" or a restart.
    pub level: Option<purge_ui_model::level::LevelBar>,
    /// The newer version the Programs page offers, and its installation.
    pub update: crate::update::State,
}

/// Where the window's data comes from. Only an explicit `--sample` plays the pretend flow; a
/// window whose engine failed shows the sample list but changes nothing, and one whose startup
/// has not answered yet starts nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    /// The startup has not answered yet: launches and broker calls are refused.
    Starting,
    /// `--sample` (and the scripted walk): the sample engine and the made-up broker, with a
    /// pretend uninstall that changes nothing.
    Sample,
    /// The engine could not be used: the sample list shows with the notice, which every change
    /// is refused with.
    Fallback(String),
    /// The real engine.
    Live,
}

impl Mode {
    /// The sentence a refused change says, or `None` when changes may go on.
    pub fn refusal(&self) -> Option<&str> {
        match self {
            Mode::Starting => Some(STILL_STARTING),
            Mode::Fallback(notice) => Some(notice),
            Mode::Sample | Mode::Live => None,
        }
    }
}

/// What a change asked for before the startup has answered says.
pub const STILL_STARTING: &str = "Purge is still starting its engine. Try again in a moment.";

/// What Uninstall with nothing picked says.
pub const SELECT_FIRST: &str = "Select a program first.";

/// What Uninstall says while the Uninstall page runs a step (it takes no new programs then).
pub const STILL_RUNNING: &str = "An uninstall is still running. Try again when it has finished.";

impl Model {
    /// History and Quarantine share the broker, so either page's pending action blocks new ones.
    pub fn pages_idle(&self) -> bool {
        !self.history.page.busy() && !self.quarantine.page.busy()
    }

    /// Whether a step runs that closing Purge would cut off (`update`).
    pub fn working(&self) -> bool {
        self.flow.page.is_busy() || !self.pages_idle()
    }

    pub fn new(prefs: Prefs, programs: Programs, sample: bool) -> Model {
        let mut flow = crate::flow::Flow::new();
        flow.page.set_start_values(prefs.start_values(sample));
        Model {
            prefs,
            page: Page::Programs,
            programs,
            flow,
            history: History::new(crate::clock::now),
            quarantine: Quarantine::new(crate::clock::now),
            settings: Settings {
                markers_open: false,
                facts: Facts {
                    version: env!("CARGO_PKG_VERSION"),
                    engine: None,
                    policy: None,
                    baseline: None,
                },
                packs: Packs::Reading,
            },
            assist: crate::link::assist::AssistantUi::new(sample),
            records: Records::new(crate::clock::now, |_| false, prefs.records_bar_seen),
            mode: if sample { Mode::Sample } else { Mode::Starting },
            level: None,
            update: Default::default(),
        }
    }

    /// The pretend flow of `--sample` runs (never after an engine failure).
    pub fn sample(&self) -> bool {
        self.mode == Mode::Sample
    }

    // ---- the uninstall flow (UI-FLOW) ---------------------------------------------------------

    /// Uninstall (the toolbar, the details pane, Delete or Enter on the list): the programs go to
    /// the Uninstall page. `Err` with the sentence to say when nothing was started and nothing
    /// was said: nothing picked, the startup not answered yet, or the engine failed.
    /// The header's quarantine statistics.
    pub fn vault_facts(&self) -> purge_ui_model::programs::overview::VaultFacts {
        self.quarantine.facts()
    }

    /// The quarantined cleanups past retention.
    pub fn past_retention(&self) -> Vec<purge_ui_model::programs::overview::PastRetention> {
        self.quarantine.past_retention()
    }

    /// "Uninstall N" (the ticked programs, else the inspected one), or with `shown` the details
    /// pane's "Uninstall" (the program the pane shows, whatever is ticked).
    pub fn ask_uninstall(&mut self, shown: bool) -> Result<(), String> {
        match &self.mode {
            Mode::Sample => {
                // The Programs model's Uninstall needs an engine that can change the PC; the
                // sample broker (`sample_broker`) plays the administrator part, so the targets
                // are taken here.
                let targets = if shown {
                    self.programs.page.shown_target().into_iter().collect()
                } else {
                    self.programs.page.uninstall_targets()
                };
                if targets.is_empty() {
                    let pending = if shown {
                        self.programs
                            .page
                            .current()
                            .is_some_and(|id| self.programs.page.is_pending_reboot(id))
                    } else {
                        self.programs
                            .page
                            .ticked()
                            .iter()
                            .any(|id| self.programs.page.is_pending_reboot(id))
                            || self
                                .programs
                                .page
                                .current()
                                .is_some_and(|id| self.programs.page.is_pending_reboot(id))
                    };
                    if pending {
                        Err(program_strings::REMOVAL_FINISHES_AFTER_RESTART.into())
                    } else {
                        Err(SELECT_FIRST.into())
                    }
                } else if self.open_uninstall(targets) {
                    Ok(())
                } else if self.flow.page.is_busy() {
                    Err(STILL_RUNNING.into())
                } else {
                    Err(SELECT_FIRST.into())
                }
            }
            Mode::Starting | Mode::Fallback(_) => {
                Err(self.mode.refusal().unwrap_or_default().to_owned())
            }
            Mode::Live => {
                self.programs.command(if shown {
                    ProgramCommand::UninstallShown
                } else {
                    ProgramCommand::Uninstall
                });
                Ok(())
            }
        }
    }

    /// The Uninstall page's entry: `targets` from the Programs page (`ProgramsRequest::Uninstall`).
    /// The page starts the first (the broker's launch, its record, then the confirmation); a step
    /// that runs keeps them out (the page says nothing then, as the WinUI page did).
    pub fn open_uninstall(&mut self, targets: Vec<UninstallTarget>) -> bool {
        let targets: Vec<UninstallTarget> = targets
            .into_iter()
            .filter(|t| {
                self.programs
                    .index_of(&t.program_id)
                    .is_none_or(|i| !self.programs.all[i].removed)
            })
            .collect();
        if targets.is_empty() {
            return false;
        }
        let env = self.flow_env();
        let r = self.flow.page.begin(targets, env);
        // A step that runs keeps the targets out: the page stays where it is then.
        if r.is_empty() {
            return false;
        }
        self.flow.external_shown = false;
        self.flow.take(r);
        self.page = Page::Pipeline;
        true
    }

    /// What the Uninstall page needs to know of the rest of the window.
    pub fn flow_env(&self) -> purge_ui_model::pipeline::PageEnv {
        purge_ui_model::pipeline::PageEnv {
            check_running: self.programs.page.check_running(),
            leftovers_changing: self.flow.leftovers.is_changing(),
            // The review is the Uninstall page's last step (`ui::Look::flow`).
            leftovers_on_screen: matches!(self.page, Page::Leftovers | Page::Pipeline),
            leftovers_reviewing: self.flow.leftovers.phase()
                == purge_ui_model::leftovers::LeftoversPhase::Review,
        }
    }

    // ---- the rail ------------------------------------------------------------------------------

    /// The number the sidebar shows beside a destination: (the count, is a filled badge). Programs
    /// carries its count; Uninstall a filled badge with the queue's length while a run is live.
    pub fn badge(&self, dest: Dest) -> Option<(u64, bool)> {
        match dest {
            Dest::Programs => Some((self.programs.count(Tab::Apps) as u64, false)),
            Dest::Uninstall => {
                let q = self.flow.page.queue();
                let n = if q.next().is_some() {
                    q.count().saturating_sub(q.position())
                } else {
                    usize::from(self.flow.page.is_busy())
                };
                (n > 0).then_some((n as u64, true))
            }
            Dest::History | Dest::Settings => None,
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    use purge_client::{Answer, ClientEvent, Engine, SampleEngine, Sink};
    use purge_rpc::methods::{NoParams, StdioCall};
    use purge_ui_model::programs::ProgramEntry;
    use purge_ui_model::programs::date::{CivilDate, LocalOffset};

    /// An icon is kept as the engine sent it, BGRA: the one turn to RGBA is the picture's.
    #[test]
    fn set_icon_keeps_the_bytes_unchanged() {
        let mut p = sample_programs();
        let id = p.all[0].id.clone();
        let bytes = vec![0x10, 0x20, 0x30, 0x40];
        p.set_icon(
            0,
            ProgramIcon {
                program_id: id.clone(),
                px: 1,
                bgra: Some(bytes.clone()),
            },
        );
        assert_eq!(p.icons[&id].bgra, bytes);
    }

    /// The fixed clock of the tests: 25 Nov 2026, UTC.
    pub fn clock() -> Clock {
        Clock {
            today: CivilDate::new(2026, 11, 25),
            offset: LocalOffset::Fixed(0),
        }
    }

    /// The Programs page with the sample engine's list, as `--sample` shows it.
    pub fn sample_programs() -> Programs {
        let got: Arc<Mutex<Vec<ClientEvent>>> = Arc::default();
        let into = got.clone();
        let sink = Sink::from_fn(move |e| into.lock().unwrap().push(e));
        let engine = SampleEngine::new(sink);
        engine.request(StdioCall::ProgramsList(NoParams {}));
        let list = got
            .lock()
            .unwrap()
            .drain(..)
            .find_map(|e| match e {
                ClientEvent::Reply {
                    result: Ok(Answer::Programs(l)),
                    ..
                } => Some(l),
                _ => None,
            })
            .expect("the sample list");
        let mut p = Programs::new(clock(), |_| false);
        let r = p
            .page
            .on_list(Ok(ProgramEntry::from_list(&list.rows, &list.patches)));
        p.take(r);
        let r = p.page.on_first_frame();
        p.take(r);
        p.loaded = true;
        p
    }

    fn sample_model() -> Model {
        Model::new(Prefs::default(), sample_programs(), true)
    }

    pub(crate) fn numbered_programs(count: usize) -> Programs {
        use purge_model::{InstallScope, View};
        use purge_rpc::methods::ProgramRow;

        let entries = (0..count)
            .map(|i| {
                let name = if i == 0 {
                    "Hidden program".to_owned()
                } else {
                    format!("Visible program {i:04}")
                };
                ProgramEntry::from_row(&ProgramRow {
                    program_id: ProgramId::machine(View::K64, &name).unwrap(),
                    name,
                    publisher: None,
                    version: None,
                    scope: InstallScope::Machine,
                    size_bytes: None,
                    install_time: None,
                })
            })
            .collect();
        let mut programs = Programs::new(clock(), |_| false);
        let requests = programs.page.on_list(Ok(entries));
        programs.take(requests);
        assert_eq!(programs.rows.len(), count);
        programs
    }

    #[test]
    fn writing_selection_without_moving_the_cursor_keeps_a_hidden_inspection() {
        let mut programs = numbered_programs(3);
        let hidden = programs.view.shown[0].clone();
        programs.set_query("Visible");
        let ticked = programs.view.shown[0].clone();
        programs.with_sel(|s| s.select_only(0));
        programs.inspect(&hidden);
        assert_eq!(programs.page.current(), Some(&hidden));
        assert_eq!(programs.sel().cursor(), Some(0));

        programs.with_sel(|s| s.set_cursor(0));
        assert_eq!(programs.page.current(), Some(&hidden));
        assert_eq!(programs.page.ticked(), &HashSet::from([ticked.clone()]));

        programs.with_sel(|s| s.set_cursor(1));
        assert_eq!(programs.page.current(), Some(&hidden));
        programs.with_sel(|s| s.set_cursor(0));
        assert_eq!(programs.page.current(), Some(&ticked));
    }

    #[test]
    fn bulk_selection_preserves_hidden_ticks_and_cursor_order() {
        for count in [300, 2_000] {
            let mut programs = numbered_programs(count + 1);
            let hidden = programs.view.shown[0].clone();
            programs.with_sel(|s| s.toggle(0));
            programs.set_query("Visible");
            let ids = programs.view.shown.clone();
            assert_eq!(ids.len(), count);
            let cursor = count / 2;
            programs.with_sel(|s| s.toggle(count - 1));
            programs.with_sel(|s| {
                s.set_cursor(cursor);
                s.select_all(count);
            });
            let mut order = vec![ids[count - 1].clone()];
            order.extend(
                ids[..count - 1]
                    .iter()
                    .filter(|id| **id != ids[cursor])
                    .cloned(),
            );
            order.push(ids[cursor].clone());
            assert_eq!(programs.view.selected, order);
            assert_eq!(programs.sel().cursor(), Some(cursor));
            assert_eq!(programs.page.current(), Some(&ids[cursor]));
            assert_eq!(programs.page.ticked().len(), count + 1);
            programs.with_sel(Selection::clear);
            assert_eq!(programs.page.ticked(), &HashSet::from([hidden.clone()]));
            programs.set_query("");
            assert_eq!(programs.view.selected, [hidden]);
        }
    }

    #[test]
    fn the_list_is_the_models_and_the_selection_reaches_it() {
        let mut m = sample_model();
        let apps = m.programs.count(Tab::Apps);
        assert!(apps > 0 && m.programs.rows.len() == apps);
        m.programs.click(2, Mods::default());
        let id = m.programs.all[m.programs.rows[2]].id.clone();
        assert!(m.programs.page.ticked().contains(&id));
        assert_eq!(m.programs.current(), m.programs.index_of(&id));
        // Ctrl+click another adds it; the model ticks both.
        let ctrl = Mods {
            ctrl: true,
            ..Mods::default()
        };
        m.programs.click(4, ctrl);
        assert_eq!(m.programs.page.ticked().len(), 2);
        assert_eq!(m.programs.sel.len(), 2);
        // A plain click on another row leaves that one alone.
        m.programs.click(1, Mods::default());
        assert_eq!(m.programs.page.ticked().len(), 1);
    }

    #[test]
    fn a_sort_keeps_the_selection_on_the_same_programs() {
        let mut m = sample_model();
        m.programs.click(2, Mods::default());
        let before: Vec<ProgramId> = m
            .programs
            .selected()
            .iter()
            .map(|i| m.programs.all[*i].id.clone())
            .collect();
        m.programs.sort_by(SortKey::Size);
        let after: Vec<ProgramId> = m
            .programs
            .selected()
            .iter()
            .map(|i| m.programs.all[*i].id.clone())
            .collect();
        assert_eq!(after, before);
        m.programs.set_query("zzzz-no-such");
        assert!(m.programs.rows.is_empty());
        assert!(m.programs.view.no_match.is_some());
    }

    #[test]
    fn a_row_says_its_name_and_sub_line_as_the_winui_row_did() {
        let p = sample_programs();
        for r in &p.all {
            let (first, second) = r.row_text.split_once('\n').expect("two lines");
            assert!(first.starts_with(&r.name));
            assert_eq!(second, r.sub);
        }
    }

    #[test]
    fn removed_selection_reuses_toolkit_selection_for_toggle_shift_range_and_batch_dismiss() {
        use purge_rpc::methods::{InventoryChanges, ProgramRef};

        let mut programs = numbered_programs(3);
        let reqs = programs.page.on_first_frame();
        programs.take(reqs);
        let disappeared: Vec<ProgramRef> = (0..8)
            .map(|k| ProgramRef {
                program_id: format!("HKLM|64|Gone{k}").parse().expect("program id"),
                name: format!("Gone {k}"),
            })
            .collect();
        let ids: Vec<ProgramId> = disappeared.iter().map(|p| p.program_id.clone()).collect();
        let reqs = programs.page.on_changes(Some(InventoryChanges {
            disappeared,
            appeared: vec![],
        }));
        programs.take(reqs);
        programs.out.clear();

        // Plain click toggles multi-select (does not clear earlier picks).
        programs.click_removed(0, Mods::default());
        programs.click_removed(2, Mods::default());
        assert_eq!(programs.removed_sel().len(), 2);
        assert!(programs.removed_sel().contains(0));
        assert!(programs.removed_sel().contains(2));
        assert_eq!(
            programs
                .view
                .removed
                .as_ref()
                .expect("removed")
                .selected_count,
            2
        );

        // Shift+click extends range from last anchor (2) to 4 while keeping 0 selected.
        let shift = Mods {
            shift: true,
            ..Mods::default()
        };
        programs.click_removed(4, shift);
        let got: Vec<usize> = programs.removed_sel().iter().collect();
        assert_eq!(got, vec![0, 2, 3, 4]);

        // Plain click on a selected row unticks only that row.
        programs.click_removed(3, Mods::default());
        let got: Vec<usize> = programs.removed_sel().iter().collect();
        assert_eq!(got, vec![0, 2, 4]);

        // Select all picks all 8 (including the 3 behind Show all).
        programs.select_all_removed();
        assert_eq!(
            programs
                .view
                .removed
                .as_ref()
                .expect("removed")
                .selected_count,
            8
        );
        assert_eq!(programs.removed_sel().len(), 5);

        // Clear resets every selected row.
        programs.clear_removed_selection();
        assert!(programs.removed_sel().is_empty());
        assert_eq!(
            programs
                .view
                .removed
                .as_ref()
                .expect("removed")
                .selected_count,
            0
        );

        // Show all, pick row 6, collapse back, toggle row 0, and dismiss both in one Forget call.
        let reqs = programs.page.show_all_removed(true);
        programs.take(reqs);
        programs.click_removed(6, Mods::default());
        let reqs = programs.page.show_all_removed(false);
        programs.take(reqs);
        programs.click_removed(0, Mods::default());
        assert_eq!(
            programs
                .view
                .removed
                .as_ref()
                .expect("removed")
                .selected_count,
            2
        );

        programs.out.clear();
        programs.dismiss_selected_removed();
        assert_eq!(
            programs.out,
            vec![ProgramsRequest::Forget {
                program_ids: vec![ids[0].clone(), ids[6].clone()],
            }]
        );
        assert!(programs.removed_sel().is_empty());
        assert_eq!(programs.view.removed.as_ref().expect("removed").total, 6);
    }

    #[test]
    fn removed_selection_cursor_anchor_clear_and_shift_nav_match_programs_list() {
        use mdshared_ui::rows::{Nav, Rows};
        use purge_rpc::methods::{InventoryChanges, ProgramRef};

        let make = |n: usize| {
            let mut programs = numbered_programs(2);
            let reqs = programs.page.on_first_frame();
            programs.take(reqs);
            let disappeared: Vec<ProgramRef> = (0..n)
                .map(|k| ProgramRef {
                    program_id: format!("HKLM|64|Gone{k}").parse().expect("id"),
                    name: format!("Gone {k}"),
                })
                .collect();
            let reqs = programs.page.on_changes(Some(InventoryChanges {
                disappeared,
                appeared: vec![],
            }));
            programs.take(reqs);
            programs
        };
        let rows_geo = |n: usize| Rows {
            row_h: 46.0,
            view: 460.0,
            count: n,
            scroll: 0.0,
        };
        let shift = Mods {
            shift: true,
            ..Mods::default()
        };

        // Repro 1: Select all -> Clear -> Shift+click row 0 selects ONLY row 0 (no fabricated cursor).
        let mut p = make(5);
        p.select_all_removed();
        assert_eq!(p.removed_sel().cursor(), None);
        assert_eq!(p.removed_sel().anchor(), None);
        p.clear_removed_selection();
        assert_eq!(p.removed_sel().cursor(), None);
        assert_eq!(p.removed_sel().anchor(), None);
        p.click_removed(0, shift);
        assert_eq!(p.removed_sel().iter().collect::<Vec<_>>(), vec![0]);

        // Repro 2: click 4 -> Clear -> focus 0 -> Shift+Down selects 0..=1.
        let mut p = make(5);
        p.click_removed(4, Mods::default());
        p.clear_removed_selection();
        p.focus_removed_row(0);
        let to = p.nav_removed(&rows_geo(5), 0, Nav::Down, true);
        assert_eq!(to, Some(1));
        assert_eq!(p.removed_sel().iter().collect::<Vec<_>>(), vec![0, 1]);

        // Repro 3: click 0, Down x 3, Shift+Down selects 3..=4 (plain arrows move anchor).
        let mut p = make(5);
        p.click_removed(0, Mods::default());
        let mut cur = 0;
        for _ in 0..3 {
            cur = p
                .nav_removed(&rows_geo(5), cur, Nav::Down, false)
                .expect("moved");
        }
        assert_eq!(cur, 3);
        assert_eq!(p.removed_sel().iter().collect::<Vec<_>>(), vec![0]);
        let to = p.nav_removed(&rows_geo(5), cur, Nav::Down, true);
        assert_eq!(to, Some(4));
        assert_eq!(p.removed_sel().iter().collect::<Vec<_>>(), vec![3, 4]);

        // Repro 4: Shift+Down then Shift+Up shrinks the range instead of staying additive.
        let mut p = make(5);
        p.focus_removed_row(1);
        let cur = p
            .nav_removed(&rows_geo(5), 1, Nav::Down, true)
            .expect("down 1");
        assert_eq!(cur, 2);
        assert_eq!(p.removed_sel().iter().collect::<Vec<_>>(), vec![1, 2]);
        let cur = p
            .nav_removed(&rows_geo(5), cur, Nav::Down, true)
            .expect("down 2");
        assert_eq!(cur, 3);
        assert_eq!(p.removed_sel().iter().collect::<Vec<_>>(), vec![1, 2, 3]);
        let cur = p
            .nav_removed(&rows_geo(5), cur, Nav::Up, true)
            .expect("up shrinks");
        assert_eq!(cur, 2);
        assert_eq!(p.removed_sel().iter().collect::<Vec<_>>(), vec![1, 2]);

        // Ctrl+A (select_shown_removed) selects shown rows only (5 of 7), while Select all selects all 7.
        let mut p = make(7);
        p.select_shown_removed();
        let g = p.view.removed.as_ref().expect("removed");
        assert_eq!(g.selected_count, 5);
        assert_eq!(g.hidden_selected_count, 0);
        assert_eq!(g.dismiss_selected_label, "Dismiss selected (5)");
        p.select_all_removed();
        let g = p.view.removed.as_ref().expect("removed");
        assert_eq!(g.selected_count, 7);
        assert_eq!(g.hidden_selected_count, 2);
        assert_eq!(
            g.dismiss_selected_label,
            "Dismiss selected (7 \u{b7} 2 hidden)"
        );
    }
}
