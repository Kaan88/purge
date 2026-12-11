//! Application data and presentation for the toolkit's title-row search.

use mdshared_ui::controls::field::{self, FramedField};
use mdshared_ui::gfx::{Face, Rect, mix};
use mdshared_ui::glyph;
use mdshared_ui::overlay::Bubble;
use mdshared_ui::search::{self, Action, CutTooltipKey, Empty, Footer, Found, Lead, Search};
use mdshared_ui::textfield::FieldInput;
use mdshared_ui::tooltip::Tooltip;
use purge_model::ProgramId;
use purge_model::exec::session::SessionId;
use purge_rpc::casefold::{fold, to_upper_invariant};
use purge_rpc::methods::CandidateRef;
use purge_ui_model::leftovers::{LeftoversPhase, format_size};
use purge_ui_model::programs::row::initial_of;

use crate::model::{Dest, Model, Page, SELECT_FIRST, STILL_RUNNING};
use crate::prefs::recent_search_text;
use crate::ui::{Id, Role, Ui, id};

pub const FIELD: Id = id("CommandField");
pub const AUTHOR: &str = "CommandSearch";
pub const PLACEHOLDER: &str = "Search programs, history, settings…";
pub const TIMER: &str = "title-search-input";
pub const TIP_TIMER: &str = "title-search-cut-tooltip";
pub const SCAN_FOLDER: u32 = 1;
pub const CLEAR: u32 = 2;
const LIMIT: usize = 4;
/// Mockup rev 4 caps the list at 780 DIP. Cut titles and details are readable in a tooltip.
const WIDTH: f32 = 780.0;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Program(ProgramId),
    Leftover(CandidateRef),
    History(SessionId),
    Page(Page, u8),
    Setting(crate::screens::Anchor),
    Command(u32),
    Recent(String),
}

pub struct TitleSearch {
    pub widget: Search,
    pub input: FieldInput,
    pub cut_tip: Tooltip<CutTooltipKey>,
    pub cut_tip_allowed: bool,
    pub area: Option<Rect>,
    pub previous_focus: Option<Id>,
    pub recent: Vec<String>,
    session_recent: Vec<String>,
    targets: Vec<(u32, Target)>,
    next: u32,
}

impl TitleSearch {
    pub fn new() -> Self {
        let field = FramedField::new()
            .with_undo()
            .with_icon(glyph::SEARCH)
            .with_placeholder(PLACEHOLDER)
            .with_round_ends()
            .with_trailing_room(64.0);
        let mut widget = Search::new(field)
            .with_caps_headings()
            .with_width(WIDTH)
            .with_action_column(true);
        widget.set_groups(
            [
                "Programs",
                "Leftovers · open review",
                "History",
                "Pages and settings",
                "Commands",
                "Recent searches",
                "Suggested",
            ]
            .into_iter()
            .enumerate()
            .map(|(i, label)| (i as u8, label.into()))
            .collect(),
        );
        widget.set_footer(Some(
            Footer::new()
                // "↑+↓": the toolkit's keycaps split at "+", so the arrows are two caps (the mockup's
                // `<kbd>↑</kbd><kbd>↓</kbd>`).
                .key("↑+↓", "move")
                .key("Enter", "run")
                .key("Tab", "other actions")
                .key("Esc", "close")
                .note("Every action still asks you to confirm")
                .note_glyph(glyph::SHIELD)
                .shaded(),
        ));
        Self {
            widget,
            input: FieldInput::new()
                .undo_rows(true)
                .labels(crate::view::EDIT_LABELS)
                .timer_name(TIMER),
            cut_tip: Tooltip::new(),
            cut_tip_allowed: true,
            area: None,
            previous_focus: None,
            recent: Vec::new(),
            session_recent: Vec::new(),
            targets: Vec::new(),
            next: 1,
        }
    }

    pub fn target(&self, found: u32) -> Option<&Target> {
        self.targets
            .iter()
            .find(|(id, _)| *id == found)
            .map(|(_, target)| target)
    }

    pub fn recent_read(&mut self, result: std::io::Result<Vec<String>>) {
        match result {
            Ok(stored) => self.recent_refreshed(stored),
            Err(error) => eprintln!("Purge: recent searches could not be read ({error})"),
        }
    }

    fn recent_refreshed(&mut self, mut stored: Vec<String>) {
        for query in self.session_recent.iter().rev() {
            crate::prefs::remember_recent(&mut stored, query.clone());
        }
        self.recent = stored;
    }

    pub fn recent_remembered(&mut self, query: String, result: std::io::Result<Vec<String>>) {
        match result {
            Ok(stored) => {
                self.session_recent
                    .retain(|old| !purge_rpc::casefold::eq_ignore_case(old, &query));
                self.recent_refreshed(stored);
                crate::prefs::remember_recent(&mut self.recent, query);
            }
            Err(error) => {
                eprintln!("Purge: recent search could not be saved ({error})");
                crate::prefs::remember_recent(&mut self.session_recent, query.clone());
                crate::prefs::remember_recent(&mut self.recent, query);
            }
        }
    }

    pub fn recent_cleared(&mut self, stored: Vec<String>) {
        self.session_recent.clear();
        self.recent = stored;
    }

    pub fn query_to_remember(&self) -> Option<String> {
        let query = recent_search_text(self.widget.text().trim()).trim_end();
        (!query.is_empty()).then(|| query.to_owned())
    }

    pub fn update(&mut self, model: &Model) {
        let query = self.widget.text().trim();
        let candidates = results(model, &self.recent, query);
        let empty = candidates.is_empty().then(|| {
            let message = if query.chars().count() <= 24 {
                format!("Nothing matches “{query}”")
            } else {
                "Nothing matches your search".into()
            };
            Empty::new(format!(
                "{message}. Searched programs, leftovers, History, pages, settings and commands."
            ))
            .button(SCAN_FOLDER, "Scan a folder…")
            .button(CLEAR, "Clear")
        });
        if self.widget.empty() != empty.as_ref() {
            self.widget.set_empty(empty);
        }
        let mut found = Vec::with_capacity(candidates.len());
        let mut targets = Vec::with_capacity(candidates.len());
        for (mut row, target) in candidates {
            let id = self
                .targets
                .iter()
                .find(|(_, old)| *old == target)
                .map(|(id, _)| *id);
            row.id = id.unwrap_or_else(|| {
                let id = self.next;
                self.next += 1;
                id
            });
            targets.push((row.id, target));
            found.push(row);
        }
        if self.widget.results() != found {
            self.widget.set_results(found);
        }
        self.targets = targets;
    }
}

fn action(id: u32, label: &str, icon: &'static str) -> Action {
    Action::new(id, label).glyph(icon)
}

/// The title's match in semibold: the first place the query is in it, ignoring case (the
/// mockup's `hl`); none when the row matched by its detail.
fn marked(row: Found, query: &str) -> Found {
    let marks = substring_marks(&row.title, query).unwrap_or_default();
    row.marks(marks)
}

/// The char indices of the first place `query` is in `title`, ignoring case. Folding keeps one
/// character per character (`casefold::fold`), so indices in the folded text are the title's.
fn substring_marks(title: &str, query: &str) -> Option<Vec<u32>> {
    let hay: Vec<char> = title.chars().map(fold).collect();
    let needle: Vec<char> = query.chars().map(fold).collect();
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    let at = hay
        .windows(needle.len())
        .position(|w| w == needle.as_slice())?;
    Some((at..at + needle.len()).map(|i| i as u32).collect())
}

pub fn flow_reason(m: &Model) -> Option<&str> {
    m.mode.refusal().or_else(|| {
        (m.flow.page.is_busy() || m.flow.leftovers.is_changing() || m.programs.page.check_running())
            .then_some(STILL_RUNNING)
    })
}

fn results(m: &Model, recent: &[String], query: &str) -> Vec<(Found, Target)> {
    let mut rows = Vec::new();
    if query.is_empty() {
        rows.extend(recent.iter().map(|text| {
            (
                Found::new(0, 5, text)
                    .lead(Lead::Glyph(glyph::RECENT))
                    .action(Action::new(0, "Search")),
                Target::Recent(text.clone()),
            )
        }));
        rows.extend(commands(m, "", true));
        return rows;
    }
    let folded = to_upper_invariant(query);
    let matches = |text: &str| to_upper_invariant(text).contains(&folded);
    for (index, program) in m
        .programs
        .all
        .iter()
        .enumerate()
        .filter(|(_, p)| !p.removed && (matches(&p.name) || matches(&p.publisher)))
        .take(LIMIT)
    {
        let text = initial_of(&program.name);
        let color = crate::ui::tile_colour(&program.publisher);
        let lead = if program.icon.is_some() {
            Lead::Picture {
                key: index as u64,
                initial: text,
                fill: color,
            }
        } else {
            Lead::Tile { text, fill: color }
        };
        let mut row = Found::new(0, 0, &program.name)
            .detail(format!(
                "{} · {} · Leftovers: {}",
                program.publisher,
                if program.size.is_empty() {
                    "Size unknown"
                } else {
                    &program.size
                },
                program.chip.text
            ))
            .lead(lead)
            .action(action(0, "Uninstall…", glyph::DELETE))
            .action(action(1, "Scan leftovers", glyph::SEARCH))
            .action(action(2, "Open folder", glyph::FOLDER_OPEN))
            .action(action(3, "Show in list", glyph::OUTLINE));
        if let Some(reason) = flow_reason(m) {
            row = row.disabled(reason);
        }
        rows.push((marked(row, query), Target::Program(program.id.clone())));
    }
    let review = &m.flow.leftovers;
    if review.phase() == LeftoversPhase::Review {
        rows.extend(
            review
                .items()
                .iter()
                .filter(|item| matches(&item.display_name) || matches(&item.why()))
                .take(LIMIT)
                .map(|item| {
                    (
                        marked(
                            Found::new(0, 1, &item.display_name)
                                .mono_title()
                                .lead(Lead::Glyph(glyph::FOLDER))
                                .detail(format!(
                                    "Leftovers of {} · {} · {}",
                                    review.program_name(),
                                    item.look.word(),
                                    item.size_bytes
                                        .map_or_else(|| "Size unknown".into(), format_size)
                                ))
                                .action(Action::new(0, "Show in review")),
                            query,
                        ),
                        Target::Leftover(item.candidate_id),
                    )
                }),
        );
    }
    for session in m
        .history
        .page
        .sessions()
        .iter()
        .filter(|s| matches(&s.name))
        .take(LIMIT)
    {
        let (title, default) = if session.held && !session.interrupted {
            (
                format!("Put back the {} cleanup…", session.name),
                action(0, "Put back…", glyph::UNDO),
            )
        } else {
            (
                session.name.clone(),
                action(1, "Open in History", glyph::RECENT),
            )
        };
        let mut row = Found::new(0, 2, title)
            .lead(Lead::Glyph(glyph::UNDO))
            .detail(format!(
                "{} · {} · {}",
                session.local.d_mmm(),
                session.detail,
                if session.held {
                    format!("Files until {}", session.file_until())
                } else {
                    session.state.into()
                }
            ))
            .action(default);
        if session.held && !session.interrupted {
            row = row.action(action(1, "Open in History", glyph::RECENT));
            if !m.pages_idle() {
                row = row.disabled("The quarantine store is busy.");
            }
        }
        rows.push((marked(row, query), Target::History(session.id.clone())));
    }
    let pages = [
        ("Queue", "Uninstall", Page::Pipeline),
        ("Leftovers", "Uninstall", Page::Leftovers),
        ("History & undo", "History", Page::History),
        ("Quarantine", "History", Page::Quarantine),
    ];
    let page_rows = Dest::ALL
        .into_iter()
        .filter(|d| matches(d.title()))
        .map(|d| {
            (
                Found::new(0, 3, d.title())
                    .lead(Lead::Glyph(page_icon(d)))
                    .detail(format!("Page · {}", d.shortcut()))
                    .action(Action::new(0, "Go")),
                Target::Page(d.page(), 0),
            )
        });
    let aliases = pages
        .into_iter()
        .enumerate()
        .filter(|(_, (alias, _, _))| matches(alias))
        .map(|(i, (alias, place, page))| {
            (
                Found::new(0, 3, alias)
                    .lead(Lead::Glyph(page_icon(page.dest())))
                    .detail(place)
                    .action(Action::new(0, "Go")),
                Target::Page(page, i as u8 + 1),
            )
        });
    let settings = crate::screens::search_settings(m)
        .into_iter()
        .filter(|(_, title, section)| matches(title) || matches(section))
        .map(|(anchor, title, section)| {
            (
                Found::new(0, 3, title)
                    .lead(Lead::Glyph(glyph::GEAR))
                    .detail(format!("Settings · {section}"))
                    .action(Action::new(0, "Open")),
                Target::Setting(anchor),
            )
        });
    rows.extend(
        page_rows
            .chain(aliases)
            .chain(settings)
            .take(LIMIT)
            .map(|(row, target)| (marked(row, query), target)),
    );
    rows.extend(commands(m, query, false));
    rows
}

fn page_icon(dest: Dest) -> &'static str {
    match dest {
        Dest::Programs => glyph::OUTLINE,
        Dest::Uninstall => glyph::DELETE,
        Dest::History => glyph::RECENT,
        Dest::Settings => glyph::GEAR,
    }
}

fn commands(m: &Model, query: &str, suggested: bool) -> Vec<(Found, Target)> {
    use purge_ui_model::programs::strings;
    let c = &m.programs.view.commands;
    let filters = m.programs.view.filters;
    let mark = |on| if on { " (on)" } else { "" };
    let n = m.programs.page.ticked().len();
    let store = (!m.pages_idle()).then_some("The quarantine store is busy.");
    let start = flow_reason(m);
    let list = [
        (
            32,
            "Scan a folder…".into(),
            "Look for leftovers of a folder, program or shortcut",
            glyph::DOWNLOAD,
            start,
        ),
        (
            33,
            "Review eligible items".into(),
            "Quarantine items past their retention",
            glyph::CLOCK,
            store,
        ),
        (
            34,
            "Check for interrupted cleanups".into(),
            "History",
            glyph::RELOAD,
            store,
        ),
        (
            35,
            "Force remove a folder…".into(),
            "Skip the vendor uninstaller",
            glyph::FOLDER,
            start,
        ),
        (
            36,
            "Empty quarantine…".into(),
            "History",
            glyph::DELETE,
            store
                .or((!m.quarantine.page.can_empty())
                    .then_some("Quarantine has no items to delete.")),
        ),
        (
            37,
            "Export log…".into(),
            "History",
            glyph::SAVE,
            Some("Cleanup log export is unavailable."),
        ),
        (
            38,
            "Record installed programs now".into(),
            "Programs",
            glyph::SAVE,
            (!m.records.page.can_record()).then_some("Recording is unavailable right now."),
        ),
        (
            20,
            format!("Uninstall the {n} selected…"),
            "Programs · Del",
            glyph::DELETE,
            start.or((n == 0).then_some(SELECT_FIRST)),
        ),
        (
            21,
            "Filter the programs list".into(),
            "Programs",
            glyph::OUTLINE,
            None,
        ),
        (
            22,
            "Review leftovers".into(),
            "Uninstall",
            glyph::SEARCH,
            (m.flow.leftovers.phase() != LeftoversPhase::Review)
                .then_some("No leftovers review is open."),
        ),
        (23, "Theme: light".into(), "Appearance", glyph::GEAR, None),
        (24, "Theme: dark".into(), "Appearance", glyph::GEAR, None),
        (
            25,
            "Theme: use Windows setting".into(),
            "Appearance",
            glyph::GEAR,
            None,
        ),
        (
            26,
            "Open install folder".into(),
            "Programs",
            glyph::FOLDER_OPEN,
            (!c.open_folder_enabled)
                .then_some("No install folder is available for the inspected program."),
        ),
        (
            27,
            "Search the web".into(),
            "Programs",
            glyph::SEARCH,
            (!c.web_enabled).then_some(SELECT_FIRST),
        ),
        (28, "Refresh list".into(), "Programs", glyph::RELOAD, None),
        (
            29,
            format!(
                "Filter: {}{}",
                strings::FILTER_PER_USER,
                mark(filters.only_per_user)
            ),
            "Programs",
            glyph::OUTLINE,
            None,
        ),
        (
            30,
            format!("Filter: {}{}", strings::FILTER_32, mark(filters.only_32)),
            "Programs",
            glyph::OUTLINE,
            None,
        ),
        (31, "Theme: bold".into(), "Appearance", glyph::GEAR, None),
    ];
    let folded = to_upper_invariant(query);
    let group = if suggested { 6 } else { 4 };
    let make = |(id, title, detail, glyph, reason)| {
        let mut row = Found::new(0, group, title)
            .detail(detail)
            .lead(Lead::Glyph(glyph))
            .action(Action::new(0, "Run"));
        if let Some(reason) = reason {
            row = row.disabled(reason);
        }
        (marked(row, query), Target::Command(id))
    };
    if suggested {
        return list.into_iter().take(3).map(make).collect();
    }
    // As every other group, and as mockup rev 4's `has`: the text in the title or the detail,
    // ignoring case; titles first. (A fuzzy subsequence matched "git" to "Review eligible
    // items".)
    let (titled, rest): (Vec<_>, Vec<_>) = list
        .into_iter()
        .partition(|(_, title, _, _, _)| to_upper_invariant(title).contains(&folded));
    let related = rest
        .into_iter()
        .filter(|(_, _, detail, _, _)| to_upper_invariant(detail).contains(&folded));
    titled
        .into_iter()
        .chain(related)
        .take(LIMIT)
        .map(make)
        .collect()
}

pub fn rect(w: f32, title_h: f32, after: f32, before: f32, h: f32) -> Option<Rect> {
    let room = 2.0 * (w / 2.0 - after).min(before - w / 2.0);
    let width = room.min(460.0).round();
    (width >= 220.0).then(|| {
        Rect::new(
            ((w - width) / 2.0).round(),
            ((title_h - h) / 2.0).round(),
            width,
            h,
        )
    })
}

pub fn draw_field(
    ui: &mut Ui,
    title: &mut TitleSearch,
    r: Rect,
    blink: Option<std::time::Duration>,
) {
    let focused = ui.focus.is_focused(FIELD);
    title.widget.set_high_contrast(ui.hc);
    ui.reg(
        FIELD,
        r,
        Role::Edit(title.widget.text().to_owned()),
        PLACEHOLDER,
        true,
    );
    field::draw_blinking(
        ui.p,
        &ui.pal,
        ui.cx.anim(),
        FIELD,
        blink,
        r,
        title.widget.field_mut(),
        field::Look {
            focused,
            high_contrast: ui.hc,
            ..field::Look::default()
        },
    );
    // The mockup's hint in the field: `<kbd>Ctrl</kbd><kbd>K</kbd>`, `<kbd>Esc</kbd>` while open,
    // in the room the pill keeps at its right end (TK-23b `trailing_rect`), right-aligned.
    let keys: &[&str] = if title.widget.is_open() {
        &["Esc"]
    } else {
        &["Ctrl", "K"]
    };
    if let Some(room) = title.widget.field().trailing_rect(r) {
        let w: f32 =
            keys.iter().map(|k| keycap_w(ui, k)).sum::<f32>() + 4.0 * (keys.len() - 1) as f32;
        let mut x = (room.right() - w).round();
        let y = (room.cy() - 9.0).round();
        for k in keys {
            x += keycap(ui, x, y, k) + 4.0;
        }
    }
}

pub fn draw_list(ui: &mut Ui, title: &mut TitleSearch, model: &Model, window: Rect) {
    let Some(r) = title.area else { return };
    let pal = ui.pal;
    let hc = ui.hc;
    search::draw_search_list(
        ui.p,
        &pal,
        &mut title.widget,
        r,
        window,
        &mut |p, r, key| {
            !hc && model
                .programs
                .all
                .get(key as usize)
                .and_then(|p| p.icon.as_ref())
                .is_some_and(|icon| crate::screens::draw_program_icon(p, &pal, r, icon))
        },
    );
    if title.cut_tip_allowed && ui.focus.is_focused(FIELD) && !title.input.menu_open() {
        title
            .widget
            .update_cut_tooltip(&mut title.cut_tip, ui.cx.now());
    } else {
        title.cut_tip.hide();
    }
    if let Some(due) = title.cut_tip.deadline() {
        ui.cx.timer_at(TIP_TIMER, due);
    } else {
        ui.cx.cancel_timer(TIP_TIMER);
    }
    if let Some(tip) = title.cut_tip.shown() {
        Bubble::tip_wrapped(ui.p, &tip.text, tip.anchor, window.w, window.h, WIDTH)
            .draw(ui.p, &pal);
    }
    title.input.draw_menu(ui.p, &pal, window);
}

/// A keycap's width (the mockup's `kbd`: 11 px words, padding 0 5).
pub(crate) fn keycap_w(ui: &mut Ui, key: &str) -> f32 {
    (ui.p.measure(Face::Ui, 11.0, key) + 12.0).max(18.0).round()
}

/// One keycap, 18 high, its left at `x` and top at `y` (the mockup's `kbd`: the `--pline` edge,
/// radius 4, the button fill and the muted ink). Returns its width.
pub(crate) fn keycap(ui: &mut Ui, x: f32, y: f32, key: &str) -> f32 {
    let pal = ui.pal;
    let size = 11.0;
    // The toolkit's dialog button fill (`overlay::draw_dialog_button`).
    let fill = mix(pal.popup, pal.text, 0.04);
    let tw = ui.p.measure(Face::Ui, size, key);
    let w = keycap_w(ui, key);
    let cap = Rect::new(x, y, w, 18.0);
    crate::paint::frame(ui.p, cap, 4.0, fill, pal.popup_line);
    // Capitals and letters: their middle sits about a pixel above the line box's.
    ui.p.text(
        Face::Ui,
        size,
        (cap.x + (w - tw) / 2.0).round(),
        cap.cy() - 0.5,
        key,
        pal.muted,
        tw + 2.0,
    );
    w
}
