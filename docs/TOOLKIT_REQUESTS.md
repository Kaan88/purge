# Requests to the toolkit

What Purge needs from the toolkit (`mdshared-ui`, `mdshared-text`; repository
`https://github.com/Kaan88/markdown-shared-rs`) and cannot do itself: Purge does not change the toolkit's
repository. One request per section, written so that it can be handed over as it stands. When one lands, the pin
(`Cargo.toml`, `xtask check-deps` rule 6: `TOOLKIT_REV`, `TOOLKIT_COMMIT`, `TOOLKIT_NAMES`) moves in a commit of its
own and the section here gets the revision that closed it.

| Id | Request | For | State |
|---|---|---|---|
| TK-1 | A fixed list of font files instead of the system's font collection | The broker's toolkit consent dialog (M3_DESIGN 8.3, review B1) | **Closed at `aff4312`** (toolkit PR #80, 2026-11-28); used by the broker's dialog since the pin moved there. The toolkit dialog is still not the default: M3_DESIGN 8.3, "Before the toolkit dialog can be the default" |
| TK-2 | A navigation rail that collapses from labels to icons | Shell (plan step 2) | **Closed at `56dbab1`** (toolkit PR #218); Purge's sidebar is the toolkit's `rail::Rail` (model, layout, keys, animated width, tips' words, tab list). Its drawing is still Purge's: `Rail::draw` differs from mockup rev 4 in the points listed under "Closed at `56dbab1`" below |
| TK-3 | Glyphs: spark, pause, clock, treemap, drive, registry key, window, half, diamond; and Purge's five | All pages (plan steps 2 to 7) | **Closed at `56dbab1`** (toolkit PR #217, merged at `d9b4e7c`); Purge's own glyph seam and its five constants are gone |
| TK-4 | Scrollbar thumb drag and track paging in `ScrollArea` | Every scrolled list and pane (plan step 8; UI_TODO user finding 4) | **Closed at `56dbab1`** (toolkit PR #220) as `scroll::BarPointer`; every scrollbar Purge draws takes the mouse through it (`bins/purge-ui/src/bars.rs`) |
| TK-5 | UI Automation nodes for open menus, drop-down lists and result lists | All pages (plan step 9, the UI Automation probe; UI audit P1 21, table row 8) | **Closed at `56dbab1`** (toolkit PR #222); Purge's drop-down lists, text fields' edit menus and the command palette are in the tree and take UIA's requests |
| TK-6 | Keyboard and automation reach of rows that are scrolled out of view | Leftovers, History, Settings, assistant cards (plan step 8; UI audit P1 20, table row 7) | **Exists at `f70174e`**: no toolkit work. Purge wires it |
| TK-7 | Table: a tri-state tick in the header; the styled header | Programs list (plan step 3) | **Closed at `d94c7f2`** (toolkit PR #225, merged at `9bc986b`): the Programs header's tick is `table::draw_header_check` over `checkbox::State` (`State::toggled` for TickAll), the sort buttons say their direction with `a11y::set_sort`. Purge draws its own header row (no `draw_header_styled`, so no `header_check_hit` or `skip_untitled_edges`) |
| TK-8 | A proportional bar for a table cell (cell meter) | Programs (Size), leftover group headers, History drives (plan steps 3 to 5) | **Closed at `dc4e428`** (toolkit PR #227, merged at `dc4e428`): `slider::draw_progress_with` and `ProgressLook` draw the Programs Size bar |
| TK-9 | A status chip with a tone and a leading glyph | Expected leftovers, evidence bands and states on every page (plan steps 3 to 7) | **Closed at `d94c7f2`** (toolkit PR #228, merged at `2a880d7`): `controls::display::StatusBadge`, `StatusTone`, `status_badge_width`, `draw_status_badge` and `status_colors` draw Programs' chips and the sheet's notice |
| TK-10 | A count on each option of a selector bar | Programs tabs Apps / Components / Unnamed / Recent (plan step 3) | **Closed at `26d957a`** (toolkit PR #230, merged at `94b3943`): the Programs tabs and the List / Footprint switch are `segments::Segment::new(label).with_count(n)` with `bar_width_with` and `draw_selector_animated_with`; a tab's UIA description is `Segment::count_text`. The seam `tk10` is gone; its mockup look (pad 13, radii 5 and 4) is a follow-up below |
| TK-11 | Treemap | Programs, Footprint view (plan step 3) | **Closed at `d94c7f2`** (toolkit PR #236, merged at `3640a33`): the Footprint is `treemap::layout` (`Layout::Balanced { flip: 1.7 }`, the Rest tile from `group_below`), `draw_tile` and `nav`. Purge keeps its own list nodes (not `a11y::tile_list`) and the mockup's accent outline; draw follow-ups below |
| TK-12 | Hatch fill and dashed stroke in the painter | Footprint tiles, the Weak band, drive bars; the drop overlay (plan steps 3 to 5) | **Closed at `dc4e428`** (toolkit PR #224, merged at `b741437`): `gfx::Hatch`, `Painter::hatch`, `frame_dashed` (the legend's key, the drop overlay's frame, the inspected tile's outline) |
| TK-13 | Files dragged onto the window from Explorer | Programs scan intake, the whole window (plan step 3) | **Exists at `f70174e`**: no toolkit work beyond TK-12's dashed frame |
| TK-14 | A sheet over a dimmed page | Dropped target review, close-lockers choice (plan steps 3 and 4) | **Closed at `d94c7f2`** (toolkit PR #232, merged at `80f8e92`): the dropped-target sheet is `overlay::draw_scrim` and an `overlay::Sheet` (scope, place, press, release, key, cancel; a press on the scrim ignored), its card `flyout::draw_card` without a footer band |
| TK-15 | Menu rows with a leading glyph and check marks | The More menus on Programs and its details pane, service rows, the filter menu (plan steps 3 and 7) | **Exists at `f70174e`**: no toolkit work. Purge wires it |
| TK-16 | Checklist rows: a glyph, wrapping text and a figure at the right | Programs details (What Purge expects), Safety net (plan steps 3 and 4) | Row parts exist at `f43818d`; **merged** (PR #242), taken at `8c864dc`: the Safety net's lead glyphs take `propgrid::Tone` for their ink; the rows (here and in Programs' checklist) are still drawn app-side, not with `PropGrid` |
| TK-17 | Inline statistics in a page header | Programs header (plan step 3) | **Exists at `f70174e`** as parts: no toolkit work |
| TK-18 | Expander inside a scrolling pane | Commands and registry key, View exact request (plan steps 3 and 7) | **Exists at `f70174e`**: no toolkit work |
| TK-19 | A rounded-square picture cell with an initial as fallback | Program icons in every list and header (plan steps 3 to 6) | **Merged** (PR #233), taken at `8c864dc`: every program tile is `display::draw_avatar_with` (`AvatarLook`, `Radius::Share(0.23)`, `initial`); an icon is a toolkit `Picture` per icon and drawn size, turned from BGRA once (`screens/programs.rs`) |
| TK-20 | Stepper | Uninstall, the run (plan step 4) | **Merged at `d94c7f2`** (toolkit PR #237), **wired at `26d957a`** by step 4: the run's six stages are `stepper::layout` / `draw_animated` with `Words::ENGLISH`, `item_label` and `status_text` (as `a11y::live_text`); Purge declares the list and its items itself (AutomationIds `StepperHost`, `Step_1`…) rather than `stepper::accessibility`, which numbers its items from 0 |
| TK-21 | Stacked bar with a legend | Leftovers review (the scan by evidence band), History storage (plan steps 4 and 5) | **Merged** (PR #244), taken at `8c864dc`: the review's "Whole scan by evidence band" draws with `controls::stackbar` directly |
| TK-22 | Timeline strip | History, Timeline (plan step 5) | **Taken at `8c864dc`** (toolkit PR #245). Column snapping taken at `34a3da2` (PR #272) and finalized at `53e4009` (PRs #279, #284 and #286) |
| TK-23 | A search field with grouped results and actions per result | The title-bar search (plan step 6); the command palette merges into it | **Closed at `1992c25`** (TK-23 and its looks TK-23b): the title row's search is `search::Search` with `FramedField::with_round_ends` / `with_trailing_room`, `with_caps_headings` and a `Footer::shaded`; the command palette is gone (`bins/purge-ui/src/search_bar.rs`, `app/search.rs`). What it left open is under "Follow-ups at `1992c25`" (TK-23c to TK-23h) |
| TK-25 | A fixed Information fill (an opt-out of the accent's tint) | Information chips, Info bars and notices on every page (DESIGN_1_0 "Tokens") | **Closed at `16a1a69`** (toolkit PR #240), taken at the pin `26d957a`: every Info bar is `InfoBar::info_fill(InfoFill::Fixed)`, Purge's Information chips and notices `severity_colors_with(.., InfoFill::Fixed)` |
| TK-26 | Wipe a secret field's released text | Assistant service editor (plan step 7) | **Taken at `729ff3d`** (#294). The editor sets secret mode before entering a key. |
| TK-27 | Windowed layout of a single long line in `LongText` | Exact assistant and outside-client request previews | **Taken at `729ff3d`** (#295). At `c75980851` (#301), layout corrections preserve the preview's scroll glide. |
| TK-28 | A clipped input area for bounded multiline prompts | Inline Programs and Leftovers composers | **Taken at `c75980851`** (#297). The composers use `TextArea` with the pane's input clip. |
| TK-29 | Group headings in a hosted searchable combo | Assistant model dropdown and provider picker | **Partly taken at `c75980851`** (#298). The model dropdown uses named headings. Grouped accessibility for the provider picker is open. |

### Follow-ups at `56dbab1`

What the pin move to `56dbab1` left open on the toolkit's side. Purge does not change the toolkit's repository
(rules 5 and 6 of `AGENTS.md` ask for a pull request and roadmap rows there): each line is for the coordinator to
hand over and track.

| For | What | Why |
|---|---|---|
| TK-2 | **Taken at `8c864dc`** (PR #241): the rail's `Look` opt-ins; `Rail::draw` draws the rows. Left: **TK-2d**, the rail draws its background and rows in one call, but over a frosted window the frost mark must come between them (it marks what lies under the rows), so Purge lays the background itself while frosted and the rail's contrast floor then assumes `pal.title` as the ground | A `Look` field for the ground the caller has painted, or a rail call that draws rows only over a given ground |
| TK-2 | A tooltip on a labelled row: the mockup's `title` "Programs (Ctrl+1)" (mockup rev 4 line 677). `Rail::tip` answers only while collapsed (toolkit `rail.rs:636`), so Purge's labelled rows have none; step 2 fix round 1 (j) left this to TK-2 | Merged as `Look::tips_expanded` (TK-2c) at `8c864dc`; not yet used: Purge's tips are held and dismissed by `screens::rail_tips`, which has only the collapsed card; a labelled row's tooltip is still a mockup detail not drawn |
| TK-5 | The palette's query box's edit menu as nodes (`a11y::palette` does not expose it) and a `docs/ROADMAP.md` row for it | Its rows cannot be read or invoked by UIA. **Moot for Purge since step 6**: the palette is gone, and the title row's search field is a `FieldInput` whose edit menu is a node (`TitleSearchEditMenu`) |
| TK-5 | A UI Automation client run over Purge (like the toolkit's `tests/uia/popup_access.ps1`, on the rig): invoke `NavHistory` behind an open edit menu and behind the palette | The walk skips `Cx::accessibility_accepts` (its tree is the first frame's), so the host's refusal of hidden nodes is not exercised by any Purge test |
| TK-25 | The request below | — |
| Rule 5 | The sibling revision row for Purge at `56dbab1` in the toolkit's `docs/CATALOGUE.md` | Done: toolkit PR #234 (the coordinator's), merged at `43185c3` |

### Follow-ups at `d94c7f2`

What the pin move to `d94c7f2` and the swap of TK-7, TK-9, TK-11 and TK-14 left open on the toolkit's side, for the
coordinator to hand over and track (Purge opens no pull request against the toolkit).

| For | What | Why |
|---|---|---|
| TK-11 | `treemap::draw_tile` draws the band's one-pixel top line (`#fff8`, `LINE_ALPHA` 0.53) on the band's first row even when the band fills the tile (`hatch(1.0)`, `band == r.h`), so every fully hatched tile has a hard light edge along its top (owner's preview finding 2026-12-04, UI_TODO "User findings 2026-12-04" 9 on `ui/fixes`; Docker Desktop, Spotify and Discord in the sample's Footprint, both themes, every scale). Ask: draw the line only where the band starts below the tile's top (`r.bottom() - band > r.y`), so it marks where the estimate starts and never stands in for the tile's edge. Chrome's rendering of mockup rev 4 shows the line on full tiles too (its `border-top` is not clipped away); the owner's finding overrules that | Purge cannot keep the toolkit's band without its line short of drawing the tile itself, which rule 1 asks it not to |
| TK-11 | A `TileLook` option for the mockup's inspected outline: the accent, 2 DIP, over the leaf's whole box including its 1.5 DIP card edge (`outline-offset:-2px`). `selected` draws a ring in the label's ink inside the tile, so Purge draws the outline itself after `draw_tile` (`frame_dashed` with no gap) | Optional; today's split works |
| TK-11 | No text shadow under the labels (the mockup's `0 1px 2px #0009`): the toolkit's notes give it as deliberate; Purge records it as a departure from the mockup (DECISIONS 2026-12-04) | For the owner's eye only |
| Rule 5 | The sibling revision rows for Purge at `dc4e428` and `d94c7f2` in the toolkit's `docs/CATALOGUE.md` | The coordinator's pull request |

### Follow-ups at `26d957a`

What the pin move to `26d957a` and step 4 (Uninstall) left open on the toolkit's side, for the coordinator to hand
over and track (Purge opens no pull request against the toolkit).

| For | What | Why |
|---|---|---|
| TK-10 | A look option on the selector bar for the mockup's `.seg`: option padding 13 (the toolkit's `SEGMENT_PAD` is 14), the bar's radius 5 and an option's 4 (the toolkit draws 6 and 5). Step 3's seam drew those; the swap takes the toolkit's, so each tab is 2 DIP wider and the corners 1 DIP rounder than mockup rev 4 (DECISIONS 2026-12-04, step 4 TK-10) | A mockup detail no longer drawn |
| TK-11b | (Toolkit PR #258, not merged at `26d957a`.) `TileLook::band_line_inside_only(true)` and `inspected(true)` replace Purge's own inspected outline and the band's top line over a fully hatched tile (Follow-ups at `d94c7f2`, TK-11 rows); Purge keeps its current drawing until the pin moves | Waiting for the merge |
| TK-21 | A legend value in two inks: the mockup's legend bolds the count only ("Safe **8** · 2.7 MB"); `draw_legend` draws a part's value in one semibold string, so Purge's "8 · 2.7 MB" is semibold whole | A mockup detail |
| Painter | A semibold monospace face: the mockup's leftover paths are `600 12px/17px` Cascadia Mono; `gfx::Face` has `Mono` at 400 only | A mockup detail, here and on Programs' command lines |
| `feed` | A scrollbar pointer for a `feed::Feed` (thumb drag, track paging): `bars::Pointers` drive `SmoothScroll`s; the run's log takes the wheel but its bar takes no pointer | UI_TODO 0.2.1 #4 for the log |
| Rule 5 | The sibling revision row for Purge at `26d957a` in the toolkit's `docs/CATALOGUE.md` | The coordinator's pull request |

### Follow-ups at `8c864dc` (step 5, History on TK-22 and TK-21)

What building History on `timeline::Timeline` and `controls::stackbar` left open on the toolkit's side, for the
coordinator to hand over and track (Purge opens no pull request against the toolkit). None blocks the page; each
is a mockup or a UI_TODO point Purge shows as the toolkit draws it today.

| For | What | Why |
|---|---|---|
| TK-22 | **Done at `34a3da2`** (PR #272). `Timeline::snap_to_columns(true)` settles after release or cancellation, and Purge calls `finish_wheel()` after 120 ms with no wheel or touchpad input on the strip. The viewport uses `Timeline::width_for(k)` so both edges can align | UI_TODO step 5 item 4 |
| TK-22 | **Accessible focus on a point.** Add `Timeline::a11y_node(author, i)` to return the option node for point `i`. Purge reads the selected option from the generated tree while clipping the nodes to the page viewport | The toolkit owns the key-derived node ID. A direct accessor would let callers set accessible focus without traversing the tree |
| TK-22 | **High-contrast paging button outlines.** Give the enabled Earlier and Later buttons a visible outline at rest while keeping disabled buttons distinguishable | The compact high-contrast capture shows an enabled Earlier arrow without an outline and a box around disabled Later |
| InfoBar | **Done at `34a3da2`** (PRs #273 and #276). Quarantine's Review action stays visible at the same size and position and uses `InfoBar::set_action_enabled` while either model is busy | The hidden walk checks the accessible busy reason, ignores click and Enter while disabled, and checks that the button becomes available again |
| TK-22 | **The selected column's fill.** The strip fills the selected column with `pal.on`; mockup rev 4's `.pt.on` is `--rowsel` (the accent 10 % over the card, 15 % in a dark palette), which Purge's Programs rows and History's list rows use. A `Look::selected_fill: Option<Rgb>` | The strip's selected column is the sidebar's tint, the list's selected row the accent's |
| TK-22 | **Focus between the buttons and the strip.** The strip is one focus stop for Purge (Left, Right, Home, End, Page Up and Page Down move the point); Earlier and Later take the pointer and UI Automation's Invoke only. A keyboard user pages by the strip's keys, which also choose a point | The toolkit lists it under "Not here" |
| TK-22 | **Tooltips for the buttons and a cut title.** Purge shows "Earlier", "Later" and the whole name of a title the column cut with its own page tip (`screens::choose_tip`), because `IconButton::over` is the toolkit's delayed tooltip and a title is drawn by `draw_timeline`, which says nothing of being cut. A `Layout`/`Parts` answer for "this title was cut" (`Parts::title_cut`) would let a caller show its tip without measuring again | The mockup's `title="Earlier"`; UI_TODO step 5 item 4 (whole text on hover) |
| TK-22 | **The tile and the chip in the caller's closure.** `draw_timeline`'s closure gets the painter alone, so Purge, whose tile drawing needs its `Ui` (palette, icon cache), collects `(index, Parts)` and draws the tiles and chips after the call, inside the same clip. A closure that is given the painter and the strip's clip rectangle, or `draw_timeline` returning the `Parts` it visited, would do | A convenience; no visible difference |
| TK-21 | **Done at `34a3da2`** (PR #273). History's per-drive bars use `StackLook::height(4.0)` and are 110 DIP wide | Mockup rev 4's `.drive .gbar` |
| TK-22 / TK-9 | **Taken at `34a3da2`** (PR #273). Purge uses toolkit glyph badges for History states, the Uninstall signer, and the selected-item evidence badge. History's Available badge uses the toolkit's measurement and a fixed-fill drawing path in normal contrast | Mockup rev 4's `stateChip`, signer and evidence-pane chips |

### Follow-ups at `1992c25` (step 6, the title row's search on TK-23 and TK-23b)

What building the search on `search::Search` left open on the toolkit's side, for the coordinator to hand over and
track (Purge opens no pull request against the toolkit). None is worked around in Purge; where Purge chose
something to live with the gap, the row says what (DECISIONS, UI step 6).

| For | What | Why |
|---|---|---|
| TK-23c | **A cut row's whole text.** A row is 40 DIP with one line of title and one of detail, each elided with "…" to the room left of its shown actions (`search_draw.rs` `draw_row`); nothing shows the rest on screen (no tooltip, and no answer such as `Search::cut(i)` to show one with). On the current row the four actions of a program and the Enter keycap take about 470 DIP, so in mockup rev 4's 780 DIP list the text has about 230: "The Git Development Community · 342 MB · Leftovers: Not known yet" needs 353 and "Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.44.35211" about 420. Ask, either of: the current row's actions on a second line (a 64 DIP current row, as a two-line list item), or a tooltip of the whole title and detail when either was cut, with an answer for the caller | Purge sets `with_width(1000)` so the sample's names and details stay whole at both walk sizes (the walk measures every drawn text: `script_steps::search_frame`); with this, it goes back to 780. A real inventory can still have a longer name; UIA reads the whole title and detail (the list's option name and description) |
| TK-23d | **An action that cannot run now, on a row that can.** `Found::disabled` greys the whole row and hides all its actions. A program row while an uninstall runs could still Show in list and Open folder; History's Put back… waits for a busy store while Open in History could go. Ask `Action::disabled(reason)`: drawn in the faint ink, skipped or refused by Enter and Tab with the reason as its UIA description | Purge disables the whole row with the reason, so those still-safe actions are out of reach from the search while the reason holds (the page's own controls still do them) |
| TK-23e | **The empty state's two lines.** `Empty` is one line, elided to the card. The mockup's `.gempty` has a heading ("Nothing matches “photoshp”") and a muted line naming the places searched. Ask `Empty::detail(text)`, a second muted line that wraps | Purge writes both as one sentence. With a query over 24 characters it says "Nothing matches your search" so the line stays whole |
| TK-23f | **The caps headings' measures.** `with_caps_headings` draws 10 px semibold with 0.8 px between letters; the mockup's `.cap` is 11 px, 600, `letter-spacing:.3px`. A look option (size and tracking) | A mockup detail |
| TK-23g | **Keycaps the mockup's size.** The footer's keys and the current row's Enter are `draw_keycaps` (12 px words, 22 high, a lit bottom edge); the mockup's `kbd` is 11 px, 18 high, the `--pline` edge on the button fill, which Purge draws for the field's Ctrl K and Esc (`search_bar::keycap`, as on the drop overlay). A keycap look for `Footer` and the Enter cap | The field's caps and the list's caps differ by 4 DIP in height |
| TK-23h | **A row's default action where the mockup puts it.** A row that is not current shows its first action at the place it has among all its actions (`action_rect_any`), so on a program row "Uninstall…" sits about 330 DIP from the right edge with empty room after it; the mockup hides the others (`display:none`) and the default action sits at the right. An option to right-align the shown actions of a row that is not current | It keeps the button from jumping when the row becomes current, which may be why; for the owner's eye |
| TK-23i | **An initial name for the native folder picker.** `platform::pick_folder_async` only accepts a starting directory. Ask for an optional initial name so the no-results action can prefill the query and leave the choice to the user | Purge labels the action "Scan a folder…" until the picker can use the query |
| TK-23 | **The pill's height.** TK-23b's pill is 40 DIP (`field::PILL_HEIGHT`); DESIGN_1_0 "Shell" and mockup rev 4's `.cmd` are 28 high, radius 14. Purge takes the 40 DIP pill, as step 6 was asked to; a 28 DIP pill would need a height option | DECISIONS, UI step 6 |
| TK-23 | **The card's motion.** `draw_search_presence` draws the field too (`draw_field`, without Purge's caret blink look and keycaps), so Purge draws the list with `draw_search_list` and it appears at once. A presence call for the card alone | The list has no open or close motion; the page's menus have the toolkit's pop |
| Painter | The leftover rows' titles are mono at 400 (`Face::Mono`); the mockup's `.gr .t b.mono` is 600 12 px. Same as the semibold monospace face under "Follow-ups at `26d957a`" | A mockup detail |
| Rule 5 | The sibling revision row for Purge at `1992c25` in the toolkit's `docs/CATALOGUE.md` | The coordinator's pull request (de882a5f moved the pin; this step opened none) |

### Follow-ups at `34a3da2`

| For | What | Why |
|---|---|---|
| TK-9, TK-25 | **Done at `53e4009`** (PRs #282 and #288). History's Available and Quarantine's Restorable use `StatusBadge::info_fill(InfoFill::Fixed)` | The History walk checks the fixed blue in light and dark with a custom accent |
| TK-22 | **Done at `53e4009`** (PRs #279, #284 and #286). The toolkit settles superseded wheel gestures and preserves glide timing. Purge finishes each wheel notch immediately and touchpad gestures after 120 ms idle. `take_scrolled()` reports movement from toolkit calls only while snapping is enabled | The walks check the discrete target before the next frame and the precision target after idle at both sizes |
| InfoBar | **Done at `53e4009`** (PR #283 and `09276e2`). `InfoBar::action_rect` gives the layout bounds for enabled and disabled actions, including `OVERFLOW_ID` when present. Purge intersects the result with the bar when registering its controls | The walk checks that disabled Review keeps its visible bounds and accessible busy reason |

### Follow-ups at `53e4009`

| For | What | Why |
|---|---|---|
| InfoBar | **Fable low R1.** Draw a keyboard focus ring on an action that becomes disabled while focused. The toolkit's disabled-action branch skips focus drawing | Quarantine's Review retains keyboard and accessible focus while busy and stays out of the Tab order. Its focus ring disappears until the action is enabled again |
| Rule 5 | Update Purge's sibling revision in the toolkit's `docs/CATALOGUE.md` after the pin lands in `ui/rust` | Coordinator handoff for the catalogue pull request |

TK-2 to TK-23 cover the shell and themes, Programs, Uninstall, History and search in plan order (`docs/DESIGN_1_0.md`, "1.0 UI plan" step 1 and "Toolkit work needed"). The Assistant's step 7 follow-ups are TK-26 to TK-29. TK-2 to TK-23 were checked on 2026-12-03 against the toolkit at Purge's pin `f70174e` and at the toolkit's main `f43818d` (127 commits later). File and line are at the pin unless a second number is given for main. Paths are under `crates/mdshared-ui/src/`.

## TK-1: draw with a fixed list of font files (review B1 of BROKER-CONSENT-UI)

### Why

The broker's consent dialog is drawn by an elevated process and read by the user as the truth about what will be
deleted: names, paths, counts and the confirmation code. At toolkit revision `294d330`, and still at `d789e8e` (the pin since 2026-11-27), every glyph of it comes from
a font that was found **by family name in the system's collection**:

- `Gfx::new()` is the only constructor (`mdshared-ui/src/gfx.rs:168`; line 183 at `d789e8e`). It takes `mdshared_text::shared_fonts()`
  (`mdshared-text/src/fonts.rs:16`): `parley::FontContext::new()`, which is the system's collection through
  DirectWrite, plus `add_fallbacks`, more families by name ("Segoe UI Symbol", "Segoe UI Emoji", "Microsoft
  YaHei", ...).
- Every layout asks for the family list `UI_FAMILY` (`gfx.rs:102`):
  `Segoe UI Variable Text, Segoe UI, Inter, Noto Sans, Cantarell, DejaVu Sans, sans-serif`.
- The frame is painted with a `Gfx` the host makes itself (`mdshared-ui/src/host/run.rs:113`, `gfx: Gfx::new()`);
  an application cannot give the host another.

The system's collection holds the fonts any process of the user installed for that user alone
(`%LOCALAPPDATA%\Microsoft\Windows\Fonts`, `HKCU\Software\Microsoft\Windows NT\CurrentVersion\Fonts`): no
elevation is needed to add one. So a medium-integrity process chooses glyphs the elevated dialog draws:

- Windows 10 has no "Segoe UI Variable Text". A per-user font registered under that name is first in the list for
  **every string** of the dialog.
- On Windows 11 "Inter", "Noto Sans", "Cantarell" and "DejaVu Sans" are free names, asked before the generic
  family for every character the Segoe fonts lack. (The development machine has a per-user `Inter.ttc`: a font
  from that folder is already what the dialog would fall back to.)

A font can draw any character as any other. A path, a count or the code can then read as something else while the
text, the UI Automation tree and the tests all hold the right characters. The TaskDialog does not have this: its
text is drawn by the system with the system's fonts. It also means the elevated process parses font files a medium
process wrote.

### The API

Four additions, none of which changes what an existing caller gets.

```rust
// ---- mdshared-text

/// Fonts read from exactly these files, in this order, and from nowhere else. Immutable once made;
/// `Clone + Send + Sync` (a clone shares the file data).
pub struct FixedFonts { /* private */ }

pub enum FixedFontsError {
    /// The file could not be opened or read.
    Read { file: std::path::PathBuf, error: std::io::Error },
    /// The file was read and holds no font the collection could register.
    NotAFont { file: std::path::PathBuf },
    /// The list is empty.
    Empty,
}

/// Reads each file whole, once, by the path given (no search, no environment), and registers it in a
/// collection of its own: `fontique::Collection::new(CollectionOptions { shared: false, system_fonts:
/// false })`, then `Collection::register_fonts` for each file in order. The system's collection is never
/// enumerated, `add_fallbacks` is not applied, and no fallback family is set for any script. `Err` on the
/// first file that fails: never a shorter list, and never a silent return to the system's collection.
pub fn fixed_fonts(files: &[&std::path::Path]) -> Result<FixedFonts, FixedFontsError>;

impl FixedFonts {
    /// Whether a layout made with these fonts at `weight` draws `c` with a glyph of one of the files:
    /// the families in list order, in each the font the layout's own matching picks for `weight`, and
    /// that font's character map. Nothing is shaped. `false` means the layout would draw `.notdef`.
    pub fn has_glyph(&self, weight: f32, c: char) -> bool;
}

// ---- mdshared-ui

impl Gfx {
    /// A `Gfx` that lays out every `Face` with the families of `fonts`, in the order of the files that
    /// brought them, and nothing else: no family list of names, no generic family at the end, no
    /// fallback by script or locale. A character none of them has is drawn as the first font's
    /// `.notdef`. `shared_fonts()` is not called.
    pub fn with_fonts(fonts: &FixedFonts) -> Gfx;
}

impl Config {
    /// The host makes its own `Gfx` with `Gfx::with_fonts(&fonts)` instead of `Gfx::new()`, and every
    /// other `Gfx` the host or a widget of it makes for this window is made the same way. With this set,
    /// nothing on the window's thread calls `shared_fonts()` or `FontContext::new()`.
    pub fn fonts(self, fonts: FixedFonts) -> Config;
}

impl Face {
    /// The weight a layout of this face asks for (600 for `Semibold`, 400 otherwise): what
    /// `FixedFonts::has_glyph` is asked with.
    pub fn weight(self) -> f32;
}
```

What must hold, and what Purge will test against the new pin:

1. With `Config::fonts` set, a font installed per user under any name ("Segoe UI Variable Text", "Segoe UI",
   "Inter", ...) changes no pixel of the window. (Test: render the samples with and without a planted per-user
   font; the bitmaps are equal.)
2. `has_glyph` and the layout agree: for every character, `has_glyph(face.weight(), c)` is true exactly when the
   layout draws something other than `.notdef` for it. In particular a character the semibold file lacks and the
   regular file of the same family has is answered by what the layout really does for `Face::Semibold`.
3. A missing or unreadable file is an `Err`, not a window drawn with other fonts.
4. `Face::Mono` with fixed fonts lays out with the same list (the broker's dialog does not use it).

### Its use from the broker

All of it is in `bins/purge-broker/src/consent/toolkit/`; nothing else in Purge changes.

- `service.rs`, once, when the first dialog is asked for: `fixed_fonts(&files)` with the three paths below. An
  `Err` is one more "the window cannot be made": the toolkit is marked dead and this dialog and every later one
  is the TaskDialog.
- `service.rs`, `UiThread::run`: `Config::new(..).fonts(fonts.clone())`, and the `Gfx` of the first measuring is
  `Gfx::with_fonts(&fonts)`. `app.rs`, `ConsentApp::new`: its measuring `Gfx` the same.
- `service.rs`, `fonts_have(c)`, which today says yes to everything, becomes
  `fonts.has_glyph(Face::Ui.weight(), c) && fonts.has_glyph(Face::Semibold.weight(), c)`: the two faces the dialog
  draws with (`draw.rs`). It is already what `Sheet::drawable` and `text::fixed_words_drawable` are called with, on
  the serving thread, before the sheet is handed to the window; that is why `FixedFonts` must be `Send + Sync`
  and answer without a `Gfx`.
- `xtask check-deps` rule 6: the new pin, and `fixed_fonts`, `FixedFonts` and `FixedFontsError` of `mdshared_text`
  added to the names the dialog may use.

### The font files

From `GetSystemWindowsDirectoryW()\Fonts` (`purge_win::known_folders::system_windows_dir()`; not `%WINDIR%` or
`%SystemRoot%`: the environment is the caller's, design T7), each opened by its full path. The same three, in this
order, on Windows 10 and Windows 11:

| # | File | Family, weight | For |
|---|---|---|---|
| 1 | `segoeui.ttf` | Segoe UI, 400 | `Face::Ui`: all running text |
| 2 | `seguisb.ttf` | Segoe UI, 600 | `Face::Semibold`: the instruction, the headings, the buttons |
| 3 | `seguisym.ttf` | Segoe UI Symbol, 400 | the mark U+26A0, which Segoe UI does not have; last in the list |

Not in the list, on purpose:

- `SegUIVar.ttf` (Segoe UI Variable, Windows 11 only): the same three files give the same picture on both
  systems, and no variable-font instance has to be resolved in the elevated process.
- `seguiemj.ttf` (Segoe UI Emoji): it also has U+26A0, as a colour glyph; one mark does not need the colour-glyph
  tables parsed in the elevated process.
- `segoeuib.ttf`: the dialog draws nothing bold.
- Any font for another script (`msyh.ttc`, `malgun.ttf`, ...): see the escape rule. Adding one later is a longer
  list, not another mechanism.

Seen on this Windows 11 (build 26300), by the character maps of the files: all three have every printable ASCII
character (U+0021 to U+007E), U+2022 and U+00B7; U+26A0 is in `seguisym.ttf` (and `seguiemj.ttf`) and in neither
`segoeui.ttf`, `seguisb.ttf` nor `SegUIVar.ttf`; `segoeui.ttf` and `seguisb.ttf` have Cyrillic (U+0430),
`seguisym.ttf` does not; none has Han (U+65E5). The files belong to TrustedInstaller; users can only read them.
**Windows 10 was not looked at**: the three files ship with it under these names, and if one is missing or
`seguisym.ttf` there lacks U+26A0, the rules below give the TaskDialog, never a dialog drawn with something else.

### The escape rule for missing glyphs

Purge's side, in the broker already (`consent::text::drawable`, `consent::text::fixed_words_drawable`,
`consent::sheet::Sheet::drawable`, called from `ToolkitConsent::ask_sheet`), written here so that the toolkit's
side can be held to it:

1. **Fixed characters.** Printable ASCII (U+0020 to U+007E) and the three marks U+26A0, U+2022 and U+00B7 are
   what the dialog's own words and every escape are made of. If the fonts lack a glyph for one of them (the space
   needs none), the toolkit window draws **no dialog**: the request is asked with the TaskDialog.
2. **Every other character** of every line (the title, the instruction, each line of the list, the box, the
   button, the footer) is kept when `has_glyph` says the fonts have it for both faces, and is otherwise written in
   place as `\u{hex}`: lower-case hexadecimal, no padding, the form `consent::text::shown` already uses for a
   hidden character. `C:\日本\app.exe` with the three files is `C:\\u{65e5}\u{672c}\app.exe`.
3. **Said once.** A sheet in which a character was written so gets one more summary line, after the last summary
   line: "Characters this window has no font for are shown as \u{...}; they are part of the name."
4. **Nothing else changes.** The lines keep their number, order and kinds; the code in the footer is ASCII and is
   never rewritten; an escape is made of fixed characters only, so a second pass changes nothing. UI Automation
   reads the same escaped text the window draws.
5. **The toolkit never chooses for the broker.** The broker passes the window no character the fonts lack, so
   `.notdef` is never drawn in practice; if one is, it is `.notdef` of file 1 and never a glyph from a font
   outside the list.

The price: a name in a script the three files lack (Han, Arabic, most emoji) is read as escapes in the toolkit
dialog and as itself in the TaskDialog. That is what fonts nobody else can supply cost.

### Closed at `aff4312`

The toolkit's main `aff4312` (PR #80; notes in its `docs/FEATURES.md`, section TK-1) has the API above, additively,
with these differences, each of which the broker follows:

- `FixedFontsError` is `#[non_exhaustive]` and has a fourth variant, `TooLarge` (a file over `MAX_FONT_FILE`, 64 MiB,
  is not read). A path that is not a regular file is `Read` with `InvalidInput`. The broker matches no variant:
  every `Err` is "no toolkit dialog".
- A character no file has is drawn as the `.notdef` of the face's own first font (`seguisb.ttf`'s for
  `Face::Semibold`), not always file 1's. The broker passes the window no such character, so it does not matter.
- `has_glyph` answers for a character alone. A cluster that no single file covers (a base and a mark that only
  different files have: with the Segoe files, a Cyrillic a and U+20DD, which is in `seguisym.ttf` only) draws a
  `.notdef` although each character has a glyph. So the toolkit added `FixedFonts::undrawn(weight, &str)`: the
  byte ranges of the clusters a layout of the whole string draws with glyph 0. Rule 2 above is applied with it.
- `Painter::text` and `elide` end a line they shorten with U+2026 and cut between characters, not clusters. The
  broker adds U+2026 to the characters of rule 1.

How the broker uses it (`bins/purge-broker/src/consent/toolkit/fonts.rs`, `service.rs`, `app.rs`):

- The paths: `purge_win::known_folders::system_windows_dir()` (`GetSystemWindowsDirectoryW`), which must be a full
  path, then `Fonts\segoeui.ttf`, `Fonts\seguisb.ttf`, `Fonts\seguisym.ttf`, in that order. Nothing from the
  environment.
- Read once, by the serving thread, at the first request that asks for a toolkit dialog and before its job is
  posted (`Core::fonts`); a panic while reading them counts as an `Err`. An `Err` marks the toolkit dead: this
  dialog and every later one is the TaskDialog, and the window's thread makes no window.
- The window: `Config::new(..).fonts(fonts.clone())`; the first measuring and `ConsentApp::new` measure with
  `Gfx::with_fonts(&fonts)`.
- Rule 1: every printable ASCII character but the space, U+26A0, U+2022, U+00B7 and U+2026 has a glyph alone in both
  faces (`has_glyph` at `Face::Ui.weight()` and `Face::Semibold.weight()`), or no toolkit dialog. The lines the
  painter may shorten in this dialog (the title row, the hint, a button label that would not fit) are made of those
  characters alone, so its cut never splits a cluster or an escape.
- Rule 2: every character outside that set is written as `\u{hex}` when one face lacks it alone (`has_glyph`), or
  when it is inside a range `undrawn` gives for the whole line in either face (`consent::text::drawable_line`,
  `Sheet::drawable_lines`). Then every line of the result, the note included, is laid out again in both faces, and
  a sheet with anything left undrawn is not drawn: the TaskDialog asks. The check runs on the serving thread
  inside `catch_unwind`; a panic in it marks the toolkit dead.
- Seen with the real files on this Windows 11 (build 26300): U+1F600 and other emoji are in `seguisym.ttf`
  (monochrome), so they are drawn, not escaped; Han (U+65E5) and Hangul (U+AC00) are in none of the three.

What must hold, checked at `aff4312`:

1. `bins/purge-broker/tests/planted-font/planted-font.ps1` (unelevated, no download): plants generated fonts for the
   user ("Segoe UI Variable Text", "Segoe UI" 400 and 600, "Noto Sans", and since review S2 "Segoe UI Symbol"; files
   under `%LOCALAPPDATA%\Microsoft\Windows\Fonts`, values under the HKCU `Fonts` key, `AddFontResourceW`,
   `WM_FONTCHANGE`), draws every sample (`consent_preview --shots`) and frames of the real window on the hidden
   desktop (the preview's window, and since review S2 the broker's path, `--service hostile --shot`), before and
   after, and removes the plant. **It belongs in a VM or a throwaway account** (review S2): its box-glyph "Segoe UI"
   fonts and the `WM_FONTCHANGE` broadcast reach the user's open applications; it refuses to run without
   `-ThrowawayAccount`. One run on the development PC before that review (2026-11-28, four fonts, one preview frame):
   0 of 82 pictures and 0 frames changed; the control (`--shots --system-fonts`, the system's collection as before
   TK-1) changed in 66 of 82 (the planted "Noto Sans" drew U+26A0). The script as it is now has not been run.
2. `fonts.rs` tests with the real files: the Cyrillic a and U+20DD are each `has_glyph`, the pair is `undrawn`, and
   the sheet writes both out; every sample's sheet has nothing `undrawn` in either face; an elided title ends in
   U+2026 and is drawn whole.
3. `fonts.rs` tests: no file, a file that is not a font, a folder in place of a file, a relative Windows
   directory: each an `Err`, never fewer files.
4. Not used by the dialog.

The security review of the adoption (Fable, 2026-11-28; merge with the TaskDialog the default, no blockers) found,
besides what is above: **S1** `segoeui.ttf` and `seguisb.ttf` map the unassigned U+1CBB and U+1CBC to blank glyphs
as wide as a letter, which `has_glyph` and `undrawn` accept, so `C:\Program\u{1cbb}Files` read as
`C:\Program Files` in both renderers. Fixed where the text enters the view (`consent::text::hidden`, which the
TaskDialog's pages go through too); the test `blank_glyphs_of_the_segoe_files_are_hidden` draws every code point of
the three files with the dialog's painter and fails on a blank one that `hidden` does not escape (outlines are not
read directly: the font parsers are not a dependency of the broker). **S2** the host configuration is made in one
function (`app::window_config`) for the broker and the preview, with a test that it carries the files. **S3** a
panic in the escape pass on the serving thread no longer marks the toolkit dead (a dialog up would have lost its
`Msg::Close`); it is that dialog's fall back only. The four items it left to decide (whole-word homoglyphs,
right-to-left characters in paths, stacked combining marks, emoji) were decided by the coordinator on 2026-11-28 and
are rules of `consent::text` for both renderers, none of the toolkit's: M3_DESIGN 8.3 "The text rules of 2026-11-28".

Not seen yet: a real elevated broker drawing with them (the VM run of `m3-consent -ConsentUi toolkit`), and
Windows 10's copies of the three files.

## TK-2: A navigation rail that collapses from labels to icons

For: Shell (plan step 2). State: Open. New model and drawing; the pieces it is made of exist at the pin.

### Why

The 1.0 shell is one sidebar, 200 DIP with labels and 64 DIP with icons only, remembered, with a count or a filled badge on a row and a label beside a collapsed icon (DESIGN_1_0 "Shell and navigation"). Purge draws its rail by hand today (`bins/purge-ui/src/screens/mod.rs`), twice, once per former design. The toolkit has no rail at `f70174e` or at `f43818d` (no `rail`, `nav` or `sidebar` module in `mdshared-ui/src`). It has the parts: the small corner badge (`controls/display.rs:109` `draw_badge_sized`, `:143` `badge_corner`), a tooltip placed beside a rectangle (`overlay/side.rs:172` `Bubble::tip_beside`; with a shortcut only at main, `overlay/shortcut.rs:112`), the vertical gradient for Bold's wash (`gfx/shapes.rs:320` `Painter::gradient`, line 349 at main) and the animator.

### What exactly

A module `rail` (model plus drawing), additive:

- `Rail::new(items)` with `Item::new(id, glyph, label)`, `.badge(Badge)` (a muted count, or a filled accent count), `.at_foot()` for rows pinned to the bottom, and one optional collapse row.
- `set_collapsed(bool)`, `collapsed()`, `width(anim)`: the width moves between the two measures on the animator and jumps under reduced motion; both measures and the row height (36) and radius (6) come from a `Look`.
- `layout(area)`, `hit(x, y)`, `press` / `release` / `cancel`, `key` (Up, Down, Home, End, Enter, Space), `selected()` / `set_selected(id)`.
- `draw(p, pal, area, look)`: the selected row with the `on` fill, a 3 DIP accent rule at the leading edge and semibold text; hover and press fills; an optional background the caller passes (flat colour, or a top and bottom colour for a wash).
- Collapsed: labels are not drawn; `tip(id)` gives the label, shortcut and anchor for `Bubble::tip_beside` on hover and on keyboard focus.
- `a11y`: a `tab_list` of `tab`s (`a11y.rs:552`, `:561`) with the badge in the name ("Programs, 27").

### Acceptance

1. Collapsing and expanding keeps the selection and the focus; the width animates and, with Windows animations off, jumps.
2. Every row is reachable by Tab and arrows in both states; a collapsed row shows its label beside it on focus and hover.
3. A press lost in mid-click (`Event::PressLost`) leaves no row pressed.
4. Drawn over a gradient background, text and icons keep 4.5:1 and 3:1; under a contrast palette the selected row uses `tokens::selected`.

### Closed at `56dbab1`

The toolkit's PR #218 (`618b865`, in the pin `56dbab1`; notes in its `docs/features/purge-tk2-rail.md`) adds
`mdshared_ui::rail`: `Rail`, `Item` (`badge`, `at_foot`, `shortcut`), `Badge::{muted, accent}`, `collapse_row`,
`with_id`, `set_collapsed`, `width(anim, &look)` (200 to 64 on `fluent::MOVE`, a jump under reduced motion), `layout`,
`hit`, `press` / `release` / `cancel` / `hover` / `leave`, `key` and `enter` answering `Outcome`, `tip` and `tip_shown`
with `Tip::place`, `draw(p, pal, area, &look)` with `Look::background` and `Look::high_contrast`, and with `a11y`
`Rail::a11y` giving `RailNodes { list, collapse, focus }`, `a11y_node` and `a11y_row`.

How Purge uses it (`bins/purge-ui/src/rail.rs`, `screens::chrome`, `screens::rail_tips`, `PurgeApp::rail_tree`):

- One `Rail` in the view for the run (`with_id("purge.rail")`), given the page, the two counts and the collapsed
  state each frame (`rail::sync`). Its width is the sidebar's: the content card follows it while it moves, and a page
  switch under way ends while it moves (as it did when it jumped).
- Its layout places the rows, in the sidebar raised by 4 DIP (`rail::rows_area`): the mockup pads the rail 4 above and
  8 at the sides, the toolkit's one `pad` is 8 all round. The rows' places are then step 2's, pixel for pixel.
- The keyboard walks the rows with `Rail::key`: Up, Down, Home and End without wrapping and without choosing, the
  collapse row included as the last row (a change from step 2, where it was not on the arrows' path). Enter and Space
  are the window's activation, as a click.
- A collapsed row's card takes the shortcut and the anchor from `Rail::tip`, and its title and its second line (what
  the page holds) from Purge; the collapse row's tooltip says the rail's own words for it ("Collapse sidebar",
  "Expand sidebar").
- The tree has the rail's tab list (`Rail::a11y`, author `NavView`), with each tab's AutomationId set back to the one
  the rig finds (`NavPrograms`, `NavQueue`, `NavHistory`, `NavSettings`), its shortcut and what its page holds; the
  collapse button is `NavCollapse`, named "Collapse or expand sidebar" (the mockup's `aria-label`) with its expanded
  state and Expand, Collapse and Click. UI Automation's requests come back through `Rail::a11y_row`.
- The rows stay the window's declared controls, so the pointer, the Tab order and the one-at-a-time labels of step 2
  (DECISIONS, step 2 fix rounds 1 to 3) are unchanged; the rail's `press`, `release`, `hover` and `tip_shown` are not
  used. Nor is `enter`: the toolkit's model is one Tab stop for the tab list, while step 2 (and this request's
  acceptance 2) reach every row by Tab as well as by the arrows; changing that is a decision for the user, not for the
  pin move.
- UI Automation's Expand and Collapse on `NavCollapse` ask for a state: an Expand of a sidebar already expanded (or a
  Collapse of one collapsed) does nothing, as for every expander and drop-down field of Purge's.

Not taken: `Rail::draw`. At `56dbab1` it differs from mockup rev 4 and from step 2's review decisions, and none of these
has a `Look` field yet, so Purge draws the rows itself over the rail's state, as approved:

1. The icon stays at the collapsed centre in both states (24 DIP into the row); the mockup sets it 12 in with labels
   (centre 20), and the label 12 after it (40, not 44).
2. One `pad` for the top and the sides; the mockup has 4 above (Purge lays out in a raised area, above).
3. Hover and press fill with the palette's opaque `hover` and `press`; the mockup lays the text colour at 6 % over
   whatever is beneath (Bold's wash included), and under a contrast theme step 2 outlines the row in Highlight
   (DECISIONS step 2 fix round 1 (g)).
4. The muted count and the collapse row are plain `muted`; step 2 lifts them to 4.5 : 1 over what lies beneath
   (`look::legible_muted`, fix round 1 (b)), which over Bold's wash plain `muted` does not reach.
5. The accent rule is 16 high (the mockup's is inset 9 of 36: 18); the filled count is the toolkit's badge
   (`BadgeSize::Normal`; the mockup's `.badge.live` is 16 high, fix round 1 (h)); the collapse glyph is `Look::icon`
   (the mockup's is 15 at 19.5); counts of 1,000 and more get separators (the mockup writes the digits).

A request to add these as opt-ins of `rail::Look` (a leading icon inset, a top pad, a translucent hover over the
background with a contrast outline, a contrast floor for muted text, the rule's and pill's measures) is open for the
toolkit: with them Purge would call `Rail::draw` and drop its own row painter.

## TK-3: Glyphs: spark, pause, clock, treemap, drive, registry key, window, half, diamond; and Purge's five

For: All pages (plan steps 2 to 7). State: Open. None of the nine exists at `f70174e` or `f43818d`.

### Why

DESIGN_1_0 gives every action and state a glyph from one family. `glyph.rs` at both revisions has no mark for the assistant, pause, a plain clock (`RECENT` at `glyph.rs:27` is the clock with the return arrow, used for History), the Footprint view, a drive, a registry key, a vendor window, "partly put back" or the Likely band. Purge also keeps five of its own in `bins/purge-ui/src/ui.rs:26-30` (`SHIELD`, `LOCK`, `FILTER`, `BOX`, `GEAR`) that other applications of the toolkit would use.

### What exactly

Add to `glyph.rs` and to `glyph::ALL`, on the 16 grid at `STROKE` 1.25 (`glyph.rs:16`, `:18`). Paths as the mockup draws them (`docs/design/mockups-1.0.html`, the `G` table), to be redrawn by the toolkit if it prefers:

| Name | Path |
|---|---|
| `SPARK` | `M8 1.8l1.4 4.8 4.8 1.4-4.8 1.4L8 14.2l-1.4-4.8L1.8 8l4.8-1.4z` |
| `PAUSE` | `M5.5 3.5v9M10.5 3.5v9` |
| `CLOCK` | `M2 8a6 6 0 1 0 12 0a6 6 0 1 0-12 0zM8 4.6V8l2.3 1.4` |
| `TREEMAP` | `M2.5 2.5h11v11h-11zM8.5 2.5v11M8.5 8.5h5M2.5 9.5h6` |
| `DRIVE` | `M2.5 9.5h11v3.5h-11zM2.5 9.5l1.8-6h7.4l1.8 6M11 11.3h.6` |
| `KEY` | `M10.5 2.5a3 3 0 1 0 0 6a3 3 0 1 0 0-6zM8.3 7.7l-5.8 5.8M4.5 11.5l1.6 1.6M6.5 9.5l1.4 1.4` |
| `WINDOW` | `M2 3h12v10H2zM2 5.8h12` |
| `HALF` | `M2 8a6 6 0 1 0 12 0a6 6 0 1 0-12 0zM8 2v12M8 5h5.2M8 8h6M8 11h5.2` |
| `DIAMOND` | `M8 2.2l5.8 5.8L8 13.8 2.2 8z` |

And take `SHIELD`, `LOCK`, `FILTER`, `BOX`, `GEAR` from Purge's `ui.rs` as they are. The file mark the mockup calls "file" is the existing `DOC` (`glyph.rs:20`); nothing to add.

### Acceptance

1. Each name is in `glyph::ALL` and passes the toolkit's glyph tests (parses, stays inside the grid).
2. At 12, 14, 16 and 20 px each reads at 100 % and 150 % scale in light and dark (the toolkit's specimen page).
3. After the pin moves Purge deletes its five constants and `xtask check-deps` passes.

### Closed at `56dbab1`

The toolkit's PR #217 (merged at `d9b4e7c`, in the pin `56dbab1`; notes in its `docs/features/tk3-glyphs.md`) adds the
fourteen names to `glyph.rs` and `glyph::ALL`, with one more of its own (`MAIL`). Purge's five (`SHIELD`, `LOCK`,
`FILTER`, `BOX`, `GEAR`) and eight of the nine are the paths above, character for character. `WINDOW` was redrawn
on half units so its edges are whole pixels at 16 px (`M2.5 3.5h11v9h-11zM2.5 6.5h11`, an 11 by 9 box with the bar
at 6.5, for the mockup's `M2 3h12v10H2zM2 5.8h12`, 12 by 10 with the bar at 5.8): Purge does not draw it yet. Which of
the two it draws departs from mockup rev 4 either way and is a look decision for the user or the coordinator at plan
step 4, not taken here.

After the move Purge's `bins/purge-ui/src/glyphs.rs` (the seam that held the nine and the five, which had left
`ui.rs` earlier) is deleted and every screen names `mdshared_ui::glyph` again.

## TK-4: Scrollbar thumb drag and track paging in `ScrollArea`

For: Every scrolled list and pane (plan step 8; UI_TODO user finding 4). State: Open. Geometry and drawing exist at the pin; the pointer model does not, at either revision.

### Why

Purge's scrollbars are drawn but cannot be driven with the mouse anywhere except the Programs list (docs/UI_TODO.md, user findings, item 4, and audit finding 19): the thumb does not drag, the track does not page, and a press on the bar falls through to the row under it. Each page would have to wire `scroll::scrollbar` (`scroll.rs:10`) and `offset_for_thumb` (`scroll.rs:23`) by hand, and a first attempt in Purge was stopped for that reason. `ScrollArea` (`scrollarea.rs:70`) has `wheel` (`:180`), `key` (`:193`), `reveal` (`:222`), `reveal_focus` (`:243`), `bars` (`:313`) and `draw_bars` (`:362`), and no pointer method, at `f70174e` and unchanged at `f43818d`.

### What exactly

On `ScrollArea`, additive:

- `pointer_press(area, x, y) -> Option<BarHit>` (`Thumb(Axis)`, `Track(Axis, Before | After)`): a press on a thumb starts a drag that keeps the grab point; a press on the track pages by one view towards the pointer and, held, repeats after the system's delay until the thumb reaches the pointer.
- `pointer_move(x, y) -> bool` (offset changed), `pointer_release()`, `cancel()` for `Event::PressLost` and `Focus(false)`, `dragging() -> Option<Axis>`, `deadline()` for the repeat.
- `over_bar(area, x, y) -> bool`, so the owner gives the bar the press first and passes nothing to what is under it, as `popup` does for menus.
- `draw_bars_animated` shows the thumb as active while hovered or dragged; an option to inset the bar from a rounded card's edge by the card's radius so the thumb never crosses the corner.
- `input_event(&Event, area) -> Outcome` with the host, doing all of the above in one call, like `Dropdown::input_event`.

### Acceptance

1. Dragging the thumb moves the content in proportion, with no jump at the press; the drag continues while the pointer leaves the bar and the window.
2. A press on the track pages once, then repeats while held, and stops at the pointer.
3. Alt+Tab in mid-drag ends the drag (`PressLost`); the next move does not scroll.
4. A press on the bar never reaches the row beneath; a press beside the bar still does.
5. Works for both axes and inside a card with a 12 DIP radius without drawing over the corner.

### Closed at `56dbab1`

The toolkit's PR #220 (`ed64ed7`, in the pin `56dbab1`; notes in its `docs/features/tk4-scrollbar-pointer.md`) puts the
model beside the geometry rather than on `ScrollArea` alone, since Purge's panes are not `ScrollArea`s:
`scroll::BarPointer` drives any pair of bars (`press`, `pointer_move`, `release`, `other_press`, `leave`, `cancel`,
`tick`, `deadline`; with `host`, `input_event` and `on_timer`), answering `BarOutcome { over, changed, scrolled }`;
`ScrollArea` wraps it. A track press pages by the view and, held, repeats after 200 ms every 50 ms until the thumb
reaches the pointer; `Focus(false)`, `PressLost` and `Scale` let go.

How Purge uses it (`bins/purge-ui/src/bars.rs`, `Ui::scrollbar`, `PurgeApp::bar_event`, `bar_timer`):

- Every pane draws its bar through `Ui::scrollbar`, which draws it as before and records where it is. The panes: the
  programs list, the leftover groups, Settings, the uninstall confirmation's body, the assistant's cards and its
  dialog's body, which drew bars before; and the history list and detail, the quarantine detail, the leftovers result
  card and the close-lockers offers, which scrolled with the wheel and keys but drew no bar, and now draw the same thin
  bar while their content is taller than their view.
- The window gives every pointer event to the bars' pointers (one each, with a timer each) after the text fields'
  inputs and before anything on the page; an event a bar takes (`over`) goes no further, and the row under the
  pointer loses its hover. A page's bars are live while nothing is open over them and their page is shown; a
  dialog's while it is open. Others let go.
- A thumb drag puts the pane's `SmoothScroll` at the place at once (`jump_to`); a track page glides as the wheel does
  (`scroll_to`). `PurgeApp::let_go` cancels every bar.
- The programs list's own drag and track paging (a press within 4 DIP of the track, a page of the view less a row)
  are gone: its bar is the toolkit's like the rest (a page is now the whole view).

## TK-5: UI Automation nodes for open menus, drop-down lists and result lists

For: All pages (plan step 9, the UI Automation probe; UI audit P1 21, table row 8). State: Open. Missing at `f70174e` and `f43818d`.

### Why

The audit's probe opened More commands and the Sort drop-down on a hidden desktop and found no descendants: the choices are only painted (docs/UI_TODO.md finding 21). A screen reader, switch or voice user cannot read or choose them. `a11y.rs` has nodes for the closed controls (`combo_box` at `:453`, `menu_button` at `:477`) and for lists (`list` at `:649`, `Role::ListBox` and `ListBoxOption` at `:652`, `:677`), and nothing that turns an open `menu::Menu`, a `Dropdown`'s list, a `ComboBox`'s suggestions or the `Palette`'s rows into nodes; there is no `Role::Menu` or `MenuItem` in the file and no active-descendant helper. The same at both revisions. Purge will need it again for the title-bar search (TK-23).

### What exactly

In `a11y`, additive, each built from the model that draws:

- `menu(tree, &Menu, author) -> NodeId`: a `Menu` node with a `MenuItem` (or `MenuItemCheckBox`, `MenuItemRadio`) per row: name, access key, shortcut, checked state, disabled, bounds; headings as group labels; submenus as children with expanded state. `submenu` trees the same.
- `dropdown_list(tree, &Dropdown, author)` and `combo_list(tree, &ComboBox, author)`: a `ListBox` of options owned by the closed control's node (`controls` relation), with the selected option and the expanded state on the owner.
- `palette(tree, &Palette, author)`: the text input, the result list and its group labels.
- `set_active_descendant(tree, owner, item)`: for a field that keeps the keyboard while a row is current.
- `request` (`a11y.rs:317`) answers Invoke, Toggle, Select, ExpandCollapse and `ScrollIntoView` (`a11y.rs:303`) on those nodes with the item's id, so the application runs the same path as a click.
- While a popup or a modal is open, a helper that marks the nodes behind it so their actions are refused (audit finding 22 asks the same of Purge's own pages).

### Acceptance

1. With a menu, a drop-down, a combo box and the palette open, UIA's tree shows every row with name, role, state and a non-empty rectangle; Narrator reads the current row as the arrows move.
2. Invoke on a row acts as a click on it and closes the popup; the focus returns as it does for the mouse.
3. With a popup open, Invoke on a control behind it does nothing.
4. The tree update contains only changed nodes when the highlight moves.

### Closed at `56dbab1`

The toolkit's PR #222 (`56dbab1` itself; notes in its `docs/features/purge-tk5-popup-nodes.md`, example
`examples/popup_access.rs`) adds to `a11y`, built from the models that draw: `menu`, `cascade`, `dropdown_list`,
`combo_list`, `palette` (each giving `PopupNodes { popup, active, field }`), `editable_combo_box`,
`set_active_descendant`, `set_controls`, `cascade_row`, `palette_entry` and `Request::node`; `Tree::hide_behind` and
`Tree::accepts`, and with `host` `Cx::accessibility_accepts`; and `Cascade::highlight`, `Palette::select`. Its
departures from the request: no separate invoke (a request lights the row and the app passes Enter, so a request does
what a click does); drop-down rows are `SelectionItem`s (choosing the row already chosen sends nothing, which Purge's
drop-downs never need); the shortcut is in a row's description too (`accesskit_windows` 0.35 maps no AcceleratorKey).

How Purge uses it (`PurgeApp::popup_tree`, `popup_request`, `request`):

- **The four drop-downs** (Sort, the confirmation's restore point, Settings' restore point and After uninstalling):
  an open list is a list box `"{field}List"` (`SortButtonList`, ...), inside the dialog when its field is, which its
  field controls, with the lit option as the field's active descendant; the field keeps the keyboard. A request on
  an option lights it and gives the drop-down Enter.
- **The text fields' edit menus** (the Programs search field, the forced removal's folder field, the assistant's five
  fields): an open menu is a cascade (`SearchEditMenu`, `ForcePathEditMenu`, `AssistEditMenu{n}`) over everything,
  `hide_behind` it, its lit row the focus. A request on a row lights it and sends the field's input Enter (Right for a
  submenu) through the window's own event path.
- **The command palette** (the title row's search until TK-23): a modal dialog `CommandPalette` with its query box
  (`CommandPaletteQuery`, the focus, its active descendant the current row) and results (`CommandPaletteResults`, in
  the "Go to" and "Do" groups), `hide_behind` it. A request on a row selects it and gives the palette Enter.
- **Refusals.** Every request is first asked of `Cx::accessibility_accepts` (a node behind a popup or a dialog, or of
  an older frame, does nothing), and while the palette or an edit menu is open nothing but its own rows is acted on.
  The walk sends its actions with no assistive technology connected, when the host's tree is the one built before the
  window showed, so it relies on Purge's own refusals (the palette's and edit menus', and those of a dialog) and skips
  the host's check.
- The walk checks it: the nodes and relations of an open drop-down and the palette (`popup-nodes-in-the-tree`), a
  palette row and a sort option chosen by request, a tab behind the palette refused, and a rail tab behind the search
  field's edit menu refused until Esc closes it (review S2's step, changed: before TK-5 that request went through and
  closed the menu).

Not wired: the palette's own query box's edit menu (the toolkit does not expose it; a follow-up above); the toolkit's
`menu` for a menu of Purge's own (Purge has none yet: the More menus come with plan step 3). Not tried with Narrator or
a UIA client (the walk drives the requests in process); a rig check is a follow-up above.

## TK-6: Keyboard and automation reach of rows that are scrolled out of view

For: Leftovers, History, Settings, assistant cards (plan step 8; UI audit P1 20, table row 7). State: **Exists at `f70174e`**: no toolkit work. Purge wires it.

### Why

Audit finding 20: arrow keys stop at the last visible row on Leftovers, History, Quarantine and Settings, because Purge builds its navigation from the rows it drew this frame. The toolkit's models already navigate the whole collection and say where to scroll: `rows::Rows::nav` and `reveal` (`rows.rs:130`, `:149`), `sections::Sections::nav` and `reveal` for grouped rows of different heights (`sections.rs:773`, `:830`; `:802`, `:859` at main), `ScrollArea::reveal` and `reveal_focus` (`scrollarea.rs:222`, `:243`), and `a11y::list` gives every offscreen row a node that takes `ScrollIntoView` (`a11y.rs:37-40`, `:690`).

### What exactly

Nothing in the toolkit. Recorded here so the finding is not sent twice. Purge moves Leftovers and History onto `Sections`, Settings and the assistant cards onto `ScrollArea::reveal_focus`, and answers `Request::ScrollIntoView`. If a case appears that these cannot express, it becomes a request of its own.

### Acceptance

In Purge, not the toolkit: Down from the last visible row reveals and focuses the next one on all four pages; UIA `ScrollIntoView` on an offscreen row makes its rectangle non-empty.

## TK-7: Table: a tri-state tick in the header; the styled header

For: Programs list (plan step 3). State: **Closed at `d94c7f2`** (toolkit PR #225).

### Why

The Programs list is a table with a tick column, a sortable header that shows the direction, group labels inside the list and full-width "Needs attention" rows. Most of it exists at the pin: columns, flexible widths, header hits and sort (`table.rs:61`, `:288`, `:391` `toggle_sort`, `:477` `draw_header`), a check column for rows (`table/rows.rs:93` `check_column`, `:112` `check_hit`, `:119` `draw_check`), row fills (`table/rows.rs:49`), and grouped rows with sticky headings in `sections` (`sections.rs:187`, `:688`), over which a caller draws a full-width row itself. Two things are missing at `f70174e`. The chevron sort mark and full-height header hairlines (`HeaderStyle`, `SortMark::Chevron`, `draw_header_styled`) are at main only (`table.rs:473`, `:484`, `:548`). And at neither revision does the header cell of the check column draw or hit a tick: "select all in this list" with its mixed state has no place.

### What exactly

- Pin move for `HeaderStyle` and `draw_header_styled`.
- New, in `table/rows.rs`: `draw_header_check(p, pal, header_cell, Tick)` with the mixed mark, `header_check_hit(header_cell, x, y)`, and `HeaderHit::Check` from `Table::hit` and `press` for a column made with `check_column`, so a press there never sorts or resizes.
- A documented recipe (CATALOGUE) for a `Table` header over a `Sections` body: column cells from `Table::cell(row, k)` for ordinary rows, the whole row rectangle for a group label or a spanning row.
- `a11y`: the header tick as a `check_box` with the mixed state (`a11y.rs:387`), column headers with their sort direction (`a11y.rs:589` has no sort state).

### Acceptance

1. The header tick shows off, mixed and on from the caller's `Tick`; a press on it is reported as `Check` and changes neither sort nor widths.
2. Space on the focused header tick toggles it; UIA Toggle does the same and reports the mixed state.
3. A sorted column's header exposes ascending or descending to UIA.
4. A table header drawn over a `Sections` list keeps its columns aligned with the rows while groups collapse and the list scrolls.

### Closed at `d94c7f2`

Toolkit PR #225, merged at `9bc986b`. Taken: `table::draw_header_check` draws the Programs header's box from a
`checkbox::State` (the mixed bar snapped to device pixels; `screens::tick_state` says none, all or some of the shown
rows), TickAll runs `State::toggled` (mixed and off select every shown row, on clears) and the four sort buttons call
`a11y::set_sort` (`Some(true)` descending, the sense of Purge's `descending`), keeping the direction in their names
(TOOLKIT_ANSWERS TK-7 Final). Not taken: `header_check_hit` and `HeaderStyle::skip_untitled_edges`, because Purge's
header row is its own buttons over `Table::cell`, with no resizable edges and no `draw_header_styled`; the one layout
at `area.w - 12` the recipe asks for was already Purge's (`GUTTER`). The labelled `CheckBox` keeps its 0.48 bar (the
owner's call in the toolkit's notes); Purge draws none.

## TK-8: A proportional bar for a table cell (cell meter)

For: Programs (Size), leftover group headers, History drives (plan steps 3 to 5). State: **Closed at `dc4e428`** (toolkit PR #227).

### Why

Programs shows each size with a 2 DIP bar beneath it (share of the largest program); leftover groups and the History drives show the same kind of bar beside a figure. `slider::draw_progress(p, pal, r, fraction)` (`slider.rs:476`, both revisions) draws a determinate bar, with the track height, colours and minimum fill fixed for a progress bar. `meter` is the audio level meter and does not fit.

### What exactly

`slider::draw_progress_with(p, pal, r, fraction, look)` with `ProgressLook { height, track: Option<Rgb>, fill: Rgb, min_fill_px, radius }`, defaults equal to today's `draw_progress` (pixel for pixel). A fill of at least `min_fill_px` for any fraction above zero, none at zero. Under a contrast palette the fill is the text colour and the track has an outline.

### Acceptance

1. `draw_progress` is unchanged.
2. At a height of 2 DIP the bar is crisp at 100 %, 125 % and 150 % scale (whole device pixels).
3. A fraction of 0.0001 draws the minimum fill; 0 draws only the track.

### Closed at `dc4e428`

Toolkit PR #227, merged at `dc4e428`: `slider::draw_progress_with` with `ProgressLook` draws the Programs Size bar
(2 DIP, track `hover`, fill `mix(hover, accent, 0.75)`; DECISIONS 2026-12-04 step 3 (b)).

## TK-9: A status chip with a tone and a leading glyph

For: Expected leftovers, evidence bands and states on every page (plan steps 3 to 7). State: **Closed at `d94c7f2`** (toolkit PR #228).

### Why

The design marks states with small pills: "~3 MB likely", "Clean", "Safe", "Interrupted", "Signed by ...". Purge draws them itself (`bins/purge-ui/src/ui.rs` `chip`, text only, 20 DIP high, with the severity colours of `infobar::severity_colors_in`). The toolkit has `controls::display::Badge` (`controls/display.rs:14`: `Label`, `Count`; `draw_badge` at `:100` with one `emphasized` flag) and `controls::chip` (`controls/chip.rs:22`), which is an interactive, removable chip. Neither has tones or a glyph, at `f70174e` or `f43818d`.

### What exactly

In `controls::display`, additive: `Badge::Status { label, glyph: Option<&str>, tone }` with `Tone::{Neutral, Outline, Info, Success, Warning, Error}`; fill, line and ink from `infobar::severity_colors_in` for the four severities, `hover` / `line` / `muted` for Neutral and `page` / `popup_line` / `muted` for Outline (what Purge's `chip` uses today); a 12 px glyph before the label; `badge_width` counts it. 20 DIP high at 11.5 px text in `BadgeSize::Normal`. Under a contrast palette: page fill, text-colour outline and ink, the glyph kept.

### Acceptance

1. Existing `Badge::Label` and `Count` draw as before.
2. Each tone's ink on its fill is at least 4.5:1 in the light and dark palettes and for every accent Purge's presets produce.
3. A label that does not fit is ellipsized and `badge_width` reports the full width, so a caller can give the full text to UIA and a tooltip.

### Closed at `d94c7f2`

Toolkit PR #228, merged at `2a880d7`. Taken whole: the Expected leftovers chips of the list, the drop overlay's item
chip, the selected list's "hidden by a filter" chips and the sheet's notice colours (`status_colors`). The toolkit
lifts each tone's ink to 4.5:1 on its fill (`tokens::legible`), which the seam did not; on Purge's presets this moves
dark Neutral's ink only.

## TK-10: A count on each option of a selector bar

For: Programs tabs Apps / Components / Unnamed / Recent (plan step 3). State: **Closed at `26d957a`** (toolkit PR #230).

### Why

The Programs tabs carry counts ("Apps 27"). `segments::draw_selector` and `selector_rects` (`segments.rs:161`, `:80`) take `labels: &[&str]` only; a count pasted into the label is drawn in the label's weight and colour and is read by UIA as part of the name.

### What exactly

`segments::Option { label, count: Option<u64> }` with `selector_rects_with`, `draw_selector_with` and the animated form: the count after the label in the regular weight at 80 % of the label's ink, tabular figures; widths include it. `a11y::tab` (`a11y.rs:561`) callers get the count as the tab's description, not its name.

### Acceptance

1. A bar without counts draws as before.
2. Changing a count from 9 to 10 changes that option's width and the bar's, with no clipped text.
3. UIA names the tab "Apps" and gives "27" as its description.

## TK-11: Treemap

For: Programs, Footprint view (plan step 3). State: **Closed at `d94c7f2`** (toolkit PR #236).

### Why

Footprint shows the installed programs as rectangles whose area is their measured size, with the expected-leftover share of each hatched (DESIGN_1_0 "Programs and scan intake"; the approved WinUI mockup 09). Nothing in `mdshared-ui` lays out weighted rectangles.

### What exactly

A module `treemap`, model plus drawing helpers:

- `Treemap::layout(area, &[(id, weight)], Options) -> Vec<Tile>` : squarified, stable for equal input, largest first; `Options { gap, min_label: (w, h), group_below: f32 }`. Tiles smaller than `group_below` of the area are merged into one tile `Tile::Rest { count, weight }`.
- `tile_at(x, y)`, `nav(cursor, Nav)` in size order with arrows moving to the nearest tile in that direction, `selected`.
- `draw_tile(p, pal, &Tile, fill, hatch_share, label, value, state)`: the fill, the lower `hatch_share` of the tile hatched (TK-12), the label and value drawn only when they fit, hover and selection outlines, text ink chosen for 4.5:1 on the fill.
- `a11y`: a list of the tiles in size order with name, value and "expected leftovers" as description.

### Acceptance

1. The areas are proportional to the weights within one device pixel a side; the tiles cover the area with the gap and nothing overlaps.
2. Resizing the area relays out without reordering tiles of equal weight.
3. Every tile is reachable by keyboard and by UIA; `Rest` opens to its members through the caller.
4. 500 items lay out in under 1 ms on the development PC.

### Closed at `d94c7f2`

Toolkit PR #236, merged at `3640a33`. Taken: `treemap::layout` with `Options::new().layout(Layout::Balanced { flip:
1.7 }).gap(3).group_below(..).snap(1 / scale)` over the map inset by 1.5, `draw_tile` (fill, band, label and value with
`min_label_share(0.09)`, ink, high contrast) and `nav` for the arrows. The Rest tile is the toolkit's; the model
decides its members with the toolkit's own arithmetic (`purge_ui_model::programs::footprint::grouping`: `MIN_SHARE`,
or a higher share when more than `MAX_TILES` would be left), and a test lays out 300 seeded size lists to check the
two agree. Not taken: `TileLook::selected` (the toolkit's ring is in the label's ink and inside the tile; Purge keeps
the mockup's 2 DIP accent outline over the leaf box), `hover` (the mockup has no hover look), `tile_fill` (Purge
mixes with its card's fill, which depends on the look, not `pal.pane`) and `a11y::tile_list` (Purge's tiles are its
own controls, list items `Tile_k` and the `TileRest` button, whose ids, focus and Invoke routes the walk and UIA
already use). The toolkit draws no text shadow (TK-11 Final: decoration only). See "Follow-ups at `d94c7f2`".

## TK-12: Hatch fill and dashed stroke in the painter

For: Footprint tiles, the Weak band, drive bars; the drop overlay (plan steps 3 to 5). State: **Closed at `dc4e428`** (toolkit PR #224).

### Why

Three places show a part that is an estimate or weak evidence with a diagonal hatch, so that it is not carried by colour alone, and the drop overlay frames the window with a dashed line. The painter has solid fills, gradients, paths, rings and arcs (`gfx.rs:588` `rbox`, `gfx/shapes.rs:181` `fill_path`, `:187` `stroke_path`, `:320` `gradient`; `:210`, `:216`, `:349` at main) and neither a pattern fill nor a dash.

### What exactly

- `Painter::hatch(r, radius, Hatch { ink, alpha, pitch, stroke, angle })`: diagonal lines clipped to the rounded rectangle, anchored to the window's origin so neighbouring hatched areas line up and the pattern does not swim when the rectangle moves; whole device pixels for the stroke.
- `Painter::stroke_path_dashed(path, width, dash, gap, c, alpha)` and `Painter::frame_dashed(r, radius, width, dash, gap, c)` with the dashes spaced evenly around the rounded rectangle (no half dash at the join).

### Acceptance

1. Hatch and dashes are the same at 100 %, 125 % and 150 % scale apart from resolution, and do not shimmer while the window is resized.
2. Two hatched rectangles side by side show one continuous pattern.
3. Under a contrast palette the hatch is drawn in the text colour at full alpha.

### Closed at `dc4e428`

Toolkit PR #224, merged at `b741437`: `gfx::Hatch` and `Painter::hatch` (the Footprint legend's key; the tiles' band
through TK-11), `Painter::frame_dashed` (the drop overlay's frame and the inspected tile's solid outline).

## TK-13: Files dragged onto the window from Explorer

For: Programs scan intake, the whole window (plan step 3). State: **Exists at `f70174e`**: no toolkit work beyond TK-12's dashed frame.

### Why

The design lets a program, folder or shortcut be dropped anywhere on the window. The host already reports it: `Event::FileHovered`, `FileHoverCancelled` and `FileDropped` (`host.rs:288`, `:295`; `:297`, `:304` at main; from winit at `host/run.rs:998`), one event per file and with no position, which suits a whole-window target, and `dnd::FileHover` (`dnd.rs:467`; `:508` at main) keeps whether files are over the window.

### What exactly

Nothing. Purge draws the overlay (scrim, panel, dashed frame from TK-12) while `FileHover` says files are over the window, and resolves the dropped path itself. A shortcut arrives as the path of the `.lnk`; Purge reads its target without running it.

### Acceptance

In Purge: dragging a folder over any part of the window shows the overlay, leaving removes it, Escape cancels, dropping opens the target review.

## TK-14: A sheet over a dimmed page

For: Dropped target review, close-lockers choice (plan steps 3 and 4). State: **Closed at `d94c7f2`** (toolkit PR #232).

### Why

Two decisions are taken in a panel over the page that stays visible but dimmed. The toolkit has the dialog card's place and drawing (`overlay/mod.rs:176` `dialog_card`, `:241` `draw_dialog_card`; `:183`, `:248` at main) and focus scopes that give the focus back (`focus.rs:517` `push_scope`, `:558` `pop_scope`). It has no scrim: nothing in `overlay` dims what is behind a card (the palette says so of itself, `palette.rs:11`). A card footer that stays put while the body scrolls is at main only (`overlay/mod.rs:278` `draw_dialog_card_footer`).

### What exactly

- Pin move for `draw_dialog_card_footer`.
- New in `overlay`: `draw_scrim(p, pal, area, alpha)` (the page colour, 80 % by default; the animator's value for the 100 ms entrance) and `scrim_presence_bounds`, and a small `Sheet` helper tying the scrim, `dialog_card`, a focus scope, Escape and "a press on the scrim does nothing or closes" (the caller chooses), with `cancel()` for a lost press.
- `a11y::dialog` (`a11y.rs:577`) is used as it is; with TK-5's helper the nodes behind are refused.

### Acceptance

1. With a sheet open, no pointer or key event reaches the page; Tab cycles inside the sheet; Escape and the cancel button return the focus to where it was.
2. The scrim covers the area given, including a rounded content card's corner, and fades in and out on the animator.
3. A body taller than the sheet scrolls while the footer stays.

### Closed at `d94c7f2`

Toolkit PR #232, merged at `80f8e92`. Taken: `overlay::draw_scrim` over the page body (Purge's 120 ms ease-out as the
presence), and `overlay::Sheet<Id>` as the dropped-target sheet's model: `Sheet::open` opens the dialog's focus scope
on Cancel (`flyout::open_scope`) and `close` gives the keyboard back (`flyout::close_scope`), `place` each frame gives
the card (`sheet_card`), `press` / `release` / `key` route the input (a press on the scrim is ignored, TOOLKIT_ANSWERS
TK-14: only Escape and Cancel close a sheet that holds a decision; a release acts only after a press on the card;
Escape is `Close`), and `cancel` drops a lost press with the rest (`PurgeApp::let_go`). The card is `flyout::draw_card`
with Purge's own action row (no footer band, TK-14 Final). The whole-window frost stops while the sheet is open.

## TK-15: Menu rows with a leading glyph and check marks

For: The More menus on Programs and its details pane, service rows, the filter menu (plan steps 3 and 7). State: **Exists at `f70174e`**: no toolkit work. Purge wires it.

### Why

The design's menus have a glyph before each command and, in the filter menu, checked rows that keep the menu open. `menu::Item` has `icon` and `checked` (`menu.rs:34`, `:36`, `:62`, `:74`; `:39`, `:41`, `:67`, `:79` at main), radio marks (`menu.rs:84`), and `MarkedItem` has headings, danger rows, two-line rows and a lead (`menu_rows.rs:72`, `:80`, `:100`, `:128`).

### What exactly

Nothing. Purge's menus pass glyphs and use check rows; the words come from Purge.

### Acceptance

In Purge: every menu row of the mockup has its glyph; the filter menu shows the checked state and Clear all.

## TK-16: Checklist rows: a glyph, wrapping text and a figure at the right

For: Programs details (What Purge expects), Safety net (plan steps 3 and 4). State: Row parts **exist at `f43818d`, need the pin move**; open for the glyph's tone.

### Why

"What Purge expects" is a list of lines, each a tick or a warning mark, a sentence that may wrap, and a count or size at the right. `propgrid` rows gained a lead icon and a muted note at the right after the pin (`propgrid.rs:400` `set_lead_icon`, `:420` `set_note` at `f43818d`; absent at `f70174e`). What is still missing there is a colour for the lead icon by row (the tick in the success ink, the warning in the attention ink) and a row with no label column, where the value is the whole sentence.

### What exactly

- Pin move for `PropGrid::{set_lead_icon, set_note}`.
- New: `PropGrid::set_lead_tone(row, Tone)` using the inks of TK-9, and `PropGrid::plain_rows()` (no label column: lead icon, wrapping value, note), or a small `checklist` module with the same three parts if the toolkit prefers to keep `propgrid` a label and value grid.
- `a11y`: each row a list item named by the sentence, with the state word ("expected", "may stay") and the note in its description, so the meaning is not in the glyph alone.

### Acceptance

1. A sentence that wraps keeps the glyph on its first line and the note at the top right.
2. The glyph's ink is at least 3:1 on a card in every palette.
3. Narrator reads state, sentence and figure for each row.

## TK-17: Inline statistics in a page header

For: Programs header (plan step 3). State: **Exists at `f70174e`** as parts: no toolkit work.

### Why

The old Home figures sit after the Programs title as a run of glyph, figure and caption with dividers. This is a composition of `Painter::icon` (`gfx.rs:944`), text in two weights and `controls::display::draw_divider` (`controls/display.rs:191`), with one item a `link`. Dropping trailing items when space runs out is page layout.

### What exactly

Nothing. Listed so the DESIGN_1_0 item has a place; reopened only if a second application wants the same strip.

### Acceptance

In Purge: the strip never clips the title or the page actions; items drop from the end.

## TK-18: Expander inside a scrolling pane

For: Commands and registry key, View exact request (plan steps 3 and 7). State: **Exists at `f70174e`**: no toolkit work.

### Why

`expander` has the model, keys, animated body height and drawing (`expander.rs:51`, `:93`, `:127`, `:248`) and a UIA node (`a11y.rs:464`); the caller draws the body in the returned clip, so mono text that wraps and can be copied is `seltext` inside it, and `ScrollArea::reveal_focus` keeps the opened body in view.

### What exactly

Nothing.

### Acceptance

In Purge: opening the expander at the bottom of the details pane scrolls its body into view; the command can be selected and copied.

## TK-19: A rounded-square picture cell with an initial as fallback

For: Program icons in every list and header (plan steps 3 to 6). State: Open for the shape. Pictures and a round avatar exist at the pin.

### Why

Every program row shows the application's icon at 22, 28 or 40 DIP, or a coloured tile with its initial when there is none. The toolkit keeps a picture at its drawn size (`picture.rs:76`, `:184` `Picture::draw(dst, radius, alpha)`) and has `controls::display::Avatar::{Initials, Picture}` with `draw_avatar` (`controls/display.rs:212-244`), which is round and chooses its own colours. Purge's tile (`bins/purge-ui/src/ui.rs` `tile`) is a square with a radius of 23 % and one of ten colours by publisher.

### What exactly

`draw_avatar_with(p, pal, r, avatar, AvatarLook { radius: Radius::{Round, Share(f32), Px(f32)}, fill: Option<Rgb>, ink: Option<Rgb> })`; `draw_avatar` unchanged. The initial is the first grapheme, upper-cased, centred optically, semibold at 46 % of the height.

### Acceptance

1. `draw_avatar` draws as before.
2. A 24 px icon picture drawn at 22, 28 and 40 DIP at 100 % to 200 % scale is prepared once per size and not rescaled per frame.
3. The fallback initial is centred within half a device pixel for digits and capitals.

## TK-20: Stepper

For: Uninstall, the run (plan step 4). State: Open. New at both revisions.

### Why

A run is shown as six steps (Recorded, Installer data, Uninstaller running, Checked gone, Leftovers, Review), each a round mark joined to the next by a line, with done, current and pending states, a label and a sub-line (DESIGN_1_0 "An uninstall, end to end"; WinUI mockup 08). Purge draws numbered circles by hand (`bins/purge-ui/src/screens/pipeline.rs`). The toolkit has rings and arcs (`gfx/shapes.rs:199`, `:212`) and the indeterminate progress phase (`slider.rs:526`), and no stepper.

### What exactly

A module `stepper`: `Step { glyph, label, detail, state: Done | Current { indeterminate: bool } | Pending | Failed }`; `layout(area, n)` with equal columns, wrapping to two rows when a column would be narrower than its label; `draw(p, pal, anim, steps, look)`: a 32 DIP mark (done: success fill with a tick; current: accent ring, turning when indeterminate and still under reduced motion; pending: outline; failed: error ink with a cross), the joining line in the success ink up to the current step; label semibold, detail muted. Not interactive. `a11y`: a list whose items say "step 3 of 6, Uninstaller running, current".

### Acceptance

1. With reduced motion the current ring does not turn and the state is still distinguishable without colour (glyph and outline differ).
2. At the compact width (about 700 DIP of page) six steps wrap without overlapping labels.
3. UIA reads position, name and state of each step and announces a change of the current step once.

## TK-21: Stacked bar with a legend

For: Leftovers review (the scan by evidence band), History storage (plan steps 4 and 5). State: Open. New at both revisions.

### Why

The review shows the whole scan as one bar split into Safe, Likely, Weak and Protected, with a legend that gives each band's count and size. Purge has `Ui::parts_bar` for the bar (`bins/purge-ui/src/ui.rs`) and no legend; the toolkit has neither.

### What exactly

In `controls::display` or a module `partsbar`: `Part { weight, fill, hatch: bool, label, value }`; `draw_parts(p, pal, r, &parts, look)`: segments in order with a 2 DIP gap, a minimum visible width for any non-zero part, hatched parts through TK-12, rounded ends; `legend(p, area, &parts) -> Vec<Rect>` and `draw_legend`: a marker (filled dot, or an open dot for hatched parts), the label, the value in the text colour, wrapping to more lines. `a11y`: one image node named by the legend's text.

### Acceptance

1. A part of zero weight draws nothing and still appears in the legend with its value.
2. The smallest non-zero part is visible at any width above 40 DIP.
3. The legend wraps instead of clipping at the compact width.

## TK-22: Timeline strip

For: History, Timeline (plan step 5). State: Taken at `8c864dc` (PR #245), with column snapping taken at `34a3da2` (PR #272) and finalized at `53e4009` (PRs #279, #284 and #286).

### Why

History shows cleanups as markers on one horizontal line: date above, the program's icon on the line, its name and a state chip beneath; one is selected and its items fill the list below (DESIGN_1_0 "History and retention"; WinUI mockup 13). Today's strip in Purge is hand-drawn with retention rings, which the design drops. The toolkit has no such strip.

### What exactly

A module `timeline`: `Point { id, date_label, title, picture_or_initial, chip }`; `Timeline::layout(area, n)` with a minimum column of 118 DIP and horizontal scrolling through a `ScrollArea` when the points do not fit, newest at the right and revealed first; `hit`, `press` / `release` / `cancel`, `key` (Left, Right, Home, End, Page Up and Down for a view's worth), `selected`; Earlier and Later buttons that page and disable at the ends; `draw`: the line through the markers' centres, ending at the first and last marker, the selected column with the `on` fill and an accent ring round its marker. A pointer drag over the strip scrolls it and never changes the selection until release on a point. `a11y`: a list box with one option per point ("1 December, Zoom Workplace, available").

### Acceptance

1. Left and Right move the selection one point and keep it in view; the selection survives a resize and a switch to the list view (by id).
2. Six points at 1080 DIP of window width fit without scrolling; twenty scroll, with the line continuous.
3. A lost press ends a drag; a drag that began on one point and ended on another selects nothing.

## TK-23: A search field with grouped results and actions per result

For: The title-bar search (plan step 6); the command palette merges into it. State: Open. New at both revisions; `palette` and `combo` are the nearest parts.

### Why

The title-bar field becomes a real search: typing in it drops a list beneath it, grouped (Programs, Leftovers, History, Pages and settings, Commands), each row with an icon, two lines and one or more actions, and a footer with the keys (DESIGN_1_0 "Search"). The toolkit's `palette` (`palette.rs:186`) is close in content (entries with `hint`, `icon` and `group` at `palette.rs:112`, `:116`, `:120`; ranking; an edit menu) and different in kind: it is a modal card in the middle of the window (`palette.rs:11`), its rows have one action, one line and no footer, and it has no UIA nodes (TK-5). `combo::ComboBox` (`combo.rs:97`) joins a field to a drop-down, with plain one-line suggestions through `Menu`. Both are the same at `f70174e` and `f43818d`.

### What exactly

A module `search` (or an anchored mode of `palette`), additive:

- A `FieldInput` the application places anywhere (here the title row), wired whole as the repository rules ask, and an anchored, non-modal results popup placed like `Menu::around` under the field, as wide as the caller says (up to 780 DIP), never over the field, with the popup's shadow and `popup` routing: events go to it first, a press outside closes it and is not passed on.
- `Result { id, group, lead: Glyph | Picture | Initial, title, detail, mono_title: bool, actions: Vec<Action { id, label, glyph }>, disabled: Option<reason> }`; group labels as headings; the match in the title in semibold; rows 40 DIP.
- Keys while the field keeps the keyboard: Up and Down through all rows across groups, wrapping; Enter runs the current row's first action; Tab or Right at the end of the text moves into the row's other actions, Shift+Tab or Left returns; Escape closes and clears, and a second Escape gives the focus back. `Outcome::{Run(result, action), Query(text), Closed}`.
- A current row shows all its actions and the Enter hint on the first; other rows show the first action only, the rest on hover.
- An empty-query state from the caller (recent searches, suggestions) and a no-results state with caller's words and up to two buttons.
- A fixed footer line the caller fills (keys at the left, a sentence at the right).
- `a11y`: the field as a combo box with expanded state, the list as a list box with group labels, the current row as active descendant (TK-5), each action a named button.
- In a client-drawn title row the field's rectangle is excluded from the window-drag area and the caption double-click, by a rectangle the host is told (today Purge decides drags by `y < title_h` in `bins/purge-ui/src/app.rs`).

### Acceptance

1. Typing never loses a character while results change; the caret, selection, IME preedit and the edit menu work as in any `FieldInput`.
2. Enter on a result with three actions runs the first; Tab reaches the second and third and Enter there runs them; Escape from an action returns to the field.
3. With 200 results the list scrolls with the keyboard and the wheel, the footer stays, and only visible rows are laid out.
4. A press on the window's title row beside the field still drags the window; a press in the field does not.
5. Narrator reads group, title, detail and the number of actions of the current row as it changes.

### Closed at `1992c25`

The toolkit's `search` module (TK-23, notes in its `docs/features/purge-tk23-title-row-search.md`) and its looks
(TK-23b, `purge-tk23b-search-looks.md`), in Purge's pin since de882a5f. How Purge uses it (`bins/purge-ui/src/search_bar.rs`
for the results and the drawing, `app/search.rs` for the events and what a result does):

- One `Search` for the run: `FramedField::new().with_icon(SEARCH).with_placeholder(..).with_round_ends()
  .with_trailing_room(64)`, `with_caps_headings()`, `with_width(1000)` (TK-23c), the groups Programs, Leftovers · open
  review, History, Pages and settings, Commands, Recent searches and Suggested, and a `Footer::shaded()` of "↑ ↓ move,
  Enter run, Tab other actions, Esc close" and "Every action still asks you to confirm" with the shield. Its
  `FieldInput` has Purge's edit words and its own timer. The field is a window control (`CommandField`, a Tab stop), so
  a press on it never drags the window; the keycaps in the trailing room are Purge's `kbd`.
- Every window event goes to `Search::input_event` first, while nothing modal is open; Ctrl+K and Ctrl+F before it,
  on every page. `Focus` opens it, `Edited` and `Opened` rank again (`set_results` only when the results changed),
  `Run` and `Button` do what the row's control on its page does (the same confirmation, review or prompt), `Closed`
  keeps the keyboard in the field and `Leave` gives it back to where it was. `Outside` closes and clears; the press
  then goes on only to a control with an action under it (a button, link, tab, check box, switch, drop-down), and is
  used up elsewhere (no window drag, no double-click maximise), as the module's example says.
- Results are ranked by Purge: case-insensitive substring of a program's name or publisher, a review item's path or
  reason, a cleanup's name, a page's or setting's title or section, a command's title or detail; at most four a group;
  the match marked in semibold. Results that cannot run now are `disabled` with the reason (TK-23d).
- `let_go` cancels the search and its input with every other held press; a dialog, the drop overlay or a window too
  narrow for the field closes it (`title_search_settle`).
- The tree: the field is `a11y::search_field` (an editable combo box with its expanded state, controlling the list,
  the current result its active descendant) and the list `a11y::search_list` ("Search results", author
  `CommandSearch`), described by detail, reason and the number of actions; Click on an option or an action runs it.
  The field's edit menu is in the tree like the other fields' (`TitleSearchEditMenu`).
- The command palette and its seam are gone; every entry it had is a result here (the walk's
  `search-reaches-every-palette-command`).

Not taken: `draw_search` and `draw_search_presence` (they draw the field without Purge's blinking caret look and
keycaps; see "Follow-ups at `1992c25`"), and `rank` (fuzzy subsequences matched too much: "git" found "Review eligible
items").

## TK-25: A fixed Information fill (an opt-out of the accent's tint)

For: Information chips, Info bars and notices on every page (DESIGN_1_0 "Tokens", Information). State: **Closed at `16a1a69`** (toolkit PR #240).

### Why

Mockup rev 4 and DESIGN_1_0 give Information a fixed fill with the accent's ink: `--infobg` #EEF5FC light and #1B2A33
dark, the edge `--infoline` #B3A9F2 / #62608F (the fill mixed 0.45 toward Violet's accent). Up to `f70174e`
`infobar::severity_colors_in` gave exactly that. The toolkit's InfoBar F (`f9b2c5d`, for another application's report)
moves the fill 0.10 light and 0.12 dark of the way the accent is from the toolkit's own accent
(`infobar.rs` `info_fill` at `56dbab1`; the toolkit's accents are #005FB8 light, #60CDFF dark), and the edge with it.
With Purge's default Violet that is #F9F3FF light and #262533 dark, edges #B9A8F4 and #685D8F, so every Information
chip and Info bar of Purge's leaves the mockup, in every preset but Blue in Dark (Purge's Blue in Light is #0F6CBD). Purge draws its chips from `severity_colors_in` and could keep the old values there, but the bars are drawn by
`draw_infobar_with`, which takes no colours: the chips and bars would then disagree, which the mockup never does.

### What exactly

Additive, either of:

- a field of `infobar::Look` (and an argument of a `severity_colors_*` variant) choosing the Info fill: the accent's
  tint (today's default) or the fixed blue tint (`f70174e`'s), or
- `draw_infobar_with` taking the `SeverityColors` the caller computed.

### Acceptance

1. With the opt-in, Info's fill is #EEF5FC light and #1B2A33 dark whatever the accent, and its edge is
   `mix(fill, accent, 0.45)` (Violet: #B3A9F2 / #62608F), for a bar and for `severity_colors_in`.
2. Without it nothing changes from `56dbab1`.
3. Contrast themes unchanged (the page as fill, the ink as edge).

### Closed at `16a1a69`

Toolkit PR #240, merged at `16a1a69` and in Purge's pin from `26d957a`. Taken: the builder `InfoBar::info_fill(InfoFill::Fixed)`
on every bar Purge builds (a builder, not a field of `Look`: the toolkit's notes give why), and
`severity_colors_with(severity, pal, hc, InfoFill::Fixed)` for Purge's own Information chips and the scan intake's
notice. At `53e4009`, History's Available and Quarantine's Restorable adopt the toolkit badge's fixed-fill opt-in.

## TK-26: Wipe a secret field's released text

The Assistant service editor enables `TextField::set_secret(true)` before entering a key.
Since `729ff3d` (#294) the toolkit wipes released secret bytes on replace, delete, clear
and drop. Purge clears the field when the editor closes or leaves Settings. Credential Manager
is the only persistent store for the key.

## TK-27: Layout a long line in `LongText` without inserting breaks

Exact request JSON can be one line up to the request size cap. Since `729ff3d` (#295), Purge gives
the original text to `SelectableText::with_windowed_wrap` and `LongText`. The Clipboard action and
accessible body retain the original bytes. At `c75980851` (#301), the preview uses
`SmoothScroll::shift_by` for LongText's layout correction, so a wheel glide continues through
remeasurement. A scrollbar thumb drag or keyboard jump still takes effect immediately.

## TK-28: Separate the text area's bounds from its visible hit region

At `c75980851` (#297), the Programs and Leftovers composers and the item question use
`textarea::TextArea` with `Area::with_hit_clip`. The editor keeps its full layout and
limits fresh pointer hits to the visible portion of the pane. The toolkit handles held
selection, edge scrolling, and the edit menu. Enter reviews the request and Shift+Enter
inserts a line break.

## TK-29: Add group headings to the hosted searchable combo

At `c75980851` (#298), the editable model dropdown uses **Discovered models** for HTTP
catalogues and **Suggested models** for CLI catalogues. The headings stay visible while
scrolling their options. Keyboard movement skips the headings and users can type a model ID.

The choose-only provider picker keeps its existing group headings and controls. Grouped
accessibility is still open because the toolkit exposes combo suggestions in a flat list.

## TK-30: Return the hosted combo's drawn caret rectangle

Purge reports the IME caret for every editable field so the candidate window sits at the
text. `TextField::draw_highlighted` returns the caret, but the hosted searchable combo's
draw does not, so the Assistant model field measures it with a second clipped draw each
frame (`bins/purge-ui/src/screens/assist/services.rs`, marked as a workaround; PR #24).
Wanted: the combo's normal draw returns the caret rectangle in logical client coordinates,
like `draw_highlighted`, so Purge can drop the second draw.

## TK-31: A coalesced work wake that lets input and paint run between slices

Purge's link pump (`bins/purge-ui/src/link.rs`, PR #28) now handles a bounded slice of client events per call and asks for a continuation when work remains. Each wake goes through the host proxy as a posted message to winit's helper window (`host.rs` proxy send, winit `PostMessageW(USER_EVENT_MSG_ID)`), and winit's `PeekMessageW(PM_REMOVE)` loop returns posted messages ahead of hardware input and `WM_PAINT`; the host presents on `RedrawRequested` after `about_to_wait`. A sustained burst of wakes therefore still delays keyboard, pointer and the first updated frame until it drains (gpt-6.2-astra review of PR #28, 2026-12-11).

Wanted: an opt-in coalesced work notification. The first producer wakes a sleeping host; while work remains the notification stays pending across slices (producers and continuations don't post more); after each slice the host lets winit dispatch pending input and presents a dirty frame, then resumes from a host-scheduled turn (a timer path when no frame is due or the window is hidden). Clearing and rechecking the pending state must be atomic with respect to producers. Immediately reposting one outstanding message after each slice is not enough: it still outranks input and paint.
