# Toolkit suggestions, 2026-12

New pieces merged in markdown-shared-rs (main 79e7fb9): `propgrid` (#135), `controls::number::NumberField` (#136), `datepicker` (#137), the `taskbar` count badge and `mdshared_ui::Image` (#134). `combo` (#139) is not merged yet and is left out. Read `docs/features/*.md` and the CATALOGUE row in the toolkit before adopting. Each item below needs a toolkit pin at or after 79e7fb9.

| Where | Piece | What it replaces or fills | Effort |
|---|---|---|---|
| `bins/purge-ui/src/app.rs:2827-2830` (`strength_slider`) | `NumberField` | The glass strength (0-100, step `glass::STEP`) is a slider only; a NumberField beside it gives typed and stepped values with the same range. | S |

## 2026-12-01 (second survey)

Pieces read from `docs/features/*.md` and the CATALOGUE at toolkit main f70174e of 2026-12-01. The earlier survey above (#135, #136, #137) is not repeated. Purge does not use `termview`, so #162 does not apply. `Cargo.toml` and `Cargo.lock` pin `mdshared-ui`, `mdshared-app` and `mdshared-text` to aff4312 (2026-11-28), which is older than every piece below, so each item needs a bump to at least the merge commit of its PR (#155: d8c4e6d; #145: de5d1b7; #154: 02d07bb), or to main f70174e. The toolkit kept these changes opt-in, so a bump should be source compatible; nothing was built to verify that.

| Where | Piece | What it replaces or fills | Effort |
|---|---|---|---|
| `bins/purge-ui/src/screens/programs.rs:499-502` (`program_row`, the selection box in column 0) | #155 `table::check_column`, `check_box`, `draw_check` | The tick box is placed by hand at `t.x + 12.0` with `draw_tick`; the toolkit's check column gives a centred box on whole pixels and a whole-cell hit target. The row fill stays `pane::draw_row_fill` (line 496, rounded), since the table's own `Selection::Marked` fill is square and flush. | S |
| `bins/purge-ui/src/screens/settings.rs:40-188` (`Row`, `Control`, `sections`, `ROW_H`) | #145 `settings::Form::inline`, group descriptions | The page lays out its cards and rows by hand (66 px rows, a title, a detail line and a control at the right). `Form::inline` draws the same shape: grouped cards, label with help, switch, dropdown, slider and button rows, with scrolling and keys. The rows with no Form kind (`Control::Facts`, `Covers`, `Strength`, the records card) and the page's accessibility registration through `ui.reg` would need checking first. | L |
| `bins/purge-ui/src/screens/settings.rs:105-118` (`Control::Dropdown(DD_DESIGN)` and `DD_THEME`) | #154 segmented row (`Style::on_pill`, `neutral_segments`) | "Look" has two choices and "Theme" has three (light, dark, follow Windows); each is a drop-down that hides the choices behind a click. A segmented row shows them all in the row. Only worth doing together with the Form item above, or alone as a small change if the segmented control is drawn directly. | S |
