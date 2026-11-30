# Toolkit suggestions, 2026-12

New pieces merged in markdown-shared-rs (main 79e7fb9): `propgrid` (#135), `controls::number::NumberField` (#136), `datepicker` (#137), the `taskbar` count badge and `mdshared_ui::Image` (#134). `combo` (#139) is not merged yet and is left out. Read `docs/features/*.md` and the CATALOGUE row in the toolkit before adopting. Each item below needs a toolkit pin at or after 79e7fb9.

| Where | Piece | What it replaces or fills | Effort |
|---|---|---|---|
| `bins/purge-ui/src/app.rs:2827-2830` (`strength_slider`) | `NumberField` | The glass strength (0-100, step `glass::STEP`) is a slider only; a NumberField beside it gives typed and stepped values with the same range. | S |
