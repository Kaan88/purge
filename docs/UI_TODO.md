# UI to-dos

The user's UI findings, kept as to-dos (user, 2026-12-03: "don't start ui workers … these are todos").
Nothing here is being worked on until the user says so. Newest first.

## From 0.2.2 (2026-12-03)

1. **Enable the group "tick all" box in Leftovers.** User: "enable all checkbox". In groups with no
   Safe items, such as "Privacy traces · 8", the box in the group header is greyed out and can't be
   clicked. Today a group box ticks Safe items only (design 9.4, `group_can_tick` in
   `crates/purge-ui-model/src/leftovers/mod.rs`, tooltip `GROUP_TICK_TIP`). Wanted: the box ticks
   every selectable row of the group, and a second click unticks them. It should still never tick
   Other-users, report-only, Tidy-up or kept rows (Package 16 test). This reverses 9.4, so record a
   DECISIONS row when it's done.

## From 0.2.1 (2026-12-03)

1. **The "leftovers done" result looks lost in a corner.** The result card ("Moved 16 items to
   quarantine", Put back all / Open quarantine / Done) sits small at the top left of an empty page. Design
   it to fit the page.
2. **The assistant pane needs a redesign.** The cards and the dialog that shows the assistant's opinions
   and suggestions.
3. **Assistant settings are hard to use.**
   - "Save service" and "Use this service" are two steps for one intent; make it one.
   - Fetch the provider's model list and offer it to pick from, instead of typing a model name.
   - The provider choice is a mess: "Claude command line" shows up four times and "Ollama" twice, the
     buttons have mixed widths, a second full list of every provider follows the first, and a text field
     repeats the provider's name. Needs one clear picker (saved services, then add a new one).
4. **Scrollbars can't be driven with the mouse** anywhere but the Programs list (assistant cards, the
   Leftovers list, Settings, the uninstall confirmation, likely History and Quarantine). Wanted: drag the
   thumb, click the track to page, release on Alt+Tab, no click-through to the row below. Started and
   stopped: uncommitted work in `E:\purge-ui-wt\fix-scrollbar-drag` (a shared `scrollbar.rs`); ask the
   toolkit for a thumb-drag model (`docs/TOOLKIT_REQUESTS.md`).
5. **The uninstall confirmation's "Still running" line reads like a requirement.** It says "Close it
   yourself …" but Uninstall is not blocked, and the vendor's uninstaller usually closes its own programs
   and services (MSI Center's case). Started and stopped: uncommitted work in
   `E:\purge-ui-wt\fix-running-wording`.
