# UI to-dos

The user's UI findings, kept as to-dos (user, 2026-12-03: "don't start ui workers … these are todos").
Nothing here is being worked on until the user says so. Newest first.

## From 0.2.1 (2026-12-03)

1. **Uninstalled programs stay in the Programs list.** After uninstalling, the program is still listed
   (screenshot: MSI Afterburner 4.6.6 under Apps). Find out whether the list is not refreshed after a run,
   or the entry really is still in the registry (vendor uninstaller left it), and say which in the UI.
2. **The "leftovers done" result looks lost in a corner.** The result card ("Moved 16 items to
   quarantine", Put back all / Open quarantine / Done) sits small at the top left of an empty page. Design
   it to fit the page.
3. **The assistant pane needs a redesign.** The cards and the dialog that shows the assistant's opinions
   and suggestions.
4. **Assistant settings are hard to use.**
   - "Save service" and "Use this service" are two steps for one intent; make it one.
   - Fetch the provider's model list and offer it to pick from, instead of typing a model name.
   - The provider choice is a mess: "Claude command line" shows up four times and "Ollama" twice, the
     buttons have mixed widths, a second full list of every provider follows the first, and a text field
     repeats the provider's name. Needs one clear picker (saved services, then add a new one).
5. **Scrollbars can't be driven with the mouse** anywhere but the Programs list (assistant cards, the
   Leftovers list, Settings, the uninstall confirmation, likely History and Quarantine). Wanted: drag the
   thumb, click the track to page, release on Alt+Tab, no click-through to the row below. Started and
   stopped: uncommitted work in `E:\purge-ui-wt\fix-scrollbar-drag` (a shared `scrollbar.rs`); ask the
   toolkit for a thumb-drag model (`docs/TOOLKIT_REQUESTS.md`).
6. **The uninstall confirmation's "Still running" line reads like a requirement.** It says "Close it
   yourself …" but Uninstall is not blocked, and the vendor's uninstaller usually closes its own programs
   and services (MSI Center's case). Started and stopped: uncommitted work in
   `E:\purge-ui-wt\fix-running-wording`.
