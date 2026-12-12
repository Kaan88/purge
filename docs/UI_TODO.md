# UI to-dos

The user's UI findings, kept as to-dos (user, 2026-12-03: "don't start ui workers … these are todos").
Nothing here is being worked on until the user says so. Newest first.

## Purge 1.0 toolkit move (2026-12-05)

- Update the Purge sibling revision in the toolkit catalogue after `ui/toolkit-move-1.0` lands.
- Review the toolkit's cut tooltip placement on a single search result. The bubble can cover
  part of the shortcut footer while the tip is shown.

## Tick reasons review (2026-12-05)

- F2. An advertised-only remnant may still have AppID or TypeLib entries from an earlier install.
  The advertised-only exemption releases those entries from the MSI ownership hold.
- F6. MuiCache values still get the MSI ownership hold when the unreadable product is not
  advertised-only.

## User findings 2026-12-04

The owner tried a preview build (`--sample`) and reported three things; branch `ui/user-fixes-1`
fixed what it could and leaves the rest here as acceptance items for the plan steps that rebuild
those pages. Shots: hidden-desktop walks at 1360 × 860 (with off-screen redraws at 125 % and
150 %, `--shot-as`) and at 1080 × 700 (`--size`).

**Fixed on `ui/user-fixes-1`.**

- "Uninstall steps slides the page in after every step": the stage push is gone and the page
  entrance plays only when the place or page changes (`screens::enters`, DECISIONS 2026-12-04).
- Settings in four sections with a working index (user decision, DECISIONS 2026-12-04): the index
  follows the scroll, the last section is current at the end, and a clicked row stays current.
- The review's "AI" / "Suggested" badge was drawn over the item's size: the size moves up to the
  title's line when the badge shows.
- The review footer's detail ("2.2 MB, 2 file items, 1 registry item, 1 task") was cut at a fixed
  220 DIP: it is 12 DIP as the mockup's `small` and takes the room the delete box, the security
  prompt's hint and the button leave it; the hint keeps its place while the detail keeps 140 DIP
  (see item 1).
- The status strip's text started 12 DIP right of the page title at the compact width: it uses
  the page margin.
- History's timeline cut its labels ("Files 13 d · registry 1…", "Zoom Workpl…") at 150 DIP
  tiles and cut the first tile shown through its text: a cleanup's tile now grows to fit its two
  labels (up to 280 DIP) and the strip starts at a tile's edge.

**Acceptance for step 4 (Uninstall).**

1. The review footer wraps to a second row as the mockup's `.footer` (flex-wrap). Today, with
   files, registry items and a task ticked, the detail is cut short so the "You'll confirm in the
   Purge security prompt" hint (or the two-prompt warning) keeps its place, and below 140 DIP for
   the detail the hint gives way; nothing of the footer should have to give way.
2. The evidence pane breaks "Mozilla Firefox (x64 en-US)" at its hyphen ("en-" / "US).") in
   **Shared**: no break inside a program's name.
3. "Its uninstaller ran at administrator." reads wrong ("as administrator"), and says "ran" while
   the run still waits for the security prompt ("Nothing has run yet"). The VM rig reads these
   lines (`vm/truth`): change the words and the rig's expectations together.

**Done in step 4 (`ui/uninstall-1.0`).** Items 1 to 3: the review footer wraps line by line and
nothing in it gives way (`screens::leftovers::footer_lines`, the walk's `u4-review-arrives` and
`u4-footer-two-prompts` at both sizes); **Shared** never breaks inside a program's name; the route
line says "as administrator" and "will run" until the uninstaller has run (the rig reads neither
line). Also from the lists below: 0.2.2 #1 (a box in every group, DECISIONS step 4), 0.2.1 #1 (the
receipt is the mockup's centred card) and #5 (a running program is an observation). Left open by
step 4: the run log's scrollbar takes the wheel but not the pointer yet (a `feed` has no
`bars::Pointers` slot; TOOLKIT_REQUESTS "Follow-ups at `26d957a`").

**Acceptance for step 5 (History, on TK-22).**

4. Every timeline label reads whole at 1360 × 860, 1080 × 700, 125 % and 150 %; a name too long
   for the widest tile is elided with its whole text on hover and in UI Automation.
5. The strip scrolls (wheel, drag, keys) and shows that older cleanups lie past its edge; today it
   only shifts to keep the selected one in view, so older cleanups are out of reach there (the
   interim starts it at a tile's edge and widens the cleanups shown to end flush right).
6. "Files 13 d · registry 147 d": spell the days out where there is room.

**Done in step 5 (`ui/history-1.0`).** Items 4 to 6, by construction: the strip is the toolkit's TK-22 timeline
(a column is at least 118 DIP and the overflowing strip is sized to whole columns; a long program name is
elided in its column, with the whole name as the point's accessible name, `spoken`, and as a tip under
the pointer), so the 150 DIP tiles with "Files 13 d · registry 147 d" are gone: the days are the pane's facts,
"Files until" and "Backups until", in whole dates, and the list says "Eligible for deletion on 7 Dec" (never a
deadline for putting back). The strip scrolls by the wheel, by a drag (which pans and never selects), by Earlier and
Later (disabled when their end is in view) and by Left, Right, Home, End, Page Up and Page Down (which also choose a
point). Walk steps `history-labels`, `history-long-title-tip`, `history-drag-pans`, `history-earlier-later`,
`history-wheel`, `history-keys` and `history-tree` at 1360 x 860 and 1080 x 700. The whole-label
requirement holds at rest after initial layout, Earlier and Later paging, and keyboard reveals.
The current `53e4009` toolkit pin also settles the strip to a column edge after wheel and drag gestures.

Open items for History

- Export log… is deferred from step 8. See the batch outcome below.
- Delete now… for one item is available through “Quarantined items…” in the storage card.

**Step 8 · Review, History and recovery**

| Item | Outcome | Commit |
|---|---|---|
| #5 and History registry-only retention | Resolved. `history.index` carries the classes still held alongside their existing expiry dates. The list, timeline, History notice and Vault use the applicable dates. Older entries without a known class show that retention detail is unavailable. A class stays visible for retry after a partial delete. | `3e1351c2`, `beee828a`, `b75c747d` |
| #7 | Resolved. History and Vault use count-aware item and day summaries. A model test covers 0, 1 and 2 and the backup-only case. | `3e1351c2`, `b75c747d` |
| #16 and K1 | Resolved. History and Quarantine reveal the delete choice on open. The buttons and warnings wrap using measured heights. The compact walk checks both sidebar states on both pages. | `3e1351c2`, `beee828a` |
| #27 | Resolved. Both delete choices and the Leftovers delete-after option use one checkbox target and focus outline covering the visible label. The walk clicks the warning text in both choices. | `3e1351c2`, `b75c747d` |
| K2 | Resolved. The broker returns the fingerprint's program ID for a session scan. The model keeps it through paging and a rescan. | `3e1351c2` |
| #18 | Resolved. The original location appears first on its own labelled line in both consent renderers. The full quarantine location, type, size and irreversible warning follow. | `3aae47b6`, `1532a01f` |
| 0.2.2 #2 | Superseded (`DECISIONS.md` 2026-12-12). Originally resolved in production with the broker's `NewScanner` mark covering trace-only candidates and excluding marked rows from group ticks before explanation loaded; the sample still emits `NewScanner` and review-start preselection still excludes them, while explicit group tick-all now includes them per user request. | `c73a5551`, `c3c41ca4`, `3e1351c2` |
| History export log | Skipped. The medium engine can read the index. Session journals use an administrator-only ACL and contain the events this export needs. Export requires a broker read surface for recorded events, a scope preview and a user-selected JSONL destination. | Deferred |

**Step 8 · Fable follow-up**

| Finding | Resolution | Commit |
|---|---|---|
| M1 · Consent line boundaries | The action and quarantine location are separate display fields in one required-review item. The renderers lay out the break, and the field validation rejects stray control characters. The file-delete fallback uses smaller pages. A hidden native probe measured 39 pages, up to 600×662 device pixels. | `69157f3c` |
| M2 · Partial delete after an unrelated put-back | The index refresh preserves the held class and charge while the checked store still contains the residue of an earlier delete. The regression runs an early delete interrupted by a locked child, then refreshes after a different op is undone. | `2931fcd2` |
| M3 · Legacy index dates | **Refresh retention and recovery** uses the broker’s existing recovery check. It backfills missing classes in one index write under the writer lock from the journals it already reads. The medium History read stays unelevated. Until refresh, an unknown class supplies no expiry date or past-retention count. | `2931fcd2` |
| Delete choice and focus | The choice is revealed after the sidebar reaches its settled width. The whole card fits inside the compact viewport. Buttons retain their natural widths and can use separate rows. The walk checks the full card bounds and samples the painted checkbox outline. The status strip reports the amount held for recovery. | `8c687a6d` |

**Step 8 · Shared input, search and shell**

| Item | Outcome |
|---|---|
| #9 · Page entrance | The incoming page is the only content layer once the 120 ms slide starts. The rapid-navigation walk covers replacing an entrance in progress. |
| #19 · Clipped targets | The pointer and automation bounds are clipped to each containing viewport. Settings, the review list and evidence, History and Quarantine keep the underlying geometry for keyboard reveal. |
| #20 · Keyboard reach | Leftovers and History use the full logical row order. Quarantine registers every cleanup and item action. Settings keeps the ordinary settings and keep-rule actions in Tab order. Focus and UIA ScrollIntoView reveal the target through its viewports. The run log already supports keyboard paging. |
| #21 · Popup automation | Search uses the toolkit result tree. Dropdown and edit-menu options use their toolkit popup nodes and action routes. Programs menu coverage came from step 3. |
| #22 · Confirmation keys | The long command can be read with arrows, Page Up and Page Down, Home and End. The footer remains in place. |
| #25 · Stale automation | Modal controls and their active popups take requests. Background Select, Toggle, Focus, SetValue, ScrollIntoView and Expand/Collapse are refused. |
| #26 · Persistence notices | Keep-rule failures remain in the evidence pane or Settings card and use a live region. Failed saves describe the effect for the current run and the missing persistence. |
| #27 · Checkbox labels | Already covered by batch 2. The visible label and check mark share a target and outline in the review and both delete choices. |
| #28 · First elevation | Focus starts at Not now and held Enter cannot continue the explanation. |
| #31 · Telemetry | Already fixed in the shared Privacy card. The Assistant's request wording has its own audit. |
| #32 · Sample recovery | History and Quarantine explain the sample limit in the status strip. Quarantine also repeats it beside the recovery actions. |
| #34 · Consent copy | The prompt attributes selection to Purge or the user and shows its separate required-review entries. |
| #36 · Unknown sizes | Selected file sizes report the number unmeasured and distinguish a known lower bound from an unknown total. |
| #37 · Local time | Cleanup dates and deadlines take the Windows offset at each instant. A model test spans the daylight-saving change and a local date boundary. |
| #39 · Disabled reasons | Quarantine gives the reason in visible text and in the Review button's accessible description. Programs' disappeared-row check remains a separate follow-up. |
| #40 · Quarantined items | The chooser shows the filename first and wraps it and its parent location. The individual confirmation leads with the original location. |
| K3 · Busy search | The walk checks the disabled program row, its reason and the rejected Enter in high contrast. Per-action availability remains TK-23d. |
| K4 · Folder picker | The walk sends cancellation and a selected folder through the same result handler as the native picker. Selection opens the scan-target review. |
| K5 · Force remove toast | Entering the dialog clears the previous toast. The search walk triggers the earlier no-uninstaller toast before entering Force remove. |
| Fable · Long native consent entry | The hostile sample fills both sanitized path fields with wide glyphs and escaped controls. A native probe showed one 572 × 452 px page on the hidden desktop. The preview harness can open the same fixture with `--native delete-now-long-entry`. |
| Fable · Consent decline | The broker records the observed decline reason in the Windows Application log, including an invalid display field, a renderer error or a lost parent/client. |
| Fable · Legacy retention | Refresh backfills the observed held classes when an unfinished journal has outcomes for its intents. A move with an unresolved intent waits for recovery. |
| Fable · Compact Quarantine | Quarantine uses a 330 DIP detail pane below a 1,200 DIP client width, capped to 49% of the available content width. |

The branch already had the whole-scan bands separate from the selection (#2), in-place uninstall
stages (#8), the wrapping delete checkbox (#11), the independent evidence pane and separate legend
(#12 and #15), the locked-file Back to review action (#23), sidebar tips on focus (#29), one copy of
the quiet command (#33), an idle Uninstall card (#35), and the attention preview's “Showing … of …”
count (#38). History retention, count wording, compact delete choices, original paths and session scan
identity (#5, #7, #16, #18, K1 and K2) came from the earlier recovery batch. Programs' selection,
filters, counts, columns, detail scrolling, automation and removed-row expansion remain covered by step 3.

Remaining work includes #10 modal exit motion, #39 on the Programs disappeared row, and the genuine
Windows 125% and 150% DPI checks. Toolkit items stay in [Toolkit requests](TOOLKIT_REQUESTS.md):
the run log's pointer scrollbar, TK-23d and TK-23i, the disabled InfoBar focus ring, and any remaining
TK-11 tile drawing issues. The fixed Information badge fill and timeline settling are already at
the current pin. History export stays deferred under batch 2.

The native Windows UI Automation probe at 1080 × 700 exposed Settings `ScrollItem` and
`ExpandCollapse`. The offscreen notices link had empty bounds and Windows reported `IsOffscreen`
as false. `ScrollIntoView` gave it visible bounds, and expanding the uninstall default exposed its
option and allowed the same client to collapse the popup. The folder picker walk exercises the
result handler with a sample choice. The native chooser itself is a separate Windows check.

The final hidden desktop walk passed all 534 steps twice at 1360 × 860 and twice at 1080 × 700,
including the keyboard and high-contrast checks.

**Acceptance for step 7 (Assistant).**

Group results under one card per request with task, destination/model, time and delivery
stages. The review now labels each result with its originating provider and model. Request
history persists delivery outcomes per attempt. Existing history can lack that outcome.

7. The pane's checked places (`C:\Program Files\7Zip`, `HKLM\SOFTWARE\Classes\7Zip.Document`)
   are centred under left-aligned text; align them with the rest.
8. The outbox lists entries as centred full-width buttons with UTC timestamps
   ("2026-12-04T08:12:53Z"); the spec asks for the local time, destination/model and byte count.

**Step 8 · Assistant**

| Item | At `86862180` | Batch outcome |
|---|---|---|
| A1, A2, A3 | Resolved | One validated Save and use, draft-bound model discovery, and explicit approval of the exact current request. |
| A4 | Partial | The inspector shows connection and configuration help, the last approved scan revision and its local time, and incoming results by request. |
| A5, A6 | Partial | Result actions participate in Tab order and scroll into view. The request stack pages from the keyboard. Evidence links select the exact row and return focus to the originating link. |
| A7, A12, A13 | Open | Each request keeps its task, question, service, model, time, stage, and outcomes together. Failures and stops keep their own status and retry route. |
| A8 | Partial | Settings and Programs route to an open review or explain when a scan is needed. The empty Leftovers page copy is an integration follow-up for the review page. |
| A9 | Partial | Existing provider, address and model validation. Failed native Ollama discovery adds start and refresh guidance. |
| A10, A11 | Resolved | Credential changes require a validated commit. The item composer checks scan membership and offers a separate scan-wide question for omitted items. |
| A14 | Partial | The composer reports remaining capacity. The result gives a wrapped excerpt, the full accepted answer, an upstream limit notice when applicable, and Copy answer. |
| A15, #6, step 7 #8 | Partial | History already showed local time, destination/model, bytes, and the saved outcome. Each recorded result links to its exact attempt. History distinguishes local refusal, possible delivery, sent failures, and answers. |
| A16, A17 | Resolved | The sample matches the scan program and production opinion behavior. Privacy states the telemetry policy and per-request approval. |
| Step 7 #7 | Open | Checked places and evidence links align with the request text. |
| Programs ask panel | Open | The panel explains the scan prerequisite. The scan review names the program and explains that removal requires ticking items and confirming cleanup. |

**Programs branch (`ui/programs-1.0`, recorded only).**

9. Treemap: hatched tiles show a hard light edge along their top.
10. Treemap: a partly hatched tile's hatch strip has square corners against the rounded tile.
11. The Footprint caption under the treemap is cut off at the bottom of the pane.

## UI audit (2026-12-03)

The release build passed all 284 checks in the standard sample walk. The compact layout exposed problems the default-size walk misses.\
Programs can queue a hidden app while its details button reads as a single-app action. Leftovers can hide the choice between keeping and deleting files.\
Several review screens lose the evidence, selection counts or controls a person needs to make a decision.\
Keyboard navigation stops at viewport boundaries. Windows UI Automation found zero descendants in the open command palette.\
The ten P1 findings below affect an uninstall, cleanup, recovery, privacy decision or an entire input method.

### Top 10 before 1.0

| Rank | P1 finding | Detail |
| --- | --- | --- |
| 1 | Show the complete uninstall selection, including programs hidden by a filter. | 1 |
| 2 | Keep the delete-after-quarantine option visible and reversible at compact widths. | 11 |
| 3 | Distinguish weak matches from likely matches and selected items from the whole scan. | 2 |
| 4 | Keep the path, evidence and consequences readable before a move. | 12 |
| 5 | Let the user return from the locked-file choice without starting a broker request. | 23 |
| 6 | Clip pointer targets to the same viewport as the controls they operate. | 19 |
| 7 | Let the keyboard reach offscreen settings, candidates and recovery rows. | 20 |
| 8 | Expose command-palette and dropdown choices to Windows UI Automation. | 21 |
| 9 | Let the keyboard page through the full uninstall confirmation before approving it. | 22 |
| 10 | Make the privacy setting accurately describe what can leave the PC. | 31 |

**Evidence.** PNG paths below are relative to `E:/purge-ui-wt/ui-audit-shots/`. File and line references are relative to the repository. P1 means must fix before 1.0, P2 means should fix, and P3 means polish. A screenshot identified as *context* locates a code finding whose behavior a still image cannot establish.

**Coverage.** All six pages ran on hidden desktops with sample data, in Standard/light and Bold/dark, with Off, Mica and Acrylic requested across the runs. The walk also exercised high contrast, refusals, undo, assistant previews and mid-transition frames. The main window had no DPI switch. Its captures are at 100%, including a verified 1080 × 700 client area. The toolkit consent preview ran at 125% and 150%. The native TaskDialog image came from the same broker sample view passed to its Windows renderer in a temporary, unelevated harness that cancelled itself. The app's sample broker simulates the consent notification. Desktop-composited glass, an actual UAC handoff and spoken Narrator output remain unverified.

**Compact-run qualification.** The second walk reached 1080 × 700 at step 86 and finished with 15 failed checks out of 284. Several fixed-scroll steps missed their target, then later checks inherited a different preference. The findings below use the actual frames and input routes. The missed checks are reported separately from the findings.

**Programs step 3's compact acceptance (fix round 1, 2026-12-04).** The walk now takes `--size 1080x700` (a run nobody sees only). At 1080 × 700, scale 1, every Programs step 3 check passes: the Filter menu with all three filters and Clear all, Needs attention and Show all, the compact columns and the pane, Selected programs scrolled to its last row, a list dialog's keys, and the details pane scrolled to its last command line (`p3-last-command-line`). The sixth removed program is covered by the model's tests (the sample has two). Seventeen older steps fail at that size because they click rows and scroll panes by fixed positions (05–07, 47, 88, 98–99) or expect the sidebar's labelled default (174–191); none is a Programs step 3 check. **Still open for items 1, 3, 4, 13, 14, 24 and 30:** the 125 % and 150 % runs. The hidden desktop has no DPI switch, so they wait for plan step 9's compact walk; until then those items are resolved at 100 % only. **Follow-up for step 9 (review of fix round 1):** steps 05–07 click rows 5, 6 and 8 at their laid-out rectangles without scrolling them in; at 700 high with Needs attention above them, rows 6 and 8 are below the list's viewport, so the clicks miss (07: "the boxes of rows 2 and 6 gave [2, 5, 6]"). Multi-select by plain click, Ctrl, Shift and the check column is therefore verified at the default size only, not at 1080 × 700. Step 9's compact walk should jump each row into view (the list's scroll is smooth, so a jump, not `reveal`) before clicking it, and keep the same expected selections.

### Consistency, wording and state

1. **P1 · Programs gives different accounts of the same uninstall.** Filter a selection of two down to one visible row. At full width the toolbar says “Uninstall 2” and the details button says “Uninstall”. At minimum width even “1 not shown” disappears. Both buttons submit the whole set, so the second program can come as a surprise in the queue. Derive both labels and the command-palette count from the actual targets. Keep the hidden count visible beside the action and let the user inspect the names. Preserve plain-click multi-select. `walk/175-records-removed-rows.png`, `minimum/175-records-removed-rows.png`. `bins/purge-ui/src/screens/programs.rs:133`, `bins/purge-ui/src/screens/programs.rs:768`, `bins/purge-ui/src/app.rs:1442`, `crates/purge-ui-model/src/programs/page.rs:1149`. **Resolved in Programs step 3 (2026-12-04):** the header says "2 selected · 1 hidden by filter" beside Uninstall N at every width, the link opens "Selected programs" with every target named and hidden ones marked (unticking recounts), the details pane's Uninstall acts on the program it shows and says so (fix round 1: "Uninstall" there never stands for a ticked set), and plain click still multi-selects (DECISIONS 2026-12-04, Programs step 3 and its fix round 1).
2. **P1 · Leftovers overstates confidence in the “Ready to move” card.** Weak rows count toward the “Likely” chip. The chart counts every scanned item, including protected ones, even with zero items ready to move. The chips can look like a safety assessment of the current selection. Give Weak its own label, identify the denominator, and put the scan-wide breakdown apart from the selected count and bytes. Recheck both after a tick and after showing weak matches. `walk/256-assist-pane.png`, `minimum/162-force-reaches-leftovers.png`. `crates/purge-ui-model/src/leftovers/rows.rs:471`, `bins/purge-ui/src/screens/leftovers.rs:691`.
3. **P2 · Programs shows zero matches beside a matching row.** After a simulated uninstall and a search for KeePass, Apps and the rail say 0 while the list contains KeePassXC. The tab count starts with matches and subtracts gone programs even when they did not match the search. Count rows that satisfy the same search, visibility and tab predicates as the list. `minimum/175-records-removed-rows.png`. `bins/purge-ui/src/model.rs:534`, `crates/purge-ui-model/src/programs/page.rs:1232`. **Resolved in step 3:** the tabs' counts are the lists' own predicates (the walk's `p3-tab-counts-are-the-lists`).
4. **P2 · “Filter” silently changes one filter.** The funnel toggles expected leftovers immediately. Per-user and 32-bit filters live in More commands, so the button and its badge give little indication of what is hiding rows. Put the filters and their checked states in one menu with a clear-all action. Give the active filter a readable name. `programs-light-off.png` (control). `bins/purge-ui/src/app.rs:1083`, `bins/purge-ui/src/app.rs:1465`. **Resolved in step 3:** Filter is one checked menu with Clear all.
5. **P2 · Retention copy sounds like a deletion deadline.** Quarantine says “files kept 30 days” and History says “restorable until”, yet the expiry notice explains that deletion requires approval. People can reasonably think they have already lost their chance to restore. Say when an item becomes eligible for deletion and show whether its backup is currently available. Distinguish file and registry periods where they differ. `vault-light-off.png`, `history-light-off.png`. `bins/purge-ui/src/screens/quarantine.rs:97`, `bins/purge-ui/src/screens/history.rs:717`, `crates/purge-ui-model/src/vault/text.rs:115`.
6. **P3 · Outbox dates use a different clock and format.** A sent request shows a raw timestamp ending in Z beside the service and byte count. History uses local day and time, which makes the same event harder to match across pages. Format the primary timestamp with the common local-time helper and keep exact UTC available in details. `walk/268-assist-outbox-entry.png`, `walk/79-history-items.png`. `bins/purge-ui/src/screens/assist.rs:881`, `crates/purge-ui-model/src/local_time.rs:30`.
7. **P3 · Singular totals read as plurals.** One filtered program produces “1 apps”. Similar fixed “items” and “days” strings appear in Quarantine and the registry-days line in History. Use count-aware forms and check 0, 1 and 2 in these summaries. `minimum/175-records-removed-rows.png`. `crates/purge-ui-model/src/programs/strings.rs:49`, `bins/purge-ui/src/screens/quarantine.rs:97`, `bins/purge-ui/src/screens/history.rs:61`. **Programs, step 3:** the header says "1 app" and "1 cleanup"; the list's label is "All apps · N".

### Animation and transitions

Page effects use the toolkit's deceleration curve over 250 ms, or 333 ms for Depth. An interrupted page switch starts from the current blended frame. A resize or scale change cancels it. The page switch skips animation when Windows effects are off, and choosing None cancels a previous page switch. The 400 ms confirmation arming delay serves a separate input-safety purpose. `bins/purge-ui/src/transition.rs:97`, `bins/purge-ui/src/transition.rs:183`, `bins/purge-ui/src/transition.rs:279`, `bins/purge-ui/src/screens/mod.rs:162`, `bins/purge-ui/src/screens/mod.rs:794`.

8. **P2 · The moving pipeline body can answer at its final coordinates.** A stage push moves a picture of the body while the click guard checks only the whole-page transition. During a stage change the label under the pointer and the button receiving a click can differ. Settle the stage before accepting a new press in its moving region. Keep the stable rail and header responsive. `walk/49-pipeline-midway.png` (mid-push). `bins/purge-ui/src/screens/mod.rs:146`, `bins/purge-ui/src/screens/pipeline.rs:865`, `bins/purge-ui/src/app.rs:542`.
9. **P2 · Scale and Depth superimpose two sets of text.** Halfway through, two headings and sets of controls occupy the same space. A quick second navigation takes that composite as the next starting image. Fade the outgoing text sooner or transition the page surface and bring in one readable content layer. Verify rapid navigation in both directions. `walk/121-transition-scale-midway.png`, `walk/122-transition-depth-midway.png`. `bins/purge-ui/src/transition.rs:97`, `bins/purge-ui/src/transition.rs:279`.
10. **P3 · Modal cards rise into view and disappear in one frame.** The scrim and card have an entrance, then vanish together on dismissal. A sequence of confirmation dialogs makes the return particularly abrupt. Use a brief exit for the visual layer, restore focus once, and finish immediately with Windows motion disabled. `walk/37-confirm-opens.png`, `walk/45-esc-closes.png` (endpoints). `bins/purge-ui/src/screens/mod.rs:232`, `bins/purge-ui/src/screens/mod.rs:760`, `bins/purge-ui/src/screens/mod.rs:784`.

### Layout, scale and visual hierarchy

11. **P1 · The compact Leftovers footer drops the delete checkbox.** Compare the same review at both widths. The 1080-wide footer omits the option when the estimated space runs out. Resizing after opting into deletion retains the model value but removes the direct way to untick it. The action still names deletion. Put the checkbox and its explanation on a second line when needed and keep it reachable before proceeding. `walk/103-flow-arrives-at-review.png`, `minimum/103-flow-arrives-at-review.png`. `bins/purge-ui/src/screens/leftovers.rs:849`, `crates/purge-ui-model/src/leftovers/mod.rs:581`.
12. **P1 · The Leftovers evidence pane cuts off the consequences of removal.** At 1080 × 700 the “If removed” sentence runs below the card. Longer paths and notes push shared ownership and evidence farther down. The pane clips its paint and has no scroll offset. Give it its own scrollable, keyboard-readable body with full paths, evidence, ownership and outcome. Opening Assistant in a narrow review should still leave a way to inspect these facts for the selected row. `minimum/224-watch-medium-evidence.png`, `walk/60-leftovers-pack-notes.png`, `walk/256-assist-pane.png`. `bins/purge-ui/src/screens/leftovers.rs:681`, `bins/purge-ui/src/screens/leftovers.rs:1148`, `bins/purge-ui/src/screens/leftovers.rs:1303`.
13. **P2 · Programs loses whole columns at its supported minimum.** The detail pane reserves 348 px even when empty. “Expected leftovers” is cut mid-heading and “Installed” disappears. Even at 1360, common program names are heavily abbreviated next to empty space in other columns. Give the name column priority, collapse secondary facts into row details, and let compact users open or close the detail pane. Keep headers and row hit regions inside the list. `small-programs.png`, `programs-light-off.png`. `bins/purge-ui/src/screens/programs.rs:247`, `bins/purge-ui/src/view.rs:325`. **Resolved in step 3:** the pane is 330 (290 at 900 or narrower) and gone with nothing inspected at a compact width; the compact columns keep the name first and drop Installed.
14. **P2 · Programs details cannot show all their contents.** On a short card the pinned buttons cover facts, and the expanded commands and registry key are limited to the height left above them. Even at full size the last command lines can disappear. Scroll the details body independently, reserve the footer before laying out text, and allow wrapping inside a long path component. `minimum/175-records-removed-rows.png`, `walk/04-click-selects-details-follow.png`. `bins/purge-ui/src/screens/programs.rs:686`, `bins/purge-ui/src/screens/programs.rs:727`, `bins/purge-ui/src/screens/programs.rs:959`. **Resolved in step 3:** the details body scrolls on its own; the action row is at its top, long paths and commands wrap.
15. **P2 · The review legend covers the selected size when Assistant is open.** In the compact pane the chips are placed from the right over the verdict drawn from the left. After a suggestion changes the selection, “4 items · 2.2 MB” is partly covered. Measure both pieces and put the chips on a separate line when they meet. This is in the review summary adjacent to the assistant-pane redesign already listed under 0.2.1. `minimum/256-assist-pane.png`, `minimum/258-assist-review-send.png`. `bins/purge-ui/src/screens/leftovers.rs:697`, `bins/purge-ui/src/screens/leftovers.rs:756`.
16. **P2 · Opening a Quarantine delete choice can leave its controls below the pane.** With both warnings visible, the flyout starts at the bottom of the compact window. The scroll extent budgets one header-button row even when “Choose items…” wraps onto a second, and omits the measured item-list warning. Opening the choice gives no automatic reveal. Measure the actual laid-out rows, reveal the choice on open, and wrap Continue and Cancel if they cannot fit side by side. `minimum/86-quarantine-delete-also-backups.png`, `walk/85-quarantine-delete-choice.png`. `bins/purge-ui/src/screens/quarantine.rs:528`, `bins/purge-ui/src/screens/quarantine.rs:605`, `bins/purge-ui/src/screens/quarantine.rs:733`.
17. **P3 · History starts its timeline mid-label.** At the default size a fragment of an older cleanup is visible at the left edge. The strip follows the latest or selected item but gives no direct cue for browsing older tiles. Start on a complete tile, and add an earlier/later affordance when dates overflow. `history-light-off.png`. `bins/purge-ui/src/screens/history.rs:240`, `bins/purge-ui/src/screens/history.rs:251`.
18. **P2 · The irreversible delete prompt leads with an internal storage path.** Both drawers show the quarantine session directory before the original Documents path. The user has to decode “was” inside a long line to recognize what will be lost. Give the original location its own labelled first line. Keep the full quarantine location, type, size and irreversible warning directly below, including in high contrast. `taskdialog-delete-now-user-data.png`, `consent-1.5/delete-now-user-data.dark.png`. `bins/purge-broker/src/consent/view.rs:1474`, `bins/purge-broker/src/consent/dialog.rs:76`.

### Interaction, keyboard and accessibility

19. **P1 · Clipping the drawing leaves invisible buttons active.** In scrolled History and Quarantine details, buttons such as Put back all and Delete now register their full rectangles, even when scrolled above the pane. Hit testing uses those rectangles and declaration order. A click on visible content above the pane can open an unrelated action. Intersect targets with the active viewport, discard empty intersections, and reveal a target before keyboard activation. The confirmation body already clips its controls this way. `walk/79-history-items.png`, `minimum/86-quarantine-delete-also-backups.png` (pane context, input route traced in code). `bins/purge-ui/src/ui.rs:314`, `bins/purge-ui/src/app.rs:574`, `bins/purge-ui/src/screens/history.rs:705`, `bins/purge-ui/src/screens/quarantine.rs:581`, `bins/purge-ui/src/screens/mod.rs:1037`.
20. **P1 · Keyboard navigation stops at the visible rows.** Leftovers builds arrow navigation from rows declared in the current frame and cannot reveal the next offscreen candidate. History and Quarantine reveal a partially visible row, but can still stop when the next row is entirely below the edge. Settings omits scrolled-out controls and Tab cycles through the remaining stops. From the top, a keyboard user cannot reach all candidates or ordinary settings such as uninstall defaults. Navigate the logical row or settings order, scroll to the next target, and restore focus by its stable ID. Test past both viewport edges without a wheel. See also the existing 0.2.1 scrollbar-drag item for pointer operation. `walk/60-leftovers-pack-notes.png`, `small-settings.png`, `small-vault.png` (viewports). `bins/purge-ui/src/app.rs:1878`, `bins/purge-ui/src/app.rs:1974`, `bins/purge-ui/src/screens/leftovers.rs:936`, `bins/purge-ui/src/screens/settings.rs:314`.
21. **P1 · Open popup choices disappear from UI Automation.** A hidden-desktop probe invoked More commands and found zero descendants under the window while the palette was visible. Expanding Sort exposed the page and its sort headers, but the five popup options are only painted. Expose the palette search, results and active result, and the expanded menu's options and selection. Route UIA selection and dismissal to the same handlers as keyboard input. `probe-palette.png`, `probe-sort.png`. `bins/purge-ui/src/screens/mod.rs:269`, `bins/purge-ui/src/app.rs:2422`, `bins/purge-ui/src/app.rs:2599`. **Programs, step 3:** its More, More actions and Filter menus are TK-5 menu nodes their buttons control (the walk's `popup-nodes-in-the-tree`).
22. **P1 · A keyboard user cannot page through a long uninstall command.** The dialog auto-scrolls to focused switches and buttons, but the command itself is static text. Tab can jump from the top to controls below the command. Page Down, Page Up and arrows do not scroll this body. Give the body keyboard scrolling, retain the footer and safe Escape action, and verify a keyboard user can read the middle and end before approving. The assistant preview already supports this pattern. `walk/42-huge-command-scrolls.png`, `walk/43-confirm-wheel-scrolls.png`. `bins/purge-ui/src/screens/mod.rs:875`, `bins/purge-ui/src/screens/mod.rs:1017`, `bins/purge-ui/src/app.rs:1812`, `bins/purge-ui/src/app/assist.rs:171`.
23. **P1 · The locked-file decision has no direct route back.** “Close them and move” and “Move at the next restart instead” both continue to the broker. The header already says it is waiting for the security prompt while Purge still needs the user's choice. Someone who recognizes an important running program must advance to another prompt to decline. Add “Back to review”, support Escape, discard the prepared plan and retain the ticks. Give this state its own subtitle. `walk/74-leftovers-asks-about-holder.png`, `walk/75-leftovers-move-waits.png`. `bins/purge-ui/src/screens/leftovers.rs:206`, `crates/purge-ui-model/src/leftovers/mod.rs:1327`, `crates/purge-ui-model/src/leftovers/mod.rs:1931`.
24. **P2 · UI Automation cannot reproduce Programs multi-select.** A pointer click toggles a row. An accessibility click on an unticked row selects it alone, and a click on a ticked row keeps it ticked. A user of switch or voice input cannot build or reduce the same batch using those controls. Expose the visible checkboxes with stable Toggle actions and checked states. Preserve existing row-selection semantics for clients that request single selection. `walk/05-clicks-add-and-remove.png` (selection context). `bins/purge-ui/src/app.rs:1708`, `bins/purge-ui/src/app.rs:2450`, `bins/purge-ui/src/app.rs:2650`. **Resolved in step 3:** each row's tick is a check box node, "Select <name>", whose Toggle adds or removes that row.
25. **P2 · Accessibility requests can act on the page behind a modal.** Normal control clicks check the modal scope. The separate Programs-row click path, search SetValue, and expand/collapse path lack the same check. A client holding an earlier element can change context behind a confirmation. Validate the active page, visible modal scope and enabled state at the point of dispatch for every request. Make Expand and Collapse set the requested state explicitly. `walk/38-tab-stays-in-dialog.png` (code finding). `bins/purge-ui/src/app.rs:2637`, `bins/purge-ui/src/app.rs:2672`, `bins/purge-ui/src/app.rs:2695`. **Programs, step 3:** a row's Select and its tick's Toggle are refused behind a dialog.
26. **P2 · An important failure can exist only as a 3.2-second toast.** “Always keep” save errors, for example, use a painted bubble with no accessibility node. A user may believe the protection was saved. Announce status once through a live region and keep persistence errors beside the originating control until resolved or dismissed. `walk/61-leftovers-keep-offered.png` (control context, failure path traced in code). `bins/purge-ui/src/app.rs:523`, `bins/purge-ui/src/app.rs:2737`, `bins/purge-ui/src/screens/mod.rs:285`.
27. **P2 · Consent-related checkbox labels have inconsistent hit areas.** In Quarantine's backup option and the Leftovers delete footer, the painted sentence sits outside the small checkbox hit target. The force-removal acknowledgement already lets the user click the whole label. Apply that pattern to the other two and keep the focus outline and accessible label paired with the full target. `walk/85-quarantine-delete-choice.png`, `walk/52-leftovers-tick-and-evidence.png`. `bins/purge-ui/src/ui.rs:583`, `bins/purge-ui/src/screens/quarantine.rs:707`, `bins/purge-ui/src/screens/leftovers.rs:868`, `bins/purge-ui/src/screens/programs.rs:1227`.
28. **P2 · First-elevation explanation puts the initial keyboard focus on Continue.** Repeated Enter can dismiss the explanation and request elevation immediately. The uninstall confirmation starts on “Not now” and the security drawers start on Cancel. Give the first explanation the same conservative initial focus and keep Continue one deliberate Tab away. `walk/33-explain-opens.png` (focus route in code), `consent-1.25/uninstall.light.png`. `bins/purge-ui/src/app.rs:590`, `bins/purge-ui/src/screens/mod.rs:1142`.
29. **P3 · Bold rail labels are available on hover only.** A sighted keyboard user moving between the icons gets a focus outline but misses the page name, status and shortcut shown on hover. Show the same label on keyboard focus and dismiss it on navigation or Escape. `walk/140-bold-rail-hover.png`. `bins/purge-ui/src/screens/mod.rs:465`, `bins/purge-ui/src/app.rs:1952`.
30. **P2 · Earlier disappeared programs block access to later ones.** “Removed outside Purge” exposes only the first five entries. There is no next page. To reach a sixth, the user has to process or dismiss something they may want to keep for later. Add “Show all” or paging and preserve pending entries when the group collapses. `walk/175-records-removed-rows.png` (two-row example, five-row cutoff in code). `crates/purge-ui-model/src/pipeline/removed.rs:53`, `crates/purge-ui-model/src/programs/page.rs:1447`, `bins/purge-ui/src/screens/programs.rs:601`. **Resolved in step 3:** "Needs attention" has Show all past five.

### Feedback, errors and unfinished states

31. **P1 · Settings promises “Send nothing” while online requests are possible.** The switch is permanently on. Activating it says Purge sends nothing, even when the optional assistant is configured to send approved requests to an external service. Use a read-only “Telemetry is off” statement and show assistant sharing separately with the active destination, approval rule and outbox link. The existing provider-picker to-do addresses a different problem. `walk/90-settings-scrolled-down.png`, `walk/272-assist-online-consent.png`. `bins/purge-ui/src/screens/settings.rs:154`, `bins/purge-ui/src/screens/settings.rs:845`, `bins/purge-ui/src/app.rs:1323`.
32. **P2 · Sample History and Quarantine invite operations they always refuse.** The user can select items, choose backups and continue before seeing a red error saying no engine is connected. The page initially looks like real recovery history. Label the sample records in the page header and explain the demonstration limit where those actions are offered, or simulate an explicitly labelled sample result. `history-light-off.png`, `walk/81-history-restore-refused.png`, `walk/87-quarantine-delete-refused.png`. `bins/purge-ui/src/link/pages2.rs:260`, `bins/purge-ui/src/screens/history.rs:705`, `bins/purge-ui/src/screens/quarantine.rs:581`.
33. **P2 · A long quiet command is printed twice in the approval dialog.** The active command already appears in the monospaced box. The quiet-mode explanation repeats the entire command farther down and can fill another screen, pushing the restore-point choice away. Show the complete active command once. Use a short explanation of quiet mode and offer comparison with the other command on request. `walk/42-huge-command-scrolls.png`, `walk/43-confirm-wheel-scrolls.png`. `bins/purge-ui/src/screens/mod.rs:920`, `bins/purge-ui/src/screens/mod.rs:980`, `crates/purge-ui-model/src/pipeline/page.rs:284`.
34. **P2 · The security prompt can call a marked item safe without qualification.** The long consent fixture says all 200 items were chosen as safe, then marks all 200 as user data needing attention. Those statements describe different properties, but “safe” reads as reassurance about the operation. Describe who selected the items, state how many need attention, and retain every individual reason and review gate. `consent-1.25/quarantine-long.dark.png`, `consent-1.5/quarantine-long.end-ticked.light.png`. `bins/purge-broker/src/consent/view.rs:837`, `bins/purge-broker/src/consent/view.rs:1173`.
35. **P3 · The idle pipeline looks as if work is pending.** The Standard page shows seven numbered stages, “Waiting”, and “Nothing is running” twice. A new user can mistake this for a stalled job. Keep the “Go to Programs” action, show one idle explanation, and reveal the stage strip when a program is queued. `queue-light-off.png`, `queue-dark-acrylic.png`. `bins/purge-ui/src/screens/pipeline.rs:183`, `bins/purge-ui/src/screens/pipeline.rs:381`, `bins/purge-ui/src/screens/pipeline.rs:876`.
36. **P2 · Unknown file sizes count as zero in the cleanup total.** The Ready to move summary presents a precise byte count even when a ticked file or folder has no measured size. A large unmeasured folder can therefore look cheap to remove or store. Track unknown-size files separately and show “at least” plus the number unmeasured, or “Size unknown” if none were measured. Keep known zero-byte files distinct. `walk/52-leftovers-tick-and-evidence.png` (summary context, missing-size case traced in code). `crates/purge-ui-model/src/leftovers/mod.rs:568`, `crates/purge-ui-model/src/leftovers/rows.rs:504`.
37. **P2 · History and Quarantine use today's UTC offset for past events and future deadlines.** In a time zone with daylight saving, a winter launch can show a summer cleanup an hour out, even moving a near-midnight event to another day. Convert each stored timestamp with the Windows offset for that instant, as Programs already does. Check a session and a retention deadline across a clock change. `history-light-off.png`, `vault-light-off.png` (date fields, timezone case traced in code). `bins/purge-ui/src/clock.rs:22`, `crates/purge-ui-model/src/local_time.rs:46`, `crates/purge-ui-model/src/history/session.rs:107`.
38. **P2 · The waiting page silently stops listing attention items after six.** Its heading uses the full count while its list takes only six entries. During a large cleanup it is unclear where to find the rest. Show “Showing 6 of N” and point to the full review in the security prompt, or give the waiting page a scrollable full list. Preserve the broker's review requirement. `walk/75-leftovers-move-waits.png` (waiting page), `consent-1.25/quarantine-long.dark.png` (long broker review). `bins/purge-ui/src/screens/leftovers.rs:423`, `crates/purge-ui-model/src/leftovers/mod.rs:1969`.
39. **P3 · Disabled actions explain themselves to only some users.** Quarantine's disabled “Review and delete” reason is appended to its accessibility name. A sighted user gets a muted button with no hover explanation. A disabled check for a disappeared app similarly has a reason in the model that the drawing skips. Show the reason in nearby text or a non-activating tooltip and put it in the accessible description. `vault-light-off.png` (Quarantine action), `programs-light-off.png` (disabled check). `bins/purge-ui/src/screens/quarantine.rs:83`, `bins/purge-ui/src/screens/programs.rs:670`, `crates/purge-ui-model/src/programs/page.rs:1487`.
40. **P2 · Choosing individual Quarantine items hides the distinguishing end of their paths.** Paths and descriptions are both shortened beside identical “Delete now…” buttons. Several items under one profile can look identical until the next prompt. Show the filename with its parent location, allow the full path to wrap or expand on selection, and include the name in the visible confirmation. `walk/84-quarantine-items.png`, `walk/87-quarantine-delete-refused.png`. `bins/purge-ui/src/screens/quarantine.rs:752`, `bins/purge-ui/src/screens/quarantine.rs:772`.

## UI audit: the assistant (2026-12-03)

- Setup can say “In use” with a missing model or key. A first-time user needs one service editor and a single **Save and use** action.
- **Test** can contact a different service from the one on screen. A model-list response and a successful CLI compatibility check both read “Answered”.
- Purge checks the approved draft before sending. The approval dialog makes the user read model instructions to find their own question and the data being shared.
- Results belong beside the scan evidence. At the minimum window size the evidence disappears, and older cards and their actions are hard to reach.
- The outside-client pane offers actions that do nothing. It needs connection and sharing status, with each incoming result attributed to its source.

### The first visit, as shipped

**Where the assistant appears.** The starting state is Off. The six navigation destinations below cover both looks. Screenshot paths in this audit are relative to `E:/purge-ui-wt/ui-audit-ai-shots/`.

| Page | Off | Enabled | Screenshots |
| --- | --- | --- | --- |
| Programs | Inventory, program details and uninstall actions | Same, including after selecting a program. There is no inventory-wide chat or “ask about this program” action. The route to an opinion is a leftover scan for that program. | `light/01-off-programs.png`, `light/15-assist-scan.png` |
| Uninstall pipeline | Normal uninstall, scan and review stages | No AI action while idle, confirming or running the uninstall. In Standard the embedded **Review** stage gains the Assistant toggle. | `light/05-off-queue.png`, `light/13-on-queue.png`, `light/20-assist-pane.png` |
| Leftovers | Empty page directs the user to Programs. A scan has its list and evidence. | Empty page still directs the user to Programs. In review there is a header toggle and an item action when a row is selected. Bold shows the post-uninstall review here. Opening the pane changes the space available to both the list and evidence. | `light/02-off-leftovers.png`, `light/10-on-empty-leftovers.png`, `narrow-dark/19-assist-scan-ready.png`, `narrow-dark/20-assist-pane.png` |
| History & undo | Cleanup records and undo | Same records and actions. No assistant transcript or historical advice. | `light/03-off-history.png`, `light/11-on-history.png` |
| Quarantine | Stored items, restore and deletion | Same. The assistant has no restore or delete action. | `light/04-off-vault.png`, `light/12-on-vault.png` |
| Settings | Small **Assistant** shortcut in the heading scrolls to a card below About and Launch markers. Off still offers **Add a service** and the outbox. | The same card hosts mode, service editor, credentials, test and request history. Outside client replaces the editor with bridge controls. | `light/06-off-settings.png`, `light/07-assist-settings.png`, `light/08-assist-enable-local.png`, `light/46-outside-settings.png` |

**Setup today**

1. Open **Settings → Assistant**. Choosing **Local model** selects or creates Ollama on a clean install. Choosing **Online service** creates Anthropic if there is no online endpoint and immediately asks “Send leftover lists to Anthropic?” A user looking for Codex or OpenAI can encounter Anthropic consent before finding the provider picker. **Not now** keeps the previous mode. The saved service entry can already exist.
2. Open the button named **Add a service**, or bearing the edited service's name. Saved entries come first, followed by ten presets and four more choices. A saved entry opens its editor. Choosing a provider from the second list immediately creates and persists a new entry, even if the user leaves without completing it.
3. Configure the chosen provider. Fields use placeholder labels, so a filled field shows just its value.

   | Choice | What the user does today | What can be learned from it |
   | --- | --- | --- |
   | Ollama | Accept `http://127.0.0.1:11434`. Supply an installed model, or use **Test → Send** to fetch names from `/api/tags`. Pick a name, then save it. | Empty model blocks use. A stopped server gives “No answer from …”. An empty list can still yield “Answered in …”. A wrong model may list successfully and fail on the first actual request. |
   | LM Studio or a custom local OpenAI-compatible server | LM Studio prefills `http://127.0.0.1:1234/v1`. Custom needs a name, base URL and model. Save an optional key separately if required. | Test fetches `/models`. Locality follows the destination. The provider also checks cloud-model tags before sending. |
   | Anthropic API | The address and `claude-opus-5-5` are prefilled. Allow the destination, enter the masked API key and press the key's **Save** button. | A missing key and a refused key have separate errors. Listing models demonstrates access to the catalogue. It does not establish permission to use the selected model. |
   | OpenAI-compatible online | OpenAI, OpenRouter, Groq, Together AI, Mistral AI, DeepSeek, xAI and Google Gemini prefill different base URLs. **Custom endpoint** takes another compatible URL. Enter the model and save the key if the service requires one. | Nonlocal HTTP and credentials in the URL are rejected. The UI permits compatible services without a key. The server may then reject the request. Wrong models may return a provider HTTP message. A rate limit shares the busy state with service unavailability. |
   | Claude command line | Add the CLI, **Find** its executable on PATH or enter the full drive-qualified `.exe` path. Leave Model blank for the CLI default or enter an override. Use it, then allow its path. | Uses Claude's existing login. Test checks the executable and required help flags locally. Sign-in, model access and acceptance of the structured answer are exercised by an approved run. Refusals distinguish startup customizations from disallowed activity observed during a run. |
   | Codex command line | Same path and optional model steps, using the installed **Codex** executable and its own login. Both CLIs are labelled **Online** even though the executables run on the PC. | Test checks help and effective feature flags. An incompatible or unverifiable feature can stop a request before transmission. A disallowed runtime activity is reported after sending. A missing executable, failed login and unavailable model need different recovery steps. |
   | Outside client (MCP) | Choose **Outside client → Allow → Copy MCP config**, configure the external client, then request the scan there. Settings shows disconnected, connected or bridge unavailable. | A separate **Allow / Not now** prompt names the program before handing out the scan. The grant is tied to the connection and scan revision. The client determines onward sharing and retention. No API key or model picker in Purge. |

4. **Save service** writes name, address and model. **Use this service** already writes those fields *and* selects the destination. The separate key field has its own Save/Remove pair. Test acts on the active destination. Selecting a returned model fills the edit field, which still needs committing. An HTTP list may succeed even if empty. CLI Test returns no models.
5. Reopen the picker to edit a saved record, then use it to switch. Off preserves the saved services. Changing the normalized address or CLI path invalidates consent and the old key and turns an active service Off until selected again. **Remove this service** immediately removes the record and its key and turns Off an active service. Configuration, active ID, mode and grants live in `%LOCALAPPDATA%\Purge\assistant-settings.json`. The secret is stored in Windows Credential Manager under a destination-bound name. Window preferences are separate. See `bins/purge-ui/src/prefs.rs:307`, `bins/purge-ui/src/link/assist.rs:193` and `crates/purge-ui-model/src/assist/settings.rs:522`.

**Usage today**

1. Finish a scan, then open **Assistant** in review. An incomplete setup offers **Set it up in Settings**. A ready built-in service shows a reach chip, model, two task buttons and a question field. Select a row for **Ask about this item**. **Review unproven items**, **Suggest places to look**, item explanations and typed questions all start from the cleaned view of this scan.
2. Purge prepares one draft with task instructions and the scan view, plus the selected item ID or typed question when applicable. Even an item question includes the shareable list. The view can include program name, publisher, version and installer kind, up to 400 offered items and 100 kept items, shortened locations, bands, coarse size/age, evidence and blocker information. Another program may be named by a blocker. It excludes file contents, registry value data and the full inventory. The user's question gets text cleanup and a length limit, so personal information typed into it can still travel. See `crates/purge-model/src/agent/mod.rs:79` and `crates/purge-assist/src/prompt.rs:151`.
3. Every built-in request, including local requests, opens a preview. The destination and exact request body can be read, scrolled and copied. CLI previews also name the executable and model. **Don't send** retains the question and adds no outbox entry. **Send** arms 400 ms after first draw. Dispatch checks task, exact text, endpoint/settings, scan ID and revision, and excludes concurrent sends. A changed draft requires a fresh preview. The current mandatory preview supersedes the optional-preview design in `docs/M6_PLAN.md` §1.2. See `bins/purge-ui/src/link/assist.rs:659`, `crates/purge-ui-model/src/assist/mod.rs:477` and `docs/DECISIONS.md:378`.
4. The pane progresses through preparation, waiting for the provider, then any engine checks. **Stop** cancels pending/provider work. Stopping a probe requests cancellation and still displays a committed result if it wins the race. The composer clears the approved question on Send. Closing the pane hides it while a request can continue. Opening a different scan/session clears the previous scan's pane and pending work.
5. An **opinion** links back to the corresponding row. The real broker appends a zero-weight note. A **warning** can untick a selected item and offers **Tick again** only while restoration is eligible. A **suggested place** goes through Purge's own checks and can be refused, already listed, or added unticked at most Likely. A free-text **answer** carries “The assistant's words. Purge has not checked them.” The user still selects rows and invokes the normal quarantine/removal confirmation. Incoming outside-client proposals go through the same checks. See `bins/purge-broker/src/agent.rs:333`, `crates/purge-ui-model/src/assist/mod.rs:544` and `docs/DECISIONS.md:394`.
6. **See what was sent** opens newest-first entries. Select one for the exact body, copy it, go back, or clear local history with confirmation. `%LOCALAPPDATA%\Purge\assistant\outbox.jsonl` holds time, destination, model, task and body, up to 20 MiB. Purge writes the entry before attempting delivery and fails closed if it cannot record it. A listed attempt can therefore have failed. Keys travel outside the recorded body. See `crates/purge-assist/src/outbox.rs:1` and `crates/purge-assist/src/lib.rs:202`.

### Findings

P1 means before 1.0. File and line references point to the audited source at `a988add`. A screenshot of an editor or dialog gives context for the code paths described alongside it.

1. **P1 · Settings / saving and activating.** Fresh Ollama shows “In use” beside an empty Model. Anthropic can show “In use” and “No key saved” together. Clicking a provider creates a saved duplicate immediately. **Use this service** reloads the editor and clears an unsaved key. Someone who filled out the whole form can leave with an unusable service. Keep edits in one draft, give each required field a persistent label, commit the key and settings together, and keep the previous working service active until the new one is ready. Show one **Save and use** button. `light/08-assist-enable-local.png`, `light/43-services-saved.png`, `walk/275-assist-consent-allow.png`. `bins/purge-ui/src/app/assist.rs:393`, `bins/purge-ui/src/app/assist.rs:449`, `crates/purge-ui-model/src/assist/settings.rs:717`.

2. **P1 · Settings / Test and model selection.** Open the Claude editor while Ollama is active. **Test** asks to contact Ollama, then displays Ollama's models below Claude, where clicking one cannot select it. With a real CLI active, the same dialog promises a model list and reports “Answered in 0.6 s” (Claude) or “0.4 s” (Codex) after local checks. A person can trust the wrong account, model or destination. Bind test, consent, status and model results to the visible draft. Offer **Load models** for HTTP and **Check executable** for CLIs. Invalidate status when relevant fields change. See the target flow for a separate end-to-end check. `light/40-test-while-editing-claude.png`, `light/41-test-list.png`, `cli/38-claude-test-preview.png`, `cli/51-codex-test-result.png`. `bins/purge-ui/src/link/assist.rs:398`, `bins/purge-ui/src/app/assist.rs:516`, `crates/purge-assist/src/provider/cli.rs:608`.

3. **P1 · Request approval / scope of sharing.** The first screenful shows the destination, byte count and instructions to the model. In the question preview the user's own words follow the data at the end. Someone asking about one row could reasonably expect only that row to travel. Put task, selected item, shareable and omitted counts, destination/model and verbatim cleaned question at the top. Offer **View exact request** and **Copy exact request** on the same immutable draft. Keep cancellation, delayed arming and the final current-draft check. `light/21-assist-review-preview.png`, `walk/262-assist-question.png`, `walk/276-assist-long-destination.png`. `bins/purge-ui/src/screens/assist.rs:857`, `crates/purge-assist/src/prompt.rs:151`, `bins/purge-ui/src/link/assist.rs:659`.

4. **P1 · Outside client / dead controls.** After enabling MCP, **Review unproven items** still looks enabled. Clicking it leaves the pane idle. Suggest, item questions and the composer route to the same early return. The header can even show the previous built-in model. Replace these controls in this mode with connection status, configuration help, the scan awaiting permission and the client's incoming results. Give **Copy MCP config** a next step and surface bridge failures here as well as in Settings. `light/46-outside-settings.png`, `narrow-dark/48-outside-review-click.png`. `bins/purge-ui/src/screens/assist.rs:566`, `bins/purge-ui/src/screens/assist.rs:579`, `crates/purge-ui-model/src/assist/mod.rs:415`.

5. **P1 · Cards and setup / keyboard and screen readers.** The modal supports arrows, Page Up/Down and Home/End. The card stack uses the wheel and draws a scrollbar. It registers cards only as they intersect the viewport, and registers an older card's buttons only when those intersect too. In the 24-card stress case, Page Down followed by a complete Tab cycle never reached the older opinion links. A buried restoration action has the same problem. The overflowing service/model lists likewise build buttons only for visible rows. Mode and pane-open state are conveyed by button colour, while the accessibility tree exposes an ordinary button. Give the result list keyboard focus, paging, scroll-to-focused-item and a draggable thumb. Expose selected/expanded states and announce completion, errors and unticks once. Keep the existing named edit fields, password role, full preview text and modal focus scope. `stress/31-keyboard-card-history.png`, `narrow-dark/25-assist-look-send.png`, `light/37-services-open.png`. `bins/purge-ui/src/screens/assist.rs:313`, `bins/purge-ui/src/screens/assist.rs:690`, `bins/purge-ui/src/app/assist.rs:157`, `bins/purge-ui/src/ui.rs:492`, `bins/purge-ui/src/app.rs:2368`.

6. **P1 · Leftovers and pipeline review / evidence at reduced width.** Opening the 380 px pane hides item evidence whenever the review area is under 1150 px wide, including the 1360 px Standard window with its navigation rail. In 1080 × 700 Bold the Safe legend overlaps the ready-to-move total. Selecting an opinion can leave only a highlighted row and “Ask about this item” where the user needs the reason for keeping it. Give Evidence and Assistant tabs in a shared inspector at these widths. Selecting **View item evidence** should reveal the exact row and its evidence with a route back to the result. Wrap the band legend onto its own line before it collides. `narrow-dark/19-assist-scan-ready.png`, `narrow-dark/20-assist-pane.png`, `light/26-item-selected.png`. `bins/purge-ui/src/screens/leftovers.rs:675`, `bins/purge-ui/src/screens/leftovers.rs:778`, `bins/purge-ui/src/screens/assist.rs:628`.

7. **P2 · Results / attribution and consequences.** Real Claude and Codex answers appear one above the other, each under the same disclaimer, with “Online · Default model” above both. No card repeats the question, provider or selected item. The same “Done. Every suggestion went through Purge's own rules” appears for prose that Purge explicitly hasn't checked. Group each response by request, service, model and time. Lead with what actually happened, such as **1 item unticked**, **1 added unchecked**, **1 place refused**, or **Answer only**. Give each affected row a direct evidence link and keep **Tick again** tied to its eligibility. `cli/42-claude-result.png`, `cli/54-codex-result.png`, `light/25-assist-look-send.png`. `crates/purge-ui-model/src/assist/cards.rs:47`, `crates/purge-ui-model/src/assist/mod.rs:264`, `bins/purge-ui/src/screens/assist.rs:653`.

8. **P2 · Discovery / finding the scan after setup.** Turning on a service leaves the user in Settings with no explanation of where to use it. Selecting a program or visiting empty Leftovers provides no clue that a scan is the prerequisite. Add “Available when you review a leftover scan” in setup, with **Return to review** for an open scan or **Go to Programs** for a first visit. When enabled, explain that prerequisite in the empty Leftovers page. Keep Off quiet elsewhere, and keep history and quarantine actions focused on recovery. `light/09-assist-enter-model.png`, `light/10-on-empty-leftovers.png`, `light/15-assist-scan.png`. `bins/purge-ui/src/screens/settings.rs:231`, `bins/purge-ui/src/screens/leftovers.rs:147`, `bins/purge-ui/src/app/assist.rs:22`.

9. **P2 · Local services / validation and offline recovery.** An HTTPS remote address can pass the UI's generic address check for native Ollama even though the provider only accepts loopback. A cloud-tagged model on loopback can look local until the provider's reach check rejects it. The guard prevents a mismatched send, but the form permits a configuration the user cannot use. Validate provider kind, address and model together. For a stopped server show the tested address, **Start Ollama, then refresh models** and **Retry**. Distinguish an empty list, an unknown model and a remote server that needs a compatible online endpoint. `light/08-assist-enable-local.png`, `walk/266-assist-offline.png` (sample offline state). `crates/purge-ui-model/src/assist/settings.rs:198`, `crates/purge-assist/src/provider/mod.rs:152`, `bins/purge-ui/src/link/assist.rs:275`.

10. **P2 · Saved services / editing or removing credentials.** Saving an address edit can silently turn Off the active service and remove the old credential. Removing a service takes one click beside Save and Use. Make the effect explicit before committing a changed destination. Acquire fresh consent/key for the new destination, and keep the old configuration usable on cancellation. Put deletion in the saved row's menu, name the affected credential and say whether removing this service will turn the assistant Off. `light/44-custom-editor.png`, `walk/275-assist-consent-allow.png`. `crates/purge-ui-model/src/assist/settings.rs:522`, `crates/purge-ui-model/src/assist/settings.rs:598`, `bins/purge-ui/src/app/assist.rs:495`.

11. **P2 · Item details / unshareable rows.** Select the sample's added Cache row, then **Ask about this item**. It looks actionable but yields no preview or reason. The bounded scan view might omit a real row too. Once the view is available, say “This item isn't included in the shared scan” near the action. If its membership needs fetching, show the result of that check. Offer a list question without silently changing its scope. `light/26-item-selected.png`, `light/27-item-preview.png` (the attempted preview). `bins/purge-ui/src/screens/assist.rs:531`, `crates/purge-ui-model/src/assist/mod.rs:355`, `crates/purge-ui-model/src/assist/mod.rs:463`.

12. **P2 · Provider failures / recovery.** “Purge did not find the program on PATH” leaves a path field and no Browse. Codex's blank-path error uses a Claude example. CLI exit errors for a bad model or failed login converge on the same check-sign-in instruction. Busy, declined and bad-key results occupy one line of the pane above earlier successes. Give each failure its own request card and next action: locate the executable, verify the CLI's own login, edit the model/key, retry after a rate limit, or revise a declined question. Show HTTP detail as attributed text. Preserve the CLI distinction between preflight rejection, possible delivery at startup and confirmed send before a runtime refusal. `light/39-cli-find-missing.png`, `cli/47-codex-path.png`, `narrow-dark/32-busy.png`, `narrow-dark/33-declined.png`, `narrow-dark/34-bad-key.png`. `crates/purge-ui-model/src/assist/text.rs:74`, `bins/purge-ui/src/link/assist.rs:416`, `crates/purge-assist/src/provider/mod.rs:268`, `docs/DECISIONS.md:420`.

13. **P2 · Waiting, Stop and retry / losing the question.** **Don't send** keeps the draft. Approve the same question with the service offline and the composer is empty, leaving no direct way to edit or retry it. Stopping a provider returns the pane to idle without a request outcome. Keep a session-local copy of the user's task and question. Show **Preparing**, **Waiting for [service]**, **Checking suggested places**, then a terminal outcome. Offer **Edit and retry** through a new preview. On Stop report whether the request may already have reached the service and which engine changes, if any, completed. `stress/26-waiting.png`, `stress/27-stopped.png`, `walk/263-assist-dont-send.png`, `walk/266-assist-offline.png`. `bins/purge-ui/src/app/assist.rs:293`, `crates/purge-ui-model/src/assist/mod.rs:529`, `bins/purge-ui/src/link/assist.rs:866`.

14. **P2 · Composer and long answers / invisible cuts.** A question is trimmed to 500 characters without a counter. The answer renderer caps each line at 400 characters and the answer at 40 lines, then drops the card's truncation flag when formatting it. A qualification at the end of a paragraph can vanish mid-word. Show remaining question capacity and the exact approved text. Wrap accepted answer text at display time, offer **Read full answer** and **Copy answer**, and explicitly mark any enforced upstream limit. `walk/262-assist-question.png`, `stress/29-long-answer.png` (the generic discarded-part notice gives no location for the cut). `crates/purge-ui-model/src/assist/mod.rs:371`, `crates/purge-ui-model/src/assist/cards.rs:100`, `crates/purge-ui-model/src/assist/cards.rs:177`.

15. **P2 · Outbox / what left the PC.** After the offline question, **See what was sent** lists three nearly identical rows, including the failed attempt. Time, address, model and bytes identify neither the task nor delivery. Clearing history removes only Purge's local copy. Rename it **Request history**, show task, destination, time and known outcome, distinguish prepared/attempted from answered, and attach the entry to its result card. Preserve exact-body access, the storage cap and the clear-local-history confirmation. `walk/266-assist-offline.png`, `walk/267-assist-outbox.png`, `walk/268-assist-outbox-entry.png`. `crates/purge-assist/src/lib.rs:211`, `crates/purge-assist/src/outbox.rs:38`, `bins/purge-ui/src/screens/assist.rs:925`.

16. **P2 · Sample review / teaching the wrong cleanup rule.** The walk visibly reports “1 item moved one band down” after an opinion. Its broker really changes the synthetic band's value. The production broker returns an empty `changed` list for opinions. The fixture also calls the shareable program SampleApp while the scan header says 7-Zip. Align sample identity and opinion effects with the real contract, and retain the independent warning/untick example so users can see what actually changes. `narrow-dark/22-assist-review-send.png`, `cli/42-claude-result.png`. `bins/purge-ui/src/sample_broker.rs:684`, `crates/purge-client/src/sample.rs:477`, `bins/purge-broker/src/agent.rs:333`.

17. **P3 · Settings / privacy copy and switches.** “Send nothing” is drawn as a locked switch in Privacy. The assistant has another locked-on switch whose accompanying “Review each request before sending” line is replaced by test results. Neither offers a choice, and one appears to contradict online mode. Use two persistent statements beside the relevant controls: “Purge sends no telemetry” and “You review each assistant request before sending.” Reserve the status line for the operation and its outcome. `light/07-assist-settings.png`, `cli/39-claude-test-result.png`. `bins/purge-ui/src/screens/settings.rs:156`, `bins/purge-ui/src/screens/assist.rs:495`.

### Target design

**Settings — one list, one editor, one commit**

1. Put **Assistant** in the Settings section index. The card opens with **Assistant off** and “Get a second opinion when you review a leftover scan.” On a first visit the primary action is **Set up assistant**. On return show the active service, where its requests go, the chosen model, **Turn off**, and **Return to scan** when applicable.
2. Show **Saved services** as equal-width rows with a name, host or executable, model and textual state. The active row says **In use**. Other ready rows offer **Use**. Each has a menu for Edit, Rename and Remove. **Add service** opens one searchable list grouped under **On this PC**, **Online API**, **Installed command line (online)** and **Connect an outside client**. Choosing a type opens an unsaved editor. Give a second configuration of the same provider an optional distinguishing name.
3. Only show fields relevant to the choice. For HTTP show a labelled address, required/optional key with saved status, and a model field with **Load models** or **Refresh**, filtering and a manual ID fallback. Use the draft's destination and key in memory. For online model discovery, ask “Load available models from [host]? This sends no scan or question.” Display loading, empty list, unavailable service and invalid credentials adjacent to that field. Keep previous entries and unsaved input on error.
4. For Claude/Codex show **Program** with **Find installed executable** and **Browse…**, **Model: CLI default** with an optional override, and “Uses your existing [Claude/Codex] sign-in. Approved scans go to its online service.” **Check executable** reports “Purge can run this version. Sign-in and model access haven't been tested.” An optional **Test with sample question** previews a fixed, scan-free request and names the destination before sending. Report separately whether the executable, model catalogue or actual model answered. For MCP, replace the form with copyable config, where to paste it, reconnect instructions and current connection status.
5. Footer actions are **Cancel** and **Save and use [service]**. Validate inline. When a new online destination requires consent, the final confirmation names it and explains retention. Apply changes only after that confirmation and successful persistence of configuration and credentials. A failed save leaves the editor and previous service intact. Confirm success with, for example, “Ollama · llama3 is active. Open a leftover scan to ask a question.”

**Review — a scan inspector with attributable results**

| Part of the inspector | Layout and wording |
| --- | --- |
| Header | **Assistant for [program]**; next line gives **[service] · [model] · On this PC / Online**. Keep **Settings** and **Request history** here. Use the full service and destination in accessible names. At wide widths keep list, evidence and assistant together. At smaller widths use one inspector with **Evidence / Assistant** tabs, an accessible toggle and preserved focus and scroll positions. |
| Empty and idle | “Ask for an opinion on this scan. Warnings can untick items. You choose what to move.” Offer **Review uncertain items** and **Suggest places to check**. Beside the selected row show **Ask about [item name]**. With incomplete setup, give the specific missing field and **Finish setup**, returning to this scan and selection. |
| Composer and approval | Keep the labelled question field and **Review request** at the bottom. Its scope says **This scan** or **About [item] · shares this scan**. The approval heading names the service, then shows the question/task, destination, reach, included fields and counts, omitted items and local retention. **View exact request** reveals the entire copyable body and byte count. **Back to edit** retains the question. **Send to [service]** approves only that draft. |
| Progress and failure | Use one request row from preparation to completion. During delivery show **Waiting for [service] · Stop**; while probing, **Purge is checking [place] · Stop checks**. Show when the provider declined, when Purge rejected an answer, and when Purge refused a particular place. Give an actionable recovery for that stage. A stopped or failed request keeps its question and safely opens a fresh preview on retry. |
| Results | Lead with changes to the user's selection. A warning says **Purge unticked [item]**, gives the reason and offers **View evidence** and eligible **Tick again**. A place shows **Suggested by [service]**, followed by **Purge added it unchecked** or **Purge refused it: [reason]**. Group opinions under one heading with linked items. Answers retain the originating question and provider, an unchecked-prose label and readable expandable text. Keep cleanup actions in the normal scan footer. |
| Outside client | Replace the composer with **Waiting for your outside client** or **Connected**. Show the last shared program/revision and the time of permission. Incoming proposals use the same result cards and Purge verdicts. |
| Keyboard and assistive technology | Order focus from task to draft, confirmation, result and evidence. Return it to the initiating control on dismissal. Results are a named list, e.g. “Assistant results for 7-Zip”. A warning action is named “Tick [item] again”. Tab or list navigation brings off-screen actions into view. Announce a concise status change. Keep full answers and request bodies available for deliberate reading. |

**Evidence and limits.** On the hidden desktop the unmodified release passed all 284 standard walk steps. Extra walks used 1360 × 860 Standard/light and the 1080 × 700 minimum in Bold/dark. In the shortened walks two upstream assertions expected different uninstall transition states; the subsequent scan-ready, preview, warning, retick and suggestion checks passed. `stress/25-review-end-key.png` shows the bottom of the preview reached by keyboard. `stress/26-waiting.png` and `stress/27-stopped.png` show a delayed provider and Stop. `stress/29-long-answer.png` used a long single paragraph; `stress/31-keyboard-card-history.png` used 24 extra answer cards and a Tab cycle that could not reach the older opinion links.

The real Claude and Codex executables each answered one short question through Purge with their default model. Both received only the sample's two synthetic items. Their compatibility checks ran locally. HTTP providers and the bridge were traced in source; offline, busy, refusal and bad-key screens used fixtures. Accessibility names, roles and keyboard routing were checked in source and scripted input; Narrator speech and the composed Windows backdrop were outside the hidden-desktop checks. The scripted runs used an in-memory settings store and disposable outboxes. No real Purge settings or credentials were changed.

## From 0.2.2 (2026-12-03)

1. **Enable the group "tick all" box in Leftovers.** **Done (`DECISIONS.md` 2026-12-12).** User:
   "enable all checkbox". Step 4 first enabled the box across bands but Step 4 fix round 1 (b)
   excluded user-data rows and never-preselected suggestions; the 2026-12-12 user-requested
   reversal removed that exclusion so every group box ticks and clears all selectable non-Tidy-up
   rows (still excluding Protected, refused, kept, report-only, Other-users and Tidy-up rows, and
   preserving review-start preselection and broker security dialogs).
2. **Trace-only rows keep their own tick.** **Superseded (`DECISIONS.md` 2026-12-12).** Verified
   in step 8 (`NewScanner` marks trace-only rows so they stay unticked at review start), but the
   2026-12-12 reversal removed their exclusion from explicit group tick-all. See the batch outcome
   above.

## From the post-1.0 audit, PR #26 reviews (2026-12-11)

1. **Long identifiers outside Details and the receipt are still cut or word-wrapped.** Evidence
   sentences, refusals and notes (`screens/leftovers.rs` ~2015, 2040, 2080) wrap by words only; History
   rows elide filename, parent and reconcile alerts (`screens/history.rs` ~1210, 1226, 1365); Stored-on
   facts and locker outcomes wrap by words (`ui.rs` ~995, `history.rs` ~1388); Storage elides volume
   labels and batch summaries (`screens/quarantine.rs` ~314, 537); the drop preview elides its target
   (`screens/intake.rs` ~82); footprint paths, saved keep rules and waiting-for-consent lines are elided;
   a toast paints one capped line of a long diagnostic. Wanted: dense rows may stay elided if a full
   value is reachable; decision text and expanded detail wrap identifiers anywhere. Two paths that differ
   only at the suffix must be distinguishable where the user decides.
2. **Accessible bounds ignore clips.** Wells inside an opening expander and receipt lines hidden behind the
   footer are registered at full size (`screens/programs.rs` ~1596, `screens/leftovers.rs` ~913,
   `ui.rs` ~410). Intersect the exposed bounds with the visible body; keep the full value.

## Future (unlikely races, deferred by user 2026-12-05)

- Fable's Assistant follow-ups F3 and F4 are deferred here.
  - F3: a scan change while the full-answer dialog is open leaves it with a title and no body. Close `Dialog::Answer` on a scan change (`bins/purge-ui/src/link/assist.rs`, the reset block that closes Preview).
  - F4: an outside-client result that arrives while a direct request is active is grouped into both request cards, because `finish_request` ends the range at the current card count.
- Guard against an external process restoring settings in the same directory during Reset or credential cleanup. Consider moving the verified file to its backup name, publishing defaults without replacement, and denying writes and deletion while checking live credentials.
- At the bridge pipe, recheck revocation, deadline, shutdown, and connection state after validating the disk epoch.
- Pin the MCP client's descriptor directory identity and refuse reconnection after a junction retarget.
- Bind a native folder picker result to the exact dialog that requested it if the caller closes and
  reopens a different scan entry point while Windows is still returning the first selection.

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

## From review (2026-12-12)

1. **Uninstall stepper rows can register with an empty accessible name.** In
   `bins/purge-ui/src/screens/pipeline.rs` (`ui.reg(Id("Step", k as u32 + 1), ..., Role::Entry("StepperHost"), &name, ...)`),
   a row can be declared to screen readers with an empty accessible name when the step label is empty.
   Flagged by a review; not yet checked with a screen reader.

## Fable reviews of 1.1.1 and 1.1.2 (2026-12-12), deferred by user

Both releases reviewed sound; the user put these lows for later.

1. **Counts disagree in a mixed expired user-data dialog.** With 2 items and 1 backup of 2 files the
   instruction and button say 3, the summary says "3 expired items and 2 backup files", the checkbox and
   heading say 4. Wording only; everything deleted is listed. Reachable through Empty quarantine on
   sessions without a scan copy. `bins/purge-broker/src/consent/view.rs:1572-1597`, `:1643-1656`.
2. **One undrawable unit blocks the whole user-data dialog without saying why.** A user-data-only request
   then answers `consent_declined` with no dialog; the reason is only in the consent log. Safe, but the
   user can't tell why the items never delete. `bins/purge-broker/src/purge.rs:492`, `dialog.rs:142`.
3. **Upgrade codes are now Tier-A scan evidence for every MSI program** (#38 fills them from
   Installer\UpgradeCodes; `arp.rs:460-469` → `purge-harvest/src/tokens.rs:190` →
   `purge-model/src/evidence.rs:522`). Guards hold in code; add one MSI app to the next VM run.
4. **Inventory reads walk both HKLM UpgradeCodes trees** (`crates/purge-inventory/src/arp.rs:220-230`),
   thousands of keys with Visual Studio installed. Check first-frame and harvest timing.
5. **A collapsed Leftovers group can tick user-data rows unseen** (`crates/purge-ui-model/src/leftovers/mod.rs:922`).
   Reversible (quarantine). Option: expand the group when its box ticks a user-data row.
6. **The group box re-ticks rows an assistant warning unticked, now including user data**, and drops their
   "Tick again" marker (`mod.rs:949`; pinned by a test). Same as before for ordinary rows.
7. **Pressing a row's checkbox paints the whole row pressed** (`bins/purge-ui/src/screens/leftovers.rs:1821`).
   Deliberate; confirm the look.
8. **The painted hover walk check samples fixed offsets** (`bins/purge-ui/src/script_steps.rs:233-236`);
   derive them from layout constants.
9. **Update pairing misses or over-pairs in rare cases:** a same-major sibling installed while the old one is
   removed outside Purge (non-MSI, or no publisher on the first run after 1.1.0) hides that removal's
   leftover offer; two-part versions under a new key (24.08 → 24.09) still show as removed; a nil upgrade
   code on one side blocks pairing. `bins/purge-engine/src/stdio.rs:351-399`.
