# Rust UI: the port plan (Purge.exe on mdshared-ui)

Decided 2026-11-25 (DECISIONS): the approved mockup (`mockup/rust-ui` at `1225d9a`, worktree
`E:\purge-mockup-wt\ui-rs\mockup`) becomes the real window, 1:1 in look. The Rust UI is `Purge.exe`
from the first release, with WinUI dropped from the installer. Releases are frequent GitHub
pre-releases (`0.2.0-alpha.N`). Background: docs/UI_RUST_ASSESSMENT.md (mapping, gaps, risks).

> The Rust UI is now the sole product UI. References to the WinUI source and migration describe the original plan.

## What the user asked for

- **One look from D1 (refined) and D2 (flow) combined.** D0, D1 and D2 differ mainly in page
  transition, so:
- **Page transition is its own setting**, with more transitions than the mockup had. For example:
  none, fade, slide (D1), the flow transition (D2), slide-up, scale, crossfade with depth. "None" and
  Windows' "Show animations" off both mean no motion.
- **D3 (bold) is a theme choice** next to the combined look.
- **Preset colour themes**, usable in both looks, each in light and dark: accent and surface presets
  (e.g. default blue, teal, violet, amber, rose, graphite) plus "follow the Windows accent".
  Theme mode is system, light or dark. High contrast overrides all of it with the system colours.
- **Every feature in the current build** (the WinUI app in `ui/`). Never-tested features (the AI
  assistant) may be left out. Anything not ported yet shows as "not available yet", never as a
  silent no-op.

## Layout

| Crate | Package | What |
|---|---|---|
| `bins/purge-ui` (bin `Purge` → `Purge.exe`) | UI-SHELL, UI-PAGES | The window: host loop, a11y tree, rail, pages, looks, themes, transitions, settings |
| `crates/purge-client` | UI-CLIENT | Engine over stdio, broker over its pipe, sample engine from fixtures. No toolkit |
| `crates/purge-ui-model` | UI-MODEL-A, UI-MODEL-B | View models: plain state machines, no I/O, no toolkit, `cargo test`able |

The toolkit is a workspace dependency (`mdshared-ui` with `host`, `a11y`; `mdshared-app`) pinned to
main `26d957a`. Before moving it, read `AGENTS.md` (the rules for using the toolkit) and the
toolkit's `docs/CATALOGUE.md` at the new commit. No other new third-party crates without the
coordinator's OK.

| Pin | Since | What the move asked of Purge |
|---|---|---|
| `294d330` | the mockup | (the approved mockup's pin) |
| `f45a71c` | 2026-11-25 | Nothing: no call changed; `anim::page` and `Painter::frame`/`gradient` unchanged, so `transition.rs` and `paint.rs` stay |
| `48eedb8` | 2026-11-28 (purge#11) | Nothing: no deprecation, no changed call |
| `d789e8e` | 2026-11-28 | `TextField::press`, `drag`, `select_word_at` and `Palette::press`, `pointer_move` deprecated. The Programs search field is on `textfield::FieldInput` (host route: drag with edge scroll, double and triple click, Shift+click, the right-click and Shift+F10 edit menu in English); the palette on its pointer route (`pointer_press`, `pointer_motion`, `pointer_release`, `secondary_press`, `key_with_menu`, `text_deadline`/`tick_text`); `Focus(false)` and `Event::PressLost` let go of every held press (`PurgeApp::let_go`, with `Palette::cancel`) |
| `aff4312` | 2026-11-28 | Nothing for `Purge.exe`: the move adds `mdshared_text::fixed_fonts` and `FixedFonts`, `Gfx::with_fonts`, `Face::weight` and `host::Config::fonts` (TOOLKIT_REQUESTS TK-1), all opt-in; `Gfx::new()` lays out as before (`Face::weight` is the same 600/400 it computed inline), no crate version changed in `Cargo.lock`, and nothing was deprecated. The broker's toolkit consent dialog draws with it |
| `f70174e` | 2026-12-01 | No call changed and nothing Purge uses was deprecated. Glyphs are rasterised by DirectWrite by default (toolkit TS6): every text pixel of `Purge.exe` changes, positions and measuring do not; with `MDSHARED_DIRECTWRITE=0` the frames are pixel-identical to `aff4312`'s (settings and programs pages compared). The broker's consent window says `set_directwrite_default(true)` itself, so the caller's environment no longer chooses. `notify` 9 (the toolkit pins `=9.0.0`) needs Rust 1.91: the workspace's `rust-version` is 1.91. Taken from the toolkit: `controls::number::NumberField` (backdrop strength), `table::check_column`/`check_box`/`check_hit`/`draw_check` (the programs list), `segments` for Look and Theme. `settings::Form::inline` not taken (DECISIONS 2026-12-01) |
| `56dbab1` | 2026-12-04 | No call changed, nothing Purge uses was deprecated, and `Cargo.lock` changed the three toolkit crates only. New and taken (one commit each): `rail` (TK-2), the fourteen glyphs (TK-3), `scroll::BarPointer` (TK-4), the popup nodes of `a11y` (TK-5). Changes of default behaviour: a focused `FramedField`, `ComboBox`, `NumberField`, `TokenField` or date field draws a 2 px inner accent glow instead of the bottom accent line (toolkit focus G), none of which `Purge.exe` draws (its fields are `TextField`s in its own frames); an Information fill (`infobar::severity_colors_in`, so Purge's Information chips and Info bars) is no longer the fixed #EEF5FC / #1B2A33 that DESIGN_1_0 "Tokens" lists but that blue moved 0.10 / 0.12 of the way the accent is from the toolkit's own accent (with Violet in Dark #262533), the edge and ink still the accent's (toolkit infobar F, mdmail's report): seen in the walk's frames, not overridden: accepted as an interim (DECISIONS, pin move fix round 1 (a)) until the toolkit's fixed-fill opt-in TOOLKIT_REQUESTS TK-25 (Purge cannot keep the old fill in the toolkit's Info bars without one); the Menu key comes as `Event::MenuKey` instead of a nameless `Event::Key`; the host writes a frame's pixels under a native child that moves before it moves (Purge has none). The broker's consent dialog compiled unchanged; of the modules it names only `host` (MenuKey, the present report, children), `gfx` (the shadow rewritten as an exact scale, the same pixels at scale 1; blends over chrome as an opt-in) and `overlay` (a dialog footer height as an opt-in) changed |
| `dc4e428` | 2026-12-04 | No call changed, nothing Purge uses was deprecated (no `#[deprecated]` item in `56dbab1..dc4e428`), and `Cargo.lock` changed the three toolkit crates only. The range adds `slider::draw_progress_with` and `ProgressLook` (TK-8, PR #227), `gfx::Hatch`, `Painter::hatch`, `stroke_path_dashed`, `frame_dashed` and `tokens::hatch_ink` (TK-12, PR #224), and mdmail's combo input and richtext layout (PRs #223, #226), which Purge does not use; overlay, flyout and host are unchanged. The broker's consent dialog is built from this commit too (check-deps `TOOLKIT_COMMIT`, review S9); it names nothing new. TK-8 and TK-12 are taken by Programs step 3 |
| `d94c7f2` | 2026-12-04 | No call changed, nothing Purge uses was deprecated (no `#[deprecated]` item in `dc4e428..d94c7f2`), and `Cargo.lock` changed the three toolkit crates only. The range adds TK-7's header tick (`check::draw_tick_mixed`, `draw_tick_state`, `draw_tick_state_animated`, `checkbox::State::toggled`, `table::draw_header_check`, `header_check_hit`, `HeaderStyle::skip_untitled_edges`, `a11y::set_sort`; PR #225), TK-9's status chip (`controls::display::StatusBadge`, `StatusTone`, `status_badge_width`, `draw_status_badge`; PR #228), TK-11's `treemap` and `a11y::tile_list` (PR #236), TK-14's scrim and `overlay::Sheet` (PR #232), TK-20's `stepper` and `a11y::live_text` (PR #237, for plan step 4), and mdmail's richtext block drawing and movement (PRs #229, #231), which Purge does not use. Changes of default behaviour: text styled italic in a face with no italic now leans (parley's synthetic skew, toolkit `e6d0eb1`; upright text is pixel-identical), and Purge draws no italic; the labelled `CheckBox`'s mixed bar is the same rectangle, now from `check::mixed_bar`. The broker's consent dialog is built from this commit too (check-deps `TOOLKIT_COMMIT`, review S9); of the modules it names `a11y`, `check` and `overlay` only gained items, and it names nothing new. TK-7, TK-9, TK-11 and TK-14 replace Programs step 3's seams, one commit each |
| `26d957a` | 2026-12-04 | No call changed, nothing Purge uses was deprecated (no `#[deprecated]` item in `d94c7f2..26d957a`), and `Cargo.lock` changed the three toolkit crates only. The range adds TK-10's counts on selector-bar options (`segments::Segment`, `with_count`, `bar_width_with`, `selector_rects_with`, `draw_selector_with`, `draw_selector_animated_with`; PR #230), TK-25's fixed Information fill (`infobar::InfoFill`, `InfoBar::info_fill`, `severity_colors_with`; #240), `feed::Feed` (#249), `flyout::popover` with a returning focus scope (#248), the host's per-frame present report (`Presented`, `App::presented`; #256) and a native child's opt-out of the #215 reveal (#239). Default behaviour is unchanged (the Information fill stays the accent tint unless opted in, which Purge does). The broker's consent dialog is built from this commit too (check-deps `TOOLKIT_COMMIT`, review S9); of the modules it names `a11y`, `focus` and `host` only gained items, and it names nothing new. TK-10 and TK-25 are taken by Uninstall step 4, with TK-20's stepper and `feed` |
| `34a3da2` | 2026-12-05 | From `1992c25`, nothing Purge uses was deprecated and the lockfile changed only the three toolkit sources. History opts into `Timeline::snap_to_columns` and calls `finish_wheel` after an idle deadline (PR #272). Quarantine uses `InfoBar::set_action_enabled` (PR #273, with stable disabled-action layout in PR #276). History uses `StackLook::height` for the drive bars. Leading-glyph status badges use the toolkit where the mockup asks for them, with the fixed Information token preserved on History's Available badge. See [follow-ups at 34a3da2](TOOLKIT_REQUESTS.md#follow-ups-at-34a3da2) |
| `53e4009` | 2026-12-05 | From `34a3da2`, the lockfile changed only the three toolkit sources and the range adds no deprecations. History adopts the final timeline snapping and glide behavior (PRs #279, #284 and #286), finishing discrete notches immediately and precision gestures after 120 ms idle. History's Available and Quarantine's Restorable use `StatusBadge::info_fill(InfoFill::Fixed)` (PRs #282 and #288). The model bars use `InfoBar::action_rect` with clipping to obtain disabled Review bounds (PR #283 and `09276e2`). The range also adds timeline drawing and dropdown-focus opt-ins and updates hosted TextArea menus. The broker's consent dialog uses the new pin with its existing calls. See [follow-ups at 53e4009](TOOLKIT_REQUESTS.md#follow-ups-at-53e4009) |

At `d789e8e` the toolkit also has `Cx::set_backdrop_veil(Option<u8>)` and `frost::Frost::set_veil`
(roadmap X11), one veil for the whole frosted chrome. Purge's `glass.rs` keeps its own keying: it
needs two veils (chrome and the raised page layer) and the contrast clamp, so the host's single veil
would lose the second layer. The faster region blends and new page effects (X12) are still open
(`PageEffect` is Crossfade, SlideFade and Push), so `transition.rs` and `paint.rs` stay. `Gfx` has
a fixed font list from `aff4312` on (`Gfx::with_fonts`, TK-1), used by the broker's consent dialog only.

## Contracts between the packages

- **Types on the wire are `purge-rpc`'s** (`purge_rpc::methods`, `purge_rpc::frame`). No hand-written
  DTO copies; if a type is missing in `purge-rpc`, add it there (with its schema test) rather than in a
  UI crate.
- **purge-client** exposes:
  - `EngineClient`: starts `purge-engine --stdio` (the port of `Stdio/EngineProcess.cs` +
    `StdioEngineClient.cs`: suspended start in a KILL_ON_JOB_CLOSE job, two inherited pipes, reader
    thread, id correlation), typed calls over `purge_rpc::methods`, notifications.
  - `BrokerClient`: the port of `Broker/*.cs` (launcher with `ShellExecuteExW("runas")`, random pipe
    name, `SECURITY_IDENTIFICATION`, server check, NDJSON, history/leftovers/stored-leftovers calls,
    the fingerprint store).
  - `SampleEngine`: the port of `Fake/FakeEngineClient.cs` and its sample JSON, for `--sample`.
  - Delivery: results and notifications arrive as a `ClientEvent` enum on a
    `std::sync::mpsc::Sender<ClientEvent>` given at start, plus a `wake: Arc<dyn Fn() + Send + Sync>`
    called after each send, so the UI loop wakes. Every call has an id; cancellation where the C# had it.
  - Engine and broker behind one trait each, so the UI and the models' tests can use a fake.
- **purge-ui-model** models take `purge_rpc` values in and give view state and request enums out;
  they never block, spawn or touch the toolkit. Their tests are the ports of `ui/Purge.Client.Tests`.
- **purge-ui** owns the loop, the drawing, the a11y tree and the wiring of client events into
  models.

## AutomationIds (the VM rig depends on them)

The a11y nodes carry the WinUI `x:Name`s the rig scripts find (`vm/guest/m3-e2e-ui.ps1`,
`m3-clean.ps1`): `ProgramList`, `UninstallButton`, `DUninstallButton`, `NavQueue`, `NavLeftovers`,
`MoveButton`, `MoveText`, `FooterCount`, `WaitingTitleText`, `WaitingCodeText`, `ResultTitleText`,
`ResultDetailText`, `UndoAllButton`, `UndoTitleText`, `UndoDetailText`, `EmptyTitle`, `InfoBarHost`,
plus ids for dialog buttons (below). The rig's lookups (`vm/guest/m3-e2e-ui.ps1`, `m3-e2e.ps1`,
`m3-clean.ps1`, `m3sec.cs`) take both the WinUI shapes and these; `vm/guest/tests/ui-a11y-probe.ps1`
runs them against `Purge.exe --sample` on the host (PASS / FAIL / BLOCKED on a package). Rerun it as
pages land.

What the rig relies on (UI-RIG, 2026-11-25):

- **Dialogs.** An open dialog is one node `ContentDialog` (UIA Window, IsDialog, modal; the rest of the
  window is hidden from UIA while it is open). Its buttons have ids of their own, never WinUI's template
  parts: the rig finds a dialog button by id **and** name and refuses two.
  - The uninstall confirmation: `ConfirmUninstallButton` "Uninstall", `ConfirmNotNowButton` "Not now",
    `ConfirmCheckAgainButton` "Check again"; `DialogTitle` "Uninstall <name>?" (whole, not elided);
    `ConfirmStep_1`..`_5`, the step lines as text, where step 2 names the route: exactly
    "2. Run its uninstaller as administrator" or "2. Run its uninstaller at your level";
    `QuietSwitch` (Toggle) and `RestorePointBox` inside the dialog.
  - Every other dialog: `DialogPrimaryButton`, `DialogSecondaryButton`, `DialogCloseButton`, named by
    their labels. The first-elevation explanation is `DialogPrimaryButton` "Continue" (the rig focuses
    it and the host presses it with a real key) and `DialogCloseButton`.
- **Program rows.** `ProgramList` is a UIA List (Selection, multi-select) with every row in the tree
  (no Scroll pattern needed); a row is a ListItem named "Name, Publisher, Size" (SelectionItem,
  ScrollItem). The rig selects the one row whose name starts with "<name>, ", checks that it is the
  only row selected, and that `DName` (the details pane, whole name) says the name. Keep that label
  shape, or give rows an AutomationId the rig can know (e.g. from the engine's program id) and say so
  here.
- **Text.** A Text's name is its whole text, also where the drawing elides it (`Ui::say_whole`). A bar
  (`InfoBarHost`, `InfoBarHost_n`) is one Text named "Title Message"; the rig matches a bar text as
  that Text's title or message (`Test-E2eSaid`), so keep the title and message wording the WinUI app
  had ("You cancelled the Windows prompt.", "Not started.", "The uninstaller failed.", "Some parts
  remain", "Nothing was moved: the prompt was cancelled.", ...).
- **Rail.** `NavPrograms`..`NavSettings` are tabs (SelectionItem only; the rig falls back to it).
- **Window.** The rig takes the process's top-level element of control type Window (the process also has the winit
  event target and the input indicator panes at the top level). `ConfirmUninstallButton` is disabled for `ARM_DELAY`
  after the dialog opens; the rig waits for it enabled (host probe, 2026-11-28).
- **Forced removal (M4-FORCE-UI, docs/M4_PLAN.md F1 and F2).** Programs: `DForceRemoveButton` "Force
  remove…" under (D1: beside) `DUninstallButton`; `DNoUninstallerText` with "No uninstaller is registered." or
  "Its uninstaller is missing." when the entry has no command or the broker found its file gone (then
  `DUninstallButton` is disabled with that sentence as its description); `ForceFolderButton` "Force remove a
  folder…" on the toolbar. The dialogs are `ContentDialog` with `DialogTitle` ("Force remove <name>?" / "Force
  remove a folder"), `DialogText`, the tick box `ForceUnderstandBox` (CheckBox), `DialogCloseButton` "Not now"
  (where the keyboard starts; the folder dialog starts in its field) and `DialogPrimaryButton` "Force remove"
  (disabled until the box is ticked and `ARM_DELAY` has passed); the folder dialog adds `ForcePathField` (Edit),
  `ForceBrowseButton` "Browse…" and `ForcePathError` (a Text, only when there is an error). The Uninstall page
  keeps `StepperHost` and `Step_n`; step 2 of a program's forced removal is "2. Uninstaller not run (forced
  removal): Skipped.", and a folder's run has the two steps "Reading the folder" and "Finding leftovers". The
  Leftovers page's forced bar reads "Nothing is ticked for you. You chose a forced removal, so nothing is ticked
  for you."; a program Windows Installer still lists gets a second bar "Windows Installer still lists <name>;
  its registration is kept. Use Uninstall to remove it.".
- **Records and external scans (M4-EXT-UI, docs/M4_PLAN.md F3).** Settings: the card `CardRecords` (a Text named
  "Programs Purge has recorded") under "Records", with `RecordStateText` ("142 of 151 programs recorded", from the
  fingerprint-store probe before a run; "· last on 28 Nov" added from `fingerprints.state` after one; "Recording is
  not available yet in this version." when the broker says so), `RecordNowButton` "Record now" (the
  first-elevation explanation and the Windows prompt), and while a run goes on `RecordCancelButton` "Cancel" in its
  place with `RecordProgressText` (the broker's "Recording 37 of 151: <name>") and `RecordProgressBar` (Progress).
  The run's bar is `InfoBarHost` in the card ("Recorded 9 programs. …", "Recording stopped. …", "Not available
  yet. …"), closed by `RecordBarClose`; the programs it could not record are `RecordFailedText_n` ("<name>:
  <reason>", at most five, then "and N more"), and what the run as a whole met (`RefreshResult.warnings`) is `RecordWarningText_n` under "Notes of the run (n)", listed the same way. `RecordAutoSwitch` is absent until the broker records on its own
  (M4-PREHARVEST step 2). Programs: the one-time bar `InfoBarHost_n` "Purge can find leftovers of a program removed
  outside it only if it recorded the program first." with `BarButton_1` "Record now" (opens Settings) and
  `BarClose_1`; once either is used it never shows again (`records_bar=seen` in `ui-settings.ini`). A removed row
  with a record keeps `RemovedCheck` "Check for leftovers"; one without has no button and says Purge did not record
  it. Leftovers: an external scan's mode line is "External scan" and its bar reads "Removed outside Purge. This
  list comes from what Purge recorded of it before it was removed." (the wire has no record date yet).
- **Settings that work (M4-SETTINGS, docs/M4_PLAN.md F7).** Settings, under "Uninstalling": `PrefQuietSwitch`
  (Toggle, "Prefer quiet uninstall"), `PrefRestorePoint` (ComboBox: "Off", "High-risk changes only (default)",
  "Always"), `PrefAfterUninstall` (ComboBox: "Scan for leftovers", "Ask"), `PrefWeakSwitch` (Toggle, "Show weak
  matches"); `PrefOtherProfilesSwitch` is absent until the broker serves `other_profiles` (M4-PROFILES,
  `prefs::OTHER_PROFILES_SERVED`). About: `AboutBaselineText` ("Windows baseline: …"). With "Ask" the Uninstall
  page, once the uninstaller has run, shows the bar "The uninstaller has finished. …" with a `BarButton_n` "Find
  leftovers" and no close button. Quarantine: `EmptyQuarantineButton` "Empty quarantine…" (disabled while nothing
  is held); its confirmation is the broker's own purge dialog.
- **Leftover rows of M4 (M4-LEFTOVERS-UI, docs/M4_PLAN.md F4 to F6).** Leftovers: a click (Invoke), Space or
  Enter on `Item_n` ticks or unticks that row and keeps the other ticks; a row that cannot be ticked (kept,
  report-only, another user's, protected, refused) only comes into the detail pane; the arrows move without
  ticking. Groups: "Tidy-up" (closed at first, no `GroupTick_n`), then the sections "Protected", "Report only" and
  "Other users" (rows sorted by user, each named "In <user>'s profile"). A kept row's chip is "Kept" and its name
  says "kept". The detail pane adds `DNote_n` (another user's, "Kept by your rule", new kind of leftover, knowledge
  pack, Tidy-up), for a report-only row whose place Windows has a page for `DHintText` and the link
  `DHintSettingsLink` "Open Settings" (Windows Security, Network, Apps, Default apps), and
  `KeepAlwaysButton` "Always keep this" for a row that can be kept. Settings, under "Leftovers": the card
  `CardKeep` "Always keep" with `KeepRuleList` ("n rules", or why there are none), `KeepRuleText_n` ("Folder ·
  C:\…") and `KeepRuleRemove_n` "Remove"; the card `CardPacks` "Knowledge packs" with `KbPackList` ("n packs") and
  `KbPackText_n` ("<title> · version <v> · <programs>", from `kb.list`).
- **The level (UI-LEVEL, DECISIONS 2026-12-02).** A `Purge.exe` started as administrator by the desktop's user
  starts itself again at the user's level through Explorer (`--level-restarted`, never twice) before its engine
  starts; no check under `--sample`, `--script`, the bench, `--seconds` or `--shot`. When that is not possible
  Programs shows the bar `InfoBarHost_n` (after the engine notice and the records bar) with `LevelRestartButton`
  "Restart normally" (only for Purge above the desktop of its own user) and `LevelDismissButton` "Dismiss". On the
  Uninstall page the engine's level refusal is the bar "The uninstaller was not run. <sentence>" with a
  `BarButton_n` "Restart normally" (for `above_shell`) and its close, never the engine's message and no "Start over".
- **Assistant (M6-UI).** Settings: `OpenAssistantSettings` jumps to `CardAssistant`; modes are
  `AssistModeOff`, `AssistModeLocal` and `AssistModeOnline`. `AssistServiceBox` opens the saved services
  (`AssistSavedService_<id>`) and provider presets (`AssistAddService_n`). Edit `AssistServiceNameField`,
  `AssistAddressField` and `AssistModelBox`; `AssistApply` saves, `AssistUse` selects, `AssistRemoveService`
  removes. CLI entries add `AssistFindCli`. `AssistKeyField`, `AssistKeySave`, `AssistKeyRemove` and
  `AssistKeyState` manage the key. `AssistTestButton` (or `AssistTestStop`) and `AssistTestText` show the
  model-list request and result; `AssistModelOption_n` picks a returned model. `AssistPreviewSwitch` is
  locked on. `OpenOutboxButton` opens the outbox.
- **Assistant on Leftovers.** `AssistantToggle` opens `AssistantPane` with `AssistHeadText`,
  `AssistPrivacyChip`, `AssistModelText`, `AssistStateText`, `AssistReviewButton`, `AssistLookButton`,
  `AssistPromptField`, `AssistSendButton`, `AssistStopButton`, `AssistOpenSettings` and `AssistOutboxLink`.
  The selected item's `DAskButton` asks about it; `DAssistNote` is a fixed sentence, and `AssistBadge_n`
  is “AI” or “Suggested”. Cards are `AssistCard_n`, with `AssistOpinionItem_n` and `AssistRetick_n`.
  Consent and both previews use `ContentDialog`, `DialogTitle`, `DialogPrimaryButton` (“Allow” / “Send”,
  armed 400 ms after first draw) and `DialogCloseButton` (“Not now” / “Don't send”). The full destination
  wraps in `AssistDestination`, with `AssistDestinationModel` for a command-line client. The body scrolls.
  `AssistPreviewText` is the exact read-only body,
  `AssistPreviewSize` its UTF-8 byte count, and `AssistCopyBody` copies it. A model-list preview exposes
  its empty body in `AssistTestPreview`. The outbox has `OutboxList`, `OutboxEntry_n`, `OutboxBack` and
  `ClearOutboxButton`; open entries reuse `AssistPreviewText`. Outside client controls are M6-MCP's.
- **Still owed by UI-PAGES** (the probe's BLOCKED lines): the broker consent wait page
  (`WaitingTitleText` "Confirm ... in the Purge security prompt." and `WaitingCodeText`; today
  `WaitingTitleText` is the leftovers scan wait), the first-elevation dialog, the cancelled / error /
  declined bars, `InfoBarHost` on Programs, "exit code N" in the pipeline's step details, and the
  medium route line.

## Packages and order

Wave 1 (parallel, each on its own branch from `ui/rust` in its own worktree):

1. **UI-SHELL** (`bins/purge-ui`): move the mockup's shell into the bin (host loop, a11y, rail, page
   host, title bar, launch markers, `--theme`/`--page`/`--sample` flags, panic hook and watchdog),
   build the look system (combined D1+D2 look, Bold look, colour presets × light/dark, transition
   setting with the new transitions, HC), settings persisted under `%LOCALAPPDATA%\Purge`, the full
   Settings page, the manifest and VERSIONINFO (`bins/versioninfo.rs`). Pages keep the mockup's drawing
   fed by placeholder data until wave 2.
2. **UI-CLIENT** (`crates/purge-client`): as above, with tests (the ports of `StdioEngineClientTests`,
   `BrokerClientTests`, `BrokerHelloTests`, `BrokerPipeTests`, `EngineLinkTests`). Security-relevant:
   Fable review before merge.
3. **UI-MODEL-A** (`crates/purge-ui-model`: `programs`, `pipeline`): `Model/*.cs` (Inventory,
   ProgramRules, ProgramEntries, RegistryLabel, Forecast), `Views/ProgramRow.cs` logic,
   `Pipeline/*.cs` (UninstallPipeline, UninstallQueue, RemovedLeftovers), with their tests.
4. **UI-MODEL-B** (`crates/purge-ui-model`: `leftovers`, `history`, `vault`): `Views/Leftovers/LeftoversModel.cs`
   and `LeftoversRow.cs`, `Model/Leftovers.cs`, `Views/HistoryModel.cs`, `Views/VaultModel.cs` and
   `VaultRows.cs`, `Shell/LeftoversNavigator.cs`/`LeftoversRequest.cs` logic, with their tests.

Wave 2: **UI-PAGES** (each page wired to models and clients: Programs with icons via `icon.batch`,
Uninstall + consent flow, Leftovers, History with undo, Quarantine, first-elevation and cancelled
bars), **UI-SHIP** (installer and release workflow build `Purge.exe` from `bins/purge-ui` instead of
`dotnet publish`; the rig's UI scripts updated; WinUI dropped), then the VM UI e2e and the launch
bench, then the a11y pass.

Pre-releases: the first once the shell runs the real engine with the Programs page, then one per
working page or fix batch.

## Rules for every package

- Worktree and branch are your own; never push, never touch `main`/`baseline` or the main checkout
  (`C:\Users\kaank\Desktop\uninstall\purge`). The coordinator merges.
- `CARGO_TARGET_DIR=E:\purge-target\ui` (shared, cargo locks it), `CARGO_HOME=E:\cargo-home`. Disk is
  tight: no other target dirs, no copies of build output.
- Gates before you hand back: `cargo fmt --all -- --check`, `cargo clippy -p <your crates> --all-targets
  -- -D warnings`, `cargo test -p <your crates>`.
- Never use VirtualBox or VBoxManage (VM runs are in progress). No new third-party crates without asking.
- Match the repo's conventions (docs/CONVENTIONS if present, the existing crates' style: doc comments
  that say why, no `unwrap` outside tests, errors as `thiserror` types).
- Commit on your branch in small commits with clear messages; end each message with the attribution
  lines you are given.
