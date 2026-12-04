# VM run: closing Leftovers holders (close-lockers-1)

Observation run of `feat/close-lockers` at product commit `b5318e1` (binaries: Purge.exe `a067cc45`, purge-broker.exe
`f6099ef1`, purge-engine.exe `bc1875d3`, purge-mcp.exe `07109f30`, hashes checked on the laptop and again by the rig before
every run). VM `Inbound-Win11-Test`, Windows 11 26100 (Enterprise eval), restored from `rig-base` for every run, powered off
and restored to `rig-base` at the end. UAC prompts were silent (ConsentPromptBehaviorAdmin=0); Purge's own security prompt was
answered by the rig (Next, tick, primary). No product code was changed. Date: 2026-12-03.

Evidence root on the laptop DESKTOP-K1F333G: `E:\purge-evidence\close-lockers-1\`. Each run folder holds `host.log`, one
`<phase>.log` and screenshot per phase and `guest\out\<phase>\` with the plan, the broker's result, the run journal
(`execute-journal.jsonl`), fixture traces and service state. Rig: `vm/rig-close-lockers.ps1`,
`vm/guest/close-lockers.ps1`, `vm/guest/close-lockers-fixture.cs`, `vm/close-lockers-files.iss`, and `close_lockers_plan` in
`vm/guest/m3rec.cs`.

| Run | Phases | Used for |
| --- | --- | --- |
| `smoke-5` | apps | check 2 (holder kinds) |
| `run-A` | services, watchdog, systemroot, restart-same/binary/start/folder, dependent | checks 1, 3, 4, 5 |
| `run-B` | writable, late, decline (crash, single-file, undo-before and cap there are superseded) | checks 6, 7 |
| `run-C2` | crash, single-file | checks 8, 11 |
| `run-D` | undo-before, cap, undo-stage, reboot, undo-after | checks 9, 10 |
| `run-E` | msi | check 1, real vendor |
| `run-F` | apps, systemroot, crash with HEAD `89472a0` (rerun after fixes F1 and F3) | checks 2 and 8 again |
| `smoke-1..4`, `run-C`, `acl-*` | rig bring-up only (not product evidence) | |

## Results

| # | Check | Result |
| --- | --- | --- |
| 1 | Services within the budgets, watchdog | **PASS (synthetic vendor); MSI Center not-run** |
| 2 | RM type and status by holder kind | **PASS after fix `735270c` (run-F); first run FAIL for the hung holder (F1)** |
| 3 | `ImagePath` spelling | **PASS quoted and unquoted; `%SystemRoot%` partial** |
| 4 | Restart between consent and dispatch | **PASS** |
| 5 | Active dependent | **PASS, with the STOP count shown only by the journal** |
| 6 | PID reuse, new holder after consent | **new holder PASS; PID reuse not-run** |
| 7 | Writable tree | **PASS** |
| 8 | Broker killed mid-shutdown | **PASS after fix `89472a0` (run-F); first run showed `attempting` (F3)** |
| 9 | Undo of a boot-time move | **PASS before and after reboot** |
| 10 | Holder list over the cap | **PASS** |
| 11 | Single file in a shared folder | **PASS** |

### 1. Services, budgets, watchdog
Synthetic vendor `PCR-Vendor`: three services whose binary is `PurgeCloseHolder.exe` in the selected folder and which hold
`rig-data.dat`: `PCRQuoted` and `PCRUnquoted` stop at once (fixture trace `SERVICE_STOP_ENTER` and `RETURN` 3 ms apart);
`PCRSlow` takes 14 s to stop. Journal: two `graceful`, `PCRSlow` `unresolved` ("Windows did not confirm the service stopped
before the deadline"). Execution took 12.07 s from `execute_start` to `execute_complete` (10 s holder budget plus the others),
well under the 60 s cap. `PCRSlow` stopped on its own at 14 s; the folder stayed held (`HeldRetry`), nothing was moved.
So: **2 of 3 services stopped within budget, the third is reported unresolved at the 10 s budget.**
Watchdog (`watchdog` phase, 2 services): a job restarted `PCRWatchTarget` 0.34 s after it saw the stop (04:40:37.06 stopped,
04:40:37.40 `RESTARTED`). The product recorded `unresolved` "Windows accepted the stop and the service is running under a
different PID", sent no second STOP and left the folder held. **A watchdog restarts the service before the move, and the
product reports it and does not move the folder.**
Evidence: `run-A\guest\out\services`, `run-A\guest\out\watchdog`.
MSI Center: the official installer (Authenticode valid, MICRO-STAR INTERNATIONAL, 2.0.76.0, SHA-256 `3D344281...4A6D`) exits 0
but only provisions an Appx bundle: no service and no uninstall entry exist afterwards (`run-E\guest\out\msi\services.json`
and `inventory.json` are empty). The vendor's services need the store app to install more at first launch. **Not-run**;
the synthetic vendor stands in. A real run needs the app launched with internet access in the VM.

### 2. Restart Manager type and status by holder kind
First run on `b5318e1`; the rerun on `89472a0` is below. All five fixtures hold `rig-data.dat` in a user-writable tree, same user, medium integrity (`smoke-5\guest\out\apps`):

| Holder | RM type | before | after graceful | Disposition | Alive after |
| --- | --- | --- | --- | --- | --- |
| window | 1 (main window) | 1 | 2 | graceful | no |
| console (`AllocConsole`) | 1 | 1 | 2 | graceful | no |
| Save dialog open | 1 | 1 | 2 | graceful | no (`FORM_CLOSING`, then `SAVE_DIALOG_RETURN`) |
| windowless | 0 (unknown) | 1 | 1 | `not_closed`, "Windows error 351", no force | yes |
| truly hung (UI thread asleep) | 1 | 1 | 1 | `not_closed`, "Windows error 351", **no force** | yes |

- Unknown kinds are never forced: PASS.
- Windows-directory program (`systemroot`, a hung fixture copied to `C:\Windows\PurgeCloseLockersRig`): graceful attempt
  only, `not_closed` 351, `force` never attempted, still alive: PASS.
- **First run (`b5318e1`): no holder ended `forced`.** The hung main-window holder ended unconfirmed, see F1.
No `unresolved` case occurred for apps (it occurred for services, check 1).

### 3. `ImagePath` spelling
Quoted (`"C:\...\PurgeCloseHolder.exe" service ...`) and unquoted-with-spaces
(`C:\Program Files\...\PurgeCloseHolder.exe service ...`) both resolved to the selected folder and both stopped
(`run-A\...\services\before.json` shows the exact `ImagePath`, `execute-journal.jsonl` both `graceful`). `%SystemRoot%` form
(`REG_EXPAND_SZ`, `PCRSystemRoot`, image under `C:\Windows\`): the service was refused as "outside the selected
administrator-only items" and kept running, so the spelling parsed but no stop is demonstrated for it. A pass for that form
needs a service whose image is in the Windows directory and also inside a selected item, which the product protects.
Partial.

### 4. Service restarts between consent and dispatch
After the prompt was shown and before the press, the rig stopped the service and started it again (new PID):
- same binary, same folder, same start type (`restart-same`): stopped, item `Done` (journal `graceful`, new PID recorded).
- other binary in the same folder (`restart-binary`): `not_closed` "The running service image differs from its approved
  binary"; service kept running.
- different folder (`restart-folder`): the same refusal.
- start type Manual to Automatic (`restart-start`): `not_closed` "The service configuration or its protected binary path
  changed".
PASS. Evidence: `run-A\guest\out\restart-*`.

### 5. Active dependent
`PCRdependent` with a running dependent service started after consent: journal has one `attempting` and one `not_closed`
"Windows refused the stop because a dependent service is running"; both services still running; the dependent was
`not_closed` "This holder was not on the approved list". There is no retry record. The rig has no SCM-side counter, so "exactly
one STOP" rests on the journal (one attempt record, one outcome); the fixture trace of a refused stop stays empty.
Execution took 1.7 s.

### 6. Substitution
Late holder (`late`): a second instance of the fixture opened the file after consent. The consented instance was closed
(`graceful`), the late one stayed alive and is recorded `not_closed` "This holder was not on the approved list". PASS.
PID reuse: **not-run**; reusing a PID inside the second between consent and dispatch is not reliably producible on a VM.
The creation-time binding is only unit-tested.

### 7. Writable tree
Files in `%LOCALAPPDATA%` of the user. Medium same-user window holder: closed (`graceful`). Elevated holder of the same
file: `not_closed` "Closing this holder requires a file in a folder writable only by administrators". A service holding it
(session 0, other session): the same refusal, still running. PASS. Evidence: `run-B\guest\out\writable`.

### 8. Broker killed mid-shutdown
`PCRCrash` (20 s stop delay). The rig killed the broker 9.3 s after approval, as soon as the service trace showed
`SERVICE_STOP_ENTER` (`run-C2\guest\out\crash\broker-killed.json`). `history.get` of the session showed `state: "Open"`, the
item `Skipped/NotAttempted` and one `locker_actions` entry with `disposition: attempting` and no end (`resume\history-before.json`);
`journal.pending` listed the session. `journal.resume` completed the session (`HeldRetry`, `Committed`); the journal has no new
locker record, and the service PID (7440, restarted by the rig between) was unchanged after the resume. **Resume closed
nothing again.** The word on the wire is `attempting`, not "interrupted": see F3.

### 9. Undo of a boot-time move
Fixture: a shortcut under `...\Start Menu\Programs\PurgeCloseBoot` held by a windowless (unclosable) program. See the
environment note for why the Start Menu had to be changed. Execute: `pending_reboot: 1`; `PendingFileRenameOperations`
gained the pair `PurgeClose-boot-undo-before.lnk` to `Quarantine\<session>\000001\...` (`run-D\...\undo-before\executed.json`).
- Before reboot: `undo.run` returned `complete`; the pair was gone from the registry and the file was in place with the same
  SHA-256 (`undone.json`).
- After reboot (`undo-stage`, reboot, `undo-after`): the file was gone from the Start Menu (`after-reboot.json`
  `exists:false`), `history.get` showed `PendingReboot confirmed:true`, `undo.run` returned `complete` and the file was back with
  the original SHA-256 `FDBCEAFA...C099`. PASS.

### 10. Holder list over the cap
97 windowless holders on one shortcut (the cap fixture). The plan listed all 97 with the refusal "The security prompt cannot
show the complete holder list. Locked files will use the restart fallback." Execution recorded no locker action, all 97
processes were alive afterwards (`after.json` 97/97) and the file was registered for the boot move (`pending_reboot: 1`,
`executed.json` pair). PASS. Evidence: `run-D\guest\out\cap`.

### 11. Single file in a shared folder
A service whose binary is `PurgeCloseHolder.exe` in the same Start Menu folder holds the selected shortcut. The plan lists it
only as a refusal ("Closing this holder requires a file in a folder writable only by administrators"); no locker action
ran, the service kept running and the item stayed held (`run-C2\guest\out\single-file`). A service whose own binary is the
selected file was not tested (see Gaps). PASS for "not offered".

## Rerun after the fixes (run-F, product `89472a0`)
Binaries built from HEAD through `tools/pc/pc.sh` (one cargo at a time) and copied with SHA256SUMS, hashes verified on the
laptop and again by the rig: Purge.exe `e88ca01c`, purge-broker.exe `f8c80aea`, purge-engine.exe `ac7a77a9`, purge-mcp.exe
`ffbd3a4f`. Evidence: `run-F\guest\outpps`, `systemroot`, `crash`.

**Check 2 (apps case, hung window app).** PASS. The hung main-window holder (type 1, status 1) got the graceful request, RM
returned error 351 with status still 1, and the journal then holds `attempting force:true` and `forced`, both with
`restart_manager: {application_type:1, before:1, after_graceful:1, graceful_error:351}`; the process is gone. The same
record is in the broker's reply (`consent-result-1.json`). Regression, same run:
- windowless (Unknown, type 0): `not_closed` "Restart Manager could not ask this kind of program to close", `graceful_error:351`,
  no `force:true` record, still alive. Never forced.
- Windows-directory holder (`systemroot`, type 1 hung fixture under `C:\Windows\PurgeCloseLockersRig`): `not_closed` "Purge
  cannot force a program in the Windows folder to close", no `force:true` record, still alive. Never forced.
- window, console and Save-dialog holders closed gracefully as before; the service of that case stayed refused ("outside the
  selected administrator-only items").

**Check 8 (crash case).** PASS. The broker was killed 8.4 s into approval at the service's `SERVICE_STOP_ENTER`
(`broker-killed.json`). Before resume History still reported `attempting`/`Open` (the live state; `resume\history-before.json`).
After `journal.resume` the journal has the new record `disposition: {kind:"interrupted"}` for the attempt, then `done HeldRetry`
and `commit` (`resume-journal.jsonl`), and `history.get` returns `locker_actions[0].disposition.kind = "interrupted"` with
the session `Committed` (`after-resume\history-before.json`). The service kept the same PID (3544) before and after the resume
and no further `attempting` record exists: nothing was closed again.

## Findings
(F1 and F3 are fixed, see the rerun above; F2 is answered: Windows' default, kept as a refusal; see the 2026-12-04 note under F2)

- **F1 (product, check 2): a truly hung program is never forced. FIXED in `735270c`, verified in run-F.** On build 26100 `RmShutdown` returns error 351
  (`ERROR_FAIL_SHUTDOWN`) and the status after the request is `1` (registered) without the error-on-stop bit.
  `graceful_outcome` in `crates/purge-win/src/rm.rs` only returns `AskedStillRunning` (which leads to the forced pass) when
  `answer.is_ok()` or that bit is set, so the result is `Unconfirmed` and the executor does not force. The prompt tells the user
  "Unresponsive programs may be forced to close". Hung holder `pid 1812`, journal `not_closed` with `force:false`
  and an `attempting` entry with no `force:true` one. Evidence: `smoke-5\guest\out\apps\execute-journal.jsonl`.
  Needs a coordinator decision: accept (the restart fallback still applies) or
  treat error 351 with a still-running registered target as asked-and-still-running.
- **F2 (environment with product consequence, check 9): shortcuts under the Start Menu cannot take the boot-time move on this
  VM.** `ProgramData\Microsoft\Windows\Start Menu` carries an inherit-only grant of delete rights to the logged-on user (and
  `Public\Desktop` an equivalent one; `acl-3\guest\out\acl\acl.json`). The product judges the item and its ancestors as mutable and
  ends `HeldRetry` (`run-C2\...\single-file`, `undo-before` earlier attempt) instead of registering a boot move. This is a
  base-image property; whether it is Windows' default for the first account is unknown. If it is, a locked Start Menu
  shortcut of the owner's own account never gets the restart fallback. For the boot-move checks the rig removes that grant
  inside the guest (`setup`, record `startmenu-acl-before.json` and `boot-dir-acl.json`); the snapshot restore undoes it.
  **2026-12-04: it is Windows' default for the first account.** On two real installs (the dev PC and the test laptop, both set up
  normally, first account `kaank`), `icacls` shows `kaank:(OI)(CI)(IO)(DE,DC)` on `Public\Desktop` on both, and on
  `ProgramData\Microsoft\Windows\Start Menu` on the PC. Decision (DECISIONS 2026-12-04): keep the refusal. A boot-time move runs as
  SYSTEM, and an ancestor the user can delete or replace lets the path be redirected before the restart; that is the reason the
  check exists. A locked shortcut there ends `HeldRetry` and the user retries after closing the program; the 1.0 Uninstall step
  (plan step 4) words that outcome so it names the reason.
- **F3 (check 8): History reports `attempting`, not "interrupted". FIXED in `89472a0`, verified in run-F.** The RPC record is `disposition.kind: "attempting"` with
  session `state: "Open"`. The UI's wording was not observed (UI tests are out of scope here). Decide whether the data needs an
  explicit interrupted state or the UI maps it.

## Rig notes (fixed in the rig, not the product)
- The broker's start checks need the product's own protected install: setup now builds the rig client from `m3sec.cs` +
  `m3rec.cs` and installs engine, broker, mcp, kb and the client as `Purge.exe` with `install.ps1 -SkipBuild`. The first
  attempt used a bare data-root setup and the broker exited 22 (`store_integrity`).
- `purge-mcp.exe` is part of that install and is now in the payload with its hash.
- The consent prompt has two pages (attention list with Next, then the page with the box and the primary). `m3sec.cs` `press`
  answers a visible `Next` with `ID_NEXT` and `Start-Approval` presses until the dialog is gone.
- The broker-kill trigger watches the fixture's `SERVICE_STOP_ENTER` trace; the journal file cannot be read while the
  engine holds it.
- Roots are created by explicit `if/else` and `return [string]`: the first fixture run had a `True\...` path.

## Gaps
- MSI Center services (installer only provisions an Appx), PID reuse, `%SystemRoot%` stop, and a service whose own binary is
  the single selected file are not-run. The `unresolved` outcome of a service that finished its stop after the budget is shown;
  the forced pass for apps never occurred (F1).
- E: on the laptop: 14.5 GB free before and after; no snapshots were taken.


## Run close-lockers-2 (gaps: PID reuse, expanded `ImagePath`, MSI Center)
Date 2026-12-03. Product `9705022` (release 0.2.2), binaries built through `tools/pc/pc.sh` (Purge.exe `f173c9f0`,
purge-broker.exe `09092807`, purge-engine.exe `630188ae`, purge-mcp.exe `6b65069a`; hashes checked by the rig on the laptop).
Same VM and rig as run 1 (`rig-base` restored for every run, powered off and restored at the end; E: on the laptop 13.8 GB
free before and after). No product code was changed. Evidence root `E:\purge-evidence\close-lockers-2\` on DESKTOP-K1F333G.

| Run | Phases | Used for |
| --- | --- | --- |
| `run-2` | expand-sysdrive, expand-programfiles, systemroot | case B |
| `run-6` | pid-probe (reuse loop alone, no consent) | feasibility of case A |
| `run-7` | pid-control, pid-reuse, pid-reuse-nohold | case A |
| `run-1`, `run-3`, `run-4`, `run-5` | rig bring-up only (see Rig notes), no product evidence | |

| Case | Result |
| --- | --- |
| A. PID reuse, reused process holds the picked file | **PASS** |
| A. PID reuse, reused process does not hold it | **PASS** |
| A. Control (no reuse) | **PASS** (holder closed `graceful`) |
| B. `%SystemRoot%` image outside the selected item | **PASS (refusal still holds)** |
| B. `%SystemDrive%` ImagePath, quoted and unquoted | **PASS** |
| B. `%ProgramFiles%` ImagePath, quoted and unquoted | **PASS** (resolves and stops; no refusal) |
| C. MSI Center real services | **not-run** (not retried, see below) |

### A. PID reuse between consent and press
Rig (`pid-control`, `pid-reuse`, `pid-reuse-nohold` in `vm/guest/close-lockers.ps1`, driver `vm/guest/close-lockers-pidspin.cs`):
a medium same-user window fixture H (`PurgeCloseHolder.exe window`, run from the tools folder so only `rig-data.dat` is held) holds
the one picked file in a user-writable tree. After the consent prompt is shown (the dialog observer saw it) and before the press,
`pidspin.exe` (medium integrity, started through a task) terminates H, then creates the window fixture suspended in batches of
1 to 47, terminating every non-matching process, until a new process gets H's PID. The match is resumed; it opens the picked file
(`pid-reuse`) or another file outside the selected folder (`pid-reuse-nohold`). Then the rig presses approve.
**PID reuse is producible, and fast: Windows hands a freed PID back within milliseconds.**

| Phase | Tries until same PID | Time | Distinct PIDs seen | New process holds picked file |
| --- | --- | --- | --- | --- |
| `pid-probe` (`run-6`, no consent) | 106 | 0.76 s | 106 | yes |
| `pid-reuse` (`run-7`) | 579 | 2.17 s | 432 | yes |
| `pid-reuse-nohold` (`run-7`) | 615 | 2.10 s | 460 | no |

The creation times differ (pid-reuse: original `10:12:35.04Z`, reused process `10:13:02.19Z`); both appear in `reused.json`.
- **`pid-control`:** H alive, approved: `graceful` (RM type 1, `after_graceful` 2), the folder was moved (`Done`), H gone.
- **`pid-reuse`:** the process with the reused PID is **not closed** (still alive after). The journal has two `locker_action`
  records for PID 5076: the reused process (new creation time) `not_closed` "This holder was not on the approved list", and the
  approved original (old creation time) `not_closed` "This instance no longer holds a selected file". The folder item ended
  `HeldRetry`, the picked file still present (user-writable tree: no next-restart move is offered there, product rule from run 1
  check 7). No `attempting` record, nothing forced.
- **`pid-reuse-nohold`:** the reused process is alive and untouched, the original is `not_closed` ("no longer holds a selected
  file"), nothing else holds the folder so the item is `Done` (folder moved); the reused process's own file is untouched.
The creation-time binding is therefore shown on a live system, not only by unit test.
Evidence: `run-7\guest\out\pid-control|pid-reuse|pid-reuse-nohold` (`before.json`, `spin-record.json`, `reused.json`,
`execute-journal.jsonl`, `after.json`), `run-6\guest\out\pid-probe`.

### B. Expanded `ImagePath`
- **`%SystemRoot%` (confirm).** `run-2\guest\out\systemroot`: `PCRSystemRoot` (`REG_EXPAND_SZ`, image `C:\Windows\PurgeCloseLockersRig\...`)
  is `not_closed` "The service program is outside the selected administrator-only items"; still running. The Windows directory
  cannot be inside a selectable item, so this refusal is the expected behaviour. The hung window app from the Windows folder:
  `not_closed` "Purge cannot force a program in the Windows folder to close". Unchanged from run 1.
- **`%SystemDrive%\Program Files\PurgeCloseLockersCases\PCR-expand-sysdrive\PurgeCloseHolder.exe service ...`** as `REG_EXPAND_SZ`,
  quoted (`PCRXsysdriveQuoted`) and unquoted-with-spaces (`PCRXsysdriveUnquoted`), both holding `rig-data.dat` under the selected
  admin-only folder: both resolved to the selected folder, approved, `attempting` then `graceful` (service stop pid recorded),
  both `Stopped` afterwards, folder moved. `before.json` shows `image_kind: ExpandString` and the raw text.
- **`%ProgramFiles%\PurgeCloseLockersCases\PCR-expand-programfiles\...`** (same two spellings): **the same result**, both `graceful`.
  No refusal.
- **Why (code):** the locker stop path does not expand the string itself. `purge_win::scm::stop::Configuration` is built from
  `QueryServiceConfigW` (`crates/purge-win/src/scm/stop.rs:from_config`, `scm.rs:service_config`), which returns the `ImagePath`
  already expanded by Windows with the **system** environment (documented at the top of `scm.rs`, spike
  `query_config_expands_image_path`). `stop/image.rs:drive_path` then only handles the leftover `%SystemRoot%\`, `\SystemRoot\` and
  `%WINDIR%\` prefixes and refuses any remaining `%`. So every variable the SCM knows works here, `%ProgramFiles%` included.
  The narrower list (`SystemRoot`, `windir`, `SystemDrive`, ProgramFiles forms, `ProgramData`, `ALLUSERSPROFILE`) belongs to the
  *service deletion* resolver, `ProgramEnv::from_guard` in `crates/purge-exec/src/act_service.rs:518` (from the run's `GuardEnv`),
  not to closing lockers; a variable outside that list stays unexpanded there and the path is `Unresolved`. The task brief's
  description (machine environment from `GetSystemWindowsDirectoryW` plus Session Manager\Environment) matches neither
  exactly; I did not test a custom machine variable.

### C. MSI Center
Not-run and not retried: the staged official installer (2.0.76.0, MICRO-STAR INTERNATIONAL, Authenticode valid in run 1) is
unchanged, it only provisions a Store (Appx) bundle and the vendor services need the app launched with internet access in the
VM, which the rig does not do. A rerun of the same installer would repeat the empty result. The synthetic vendor stays the stand-in.

### Rig notes (run 2)
- New: `vm/guest/close-lockers-pidspin.cs` (compiled to the tools folder in `setup`), phases `pid-probe`, `pid-control`, `pid-reuse`,
  `pid-reuse-nohold`, `expand-sysdrive`, `expand-programfiles`; service spellings `sysdrive-*` / `programfiles-*` in `New-RigService`.
- `Start-Holder` disposes its `Process` object: a live handle in the rig would keep the dead holder's PID reserved.
- The medium-integrity driver can only overwrite files the rig created and granted: the result files are pre-created with a Users
  modify grant (first attempts `run-3`, `run-4` wrote nothing because the file was deleted again before launch).
- `run-1` hung the guest-control channel (`VERR_DUPLICATE`) after a failed driver start left the phase waiting 11 minutes; its
  evidence was not recoverable. `run-5`: a missing variable shifted the driver's arguments.
