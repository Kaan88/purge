# M5 VM run: the live watch (M5-BROKER open checks)

- Date: 2026-12-03. Branch `m5/vm-run` from `ui/rust` a5be9a9 (0.2.0-beta.5).
- Asked by: DECISIONS 2026-12-02 "M5-BROKER leaves these VM checks open" (and the bindings named in the M5-ETW review
  and re-check, M5-PARSE and its review, M5-BROKER and its review rows); M5_PLAN §3 and §6.
- VM: `Inbound-Win11-Test` on the laptop, snapshot `rig-base`, **Windows 11 Enterprise LTSC 2024 evaluation, 24H2,
  build 26100.1742** (`BuildLabEx` 26100.1.amd64fre.ge_release.240331-1435; the registry's `ProductName` reads
  "Windows 10 Enterprise LTSC 2024 Evaluation", as on every Windows 11). UAC made silent for the run (as m3-broker).
- Rig: `vm/rig-m5.ps1`, `vm/guest/m5-watch.ps1`, `vm/guest/m5rig.cs` (with `m3sec.cs`), `bins/purge-broker/examples/etw_vm.rs`,
  `examples/etw_record.rs`, `vm/truth/m5-reconcile.ps1`; described in `vm/RIG.md` §19.
- Binaries (built on the dev PC with `tools/pc/pc.sh`, copied with `SHA256SUMS`, every hash checked on the laptop
  before the push and again in the guest's `setup.json`):

  | File | SHA-256 |
  |---|---|
  | purge-broker.exe (release, `--locked -p purge-broker`) | `8ccffb996f072422f352be8a1984c996dd5e38b5512959e5d14e6f662998df4b` |
  | purge-engine.exe (release) | `8cdb16930367671f7cdcf49b3b7858f119d7c60a54242f1dd21c8a1348b3c9b1` |
  | etw_record.exe (example) | `becd5a0f79d7ed0283d42c01a30906923caf36d8e5d195404043d1eee9140b17` |
  | etw_vm.exe (example; run 1) / (run 2, inspector fix) | `5d84ee10…3001b` / `129418dad5376fc95c343dd696ae1f544f193da2c11e3fc30de51b97306c2b1b` |
  | purge-win-live.exe (purge-win lib tests, `--features etw`) | `7e01413c5d04e00444eb5afc0c1317beec7bdd70d637cae8dddfc8762428c241` |
  | rigtool.exe | `616f1c14af1b3b8d6085bdd1a98179e2dd852ee3c5bfb0fa53bd253e3afc21f4` |
  | npp.exe (Notepad++ 8.9.9.1, rig cache) | `ce3267f5c4e7e42f847e00f4b20234da6150647203033cdde34a69593efc3152` |
  | Obsidian-1.15.1.exe (vendor GitHub release, digest as published) | `218c7d30acc065355ce94719dd996d5e2a2347cde3811ea5dc29380583f02b58` |

- Runs and evidence (laptop):
  - (2026-12-03: `m5-vm-smoke1`, `m5-vm-1` and `m5-vm-2` were deleted from the laptop to free disk space; their results are recorded below and were superseded by `m5-vm-3` and `m5-vm-4`.)
  - `E:\purge-evidence\m5-vm-smoke1\` (setup, live, probe, probe-reg; 2026-12-03 00:31);
  - `E:\purge-evidence\m5-vm-1\` (every phase; 00:38 to 01:09);
  - `E:\purge-evidence\m5-vm-2\` (probe-reg with the disposition record, Notepad++ on the broker route again with the
    fixed tracerpt summary; 01:20 to 01:41).
  - Each has `summary.json` (plan, hashes, every `M5` line), `rig-m5-*.log`, `jobs\`, a screenshot per phase and
    `guest\` (the guest's `C:\cr\out\m5\`). Host-side analyses: `m5-vm-1\host\` (`medium-inspect.json`,
    `probe-reg-inspect.json`, `second-etlsum.json`, made from the pulled recordings with the run-2 `etw_vm.exe` and
    the fixed `m5sec etlsum`), `guest\broker\reconcile.json`, `guest\medium\reconcile.json`.

## Verdict

**Superseded by the rerun at the end of this file (run `m5-vm-3`): check 4 now passes and the watch default goes
on.** In the first runs below not every check passed, so the default stayed off then.

| # | Check | Result | Key numbers |
|---|---|---|---|
| 1 | Kernel-Process `ProcessStart.CreateTime` = `GetProcessTimes` on the runner's retained handle | **PASS** | 24 of 24 children started with `JobProcess::spawn` (the runner's call) have `JobProcess::creation_time()` exactly equal to their `ProcessStart.CreateTime` (two probes of 12) |
| 2 | Kernel-File v1 `IssuingThreadId` = the header's thread id | **PASS** | 9,065 of 9,065 v1 file events decoded with `IssuingThreadId` across four recordings (1,534,557 events); 4,019 of 4,019 of the probe's own; Windows' own decoding (tracerpt) agrees: 415 of 415 on the broker's medium session, 493 of 493 in the broker-route capture; 0 different anywhere |
| 3 | Layouts and versions on the VM's build | **PASS** | 26100.1742: ProcessStart v4, ProcessStop v2, NameCreate v0, DeletePath v1, RenamePath v1, SetLinkPath v1, CreateNewFile v1, CreateKey, OpenKey, DeleteKey, DeleteValueKey, CloseKey v0, all in `layouts.rs`; **0 `unparsed`** over 1,534,557 events, and 0 in both watches' trace documents |
| 4 | NSIS uninstalls on both routes, reconciled with the real effects | **FAIL** | Both watches ran (`watched`, lost 0; broker route 4 processes, medium 8; foreign 0; `unparsed` 0). Registry right: every judged `cleared` count matches (5/5 broker, 6/6 medium), no registry removal missed. **Files wrong: not one file or folder removal reaches `cleared`** on either route (3 parents missed on each: e.g. `C:\Program Files` lost `Notepad++`, the Start Menu and the Desktop lost their shortcuts), because every `DeletePath` carries `ExtraInformation` 0 and the reducer (S3, rule 4) takes that as "taken back". `RenamePath` names the **new** name (settles S2); `SetLinkPath` names the **new link**; the `exists` probe runs after the uninstaller ended |
| 5 | Loss and flush with a second real-time consumer | **PASS** | Probe with `tracerpt -rt` attached to its session: ours 2,000 of 2,000 `CreateNewFile` and 2,000 of 2,000 `DeletePath`, tracerpt 2,000 of 2,000, lost 0/0; the create written right before the stop seen in both probes. Medium watch with `tracerpt -rt` on the broker's session: lost 0, tracerpt received the whole 8-process tree (29,488 events, the same 116 `DeletePath` as an independent session) |
| 6 | Crash sweep, and `ProcessTrace` after a failed stop | **PASS for the sweep; failed stop NOT RUN** | Broker killed mid-watch: its session stayed (stale), `trace-session.txt` named it; the next broker's start stopped it within 0.7 s. Prefix sweep: a valid `PurgeTrace-<32 hex>` decoy stopped within 0.7 s, `PurgeTrace-m5decoy` and `M5OtherRealtime` left. A real failed stop could not be induced (an ETW security deny on the session's GUID did not stop an elevated stop); what was shown: `run` after a stop answers at once (`ProcessTrace` 4201), a session stopped elsewhere mid-watch gives `not_watched` in 10 ms with the uninstall unaffected and the broker exiting 0 |

The live tests of `purge-win::etw` (M5_PLAN §3, §6) ran elevated in the VM: **6 passed, 0 failed** (`live.json`), no
session left behind.

## 1. CreateTime (PASS)

`etw_vm probe` starts its session with the broker's three providers, then starts 12 children the way the runner does:
`purge_win::process::JobProcess::spawn` (suspended, in a job, resumed), then `JobProcess::creation_time()` (GetProcessTimes
on the retained process handle, `Runner::job_root`). Children alternate `cmd.exe /c exit <n>` and `whoami.exe /user`.

| Probe | Children | `ProcessStart.CreateTime` = handle time |
|---|---|---|
| probe-a (alone), run 1 | 12 | 12 |
| probe-b (tracerpt attached), run 1 | 12 | 12 |

Each child has exactly one `ProcessStart` with its pid in the window, and its `CreateTime` equals the handle's value to the
100 ns tick (e.g. pid 8016: 134407207787278496 both; `guest\probe-a\probe.json` `ctime.rows`). The broker's
`Root::Known {pid, start}` therefore names the same process the kernel reports, and a `ProcessStop` of the root matches it.

## 2. IssuingThreadId (PASS)

Every decoded Kernel-File v1 event that carries `IssuingThreadId` (`DeletePath`, `RenamePath`, `SetLinkPath`,
`CreateNewFile`) was compared with the event header's thread id:

| Recording | Events | v1 file events: equal / different |
|---|---|---|
| probe-a (system-wide) | 15,199 | 4,021 / 0 |
| probe-b (system-wide) | 24,536 | 4,033 / 0 |
| probe-reg, run 1 (system-wide) | 112,853 | 79 / 0 |
| medium watch, `etw_record` (system-wide) | 1,381,969 | 932 / 0 |
| tracerpt on the broker's medium session (Windows' decoding) | 195,964 | 415 / 0 |
| broker route, logman capture via tracerpt, run 2 | 5,669,541 | 493 / 0 |

So S6 ("one issued by another thread than the logging one is `unresolved`") costs nothing for ordinary I/O on this build.

## 3. Layouts (PASS)

Versions seen on 26100.1742 (all providers, all recordings): Kernel-Process `ProcessStart` v4, `ProcessStop` v2;
Kernel-File `NameCreate` v0, `NameDelete` v0 (not used), `DeletePath` v1, `RenamePath` v1, `SetLinkPath` v1,
`CreateNewFile` v1; Kernel-Registry `CreateKey`, `OpenKey`, `DeleteKey`, `DeleteValueKey`, `CloseKey` v0. Every one is in
`crates/purge-trace/src/layouts.rs` (read on 26300.9974). The decoder refused **0** payloads of a used (provider, id)
over 1,534,557 events (census in `probe.json`, `*-inspect.json`), and both watches' documents have `unparsed` 0. Where
Windows decoded the same events (tracerpt), the fields agree with ours: `InfoClass`, `ExtraInformation`, `FilePath`,
`IssuingThreadId` of all 116 tree `DeletePath` of the medium watch are the same in both.

## 4. NSIS uninstalls on both routes (FAIL)

**Flow.** Both through the rig client (m5sec as the accepted pipe client, `uninstall.prepare`), as the app does:

- Broker route: Notepad++ 8.9.9.1, machine-wide; `uninstall.run` (watch by default), the consent approved by
  `m5sec press`; a logman file capture of the same providers beside it (decoded by tracerpt, summarised by `etlsum`).
  Run 1 and run 2 gave the same document.
- Medium route: Obsidian 1.15.1, per-user (`HKU:<sid>|64|bd400747-…`); `uninstall.watch` → `watching`; a pause in which
  `etw_record` (its own session) and `tracerpt -rt` (on the broker's session) were attached; the medium engine
  (`purge-engine.exe --stdio`, a child of the client) ran `uninstall.run_user` (`Success`, exit 0); then
  `uninstall.observed`.

| | Broker route (npp) | Medium route (Obsidian) |
|---|---|---|
| Summary | `watched`, lost 0, processes 4, changes 15, foreign 0 | `watched`, lost 0, processes 8, changes 47, foreign 0 |
| Tree | `uninstall.exe` → `~nsu1.tmp\Un.exe` → `SysWOW64\rundll32.exe` → `System32\rundll32.exe` | `Uninstall Obsidian.exe` → `~nsu.tmp\Un_A.exe` → 3 × `powershell.exe` (SysWOW64) → `conhost.exe` each |
| `unparsed` / `unresolved` | 0 / 1 (a rename by rundll32, S2) | 0 / 4 (four key deletions right under `HKU\<sid>_Classes`, a hive root the contract refuses) |
| `created` (persisting after) | 9 (3) | 25 (4) |
| `cleared`: judged / match | 6: 5 judged, **5 match** (1 container itself removed) | 18: 6 judged, **6 match** (12 removed themselves) |
| Missed registry removals | 0 | 0 (plus the 4 refused by the contract) |
| **Missed file removals** | **3 parents**: `C:\Program Files` (the `Notepad++` folder), the common Start Menu `Programs` (shortcut), `AppData\Roaming` (`Notepad++`) | **3 parents**: `AppData\Local\Programs` (`Obsidian`), the user's Start Menu `Programs`, `Desktop` (shortcuts) |
| File `cleared` entries | **0** | **0** |

"Judged" means the container still exists after the uninstall (what X-TRACE could offer); `vm/truth/m5-reconcile.ps1`
counts removed direct children from `rigtool diff` of the snapshots taken right before and after.

**Why the files are missed: `ExtraInformation` is always 0 (S3 and rule 4 do not hold).**

| Source | `DeletePath` events | `InfoClass` / `ExtraInformation` |
|---|---|---|
| Probe's named deletes (Rust `remove_file`, `remove_dir`, `remove_dir_all`) | 7 | 64 / 0, every one |
| Obsidian tree (ours and tracerpt agree) | 116 | 64 / 0, every one |
| Notepad++ tree (tracerpt, run 2) | 159 | 64 / 0 (154), 13 / 0 (5) |
| Disposition record (run 2, `dispo.json` and `probe-reg-inspect`) | below | 0 every time |

The disposition record (a child `powershell.exe`, one file per case, `SetFileInformationByHandle`):

| Case | Calls | Events | Exists after |
|---|---|---|---|
| a | `FileDispositionInfoEx` DELETE, then 0 | one `DeletePath` 64 / 0; nothing for the clear | **yes** |
| b | Ex DELETE \| POSIX | one 64 / 0 | no |
| c | `FileDispositionInfo` TRUE, then FALSE | one 13 / 0; nothing for the clear | **yes** |
| d | legacy TRUE | one 13 / 0 | no |
| e | `CreateFile` with `FILE_FLAG_DELETE_ON_CLOSE` | **no `DeletePath`** | no |
| f | `DeleteFileW` (.NET `File.Delete`) | one 64 / 0 | no |
| g | Ex DELETE | one 64 / 0 | no |
| h, i | a folder: Ex DELETE \| POSIX; `RemoveDirectoryW` | one 64 / 0 each | no |
| j | Ex DELETE \| POSIX, then POSIX alone | one 64 / 0; nothing for the clear | **yes** |

So on this build `DeletePath` means "a delete disposition was requested", whatever the request was; clearing it logs
nothing, and `ExtraInformation` never distinguishes the two. `cmd.exe del` (probe-reg) deleted a file with no
`DeletePath` at all (as case e). The reducer's `extra != 0` (class 13) / `extra & 1` (class 64) test therefore reads
every delete as taken back, so file removals never count toward `cleared`.

**Renames: `RenamePath` carries the new name (settles M5-PARSE S2).** Probe: `a.txt` → `b.txt` logs `RenamePath` with
`…\d\b.txt`, followed at once by a `NameCreate` of the same `FileKey` with `…\d\b.txt`; the old name is only known from
an earlier `NameCreate` of that `FileKey` (`a.txt`, at its creation). The same holds across folders (`b.txt` →
`sub\b2.txt`), over an existing file (`x.txt` → `y.txt`: `RenamePath` `y.txt`), for `cmd ren` and `move`, and in the
broker-route tree (rundll32 renamed a file to `Temp\tem81A.tmp`: `RenamePath` `tem81A.tmp`, then `NameCreate`
`tem81A.tmp`; its old name was never logged in the window). Neither NSIS uninstaller renamed anything else.

**Hard links: `SetLinkPath` carries the new link's name** (`hard_link(sub\b2.txt, c.txt)` → `SetLinkPath` `c.txt`), and
**no `NameCreate` follows it**, so S1's wait for the link's name ends `unresolved` every time.

**Other bindings.**

- The `exists` probe ran after the uninstaller ended: medium, last tree process (`Un_A.exe`) stopped 13:55:18.903,
  `run_user` returned 13:55:20.369, `uninstall.observed` asked 13:55:20.382 (answered in 24 ms); broker route (run 2),
  `Un.exe` stopped 14:24:55.431, `uninstall.run` answered 14:24:57.029.
- No event of a tree process came before its `ProcessStart` (0 for each of the 8 medium processes, `events_before_start`).
- NSIS's copy of itself joins by rule (b): `~nsu1.tmp` / `~nsu.tmp` and `Un.exe` / `Un_A.exe` were `CreateNewFile`d by
  the root (both in `created`), and the copy is a member (processes 4 and 8, foreign 0). No overwrite of an existing
  `Au_.exe` occurred (fresh `~nsu` folders).
- Medium root search: the broker found `Uninstall Obsidian.exe` below the client (engine → uninstaller); `watching`
  answered in 12 to 16 ms.
- Registry key names: every `DeleteKey` / `DeleteValueKey` of both trees logged an empty `KeyName`; the key-object table
  resolved them (all judged registry counts match). Notepad++'s uninstaller also tried 122 value deletes that failed
  (`0xC0000034`, no such value); as the contract says, only successful ones count.

## 5. Loss and flush with a second consumer (PASS)

- probe-a (alone) and probe-b (`tracerpt -rt <session> -o second.xml` attached 4 s before the workload): ours saw
  2,000 of 2,000 `CreateNewFile` and 2,000 of 2,000 `DeletePath` of the mass files in both; tracerpt's dump held all
  2,000 names; `Stats` 0 events / 0 buffers lost in both; the create written immediately before `stop` (no wait) was
  delivered in both (`last_create_seen`), so the stop flushes.
- Medium watch with tracerpt attached to the broker's own session: the document says lost 0; tracerpt's dump holds the
  whole tree (8 processes, 29,488 events, 116 `DeletePath`), the same 116 `DeletePath` as the independent
  `etw_record` session.
- Note: `etw_record`'s own session (system-wide, every event written as JSON) lost 22,147 events during the medium
  watch while the broker's session lost none. The loss accounting reports it (`raw.rec` stats line); a busy recorder
  session can lose events, which is what `watched_with_gaps` is for.

## 6. Crash sweep and stops (PASS for the sweep; failed stop NOT RUN)

| Case | Result |
|---|---|
| Broker killed (`Stop-Process -Force`) with a medium watch running | session `PurgeTrace-81ca3a64…` still listed by `logman query -ets`; `C:\ProgramData\Purge\fp\trace-session.txt` named it |
| Next broker start (hello only) | the stale session gone **0.7 s** after the client connected; broker exit 0 |
| Decoys before a broker start: `PurgeTrace-008911860edbbe33316981136d15d303`, `PurgeTrace-m5decoy`, `M5OtherRealtime` | the valid name gone in **0.7 s**; the prefix-only and the other name left (removed by the rig afterwards) |
| Session stopped with `logman stop` mid-watch, then `run_user` and `uninstall.observed` | `observed` in 10 ms: `not_watched`, reason `failed`; uninstall `Success`; `engine.hello` answered; broker exit 0; no session left |
| Session's ETW security denied to Administrators, SYSTEM and the user (`EventAccessControl`, returned 0 each) before the uninstaller | the broker's stop still succeeded (`watched`, 44 changes, `observed` 16 ms, session gone): **a failed stop was not induced** |
| Live tests | `etw_live_stop_before_run_returns`: `run` after a stop answers at once (`Err(ProcessTrace 4201)`); `etw_live_stopped_elsewhere_is_not_zero_losses`, `etw_live_sweep_stops_a_stale_session`, `etw_live_drop_stops_and_same_name_refused`, `etw_live_sink_panic_stops_the_session`, `etw_live_sees_own_file_create` pass |

`ProcessTrace` after a stop that **fails** (ControlTrace returning an error other than not-found) stays unobserved:
nothing tried on the VM makes an elevated stop fail. The paths shown (stop before `run`, stopped elsewhere, external
stop mid-watch) all returned promptly.

## Follow-up after the reducer fixes

- `DeletePath` with class 13 or 64 records a removal request regardless of `ExtraInformation`. Only the end-of-watch
  probe can confirm that a file or directory is absent. An unreadable or uncertain target is treated as potentially
  present, as is a target that survived a cleared disposition. The design uses path events, so deletions with no event
  from `FILE_FLAG_DELETE_ON_CLOSE` or `cmd del` are a known coverage limit and do not raise a trace gap.
- `RenamePath` records the destination as created when its known source was already in `created`. A member
  `NameCreate` can supply the source for the removal rules and existence probe. Name notifications from any
  process and non-member renames invalidate the cached key. The cache may use up to 4 MiB of the reducer's
  64 MiB budget. `SetLinkPath` records the destination link immediately. Both apply the v1 `IssuingThreadId` check.
- The reducer tests replay raw Kernel-File excerpts in `crates/purge-trace/fixtures/`. `vm-dispositions.rec` contains
  the first `DeletePath` for each reported disposition case that emitted one, from run 2's `guest/probe-reg.rec`.
  The outcomes come from `guest/dispo.json` before cleanup. `vm-renames-links.rec` contains the selected name,
  rename and link events from run 1's `guest/probe-a/probe.rec`. The allowlisted paths are under the rig's work
  directories and contain no user names.
- The failed-stop item is closed by the M5-ETW review and the prompt stop returns in §6. The reviewed path marks a failed
  stop as cut short, and the broker bounds its wait for the consumer. Reopen if an elevated stop failure can be
  reproduced or if `ProcessTrace` hangs or the broker exceeds its stop budget.

Check 4 remains open. With the watch explicitly enabled, rerun `rig-m5.ps1` phases `broker-run` (Notepad++) and
`medium-run` (Obsidian), including the before/after snapshots and diffs. Reconcile the direct-child file and folder
`cleared` counts against the on-disk changes on both routes, especially the previously missed parents in §4.
Verify the registry counts still reconcile, the file probes run after the uninstall ends, and both traces report zero
losses and zero unparsed events. Attribute any missing removal to the underlying events and probe results.
Check whether `NameCreate` is ever logged for a failed open of a missing file. The watch default stays off
pending the rerun.

## Rerun after the reducer fixes (run `m5-vm-3`, 2026-12-03 03:06 to 03:33)

Binaries built from `360d9b5` with `tools/pc/pc.sh`, one cargo at a time, copied with `SHA256SUMS` to
`E:\purge-gate-bins\m5-vm-r3` and verified there (and again in the guest's `setup.json`): purge-broker.exe
`c65dbdea5ed55191737e25da86c24ad2e7bffa282e5bc3210d03f7a18a7cb894`, purge-engine.exe
`325bb1ccced678a9e02e3b3924901b38319367bfdfbed186d0271763d29724fb`, etw_vm.exe
`ca13e784d406626462bbe756accbe1efce7880a685f0a415b7abff7ab6798540`, etw_record.exe
`0a11f61dac6f5412517ba0f7a1e82bcc71fefd4768db513cf713ee5b38fda865`. rigtool.exe and purge-win-live.exe are the run-1
builds (their crates did not change; the live phase was not rerun). Phases: `probe-reg`, Notepad++ `broker-run` and
Obsidian `medium-run`, each with its snapshots and diff. The broker route now sends `uninstall.run` with `watch: true`
explicitly (rig step `run_watch`); the medium route asks `uninstall.watch` as before. Evidence:
`E:\purge-evidence\m5-vm-3\` (`guest\broker\reconcile.json`, `guest\medium\reconcile.json`).

**Check 4: PASS.**

| | Broker route (Notepad++) | Medium route (Obsidian per-user) |
|---|---|---|
| Summary | `watched`, lost 0, processes 4, changes 159, foreign 0 | `watched`, lost 0, processes 8, changes 142, foreign 0 |
| `unparsed` / `unresolved` | 0 / 0 | 0 / 4 (the four key deletions right under `HKU\<sid>_Classes`, refused by the contract) |
| `cleared` entries | 24: 18 file/folder, 6 registry | 28: 10 file/folder, 18 registry |
| Judged (container still exists): match | **8 of 8**: `C:\Program Files` 1=1, common Start Menu `Programs` 1=1, `AppData\Roaming` 1=1, and 5 registry | **9 of 9**: `AppData\Local\Programs` 1=1, `Desktop` 1=1, user Start Menu `Programs` 1=1, and 6 registry |
| Removed containers (not judged) | file counts equal the diff in 14 of 15 (`Notepad++` 14=14, `functionList` 48=48, `autoCompletion` 34=34, `themes` 22=22, …); `contextMenu` 1 of 2, below | file counts equal the diff in 7 of 7 (`Obsidian` 22=22, `locales` 55=55, `resources` 6=6, …) |
| File/folder removals, trace / diff | 144 / 145 | 95 / 95 |
| Overcounted (trace > diff) | none | none |
| Missed parents | none (file 0, registry 0) | none (file 0, registry 0; 1 hive root refused by the contract) |

Every parent missed in §4 is now counted and matches: Program Files, both Start Menus, the Desktop, `AppData\Roaming`
and `AppData\Local\Programs`.

The one removal still missed: `C:\Program Files\Notepad++\contextMenu\NppShell.dll`. `System32\rundll32.exe` (a tree
member, child of `SysWOW64\rundll32.exe` under `Un.exe`) created `Temp\temCB40.tmp`, then moved the loaded DLL onto it:
`RenamePath` names only the destination `temCB40.tmp` (`FileKey` 0xFFFFBD0CACD43740), and the old name appears only in
the `NameDelete` of the same `FileKey`. No member `NameCreate` of that `FileKey` came first (the DLL was opened before
the watch), so the reducer had no source to remove: the rename-source limit named in the 2026-12-03 reducer row. It
lies in a folder that was itself removed, so it changes no offered item; the trace counts nothing for it and does not
add it to `unresolved`. No delete-on-close or `cmd del` removal occurred in either tree.

**Other rerun checks.**

- Probes after the uninstall: broker route, the last tree process (`Un.exe`) stopped 16:10:23.260 and `uninstall.run`
  answered 16:10:24.654; medium route, the last tree process stopped 16:21:14.325, `run_user` returned 16:21:16.151 and
  `uninstall.observed` was asked 16:21:16.163 (answered in 78 ms).
- Both traces: lost 0, unparsed 0. `etw_record`'s own system-wide session lost nothing this time (1,940,869 events,
  0 unparsed, `IssuingThreadId` 1,827 / 0); the broker-route logman capture had `IssuingThreadId` 285 / 0. No tree event
  came before its `ProcessStart` (0 of 8).
- **A failed open of a missing file logs nothing.** In `probe-reg`, `DeleteFileW` on a name that does not exist (case
  m3, a failed open) and `File.Exists` on one (m5) produced no event at all in the system-wide recording: no
  `NameCreate`, and no payload holding the name. The three direct `CreateFileW` cases (m1, m2, m4) did not run in this
  run (a PowerShell int32 literal, fixed in `m5-watch.ps1` since).
- The registry still reconciles (5 of 5 and 6 of 6 judged).

**Verdict: every check passes** (check 6's failed stop is closed by the 2026-12-03 reducer row). The watch default goes
on in a separate commit (DECISIONS row "Watching defaults to off").

### Rename follow-up after the rerun

The raw run-1 `guest/probe-a/probe.rec` and the Windows-decoded run-3 broker `guest/broker/etlsum.json` show the
same order for every rename in those workloads. Each row's three events share the same file key, process and thread.

| Recording | `RenamePath` | `NameDelete` | `NameCreate` |
|---|---|---|---|
| Run 1, probe-a | `b.txt` | `a.txt` | `b.txt` |
| Run 1, probe-a | `sub\b2.txt` | `b.txt` | `sub\b2.txt` |
| Run 1, probe-a | `y.txt` | `x.txt` | `y.txt` |
| Run 3, Notepad++ broker | `temCB40.tmp` at 16:10:20.8461349 | `NppShell.dll` at 16:10:20.8462774 | `temCB40.tmp` at 16:10:20.8462800 |

In the probe, the original names came from earlier `NameCreate` events. The `NameDelete` arrived after the rename
had used that source, so immediate invalidation is correct for the observed order. The broker rename had no earlier
member `NameCreate` for the DLL. Its subsequent `NameDelete` is still used only for invalidation.

The updated `vm-renames-links.rec` includes every `NameDelete` for its keys. It counts only `a.txt` and `x.txt`
as cleared children. The reducer keeps `b.txt` and other intermediate destinations as internal moved-in paths.
Later removal of such a path supplies no `cleared` evidence. The marks share the 4 MiB source cache budget and
are never used as creation evidence or for process membership.

## Run m5-vm-4

2026-12-03. Product `5cb3111` (0.2.2), built on the dev PC with `tools/pc/pc.sh`. The broker, engine, MCP and UI
came from the release build. The ETW examples came from the same revision. The laptop's `SHA256SUMS` and each
guest `setup.json` record the staged binaries. Notepad++ 8.9.9.1 and Obsidian 1.15.1 reused the verified vendor
installers from m5-vm-3. Evidence is on `DESKTOP-K1F333G` in `E:\purge-evidence\m5-vm-4`. The driver ran
`Inbound-Win11-Test` headless from `rig-base` on Windows 11 Enterprise LTSC 24H2, build 26100.1742.

E: had 12.86 GiB free before staging and reached 0.11 GiB during the reconciliation capture. The independent
Obsidian recorder ran for 45 seconds. Its raw recording and the second consumer's XML were pulled to C: and
returned to the evidence root after the restore. The first setup attempt stopped at the installer check for
`purge-mcp.exe`, which the older M5 rig omitted from its guest archive. See `setup-attempt`. The rig now stages
MCP and ends the phase plan after a failed setup.

### N1 — reconciliation (PASS)

Both uninstallers exited successfully. The Notepad++ `uninstall.run` request omitted `watch` and returned `watched`.
For the medium route, the protocol requires the client to start `uninstall.watch` and later call `uninstall.observed`.
The release UI sample on the dev PC's hidden desktop independently passed `watch-switch-default-on` and
`watch-medium-watched` with default preferences (284/284 checks, `ui-default-hidden.log`). The vendor runs used the
live broker and engine.

| Check | Notepad++ (broker) | Obsidian per-user (medium) |
|---|---|---|
| Trace summary | `watched`, 4 processes, 159 changes, 0 foreign children | `watched`, 8 processes, 142 changes, 0 foreign children |
| Lost / unparsed / unresolved | 0 / 0 / 0 | 0 / 0 / 4 registry deletions below `HKU\<sid>_Classes` |
| `unreadable_file_keys` / `unparsed_file_events` / sticky stop | 0 / 0 / none | 0 / 0 / none |
| `created` entries (still present) | 9 (3) | 25 (4) |
| `cleared` entries | 24 (18 file/folder parents, 6 registry parents) | 28 (10 file/folder parents, 18 registry parents) |
| Surviving parents, trace count = snapshot diff | **8/8**. Program Files, common Start Menu `Programs`, and `AppData\Roaming` each 1=1. Registry 5/5. | **9/9**. `AppData\Local\Programs`, Desktop, and user Start Menu `Programs` each 1=1. Registry 6/6. |
| Removed file/folder parents with matching counts | 14/15. `contextMenu` counted 1 of 2. | 7/7 |
| File/folder removals, trace / diff | **144/145** | **95/95** |
| Overcounted parents, including removed containers | **0** | **0** |
| Missed surviving parents | 0 file/folder, 0 registry | 0 file/folder, 0 registry. The contract excludes the `_Classes` hive root (four direct key deletions). |

The accepted undercount is `C:\Program Files\Notepad++\contextMenu\NppShell.dll`. For file key
`0xFFFFCF8A4B81D700`, `System32\rundll32.exe` (PID 4596, TID 5156) logged `RenamePath` to `temCB5F.tmp` at
03:41:10.1439435, then `NameDelete` for `NppShell.dll` at 03:41:10.1442219, then `NameCreate` for the destination
at 03:41:10.1442244 (guest local time). No earlier member `NameCreate` named the DLL for that key. The snapshot
shows that `contextMenu` was removed. The reducer gave no removal credit for the DLL.

The last Notepad++ process ended at 03:41:12.602 and the broker replied at 03:41:13.885. The last Obsidian process
ended at 03:51:18.056, `run_user` returned at 03:51:19.226 and `observed` began at 03:51:19.234 (66 ms).
See `guest/broker/reconcile.json`, `guest/medium/reconcile.json` and the ETW and client records alongside them.

### N2 — cost of watching

The order was on, off, off, on. Each round restored `rig-base` and ran Notepad++ followed by Obsidian. The broker
default supplied the on case and `watch: false` supplied the off case. The medium client called `uninstall.watch`
in the on case and skipped that call in the off case. The same process-only ETW observer ran in both modes.

Vendor wall time spans the root's `ProcessStart` through the last vendor descendant's `ProcessStop`. The broker
pre-start interval begins at the consent button press. The medium interval begins at the watch request when on or
at entry to the engine-launch step when off, and includes starting the short-lived rig engine in both modes.
Post-exit ends when the broker run or medium observation returns. Broker working set and CPU are read just before
shutdown. The separate medium engine is sampled after `run_user` and before its stdio closes. The broker route
runs engine logic in the broker process. CPU time is process lifetime user plus kernel time through each sample,
including startup and preparation.

The second real-time consumer on the product session counts system-wide events from the three providers and sums
`UserDataLength` as it receives them. Early events can precede attachment. The counter writes no per-event data.
The timings include any overhead from the second consumer. Evidence includes the attach timestamp, first and last
event timestamps, loss notices and the compact JSON trace-document size in each round's `guest/cost-*/cost.json`.

The initial timing attempt ended after the broker trial. The rig treated the saved session name as proof that a watch
was still running. The broker intentionally retains that name for its startup sweep. The counter now waits for a new
name and the rig checks live sessions independently. The preliminary record is in `timing-instrumentation-attempt`.

| App | Trial | Pre-start s | Vendor s | Post-exit s | Broker peak MiB / CPU ms | Engine peak MiB / CPU ms | ETW events / payload bytes | Trace doc bytes |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Notepad++ | On 1 | 1.526 | 3.803 | 1.277 | 151.0 / 26,812.5 | — | 38,422 / 3,025,610 | 3,755 |
| Notepad++ | Off 1 | 1.522 | 3.845 | 1.201 | 145.0 / 25,921.9 | — | 0 / 0 | 222 |
| Notepad++ | Off 2 | 1.504 | 3.766 | 1.274 | 147.0 / 26,781.2 | — | 0 / 0 | 222 |
| Notepad++ | On 2 | 1.635 | 3.957 | 1.116 | 152.5 / 26,468.8 | — | 47,905 / 3,803,260 | 3,751 |
| Obsidian | On 1 | 3.989 | 8.188 | 1.922 | 129.4 / 25,328.1 | 39.4 / 1,062.5 | 660,977 / 81,584,876 | 7,505 |
| Obsidian | Off 1 | 3.563 | 7.392 | 1.672 | 129.8 / 25,031.2 | 39.8 / 1,046.9 | 0 / 0 | 0 |
| Obsidian | Off 2 | 3.545 | 7.382 | 1.678 | 129.3 / 24,765.6 | 40.0 / 1,078.1 | 0 / 0 | 0 |
| Obsidian | On 2 | 3.411 | 7.550 | 1.548 | 128.6 / 24,343.8 | 39.3 / 1,031.2 | 169,459 / 21,234,340 | 7,505 |

The on-minus-off means for pre-start, vendor and post-exit were +68, +74 and −41 ms for Notepad++ and +146,
+482 and +60 ms for Obsidian. Obsidian's watch RPC took 10.6–14.0 ms. Its observation RPC took 47.7–50.9 ms on
and 12.3–12.8 ms off. The counter attached 1.41–3.95 s before vendor start in the four on trials. All watched
trials reported zero product loss and zero secondary-consumer loss notices. Notepad++ off persisted a 222-byte
`not_watched` document. The medium off trials had no trace document. All four rounds began with at least 12.14 GiB
free on E:. The final restore left `Inbound-Win11-Test` powered off at `rig-base`.

### Product finding — traced files shown as folders

Six items with the trace warning have RPC `kind: "folder"` in the two `guest/client-*/scan-items.json` files and
record type `F` in the corresponding after-snapshot. Notepad++ has `~nsu1.tmp\Un.exe` and `temCB5F.tmp`. Obsidian
has `~nsu.tmp\Un_A.exe`, `StartupProfileData-NonInteractive`, and `265ec5e30e029da7.automaticDestinations-ms`
and `f32ac30e8c8c1252.automaticDestinations-ms`. All six rows were unticked. The shared location scanner uses
the file metadata and sets `Quarantine` for these files. Its `sized` helper also sets `child_count` to the measured
file count, which is one for a single file. `bins/purge-broker/src/scan.rs` `item_kind` treats any present
`child_count` as a Folder. The mismatch is in the scan row's display kind. This campaign executed no cleanup.

### N3 — direct missing-file opens

| Case | `CreateFileW` with `OPEN_EXISTING` | Win32 result | `NameCreate` | Any payload with the name |
|---|---|---|---:|---:|
| m1 | `GENERIC_READ`, missing file in an existing directory | 2 (`ERROR_FILE_NOT_FOUND`) | 0 | 0 |
| m2 | `GENERIC_READ` and `DELETE`, missing file in an existing directory | 2 (`ERROR_FILE_NOT_FOUND`) | 0 | 0 |
| m4 | `GENERIC_READ`, missing parent directory | 3 (`ERROR_PATH_NOT_FOUND`) | 0 | 0 |

All targets remained absent. The audit searched the payload bytes of all 123,526 events for the case names and
for m4's missing directory, in UTF-16LE and UTF-8. It found five events naming the existing disposition control.
There were zero lost events, lost buffers and unparsed events. See `guest/dispo.json`, `guest/probe-reg.rec` and
`guest/probe-reg-missing.json`.
