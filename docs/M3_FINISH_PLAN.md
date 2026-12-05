# M3 finish plan (final stretch, 2026-11-22)

> The Rust UI now ships as Purge.exe. The .NET UI and its build steps in this document are historical. See DECISIONS.md.

User goal (2026-11-22): finish every open step to the M3 gate, then an overall Fable audit, fix until Fable is
satisfied. Coordinator: Claude Code (Opus 5.5). Push as you go. Host: laptop DESKTOP-K1F333G (4C/8T).

## Coordinator rulings (DECISIONS rows to be written with the gate reports)
- BL-RM S3: the R5 proxy false-absent list replaces the drift run (a drift run needs Windows Update on a rig VM).
- G1 elevated ci: the two owner tests (`gate::tests::key_actions_and_emptiness`,
  `storage::tests::strict_policy_refuses_and_renames_aside_a_tree_owned_by_a_user`) become elevation-aware (expect
  Administrators as owner when elevated) instead of an exclusion list. Elevated ci runs in the Inbound VM, not on
  the host.
- 11.3 manual SendInput test: automated from the elevated rig in the VM, with screenshots as evidence
  (`rig-m3.ps1 -Mode m3-consent`, the `sendinput-key` and `sendinput-mouse` rows; m3-uac adds real-input clicks
  inside the arming delay with UAC on).
- M2 residual (r2-m2-inline, after Fable review): every powershell/pwsh command routes Medium (profile and
  user PSModulePath load user-writable code elevated); `cmd /c` running a host executable routes Medium; `cmd /c`
  without `/d` routes Medium (HKCU AutoRun).

## Runbook (from the planner, 2026-11-22; tooling marked WRITE does not exist yet)
Rules: one VM at a time; VMPWFILE from env; official downloads; never DietPi/clone/UT. Evidence under
`E:\purge-build\gate-evidence\<step>\`. Snapshots: Inbound `rig-base`, `dirty-base`, `m2-base`, `m3-uac-on`;
Clean-Pro `rig-base-off`, `rig-base`, `m2-base`.

### A. BL-GATE -> docs/BASELINE_LOCAL_GATE.md
- A0 settled first-read W4: WRITE `rig-baseline-local.ps1 -FirstRead` (branch bl-gate-rig); run R1 (Clean-Pro), R2
  (Inbound). ~25 min each.
- A1 R5 proxy false-absent list: WRITE post-pass over R5 output; run `rig-baseline-local.ps1 -Mode R5` (needs an
  elevated host shell, no VM running). Evidence `vm\truth\baseline-local\r5-proxy.json`.
- A2 R3 replay: WRITE `vm/truth/bl.sh` (branch bl-gate-score); `PURGE_RUNS_DIR=<main>\vm\runs bash vm/truth/bl.sh
  replay`. 1-1.5 h CPU.
- A3 R4 campaign, exact baseline hidden: WRITE rig `-HideExact`, data root, `-ExpectTrust` through m1b modes
  (branch bl-gate-rig). First an exact smoke `m1b-app -App 7zip` (baseline_trust exact in run.json). Then blm-
  (merged) and bll- (local) m1b-apps + m1b-traps on Inbound and Clean-Pro. ~7-8 h. Score `bl.sh evaluate`.
- A4 S2/S3/S5/W1: cite gate M. A5 write the report + harvest subset test (branch bl-gate-score).

### B. M3 gate -> docs/M3_GATE.md (criteria G1-G14, M3_DESIGN section 12)
- B1 replay-all (~47 min) + the two ignored xtask replay tests (~47 min more).
- B2 G1 ci unelevated (host) + elevated (Inbound VM).
- B3 G2 benches, quiet host, Defender on: warm (`--bare out\bare`), first-launch x5. WRITE `--real-engine`,
  `icons_visible` marker, S3 2,000-item timer.
- B4 G3/G10 m3-broker (exit codes 20-27, planted dirs, off-system-volume copy, user-writable copy). Tooling: done,
  branch m3-rig-sec (vm/RIG.md section 14; 21 cases, exit 27 excluded with its reason in `vm/truth/m3-sec-expect.json`).
- B5 G4 m3-consent: real broker TaskDialog UIPI probe + SendInput test. Tooling: done, branch m3-rig-sec (medium
  SendInput/PostMessage/SendMessage/UIA at both real dialogs, high control per method, screenshots per step).
- B6 G5 m3-uac from `m3-uac-on`: No -> 1223, Yes -> full flow, standard-user refusal, secure-desktop dialog
  (arming, paging, footer code, foreground). Tooling: done, branch m3-rig-sec (extends rig-m3.ps1).
- B4-B6 run commands (host, unelevated, no other VM running; release builds only, never the rig-exec engine):
  ```
  $env:VMPWFILE = '<pw file>'; $t = '<main checkout>\target'
  .\vm\rig-m3.ps1 -Mode m3-broker  -Engine $t\release\purge-engine.exe -Broker $t\release\purge-broker.exe   # ~40 min
  .\vm\rig-m3.ps1 -Mode m3-consent -Engine $t\release\purge-engine.exe -Broker $t\release\purge-broker.exe   # ~45 min
  .\vm\rig-m3.ps1 -Mode m3-uac     -Engine $t\release\purge-engine.exe -Broker $t\release\purge-broker.exe -UiPublish $t\ui-publish
  powershell -NoProfile -File vm\truth\m3-sec-score.ps1 -Mode broker|consent|uac -Evidence E:\purge-build\gate-evidence\m3-<mode>
  ```
  Evidence `E:\purge-build\gate-evidence\m3-broker|m3-consent|m3-uac\` (an older one is moved to `<dir>-old-<stamp>`).
- B7 G6/G7/G12 m3-e2e on the M1 apps (VS Code system + user, Git, Firefox+Thunderbird, Notepad++, 7-Zip, one M1b
  service/task app) + failed uninstaller 1603/3010. WRITE UIA driver, scorer. Broker timing records: written
  (branch `m3-timings`; collect with `vm/guest/broker-timings.ps1`, reduce with `cargo xtask broker-timings`).
  Tooling done, branch m3-e2e (vm/RIG.md section 17; not run yet): `rig-m3.ps1 -Mode m3-e2e` (one rig-base boot per
  app, the real UI driven by UI Automation ids from `vm/guest/m3-e2e-ui.ps1`, UAC answered by scancode when a prompt
  is up, the broker dialogs approved by the elevated `m3sec press`), the M1b app = PurgeExecApp with svc-full +
  task-simple, MSI fixtures 1603 / 3010 written with the Windows Installer automation interface
  (`vm/guest/m3-e2e-msi.ps1`, no WiX in the repo), scorer `vm/truth/m3-e2e-score.ps1 -Collect` (rigtool truth/score
  for danger, execdiff collateral, fidelity, `xtask broker-timings`), `--self-test` 41/41. Run:
  ```
  .\vm\rig-m3.ps1 -Mode m3-e2e -Engine $t\release\purge-engine.exe -Broker $t\release\purge-broker.exe -UiPublish $t\ui-publish   # ~9 boots
  powershell -NoProfile -File vm\truth\m3-e2e-score.ps1 -Evidence E:\purge-build\gate-evidence\m3-e2e\<run> -Collect
  ```
- B8 G8/G9 m3-owner, m3-recover (crash at every step), allow_irreversible, Restart Manager, System Restore. WRITE.
- B9 G11 m3-clean-start + Inno setup install/uninstall on Clean-Pro. Tooling: done, branch m3-rig-clean (vm/RIG.md
  section 15; `vm\rig-m3-clean.ps1`, guest `vm\guest\m3-clean.ps1`, scorer `vm\truth\m3-clean-score.ps1`, not run
  yet). Clean-Pro `rig-base` only: preconditions (no .NET / Windows App Runtime / VC++ redist), SmartScreen and SAC
  reported, a mark of the web (ZoneId=3, GitHub release URL; `-NoMotw` skips it) with one interactive shell start
  and its screenshot (report-only rows, never PASS/FAIL), silent elevated install, layout + `install.ps1 -Check` + data root + event source + ARP entry, Purge.exe at
  medium shows the ARP names (UIA `ProgramList`), WARP numbers (report only), silent uninstall (data root kept), second
  install, uninstall answering Yes by UIA (the setup has no silent switch for it), rollback with a planted junction.
  Run (host, unelevated, no other VM running), with a setup built from the gate commit:
  ```
  powershell -NoProfile -ExecutionPolicy Bypass -File install\inno\build-installer.ps1
  $env:VMPWFILE = '<pw file>'
  .\vm\rig-m3-clean.ps1 -Setup target\installer\Purge-Setup-0.1.0.exe        # ~30-40 min
  powershell -NoProfile -File vm\truth\m3-clean-score.ps1 -Evidence E:\purge-build\gate-evidence\m3-clean-start\<run>
  ```
- B8 G8/G9 m3-owner, m3-recover (crash at every step), allow_irreversible, Restart Manager, System Restore. Tooling:
  done, branch m3-rig-recover (vm/RIG.md section 15; `vm\rig-m3-recover.ps1`, guest `m3-recover.ps1` + `m3rec.cs`,
  scorer `vm\truth\m3-recover-score.ps1`; self-tests pass, not run in a VM yet). Release builds only (never a
  fault-inject broker): the journal watcher suspends the release broker at each journal line, the host cuts the power.
  ```
  .\vm\rig-m3-recover.ps1 -Mode m3-owner   -Engine $t\release\purge-engine.exe -Broker $t\release\purge-broker.exe   # ~25 min
  .\vm\rig-m3-recover.ps1 -Mode m3-recover -Engine ... -Broker ... -UiPublish $t\ui-publish   # ~6 min/round, 2N rounds (N = calibration journal lines)
  .\vm\rig-m3-recover.ps1 -Mode m3-extras  -Engine ... -Broker ...   # ~45 min; needs vm\cache\inst\npp.exe (official)
  powershell -NoProfile -File vm\truth\m3-recover-score.ps1 -Mode owner|recover|extras -Evidence E:\purge-build\gate-evidence\m3-<mode>\<run>
  ```
- B9 G11 m3-clean-start + Inno setup install/uninstall on Clean-Pro. WRITE.
- B10 G13 re-run M1b scan + executor gates on the M3 commit (~10 h; cut allowed: G2 rig-base + G5 elevated).
- B11 G14 M3-R3 Fable review, then docs/M3_GATE.md (M2_GATE format).

### Parallelism
Benches and R5 alone on a quiet host. VM campaigns + script writing OK; builds with CARGO_BUILD_JOBS=2. Never two
VMs. Host replays (A2, B1) can overlap A3 but not B7 timings.

### Needs the user
- An elevated host shell for A1 (R5) only (everything else elevated runs in a VM).
- Keyboard-only + Narrator pass (M3_DESIGN 11.3): human judgement.
- SmartScreen/SAC on unsigned binaries: reported; code signing is the user's open item.

## Status
- Done: cold bench PASS (559.7 ms), desktop trial PASS, unelevated ci PASS, M3-R2 cleanup, S2 test (bc0d558).
- In progress: r2-m2-inline (rework after Fable), r3-history, bl-gate-rig, bl-gate-score.
- Branch m3-bench-tools (not merged): B3 tooling written (`--real-engine` with `names_visible`/`icons_visible`,
  `--s3-open` on the 2,000-item fixture; docs/M3_BENCH.md), functional smoke only; G1 owner tests made
  elevation-aware (pass unelevated on the host; the elevated run is B2 in the Inbound VM).

## Open low findings for the overall audit (2026-11-23, all Fable "low, not blocking")
- perf-harvest-2 (785979c): the WalkAhead drop test does not prove the wiring (needs a gated registry wrapper,
  `crates/purge-scan/tests/m1b_framework.rs:423`); held-bytes still omits Vec<RegValue>/Vec<Held> slack
  (`refscan.rs:914`); skip the empty flush when `held_bytes == 0` (`refscan.rs:1318`).
- ui-broker-followups (5722af8), `ui/Purge.App/Views/Uninstall/UninstallView.xaml.cs`: stale "The scan is on the
  Leftovers page." bar after a Programs check replaces the page (:356); a fresh completion still replaces an unread
  Leftovers outcome (:604, hold when `LeftoversOnScreen` and phase Result/Interrupted/Undone); "Waiting for a
  leftovers check." shown with nothing disabled (:326); `HandOff` clears `_droppedHeld` too early (:621); no test for
  `StageRerun` in `RetryAsync` (`UninstallPipeline.cs:388`); off-screen `LeftoversView.Show` needs one e2e/manual pass
  (hold -> leave Leftovers -> return); `ReviewPage` can be internal.
- Fixed in 44b1472: the M3 security run looked for the old cancelled-bar text.
