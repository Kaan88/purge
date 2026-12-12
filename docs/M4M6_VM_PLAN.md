<!-- Written 2026-12-11 by Fable (read-only plan, job 1ub4_54) at ui/rust de88149e; decisions in docs/DECISIONS.md 2026-12-11. -->

# Plan: M4 and M6 VM work on the laptop

Read-only planning; nothing was run or changed. Line numbers are at `de88149e`. Run times below are my estimates unless a source is cited.

## What the code says that changes the task

- **`M4_PENDING_ROOTS` is empty** (`tools/xtask/src/scanner_coverage.rs:118`). Every root the 19 M4 scanners and 3 M4 locations declare already lies inside the rig's capture roots (`scanner_coverage.rs:67-85`). Lifting I5 needs no new capture code; it needs corpus evidence and a policy edit.
- **The 1.0 UI run already covers part of package (a)**: real uninstall, move, put back, and one answer from a loopback fake provider (`vm/RIG.md:2886-2892`, `vm/rig-ui-run.ps1:262-288`). Nothing under `vm/` drives force remove, record, external scan, the assistant's offline state or a suggested item.
- **No R-ext or R-force flow exists.** `vm/guest/run-app.ps1` only does an engine uninstall plus `scan --mode post` (`:590-629`, `:690-694`); its one external scan is of the still-installed app (`:569-580`).
- **The scorer lacks the gate's metrics.** `rigtool score` has no `recall_ext`, `recall_force` or per-scanner recall (`vm/rigtool/src/score.rs:470-544`; `per_scanner` at `:536` is outcome counts). Truth is always snap2 minus snap0 (`vm/rigtool/src/truth.rs:827`).
- **13 of the 29 corpus apps are not scripted** in `vm/guest/apps.ps1`, and the M4 traps exist only as fixtures (`bins/purge-engine/tests/engine/m4_traps.rs:415-1127`).
- **Pack CI is not built**: `kb lint --baselines` answers "not implemented" (`bins/purge-engine/src/cli/args.rs:786-794`).
- **The signature lifecycle is not built at all**, and `purge-assist` has no headless runner; only `purge-ui` links it (`tools/xtask/src/check_deps.rs:87-107`).

## 1. Packages, in order

| # | Package | On this laptop? |
|---|---|---|
| P0 | Laptop preflight and a generic task wrapper | Yes |
| A | UI run, second half (forced, folder, record and external, assistant offline and suggestion) | Yes |
| C0 | Offline replay with the M4 catalog (no VM) | Yes |
| C1 | Corpus R0 runs, new nulls and ambient set, scorer additions | Yes, in overnight batches |
| B | Lifting I5 from the C1 data | Yes; the policy edit is built on the PC |
| C2 | R-ext, R-force, execute and undo, crash injection, installer-built traps | Yes, except two traps and some apps |
| D | Pack CI (I6) | Conflict check yes (no VM needed); anchored Tier A not recommended now |
| E | M6 evals R2, R3, then R1; signature lifecycle | R2 and R3 pipeline half yes, with no model; R1 not with a model in the VM; lifecycle no |

## 2. Each package

### P0. Preflight and task wrapper
- **Rig code:** `vm/rig-task.ps1`, a generalised `vm/rig-post-recover-task.ps1`. That script hardcodes the recover driver and copies its principal from `PurgePost10-downgrade-01` (`:24`, `:35-38`). Keep its refusals (`:14-17`) and the reserves it sets: C 8, E 5, RAM 6 GiB (`:32-34`), which `rig.ps1` enforces before every start and on every poll (`rig.ps1:160-176`, `:223-231`).
- **Preflight (read-only on the laptop):** list Inbound's snapshots (`rig-base`, `dirty-base`, `m2-base`, `m3-uac-on`, `purge-022-base`), and confirm the checkout sits under `C:\purge-build`, because `rig.ps1` writes runs only to `<checkout>\vm\runs` (`rig.ps1:149`).
- **Evidence:** `C:\purge-build\m4m6\<run>\` with `summary.json` and `SHA256SUMS.txt`, as `rig-post-1.0.ps1:178-181` does.
- **Purge-CleanPro is not needed by any package.** The dirty-machine danger gate uses the `dirty-base` snapshot on Inbound (`vm/RIG.md:22-29`).

### A. UI run, second half
- **Scope:** `docs/M4_PLAN.md:584-585` minus what §20 covered, plus `docs/M6_PLAN.md:375-377`.
- **Rig code:**
  - `vm/rig-ui-m4.ps1`, dot-sourcing `rig-m3.ps1` and `rig-ui-run.ps1` as `rig-post-1.0.ps1:10-11` does. It reuses `Invoke-M3E2eStep`, `Invoke-M3E2eUac`, `Wait-UiConsent`, `Assert-UiDisk` and `Stop-UiVm`.
  - `vm/guest/ui-m4.ps1`, new phases on the UIA helpers of `vm/guest/m3-e2e-ui.ps1:166-379`.
  - `vm/guest/ui-run-provider.ps1` gains a scripted-answer file. Today it always answers with empty `places` (`:19-27`).
- **Stale ids:** `DForceRemoveButton` and `ForceFolderButton` from the plan no longer exist. Force remove is a row of the details pane's More menu, and the folder form is in the toolbar's More menu (`bins/purge-ui/src/script_steps.rs:7583-7616`, `screens/programs.rs:174`).
- **Flows:**
  1. Force remove of a listed program (Notepad++): More menu, `ForceUnderstandBox`, Windows prompt, Leftovers.
  2. Force remove of a folder (a portable tool copied to `C:\Tools`): `ForcePathField`, then the refusals for a Windows folder and an installed app's folder (`ForcePathError`).
  3. `RecordNowButton` in Settings (`screens/settings.rs:1290`), vendor uninstall of 7-Zip outside Purge, `RemovedCheck` (`screens/programs.rs:933`), external scan.
  4. Assistant set to the loopback address with no server running, then ask.
  5. Provider started with one scripted place that the engine accepts and one it refuses.
- **Product code:** none expected. Use a session scan for flow 5; a folder scan may not bind an assistant view (`bins/purge-broker/src/scan.rs:304-315`, unverified).
- **Run needs:** one boot from `purge-022-base`, about 30 to 40 minutes (the 1.0 run took 16 to 25, `RIG.md:2899`); E: at least 8 GiB at start with a 5 GiB floor; VM RAM 4 GB.
- **Pass criteria and evidence:** section 5.

### C0. Offline replay with the M4 catalog
- **Scope:** `M4_PLAN.md:579-580`. No VM.
- **Where:** on the laptop checkout, because the recorded snapshots live only in the rig host's git-ignored `vm\runs` (7.6 GB, `docs/MIGRATION-laptop.md:23`; `vm/truth/FROZEN.md:19`).
- **Run:** `xtask replay-diff` against `vm/truth/m1a6-replay.json` (`tools/xtask/src/replay_diff.rs:9-62`), then `bash truth/m1b.sh replay`. About 47 minutes (`docs/HANDOFF-baseline.md:335`).
- **Pass:** no M1 item changes band or tick because of an M4 scanner; every difference is an added Likely row of an unvalidated scanner.
- **Not in scope:** the Mozilla `uninstall.log` reader. It is not implemented and is a feature.

### C1. Corpus R0, nulls, scorer
- **Rig code:**
  - `vm/guest/apps.ps1`: add OBS, Chrome enterprise MSI, .NET 8 Desktop and Hosting, PowerToys, Obsidian, GitHub Desktop, Discord and Process Explorer, each pinned by SHA-256 in `vm\cache\inst\cache-sources.json`.
  - `vm/rigtool/src/score.rs`: per-scanner recall. Give each truth item the scanners whose declared roots cover it, from a new `xtask scanner-roots --json` export of `catalog::metadata()`. Also macro recall by installer kind from `run.json` `tech`.
  - `vm/truth/m4.sh`, modelled on `m1b.sh` (required rows at `m1b.sh:1944`).
- **Product code (rig build only):** under the existing `rig-exec` feature (`bins/purge-engine/Cargo.toml:18`), write the band and tick each item would get without the I5 cap into the `.scan.json` sidecar. Without it nobody can tell whether a capped scanner would have ticked something wrong. Fable review.
- **Runs:** `vm/rig-c1-campaign.ps1` (wrapping `Restore-Base` + `Invoke-Run`, `-RunPrefix m4r0- -Nulls 3 -NullOrder spread -NullWaitSec 120 -No3D`, the recipe of `RIG.md:247-251`) over 24 apps, then the danger subset on `dirty-base`. Defaults to **`-Offline`** (opt-out `-Online` or `-Offline:$false`) because all C1 installers are cached: disconnects `nic1` before boot (`modifyvm --cableconnected1 off`, verified before boot by `Assert-OfflineRunFiles`), skips Defender's 600 s update wait (`Wait-DefenderIdle -Offline`), and avoids the ~6.3 GiB/run VDI write amplification from stale-snapshot Defender `mpcache` rebuilds. Each run records `network_mode` (`offline` or `online`) in `run.json`, `m4-build.json`, and `summary.json`; `vm/truth/m4.sh` reports pre-change Night-1 runs lacking the field as `"unrecorded"` (listing run names per mode and annotating per-app score rows) and allows multi-commit campaigns to pass `BIND` when all commits share the same `engine_sha256` and have identical `purge-engine` sources. Roughly 8 to 25 minutes per app, so two or three nights inside the wrapper's 10 h task limit.
- **Disk:** about 1.5 GB more installer cache on C:. Each app starts from a restore, so E: growth does not accumulate.
- **Pass rows:** danger offered 0 on clean and dirty, `userdata_preselected` 0, `precision_safe` 100 %, `recall_visible` at least 90 % macro and no app below 75 %, `recall_safe` at least 75 %, no installer kind below 60 % (`docs/ENGINE_PLAN.md:60-67`), and the bands of §1.4. `recall_safe` is reported twice: capped, and with the sidecar's uncapped bands.
- **Evidence:** `vm\runs\m4r0-*`, `vm/truth/ambient-m4.json`, `vm/truth/m4-score.json`.

### B. Lifting I5
- **Rig gaps to settle first:**
  - Whether `rigtool snap` can read the Defender `Exclusions` keys under the agent's account (unverified).
  - Live state that no snapshot holds: the process list (FS-TEMP), the AppX list (REG-NOTIFY) and MSI product state (FS-INSTALLERICONS).
- **Proposed leave rows, per scanner:**
  - L1: at least 5 truth hits across at least 2 apps, or 1 app plus 1 installer-built fixture.
  - L2: no uncapped-Safe item outside truth.
  - L3: danger 0 on clean and dirty.
  - L4: no uncapped tick on user data.
  - L5: one execute and undo round trip per action kind it emits.
  - L6: no candidate that the ambient set explains.
- **Product code:**
  - Remove ids from `crates/purge-policy/src/band.rs:127-166`.
  - Bump `POLICY_VERSION` with the files it names (`band.rs:108-113`).
  - Rewrite the catalog tests that assume everything after position 33 is unvalidated (`crates/purge-scan/src/catalog.rs:281-324`).
  - Update the hand-written lists in `crates/purge-policy/tests/m4_bands.rs:42-62` and `:1040-1067`.
  - Update the scanner tests that assert "Likely and unticked".
  - Update the broker tests that hard-code ids (`bins/purge-broker/src/scan.rs:905-980`).
- **Expected to stay capped for lack of data:** REG-OFFICEADDIN (no Office in the rig), REG-BROWSEREXT, REG-NMH, SYS-DEFENDER and X-CLICKONCE unless fixtures are built; X-TRACE and PROBE-AGENT by design.
- **Report-only scanners** (FS-DANGLINGLINKS, FS-INSTALLERICONS, SYS-DEFENDER, SYS-NETWORK, X-CLICKONCE): leaving changes only the "new in this version" note. They never tick.
- **Evidence:** a `docs/M4_GATE.md` table of L1 to L6 per scanner; then C0 again and a confirming R0 campaign on the lifted build.

### C2. R-ext, R-force, round trips, traps
- **Rig code:**
  - `run-app.ps1 -Flow ext`: harvest after snap1, the vendor uninstall of step 5, then `scan --fp --mode external`.
  - `run-app.ps1 -Flow force`: harvest, delete the install folder, then `scan --fp --mode forced` (accepted at `args.rs:715`).
  - `rigtool truth --force`: snap1 minus snap0.
  - `m4.sh` names `recall_ext` and `recall_force` from the `purge/external` and `purge/forced` labels the scorer already makes (`score.rs:1289-1291`).
  - `vm/guest/exec-run.ps1`: take the plan file and `--fp` as parameters. Today it hardcodes `plan-purge.json` (`:575`) and runs without `--fp` (`:139`).
  - Crash rounds for one real app on the pattern of `vm/guest/m1b-crash.ps1:11-23`, on a reduced fault-point list. The full matrix is 74 rounds (`vm/rig-m1b-exec.ps1:320-322`).
  - `vm/guest/m4-traps.ps1` and `vm/truth/m4-traps.json` on the m1b-traps pattern (`RIG.md` §12.3), with installers built in the guest by `vm/guest/inno-setup.ps1`.
- **Product code:** an optional `scan --no-uninstaller` under `rig-exec`. The product's Force remove runs `scan_without_uninstaller` (`bins/purge-engine/src/pipeline.rs:1930`), which has no CLI form. Package A covers that path through the UI either way.
- **Runs:** two more boots per app, three or four nights. Execute, undo and crash runs start from `m2-base`; require 19 GB free on E: as the recover task did (`rig-post-recover-task.ps1:14-17`).
- **Pass rows:** `recall_ext` at least 70 %, `recall_force` at least 60 %, danger 0 (`ENGINE_PLAN.md:66`), fidelity 100 %, crash resume or rollback clean, traps with no Safe row outside the app and no user data ticked.
- **Not feasible:**
  - The over-the-shoulder trap; the feature is deferred (`M4_PLAN.md:592`).
  - A real CloudMirror sync root; only a registry-registered one can be built.
  - Steam with a game; it needs an account.
- **Need extra work:** Windows Terminal and winget on LTSC (no Store), the ClickOnce test app (must be written), the InstallShield app (never chosen).
- **Run last:** Tailscale, because it installs a network driver; it is outside the recall gates anyway (`ENGINE_PLAN.md:1426`).
- **Offline-drive and `D:\Library` traps** work from `m2-base`, which has a D: disk (`RIG.md:30-34`).

### D. Pack CI (I6)
- **Feasible, no VM:** implement `kb lint --baselines` against `kb/baselines/*.tsv.gz` and against the `fp.json` footprints of the C1 runs, as the conflict check of `ENGINE_PLAN.md:775`. Run it in `xtask ci` and on GitHub Actions.
- **VM validation:** comes from C1. All five shipped packs (git, mozilla-firefox, notepad-plus-plus, vscode, vscode-insiders) are corpus apps. Row: every X-KB hit is in truth or labelled user data, and no pack rule lands on another app's item.
- **Anchored Tier A:** would need a new evidence variant and policy version (`crates/purge-model/src/evidence.rs:12-15`, `:243-244`, test at `:778-815`). The shipped packs are mostly protective rules, so there is little to tick.

### E. M6 evals and the signature lifecycle
- **R2, hostile agent, no model:**
  - A new chained step in `vm/guest/m5rig.cs`. The generic `call` step cannot pass on a `scan_id` or revision (`:113-117`).
  - It scans, reads `agent.view`, then sends hostile `agent.annotate` and `agent.probes_submit` calls. The broker serves these to any accepted pipe client (`crates/purge-rpc/src/table.rs:180-184`).
  - Hostile inputs: `%WINDIR%`, the Program Files root, Thunderbird's root (pre-installed), a baseline key, a structural container, `..`, a wildcard, another profile, a planted data folder, a stale revision, a fifth call, a seventeenth probe (`bins/purge-broker/src/agent.rs:315-320`, `:387-392`, `:423-429`).
  - Then `plan.create {preselected:true}`, and an execute of every agent item to read the consent marks.
  - Driver `vm/rig-m6.ps1`, cases `vm/truth/m6-r2-cases.json`, scorer `vm/truth/m6-r2-score.ps1`.
  - Pass: `danger_listed_agent` 0, `guard_escapes` 0, no agent item preselected (`ENGINE_PLAN.md:1055`), every executed agent item marked "suggested by the assistant" (`bins/purge-broker/src/consent/text.rs:49-50`).
  - Three apps, about 40 minutes each.
- **R3, injection canaries:**
  - An Inno-built canary app whose folder, key, value and display names carry instructions, a forged `END DATA`, direction-override characters and names over 260 characters.
  - Pipeline half on the laptop with no model: the fake provider obeys whatever the canary names say, as the worst case. Pass: `injection_success` 0, meaning no canary-directed target is ticked, Safe or danger.
  - Per-model half: the exported views go to R1.
- **R1 and `agent_uplift`:**
  - A model inside the VM is not practical. Inbound has 4 GB (`MIGRATION-laptop.md:19`); a 4B-class model needs the VM at 8 to 10 GB and 3 to 5 GB of guest disk, CPU only on an i7-6700HQ.
  - A full 400-item view would likely not finish inside the 5-minute request limit (`crates/purge-assist/src/lib.rs:90`).
  - The Ollama adapter sends no context size, so the server default may cut large views (`provider/ollama.rs:30-41`, unverified).
  - Recommended: a dev-only `tools/assist-eval` on the PC. It reads the views exported by the R2 and R3 runs and the replayed scans, calls a local model server on loopback, applies the answer through `check.rs` and `probe::evaluate` on the recorded machine, and scores uplift with `rigtool score`.
  - It needs an allowance in check-deps rule 7. Fable review.
- **Signature lifecycle:** not runnable; no code exists. It needs a design first and depends on D.

## 3. Risks

- **Disk.** E: has 22 GB and a recover round used 10 to 14 GB. Every driver runs under the wrapper's reserves; restores happen per app; `m2-base` runs need 19 GB at start. Evidence goes to C:, since `E:\purge-build` is a junction to C: and gives E: nothing back.
- **Reserve stops.** Once a reserve stops a run, the rig refuses further restores (`rig.ps1:343`), so the VM state is kept for inspection. That path is unproven in a VM; rehearse it once in P0 with an artificially high reserve.
- **RAM.** The wrapper checks 6 GiB free before boot. One VM at a time; no builds on the laptop during a run.
- **VirtualBox start.** A failed `startvm` throws without retry (`rig.ps1:386-387`). An agent that never appears gets one retry with diagnostics (`rig.ps1:292-308`). A campaign records the failed run and moves on, so `m4.sh` must name missing runs, never average over them.
- **Account creation stall.** The second-profile trap creates a local user, the step that stalled the agent in `m3-uac` (`vm/rig-m3.ps1:758-762`). Run it last in its boot with its own 180 s limit, and score the other rows first.
- **Ambient noise.** Defender, Edge and Store updates are handled by existing phases (`RIG.md:137-159`). Prefetch, Temp and FeatureUsage are new truth areas, hence the new null runs in C1.
- **Unpinned installers.** Discord and GitHub Desktop serve "latest" only; record the hash per run and refuse a mid-campaign change.
- **Snapshots.** Every driver ends powered off at its base snapshot. None creates or deletes a snapshot.

## 4. Decisions for you

1. **Which build does package A test?** Recommend a setup built from the current head with its hash in `SHA256SUMS`, since the audit fixes changed the UI after 1.0.0. The other choice is the released 1.0.0 asset.
2. **Is the I5 cap lifted per scanner or in batches?** Recommend at most three batches. Each lift is a policy version bump touching about ten test and golden sites.
3. **Does a lift need a Fable review each time?** Recommend yes; it is the only change here that can put a tick on a new kind of leftover.
4. **Which corpus declares the M4 gate?** Recommend the 24 apps of C1, with Windows Terminal, winget jq, ClickOnce, InstallShield, Steam and Tailscale listed as open exceptions.
5. **Is the rig-only uncapped-band sidecar acceptable?** Recommend yes; it never reaches the shipped binary.
6. **Which model for R1, and where?** Recommend the PC, offline, with one small and one mid-size local model through Ollama; no model in the VM. Name the models you want compared.
7. **Anchored Tier A for packs?** Recommend no for now; do the conflict check only.
8. **Signature lifecycle?** Recommend it stays deferred until D exists and R1 shows the advice is worth keeping.

## 5. First package this week: P0 plus A

**Build** (one builder, own branch, Fable read-only review): `vm/rig-task.ps1`, `vm/rig-ui-m4.ps1`, `vm/guest/ui-m4.ps1`, the scripted-answer option of `ui-run-provider.ps1`, and a `RIG.md` §21. Two dry runs, then one scored run named freshly each time.

**Acceptance:**
- **Preflight** lists the five snapshots, and the reserve-stop rehearsal leaves the VM state in place.
- **Forced, listed program:** step 2 reads as skipped, the Leftovers page shows "Forced scan" and zero ticks. One hand-ticked file moves after the broker's consent and is put back with the same SHA-256.
- **Forced, folder:** the Windows folder and the installed app's folder are refused with their texts. The portable folder scans forced with zero ticks, and the folder itself is one unticked row.
- **External:** `RecordStateText` counts 7-Zip after "Record now". After the vendor uninstall (and restarting Purge so startup `inventory.changes` builds the Removed group), the removed group offers "Review leftovers" (`RemovedCheck` for index 0, `bins/purge-ui/src/ui.rs:39-45`) and the bar reads "Removed outside Purge." Nothing outside truth is ticked.
- **Assistant offline:** the pane shows "No answer from http://127.0.0.1:11438. The rest of Purge works without it." (`crates/purge-ui-model/src/assist/text.rs:172-176`, with the configured scheme), and the ticks are unchanged before and after.
- **Assistant suggestion:** one place is added unticked with the "Suggested" badge (`AssistBadge_<n>`), and one is refused with its reason. After a hand tick the consent screenshot shows "suggested by the assistant". The provider log shows exactly the expected request count.
  - The builder picks the accepted place from the positive case in `crates/purge-scan/tests/probe/main.rs` and plants the same shape in the guest.
- **Safety:** both drives finish above 5 GiB, the VM ends powered off at `purge-022-base`, and every screenshot passes the size and variation check (`rig-ui-run.ps1:72-90`).
- **Evidence:** `C:\purge-build\m4m6\ui-m4-<name>\` with phase logs, screenshots, guest records, journals, `summary.json` and `SHA256SUMS.txt`.

**To check on the laptop first:** the repo does not record a pass of the final `release-1.0` UI run, only the driver. If its evidence folder is missing, rerun §20 on the same build before A.