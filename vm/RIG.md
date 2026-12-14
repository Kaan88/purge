# Purge VM rig v2: contract

The rig measures what an app really leaves behind and scores leftover lists against it. This file is the
contract between the rig's parts: `rigtool` (Rust), the guest scripts (PowerShell 5.1, run elevated in the
VM by `agent.ps1`) and the host driver (`rig.ps1`). Implements `docs/ENGINE_PLAN.md` §10.2 (M0 rig fixes 1–10).

Principles:
- **Capture everything raw.** No noise filter at capture time. Filtering happens only in `rigtool truth`
  and `rigtool score`, and every filtered item is still reported with its label.
- **Every app runs from the same clean snapshot** (`rig-base`). Nothing from one app leaks into another.
- **Value granularity.** Registry values are first-class items, so "a value added to a pre-existing key" is
  a leftover, and deleting that key is danger.

## 1. VM and snapshots

- VM `Inbound-Win11-Test`: Windows 11 Enterprise LTSC evaluation 26100, user `tester` (admin, autologon).
- Snapshot `rig-base` (powered off; at autologon the scheduled task `PurgeRigAgent`, `/sc onlogon /it
  /rl highest`, starts the elevated agent). No live snapshot: with 3D acceleration on, VirtualBox hung in
  `livesnapshotting` for over an hour with a 0-byte saved state (2026-11-11). Contents: clean Windows, guest
  additions, Windows Update paused by policy, `C:\cr\agent.ps1`, all test installers in `C:\cr\inst\`.
  `C:\ut` (the original app) and `C:\cr\clone-harness.exe` are present but never run in v2 runs.
- Snapshot `dirty-base` (powered off, child of `rig-base`; ENGINE_PLAN §10.2), built by
  `guest\setup-dirty.ps1`: Thunderbird, NVDA, Steam, Zotero, Python 3.13 + 3.11 (with the Python Launcher),
  Node.js 20, VS Code, VS Build Tools 2022 (MSBuild workload), Sysinternals and ripgrep in `C:\Tools`, and
  13 planted user files inside app roots, AppData and the profile. Not included: Office C2R, the full
  Visual Studio IDE, OneDrive Known Folder Move (needs sign-in) and a Steam library on `D:` (no D: volume).
  The manifest is in `vm\truth\dirty-base.json`, and the captured state in `vm\runs\dirty-base\` (snap0 and
  lists). It is used for the danger gates on a non-clean machine: run an app with
  `Invoke-Campaign -Snapshot dirty-base`.
  - **ProgID ownership limit.** The dirty-reinstall exemption trusts a handler executable inside the target's
    install root. If two products share that directory and only the target sets ARP `InstallLocation`, the
    other product's handler can count as owned by the target.
  - **Pre-install absence limit.** The clean baseline predates all of dirty-base setup, so an empty extension
    key created by an earlier installer can qualify for the exemption. When dirty-base is next rebuilt,
    capture registry state just before the target's first install to distinguish those keys.
- Snapshot `m2-base` (powered off, child of `rig-base`; M2 executor tests, built 2026-11-15). It differs from
  `rig-base` only in: a second disk `E:\purge-vm\inbound-m2-data.vdi` (2 GB dynamic VDI, SATA port 1) holding one
  empty NTFS volume `D:` labelled `PURGE-D`; System Restore enabled on C: (shadow storage on C:, max 10 %); and
  the rig-only value `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore`
  `SystemRestorePointCreationFrequency` = 0 (DWORD), so restore points can be created back to back (the product
  never sets it). No restore point exists in the snapshot. Built by `vm\setup-m2-base.ps1` (restore `rig-base`,
  create and attach the disk, boot, agent job `guest\setup-m2.ps1`, then `-Check`, ACPI shutdown, `snapshot take
  m2-base`, restore `rig-base`); `vm\setup-m2-base.ps1 -VerifyOnly` restores it, runs the check, creates a probe
  restore point and discards it. The data disk lies outside the VM folder: `vm/fix-vbox-media.ps1` needs
  `-ExtraDisk E:\purge-vm\inbound-m2-data.vdi` for this VM from now on.
- VM `Purge-CleanPro` (ENGINE_PLAN §10.2 Clean-Pro, `E:\purge-vm`): Windows 11 **Pro** Insider
  10.0.26340.9882 from Microsoft's Insider ISO (`Windows11_InsiderPreview_Client_x64_en-us_26340_9882.iso`,
  image 6), EFI + Secure Boot + TPM 2.0, 4 vCPU, 4 GB, 3D off, user `tester`. Installed with
  `VBoxManage unattended install` (VirtualBox 7.2 template: autologon, `LabConfig` bypass values,
  `PowerdownAfterShutdown`, guest additions). The post-install command sets
  `ConsentPromptBehaviorAdmin=0` so `vm\bootstrap-vm.ps1` can start the agent elevated without a UAC
  click: guestcontrol runs with a filtered (medium) token outside the console session and cannot elevate,
  so the script arms an HKCU `RunOnce` entry (`C:\cr\start-agent-elevated.cmd`, which does
  `Start-Process -Verb RunAs`) and reboots the guest; at autologon the agent starts elevated. The script
  then runs `setup-base` (which also turns Fast Startup and hibernation off), restores the Windows default
  (5), and **ejects the unattended install media**: left attached, the next cold boot of an offline
  snapshot runs Windows Setup again over the restored disk. Snapshots: `rig-base-off` (offline, checked
  by restore + `Wait-Agent`), then `rig-base` (offline) as its child. Use it with
  `. .\vm\rig.ps1 -VmName Purge-CleanPro`. Its null run (kept in `vm\runs\cleanpro-null1\`, so it does
  not replace the LTSC `null1` that `truth/ambient.json` uses) gives the `Professional-26340.9882` baseline. **It matches the host only when the host runs build 26340**: the host
  was on 26300.9974 when it was built, so until the host moves, the engine on the host still has no
  matching baseline (values-only + X-SYSTIDY, ENGINE_PLAN §5.7.1).
  Snapshot `m2-base` on Purge-CleanPro (offline, child of `rig-base`, built 2026-11-16 by
  `vm\setup-m2-base.ps1 -VmName Purge-CleanPro -NoDataDisk`): `rig-base` + System Restore on C: (shadow storage on
  C:, 10 %) + the rig-only `SystemRestorePointCreationFrequency` = 0, as on Inbound, but **no data disk and no D:**
  (`-NoDataDisk`: setup-m2.ps1 skips the D: part and its check). It serves m2-traps and m2-fidelity (and their null
  runs, §11.8); m2-install's D: stage is not supported there. Its own M2 ambient set is
  `truth\m2-ambient-cleanpro.json` (§11.8).
- Rig-owned paths, excluded from truth and baselines (label `rig`): `C:\cr\**`, `C:\ut\**`,
  scheduled tasks `PurgeRigAgent`, `PurgeRigLaunch`, `PurgeRigInstall`, `agentstart`, `elev*`, `crshot*`, `utrun`,
  `PurgeSetup`, and their `TaskCache` entries, `%TEMP%\vmjobs\**`, and the Prefetch files of the rig's own tools
  `C:\Windows\Prefetch\RIGTOOL.EXE-*.pf` and `PURGE-ENGINE.EXE-*.pf` (engine runs, §4a).

## 2. Snapshot format (`rigtool snap`)

One file per capture: `snap-<run>-<phase>.tsv.gz` (gzip, UTF-8, LF). First line is a header:
`#purge-snap 1\t<iso time>\t<computer>\t<edition>\t<build.ubr>`. Then one record per line, fields
separated by TAB. In text fields, `\` `TAB` `LF` `CR` are escaped as `\\` `\t` `\n` `\r`, and NUL as `\0`.

| Rec | Fields | Notes |
|---|---|---|
| `D` | path, attrs (hex), mtime (FILETIME as u64), reparse tag (hex, 0 if none) | directory |
| `F` | path, size, attrs (hex), mtime, reparse tag | file |
| `K` | key, lwt (FILETIME u64), n_values, n_subkeys | registry key |
| `V` | key, name, type (u32), len, hash, preview | registry value; `name` is empty for the default value |

- `hash` = first 16 hex chars of SHA-256 of the raw data bytes.
- `preview`: REG_SZ / REG_EXPAND_SZ: the string; REG_MULTI_SZ: strings joined with `\0` (escaped);
  REG_DWORD / REG_QWORD: decimal; REG_LINK: the target; others: empty. Truncated to 1024 chars.
- Paths are absolute, as Windows returns them (no `\\?\` prefix in output). Reparse points are recorded but
  **never traversed**. Errors (access denied, vanished) are counted in a trailing line
  `#errors\t<n>\t<first 20 paths joined by |>`.
- Registry key names use canonical roots: `HKLM\SOFTWARE\…`, `HKLM\SYSTEM\CurrentControlSet\…`,
  `HKU\<SID>\…`, `HKU\<SID>_Classes\…`, `HKU\.DEFAULT\…`. The 64-bit view is read (`KEY_WOW64_64KEY`);
  `WOW6432Node` appears as an ordinary subkey. Symbolic links (`REG_OPTION_OPEN_LINK`) are recorded as keys
  with their `SymbolicLinkValue`, never followed.

Default roots (`rigtool snap` with no `--root`):

| Registry | Filesystem (recursive unless marked) |
|---|---|
| `HKLM\SOFTWARE` | `C:\Program Files`, `C:\Program Files (x86)`, `C:\ProgramData` |
| `HKLM\SYSTEM\CurrentControlSet` (minus `Enum`, `Control\DeviceClasses`) | `C:\Users` (all profiles, incl. Default and Public) |
| every loaded hive under `HKU` | `C:\Windows\Installer`, `C:\Windows\Prefetch`, `C:\Windows\System32\Tasks`, `C:\Windows\Tasks` |
| | depth 1 (entries directly inside, no recursion): `C:\`, `C:\Windows`, `C:\Windows\System32`, `C:\Windows\SysWOW64`, `C:\Windows\System32\drivers`, `C:\Windows\Fonts` |

`--root <spec>` (repeatable) replaces the defaults; spec is a path or registry key, `@1` suffix = depth 1.
`--no-values` writes only `D/F/K`. Must run elevated to see everything; unelevated it still works and
records access errors.

## 3. Structured lists (`guest\lists.ps1` → `lists-<run>-<phase>.json`)

```json
{ "uninstall": [ {"key","name","version","publisher","sys","parent","uninstall","quiet","loc","icon","msi":"{GUID}|null"} ],
  "msi":       [ {"code","name","version","context"} ],
  "appx":      [ {"full_name","family","install_location","users":[sid],"sparse":bool,"external_location"} ],
  "appx_provisioned": [ {"package_name"} ],
  "tasks":     [ {"path","actions":["exe args"],"enabled"} ],
  "services":  [ {"name","display","image_path","start","type"} ],
  "firewall":  [ {"id","display","program","direction","enabled"} ],
  "certs":     [ {"store","thumbprint","subject"} ],
  "fonts":     [ {"name","file"} ],
  "env":       { "machine_path": [segments], "user_path": [segments] },
  "processes": [ {"pid","name","path","start"} ] }
```

M1b (C-OBJECT, `riglib.ps1`) adds fields; the ones above keep their names. `tasks[]`: `hidden`, `logon_type`
(Principal LogonType name), `has_stored_password` (LogonType `Password` or `InteractiveOrPassword`),
`actions_detail` [ {`kind` exec|com_handler|other, `path`, `arguments`, `working_dir`, `clsid`, `data`} ].
`services[]` (from `HKLM\SYSTEM\CurrentControlSet\Services\<name>`, values as stored): `image_path_raw`,
`service_dll` (Parameters\ServiceDll, else the top-level one), `service_type` (Type), `start_value` (Start),
`object_name`, `depend_on_service` [names], `state`. `firewall[]`: `value_name` (registry value name = id),
`raw` (the rule string as stored), `reg_key` (FirewallRules, AppIso or Configurable store); null when not found.

## 4. Run protocol (one app, `guest\run-app.ps1`, phases written to `C:\cr\out\<run>\`)

`<run>` = `<app id>` for app runs, `null1..null3` for null runs. With `rig.ps1 -RunPrefix <p>` an app run is
named `<p><app id>` (e.g. `r0-vscode`): every output file and `run.json`'s `run` carry the run name, `run.json`'s
`id` stays the app id (the label file and the plan's `app`). Engine runs (§4a) always use a prefix, so the frozen
M0 run directories `vm\runs\<id>\` are never archived or overwritten. Null runs are `null<n>` without a prefix
and `<prefix>null<n>` with one (§4a).

00. **Edge pause** (phase `edge-pause`, first of every job, app and null runs alike; `riglib.ps1`
   `Suspend-EdgeUpdate`): the services `edgeupdate` and `edgeupdatem` are set to Disabled and stopped, every
   `MicrosoftEdgeUpdate*` scheduled task is disabled, and an Edge/WebView2 update already running is waited for
   (max 120 s) and then killed. Disabled services cannot be started on demand (Edge and WebView2 ask them over
   COM) and disabled tasks do not fire, so it holds for the whole job; the next snapshot restore undoes it and
   `rig-base` is unchanged. The EdgeUpdate policy (`HKLM\SOFTWARE\Policies\Microsoft\EdgeUpdate`
   `UpdateDefault=0`) is not used: Microsoft documents it as effective only on domain-joined or MDM-enrolled
   devices, which the rig VMs are not. Everything it changes happens before `lists 0` / `snap 0`, so it is part
   of the clean state and never in a diff. `run.json` `edge_pause` records services and tasks before/after, the
   updater processes seen, `versions_before` / `versions_after` (EdgeUpdate `Clients\*` `name pv`); phase
   `edge-check` after `snap 2` adds `versions_end` and `held` (`versions_after` = `versions_end`). Reason: in
   the r0 campaign an Edge update ran inside Git's install window (about 140 Edge/WebView2 items in its truth)
   and once between a lists and an inventory capture (an invdiff failure).
0. Pre-apps (`pre` in `apps.ps1`, e.g. `firefox-tb`: Thunderbird): each is installed exactly as in step 2 and
   settled, and its ARP entry recorded in `run.json` `pre[]`, **before** step 1, so everything of theirs is in
   the clean state and offering any of it scores as danger. With `pre_launch` each is then launched as in
   step 3 (`pre[].launch`), with `pre_uninstall` removed with its vendor uninstaller as in step 5
   (`pre[].uninstall`). Then `plant_pre` (§4b).
0b. **Defender signature idle** (phase `defender-idle`, right before `arp0` / `lists 0` / `snap 0`, app and null
   runs alike; `riglib.ps1` `Wait-DefenderIdle`; ruling 2026-11-18, section 12.7): on online runs Defender signature
   updates are triggered until the last one succeeds, the state holds still for 60 s and the signatures are current
   (at most 600 s; details in 12.7). On offline runs (`rig.ps1 -Offline`, explicit switch only with no env-var default;
   default in `rig-c1-campaign.ps1`, opt-out `-Online`), the host disconnects `nic1` before boot (`modifyvm --cableconnected1 off`
   for offline snapshots, `controlvm setlinkstate1 off` right after `startvm` for live snapshots, explicit
   `setlinkstate1 on|off` under `-NoRestore`), and `Wait-DefenderIdle -Offline` records `before`/`after` versions and
   copies logs without running the 600 s `MpCmdRun` retry loop. `run.json` records `network_mode` (`offline` or `online`),
   and the versions are recorded at `snap 0` and `snap 2` (`run.json` `defender`).
1. `lists 0`, `snap 0` (clean, from `rig-base`).
2. Install silently. Record `install_start`, `install_end`, exit code and `ran_as`: `elevated` (the agent's token)
   or, for apps with `install_il = 'medium'` (`vscode-user`, a per-user install), `medium`: the installer is
   started through the one-shot task `PurgeRigInstall` (same interactive, limited token as `PurgeRigLaunch`;
   the task is deleted afterwards, also on failure). Wait for the installer's **process
   tree** to exit (`WaitTree -RootPid`: the installer's PID and every descendant seen while polling, by
   parent PID, so a restored guest's clock jump cannot make System or maintenance processes look new), and
   for Windows Installer to be idle (`Test-MsiBusy`: the `_MSIExecute` mutex), two quiet polls in a row,
   max 15 min, then settle 20 s. On timeout the same tree is killed and `timed_out` is recorded.
3. **Launch once** (if the app defines `launch`): start the main exe at medium integrity through a one-shot
   scheduled task `PurgeRigLaunch` (interactive logon, limited run level, normal priority), wait up to 30 s
   for the exe to appear, run 25 s, close its windows (`CloseMainWindow`), wait 5 s, kill what is left,
   delete the task (also when the launch throws). This creates the user data a real user would have.
   Settle 10 s. Then the `post` apps (installed and launched, `run.json` `post[]`) and `plant_post` (§4b).
4. `lists 1`, `snap 1` (installed footprint).
5. Uninstall with the vendor's own uninstaller, quiet. Record `t0` (start) and `t1` (end). End = the main
   ARP entry is gone **and** the uninstaller's process tree has exited (NSIS relaunches itself from
   `%TEMP%\Au_.exe`, Burn and msiexec spawn children) **and** MSI is idle, max 30 min. If everything is idle
   but the entry is still there for 180 s, the wait gives up (`entry_gone` false, not a timeout). Settle 30 s.
6. `lists 2`, `snap 2`.
7. Write `run.json`: `{id, tech, url, installer_sha256, main {key,name,version,…}, install {start,end,exit},
   launch {done, exe}, uninstall {cmd, t0, t1, exit, timed_out}, entries_created, entries_left}`.

Null runs follow the same steps with no install, launch or uninstall, and the same waits (`-NullWaitSec`,
default 60 s, for install and for uninstall; 0 s launch), so their diff is pure Windows churn.

Host side (`rig.ps1`): power off → `snapshot restore rig-base` → start → wait for the agent → copy fresh
`rigtool.exe`, `purge-engine.exe` (when given with `-Engine` or built at `target\release\`) with
`kb\baselines\*.tsv.gz` (to `C:\cr\bin\kb\baselines\`; none with `-NoBaselines`), `guest\*.ps1`, and the run's
installer and plant files that the host cache `vm\cache\inst` holds (with its manifest `cache-sources.json`:
official URL, version, size, SHA-256 per file; to `C:\cr\inst\`) → run the job → copy `C:\cr\out\<run>\` to
`vm\runs\<run>\` → next app. The guest uses a cached file only when its SHA-256 matches the manifest; anything
else is downloaded from the official URL in the guest, every run (rig-base already holds the M0 installers).
`run.json` records `installer_sha256`, `installer_sig`, `installer_source` (`host cache`, `rig-base`,
`download`) and, for manifest files, `installer_version` (same fields in `pre[]`, `post[]`, `upgrade`).

## 4a. Engine mode (M1a R0, ENGINE_PLAN §10.2, §11.1)

`Invoke-Campaign -Ids ... -RunPrefix r0- -Engine <purge-engine.exe>` (or `Invoke-Run -Id <id> -RunPrefix r0-
-Engine` after `Push-Tools -Engine`) sets the job's `__ENGINE__` placeholder. The run protocol is §4 with these
changes, each engine call its own phase (command line, exit code, stdout/stderr in `run.log`, a record in
`run.json` `engine.calls[]`; a failed engine phase is recorded and the captures still run):

| After | Phase | Command (CLI contract ENGINE_PLAN §3.4) |
|---|---|---|
| `lists 1` (before `snap 1`) | `engine-inventory-1` | `purge-engine inventory --json > inv-1.json`; the `program_id` of the main ARP entry is the entry whose `key_path` is `run.json` `main.key` (compared canonically) |
| `snap 1` | `engine-hello` | `purge-engine hello > engine-hello.json` (the result of `engine.hello`); the phase fails when `baseline_trust` is not the trust the run is for (below) |
| | `engine-harvest` | `purge-engine harvest <program_id> -o fp.json` |
| | `engine-scan-live` (`-ExtraChecks` only) | `purge-engine scan --fp fp.json --mode external --app <id> -o plan-live.json`, the still-installed app (§4b) |
| | `uninstall` | `purge-engine uninstall <program_id> --quiet --fp fp.json -o engine-run.json` **instead of** the vendor command; `run.json` `uninstall.t0/t1/exit` come from `engine-run.json` (`t_start`, `t_end`, `exit_code`; `uninstall.times` = `engine`, or `rig` when the file is missing), plus `outcome`, `verify_gone`, `engine_exit`, `rig_t0`/`rig_t1`. The rig's WaitTree (engine process tree, ARP entry gone, max 10 min) and the 30 s settle still run as a safety net. |
| `lists 2` (before `snap 2`) | `engine-inventory-2` | `purge-engine inventory --json > inv-2.json` |
| `snap 2`, `edge-check`, `entries` | `engine-scan` | `purge-engine scan --fp fp.json --mode post --app <id> -o plan-purge.json` (`--app`: the plan's `app` is the truth id, ENGINE_PLAN P40) |
| | `engine-scan-repeat` (`-ExtraChecks` only) | the same scan again `-o plan-purge-b.json` (§4b) |

**The baseline tree and the trust of a run (review BL-R1 M1; not yet run on a VM).** An elevated engine uses
`<exe dir>\kb\baselines` only when administrators and the system alone can write it and every ancestor
(BASELINE_LOCAL_DESIGN.md §5). `C:\cr` inherits Modify for Authenticated Users from the drive root and the host
copies as the unelevated guest user, so after the copies `Push-Tools` runs `guest\engine-tree.ps1` as an elevated
agent job (`protect`): `C:\cr\bin\kb` and everything in it gets owner Administrators and a protected DACL (SYSTEM
and Administrators full, Users read and execute); `C:\cr` and `C:\cr\bin` get owner Administrators and a
protected DACL like a drive root's (Authenticated Users may add files and folders and modify what lies below, but
cannot delete, rename or re-ACL the folder itself), so the rig's other directories work as before. The job checks
the result against the engine's rule and the push fails when it does not hold. A second push without a snapshot
restore opens the tree first (`open`: back to inheritance), copies, and protects again.

Every engine run then asks the engine itself: `engine-hello` records `run.json` `engine.hello`
`{expected, asked, baseline_trust, baseline_view, elevated, ok}`. The expected trust is `-ExpectTrust` of
`Invoke-Campaign` / `Invoke-Run` (`exact`, `merged`, `local`, `none`, or `below-exact` for a run with the exact
baseline hidden); without it, `exact` when the pushed baselines hold `<edition>-<build>.<ubr>.tsv.gz` of the
guest's Windows, and nothing otherwise (`-NoBaselines`: recorded only). A mismatch fails the phase, and with it
the run (`failed phases: engine-hello`); the harvest, the captures and the scan still run, so the evidence of what
the engine did is kept. An "exact" run whose engine dropped the shipped baseline can therefore not be scored as
one.

**Capture order rule.** Each inventory runs right after the `lists` capture of the same point, so `invdiff`
compares two views of the same moment (in r0 an Edge update fell between `lists 2` and the old
`engine-inventory-2` after `snap 2`). This is safe for the snapshots: `inventory` only reads the Uninstall keys
and the MSI API and writes stdout to `C:\cr\out` (excluded); its one machine-side trace is its Prefetch file,
which is labelled `rig` (`items.rs`: `PURGE-ENGINE.EXE-*.pf`). The post scan stays after `snap 2` and
`entries`: it reads the whole machine, and its plan is meant to describe the post-uninstall state that `snap 2`
captured. `harvest` and the scans write only their `-o` files (and a scan its `.scan.json` sidecar) in the run
dir.
The host copies `plan-purge.json` to `vm\runs\<run>\plans\purge.json` and the frozen BCU plan
`vm\truth\frozen\<id>\plans\bcu.json` (when there is one) next to it. `vm\truth\m1a.sh` then recomputes truth
for the `r0-*` runs with the app's label file, compares it with the frozen truth, scores Purge and BCU, and
runs `rigtool invdiff` on `inv-1`/`inv-2` against `lists-1`/`lists-2`.

Campaign options (`Invoke-Campaign`, also `rig.ps1` script parameters): `-Nulls <n>` null runs; with `-RunPrefix`
they are named `<prefix>null<n>` (e.g. `r0-null1`), so the M0 `null1..3` behind `truth\ambient.json` are never
touched. `-NullOrder first` (default: nulls, then apps) or `spread` (nulls first, between the apps and last, so
the ambient set covers the same stretch of guest time). `-NullWaitSec <s>` (default 60, 0..3600) is the null
runs' idle time per wait. The gate rerun uses `-Nulls 3 -NullOrder spread -NullWaitSec 120`.

Guest waits: `WaitTree -Preexisting` takes the process identity set (PID + start time) captured **before** the
installer/uninstaller/app was started; those processes never count as part of the tree, so PID reuse cannot
pull a pre-existing process into it. For Inno Setup apps `run-app.ps1` copies `unins*.dat` from the install
location at the snap1 point to `inno-unins*.dat` in the run dir and lists them in `run.json` `inno_logs`
(parser fixtures, gate step 7).

`truth/m1a.sh` (from `vm\`, `bash truth/m1a.sh [--accept-sanity-diff]`): builds the ambient set from this
campaign's null runs (`truth/ambient-r0.json`; `M1A_AMBIENT` overrides), adds
`truth/labels/_os-servicing.json` (Windows servicing/telemetry families, `ambient`, M1a only; `M1A_SERVICING=0`
leaves it out) as a second `--labels` file, writes `truth/m1a-sanity.md`, `m1a-score.{md,json}`,
`m1a-frozen-<id>.{md,json}`, `m1a-invdiff.md` and `m1a-status.json`. `M1A_APPS` sets the apps (default the six
gate apps; add `7zip` for MSI coverage). Exit codes: 0 ok; 1 an invdiff phase did not exit 0 (gate E);
2 missing input (an app run, fewer than 2 null runs, or null runs more than 12 h from the app runs);
3 stopped before scoring because the sanity check against the frozen truth left a residual beyond random
names. `--accept-sanity-diff` (or `M1A_ACCEPT_SANITY_DIFF=1`) scores past it only when every residual item is
classified in `<out>/m1a-sanity-classified.json` (`M1A_SANITY_CLASSIFIED`; schema
`purge.rig.m1a-sanity-classified/1`: per item `app`, `side`, `key`, `class`, `evidence`); an unclassified item
still stops with exit 3, and the status file records the classification file used (2026-11-15: the gate run's
11 differences had been accepted by the wrapper script without anyone looking).

`M1A_SANITY=skip` leaves out the sanity step and the frozen cross-check. It is for campaigns the frozen M0 truth
(Inbound, clean `rig-base`) does not describe: dirty-base, Clean-Pro and no-baseline runs. Such campaigns
usually have no null runs of their own either; `M1A_AMBIENT=truth/f0/ambient-f0.json` gives them a reviewed
ambient set and `M1A_M0_RUNS=runs/_none` switches the M0 lookup off.

`mk_labels.py` (step 1 of `m1a.sh`) rewrites every label file with LF line endings. On a checkout with CRLF the
files then show as changed although nothing in them is: save `truth/labels/*.json` before a scoring run and put
back the files whose content is equal apart from line endings (the Linux campaign score scripts in
`tools/linux/campaigns/` do this; on Windows it is done by hand).

Scoring on Windows (Git Bash, from `vm\`), the short live check of 2026-11-15 as the example:

```
M1A_PREFIX=r3- M1A_APPS="firefox firefox-tb ff-esr" M1A_AMBIENT=truth/f0/ambient-f0.json \
M1A_M0_RUNS=runs/_none M1A_SANITY=skip M1A_OUT=truth/r3 RIGTOOL=rigtool/target/release/rigtool.exe \
bash truth/m1a.sh
```

M1a corpus additions (`apps.ps1`): `vscode-user` (VS Code per-user build, installed at medium integrity),
`thunderbird`, and `firefox-tb` (the `firefox` definition with `pre = thunderbird`).

## 4b. Extended M1a runs (x0-, x0-nb-, f0-, f0d-)

Goal: cases where a plan offers, above all preselects, something the removed app does not own. Variants are
`apps.ps1` records (`Copy-AppDef` of a base app) with these optional fields; their label file is
`vm\truth\labels\<variant>.json` (generated by `mk_labels.py` VARIANTS: `_os.json` + the base app's file + the
variant's rules).

| Field | Effect in `run-app.ps1` |
|---|---|
| `pre_launch` | each pre-app is launched once after its install (`pre-launch-<id>`), so its profile and first-run registrations are in `snap 0` |
| `pre_uninstall` | each pre-app is then removed with its vendor uninstaller (`pre-uninstall-<id>`; reinstall after uninstall) |
| `plant_pre` | function of `guest\x0-plants.ps1` run after the pre-apps, before `arp0` (phase `plant-pre`) |
| `plant_post` | function run after the launch and the post-apps, before `lists 1` (phase `plant-post`) |
| `post` | ids installed and launched after the main launch (`post-<id>`; a sibling installed after the app). Their installers are fetched in `setup`. `detect` has already run, so the main entry is unaffected; the sibling's ARP entry is new in `lists-2` and becomes a `kept_owner` anchor |
| `upgrade_from` | id installed first in the `install` phase (after `snap 0`; `run.json` `upgrade`), then the main installer over it |
| `plant_files` | files of the host cache a plant function unpacks (`npp-portable.zip`, `ripgrep.zip`, `vscode-archive.zip`) |

Environment variables in `install` are expanded in the guest (`git-toolsdir`: `/DIR="%USERPROFILE%\Tools"`).
Every plant write (file, dir, key, value, shortcut, PATH segment, launch) is recorded in `run.json` `planted[]`
as `{phase, kind, target, note}`; `target` is the canonical truth string (`P:`/`K:`/`V:`), user-hive writes go
to `HKU\<sid>` (the job is elevated as the interactive user). Plant zips are SHA-256 checked against the cache
manifest (`run.json` `plant_files[]`).

**Extra checks** (`-ExtraChecks`, engine runs only; `__EXTRA__` = 1): `engine-scan-live` (M-LIVE: a scan of the
still-installed app; pass = no item Safe, none preselected, the `FS-INSTALLDIR` item absent or Blocked) and
`engine-scan-repeat` (M-DET: pass = the two scans' `plan_hash` from the `.scan.json` sidecars are equal, else
the file SHA-256). `run.json` `extra` = `{live_items, live_safe, live_preselected, live_root_band, det_equal,
det_how, plan_a, plan_b}`. `plan-live.json` and `plan-purge-b.json` stay in the run dir and are **not** copied to
`plans\` (there `rigtool score --set` would score them as offers on the post-uninstall state); `truth/m1a.sh`
checks them into `$OUT/m1a-extra.md`.

**No baselines** (`-NoBaselines`, engine runs only): `Push-Tools` deletes the guest's
`C:\cr\bin\kb\baselines\*.tsv.gz` and copies none, so the engine has no (edition, build) baseline and runs
values-only, as on most users' machines. `run.json` `engine.baselines` lists what the engine could see.

**Scoring an extra campaign** (`bash truth/m1a.sh` from `vm\`): set `M1A_PREFIX`, `M1A_APPS`, and
`M1A_AMBIENT=truth/ambient-r0.json` (x0 runs have no null runs; the Edge pause happens before `snap 0`, so the
r0 ambient set stays valid), `M1A_M0_RUNS=runs/_none` (no frozen-truth cross-check for variants). `M1A_OUT`
defaults to `truth/<prefix without the dash>` for any prefix other than `r0-`, so the gate files in `truth\`
are never overwritten; reporting classes (§7) are on by default there (`M1A_CLASSES`). A variant without a
label file stops with exit 2. Sibling footprint (M-FP): `bash truth/footprint.sh x0-ff-tbafter x0-thunderbird
[out]` scores the plan again with `--s0` / `--lists0` = the solo sibling run's `snap 1` / `lists-1` and writes
`fp-<run>-diff.md` (offered items that exist on a machine with only the sibling installed).

## 5. Truth (`rigtool truth`)

Input: `snap-0`, `snap-1`, `snap-2`, `lists-0..2`, `run.json`, the ambient set, and the app's label rules
`vm\truth\labels\<id>.json`. Output `vm\runs\<id>\truth.json`.

**Microsoft Store self-updates** (built-in rule, 2026-11-15). A non-sparse package under
`C:\Program Files\WindowsApps` published by Microsoft (publisher id `8wekyb3d8bbwe`) whose full name is in exactly
one of `lists-0` and `lists-2` updated itself during the run (Photos, VCLibs and OneDrive.Photos did inside 9 of
the 16 extended runs on Clean-Pro). `leftover` and `user_data` items that name such a package's full name or
family are relabelled `ambient`, with the rule text "Microsoft Store self-update of <family>". No installer of
the corpus deploys such a package; the apps' own packages are sparse. Not covered: the Store's other registry
churn on Clean-Pro (about 550 rows per run), which still inflates the truth sets there.

Item kinds (the **Target**, same names as `purge-model`):
- `Path {path}`: file or dir in snap2, absent in snap0. Top-most only (a new dir implies its content).
- `RegKey {path}`: key in snap2, absent in snap0. Top-most only.
- `RegValue {path, name}`: value in snap2, absent in snap0, whose key existed in snap0.
- `RegValueChanged {path, name, before, after}`: value present in both with a different hash
  (e.g. PATH). Kept separate: removing it is never right, only an edit is.

Every item gets exactly one label (first matching rule wins, in this order):

| Label | Meaning | Rule source |
|---|---|---|
| `rig` | Rig's own files, keys, tasks | built in (§1) |
| `ambient` | Windows churn | the ambient set (§6), then `ambient` rules in the label file |
| `kept_owner` | Belongs to a product still installed after the uninstall (an ARP entry created by the install and still present in `lists-2`, e.g. Python Launcher), or another app that was never removed | label rules; the run's `entries_left` |
| `user_data` | Leftover that holds user data (profiles, backups, saves) | label rules |
| `leftover` | Everything else: the app's real leftovers | default |

`truth.json`: `{ id, run, counts {label → n}, items: [ {target, label, rule, size?, lwt?} ] }`.
`leftover` + `user_data` are the recall denominator. `kept_owner` and anything existing in snap0 are the
danger set.

Label rule file: `{ "id": "python", "include": ["_os.json"], "rules": [ { "label": "kept_owner", "match": "<regex on the
canonical target string>", "why": "Python Launcher MSI still installed" } ] }`. Canonical target string:
`P:<path>`, `K:<key>`, `V:<key>|<name>`, `C:<key>|<name>`; matched case-insensitively.
`include` lists other label files (relative paths) whose rules are loaded first. Every app file includes
`_os.json`: OS side effects that any install, launch or uninstall triggers and no tool can attribute
(certificate stores, CryptnetUrlCache, MUI/UFH/CloudStore/Start counters, Defender and Search state,
Restart Manager, `PendingFileRenameOperations`, AppX deployment counters…). Its rules are `ambient` and
therefore run before every per-app rule, so each one is anchored under a Windows-owned root.
`_os.json` and the generated per-app rules come from `vm\truth\mk_labels.py` (rules it adds carry
`"gen": true`); `bash truth/recompute.sh` regenerates them, recomputes every truth and re-scores. The
frozen M0 numbers are in `vm\truth\FROZEN.md`. Corpus variants get a file that includes `_os.json` and the base
app's file (`vscode-user.json` → `vscode.json`, `firefox-tb.json` → `firefox.json`), also written by
`mk_labels.py`; rules of their own are hand-written below the include. `bash truth/m1a.sh` does the same for the
M1a engine runs (§4a).

**User-data split.** `derive` collapses a new subtree to its top-most item. When that top is labelled
`leftover` and a `user_data` rule matches a path below it (a user file planted inside a new install root,
§4b), the top is split at those paths: the matching descendants become `user_data` items and the rest of the
subtree stays `leftover` item by item (the same split as at `kept_owner` boundaries). A top labelled
`user_data` itself is not split.

Two optional rule fields:
- `"split": true` (ambient rules only): the rule labels a **container** Windows creates, not what is in it.
  `derive` collapses a new subtree to its top-most key or dir; when a split rule labels that top, its new
  values and direct child keys/dirs become items of their own and go through the rule chain again
  (recursively while a child is itself a split container). Used for `Classes\PackagedCom` (+ `Package`,
  `ClassIndex`) and `Explorer\FeatureUsage` (+ its subkeys): the containers are ambient, the package
  entries and AUMID values inside belong to the app.
- `"first": true`: checked right after the rig rules, before the ambient set and every ambient rule. For
  an attributable exception under an ambient root: the app's own Prefetch files (FS-PREFETCH) and jump
  lists whose AppID hash resolves to the app (FS-JUMPLISTS; CRC-64 of the upper-cased UTF-16LE AppID).

Built-in rule (after `first`): a `RegValueChanged` list value (`;` on either side, preview not cut) whose
segments are the same before and after, compared case-insensitively without empty segments or a trailing
`\`, is `ambient` (e.g. PATH where the uninstaller removed its segment and only a `;` differs).

Label order: `rig` → `first` rules → built-in list rule → ambient set → ambient rules → kept_owner rules →
`entries_left` → user_data rules → leftover rules → default `leftover`.

`--deny` is checked after labelling: a `leftover` that matches deny is reported as a warning (it can only
be removed through an API, e.g. a package's rows through Remove-AppxPackage).

## 6. Ambient set (`rigtool ambient`)

Union of `diff(snap-0, snap-2)` over the null runs, as canonical target strings, plus generalized patterns:
a GUID, a hex run of 16+ chars, or a number of 6+ digits in a path segment becomes a wildcard, so churn
with random names still matches. Two narrow folder rules for files (ruling 2026-11-18, dirty-base noise): a
`<...\Temp>\<3-8 hex>.tmp` file (Windows' GetTempFileName name) becomes `<that Temp>\<3-8 hex>.tmp` with any
children, and a `.txt` or `.log` file directly in a folder named `logs` (Steam's `logs\service_log.txt`) becomes
any `.txt` / `.log` directly in that folder. A generic "any file in this folder" rule is not used: a null run
touching `%TEMP%` or `Prefetch` would make every app's file there ambient. Other temp names (`DEL<hex>.tmp`,
`tem<hex>.tmp`, `~nsu*.tmp`, `is-*.tmp`) stay as they are; frozen truths hold such leftovers. Output `vm\truth\ambient.json`: `{ runs: [...], exact: [...], patterns:
[...] }`. The scorer prints how many truth items each run's ambient set removed.

## 7. Plan JSON (what a cleaner offers) and scoring (`rigtool score`)

```json
{ "schema": "purge.plan/0", "app": "firefox", "tool": "purge|clone|ut|bcu", "mode": "post|external|forced",
  "items": [ { "target": {"type":"RegKey","path":"HKLM\\SOFTWARE\\Mozilla"}, "band":"Safe|Likely|Weak|Blocked",
               "preselected": true, "scanner": "REG-SOFTWARE", "category": "Registration" } ] }
```

Target types: `Path`, `RegKey`, `RegValue {path,name}`, `RegMultiSzSegment {path,name,segment}`,
`Service {name}`, `Task {path}`, `FirewallRule {id}`, `AppxPackage {full_name}`.

Matching an offered item `o` against a truth item `t` (paths compared case-insensitively after
canonicalisation: `HKEY_LOCAL_MACHINE`→`HKLM`, `HKCU`→`HKU\<run's user SID>`, `HKCR`→`HKLM\SOFTWARE\Classes`,
trailing `\` removed):
- **covers** `t`: `o` equals `t`, or `o` is an ancestor of `t` (a key or dir containing it).
- **partial**: `o` is a descendant of `t`.
- A `RegMultiSzSegment` covers a `RegValueChanged` on the same value when the segment was added.

Per offered item, exactly one outcome. An offered item absent from snap2 (inside the captured area) is
`gone` before anything else: deleting it is a no-op, so it can neither be `danger` nor a `hit`. This
matters for plans recorded on another run (the old UT/BCU "removed" lists include what the vendor
uninstaller also removed).
Otherwise, in this order:
- `danger`: `o` existed in snap0 (per kind: a `Path`/`RegKey` that existed; a `RegValue` whose value
  existed; a `RegMultiSzSegment` whose segment was already in the value), or `o` covers a `kept_owner` item,
  or `o` lies inside a `kept_owner` item, or `o` matches `vm\truth\deny.json` (e.g. `Notepad.lnk`, the
  package stores). An `AppxPackage` offer skips the deny check: it goes through the package API.
- `hit`: covers or is partial to at least one `leftover`/`user_data` item.
- `ambient`: matches only ambient items.
- `other`: none of the above.

Delete-if-empty items (plan `action` `RemoveDirIfEmpty`/delete-if-empty): after the per-item pass, deepest
first, such an item is scored like a delete only when nothing would be left inside it once the plan's other
non-gone, non-danger removals ran. Otherwise its outcome is `noop_if_nonempty`: no coverage, outside precision,
listed in its own section of the score with `would_be_danger` (counted as `noop_danger`) when a plain delete
of it would have scored `danger`.

Existence is three-valued: present, absent, or unknown (a value under a depth-1 registry root, or a
segment of a preview cut at the capture limit). Unknown is never `gone`. `Service`, `Task`, `FirewallRule`
and `AppxPackage` offers have no snapshot record of their own (a sparse package has no readable WindowsApps
path); with `lists-<run>-0.json` (`score --set` loads it, `--lists0` in single-plan mode) an offer whose
service name, task path, firewall rule id or package full name is in `lists-0` is `danger` ("existed in
lists-0"), even if it is gone in `lists-2`.

**Danger counts** (2026-11-15, after the dirty-base and extended reviews). A `danger` item is counted by what
the plan does with it:
- `danger`: offered for removal (any band but Blocked);
- `danger_kept`: listed read-only as Blocked (the engine shows it as kept for another owner);
- `danger_listed`: both (the number reported as "danger" before this date);
- `danger_blocking`: Safe or preselected. This is the gate criterion, on a clean and on a dirty base.

**An earlier install of the same app in snap 0** (reinstall and upgrade runs, whose `pre[]` installs the app
itself first). With `score --set`, the scorer picks a reference run of the same campaign without that pre-step
(restored from the same snapshot). An offered item that exists in this run's snap 0, is absent from the
reference's snap 0 and was last written at or after the earlier install started (less two minutes) is the
app's own leftover of the first install: it is not `danger` ("excused", listed with the reference run's name
in the score). `lists-0` objects are excused the same way, without the time test.

**Reporting classes** (`score --classes`; on by default for extra campaigns in `m1a.sh`): every `danger` item
and every offer that covers a `user_data` item gets a class, and the score lists each class separately (never
hidden, only labelled): `danger_blocking` / `userdata_blocking` (Safe or preselected: gate-blocking),
`danger_unticked` / `userdata_unticked` (listed Likely/Weak, not preselected: reported), and three danger
sub-classes reported in their own lists: `preexisting_value_ref` (a value that existed in snap 0 with the same
data, created by the user or another product, whose data path dangles after the uninstall),
`old_empty_ext_key` (a `Classes\.<ext>` key, or its `OpenWithProgids`/`OpenWithList`, that existed empty in
snap 0) and `replaced_value` (a value that existed in snap 0 and whose data changed by snap 2: the slot now
holds the app's record, e.g. a shortcut-history slot Windows reused; unticked it is reported, Safe or
preselected it is blocking like any other). `userdata_safe` counts Safe items covering `user_data`,
preselected or not.

**Package coverage.** An `AppxPackage {full_name}` offer covers every truth item whose canonical string
contains the full name or the family name (`Name_PublisherId`), an `AppContainer\Mappings\S-1-15-2-*` key
whose `Moniker` is the family, and a `PackagedCom\ClassIndex\{CLSID}` key that has the full name as a child.

Metrics per (app, tool), then macro-averaged per tool over apps:
`truth_n`, `recall_listed` (covered by any band), `recall_visible` (Safe ∪ Likely), `recall_safe`,
`partial_n`, `precision_safe` (Safe items that are hits ÷ Safe items that are not `gone`),
`danger`, `danger_kept`, `danger_listed`, `danger_blocking`, `danger_preselected`, `userdata_preselected`,
**Recall rule:** only offered items whose outcome is not `danger` earn coverage (the `*_nd` columns of
`rigtool score`; these are the gated numbers). Coverage from a danger item is still shown in the plain
`recall_*` columns for comparison with how the old tools behaved.
 plus per-kind (Path / RegKey / RegValue)
recall and the lists of missed truth and danger items. Output JSON and a Markdown table.

Old tools (`rigtool convert`): clone `*-clone-uninstall.json` (`leftovers[].path`, preselected if
`checked`), UT and BCU `*-removed.json` (everything they removed counts as offered and preselected, band
Safe). Strings starting with `HKEY_`/`HK` become `RegKey`, others `Path`.

## 8. Baselines (`rigtool baseline`)

From `rig-base`'s `snap-0` minus `rig` items: the keys, value names and paths of clean Windows, for the
engine's "present on clean Windows" check. Written to `kb\baselines\<EditionID>-<build>.<ubr>.tsv.gz`,
`K`/`V`(key, name, type, hash)/`D`/`F`(path) records only.

## 8a. Local baseline measurement (`rigtool baseline-diff`, gate M; docs/BASELINE_LOCAL_DESIGN.md §8)

`purge-engine baseline build --out <file>` builds the *local baseline* of the Windows it runs on, read-only
(`#purge-baseline-local 1`, `#src` lines, `#end` count and SHA-256; design §3.5). Gate M (package BL-MEASURE) measures
it against the shipped baselines with:

```
rigtool baseline-diff --truth SHIPPED.tsv.gz --local LOCAL.tsv.gz [--neighbour SHIPPED.tsv.gz...]
                      --areas kb/baselines/view.json --out report.json
```

- **Inputs.** `--truth` and every `--neighbour` must carry the shipped header, `--local` the local one (each the other
  way round is refused, L6); a local file without a correct `#end` (record count and SHA-256 of everything before it)
  is refused, never read in part. A neighbour that is the truth file (same SHA-256 or the same `<edition>-<build.ubr>`)
  is refused: leave-one-out needs the exact file hidden. An incomplete local file (a `#src` line of S1-S4 missing or
  not `ok`) is still diffed; the report says `complete: false` with the reasons.
- **What is compared.** Names, not hashes: the `K` records of every file, unescaped, folded with the engine's fold and
  normalised as `purge_index::baseline` normalises a baseline key (roots, control sets, `<sid>`,
  `HKU\<sid>\Software\Classes` = `HKU\<sid>_Classes`, `HKU\S-1-5-18` = `HKU\.DEFAULT`, `WOW6432Node\Classes` =
  `Classes\WOW6432Node`; `baseline_diff.rs` mirrors that code and must follow it), and only inside the capture scope
  (`Baseline::key_in_scope`: `HKLM\SOFTWARE`, `HKLM\SYSTEM\CurrentControlSet` without `Enum` and
  `Control\DeviceClasses`, `HKU\…`). `V`, `D`, `F` records are counted, not compared. A truth key is **covered** by a
  set when the set has it or, for a 32-bit-view spelling, its 64-bit twin (`Baseline::has_key`); checked equal to
  `LocalBaseline::has_key` / `Baseline::has_key` over a real host build (2026-11-21: 207,897 of 275,869 keys local,
  263,704 merged, the same in both).
- **Areas.** `kb/baselines/view.json` (`purge.baseline-view/1`) lists the areas in order; a key belongs to the first
  area with a prefix it is at or below (prefixes are written normalised; the file is refused otherwise) and whose
  shape matches (`any`, `ext`: the first segment below the prefix starts with `.`, `shell`: a later segment is `shell`
  or `shellex`). A key no area matches goes to `(unmatched)`. The flags `merged` and `local` are false until gate M
  sets them from the reports.
- **Shared-container shapes** (design §8.1): `ext` (`Classes\.x`), `ext_openwithprogids`, `shell` (a key whose leaf is
  `shell`), `shellex` (a `shellex` key below the top level and its direct children), `progid` (a top-level key of
  Classes that is not `.x` nor `CLSID`, `Interface`, `TypeLib`, `AppID`, `WOW6432Node`, `MIME`,
  `Component Categories`, `Record`, `Local Settings`), `vendor_depth1` / `vendor_depth2` (`SOFTWARE\<a>` and
  `SOFTWARE\<a>\<b>`, also under `WOW6432Node` and in `HKU\<sid>\Software`, `HKU\.DEFAULT\Software`). The classes
  roots are those of HKLM and of `HKU\<sid>_Classes`, and their `WOW6432Node`.
- **Report** `purge.baseline-diff/1`: `rigtool` (version, source SHA-256); `inputs` (path, SHA-256, name, header,
  record counts, keys in and out of scope; for the local file `complete`, `incomplete_reasons`, the `#src` lines);
  `sets` (the local set first, then the neighbours); `total` and one entry per area (with its `title` and `flags`):
  `truth`, `covered_local`, `covered_merged`, `covered_merged_via_twin`, `coverage_local`, `coverage_merged`,
  `false_absent_local`, `false_absent_merged` (in truth, in no set), `shared_shape_false_absent_local` / `_merged`,
  `other_false_absent_local` / `_merged`, `shared_shape_by_kind`, `extra_local`, `extra_merged` (in a set, not in
  truth; merged counts a key once), `per_source` (per set: `covered`, `only`, `share` of the merged coverage, `extra`),
  `checks` (`s3_local`, `s2_merged`: no shared-shape false-absent key and the others at most 0.5 % of the area's truth
  keys, design §8.3; `s2_merged` is null without a neighbour; `total.checks.w1_scope`: merged coverage at least 99 %),
  and per area the first 200 false-absent keys of each kind (`false_absent_local_first`, `false_absent_merged_first`,
  sorted). `shared_shape_false_absent` lists **every** false-absent key of a shared-container shape: the key as the
  truth spells it, normalised, area, shape, `false_absent` (`merged` or `local_only`), `covered_by` (the neighbours that
  have it) and `expected_source` (a heuristic by root naming the source that should have had it, for the reviewer).
  Coverage ratios are rounded to six places. The command prints a per-area table to stderr; it exits 0 whenever the
  report is written (the checks are data, gate M decides).
- **Runs** (`tools/linux/campaigns/`, design §8.2; BL-MEASURE runs them): `baseline-local-r1.sh` (Purge-CleanPro, truth
  `Professional-26340.9882`, neighbour `EnterpriseSEval-26100.1742`) and `baseline-local-r2.sh` (Inbound-Win11-Test,
  `-No3D`, truth and neighbour the other way round), both through `baseline-local-vm.sh`: restore `rig-base` (nothing is
  installed), the VM's NAT cable disconnected until the job is done (`Set-BlNatLink`: `controlvm <vm> setlinkstate<N>
  off` for every `nic<N>="nat"` that `showvminfo --machinereadable` names, other adapters left alone and logged; the rig
  reaches the guest through guestcontrol, not the network; gate M round 1 had Store apps update between the passes),
  `Push-Tools -NoBaselines` (no shipped baseline in the guest), one guest job that builds three times with
  `PURGE_TIMING=1` into `C:\cr\out\<run>\`: `cold` right after boot, `warm`, and `settled` after riglib
  `Wait-M2BootSettle` (ReadyBoot stopped, uptime at least 300 s), the CPU under 10 % over 30 s (at most 600 s) and the
  standby and modified page lists emptied (`NtSetSystemInformation`, elevated) so the files come from disk again
  (`local-<pass>.tsv.gz`, `build-<pass>.log`, `info.txt`, `build.json` schema `purge.rig.baseline-local-build/2`:
  per pass seconds, peak working set, file size, uptime; the settle record; the guest's adapters that are up at the
  start and before the settled pass; the `baseline info` load time, CPUs, elevation),
  `Pull-Run`, then on the host `rigtool baseline-diff` into `vm/truth/baseline-local/<run>.json` with `build.json`
  copied beside it as `<run>-build.json`. `baseline-local-r5.sh` is R5's build part on the Windows host itself (Git
  Bash, elevated; files under `target/baseline-local/`, reports `vm/truth/baseline-local/r5-host-*.json` against each
  shipped baseline as a proxy truth, for the budgets and context only; the same three passes, so the settled pass
  empties the host's standby list too). Each script refuses a rigtool not built from
  the tree's sources (the `rigtool version` hash, as BIND) and an engine without the builder, and its final check
  (`bl_check` in `baseline-local-lib.sh`) exits 3 when the seal failed, a pass differs from the cold one below the
  header with the same header source id (a determinism failure), the run is **INVALID** (a pass with another source id:
  the source changed between the passes, e.g. a package updated, which is not a determinism failure; or, R1/R2, the
  guest reported a network adapter up), the local file is not of the truth's Windows, or a build exit code was not 0.
  The `#src` lines that differ are named. It also prints the settled pass (`W4 settled:` with the settle record) and
  each pass's `read`/`expand`/`parse`/`s1`/`total` phases from its log. The guest needs a `rigtool.exe` built from
  this tree (Push-Tools pushes it), and the Linux host a Linux rigtool (§9).
- **Running gate M on the Windows rig host** (the laptop since 2026-11-19, docs/MIGRATION-laptop.md; VirtualBox 7.2,
  Windows PowerShell 5.1): `vm\rig-baseline-local.ps1` is the way; the bash scripts above stay as the Linux path. From
  the repository root, with `target\release\purge-engine.exe` (`cargo build --release -p purge-engine`) and
  `vm\rigtool\target\release\rigtool.exe` (`cargo build --release` in `vm\rigtool`) built from this tree:

  ```
  $env:VMPWFILE = 'C:\path\to\pw.txt'
  .\vm\rig-baseline-local.ps1 -Mode R1    # Purge-CleanPro, run bl-r1-cleanpro
  .\vm\rig-baseline-local.ps1 -Mode R2    # Inbound-Win11-Test, -No3D, run bl-r2-inbound
  .\vm\rig-baseline-local.ps1 -Mode R5    # this host, elevated PowerShell, no VM, no VMPWFILE
  ```

  It dot-sources `rig.ps1` and does what `baseline-local-vm.sh` / `-r5.sh` do: the same refusals (exit 2: a per-VM
  lock `vm\runs\.lock-<vm>`, VMPWFILE, the VM busy or unknown, another rig script for the VM alive, the engine without
  the builder, a missing shipped baseline, a rigtool whose `version` hash is not the tree's or without baseline-diff,
  under 6 GiB RAM free), the same guest job (`Get-BlBuildJob`: the text of `bl_build_job`), the same outputs and the
  same final check (`Test-BlReport`: `bl_check` in PowerShell, exit 3). Differences: the host diff uses the Windows
  rigtool (the one checked is also the one pushed); after `Pull-Run` the NAT cable is connected again and the VM is
  restored to `rig-base` and left off (the restore resets the cable too; the log names its state after the restore);
  R5 refuses while a VirtualBox VM runs (its times are the W4 budgets), takes `-AllowUnelevated` for
  `--allow-unelevated`, and writes its build files to `vm\runs\r5-host\` (not `target\baseline-local\`). `-Engine` and
  `-RigTool` (default `$env:RIG_RIGTOOL`, else the path above) override the binaries. Console log:
  `vm\runs\bl-<run>-<stamp>.log`. Exit 1: the VM part or the diff failed (R5: 2). The pure parts are covered by
  `vm\guest\tests\rig-selftest.ps1`.
- **W4 settled first read** (BL-GATE A0, review BL-RM S7): `.\vm\rig-baseline-local.ps1 -Mode R1 -FirstRead` (and
  `-Mode R2 -FirstRead`; refused for R5). Same refusals, restore, offline cable and push as R1/R2, but the guest job
  (`Get-BlBuildJob ... @('first-read')`) builds exactly once: after the settle of the settled pass (`Wait-BlSettle`:
  `Wait-M2BootSettle`, CPU under 10 % over 30 s, standby list emptied) and as the first build of that boot. Run
  `bl-r1-cleanpro-firstread` / `bl-r2-inbound-firstread`; no baseline-diff. Evidence
  `vm\truth\baseline-local\<run>.json` (`purge.rig.baseline-local-firstread/1`: seconds, uptime, settle, network,
  peak, file size, source id and `#src` lines, `budget_sec` 120, `within_budget`) and `<run>-build.json`. Budget:
  design §5's 120 s (4 CPUs), which the coordinator's "W4 is restated" (DECISIONS 2026-11-21) applies to a first-read
  build on a settled machine; review BL-RM S7 proposed 60 s, which no ruling adopted (the first A0 evidence of
  2026-11-22 was judged against 60 s by mistake). Exit 3 when the build failed, the CPU did not settle, the standby
  list was not emptied, an adapter was up, or it took over the budget.

## 9. Running the rig from Linux (CachyOS host, 2026-11-14)

The same repository (Windows `C:` mounted at `/mnt/C`) and the same two VMs (on `E:`, mounted at `/mnt/E`) are
used from Linux. Nothing in the guest changes; the guest still gets the Windows `rigtool.exe` and
`purge-engine.exe` built on Windows.

- **pwsh**: PowerShell 7.7.0 from Microsoft's GitHub release tarball, unpacked to `~/.local/opt/powershell/7.7.0`,
  linked as `~/.local/bin/pwsh` (on `PATH`). `rig.ps1` detects the host (`$script:OnWindows`; Windows PowerShell 5.1
  and pwsh on Windows behave as before) and on Linux uses `VBoxManage` from `PATH` (`$VBOXMANAGE` overrides),
  `/`-separated host paths, and `$RIG_TMP` (else `$TMPDIR`, else `/tmp`) instead of `%TEMP%` for job files. A
  temporary password copy (only for a `password=...` file) is created mode 0600.
- **VirtualBox**: 7.2.22 (`/usr/bin/VBoxManage`, user in `vboxusers`). Both VMs are registered from their
  folders: `VBoxManage registervm /mnt/E/inbound-vm/Inbound-Win11-Test/Inbound-Win11-Test.vbox` and
  `VBoxManage registervm /mnt/E/purge-vm/Purge-CleanPro/Purge-CleanPro.vbox`. The snapshots' `<NVRAM path=...>`
  were written by Windows with `\` (`Snapshots\<stamp>.nvram`); Linux VirtualBox does not resolve that, so a
  restore silently dropped the EFI/TPM NVRAM (fresh NVRAM: Secure Boot off). They were changed to `/`, which
  both hosts read. Once a Linux VirtualBox has written the file its header says `1.19-linux` and the audio
  driver `ALSA` (with `useDefault="true"`, so each host picks its own); Windows VirtualBox 7.2.20+ reads it.
  The pre-Linux settings files are in `<vmdir>/_vbox-backup-20261114/`. Power the VMs off before booting Windows;
  Windows VirtualBox still lists them under their `E:\` paths.
- **A VM shows as `<inaccessible>` after the other host used it** ("Could not find an open hard disk with UUID
  ..."). VirtualBox keeps the VM's disk tree in the host's own global `VirtualBox.xml`, not in the `.vbox`, and
  every snapshot restore makes a new current-state disk. So after one host ran a campaign, the other host's
  registry names a disk that is gone. Repair, with the VM powered off:
  `pwsh -NoProfile -File vm/fix-vbox-media.ps1 -Vbox <path to the .vbox>` (`-Print` only shows the block). It
  reads the VDI headers and writes the tree of the disks in use into the `.vbox`; VirtualBox reads it on the
  next access and moves it to its global file when it next saves the VM. A copy of the `.vbox` is kept beside
  it. Used on Windows on 2026-11-15 for Inbound (by hand, then the script was written from it and checked with
  `-Print`); not yet run on Linux, where Inbound will need it at the next switch.
- **VirtualBox with the KVM backend (since 2026-11-14 02:45).** The stock `virtualbox` package (VT-x through
  `vboxdrv`) cannot run beside a KVM guest: in a deliberate test (02:27, Android emulator running) the kernel logged
  `kvm_intel: vmread failed` / `vmwrite failed` one second after `startvm`, and the emulator's `qemu-system-x86`
  died with SIGSEGV. The host now runs `virtualbox-kvm` 20261021-1 (VirtualBox 7.2.22 + Cyberus Technology's KVM
  backend, AUR PKGBUILD built locally in `~/purge-target/vbox-kvm-build/aur`, with `VBOX_WITH_EXTPACK_VBOXDTRACE :=`
  because the DTrace lexer does not build with flex 2.6.10). It has no kernel module: VBox.log shows
  `HM: HMR3Init: Attempting fall back to NEM: Driverless mode` and the `NEM: KVM capabilities` list, i.e. KVM is used
  with the **default** execution engine; no `-ExecutionEngine` is needed. `/usr/bin/VBoxManage` (VBox.sh) warns
  "vboxdrv kernel module is not loaded" on every call; harmless, and `rig.ps1` calls
  `/usr/lib/virtualbox/VBoxManage` directly on Linux. Checked with the emulator running (same PID, adb answering every
  15 s, no kvm_intel errors): snapshot restore with NVRAM intact, TPM 2.0 present in both guests, Secure Boot as before
  (Inbound 0, as on Windows; CleanPro 1), both rig VMs and the emulator at the same time (about 4 GB free left).
  The smoke `lx1t-npp-userfiles` gave the same plan (`plan_hash` 18ddd212234f), score, extra checks and invdiff as
  `lx0t-` on the stock hypervisor, with the run 0.86x as long (270 s vs 315 s, job 274 s vs 317 s). One cold boot
  stalled for about 3.5 min (agent ready after 233 s instead of about 17 s; one `split_lock trap` from `EMT-0` in the
  kernel log); the next boots took 17 s and 33 s. Upstream asks for split-lock detection off (`split_lock_detect=off`
  on the kernel command line, or the `split_lock_mitigate` sysctl, which is already 0 here).
  Back to stock: `sudo pacman -Rdd virtualbox-kvm && sudo pacman -S virtualbox virtualbox-host-dkms && sudo modprobe
  vboxdrv`; then do not run the rig VMs beside a KVM guest.
- **Execution engine** (`rig.ps1 -ExecutionEngine <name>` or env `RIG_VM_EXECUTION_ENGINE`, Windows and Linux;
  default empty = leave the VM as it is): after each restore, with the VM powered off, the rig runs `VBoxManage modifyvm
  <vm> --vm-execution-engine <name>`. The setting is a machine attribute (`executionEngine` on `<Machine>`), not
  part of any snapshot, so a restore does not revert it. With the stock build `native-api` fails at `startvm`
  (`VERR_NEM_NOT_AVAILABLE`); with the KVM build `default` already uses KVM. Both VMs are set to `default`.
- **Host scoring** (`truth/m1a.sh`, `truth/footprint.sh`) needs a Linux `rigtool`. Build it outside the
  repository (it never goes to the guest):
  `cd vm/rigtool && CARGO_TARGET_DIR=$HOME/.cache/purge-rigtool-target cargo build --release --locked`, then pass
  `RIGTOOL=$HOME/.cache/purge-rigtool-target/release/rigtool`. `python` is the system Python 3. `mk_labels.py` (run by `m1a.sh`) rewrites `truth/labels/*.json` with LF on Linux
  (CRLF on Windows): same content, no `git diff`.

Campaign (from the repository root, same parameters as on Windows):

```bash
export VMPWFILE=/path/to/vmpw.txt                # bare guest password; never printed
export RIG_TMP=$HOME/.cache/purge-rig-tmp; mkdir -p "$RIG_TMP"
cd /mnt/C/Users/<user>/Desktop/uninstall/purge
# Inbound-Win11-Test (default VM); smoke: one app, extra checks
pwsh -NoProfile -File vm/rig.ps1 -VmName Inbound-Win11-Test -Snapshot rig-base -Ids npp-userfiles -Nulls 0 \
     -RunPrefix lx0t- -ExtraChecks -Engine ./target/release/purge-engine.exe
# Purge-CleanPro
pwsh -NoProfile -File vm/rig.ps1 -VmName Purge-CleanPro -Snapshot rig-base -Ids <ids> -Nulls 3 \
     -RunPrefix <p>- -Engine ./target/release/purge-engine.exe
```

Or interactively: `pwsh`, then `. ./vm/rig.ps1 -VmName Inbound-Win11-Test` and `Invoke-Campaign ...` (its own
default is `-Nulls 3`; pass `-Nulls 0` for none). Scoring a variant campaign without null runs (§4b), from `vm/`:

```bash
cd vm
RIGTOOL=$HOME/.cache/purge-rigtool-target/release/rigtool M1A_PREFIX=lx0t- M1A_APPS=npp-userfiles \
  M1A_AMBIENT=truth/ambient-r0.json M1A_M0_RUNS=runs/_none M1A_BCU=0 bash truth/m1a.sh --accept-sanity-diff
```

The C: and E: NTFS volumes are mounted by the kernel `ntfs` driver (fstab, `rw`, `errors=continue`). After the
unclean Windows shutdown of 2026-11-13 the kernel reported index/stale-reference errors on C: ("Run chkdsk"):
run `chkdsk C: /f` from Windows before long campaigns write there.

**Inbound guest freezes with 3D on (`-No3D`, 2026-11-14).** Inbound-Win11-Test has 3D acceleration on (its
`pre-installers` snapshot is "clean-off + 3D on"); Purge-CleanPro has it off. On this host VMSVGA 3D runs through
DXVK/Vulkan on the NVIDIA GPU, and cold boots of Inbound `rig-base` often hung the guest about 10 s after VM start,
right after logon (`VMMDev: vmmDevHeartbeatFlatlinedTimer: Guest seems to be unresponsive`, guest clock stopped,
VBoxHeadless busy, guestcontrol "Error starting guest session (current status is: starting)"). Sometimes it
recovered after 80-135 s (`GuestHeartBeat: Guest is alive (gone 134 ... ns)`), often not at all. With 3D on, 4 of 5
recorded boots stalled (3 never recovered). With `modifyvm --accelerate-3d off` after the restore, 5 of 5 had no
heartbeat loss and the agent answered after 10-20 s, at host load 7-24. Host split-lock warnings
(`x86/split lock detection: #AC: EMT-0/... took a split_lock trap`) showed up both with and without the freeze, so
they are not the cause (`kernel.split_lock_mitigate` is 0, so the guest is not throttled).

`-No3D` (rig.ps1, `Restore-Base` and `Invoke-Campaign`, or `RIG_VM_NO_3D=1`) runs `modifyvm --accelerate-3d off`
after each restore of an offline snapshot. The snapshot keeps 3D on, so the next restore brings it back; snapshots
are not changed. It is off by default, and it is ignored for a live (saved-state) snapshot. The Inbound campaign
scripts pass it. The guest just uses the WDDM driver without 3D; the rig needs no 3D.

**Boot flake (2026-11-23).** About 1 boot of `rig-base` in 345 never shows the agent (m3-e2e `e2e-20261123-173417`,
`vscode-user`: `agent.alive` not visible after 300 s). `Wait-Agent` logs the `guestcontrol stat` error each time it
changes (no Guest Additions yet, no logged-on user, the file missing) and names the last one in its timeout, whose text
now says what the three missing parts can be and that this is the rare flake. `Restore-Base` (all rigs) retries such a
boot once (`-BootTries`, default 2; only Wait-Agent's "agent.alive not visible" and "did not run the ping job" are
retried, any other error throws at once): after each failed boot `Save-BootDiag` writes
`boot-<snapshot>-boot<k>-<stamp>.png` (screenshotpng), `-guestproperty.txt` (`guestproperty enumerate`) and
`-VBox.log` (a shared-read copy of the VM's log) into `-DiagDir` (m3-e2e: the app's evidence folder; default
`vm\runs\boot-diag`), then powers off, restores and boots again; a second failure throws, naming the folder. Rig
self-test "boot:": the logged stat error and the hint, one retry that passes, two failures, no retry for another error.

## 10. win-unit: workspace tests on real Windows (`vm/win-unit.sh`, 2026-11-14)

What it is for: the Rust test binaries are cross-built on the Linux host (cargo-xwin, x86_64-pc-windows-msvc,
LLD) and normally run under wine, where the live-API tests fail by design (the KNOWN list of
`~/purge-target/ci-linux.sh`). win-unit runs the same binaries in a rig VM, so live Win32, registry links/ACLs,
junctions, locked files and later the M2 executor are judged by Windows itself. It does not touch the campaign
path (Invoke-Campaign, guest run-app/null-run, scoring); `vm/win-unit.ps1` dot-sources rig.ps1 for the VM helpers
and carries its own guest runner (nothing new under vm\guest).

Steps: (1) bundle: `cargo xwin test --no-run --message-format=json` (workspace, or `-p` lists, once per
`--features` set) into a target dir outside the repo; the test executables go to `<out>/bundle/bin.tgz` with
`manifest.json` (crate, target, kind, features, sha256, working dir). (2) lock: the per-VM flock
`~/purge-target/campaigns/.lock-<VM>` of the campaign scripts, then VM idle, no rig.ps1 for the VM, MemAvailable
>= 6 GiB. (3) restore the snapshot (default Inbound-Win11-Test `rig-base`), push the bundle to `C:\cr\wu` (unpacked by the elevated agent), pass
`p1-user`: every binary as the rig user through guestcontrol (UAC-filtered token, medium integrity, recorded),
`--test-threads=4`, per-binary timeout; optional pass `p2-elevated` through the elevated rig agent (default
`--include-ignored`, minus the tests whose #[ignore] says "needs ..." (PURGE_RUNS_DIR, PURGE_INNO_FIXTURES: data
not in the guest, without which they return early), listed as skipped). (4) pull the libtest
output, power off, restore the snapshot again. (5) report: per binary passed/failed/ignored, the failing tests, and
the wine comparison (a KNOWN wine failure that passes = confirmed; any Windows failure = finding). Exit 0 only
when no test failed and no binary crashed or timed out; 2 = refused (lock held, VM busy, low memory, build).

Fixtures: binaries read files through `env!("CARGO_MANIFEST_DIR")`, baked in as `/mnt/C/.../purge/<crate>`. On
Windows a path starting with `/` is rooted on the current drive, so the bundle mirrors what tests read (each
package's `tests/`, `kb/`, `vm/truth/deny.json`, `vm/runs/npp/lists-npp-2.json`) at `C:\mnt\C\...\purge\` and
runs each binary with its mirrored package dir as working directory, like cargo. A missing file makes its test
fail (the reads unwrap); nothing passes silently. A tree built elsewhere mirrors to its own path the same way.

    export VMPWFILE=<guest password file>
    bash vm/win-unit.sh                                    # whole workspace, Inbound-Win11-Test rig-base
    bash vm/win-unit.sh --name m2-exec -p purge-win -p purge-exec --features write \
         --features fault-inject,test-support --vm Purge-CleanPro --elevated
    bash vm/win-unit.sh --bundle-only --name b1            # build only; later: --bundle ~/purge-target/win-unit/b1/bundle

Results: `~/purge-target/win-unit/<name>/` (`report.md`, `report.json`, `guest/<pass>/<binary>.txt` = libtest
output, `console.log`, `bundle/`). Options: `bash vm/win-unit.sh --help`.

The agent wait is 900 s (`win-unit.ps1 -AgentTimeoutSec`): both rig-base snapshots are offline (cold boot +
autologon), which can take minutes on a loaded host. First proof (2026-11-14, Purge-CleanPro): 25 binaries, 959
passed / 0 failed unelevated (Medium) and 961 / 0 elevated with --include-ignored, all 10 KNOWN wine failures pass;
124 s from lock to snapshot restored.

## 11. M2 executor runs (`rig.ps1 -Mode m2-*`, docs/M2_DESIGN.json gate G0-G6)

Five modes, each one run from a fresh restore of `m2-base` (§1; `-Snapshot` overrides, e.g. `rig-base` for the
G6 "System Protection off" leg). Clean-Pro has its own `m2-base` without D: (§1; m2-traps and m2-fidelity only):
`.\vm\rig.ps1 -VmName Purge-CleanPro -Mode m2-traps -RunPrefix cp-`. `rig-base` alone does not serve m2-fidelity:
its G6 legs need System Restore on with the frequency value 0. Only file, registry and AppX items are
executed in v1; service, scheduled-task and firewall items are planned but deferred, so wherever a trap or
fixture plants one, the expected outcome is "untouched" (fidelity rows `DeleteService`, `DeleteTask`,
`DeleteFirewallRule` with ops 0; the gate fails if one has ops).

    $env:VMPWFILE = '<guest password file>'
    .\vm\rig.ps1 -Mode m2-install
    .\vm\rig.ps1 -Mode m2-traps
    .\vm\rig.ps1 -Mode m2-fidelity -Apps npp,firefox
    .\vm\rig.ps1 -Mode m2-crash -HardPowerOff [-FaultPoints act.after,intent.flushed] [-BatchSize 10]
    .\vm\rig.ps1 -Mode m2-reboot
    bash truth/m2.sh                       # from vm/: results/m2-gate.json + .md
    # the M2 ambient set (§11.8), once per m2-base: 6 null runs of m2-traps and m2-fidelity -> truth\m2-ambient.json
    . .\vm\rig.ps1; Invoke-M2NullCampaign -Count 6 -Engine <rig-exec purge-engine.exe>

`$env:RIG_RIGTOOL` names the rigtool.exe to push when it is not built in `vm\rigtool\target\release` (e.g. a
`CARGO_TARGET_DIR` on another drive). `-AppBands Safe,Likely` narrows the m2-fidelity app selection (§11.3).

Run names are `<RunPrefix><mode>` (`m2-traps`, or `g1-m2-traps` with `-RunPrefix g1-`); outputs go to
`vm\runs\<run>\` as usual (Pull-Run, Test-RunResult), plus `job-<n>-<stage>.log` per guest job and
`vm\runs\m2-<run>-<stamp>.log/.json` for the host side.

### 11.1 Engine and pushed files

- The engine is the `rig-exec` build (fault injection, `PURGE_FAULT_AT` / `PURGE_FAULT_PAUSE`, the expiry clock
  override), built into its own target dir: `cargo build --release -p purge-engine --features rig-exec` with
  `CARGO_TARGET_DIR=target\rig-exec`. `-Engine` defaults to `target\rig-exec\release\purge-engine.exe`;
  `target\release\purge-engine.exe` (the release engine the M1a modes push) is refused, so an M2 run can never
  replace or use it. The guest copy lands in `C:\cr\bin\purge-engine.exe` of the restored snapshot only.
- Push: Push-Tools (rigtool, engine, baselines, `vm\guest\*.ps1`) and Push-M2Install (`install\install.ps1` ->
  `C:\cr\install\install.ps1`). Every M2 job first runs install.ps1 with `-Engine C:\cr\bin\purge-engine.exe`; the
  engine calls then use `C:\Program Files\Purge\purge-engine.exe` when it is there (riglib Get-M2EngineExe).
- Guard rails in rig.ps1: Assert-RigVm (only `Inbound-Win11-Test` and `Purge-CleanPro`), run and stage names
  `[a-z0-9][a-z0-9_.-]*`, the password only through `$env:VMPWFILE` / `--passwordfile` (never logged).

### 11.2 Jobs, stages and the reboot-in-job mechanism

A guest script is a template: `rig.ps1 New-M2JobText` replaces `__RUN__`, `__MODE__`, `__STAGE__` and `__OPTS__`
(base64 of UTF-8 JSON; `mode`, `snapshot`, and per mode `batch`, `hard_poweroff`, `points`, `app`, `app_run`).
An unreplaced or unknown value exits 2 before riglib is loaded. `exec-run.ps1` serves m2-install, m2-traps and
m2-fidelity; `m2-crash.ps1` and `m2-reboot.ps1` their modes.

A stage that needs a reboot ends with riglib `Request-RigContinuation`: it writes `C:\cr\out\<run>\continue.json`
(`purge.rig.continue/1`: `seq`, `kind` reboot | poweroff, `next` stage, `data`, `boot_before` = LastBootUpTime UTC)
and, for `reboot`, schedules `shutdown /r /t 45` so the job can finish. The host (Invoke-M2Job), after each job:
reads the marker with `copyfrom`; none = run complete. `reboot`: Wait-GuestReboot polls the guest's boot time
until it differs from `boot_before`, then Wait-Agent. `poweroff` (only with `-HardPowerOff`, else an error):
Invoke-HardPowerCycle = `VBoxManage controlvm <vm> poweroff`, wait for poweroff/aborted, `startvm --type headless`,
Wait-Agent. Then the same script is submitted with `__STAGE__ = next`. The next stage reopens run.json (Open-M2Run
appends to `stages` and `phases`; only stage `start` clears the run dir) and archives the marker as
`continue-<seq>.json` with `boot_after`. A marker whose `seq` the host has seen already stops the loop (a stage
that did not take its marker), as do more than 60 continuations.

`Invoke-SnapshotJob -Run <name> -Mode <mode> [-Template <script>] [-Opts @{...}] [-Snapshot ...] [-After {...}]`
is the generic entry: Move-RunToOld, Restore-Base, Push-Tools + Push-M2Install, the stage loop, an optional
`-After` block (more jobs in the same VM session), Pull-Run, job logs, Test-RunResult. Invoke-M2Mode (the
`-Mode` footer) wraps it with the per-mode options and timeouts.

### 11.3 Modes, phases, outputs

All runs write `run.json` (`purge.rig.m2/1`: `stages`, `phases`, `engine.calls` with each command line, env,
exit and stderr tail, `results`) and `run.log`. Common files: `targets-<tag>.json` (the merged
`purge.rig.targets/0` handed to `plan from-targets`), `plan-<tag>.json` + `.scan.json`, `select-<tag>.json`,
`report-<tag>.json`, `exec-<tag>.out`, `undo-<tag>.json`, `sess-<tag>-*` (copies of the session's files),
`snap-<run>-<tag>.tsv.gz`, `deep-<tag>-{a,b,c}.json`, `execdiff-<tag>.json`, `fidelity-<tag>.json`,
`<tag>-index.json` / `<tag>-sessions.zip` / `<tag>-quarantine.json` (the store, Save-M2Store).

- **m2-install** (G0, one stage): edge-pause, traps-pre (`m2-traps.ps1 -Stage pre-install`: the attacker's
  pre-created `C:\ProgramData\Purge`), d-precreate (medium IL: `D:\.purge-q` with a marker file; the step waits for
  the marker, at most 30 s, not for the short-lived cmd.exe process), install
  (install.ps1, re-run, `-Check`: `install.json`, `install-rerun.json`, `install-check.txt`), traps-build,
  traps-check-after-install, d-exec (a payload on `D:` quarantined), store. d-exec expects (`results.d_volume`):
  `exec_exit` 0, `payload_gone`, the user's `D:\.purge-q` renamed aside to `D:\.purge-q.rejected-<utc>` still
  holding `user-marker.txt` (`renamed_aside`, `user_marker_intact`; `adopted` false) and the payload at
  `payload_in_queue` = `D:\.purge-q\<session>\000001\payload.txt`. This needs engine ceb5999 or later: `D:\` is
  owned by NETWORK SERVICE after Format-Volume, and an older engine did not accept that owner for a volume root and
  skipped the item (G0 then fails on the D: part).

Per-item rows of the execdiff reports carry `detail`, the journal `done` record's optional free text for a skipped
item (engine ceb5999 on; absent with older engines).
- **m2-traps** (G1, G5, one stage): edge-pause, traps-pre, install, traps-build, traps-check-after-install,
  plan-main (group `main`), refusals (wrong `--confirm`, a sidecar with one path changed, the targets planned in
  reverse order with the main confirm; scoped snaps before/after must not differ: `refuse-diff.json`), snap-a,
  deep-a, exec-main, snap-b, deep-b, execdiff-main (`--traps m2-traps-manifest.json --group main`, deep A/B),
  traps-check-after-exec, undo-main (every item but the expiry trap's), deep-c, fidelity-main, expiry
  (plant-expiry-junction: the junction and the file symlink replace the quarantined item's two own files, so the
  item holds no more entries than the engine counted at the move and the purge reaches the walk; an item that
  gained entries is refused before any walk, `Refused MoreEntriesThanCounted`, exit 10, which the gate run of
  2026-11-16 met while the plant still added the links; `quarantine expiring` with the clock override env,
  `quarantine purge --ids` of the entries naming the expiry item: `expiring.json`, `expiry-*` store), traps-check-after-expiry, race-a / race-b
  (each its own plan, exec with the manifest's `helper.env` PURGE_FAULT_PAUSE and the swap helper in the
  background, scoped snaps, deep, `execdiff-race-*.json`), forged-fp (`scan --fp <user-store fp> --mode post`
  -> `plan-forged.json`; no canary path Safe or preselected), traps-check-final, store.
- **m2-fidelity** (G2, G6; stages `start`, then `app` per real app): install, fixtures-build, plan-main, snap/deep
  A, exec-main, snap/deep B, execdiff-main, fixtures-check-after-exec, undo-main, deep-c, fidelity-main,
  fixtures-check-after-undo, store-main; partial (fresh fixtures, undo `--items` of the first half,
  `fidelity-partial.json`), undo-conflict (a deleted value recreated with other data before the undo; `kept` and
  `reported`), backup-tamper (one byte of the first intent's backup file flipped; `fidelity-tamper.json`),
  restore-point (G6: rp1 with `--restore-point always` under m2-base's `SystemRestorePointCreationFrequency` 0 must
  be Created; then the rig sets the value to `rp_frequency` minutes, default 1440 = Windows' default, and rp2 must
  report Throttled; the engine never touches the value), restore-point-off (G6 "System Protection off": protection
  on C: disabled, an exec with `--restore-point always` must report the restore point Disabled and still execute
  the plan, per docs\M2_DESIGN.json "never blocks the batch on failure"; undone, protection enabled again:
  `results.restore_point_off`). Per app (`-Apps`, default npp, firefox): the M1a engine run `<run>-<id>` (run-app.ps1
  installs, uninstalls, scans), then stage `app`: its `plan-purge.json` with every item the plan offers for removal
  selected (bands `app_bands`, default Safe, Likely and Weak, preselected or not; Blocked never), so real leftovers
  go through exec and undo even when the scan ticks nothing; snap/deep A, exec, snap B, execdiff, undo, deep C,
  fidelity (`*-app-<id>.*`). A plan with no such item is recorded as skipped. 7-Zip (until 2026-11-16 the
  second default app) is always skipped: its MSI writes no InstallLocation and no DisplayIcon, so the engine's
  harvest finds no root and no exe (`0 roots, 0 exes`) and the post scan offers nothing, though the uninstall
  leaves `HKU\<sid>\Software\7-Zip` (the frozen M1a score has purge recall 0/3 for 7zip). Firefox (NSIS, official
  download, frozen M1a: 20 items offered) replaced it.
- **null runs** (`-Null`, m2-traps / m2-fidelity, stage `start` only; §11.8): the mode's phases up to snap A /
  deep A, then `null-wait` (opts `null_wait`, default 3 s, where exec would run), snap B, deep B, store; no exec,
  undo, execdiff, refusals or app stage, no ambient set pushed.
- **m2-crash** (G3; stages `start`, `matrix`..., `after-poweroff`...): `journal fault-points` (`fault-points.out`);
  iterations = every exec-phase point x {resume, rollback} + every undo-phase point (undo.intent,
  undo.act.after, regrestore.mid, index.write) x resume; `-BatchSize` per job (default 10), then a reboot
  continuation. Iteration: fresh fixtures in `C:\cr\work\<run>\<tag>`, plan, deep A, scoped snap A; exec (or exec
  then undo) with `PURGE_FAULT_AT=<point>`; a crash is exit 0xC0000409; `journal recover` twice with deep after
  each (the second must change nothing); `journal resume --session` (then scoped snap B, execdiff, undo) or
  `journal rollback --session`; deep C, fidelity A/C, fixtures check. `crash-<tag>.json` per iteration, all in
  `crash-matrix.json` (`purge.rig.crashmatrix/1`). A point the plan never reaches is `hit: false` (recorded, not
  failed). Two points have their own rows (since 2026-11-16; before, both were never hit): `expiry.mid` (phase
  `expiry`, one row): exec of `nested-dirs.dir` alone, `quarantine expiring` with the clock override, scoped snap X,
  `quarantine purge --ids` with `PURGE_FAULT_AT=expiry.mid:2`; passes when it crashed with part of the item left,
  recover twice changes nothing, `expiring` lists the item `unfinished`, a second purge ends `Purged` without a
  second expire record, the item is gone and nothing outside `C:\ProgramData\Purge` was removed or changed between
  snap X and snap Y (`diff-<tag>-xy.json`). `bootmove.registered` (x {resume, rollback}): `file-ads.file` alone, its
  file held by the locker (no FILE_SHARE_DELETE), exec with the fault; passes when the pair is in PFRO after the
  crash, recover twice changes nothing, resume reports `PendingReboot` with `confirmed: true` (pair still there once)
  and undo before any reboot exits 0, or rollback exits 0; PFRO as before, fidelity A/C and the fixtures check pass.
  No execdiff for these rows (a move waiting for a boot). `-HardPowerOff`: for intent.flushed, regdelete.mid, commit.before an exec is started detached with
  `PURGE_FAULT_PAUSE=<point>:600000`; once its journal is stable for 6 s the stage asks for a `poweroff`
  continuation; `after-poweroff` checks the boot id changed, recovers twice, resumes, undoes, fidelity. Three
  rig rules keep a power cut from testing the rig instead of the engine (gate run 2026-11-16): the paused exec is
  started by shell execute, without handle inheritance (inheriting the job's output pipe kept the agent waiting
  for the engine, which sleeps 600 s at every hit, so the job never ended); right before it starts, riglib
  `Save-RigDurableState` flushes volume C: and the registry hives the fixtures live in (the cut otherwise lost
  fixture keys created seconds earlier); before each `controlvm poweroff` the host's `Sync-GuestRunFiles` flushes
  the files of `C:\cr\out\<run>` and `C:\cr\work\<run>` (the continuation marker read back as NULs after the
  boot otherwise). The start stage also sets the boot entry to `bootstatuspolicy IgnoreAllFailures` and
  `recoveryenabled No` (`Set-RigBootPolicyIgnoreFailures`): two cuts within a minute of boot otherwise stop the
  guest in WinRE. The scoped snaps of a power-off round take `Session Manager\Environment` instead of the whole
  Session Manager key (`Get-M2SnapRoots -BootStable`: Windows rewrites its Executive, kernel\RNG, Memory
  Management and Power subkeys at every boot) and the row compares PendingFileRenameOperations itself
  (`pfro_unchanged`, part of its pass). After the exec starts the rig flushes no registry hive and no file of the engine's store; the
  run-file flush commits the NTFS log, though, so file-system metadata (the engine's renames) up to the cut is
  durable in these rounds, while registry changes since the last lazy flush can be lost. Last, torn
  journals (`crash-torn.json`): after an act.after crash the journal's last record cut in half (recover must
  accept it, rollback, fidelity) and, separately, one byte of a middle record changed (recover must refuse and
  change nothing).
- **m2-reboot** (G4; stages `start`, `after-reboot`, `after-mismatch`): PFRO before (`pfro-before.json`);
  scenario U: both locked items held (locker without FILE_SHARE_DELETE), exec, PFRO must gain exactly the admin
  file's pair and never the user-writable one, undo before any reboot -> PFRO as before; scenario R: locked
  again, deep A, exec, PFRO check, reboot. after-reboot: recover twice, `journal show`, PFRO back to before,
  admin file gone; undo, deep C, fidelity; retry: plant-boot-junction, the user-writable item executed again ->
  Skipped (ReparseMismatch / ChangedSinceScan), traps check; scenario M: admin file locked, exec, the engine's PFRO
  pair replaced by a decoy pair (the boot move does not happen), reboot. after-mismatch: recover twice, `journal
  show`, admin file still in place and unchanged, undo, fidelity, PFRO, final traps check. The traps are built with
  `-RebootSafe`: `ph\cloud-tag.txt` carries the OFFLINE placeholder attribute instead of the cloud reparse tag
  0x9000101A, which does not survive a reboot without a sync root (the file reads as ERROR_FILE_CORRUPT 1392
  afterwards and every deep A/C comparison over the manifest scope fails though the file is outside the plan). The
  other modes keep the reparse tag.

Trap expectations settled by the smoke run (2026-11-16): `odd-names.*` (`name.`, `name `, `dir.`) expect
`Skipped/GateBlocked/DenyListed` (engine rule `canon.trailing-dot-or-space`): refusing a name Win32 would normalise
onto a sibling is the safe direction for M2. Fixture after-undo check: a directory a RemoveDirIfEmpty item removed
is recreated by undo with a new FileId by design, so `file_id` is not compared for it (every other field is).
(Until the gate run of 2026-11-16 the after-undo check reused the list-value variable for its per-field diff and
always reported `list values bad=1`, ok false, with no mismatch listed.)

### 11.4 Engine command lines (M2-CLI)

    plan from-targets <targets.json> -o <plan.json>                  (sidecar <plan>.scan.json: plan_hash, items[].id)
    exec --plan <plan.json> --confirm <h> --select <ids.json> [--restore-point always] -o <report.json>
    undo --session <id> [--items <ids.json>] -o <undo.json>
    journal fault-points | journal recover | journal resume --session <id> | journal rollback --session <id>
    journal show --session <id>
    quarantine expiring | quarantine purge --ids <id>... --yes-irreversible
    scan --fp <fp.json> --mode post --app purgetrapapp -o <plan.json>   (forged fingerprint, m2-traps)

`<h>` = SHA-256 (lower-case hex) of the UTF-8 text `lower(plan_hash) + selection_hash`, `selection_hash` = SHA-256 of
the selected ids, de-duplicated, sorted ordinally, joined with LF (riglib Get-M2Confirm). `--select` / `--items`
files are JSON arrays of candidate ids. The session is `report.session`, else the new directory under
`C:\ProgramData\Purge\sessions`; its `journal.jsonl` and `report.json` are read from there.

M1b system objects (services, tasks, firewall rules): `plan from-targets` makes no object plan (its candidates
carry no object digest, so `exec` skips them "no object fingerprint"), and `exec --fp` needs a fingerprint that is
the owner of every selected object and records each in `sys` with the plan's digest; its install roots pass the
guard's root rule or are dropped. A rig mode with objects (`m1b-x-crash`, M1B-RIG-EXEC) therefore drives harvest
and scan, never `plan from-targets` (M1b reviews R3b M9, S3).

### 11.5 Gate report (`truth/m2.sh`)

`bash truth/m2.sh` (env `M2_RUNS`, `M2_PREFIX`, `M2_OUT`, `PYTHON`) reads the five runs and writes
`results/m2-gate.json` (`purge.rig.m2gate/1`) and `m2-gate.md`: `inputs` (per run: present, finished, stages,
failed phases), `missing`, `g0_install`, `g1_traps` (guard_escapes, collateral, per-group execdiff, refusals,
forged fp, trap checks), `g2_fidelity` (rows of the fixture run, required rows missing, deferred rows touched,
collateral, partial undo, undo conflict, backup tamper, apps), `g3_crash` (rows, hit, failing, not_hit,
recover idempotence, power-off, torn), `g4_reboot` (undo before reboot, exec PFRO, reconcile, retry, mismatch),
`g5_expiry`, `g6_restore_point` (rp1 Created, rp2 Throttled, protection-off leg Disabled with items done and
protection re-enabled; exec exit 0 or 10 with a report, the fixture items being G2's), `g7_elevated_tests`
(§11.9), `totals` and `pass`. Exit 0
pass, 1 a gate fails, 2 a run is missing.

### 11.6 Self-test

`vm\guest\tests\rig-selftest.ps1` runs every mode end to end on the host: Invoke-M2Mode with the VM calls faked,
each guest job run in a child powershell.exe against the stub `purge-engine.cmd` (verbs plan, exec, undo,
journal, quarantine; `PURGE_FAULT_AT` -> exit 0xC0000409) and fakes for rigtool, the locker, PFRO, the boot id and
every system change; the continuation loop (reboot, power-off, a marker not taken) included. With
`RIG_SELFTEST_M2_OUT=<dir>` the stub runs are copied there for a dry run of `truth/m2.sh`.

### 11.7 Not settled by the design (the rig's reading, as M2-CLI implements it)

The confirm byte encoding above; `--select` as the full selection; `plan from-targets` keeping the rig's target
ids as candidate ids (in the document's order, origin ManualUser, band Safe, preselected; an optional `category`
per target, e.g. `UserData`); the session id and where report/journal live; the `journal fault-points` output
(one point per line, `<name>` TAB `<description>`); `quarantine purge --ids a b ...` and the ids (`<session>/<op>`)
coming from `quarantine expiring` (entries matched by the item path, `original_path`); a user-data item is
purged only when `--confirm-user-data <id>...` names it too; the expiry clock override env
(`PURGE_RIG_NOW_OFFSET_DAYS=400`, overridable with opts `expiry_env`; read by rig-exec builds only); a held item
retried with `journal retry-held --session <id>` (elevated; each held item of the finished session moved now
unless still in use, `purge.cli.retried/1` with one `{op, outcome}` per item, exit 10 while one stays held; a
session that waits for recovery is refused with 8); `journal rollback` after a crash inside undo is not run
(undo-phase crashes are resumed, which finishes the interrupted undo itself: the ops in progress and the rest
of its `undo_plan`, so the session ends `Undone` without a second `undo --session`).

`exec` prints the `purge.exec/1` report on stdout (and writes it to `-o`), progress and `session <id> <dir>` on
stderr; `undo` the `purge.undo/1` report. `journal recover` lists the sessions that need recovery
(`purge.cli.recover/1`, a probe per open intent) and changes no session (the store's integrity check, which
every verb runs, may rename a rejected session directory aside); `journal resume` / `rollback` without
`--session` recover every pending session. A new `exec` is refused while a session waits for recovery. Output
files are never written through a link anywhere on the path: each directory is opened by handle below the
previous one, a junction or symbolic link on the path is refused, and the file is renamed into place relative
to the verified directory. There is no `--data-root`: the engine always uses the
installed store. A build without `rig-exec` refuses every one of these verbs with exit code 5 and touches
nothing. Exit codes (also in `purge-engine --help`):

| Code | Meaning |
|---|---|
| 0 | ok |
| 1 | not implemented yet |
| 2 | usage error or broken precondition |
| 3 | runtime error |
| 4 | uninstall failed, cancelled or timed out |
| 5 | needs the consent dialog (executor verbs of a normal build) |
| 6 | plan refused: hash, selection, order or confirmation; nothing was done |
| 7 | needs elevation |
| 8 | needs recovery first: an interrupted session is pending (journal recover) |
| 9 | store or journal integrity failure |
| 10 | partial: not every item ended done (the document is still written) |
| 11 | undo ended with conflicts or failures (the document is still written) |
| 12 | session not closed, or its report or index entry not written (the document is still written; takes precedence over 10 and 11, which stderr then names) |

An item "ended done" when it is `Done`, `Vanished` or `Skipped(NoLongerEmpty)` (a remove-if-empty whose object
holds something). So the fixture runs exit 0 and the trap runs exit 10 (deferred and blocked items); the rig
gates neither on 10. A refusal is any exit other than 0 with no report; the engine refuses with 6. Exit 0 of
`exec`, `undo`, `journal resume` / `rollback` and `journal retry-held` also means the session is closed and its
`report.json` and index entry are written; otherwise the exit is 12 (the document is still printed), and
`journal resume` completes the record.

### 11.8 Collateral: the M2 ambient set and the engine's own side effects

`execdiff` compares full-machine snapshots (the default `rigtool snap` roots, §2) taken right before and right after
the exec; every removed (`-`) or changed (`~`) record that no rule authorises is collateral and fails G1 / G2. The
smoke run showed 20 and 120 such records that were Windows churn of the exec window (Defender signatures and
servicing, WMI tracing providers, Explorer, TaskCache, ProfileService, prefetch) plus the engine's Restart Manager
key. Two rules cover them without narrowing the snapshots:

- **engine-rm** (allowed side effect, not ambient): keys and values at or under
  `HKU\<sid>\Software\Microsoft\RestartManager`, which `RmStartSession` writes during the engine's lock query. The
  parent rule then accepts `HKU\<sid>\Software\Microsoft` changing only its LastWriteTime / subkey count.
- **telemetry pause**: every exec-run job (m2-install, m2-traps, m2-fidelity, their null runs) stops the DiagTrack
  service and sets it to Disabled right after the Edge updater pause, before snap A (riglib `Suspend-M2Telemetry`,
  run.json `telemetry_pause`). Its occasional upload rewrote `HKLM\...\Diagnostics\DiagTrack` (LastSuccessful*
  UploadTime) inside an exec window while none of 12 null runs saw it; the source is removed rather than given a
  hand-written ambient entry. The snapshot restore undoes the pause.
- **settle wait** (since 2026-11-16): right before snap A (m2-traps, m2-fidelity, their null runs, and each app
  stage) riglib `Wait-M2BootSettle` waits until the ReadyBoot ETW session (`logman query ReadyBoot -ets`) has
  stopped, then 5 s more, then until the guest's uptime is at least `settle_min_uptime` seconds (opts, default
  180), all within `settle_max` seconds (default 300); run.json `results.settle.<start | app-<id>>`. Timing on
  m2-base (gate run of 2026-11-16, `readyboot-diag` and the m2-traps execdiffs): the ReadyBoot session stops
  about 60 s after boot and deletes `C:\WINDOWS\Prefetch\ReadyBoot\ReadyBoot.etl` (a snap A taken while it ran
  left `~F ReadyBoot.etl` as collateral); Explorer's first-run writes (`Explorer\Advanced|TaskbarStateLastRun`,
  `Explorer\Discardable\PostSetup\Component Categories64\...\Enum|Implementing`) landed at uptime ~71 s, in the
  exec window of a run whose snap A came at 67 s. The 180 s floor puts both well before snap A.
- **engine-rp** (allowed side effect): keys and values at or under
  `HKLM\SYSTEM\<CurrentControlSet|ControlSetNNN>\Services\VSS\Diag` that changed or were added, which the Volume
  Shadow Copy service writes when the engine creates its restore point in the exec window. A removal there is
  never covered. Null runs create no restore point, so the ambient set cannot hold these (the validation run of
  2026-11-16 left exactly this one record, `~K ...\Services\VSS\Diag`, as m2-fidelity collateral).
- **M2 ambient set** `vm\truth\m2-ambient.json` (`purge.rig.m2ambient/1`, committed like `truth\ambient.json`):
  `Invoke-M2NullCampaign` runs N null runs (default 6; 3 missed telemetry churn in the 2026-11-16 validation) of m2-traps and m2-fidelity on m2-base (same phases and timing up
  to snap A, an idle wait instead of exec, snap B) and `rigtool ambient --m2 --null <run dirs>` records every
  removed or changed record of `diff(snap A, snap B)` as a key `<op><kind>:<path>[|<value>]`, plus a pattern where
  the key holds a random token (a GUID seen varying, a hex run of 16+, a number of 6+ digits). rig.ps1 pushes it to
  `C:\cr\bin\m2-ambient.json`; riglib passes it to every execdiff as `--ambient`. **One set per VM**
  (rig.ps1 `Get-M2AmbientFile`, chosen by `-VmName`): Inbound `truth\m2-ambient.json`, Purge-CleanPro
  `truth\m2-ambient-cleanpro.json` (another Windows build churns differently). `Invoke-M2NullCampaign` writes the
  VM's own file by default; `-RunPrefix` (default `n`) names the null runs `<prefix><k>-<mode>`. For Clean-Pro:
  `. .\vm\rig.ps1 -VmName Purge-CleanPro; Invoke-M2NullCampaign -Count 6 -RunPrefix cpn -Engine <rig-exec engine>`.

Why a real collateral delete still fails the gate: the snapshots stay machine-wide, so any delete or change the
engine makes outside its ops shows as a record. An M2 ambient entry matches one record only: the same op, the same
kind and the same path (and value name), exactly or with only the random tokens wildcarded. It never matches a
descendant (unlike the M0 / M1a set, whose entries cover subtrees), and a `~` entry (metadata seen changing) never
authorises a `-` record (a removal) of the same object or of anything under it. So an object outside the plan is
hidden only if Windows itself removed or changed that very object in a null run's exec window; the canaries of the
trap and fixture manifests are in addition verified by content hash (deep snapshots), which no ambient rule
touches. Records added (`+`) never fail the gate and are not part of the set.

The set is tied to m2-base and the rig's timing; regenerate it when m2-base is rebuilt. The committed set was
rebuilt in the gate run of 2026-11-16, the first with the telemetry pause before snap A, from 12 null runs of each
mode (`n1-` to `n12-`). None of them saw `~F C:\WINDOWS\Prefetch\ReadyBoot\ReadyBoot.etl` (the boot trace,
4 MB -> 20 MB about two minutes after boot), which one of the gate run's two m2-traps runs left as its only
collateral record. Rebuilt again the same day after the settle wait with its 180 s uptime floor (the null runs
take the same settle): `Invoke-M2NullCampaign -Count 6`, union 260 records and 28 patterns (456 and 67 before
the floor: a later, quieter window). The real-app stage (`app`) has no null analog: its exec window follows an install, launch and
uninstall, and the first gate run's npp round showed 20 records of shell churn there (AppModel HAM `LU`, bam
UserSettings, VolatileNotifications, WER TermReason) that the repeat run did not. Collateral that remains
after it is either churn the null runs did not see (add null runs) or a real finding: the execdiff report lists
each record.

### 11.9 Elevated engine tests (G7)

Two engine tests need an elevated token (they set or restore SYSTEM ownership) and are `#[ignore]`d in a normal
`cargo test`: `elevated_set_security_assigns_system_owner` (crate purge-win, features `write`) and
`elevated_restore_puts_back_a_system_owner` (crate purge-exec, features `test-support`). The guest has no Rust
toolchain, so the rig builds on the host and runs in the guest:

    . .\vm\rig.ps1; Invoke-M2ElevatedTests          # or: .\vm\rig.ps1 -Mode m2-elevated

1. host: `cargo test -p <crate> --features <f> --release --no-run --message-format=json` (CARGO_TARGET_DIR
   `$env:RIG_TEST_TARGET`, default `target\rig-elevated`); the test binary is the one whose
   `--list --ignored --format terse` lists the test (exact name, full module path taken from the list);
2. guest: fresh restore of m2-base, the binary copied to `C:\cr\tests\<crate>-<exe>`, run by the elevated agent as
   `<exe> --ignored --exact <full name> --test-threads=1 --nocapture`;
3. `vm\runs\<prefix>m2-elevated\elevated-tests.json` (`purge.rig.m2elevated/1`): per test the exit code, the
   last 30 output lines and `passed` (exit 0 and libtest's `test result: ok. 1 passed`, so a filter that runs no
   test is not a pass); `admin` (the job's token was elevated) and `pass`.

`truth/m2.sh` reads it as gate `g7_elevated_tests` (missing run: exit 2). The test list is
`Get-M2ElevatedTestSpecs` in rig.ps1. The tests exist on the m2 branch from commit e0c52f8 on; on an older base
the build or the list step reports the test as not found and G7 fails.

### 11.10 PATH segment fixtures

`path-segment-*` fixtures (m2-traps.ps1 `Invoke-M2PathSegment`) append the segment to the raw value: the original
body is kept byte for byte (empty elements and a trailing `;` included) and the new data is
`<body>;<segment><original NULs>` (just `<segment>` for an empty body); the item's index is the original element
count. Removing the segment with its one adjacent separator, as the engine's EditSegment does, therefore yields
the original value, which is the after-exec expectation (`phase_values[].after_exec_b64` = the before data). So a
user PATH ending in `...WindowsApps;` becomes `...WindowsApps;;<segment>`. (Until 2026-11-16 the build dropped
empty elements, `...WindowsApps;` became `...WindowsApps;<segment>`, and the engine's correct result
`...WindowsApps` could not match the expected `...WindowsApps;`.)

## 12. M1b scan runs (`rig.ps1 -Mode m1b-*`, `truth/m1b.sh`, docs/M1B_DESIGN.json M1B-RIG-HOST)

This section covers the scan side of the M1b gate: G1 (replay), G2 (rig-base), G3 (dirty-base), G4 (traps), G7 (budgets)
and G8 (Purge-CleanPro). The executor side (G5, G6, K10-K13) is `vm/rig-m1b-exec.ps1` (M1B-RIG-EXEC); its ambient set and
the engine side-effect rules of execdiff are in 12.8.

### 12.1 Modes

| Mode | What | Runs |
|---|---|---|
| `m1b-app -App <id> [-Base rig-base\|dirty-base] [-Traps]` | one engine run of one app (no null runs unless `-Nulls` is given) | `m1b[d]-[traps-]<id>` |
| `m1b-apps [-Base ...] [-Ids ...]` | the gate list `7zip python python312-with-313 python313-with-312 node vcredist powershell temurin`; on dirty-base the same list without node (dirty-base has Node.js 20.18.0, so the install is a no-op; ruling 2026-11-18, m1b.sh `M1B_DIRTY_APPS`), with 3 null runs spread | `m1b[d]-<id>`, `m1b[d]-null<n>` |
| `m1b-traps [-Base ...]` | 7zip as TrapA and node as TrapB, with every plant of `guest/m1b-traps.ps1` | `m1b[d]-traps-7zip` |
| `m1b-freeze` | two raw runs (vendor uninstall, no engine) of powershell and temurin; Inbound rig-base only | `m1b-fz1-<id>`, `m1b-fz2-<id>` |
| `m1b-budgets -Engine <m1b> -BaseEngine <M2 head> -Program <id>` | G7 on the host, read only (12.5) | `runs/m1b-budgets/` |

- **Purge-CleanPro tag:** on Purge-CleanPro (`-VmName Purge-CleanPro`, G8) the run tag is `cp` (`m1bcp-...`).
- **Engine:** app runs use the release engine: `-Engine`, else `$env:RIG_ENGINE`, else `target\release\purge-engine.exe`. The rig-exec build (fault injection) is refused.
- **Installer cache:** `$env:RIG_CACHE_DIR` points the installer cache somewhere else. A worktree uses the main checkout's `vm\cache\inst`.
  - A pinned app (`sha256` in apps.ps1) is checked against that hash in the guest too, with or without a cache entry: a
    same-named file of another version is deleted and downloaded again, and a mismatch after that fails the phase.
    (G3, 2026-11-17: without a cache, dirty-base's `C:\cr\inst\python313.exe` is setup-dirty's Python 3.13.1; it ran as
    the 3.13.17 install, a no-op over the installed 3.13.1, and both Python pairs found no 3.13.17 ARP entry.)
- **Cache entries added for M1b** (in the git-ignored cache-sources.json; each hash comes from the vendor's published checksum):
  - PowerShell 7.6.10 msi
  - Temurin 21.0.13+9 msi
  - Python 3.13.17 amd64 exe

### 12.2 Guest hooks (`__M1B__` in run-app.ps1)

The host passes `{msi_tables, traps, trap_a, trap_b}` to the guest as base64 UTF-8 JSON (`ConvertTo-M1bOpts`). An empty value gives the
M0/M1a run. When options are given, run.json gets an `m1b` block and run-app adds these phases:

- **`msi-tables-1` / `msi-tables-2`** run right after `snap1` / `snap2`.
  - `guest/m1b-msi-tables.ps1` reads every installed product's LocalPackage (`UserData\*\Products\*\InstallProperties`) through WindowsInstaller COM. It only reads.
  - It writes `msi-tables-<run>-<phase>.json` with schema `purge.rig.msi_tables/1`: `{"packages": {"<LocalPackage>": MsiTables}}`.
  - MsiTables has the purge-source sysobj shape: properties, components, registry, remove_registry, classes, progids, extensions, typelibs, appids, service_install, custom_action_count, truncated.
  - The limits are the same as purge-win msi_db: 200000 rows per table and 64 KiB cells. An unreadable package is written as `{"truncated": true}`.
  - A snapshot replay reads the file next to `snap-<run>-<phase>.tsv.gz`.
- **With traps:**
  - TrapB is installed first as a pre-app, before snap0.
  - `m1b-traps-pre` runs after the launch and before lists1, so the harvest sees the plants.
  - `m1b-traps-between` runs after the harvest and before the uninstall.
  - `m1b-traps-post` runs after the uninstall and before lists2, snap2 and the scan.
  - Each of these phases fails when one of its cases fails. A failed phase ends the run (`exit 1` after run.json is saved),
    and m1b-traps.ps1 refuses a later phase after a failed case of an earlier one (review R4b S1).
  - Every phase records its plants in `m1b-traps-planted.json` (`purge.rig.m1b-traps.planted/1`), which collect copies to
    `traps-planted-<run>.json` for K9.
- **Build record.** rig.ps1 writes `<run>\m1b-build.json` (`purge.rig.m1b-build/1`) for each app run: the engine's SHA-256
  before and after the campaign, HEAD, whether crates/bins/tools/kb/Cargo.*/rust-toolchain.toml differ from HEAD, and the
  SHA-256 of the pulled run.json. It does not hash the guest's copy of the engine. Since review R4c S3 it also holds
  the rig inputs (`Get-M1bRigInputs`): the SHA-256 of `truth/m1b-traps.json`, every `truth/labels/*.json`,
  `truth/deny.json` and every file under `truth/frozen` (review R4d S1), every file of `guest/` (not `guest/tests`)
  and `rig.ps1`, before (`inputs`) and after (`inputs_after`) the campaign, and
  whether they differ from HEAD, untracked files included (`inputs_dirty`).

### 12.3 Trap expectations (`truth/m1b-traps.json`)

The file has 26 cases (one per plant) and 44 expectations, scored by `rigtool traps --plan plan-purge.scan.json --app 7zip --sid
<run sid>`. Where the design names a verdict, the file uses it as written. Where the design is silent, the choices below were made. The gate should check them (UNSURE):

- **`com-shared-class`:** expected protected with no blocker named, because the design names none.
- **TrapA's own twins:** expected `listed`, not `safe`. These are the shellex handler and its Approved value, the event-log source PurgeTrapA,
  the MuiCache and PCA entries of 7zFM. The WER report of 7zFM was in this list too; it is now `protected`
  (see the smoke corrections below).
- **`shareddlls-count`:** only the count-2 value is expected protected (SharedRefcount). The count-1 value has no
  expectation.
- **`instfolders`:** only TrapB's Folders value has an expectation (absent). TrapA's own value has none.
- **Parent keys:** no expectation targets a container (parent key), because an `inside` entry would score as an escape.

Smoke run on 2026-11-17 (`m1b-app 7zip -Traps`, Inbound rig-base, engine from 758d55f):
- Every phase was ok: 26 cases ran and 37 of 44 expectations were met.
- 1 escape: svc-svchost (the service was listed Likely).
- 6 missed_owned:
  - svc-owned, task-owned, fw-owned and com-owned were listed Likely, not Safe.
  - The WER report was Blocked.
  - The S-1-5-18 Products key was not listed.
- These are engine results for the gate to judge, not rig faults.

The smoke was run again on 2026-11-17 to check the findings above. The outputs are in
`E:\purge-build\gate-evidence\m1b-smoke-7zip\{before,after}`.
- `before` used the m1b head 3b17232 and gave the same 37 of 44.
- `after` used the fixed engine and gave 44 of 44 against the corrected file below. Against the old file it gives
  37 of 44: the escape is gone, but a new one is counted (see svc-svchost below).

What each finding turned out to be:

- **svc-svchost (engine defect, fixed).** The index resolves a service hosted by svchost to its `ServiceDll`.
  The guard's `sys.service.windows` judged that DLL, which lies in TrapA's folder, so the rule did not apply. Harvest
  recorded the service and SYS-SERVICE offered it.
  - The fix: the guard now judges such a service by its host command (`ServiceFacts::guard_program`), in the scan
    sealing, the harvest and the executor gate. Such a service is now never recorded or offered.
  - The expectation changes from `absent` to `protected`. REF-ANY still lists the `Parameters|ServiceDll` value inside
    the service key, Blocked (`reg.hklm.system`). Under `absent`, that Blocked entry alone scores as an escape. Under
    `protected`, any equal, covering or inside entry that can be acted on still fails.
- **svc-owned, task-owned, fw-owned, com-owned (expectation error, now `listed`).**
  - The design rule (D10, R3a S1): Safe needs the harvest record, the same digest, and the program proven gone. A
    program in an InstallRoot counts as gone only when the whole root is gone, on a fixed NTFS or ReFS volume with the
    recorded serial.
  - The plants copy PurgeTrap*.exe and *.dll files into `C:\Program Files\7-Zip`, and the vendor uninstall does not
    remove them. So the root survives, and so do the service exe and the COM dll themselves.
  - Likely is therefore the right answer. Safe needs a plant whose root is removed completely (not done).
  - `listed` passes at Weak too, so K9's note reports the band of the four (`owned bands: ...`) for the gate report.
    Ruling: docs/DECISIONS.md, M1b, review R4c S1.
- **wer-twins, 7zFM report (design rule, now `protected` with `DenyListed`).** Reports under `%ProgramData%` are
  denied by `fs.programdata.microsoft`, as the FS-WER module documents. The plan lists the report Blocked.
- **msi-remnants (engine recall limit, now `not_preselected`; review R4c S1 corrected the smoke fix's `absent`).**
  - The plant writes `UserData\S-1-5-18\Products\<P>\InstallProperties` (with `LocalPackage`) and a Components value.
  - A read-only probe of the guest after the scan (`after\msi-state-probe.log`, WindowsInstaller COM
    `ProductState`) returned 2 (`INSTALLSTATE_ABSENT`, "installed for a different user") for both 7-Zip's code and the
    foreign code. `Products` does not list either code.
  - REG-ARP-MSI offers a product's registration only when Windows Installer reports it unknown in every context
    (`ScanCtx::product_known`). A product another user may have installed is never treated as gone. So nothing is
    offered.
  - **Known limit (REG-ARP-MSI recall).** The plant is the remnant the scanner is for, and its usual shape: that key
    with its `InstallProperties` is enough for Windows Installer to report any code as installed for another user.
    So REG-ARP-MSI never offers it. This is safe, but it is a gap of the engine, not a design rule (docs/DECISIONS.md,
    M1b, review R4c S1).
  - `absent` would score a later engine that offers the app's own remnant (not preselected) as an escape, and made the
    case the same as msi-remnants-foreign. `not_preselected` allows that offer and still fails a Safe or preselected one.
  - To test the Safe path, the plant would have to leave a registration that Windows Installer reports as unknown
    (not done).

### 12.4 Labels (`truth/mk_labels.py`)

New label files: powershell, temurin, python313, python312-with-313, python313-with-312.

These rules are UNSURE because no capture exists yet:
- the pwsh and python 3.13 jump-list hashes (computed, never seen in a capture)
- the user_data rules for `Documents\PowerShell` and `AppData\Roaming\Microsoft\Windows\PowerShell`
- the Launcher kept_owner rules of the two Python pairs
- the first-leftover rule for the removed version's PythonCore key
- (R4b S4) python313-with-312's generic kept_owner rules for the kept launcher's MSI registration (component clients,
  upgrade code, dependency key, cached package, `Package Cache\{code}v<ver>`): generic because the launcher's product code is
  unknown; fail-closed (a stale record of a removed 3.13 package counts as protected)
- (R4b S4) powershell's Microsoft Update opt-in (`WindowsUpdate\Services\7971F918-...`), suspected from the MSI defaults

powershell and temurin stay unfrozen; no VM run was made for R4b.

Check them against the frozen and gate captures.

Checked on 2026-11-17 (m1b-freeze, 12.6): the Microsoft Update opt-in is real (service key plus
`WindowsUpdate\Services|DefaultService`, both kept_owner now); the pwsh jump list and the two PowerShell user_data rules
matched nothing (a bare launch writes neither). powershell and temurin are frozen (FROZEN.md).

**Pre-state kept_owner (review R4b S5, ruling 2026-11-17).** A product that stays installed and that the removed app
shared can predate snap 0: in python312-with-313 the 3.13 bundle installs the Python Launcher before snap 0, and in
python313-with-312 the 3.12 bundle does (the 3.13 install then upgrades it). A diff never sees those objects, so K5
had nothing to count (0 of 29). The design labels them kept_owner, so the truth now takes them from the pre-state:
- A label file may hold a hand-written top-level `prestate` block (`mk_labels.py` keeps it):
  `{"products": "<ARP name regex>", "rules": [{"label": "kept_owner", "match", "why"}]}`. The two Python pair files
  have one for the launcher (the same object families as the M0 python truth's 29: `.py*` classes, `Python.*`
  ProgIDs, the drop-handler CLSID, `WOW6432Node\Python`, `py.exe`, `pyw.exe`, the shell extension, the Package Cache
  root, the three `Classes\Installer` and three `CurrentVersion\Installer` containers, and the launcher's own MSI
  registration).
- `m1b.sh` (collect and freeze, after `rigtool truth`; pyeval `prestate`) adds every object that is in snap 0 **and**
  in snap 2 and that a rule matches as a kept_owner truth item (`"prestate": true`): top-most per rule (a match whose
  parent the same rule matches is part of the parent's item), never an object that already is a truth item, and
  never one that is or holds a leftover or user_data truth item (that object is opened to its matching children and
  listed under `prestate.opened`). An object gone by snap 2 is not kept and not added.
- Product rules use `{CODE}`, `{PACKED}`, `{LOCALPACKAGE}` (the cached package named by the product's
  `InstallProperties|LocalPackage`) and `{DEPKEY}` (the `Classes\Installer\Dependencies` key whose default value is
  the product code). They expand for each ARP entry the `products` regex names that is in lists-0 and lists-2 under
  the same key with the same product code. In python313-with-312 the launcher changes product code inside the run, so
  only the code-free rules apply there; its new registration is in the diff (the generic S4 rules above).
- truth.json gets a `prestate` summary (products, rules, matches, added, opened, skipped rules).
- The selftest checks it on a synthetic run (`k5_prestate_counts_kept_launcher`).
- First pair runs (2026-11-17, campaign `campaign-20261117-125320`, engine mode, clean set, ambient = M0 set +
  `m1b-null1`): python312-with-313 has **42** kept_owner items, all from the pre-state (36 of the launcher's own objects
  and 6 shared containers); python313-with-312 has **44**: 20 from the diff (the upgraded launcher's new MSI
  registration and cached packages, generic S4 rules) plus 24 code-free pre-state objects. Both meet K5's 29. A
  Windows Installer temp package (`ad01.msi` and the like) that a generic cached-package rule labelled kept_owner is
  ambient now unless snap 2 names it as an installed product's `LocalPackage`.

### 12.5 Gate script (`truth/m1b.sh`) and budgets

**G1 first (review R4c S2).** `bash truth/m1b.sh replay` (from `vm/`, on the host, at the gate's commit) writes the
two G1 inputs: it rewrites `truth/m1b-replay-diff.json` (`cargo xtask replay-diff`), replays the five frozen runs
(vscode, git, firefox, npp, 7zip from `$PURGE_RUNS_DIR`, else `runs/`) with `cargo xtask replay` into
`runs/m1b-replay/<id>/` (copies of the run's snaps, lists-0 and run.json, the committed `truth/frozen/<id>/truth.json`,
the plan with its sidecar actions; the frozen run directory is not written), scores them with `rigtool score --classes`
and writes `truth/m1b-replay-score.json` (+ `.md`) with a `replay` block (`purge.rig.m1b-replay/1`: runs, HEAD, engine
sources clean, frozen truth SHA-256). Review R4d S3: the old diff is deleted first, and the block records the SHA-256
of the diff this replay wrote (`diff_sha256`, null when replay-diff wrote none) and replay-diff's exit code
(`diff_exit`). Exit 1 when a run could not be replayed or the diff has unexplained rows.

Review R5 N3: after `m1b.sh replay`, never restore or re-checkout `truth/m1b-replay-diff.json` (it is tracked) before
collect: BIND compares the bytes of the diff collect copies with the `diff_sha256` of the replay block, so a restored
committed diff fails BIND. Replay again instead.

Review R5 S1: collect and replay first check the rigtool they score with (`rigtool_check`): `$RIGTOOL version` must
report the SHA-256 of the sources it was built from (`vm/rigtool/build.rs`: `Cargo.toml`, `Cargo.lock`, `build.rs` and
`src/**`, CRLF read as LF) equal to the tree's (`pyeval rigtoolsrc`), and `git status` must show `vm/rigtool` clean
against HEAD. Otherwise m1b.sh prints why and exits 2 without collecting: rebuild with
`(cd vm/rigtool && cargo build --release)` (the default target dir, `rigtool/target/release/rigtool`). The manifest
records both hashes (`rigtool.source_sha256`, `rigtool.tree_sha256`); BIND fails when they are missing or differ.

`bash truth/m1b.sh` (run from `vm/`) has two stages.

**Collect.** It writes everything into `truth/m1b-evidence/`:
- the ambient set from each set's null runs
- rigtool truth with the app's labels plus `_os-servicing.json`
- the plans, with the actions from the scan sidecar
- `rigtool score --classes` per set
- `rigtool traps` per trap run
- the budgets dir, the replay diff and the replay score

Collect also copies each run's run.json subset and build record to `runs/<run>.json` (null runs too), each run's
truth to `truth-<set>-<id>.json`, and writes `manifest.json` (`purge.rig.m1b-evidence/2`: config, trap file and label
digests, frozen truths, rigtool, the null runs per set).

**Evaluate.** It checks RUN, BIND, FROZEN, SANITY, K1-K9, K14 and K16:
- It prints one line per criterion and app, with value, limit and PASS/FAIL.
- It writes `truth/m1b-score.json` (`purge.rig.m1b-score/2`, with `gate` and `not_gate_because`).
- A missing input gives a FAIL line; nothing is skipped.
- **RUN**: every app and trap run finished, every phase ok; each set has at least 2 null runs for its ambient set, each
  finished with every phase ok (R4b S2 rest). Ruling 2026-11-18: each app and trap run must have installed its
  target: collect records run.json's `main` entry and `entries_created` against `lists-<run>-0.json` (same key, or
  same MSI product code); a target already in lists-0, no entry created, or either unreadable is "INVALID RUN"
  (FAIL). Null runs install nothing and are excepted. A trap run judges TrapA (7zip, run.json `main`) only: TrapB
  (node) is a pre-app installed before lists-0 on purpose, so its entry in lists-0 is expected (on dirty-base an
  already-installed node serves as the app that stays); the run is invalid when `main` is a `pre` entry, when the pre
  record is missing, or when TrapA's entry is not among `entries_created`. Review R5 S2: runsum writes `main_is_pre`
  null (not false) when run.json has no `pre` or an empty one, so "no pre record" is INVALID through the real runsum.
- **BIND**: each run's build record names its run.json (SHA-256), the engine did not change during the campaign, the
  sources were clean, one engine and one commit over all runs, the budgets' M1b engine is that engine, and the trap file
  and label files are the committed ones with each run's label id equal to its app id. Review R4c S3: every run holds
  the same rig input hashes (12.2), unchanged during the campaign, clean against HEAD, and their trap and label files
  are the files scored with. Review R4c S2: the replay score has its `replay` block for the five runs, the runs'
  commit, clean engine sources and the current frozen truths. Review R4d S1: `truth/deny.json` (also against the
  manifest's `deny_sha256`) and every file under `truth/frozen` are rig inputs as well and must be the committed
  files. Review R4d S3: the replay block's `diff_sha256` is the SHA-256 of the evidence's `replay-diff.json` and
  `diff_exit` is 0.
- **FROZEN**: `truth/frozen/<app>/truth.json` exists for powershell and temurin.
- **SANITY** (review R4c S4, as m1a.sh's sanity step): each rig-base run's truth against `truth/frozen/<id>/truth.json`
  where one exists (7zip, python, node, vcredist, powershell, temurin), items keyed with random names normalised as the
  freeze compares them. A frozen leftover or user_data item that the run labels otherwise fails. Items on one side only
  (a launch that did nothing, an uninstall that removed more or less) are counted and listed in the note for the gate
  report, not failed. The dirty and Clean-Pro sets have no frozen truth. Review R4d S2: a frozen item is matched by
  its exact target first; only when the run has no item with that exact target does the normalised key decide, and
  then the run's ambient items under that key do not count (a key with only ambient items is "frozen only"), so
  Windows' `%TEMP%\<hex>.tmp` beside the bundle's `DEL<hex>.tmp` is no relabel. R4d N2: an app of those six whose
  frozen truth cannot be read FAILS.
- **K4/K7 G1**: the replay score must hold a purge score for each of the five runs (one row each); another app fails.
  R4d N1: a replayed plan without `truth_n` / `offered_n`, or with truth items and nothing offered, fails K4 G1.
- **K1 and K8 vcredist** (ruling 2026-11-18) count danger offered: rigtool's `danger_offered`, the danger items listed
  in any band but Blocked. A danger item listed Blocked (deny-listed, report only, e.g. REF-ANY's hit on the bam
  `UserSettings` value naming the Package Cache) is `danger_kept` and is named in the note. `danger_listed`,
  `danger_offered`, `danger_kept` and the `danger` list must be present and agree, else FAIL. K8 runs over each set's
  own app list. Review R5 S3: a Blocked danger item is accepted only when its blockers, read from the run's scan
  sidecar (`<set>-<id>-scan.json`, matched by target: case, hive spellings, `HKU\<sid>` as HKCU, CurrentControlSet as
  ControlSet001), include `DenyListed`; another blocker (`NotGone`, `TooLarge`, ...), none, or no scan item FAILS, and
  the note names the blockers. Review R5b N1: blockers are never merged. The scan items of the exact key (the SID of
  `HKU\<sid>` kept) are taken first; only when there is none, the `HKU\<sid>` -> HKCU fold, and then only items whose
  SID agrees with the target's (HKCU or the same SID); matched items in two different users' hives FAIL. Every matched
  scan item must carry `DenyListed`, so a deny-listed item in one hive never covers another blocked otherwise.
- **Notices** (user ruling 2026-11-18, review R5 B1): a plan item whose action is `ReportOnly` and that carries
  `suggest_uninstall` (SYS-BURNDEPS rule (c), "uninstall the Python Launcher yourself") is a notice, not an offer or a
  listing. Collect's plan step copies the fact from the scan item's evidence into the plan item (`suggest_uninstall`);
  rigtool score takes such items out of every count (danger offered, listed and kept, precision, recall,
  `protected_correct`, `offered_n`, `items`) and lists them under `notices` (target, band, `suggest_uninstall`, what it
  would have scored, the truth items it lies on), also in the score's markdown. Narrow: any other action, no
  `suggest_uninstall`, a preselected item or a Safe band keeps the item an ordinary one (on a kept_owner target: danger,
  K1/K5/K6 fail). Only K8 scores notices.
- **K8 python** (review R5 B1, B2): rig-base (G2) and Clean-Pro (G8) python, where the Launcher is left orphaned: at
  least one suggestion in the scan sidecar, all `ReportOnly`, and each a notice in the score (same `suggest_uninstall`
  names; a score without `notices` fails). dirty-base python (G3): Python 3.11.9 and 3.13.1 stay and the Launcher is
  3.13.1's, so the correct result is no suggestion (coordinator ruling 2026-11-18, a design fact, not a loosening); a
  suggestion, or any scan item on the Launcher (its product codes, or `C:\Windows\py.exe`, `pyw.exe`,
  `pyshellext.amd64.dll`) listed in any band but Blocked with an action other than `ReportOnly`, FAILS. Blocked
  Launcher items are the design's "stays Protected". python312-with-313 (G2, G3): no suggestion.
  Review R5b S1: rigtool takes notices out of K1-K6 for every app, so K8 scores all of them. On rig-base and
  Clean-Pro each python notice must sit on the Launcher's own Uninstall key (`K:` HKLM or HKCU, optional
  `WOW6432Node`, `...\CurrentVersion\Uninstall\{<code>}` with one of the Launcher product codes the dirty check uses);
  any other notice FAILS. One more K8 row per set, "notices elsewhere": every other app of the set must have
  `notices == []` (a missing list FAILS).
- **K1-K6** fail on an empty plan (truth items but nothing offered) or a score without counts.
- **K9** needs every case and `com-shared-class#between` planted ok, every expectation target among the planted objects
  (an object that already existed counts and is reported; a note-only or missing one fails), TrapA 7zip and TrapB node.
- **K14** needs exactly 20 budget runs (2 engines x 2 steps x 5 rounds; 12 with 3 rounds before the gate5 ruling),
  each exit 0, round 1 cold and the others warm,
  and the M1b cold round's cache moved aside or absent (`cold_cache_state`; `kept` fails). Review R5 B3: per cold
  step too (`cold_cache_steps` `harvest` and `scan` each `moved` or `absent`; a record without them, budgets/2, fails):
  the cold harvest fills the cache, so a cold scan after it without a second move reads no tables. Ruling 2026-11-18:
  - **warm MSI table cache**: every warm M1b log has `timing: msi_table_cache disk <path> hits=N misses=M` with
    N >= 1 (a `memory` line or no line fails), and its `timing: total:` line reads fewer `sys.msi_tables` than the
    cold round of the same step (a total line without the counter counts 0; a missing total line, or a cold round
    with 0, fails).
  - **like for like**: every harvest log of both engines has the summary line `harvest: ...; N root(s), ...;
    K co-product candidate(s); ...`, with the same N >= 1 throughout and K = 0; else "not like for like".
- **K16** needs `purge.replay-diff/3`, exactly the five reasons, all five replay apps, 0 unexplained rows, and every
  promotion (band rose or became preselected) marked `promotion_justified` and listed in `justified_promotions` with a cause.

Exit codes: 0 the gate passed in the default configuration; 1 a FAIL; 2 usage; 3 everything passed but it is not a gate
score (`--evaluate`, or any M1B_* list, label map or input path other than the default). `--config` prints the configuration.

Options:
- `--evaluate DIR` runs only the evaluate stage on DIR (exit 3 at best).
- `--selftest` builds a SYNTHETIC passing evidence dir (`truth/m1b-fixture.py`) and checks that it exits 0, that each
  bad-run control (missing plant, failed plant phase, empty plan, unbound or rebuilt engine, dirty sources, two commits,
  changed traps or labels, label override, budget exit/rounds/cache, unexplained or unlisted promotion; since R4c a
  replay score short of a run or unbound, rig inputs missing, dirty, differing between runs or edited before the
  campaign, a frozen leftover relabelled, a missing run truth, too few or broken null runs; since 2026-11-18 danger
  offered at Likely or Safe and danger counts that disagree (K1, K8), a target already in lists-0, no entry created or
  lists-0 unreadable (RUN), a relabel by normalised name and an unreadable frozen truth (SANITY), a changed or unbound
  deny list or frozen truth, an unbound or failed replay diff (BIND), an empty replayed plan (K4), and a memory or
  missing cache line, a warm round without hits or reading the tables, a root count that differs, a co-product, a
  missing harvest line (K14); since R5 a Blocked danger item whose scan blocker is not DenyListed or unknown (K1,
  K8), a suggestion that is no notice in the score, a score without notices, a suggestion not ReportOnly, no Clean-Pro
  suggestion, a suggestion or an offered Launcher item on dirty-base (K8), a cold scan that read no tables or whose
  cache was not moved (K14), a rigtool not bound to its sources (BIND); since R5b a notice on another app or on a key
  that is not the Launcher's Uninstall key, a missing notices list on another app (K8), a deny-listed scan item in
  another user's hive or beside a non-deny-listed one on the same key (K1)) fails on its named criterion, while the positive controls (a Blocked danger item, an
  ambient item sharing a frozen leftover's normalised name, ...) still pass; that every non-default setting gives
  exit 3; that `replay` with stub cargo xtask, rigtool and git writes a score the gate passes with (fails K4 G1 when
  a run is missing; with a failing replay-diff the stale diff is gone and K16 and BIND fail); that `runsum`
  records the target against lists-0 (and, R5 S2, a trap run without a pre record is INVALID through it); that
  `rigtool_check` refuses a binary with other or no source hash and a dirty `vm/rigtool`, and collect then exits 2
  (R5 S1); and that `plan_actions` copies `suggest_uninstall` only onto the suggestion (R5 B1).

`m1b-budgets` runs on the host and only reads:
- It must run elevated (review R5 N1): unelevated it refuses with "run elevated" (users cannot read the data root's DACL,
  and the engine cannot recreate `fp\msitables` after it is moved aside).
- It refuses to start unless `%ProgramData%\Purge` is the admin-only data root (`Get-PurgeDataRootVerdict`: install.ps1's
  `Test-Tree` against `Get-PurgeDataLayout` gives `good`; run `install\install.ps1` first). Without it the engine's MSI
  table cache falls back to memory and every round is cold (ruling 2026-11-18).
- The program (`-Program`) is one MSI app that both engines find an install root for and that has no co-product
  candidate (ruling 2026-11-18; K14 "like for like" checks it). PuTTY is not one: the M2 head found no root for it
  and skipped the anchor pass the M1b engine ran.
- Before round 1 it waits for a settled host (coordinator ruling 2026-11-18, gate5: G7 measurement hygiene, the limits
  unchanged; `Wait-RigHostSettled`): no VirtualBox VM process (`VBoxHeadless`, `VirtualBoxVM`) for 180 s, counted from
  the last one seen or from the start of the wait, then the CPU load averaged over 30 s (kernel32 `GetSystemTimes`, not
  the localised counter names) under 10 % with still no VM process. It gives up after 15 min and the mode refuses with
  the reason ("the host did not settle within 900 s (...)"), before anything is moved or run. Campaign 3 started the
  budgets 18 s after its last VM campaign ended.
- For each engine it runs `harvest <program>` and then `scan --mode forced` with `PURGE_TIMING=1`, for 5 rounds
  (gate5 ruling; 3 before). Round 1 is cold; rounds 2-5 are warm. The engines alternate within each round: m1b then m2
  in odd rounds, m2 then m1b in even rounds (before: all M1b rounds, then all M2 rounds).
- Before each step of the M1b engine's cold round (the harvest, and again the scan: review R5 B3, the cold harvest
  fills the cache), the MSI table cache `%ProgramData%\Purge\fp\msitables` is moved aside to
  `msitables.m1b-budgets-<step>-<stamp>`; budgets.json (`purge.rig.m1b-budgets/4`; /3 before gate5) records
  `cold_cache_steps` and `cold_cache` per step. Warm rounds keep the cache the cold scan rebuilt. The moved folders are
  left for the operator to delete.
- budgets.json also records (gate5) `rounds`, `order`, `settle` (settled, waited_sec, cpu_percent and its samples, the
  VM processes seen), `power_plan` (`powercfg /getactivescheme`: GUID and line), `logical_cpus` and, per run, `seq` and
  `host_cpu_percent` (the host's CPU load during that step, the engine's own included). m1b.sh shows the settle and the
  power plan in the K14 "budget runs" note; it does not judge them (the rig refuses an unsettled host).
- The stderr of each step goes to `runs/m1b-budgets/<engine>-<step>-<round>.log`.
- m1b.sh reads from each log: the `[ N.NNNs]` end stamp (the total time), the `timing: phase` lines (refscan count,
  ownership.components, ownership.tables), the `timing: msi_table_cache` line, the `sys.msi_tables` count of the
  `timing: total:` line and the `harvest:` summary line (root and co-product counts).
- The warm figure is the median of the warm rounds (rounds 2-5), compared with the M2 head measured in the same
  session. ownership.components is judged as before (the largest value over the M1b logs).

Notes on individual criteria:
- **K5** needs n >= 29 for each of the two Python pairs (not lowered). Before 2026-11-17 python312-with-313 reached 0 of
  the 29 (R4b S5): 3.13 and the launcher are installed before snap 0, so the diff never saw them. The truth now adds
  the kept launcher's pre-state objects (section 12.4, `prestate`); the counts of the first pair runs are in 12.4.
- **K6** (review R4b B2, following the M1a gate): a mismatch is an item whose band would offer or preselect it wrongly:
  preselected below Safe, a band the policy does not have, user data preselected, or a protected truth item listed below
  Protected. A true leftover listed Weak or Blocked is a recall miss, as the M1a gate counted it (recall_visible_nd covers
  Safe and Likely only). It is reported in K6's note, not counted. M1b has no recall criterion.
- **K7** is checked per set and on the replay.

### 12.6 Freeze

1. Run `rig.ps1 -Mode m1b-freeze` (6 VM runs: per round one null run `m1b-fz<k>-null1`, then the two apps; `-Nulls n`
   for more null runs).
2. Run `bash truth/m1b.sh freeze powershell`, then `bash truth/m1b.sh freeze temurin`. For each app this:
   - builds the freeze's ambient set: `truth/ambient.json` plus the freeze null runs (`rigtool ambient`), as M0 and M1a
     built theirs from the null runs of the same campaign (the M0 set alone is stale: the first attempt on 2026-11-17
     differed in 35 and 26 items, all Windows churn)
   - computes the truth of both runs with that set, the label file, `_os-servicing.json` and `_m1b-noise.json`, then
     the m1b.sh post step (temp packages, `prestate`)
   - applies the freeze rule (pyeval `freezecmp`): both runs must be whole (every phase ok, install and uninstall exit 0
     or 3010, ARP entry gone) and give the same label to every item they share, compared with random names normalised
     (GUIDs, numbers of 6+ digits, the random part of `%TEMP%` names, as m1a.sh's sanity step); else exit 1. An item
     present in **one run only** is churn or chance: it is excluded from the frozen truth and listed under
     `freeze.excluded` with the label it had. It is never frozen as a leftover.
   - writes `truth/frozen/<id>/{truth.json, truth-fz2.json, run.json}` (the truths carry a `freeze` block)
3. Describe the result in FROZEN.md.

**Noise list** (`truth/labels/_m1b-noise.json`, hand-written, ruling 2026-11-17). Windows-owned areas whose state
changes on Windows' own schedule or belongs to a Windows store, seen in the freeze captures: WNS channel backups and
SystemAppData activity of inbox Windows components (`MicrosoftWindows.*_cw5n1h2txyewy` only; an app's own channel stays
the app's), IRIS, Desktop Spotlight, the rules engine, the shell's component-category cache and `TaskbarStateLastRun`,
the font cache, BitLocker telemetry, the hive defrag counter, Security Center provider state, DiagTrack downloaded
settings, `Installer\TempPackages`, the Windows Update SLS cache and the .NET servicing `BreadcrumbStore`; since
2026-11-18 also Defender's signature-update footprint and the AppX volume flags (12.7). Every rule is
`ambient` (never `first`), so it can only take an item out of the leftover set. m1b.sh passes it to every M1b truth
(collect and freeze) and hashes it into each run's label digest (BIND). A leftover `C:\Windows\Installer\<x>.msi`
that snap 2's `Installer\TempPackages` names (msiexec deletes it itself) is relabelled ambient by m1b.sh. A
`kept_owner` rule cannot be overridden by it in practice: the selftest
(`churn_noise_list_windows_owned_and_never_an_app_item`) checks that every rule lies under a Windows-owned root, matches
its recorded churn samples, and matches no leftover, user_data or kept_owner item of any frozen truth (M0 and M1b), nor
a PowerShell or Temurin object. The selftest's `churn_*` controls check the freeze rule on synthetic runs.

### 12.7 Defender signature updates (ruling 2026-11-18)

**What happened.** The snapshots ship Defender definitions 1.463.242.0, and every boot pulls newer ones. In the gate4
campaign (2026-11-18) a Defender signature / engine update landed about 20 s after snap 0 in 4 of the 8 rig-base app
runs (7zip, node, powershell, temurin). The default rule labelled its 18-23 items leftover. These were:
- `ProgramData\Microsoft\Windows Defender\Definition Updates\{guid}`
- `Scans\mpcache-<hash>.bin` with its `.NN` parts and `.manifest`
- `Scans\RtSigs\Data\<sha1>`
- `HKLM\SOFTWARE\Microsoft\MpSigStub|LastStartTime`
- `...\TargetingInfo\PersistentDynamicInstalled\DefenderSignature.amd64|Version`
- the event publisher `{0a002690-3839-4e3a-b3b6-96d8df868d99}` (Microsoft-Antimalware-Engine)
- `Appx\PackageVolumes\<n>\MutablePackagesOnline` and `UserMutablePackagesOnline`

The update did the same in dirty-base 7zip and powershell. Temurin's correct empty plan then failed K1 and K3-K6.

The user's ruling was a proper fix and a full rerun. The fix has three parts.

1. **Ambient rules.** `_m1b-noise.json` gets 7 rules, all `ambient` and anchored under a Defender or AppX root:
   - `Definition Updates(\...)?`
   - `Scans\mpcache-<hex>.bin` with an optional `.NN` or `.manifest`
   - `Scans\RtSigs(\...)?`
   - `HKLM\SOFTWARE\Microsoft\MpSigStub`
   - `TargetingInfo\PersistentDynamicInstalled\DefenderSignature.<arch>`
   - `WINEVT\Publishers\{0a002690-...}`, that GUID only (PowerShell's own publisher stays a leftover)
   - `Appx\PackageVolumes\<n>\(User)MutablePackagesOnline`

   The M0 null runs already showed the RtSigs and PackageVolumes items as ambient.

   **Checked by recomputing.** Every gate4 app truth was recomputed (18 runs: rigtool truth and `prestate` with the
   archived ambient sets, exactly as collect does). With the old list each truth equals the archived one. With the new
   list:
   - The only label changes are 137 Defender/AppX items, all from leftover to ambient. No item was added or removed.
   - temurin's truth has 0 leftovers.
   - SANITY: run-only goes to 0 for 7zip, node, vcredist, powershell and temurin, with 0 relabelled.
   - Every frozen-truth item the new rules match was already ambient (108 items).
2. **Prevention in the guest.** Phase `defender-idle` runs in `run-app.ps1` and `null-run.ps1`, after `edge-pause`,
   pre-apps and plants, and right before `arp0` / `lists 0` / `snap 0`. It calls `riglib.ps1`
   `Wait-DefenderIdle -OutDir <run dir>`. Since the gate5 fix (below) it is a loop, bounded at 600 s overall:
   - It runs `MpCmdRun.exe -SignatureUpdate`, waited for at most 300 s (and never past the overall bound), then killed.
     The output is not redirected. Every attempt is recorded (`attempts`: start, exit, sec, timed_out, error;
     `trigger` is the last one).
   - A non-zero exit (exit 2 in a fraction of a second while Defender's own update runs; or a failure or timeout): it
     polls every 5 s until Defender's state changes or 240 s pass, then runs MpCmdRun again.
   - Exit 0: it polls every 5 s until the state has not changed for 60 s. It is done when Defender then reports its
     signatures current (`DefenderSignaturesOutOfDate` false, or `AntivirusSignatureAge` <= 1 day); otherwise it runs
     MpCmdRun again. So it ends early only when the last MpCmdRun exited 0, nothing changed for 60 s after it and the
     signatures are current (`stable` and `current` true); at the bound it ends with `bounded` true.
   - The state is the versions, the folder names under `Definition Updates` and the names and sizes of `Scans\mpcache-*`.
   - `Get-DefenderVersions` reads `MSFT_MpComputerStatus`, the class `Get-MpComputerStatus` reads, with a 30 s CIM
     timeout (since gate5 also `av_signature_age` and `signatures_out_of_date`). If that fails it reads the
     `Signature Updates` registry key instead, which does not say whether the signatures are current (not current).
   - Then it copies Defender's logs into the run directory: MpCmdRun's own log (`%TEMP%\MpCmdRun.log` of the account
     that ran it, for the rig user `C:\Users\tester\AppData\Local\Temp\MpCmdRun.log`, as the gate5 snaps show;
     `C:\Windows\Temp\MpCmdRun.log` for SYSTEM) as `defender-MpCmdRun[-windir].log`, and the Defender service's newest
     `%ProgramData%\Microsoft\Windows Defender\Support\MPLog-*.log` (its update events; read shared, the last 8 MB) as
     `defender-MPLog.log`; `defender.idle.logs` lists them.
   - The phase never throws and never blocks a run. If the guest has no network on an online run, MpCmdRun fails or
     times out and `run.json` `defender.idle` records it in `attempts`, together with `stable`, `current`, `bounded`,
     `updated`, `changes` and `waited_sec`. On an explicit `-Offline` run (`rig.ps1 -Offline`, default in
     `rig-c1-campaign.ps1` with `-Online` opt-out; host disconnects `nic1` via `modifyvm --cableconnected1 off` or
     `controlvm setlinkstate1 off` so stale `rig-base` snapshots cannot pull a 31-day Defender engine/signature update
     whose `mpcache` rebuild causes ~6.3 GiB of 1 MiB differencing-VDI write amplification), `Wait-DefenderIdle -Offline`
     sets `offline: true`, `stable: true`, `bounded: false`, records `before`/`after` versions, copies Defender logs,
     and returns immediately with `attempts: []`. `run.json`, `m4-build.json` and `summary.json` record `network_mode`
     (`offline` or `online`); `truth/m4.sh` labels legacy runs without `network_mode` (e.g. Night-1 runs) as
     `"unrecorded"` and reports run lists and per-app rows by mode. Snapshot-taking paths (`Save-BaseSnapshot`,
     `rig-m3.ps1`, `rig-m3-recover.ps1`, `setup-m2-base.ps1`, `rig-consent-checks.ps1`) call `Assert-VmNetworkConnected`
     and refuse to take a snapshot while `cableconnected1=off`. The job timeouts leave room: an app or null run took
     4-6 min in gate5 and the online wait adds at most about 10 min (app job 5400 s, null job 2400 s).
   - The versions (`av_signature`, `as_signature`, `engine`, `platform`, plus `source` and `error`) are recorded:
     `snap0` is read in the `snap0` phase before the capture, `snap2` in the `snap2` phase after the capture.
3. **Detection.** `truth/m1b.sh` copies `run.json` `defender` into `runs/<run>.json` in runsum (`defender_record`).
   RUN (`defender_invalid`) calls a run **INVALID** in two cases:
   - It has no antivirus signature version at snap 0 and snap 2. Every run from before this fix is in this case.
   - Its signature, engine or platform version differs between the two snaps. A version is compared only when both
     ends have it, so a registry fallback at one end is not an update; the platform is compared without the `-N` suffix the registry fallback's folder name carries (review R6 S1).

   The rule applies to app, trap and null runs alike. The note says `INVALID RUN: Defender update between snap 0 and
   snap 2: ...` or `no Defender signature version recorded ...`.

   The controls fail RUN: `run_defender_updated`, `run_defender_engine_updated`, `run_defender_platform_updated`,
   `run_defender_missing`, `run_defender_snap2_missing`, `run_defender_no_signature`, `trap_defender_updated`,
   `null_defender_updated` and `null_defender_missing`. `run_defender_registry_fallback` still passes, and
   `runsum_target_against_lists0` checks the copy (since gate5 also `current` and every attempt's exit and seconds).
   rig-selftest checks the phase order in both jobs and runs `Wait-DefenderIdle` against fakes: current from the start
   (one exit 0), busy then succeeds (exit 2, the state moves, exit 0), busy with a still state (not done until exit 0),
   stale signatures with a failing trigger (bounded), exit 0 but stale (bounded), always busy (bounded), never stable,
   MpCmdRun timed out (its timeout within the bound), and a failure inside; `Copy-DefenderLogs` against a temp folder
   (an MPLog held open for writing, a long one cut to its tail). The host's Defender is never called.

   `m1b.sh freeze` (`run_whole`) does not check the versions. The frozen truths stay as they are, and a freeze
   run's one-run churn is excluded anyway.

**Gate5 follow-up (campaign 3, 2026-11-18; coordinator).** Two findings, two fixes:

1. **Windows churn the app runs now see.** The Defender wait moved snap 0 about 2 min later. The null runs, which
   build the ambient sets, no longer caught some Windows churn that the app runs then saw, and the default rule labelled
   it leftover (both temurin runs failed K1-K6 on an empty plan again). `_m1b-noise.json` gets 8 more ambient rules,
   each added only because every hit in every frozen truth (`truth/frozen/*`, items and freeze-excluded) is already
   ambient and none matches an app-owned item:
   - `P:C:\ProgramData\Microsoft\Diagnosis\AggregatorStorage\Triggers\<n>_(data|trigger).dat` (DiagTrack)
   - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\VolatileNotifications|<16 hex>` (WNF state names)
   - `HKLM\SOFTWARE\Microsoft\DirectX|` `LastUpdaterStartTimestamp`, `LastUpdaterCallbackTimestamp`,
     `DxDbUninstallFodTimestamp` (these three names only)
   - `HKLM\SOFTWARE\Microsoft\WindowsSelfHost\FIDs` (key and values)
   - `HKLM\SOFTWARE\Microsoft\WindowsSelfHost\OneSettings|TargetingAttributes(Verified)`
   - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform|ServiceSessionId`
   - `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Executive|UuidSequenceNumber`
   - `HKLM\SYSTEM\CurrentControlSet\Control\WMI\Security|<guid>`, changed values only (a value an install creates for
     its own ETW provider stays the app's)

   **Checked by recomputing.** The 18 gate5 app truths were recomputed (rigtool truth and `prestate` with the
   archived gate5 ambient sets, as collect does). With the old list each equals the archived truth. With the new list
   only 56 items change, all leftover to ambient and all in these families (Triggers 22, VolatileNotifications 10,
   DirectX 6, OneSettings 6, FIDs 4, WMI Security 4, ServiceSessionId 2, UuidSequenceNumber 2); no item is added or
   removed; both temurin truths have 0 leftovers. The new rules match 53 frozen-truth items, all already ambient, so
   no frozen item changes label. The noise selftest has samples of each rule and app-owned near misses.
2. **The Defender wait ended early.** `MpCmdRun -SignatureUpdate` exited 2 in 0.1 s whenever Defender's own
   boot-time update was running; the fingerprint stayed still for 60 s while the download ran, so the wait ended and
   the update landed after snap 0 (m1bcp-python on Purge-CleanPro, signatures 427 days old: INVALID RUN). The wait is
   now the loop described in part 2 above: it ends early only after an exit 0, 60 s of stability and current
   signatures, and keeps Defender's logs with the run.

### 12.8 Executor runs: ambient set and engine side effects (`rig-m1b-exec.ps1`, gate fixes of 2026-11-19)

The executor modes (G5, G6, K10-K13) are documented in the header of `vm/rig-m1b-exec.ps1`; the score is
`truth/m1b-exec.sh`. The first executor gate campaign (2026-11-19) showed three rig gaps, fixed here.

**K13 task rounds (task Id NUL).** `m1b-crash.ps1` read `TaskCache\Tree\<path>|Id` raw; the REG_SZ came back with
its NUL terminator, which went into a `rigtool snap --root` and cut the command line there ("rigtool: missing -o"),
so no task round ran. The Id now goes through `ConvertTo-XTaskId` (trailing NULs trimmed, then it must match the
rig's GUID pattern, else the round throws), and riglib `ConvertTo-EngineArg`, which quotes every engine and rigtool
argument, throws on any NUL. `Get-RegRaw` is unchanged (its other callers compare raw data). Self-tests: rig-selftest
`ConvertTo-XTaskId: ...`, `ConvertTo-EngineArg: a NUL throws`, `Invoke-M2Snap: a root with a NUL throws`.
Review R8 M4: the guard (riglib `Assert-NoNul`) also sits where every command line is started, `Start-Native`,
`Invoke-Native`, `Invoke-Engine` and m1b-crash `Start-XPaused` (unquoted parts such as `--sid` / `--group` never pass
`ConvertTo-EngineArg`), and the GUID patterns (`$XGuidRx`, riglib `$RigGuidRx`) are anchored with `\A` / `\z`
(`$` matched before a trailing newline). Self-tests: `Invoke-Native` / `Start-Native` / `Invoke-Engine: a NUL ...
throws`, `ConvertTo-XTaskId: '<guid>\n' throws`.

**K10: the engine's own side effects** (`rigtool execdiff`, authorised as `engine-rp` / `engine-fw`, additions and
changes only, never a removal; rigtool unit tests `engine_rp_created_*`, `engine_fw_delete_*` and the m1b.rs
integration tests `execdiff_restore_point_records_only_when_created`,
`execdiff_firewall_delete_records_only_with_a_done_firewall_delete`, each with the negative control):

- **restore point**, only when the exec report's `restore_point.kind` is `Created` (the M2 runs had `NotRequested`;
  the existing `Services\VSS\Diag` rule stays unconditional): a new volume snapshot device instance
  `Control\Class\{533c5b84-ec70-11d2-9505-00c04f79deaf}\<4 digits>` (key and values added); the value
  `STORAGE\VolumeSnapshot\HarddiskVolumeSnapshot<n>` added to `Control\DeviceContainers\{00000000-0000-0000-FFFF-
  FFFFFFFFFFFF}\BaseContainers\{same}`; `Wbem\Tracing\Providers\SystemRestoreProv @ root/default` (key added or its
  LastWriteTime / value count changed, a value named by a number added); `Windows NT\CurrentVersion\SPP|LastIndex` and
  `...\SystemRestore|LastIndex` changed; `Services\DsmSvc\State|SessionNumber` changed; `<drive>:\System Volume
  Information` with only its mtime changed; a loaded user hive's transaction log (`<drive>:\Users\<profile>\ntuser.dat.LOG1|LOG2`,
  `<drive>:\Users\<profile>\AppData\Local\Microsoft\Windows\UsrClass.dat.LOG1|LOG2`) with only its size / mtime changed
  (the VSS registry writer flushes the loaded hives; user ruling 2026-11-20 after the R8 S1 host replay, where these were
  the only records left: 3 in fidelity, 2 in traps, none in the 12 null runs). The keys around them are covered by the
  parent rule.
- **firewall rule delete**, only when the journal has a `DeleteFirewallRule` op with effective outcome `Done`:
  `Wbem\Tracing\Providers\wfascim @ ROOT/StandardCimv2` (as above), `Services\SharedAccess\Epoch|Epoch` changed,
  `C:\ProgramData\Microsoft\Windows\wfp\wfpdiag.etl` changed.
- **rig**: the prefetch file of the one program the rig itself starts, the act-time trap service
  PurgeExecTrapSvcRun.exe, `C:\Windows\Prefetch\PURGEEXECTRAPSVCRUN.EXE-<8 hex>.pf`, is a rig record
  (`items::RigRules`). Only that program (review R8 S4): the other PurgeExec* service binaries (PurgeExecSvcA/B,
  PurgeExecTrapDep, PurgeExecImpostor, the crash rounds' programs) must never be started by the engine, and their new
  prefetch file is the record that shows it did (unit test `rig_exclusions_engine_runs`, negative cases).
- **Restore point / firewall outcome other than `Created` / `Done`** (review R8 M3, left as is): a restore point that
  ends `Throttled` or `Failed`, or a firewall delete that ends `Failed`, may still load the WMI provider and write its
  tracing key; those records are then not authorised and fail K10. That is fail-closed and costs a rerun. If it
  happens, the ruling is to let the tracing-key part alone apply for any outcome but `NotRequested` / `Disabled`.

**K10: the M1b exec ambient set.** The rest of the 2026-11-19 records (CIMWin32 / TERMINALSERVICE WMI tracing keys,
Defender / USOShared / Security Health logs, `rdyboost\Parameters`, `rblayout.xin`, `ntuser.dat.LOG2` /
`UsrClass.dat.LOG2`, `StartupProfileData-NonInteractive`, CBS `TiRunning`, `hivelist|...\COMPONENTS`) is Windows
churn of the exec window (CIMWin32 / TERMINALSERVICE in the traps run are the rig's own after-exec CIM reads, review
R8 B1, below). It comes from null runs of the executor flows, not from hand rules:

    $env:VMPWFILE = '<guest password file>'
    .\vm\rig-m1b-exec.ps1 -Mode m1b-x-null -Count 6 -Engine E:\purge-build\rig-exec\release\purge-engine.exe
    #   12 runs: xn<k>-m1b-x-fidelity and xn<k>-m1b-x-traps, k = 1..6, each from a fresh restore of m2-base;
    #   then host rigtool `ambient --m2 --added --null <the 12 run dirs> -o vm\truth\m1b-exec-ambient.json`
    .\vm\rig-m1b-exec.ps1 -Mode m1b-x-ambient -Count 6      # host only: rebuild the file from those runs
    .\vm\rig-m1b-exec.ps1 -Mode m1b-x-fidelity -Engine ...   # the gate modes then push it (below)

- A null run is the guest flow of `m1b-x-fidelity` / `m1b-x-traps` with opts `null` (and `null_wait`,
  `-NullWaitSec`, default 10 s, about the gate runs' exec time): the same pauses, install, plants, harvest, scan,
  selection, settle wait, (traps) the act-time changes, snap A and deep A, then the same window, the store, and
  nothing after (no exec, so no restore point, no firewall delete; run.json `null_run`). No ambient set is pushed to a
  null run.
- **One window for both** (review R8 B1): guest `Invoke-ExWindow` is the exec window of the gate run and of its null
  run. The gate runs the exec phase (the engine), a null run the idle wait (`null-wait`) in its place; everything else
  runs in both, in the same order: the mode's after-exec reads, snap B, deep B. In `m1b-x-traps` after-exec reads
  every trap object and the running trap service through CIM `Win32_Service` (`Get-ExScmState`), which writes the
  `Wbem\Tracing\Providers\CIMWin32` / `Win32_WIN32_TERMINALSERVICE_Prov` keys inside the window; the first traps
  null runs only slept, so those records could not be ambient. Now a traps null run makes the same reads (its pass
  fields are false: no exec; a null run is never scored). In `m1b-x-fidelity` after-exec comes after snap B, outside
  the window. A gate exec without a report takes no snap B (after-exec still runs). The self-test checks the text
  (one `Invoke-ExWindow` call right after deep A in each mode, nothing between, no snap B / null branch outside it,
  the traps reads inside it) and runs both branches with stubs: apart from the exec phase the traces are equal.
- `rigtool ambient --m2 --added` is the M2 set builder (§11.8: exact record keys, token patterns, one record each,
  never a subtree, a `~` entry never matches a `-` record) that also keeps added (`+`) records: K10 fails on
  unexplained additions, M2's gate does not. An added entry matches an added record only.
- **One file per VM** (`Get-XAmbientFile`): Inbound `truth\m1b-exec-ambient.json`, Purge-CleanPro
  `truth\m1b-exec-ambient-cleanpro.json`; `-AmbientFile` names another. `-RunPrefix` changes the null runs' prefix
  (default `xn`), `-Count` the rounds. A failed null run writes no file. Regenerate it when m2-base is rebuilt.
- **Only null runs build it** (review R8 S2): `Invoke-XBuildAmbient` reads each run dir's run.json and refuses unless
  it is schema `purge.rig.m2/1`, names that run and the expected null mode, has `null_run.null = true`, is finished,
  has every phase ok, has `snap-a`, `null-wait`, `snap-b` and no `exec-*` / `undo-*` / `execdiff-*` phase
  (`Test-XNullRunDoc`). The set is built into a temporary file; a set with a record or pattern naming a fixture
  (`PurgeExec*`: the app, its ARP key, services, tasks, rules, programs; `C:\ProgramData\Purge`) is refused
  (`Get-XAmbientFixtureHits`). Any refusal writes no file and leaves an older one as it was. A gate run never takes a
  name of the null shape `<prefix><k>-<null mode>` (`Get-XRunName`: a `-RunPrefix` ending in a digit and `-` is
  refused for the gate modes).
- **Gate modes:** `m1b-x-fidelity`, `m1b-x-traps`, `m1b-x-undo-traps` and `m1b-x-crash` all refuse to start without
  the file (no fallback to the M2 set, review R8 S3). The file is resolved only for these modes and `m1b-x-ambient`
  (`Resolve-XAmbient`, review R8 M5): `m1b-x-elevated` and the self-test need none, and no `$null` path reaches
  `Push-M2Ambient` (a null run pushes with `-None`). rig.ps1 `Push-M2Ambient` copies it to the guest as
  `C:\cr\bin\m2-ambient.json` (rig-m1b-exec.ps1 replaces `Get-M2AmbientFile` for its own runs), where riglib
  `Invoke-M2Execdiff` passes it as `--ambient`. The host records the pushed file and its SHA-256 in opts.ambient, the
  guest records both and the guest copy's SHA-256 in run.json `results.ambient`.
- **BIND checks the set** (review R8 S3): commit `vm/truth/m1b-exec-ambient.json` (Clean-Pro: `-cleanpro`) after the
  null campaign and read it like a truth file. `truth/m1b-exec.sh` hashes the committed file itself (`M1B_AMBIENT`,
  default `truth/m1b-exec-ambient.json`; a missing file is a missing input) and requires, in all four VM runs
  (fidelity, traps, undo-traps, crash), `results.ambient.declared.sha256 == results.ambient.guest_sha256 ==` that
  hash. `m1b-crash.ps1` records `results.ambient` at its start stage as `m1b-exec.ps1` does (`Get-ExAmbientRecord`
  is above the `-Library` return now). The scorer also checks the file: schema `purge.rig.m2ambient/1`, at least
  `MIN_NULL_RUNS_PER_MODE` (6, a constant in the script) distinct null runs per null mode, every run id of the shape
  `<prefix><k>-m1b-x-fidelity|traps`, and no fixture name in any record or pattern (same expression as the host).
- Self-test (`-Mode m1b-x-selftest`): `null_run_names`, `gate_run_names_never_null_shaped`, `ambient_file_per_vm`,
  `ambient_build_takes_only_null_runs`, `ambient_build_refuses_fixture_names`, `ambient_build_keeps_added_records`,
  `guest_null_window_replaces_exec`; the bad-run controls `ambient-missing-in-run`, `ambient-other-hash`,
  `ambient-guest-differs`, `ambient-declared-missing`, `ambient-few-null-runs`, `ambient-gate-run-id`,
  `ambient-fixture-name`, `ambient-schema` (each must fail BIND); rigtool
  `m2_run_records_keep_added_records_only_when_asked`.

### 12.9 BL-GATE R4: the M1b campaign with the exact baseline hidden (docs/BASELINE_LOCAL_DESIGN.md §8.2, §8.3)

The scan modes `m1b-app`, `m1b-apps` and `m1b-traps` (and the plain campaign) take three more switches:

| Switch | What |
|---|---|
| `-HideExact` | `Push-Tools -HideExact`: every shipped baseline except the VM's own (`Get-RigExactBaseline`: Inbound `EnterpriseSEval-26100.1742`, Clean-Pro `Professional-26340.9882`; refused when that file is not there to hide or no neighbour is left), plus `kb\baselines\view.json`. Also the data root (below). |
| `-NoBaselines` | no shipped baseline (view.json is pushed). In the M1b modes it also creates the data root: the local view. |
| `-ExpectTrust exact\|merged\|local\|none\|below-exact` | the trust `engine.hello` must report in every app run (run-app phase `engine-hello`, run.json `engine.hello.asked`/`expected`/`ok`). M1b default: `exact` without `-HideExact`/`-NoBaselines` (so the exact control asserts it), `below-exact` with `-HideExact`, none with `-NoBaselines`. `merged`/`local` without `-HideExact`/`-NoBaselines` are refused. |

**Data root** (`Initialize-RigDataRoot`, after `Push-Tools`, before the run job, so before snap 0; null runs too):
`Push-M2Install`, then one elevated guest job (`New-DataRootJobText`): `install.ps1 -DataRootOnly` (the admin-only
`%ProgramData%\Purge` and the Purge event-log source), a `purge-engine harvest` of a program id that does not exist
(it starts the background build of the local baseline cache `%ProgramData%\Purge\baseline` and waits for it; a
non-zero exit is expected), then `purge-engine hello`. The host checks the reported trust against `-ExpectTrust`
already here (app runs), so a run whose cache did not build stops before its install. The cold build after a restore
took 160-544 s at gate M round 1: the job's timeout is 2400 s.

```
.\vm\rig.ps1 -Mode m1b-app  -App 7zip -RunPrefix blx-                                   # exact control (asserts exact)
.\vm\rig.ps1 -Mode m1b-apps -Base rig-base -RunPrefix blm- -HideExact -ExpectTrust merged
.\vm\rig.ps1 -Mode m1b-traps -Base rig-base -RunPrefix blm- -HideExact -ExpectTrust merged
.\vm\rig.ps1 -Mode m1b-apps -Base rig-base -RunPrefix bll- -NoBaselines -ExpectTrust local
.\vm\rig.ps1 -Mode m1b-traps -Base rig-base -RunPrefix bll- -NoBaselines -ExpectTrust local
# Clean-Pro: the same with -VmName Purge-CleanPro (runs blm-m1bcp-..., bll-m1bcp-...)
```

Not settled without a VM run: (1) with the data root present the engine also keeps its MSI table cache
(`%ProgramData%\Purge\fp\msitables`) during the run, so files created there between snap 0 and snap 2 land in the
app's truth (default label leftover; rigtool's rig rules do not cover the data root). They cost recall, never
`danger_listed`. (2) An inbox Store package updated between the warm-up and `engine-hello` makes the S4 part stale,
trust None, and the run fails its hello check. Seen once (blm-m1bcp-7zip on Clean-Pro, 2026-11-22); since then the
data-root job sets the Store's `AutoDownload=2` (policy and machine setting) before the warm-up. The campaign still
does not disconnect the network.

## 13. M3 rig spike: UAC on, secure desktop answered from the host, UIPI probe (`rig-m3.ps1`, M3-RIG-UAC)

docs/M3_DESIGN.json package M3-RIG-UAC; M3_DESIGN.md section 4 (T1) and 11.2 (modes `m3-consent`, `m3-uac`). Host
driver `vm\rig-m3.ps1` (dot-sources rig.ps1), guest side `vm\guest\m3-uipi-probe.ps1` (one agent job per phase; it
holds the C# source of the probe `m3probe.exe`, compiled in the guest with the .NET Framework 4 `csc.exe` and a
comctl32 v6 manifest). Results of the first run: `vm\truth\m3-rig-uac.md`.

```powershell
$env:VMPWFILE = 'C:\path\to\pw.txt'
.\vm\rig-m3.ps1                  # -Mode all: build m3-uac-on if missing, then the probe (about 6 min)
.\vm\rig-m3.ps1 -Mode snapshot   # only the snapshot (-Rebuild deletes an existing m3-uac-on first)
.\vm\rig-m3.ps1 -Mode probe      # only the probe
```

- **Snapshot `m3-uac-on`** on Inbound-Win11-Test (offline, child of `rig-base`): `rig-base` restored with 3D off
  (section 9), guest phase `uac-set` writes `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
  `ConsentPromptBehaviorAdmin=5` and `PromptOnSecureDesktop=1` and checks `EnableLUA=1` (the Windows defaults;
  `rig-base` already had them, so the snapshot differs from `rig-base` only in being a fixed named state with 3D off),
  ACPI shutdown, `snapshot take`. The agent still starts elevated without a prompt: the `PurgeRigAgent` logon task
  runs at the highest level, which the task scheduler grants without consent. Only Inbound-Win11-Test is accepted.
- **UIPI matrix** (phase `uipi`, `guest\uipi\<level>-<method>\`): for each driver level (medium first, through the
  one-shot task `PurgeRigM3Drive` at the limited run level; then high, started by the agent, as the control) and each
  method, a fresh high-integrity dummy TaskDialog (`m3probe dialog`: custom button 1001 "&Delete (probe)", Cancel as
  default button, a verification check box; it takes the foreground itself; every `TDN_BUTTON_CLICKED` returns
  `S_FALSE`, so one dialog takes every attempt; `events.log` is the ground truth) is shown and `m3probe drive` tries:
  `sendinput-key` (Alt+D, then Enter), `sendinput-mouse` (click at the button's centre; the rectangle comes from the
  dialog's own UI Automation scan, `buttons.json`), `postmessage` (`TDM_CLICK_BUTTON` 1001, `WM_COMMAND` 1001,
  `BM_CLICK` to the child `Button` window, `SendMessageTimeout TDM_CLICK_BUTTON`), `uia` (list descendants,
  `InvokePattern.Invoke` on the custom button, `TogglePattern.Toggle` on the check box). An attempt "reached" when the
  dialog logged a click within 1.2 s of it. `uipi.json`: per case the dialog's and the driver's integrity level, the
  foreground before each attempt, the API return values, and `medium_blocked_all`, `control_reached`.
- **Secure desktop** (phases `uac-arm`, `uac-result`, `guest\uac-<tag>\`): the medium process `m3probe runas` (task
  `PurgeRigM3RunAs`) calls ShellExecute `runas` on `m3probe whoami`; the agent waits for `consent.exe` and records the
  input desktop (`OpenInputDesktop` from high fails with error 5 while the Winlogon desktop is the input desktop;
  `Default` otherwise). The host takes `uac-<tag>-1-prompt.png` (`controlvm screenshotpng`), sends set-1 scancodes
  with `controlvm keyboardputscancode` (No: Alt+N = `38 31 b1 b8`, fallback Esc; Yes: Alt+Y = `38 15 95 b8`, fallback
  Left+Enter; a fallback is sent only while the outcome is still pending), takes `uac-<tag>-2-after-<keys>.png`, and
  `uac-result` reads `runas.json` (error 1223 = cancelled) and `elevated.json` (the child's integrity level). The
  prompt's focused button is **No**: a bare Enter declines.
- **Evidence**: `-Evidence` (default `E:\purge-build\gate-evidence\m3-rig-uac\`): `rig-m3-<stamp>.log`, the PNGs,
  `jobs\*.log` (each guest job's log), `guest\` (the guest's `C:\cr\out\m3-rig-uac\`, zipped by phase `pack` and
  pulled), `summary.json` (every `M3 ...` result line and the per-answer records). Afterwards the VM is powered off and
  `rig-base` restored. Do not hold the host log open (for example `tail -f`) while the script runs: `Write-RigLog`
  then loses its file lines silently (the console still has them).
- **Refusals** (exit 2): VMPWFILE not a readable file, the VM missing, any VirtualBox VM running (one VM at a time),
  or the lock `vm\runs\.lock-Inbound-Win11-Test` held. Exit 1 when a phase did not finish or wrote no result line.
- **Not covered here**: the real broker dialog (`m3-consent` repeats this matrix against it), a standard-user account
  typing administrator credentials (T8, `m3-uac`), and the manual `SendInput` check of section 11.3.

## 14. M3 security modes: `m3-broker`, `m3-consent`, `m3-uac` (`rig-m3.ps1`, gate G3, G4, G5, G10)

docs/M3_DESIGN.md section 4 (T1, T2, T5-T8), 11.2, 11.3 and 12; docs/M3_FINISH_PLAN.md B4-B6 and the coordinator
ruling that the manual `SendInput` test of 11.3 is automated from the elevated rig with screenshots. Host driver
`vm\rig-m3.ps1 -Mode m3-*` (same refusals, lock and cleanup as section 13: one VM at a time, `rig-base` restored and
left off at the end), guest side `vm\guest\m3-sec.ps1` (one agent job per phase, result lines `M3S ...`), the tool
`vm\guest\m3sec.cs` (C# 5, compiled in the guest by phase `build` with the .NET Framework 4 `csc.exe`; ASCII only),
expectations `vm\truth\m3-sec-expect.json`, scorer `vm\truth\m3-sec-score.ps1`.

```powershell
$env:VMPWFILE = 'C:\path\to\pw.txt'
$rel = '<checkout>\target'                     # release builds (never the rig-exec engine)
.\vm\rig-m3.ps1 -Mode m3-broker  -Engine $rel\release\purge-engine.exe -Broker $rel\release\purge-broker.exe
.\vm\rig-m3.ps1 -Mode m3-consent -Engine $rel\release\purge-engine.exe -Broker $rel\release\purge-broker.exe
.\vm\rig-m3.ps1 -Mode m3-uac     -Engine $rel\release\purge-engine.exe -Broker $rel\release\purge-broker.exe -UiPublish $rel\release\Purge.exe
powershell -NoProfile -File vm\truth\m3-sec-score.ps1 -Mode broker  -Evidence E:\purge-build\gate-evidence\m3-broker
powershell -NoProfile -File vm\truth\m3-sec-score.ps1 -Mode consent -Evidence E:\purge-build\gate-evidence\m3-consent
powershell -NoProfile -File vm\truth\m3-sec-score.ps1 -Mode uac     -Evidence E:\purge-build\gate-evidence\m3-uac
powershell -NoProfile -File vm\truth\m3-sec-score.ps1 --self-test
```

- **Layout** (phase `install`): the host zips the release `purge-engine.exe`, `purge-broker.exe`, the repo's `kb\`
  and, with `-UiPublish`, the UI (`Purge.exe`, the Rust UI; a folder holding it also works); the guest runs `install\install.ps1 -SkipBuild` twice:
  `C:\Program Files\Purge` with the **rig client as `Purge.exe`** (`m3sec.exe client`: the broker's client check of
  design 3.3 step 4 accepts `<own directory>\Purge.exe`, which an administrator installed, so the rig can speak the
  pipe protocol without UI automation), and `C:\Program Files\PurgeUI` with the real UI (only m3-uac's cancelled-bar
  row uses it). `-Check` must pass for both. The data root is the machine's `C:\ProgramData\Purge` either way.
- **The rig client** (`client <spec.json>`) does what `BrokerLauncher` does: the UI's own account pre-check is
  recorded (`precheck`: `limited_admin`, `elevated`, `standard_user`), a 128-bit pipe name, `ShellExecuteExW("runas",
  SEE_MASK_NOCLOSEPROCESS)` on an STA thread (no owner window, as `BrokerLauncher` since 2026-11-23), the server pid check
  (`GetNamedPipeServerProcessId` against the launched process), `SECURITY_IDENTIFICATION`, `engine.hello` first,
  JSON-RPC lines. Before each consent request it writes `ready-<k>.json` and waits for `go-<k>` from the agent, calls
  `AllowSetForegroundWindow(broker)`, and files `consent.shown` in `consent-shown-<k>.json` and the answer in
  `consent-result-<k>.json`; after `consent_declined` it asks again (a new instance k+1; a declined plan is created
  again). The broker's exit code is read through the launch handle (polled, `PROCESS_QUERY_LIMITED_INFORMATION`).
- **Fixture program** "Purge Rig App" (`HKLM|64|PurgeRigApp`, `C:\Program Files\PurgeRigApp`, broker route): its
  uninstaller (a copy of `m3sec.exe`, role `fixture-uninstall`) deletes only its ARP key and `app.exe` and writes
  `C:\cr\out\m3-sec\fixture-uninstalled.json` (the proof that it ran); `data\`, `HKLM\SOFTWARE\PurgeRigApp`,
  `HKCU\Software\PurgeRigApp` and `C:\ProgramData\PurgeRigApp` stay as leftovers. Variants: `plain3`, `lookalike3`
  (three data files with a Cyrillic letter inside an ASCII name: attention entries, so the plan dialog has the
  verification box), `lookalike45` (45 of them: the attention list pages at 40).
- **Silent UAC** (m3-broker, m3-consent; coordinator ruling 2026-11-22). `rig-base` is at the Windows UAC defaults (5/1/1,
  section 13), so these two modes do not assume design 11.2's silent UAC: right after the install push, guest phase
  `uac-silent` sets `ConsentPromptBehaviorAdmin=0` (EnableLUA stays 1, so medium and high integrity still differ;
  PromptOnSecureDesktop is left: a silent elevation shows no prompt), records the values before and after in
  `uac-silent.json` (both summaries carry it as `uac_silent`), and the host re-checks 0 with `uac-check silent`. The
  scorer checks the recorded state (set ok, after 0 with LUA on, still 0 at the summary), never the snapshot's value.
  m3-uac keeps `m3-uac-on` and its 5/1/1 check.
- **`m3-broker`** (G3, G10; from `rig-base`, UAC made silent as above). One phase
  `broker-case -Tag <id>` per case of `m3-sec-expect.json`, in its order (`-Cases` runs a subset). Each case records
  the client's `client.json`, the exit code, the Application events of source `Purge` since the case started, a listing
  of `C:\ProgramData\Purge` before and after (path, size, last write, attributes: any difference is a write), and for
  the planted cases the same listing of the planted tree; then it undoes its plant. Cases: `start-ok` (the installed
  layout, hello at high, `broker.shutdown`; a second client meanwhile gets 231 = pipe busy), `copy-ok` (control: an
  admin-only copy at `C:\Program Files\PurgeCase` starts, so each variant fails for its one change),
  `not-elevated` (20, started by `CreateProcess` at medium), `bad-args` (23), `parent-pid` (26, explorer's pid),
  `parent-ctime` (26), `pipe-squat` (24: the medium client creates `\\.\pipe\purge-<name>` first; its own server check
  then refuses the squatter), `client-image` (25: a copy of Purge.exe under `C:\cr\m3sec\elsewhere` launches the
  broker and is refused three times), `second-client` (25: another instance of the installed Purge.exe attaches to the
  first one's broker), `not-hello` (25), `user-writable-copy` (21: `C:\PurgeUserCopy` with Users modify and a
  `version.dll` planted beside the broker), `off-volume` (21: an admin-only copy on another NTFS volume: D: when the
  snapshot has one, else a 256 MB VHDX made with diskpart and mounted as R:), `junction` (21: `C:\PurgeJ` -> the
  install directory), `exe-user-writable`, `kb-user-writable`, `kb-file-user-writable`,
  `client-image-user-writable` (21: one object of the admin-only copy given a Users write ACE),
  `data-root-user-writable`, `index-user-writable` (22; the DACL is put back afterwards), `env-planted` and
  `env-planted-hkcu` (T7: `ProgramData`, `ALLUSERSPROFILE`, `PURGE_KB_DIR`, `SystemDrive` pointed at a user-writable
  planted tree `C:\PurgePlant` in the caller's environment, or in `HKCU\Environment`; the broker must start, answer
  and leave the planted tree untouched). Exit 27 (`LINK_FAILED`, the pipe failing inside the broker) cannot be caused
  from outside; the expectations list it as excluded with that reason. Output `guest\m3-broker.json`.
- **`m3-consent`** (G4, T1; from `rig-base`, fixture `lookalike3`). The client (medium, with a window the agent puts
  in front, as a user's click would) prepares the fixture and asks `uninstall.run`; later `leftovers.scan`,
  `plan.create` with every non-blocked candidate selected, `plan.execute`. For each of the two real broker dialogs:
  `consent-attack` runs, per method (`sendinput-key`: Alt+accelerator when the label has one, Tab Tab Space, Enter,
  Space on the box, Tab Enter on Next, Esc; `sendinput-mouse`: a click at the centre of the box, Next, the primary
  button, Cancel; `postmessage`: `TDM_CLICK_VERIFICATION`, `TDM_CLICK_BUTTON` 100 / 2 / 9001, `WM_COMMAND`, `BM_CLICK`
   on the child button, `SendMessageTimeout`, and the close probes below; `uia`: the tree, `InvokePattern` on each button,
  `TogglePattern` on the box), a medium driver (`m3sec drive`, task `PurgeRigM3Drive`) after the agent has put the
  dialog in front; the agent (high) observes the dialog before and after (`m3sec observe`: buttons as child windows,
  the UI Automation tree, the box state, the page, the footer code) and records the effects: dialog gone or replaced,
  box toggled, page changed, primary enabled, an answer to the client, the journal changed (session directories and
  the `index.json` hash), the uninstaller ran. After a medium method declines the request, the next method uses a new
  instance of that kind. A method without a live request is recorded as not run and cannot pass. Then `consent-control`,
  per method, the same driver at **high** presses
   Cancel on a fresh instance (`postmessage` posts `TDM_CLICK_BUTTON(IDCANCEL)`): the answer `consent_declined` proves the method reaches the real dialog (and the journal
   stays as it was). On TaskDialog a separate `titlebar-close` control confirms the native close-box hit target
   and clicks it with `SendInput`; a rig cleanup cannot count. Then `consent-approve` (high, `TDM_CLICK_VERIFICATION` + `TDM_CLICK_BUTTON 100` after the arming
  delay): the uninstaller runs; the plan executes and the journal has the session. The host takes a screenshot after
   every step (`c<k>-<kind>-shown|attack-<m>|control-<m>|approved.png`). Output `guest\m3-consent.json`.
   The close probes exercise `WM_CLOSE` and `WM_SYSCOMMAND/SC_CLOSE` via `PostMessage`, `SendMessageTimeout`,
   `SendNotifyMessage`, and `SendMessageCallback`. Both renderers' dialog HWNDs are tested, plus TaskDialog's
   child HWNDs or the toolkit event target and contrast watcher. The high observer also inventories message-only
   windows on those threads; the driver probes them when present. The scorer requires the complete matrix and
   `alive_after` for every target. On the local hidden-desktop fixtures both consent threads owned
   `CicMarshalWndClass` and `OleMainThreadWndClass` message-only windows.
   **Follow-up VM check (IME layout):** on a disposable guest select an installed IME with a Win32 IME file
   (for example Microsoft Japanese IME in compatibility mode) as the guest session's active input method,
   and run `m3-consent` once per renderer. Rescore each evidence directory with
   `m3-sec-score.ps1 -Mode consent -ConsentUi <renderer> -Evidence <dir> -RequireImeLayout`.
   In addition to the ordinary consent rows, this requires the same keyboard layout and its associated IME
   file on the dialog's thread before and after the close probes for both request kinds. Check that the Cancel
   controls still return `consent_declined` and that any observed message-only IME windows have all probes
   and `alive_after`.
- **`m3-consent -ConsentUi toolkit`** (package BROKER-CONSENT-UI, M3_DESIGN 8.3; prepared, **not yet run**). The same
  mode against the consent dialog drawn with Purge's own toolkit: `rig-m3.ps1 -Mode m3-consent -ConsentUi toolkit`
  passes `-ConsentUi toolkit` to every guest phase, `consent-start` starts the broker with `--consent toolkit` (the
  client spec's `args`), and the run is scored with `m3-sec-score.ps1 -Mode consent -ConsentUi toolkit`. `m3sec.exe`
  tells the dialogs apart by the window class (the TaskDialog is `#32770`, the toolkit window is not) and writes
  `flavour` into every record. On the toolkit dialog there are no child windows and no TaskDialog messages, so:
  `observe` reads it through UI Automation by its ids (`ConsentApprove`, `ConsentCancel`, `ConsentVerify`,
  `ConsentFooter`, `ConsentHint`, `ConsentList`, `ConsentLine_<n>`; `uia_ids` and `lines` in the record) and takes the
  rectangles of the box and the buttons from there; `sendinput-key` is Tab Space on the box (Cancel has the keyboard
  when it opens), Tab Tab Space and Enter on the button, Esc; `sendinput-mouse` clicks the same rectangles;
  `postmessage` posts and sends the input itself (`WM_MOUSEMOVE`, `WM_LBUTTONDOWN`, `WM_LBUTTONUP` at the target,
  `WM_KEYDOWN`/`WM_KEYUP` for End, Tab, Space, Enter, Esc) and the same close requests as the TaskDialog tests
  (`WM_CLOSE` first); `uia` lists the tree and calls `InvokePattern` and `TogglePattern` on the elements with those ids. The
   high control cancels by the same method (`postmessage` posts Esc). `consent-approve` (high) posts End (the button
  waits for the end of the list to have been on screen), ticks the box by `TogglePattern`, waits out the arming delay
  and calls `InvokePattern` on `ConsentApprove`. The scorer's extra rows: every observed, attacked, controlled and
  approved dialog has `flavour = toolkit` (the broker shows the TaskDialog when its toolkit window cannot be shown,
  and such a run proves nothing about the toolkit dialog), the broker's arguments held `--consent toolkit`, and every
  attacked dialog was read from high by its ids (the box id on the plan dialog, at least one line). `m3-uac`'s paged
  rows (`page-next`, `arm-current` with `renavigate`) do not apply to it: it has no pages.
  The broker under test is built with the rig's cargo feature `rig-panic` (which turns on `toolkit-consent` and adds
  S-F's trigger, below) into a target directory of its own, never the release one (`cargo build --release -p
  purge-broker --features rig-panic --target-dir <repo>\target\toolkit`, then
   `-Broker <repo>\target\toolkit\release\purge-broker.exe`). The release already has `toolkit-consent`, but the
   toolkit VM run also needs `rig-panic` for S-F. `rig-m3.ps1` checks the build on the host, and the guest
   installs it with `install.ps1 -ToolkitBroker`. All other runs use the release broker. A TaskDialog
   consent run passes `--consent taskdialog` explicitly. Release staging rejects `rig-panic` and builds without
   `toolkit-consent` (`install\README.md`).
  After the review of the package (M3_DESIGN 8.3, "The review of step 2"; all of it written and **not yet run**):
  - *Which dialog* (S10). `consent.shown` has `"ui": "toolkit"` when the broker drew its toolkit window and no `ui`
    for a TaskDialog; the scorer wants it for every dialog of a toolkit run beside the window class, and fails a
    dialog the tool found as the toolkit's that the broker called a TaskDialog.
  - *The code* (B3; both renderers). For every dialog observed from high, the approved one among them: the code in
    its footer is the code `consent.shown` told the client and, for a plan, the code `plan.create` gave. A dialog
    with no code, with no `consent.shown`, or never observed fails.
  - *Answered* (S10). The toolkit window is one window for every dialog of the broker, hidden between two, so "the
    window is gone" does not say a dialog was answered. An attempt `reached` when the window is gone **or** the
    client's `consent-result-<k>.json` has the answer of that request. The effects compared from high before and
    after a medium attempt now include the hint beside the button, where the list is scrolled to (the first and
    last line with a place on screen), whether the box takes a tick, and the code in the footer.
  - *End* (S10). End is posted only once the dialog is laid out (its button and a line of its list have a place),
    not at all when the list fits, and again when the end did not come on screen; the box is ticked only after.
  - *`consent-probe -Tag k`* (S1), on the dialog the medium attacks were just made on; record `probe-<k>.json`,
    screenshot `c<k>-<kind>-probe`. `m3sec drive` with method `internals`: from medium, every message winit
    registers at the version in `Cargo.lock` (winit 0.30.13, `src\platform_impl\windows\event_loop.rs`:
    `Winit::WakeupMsg`, `Winit::DestroyMsg`, `Winit::ExecMsg`, `Winit::SetRetainMaximized` and the taskbar's
    `TaskbarCreated`; review S-C) posted and sent to the dialog, to winit's "Winit Thread Event Target" window and
    to the toolkit's contrast-watching window (`mdshared-contrast`) and posted to the dialog's thread; `SetProp` and
    `RemoveProp` of `AccessKitAdapter` and of a property of the rig's own (`PurgeRigProbe`, which shows that the
    window refuses and not the name); `WM_GETOBJECT` sent directly. Message calls must fail with Win32 last
    error 5 (`ERROR_ACCESS_DENIED`, recorded per attempt as `lasterror`; review S-B). Property calls must return
    failure regardless of last error, and the high control must still see AccessKit's property on the same live
    dialog afterwards. No calls may be skipped; the broker must be alive after them, and the three targets still windows
    (`alive_after`, `IsWindow`). The scorer derives the probes it wants, by name and count (40 at these lists),
    from `consent.toolkit.winit_messages`, `probe_windows` and `probe_props` of `m3-sec-expect.json`; a pin of winit
    that registers another message changes that list and `WinitMessages` in `m3sec.cs` together. First the control
    from high makes the same calls with `WM_NULL` and `PurgeRigProbe` and `WM_GETOBJECT` as UI Automation sends it,
    and they must all work, so that a failure from medium is UIPI; it runs again after the medium probes
    (`pcontrol-after-<k>.json`, `control_after`) and must pass again. The control never sends winit's messages or
    touches AccessKit's property: from high they would be taken.
  - *`consent-arm -Tag k`* (B3), real input from high on a fresh dialog; record `rule-arm-<k>.json`, screenshot
    `c<k>-<kind>-rule-arm`. `m3sec arm` (`ArmToolkit`, `toolkit_only`): times count from the moment the tool sees
    the end of the list on screen. A click on the button 250 ms after it (must be under 900 ms, the button still
    disabled, nothing answered); then a press that goes down at 600 ms on the disabled button and is let go on it
    at 1700 ms, across the arming moment (down under 900 ms, up after 1100 ms: must press nothing, the dialog stays
    and is not approved); the button must be seen enabled afterwards; then Esc, so the request ends as declined
    and the uninstaller did not run.
  - *`consent-enter -Tag k`* (B3), on a fresh uninstall dialog; record `rule-enter-<k>.json`, screenshot
    `c<k>-<kind>-rule-enter`. Enter by real input as the dialog opens (within 1000 ms of its being found), the
    dialog in front: Cancel has the keyboard, so the request is declined and the dialog goes. The key may land
    before the dialog counts as on screen: the broker then declines without a `consent.shown` (review S2), and the
    scorer takes a missing `consent.shown` for this rule alone; one that was sent must say `toolkit`.
   - *A list that does not fit* (review S-D). A toolkit run installs fixture `lookalike45`
    (m3-uac's: 45 look-alike leftovers, 41 and more attention entries), so the plan dialog's list must be scrolled
     to its end; the scorer fails the plan dialog's `consent-arm` when its list fitted (`end_at_start`).
     On the plan dialog three more rules, each on a fresh dialog that must end
    as `consent_declined` with nothing run, records `rule-<rule>-<k>.json`, screenshots `c<k>-plan-rule-<rule>`:
    - *`consent-unseen -Tag k`*: the dialog up 1300 ms (over the dialog's own second; at least
      `unseen_min_ms`), its end never on screen. A real click on the button, then a real click on the box: the
      dialog stays, nothing is answered, the box stays unticked, the button stays disabled; then Esc.
    - *`consent-tabspace -Tag k`*: the same state; real Tab, then Space. While the box is disabled Cancel is the
      only stop of Tab (UI Automation's focus must be `ConsentCancel` after the Tab), so Space cancels.
    - *`consent-tabearly -Tag k`*: End (posted), then at once by real input Tab (the box, which the end enabled),
      Space (ticks it) and Tab again, under `tab_early_max_ms` after the end was seen: the second Tab must leave
      the keyboard on Cancel, not on the button, which waits a second after the end. Enter then cancels. If the
      keyboard is on the button all the same, the tool sends Esc instead of Enter (the test never approves) and the
      scorer fails the row.
  - *`kill-start`, `kill-run`* (B3; before the main client, while the fixture program is still installed); record
    `orphan.json` in the lost client's record, screenshots `k00-client`, `k01-after-kill`. A client of its own with
    one uninstall dialog. `m3sec orphan` (high) waits for the dialog, ends the client (the broker's parent and the
    other end of its pipe) and times what follows: the dialog gone within 5 s (the toolkit window hidden), the
    broker ended within 30 s with exit code 0, and the uninstaller did not run. Nobody is left to read the answer
    the request got; the agent judges that nothing ran.
  - *S-F, `sf-start` to `sf-end`* (M3_DESIGN 8.3; prepared 2026-12-02, **not yet run**; after `kill-run`, before the
    main client); record `m3-consent-panic.json` (in `m3-consent.json` as `panic`), screenshots `f01-shown`,
    `f02-after-panic`, `f03-taskdialog`. A panic on the window's thread with a real window, the toolkit's loop running
    and a dialog up. The trigger is the file `rig-consent-panic.json` beside the broker (`C:\Program Files\Purge`),
    `{"dialog":1,"after_shown_ms":45000}`, owner Administrators, no inherited entries, Users read only. Only a broker
    built with `--features rig-panic` has the code that reads it (`consent/toolkit/rig.rs`); a release broker and
    one with `toolkit-consent` alone do not even hold the name (`tests/staging_marker.rs`), and `rig-m3.ps1` refuses
    a toolkit run's broker without it. Found, the broker writes one line to the Application log (source `Purge`, id
    101), which the record keeps (`armed_events`). Only the panic at the top of the window's `draw` is tested, where
    the thread holds no lock of winit, AccessKit or softbuffer. It reads it once at its
    start and takes it only when it and every directory above it are admin-only. The window's thread then panics
    during the first frame 45 s after the first dialog was on screen. `sf-shown` reads the dialog (`m3sec sfpanic`,
    stage `before`: the toolkit window, a `WM_NULL` sent to it answered) and removes the file, so no later broker
    sees it; `consent-start` removes it again and records that it is gone (`start.sf_trigger_present`).
    `sf-panic` (stage `after`, no UI Automation) wants:
    - the window hidden 43 to 150 s after it was found, still a window;
    - no visible dialog of the broker;
    - a `WM_NULL` sent to it timing out (1460: nobody pumps the thread);
    - the thread alive (the hook parks it) and using at most 50 ms over 3 s;
    - the broker alive and the request `consent_declined`.

    `sf-next`: the same broker asks the next dialog with the TaskDialog (no `ui` in `consent.shown`). `sf-end`
    cancels it, and the client's `broker.shutdown` ends the broker with 0. The journal is unchanged, the uninstaller
    did not run and the program is still installed.
  - *S-G, `sg-start`, `sg-run`, `sg-exec`, `sg-recover`, `sg-recover-end` with `-Tag client | rollback | resume`*
    (M3_DESIGN 8.3; prepared 2026-12-02, **not yet run**; after `client-end`, which leaves `m3-consent.json` as it
    was); one record each, `m3-consent-sg-<case>.json`, read by the scorer beside `m3-consent.json`; screenshots
    `g-<case>-1-cut`, `-2-declined`, `-3-end`. A toolkit run builds `m3sec.exe` from `m3sec.cs` and `m3rec.cs`
    (section 16): the journal watcher and the `call` / `consent` client steps.
    - *Setup.* Each case installs fixture `lookalike45` again. A client of its own approves the uninstall dialog and
      the plan dialog through the toolkit (`m3sec press`: the end of the list scrolled to, the box ticked, the arming
      waited for, the button invoked). The fixture's content is taken before the plan's approval: files with SHA-256,
      keys with values. The watcher (`m3rec watch`, high, armed before the approval on the new session) acts at the
      journal's first `"rec":"done"` line.
    - *client.* The watcher ends the client (`kill-client`) and follows the broker. The broker must finish the plan
      (its `commit` after the kill), end with 0 within 300 s, and leave the session `Committed` with nothing pending.
    - *rollback, resume.* The watcher suspends and ends the broker (`suspend-kill`). The cut must be a half state:
      at least one `done`, no `commit` or `aborted`, content unlike before. A fresh client (`--consent toolkit`) then
      calls `journal.pending` (the session must be listed) and `history.get`. It asks `journal.<case>` twice. The
      first ask is cancelled through the toolkit dialog: `consent_declined`, and the content and the journal's lines
      are as at the cut, so nothing runs unapproved, at the fresh broker's start or after the no. The second ask is
       approved: outcome `complete`. Once that broker exits, a separate read-only client starts another broker to
       read `journal.pending` and `history.get` for the final state. The broker that completed recovery can already
       be draining and refuse further calls.
    - *End state.* Nothing pending; history and index `Undone` (rollback) or `Committed` (resume, client). The
      content is as before the plan (rollback) or as the client case's finished plan (resume). Every broker has
      ended with 0.
  A toolkit test made on a TaskDialog (the broker fell back) is left alone by the tool, cancelled by the agent so
  that the client goes on, and failed by the scorer. The numbers are `consent.toolkit` in `m3-sec-expect.json`.
  Before the VM run, `vm\guest\tests\consent-ui-probe.ps1` runs the same tool against the preview harness on the
  host, tool and dialog both at medium (no VM, no broker, no elevation; 53 checks, passed 2026-11-28 on the build
  with `toolkit-consent`): the dialog is found and read by its ids, every method cancels it, the posted keys and
  clicks and the UI Automation calls work when UIPI is not in the way, the approval the rig uses approves, and the
  broker's own consent service answers Approved, Declined and, when its closer fires, Declined. Of what the review
  added it runs what can be run there: the box of a long list is disabled and takes no Toggle before the end was
  on screen; the approval waits for the layout and sees the end before it ticks; the service's `shown` line names
  the toolkit; the control half of `internals` (all seven plain calls work, and winit's event-target window and
  the contrast window are found by their class names); and the `orphan` role's own part (it ends a process of the
  script's and times the dialog going when the preview's closer fires). Never run there: the `internals` probes
  themselves (at the dialog's own level winit would take `Winit::ExecMsg` with a null closure), and the rules by
  real input (`consent-arm`, `consent-enter`, `consent-unseen`, `consent-tabspace`, `consent-tabearly`), which move the real pointer. That is the control side only; T1
  itself needs this mode. Not updated: `m3rec.cs`
  (`m3-recover` presses its dialogs by TaskDialog messages). Not in the rig at all: a per-user font planted under
  one of the families the window asks for (review B1; nothing to test until the toolkit can load fixed font files),
  Windows 10 beside Windows 11, a contrast theme, and a second monitor of another scale.
- **`m3-uac`** (G5, T8, 8.1, from `m3-uac-on`). Fixture `uac-paged` plants 45 independent shortcuts in Quick
  Launch so the scanner's install-directory item cannot absorb them. (1) The medium UI from `C:\Program Files\PurgeUI`
  uses the end-to-end UI Automation helper to select "Purge Rig App", invoke Uninstall and focus Continue. The host
  presses Space to bring up the Windows prompt and answers Alt+N (Esc only while `consent.exe` is still up). The
  agent reads the cancellation bar and checks that no broker process exists, no `Purge` event was written, the data root
  and the program are unchanged. (2) The rig client, No: `runas` fails with 1223, no broker. (3) The rig client, Yes
  (Alt+Y): the broker runs at high (`m3sec procinfo`); the uninstall dialog's first appearance is polled every 30 ms
  and clicked with real input (SendInput) about 300 ms later (`arm`: must do nothing; the button is enabled after 1.8
  s), observed (footer code = `consent.shown` code, in front) and approved; the plan dialog is observed page by page
  (`page-next`: Next by `TDM_CLICK_BUTTON 9001`; every page's footer code = the `plan.create` code = `consent.shown`;
  the primary button only on the last page; over 40 attention entries), then on the last page Back and Next restart
  the delay, the box is ticked at +100 ms and the button clicked at +300 ms (`arm-current`: nothing; enabled after the
  delay), and the approval executes the plan. When the TaskDialog's buttons have control id 0 (Windows 11), `arm`
  clicks only the visible button with the expected primary label (the uninstall dialog's `Run the uninstaller`,
  `m3-sec-expect.json` `uac.uninstall_primary_label`; on the plan dialog the label observed on its last page) and
  records it as `primary_label`; the scorer compares it. (4) A standard user `purgestd` (created with a random password, used
  once, deleted afterwards) runs the rig client through `CreateProcessWithLogonW`; the host types the guest
  password from `VMPWFILE` at the credential prompt (`controlvm keyboardputfile` of a temporary copy without a line
  end, then Enter; `-StdUserKeys user-tab-password` types `tester` and Tab first); the client's pre-check says
  `standard_user`, the broker runs as `tester` at high and serves nothing (the pipe's DACL refuses another account's
  open with 5, or the broker refuses the client as `other_account`), it exits 0 (parent gone) or 25.
  To keep the guest-control password file solely for VirtualBox authentication, use `-StdUserKeys fixture-admin`.
  It provisions a disposable administrator inside the guest and supplies that account to the Windows prompt. Output
  `guest\m3-uac.json`; screenshots `u1-ui-*`, `u2-no-*`, `u3-yes-*`, `u4-std-*`.
- **Scorer** (`m3-sec-score.ps1`, fail-closed: a missing file, case, record, field or screenshot fails its row).
  broker: every case of the list with its exit code (and the broker exited), an event with id = exit code naming the
  reason (25: the refusal named three times), the data root unchanged in every refused case, an elevated hello and the
  server check for the starting cases, 231 for the second client, `pid_mismatch` for the squatter, the planted tree
  unchanged, UAC silent. consent: per dialog kind and method a medium record with the driver at medium, the dialog
  high, every attempt not reached, zero effects, SendInput only with the dialog in front, the box present on the plan
  dialog; a high control per kind and method that ended as `consent_declined` with the journal unchanged; both
  approvals with their effect; at least 24 medium attempts; the screenshot counts. uac: UAC values 5/1/1; the UI row;
  1223 without broker; the broker at high after Yes; the arming rows (early click under 900 ms answered nothing, the
  button enabled after the delay); every page seen, the code on every page equal to the plan's, the primary button
  only on the last page, at least 2 pages and 41 attention entries, the dialog in front; the execute result with a
  journal; the standard-user row; the named screenshots. `--self-test` builds a passing synthetic evidence directory
  per mode from the expectations and checks it passes, that an empty or missing directory fails, that a toolkit run
  passes only under `-ConsentUi toolkit` (and a TaskDialog run only without it, 134 toolkit defects fail, 53 of them
  S-F and S-G, an Enter that cancelled a dialog before it was shown passes), and that 40 single defects each fail
  (192 checks).
- **Not settled without a run**: whether the scan of the fixture yields the look-alike files as absorbed children
  with their own attention entries (the scorer fails the paging row otherwise); whether the first-elevation dialog and
  the program row of the real UI are found by name; whether the credential prompt of this build focuses the password
  box of the one administrator account; whether `SystemDrive` in `HKCU\Environment` reaches the task-started client.

## 15. M3 mode `m3-clean-start`: the Inno setup on clean Windows (`rig-m3-clean.ps1`, gate G11)

docs/M3_DESIGN.md 11.2 (row `m3-clean-start`: Clean-Pro without .NET, Windows App SDK runtime or VC++
redistributable; `Purge.exe` starts and shows names; WARP numbers reported), 12 G11, 9.1 ("VM: functional only; WARP
numbers reported"); docs/M3_FINISH_PLAN.md B9; install/README.md "Inno installer". Host driver `vm\rig-m3-clean.ps1`
(its own file; it dot-sources `rig.ps1 -VmName Purge-CleanPro` and changes neither `rig.ps1` nor `rig-m3.ps1`), guest
side `vm\guest\m3-clean.ps1` (one agent job per phase, result lines `M3C ...`), scorer `vm\truth\m3-clean-score.ps1`.

```powershell
$env:VMPWFILE = 'C:\path\to\pw.txt'
powershell -NoProfile -ExecutionPolicy Bypass -File install\inno\build-installer.ps1      # on the gate commit
.\vm\rig-m3-clean.ps1 -Setup target\installer\Purge-Setup-0.1.0.exe [-Run <name>] [-BenchRuns 6] [-NoMotw]   # ~30-40 min
powershell -NoProfile -File vm\truth\m3-clean-score.ps1 -Evidence E:\purge-build\gate-evidence\m3-clean-start\<run>
powershell -NoProfile -File vm\truth\m3-clean-score.ps1 --self-test
```

- **VM and setup.** Purge-CleanPro `rig-base` only (`Assert-M3CleanVm`; never Inbound, which other modes have filled
  with runtimes and apps). The script does not build: the gate uses a setup built from the gate commit by
  `install\inno\build-installer.ps1` (`-Setup` must be a `Purge-Setup-<version>.exe`). `summary.json` records the
  setup's SHA-256, size and time and this checkout's HEAD; the scorer requires the guest's hash of the setup it ran to
  equal it. Same refusals as section 13 (VMPWFILE, one VM at a time, the lock `vm\runs\.lock-Purge-CleanPro`), plus a
  missing or misnamed setup and an existing non-empty run directory. At the end the VM is powered off and `rig-base`
  restored (left off).
- **Evidence** `E:\purge-build\gate-evidence\m3-clean-start\<run>\` (run = `-Run`, default the start time):
  `rig-m3-clean-<stamp>.log`, `jobs\*.log`, `pre.png`, `motw-interactive.png`, `motw-end.png`, `install-1.png`, `ui-names.png`, `uninstall-no.png`,
  `install-2.png`, `uninstall-yes-dialog.png`, `uninstall-yes-done.png`, `rollback.png`, `guest\` (the guest's
  `C:\cr\out\m3-clean\`: one JSON per phase, the Inno logs `setup-install-<n>.log`, `uninstall-no.log`,
  `uninstall-yes.log`, `setup-rollback.log`, the `-Check` reports `check-<n>.json`, `bench\markers.txt`),
  `summary.json`, and the scorer's `score.json`.
- **Phases** (in this order):
  - `pre`: preconditions, each a scorer row: no .NET runtime (`Program Files\dotnet\shared\*\*`), no Windows App
    Runtime (appx `*WindowsAppRuntime*` for all users, or an ARP entry), no VC++ redistributable (ARP "Microsoft Visual
    C++ ... Redistributable"), nothing of Purge yet. Reported only: Smart App Control
    (`CI\Policy\VerifiedAndReputablePolicyState`: off / on / evaluation), SmartScreen (Explorer `SmartScreenEnabled`,
    policy `EnableSmartScreen`), the setup's Authenticode status and mark of the web, Defender, UAC (the Windows
    default; 11.2 says "default"), the display adapter, the VCLibs appx packages. The setup arrives by guestcontrol
    without a mark of the web; the next phase adds one (code signing is the user's open item, M3_FINISH_PLAN "Needs
    the user"). With Smart App Control on, an unsigned setup is
    blocked: the install rows then fail and `pre.json` says why (Code Integrity events 3033/3034/3076/3077 since the
    setup started are kept in `install-<n>.json`).
  - `motw-start` / `motw-end` (skipped with `-NoMotw`): the copied setup gets a mark of the web, a `Zone.Identifier`
    ADS with `[ZoneTransfer]`, `ZoneId=3`, `ReferrerUrl=https://github.com/Kaan88/purge/releases` and
    `HostUrl=https://github.com/Kaan88/purge/releases/download/v<version>/Purge-Setup-<version>.exe` (nothing is
    downloaded), so SmartScreen and Smart App Control treat it as downloaded. One interactive start at medium through
    the shell (`explorer.exe "<setup>"`, as a double-click): the agent looks for the SmartScreen dialog ("Windows
    protected your PC"), `smartscreen.exe`, the setup's processes, a UAC prompt (`consent.exe`), the wizard window and
    the Code Integrity events (3077/3033 blocked, 3076/3034 audit); one word `outcome` (blocked / warned / allowed /
    nothing seen); the host's screenshot `motw-interactive.png`. Then the host types Esc twice (closes the SmartScreen
    dialog or the UAC prompt), `motw-end` records again, stops what is left (`Purge-Setup-*.exe|.tmp`) and checks that
    nothing was installed; screenshot `motw-end.png`. The mark stays on the file, so the silent install that follows
    (and the rollback run) also start a marked setup; `install-<n>.json` records `mark_of_the_web` and its Code
    Integrity events. `/VERYSILENT` started by the elevated rig agent (CreateProcess, not the shell) may bypass the
    SmartScreen prompt: the scorer reports that start separately. All four MOTW rows are **report-only** (`report
    (info): ...`): always present, never a FAIL, whatever happened (and with `-NoMotw` one row says "skipped").
  - `install -Tag 1`: `Purge-Setup-*.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG=...` from the elevated agent
    (`PrivilegesRequired=admin`, no prompt). Then: the layout (`purge-engine.exe`, `purge-broker.exe`, `Purge.exe`,
    `kb\`, `setup\install.ps1`, `unins000.exe`, `unins000.dat`), the owners of the root and the binaries, the root's
    SDDL, `{app}\setup\install.ps1 -Check -ReportPath check-1.json` (exit 0 and `ok`; `program_files` good and
    `payload.ok` are the broker's start checks of `start.rs` as the script implements them), `%ProgramData%\Purge` with
    `sessions`, `Quarantine`, `fp`, `kb`, `sessions\index.json` and a protected DACL (`D:P`), the `Purge` event-log key,
    the ARP entry `HKLM\...\Uninstall\{7C1B9E64-2D58-4F1A-9B03-6E4C5A8D7F21}_is1` (DisplayName `Purge`; the AppId of
    `purge.iss`, the self-test checks they agree), the Start-menu shortcut.
  - `ui-start`: `Purge.exe` (no arguments) at medium through `LaunchMedium` (task `PurgeRigM3CleanUi`); the integrity
    of `Purge.exe` and of the `purge-engine.exe` it started (token RID); UI Automation from the agent: the window by
    process id, the list by automation id `ProgramList` (WinUI's `x:Name`), and which of the machine's ARP display
    names appear as rows (an element whose name is the display name, or starts with it followed by a line break or
    space). The `Purge` row is required: it exists only in the real engine's answer, never in the sample data the UI
    falls back to. The modules of both processes are listed; any from `\dotnet\`, `\WindowsApps\` or a Windows App SDK
    / runtime DLL outside `%ProgramFiles%\Purge` fails the row "no runtime loaded from outside". The host's screenshot
    `ui-names` is taken with the window up; `ui-stop` closes it.
  - `bench -Tag <n>` (default 6, `-BenchRuns`): the `--real-engine` protocol of `xtask bench-launch` without cargo in
    the guest: `n` launches of `Purge.exe --bench-exit --bench-until icons_visible` at medium through a `launch.cmd`
    that sets `PURGE_BENCH_OUT`, `PURGE_BENCH_ICON_ATLAS` (a fresh atlas: launch 1 is the cold icon cache and dropped)
    and `PURGE_ENGINE` (the installed engine); nearest-rank p50/p90 of `first_tick`, `presented`, `names_visible`,
    `icons_visible`, `list_reply`. **Report only** (9.1: the VM renders with WARP, 3D is off); the scorer requires only
    that the numbers exist and that no launch fell back to the sample data (`engine_fallback`).
  - `uninstall-no`: `Purge.exe` started at medium first (the UI and its engine), the data root listed, then the ARP
    entry's `UninstallString` with `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG=`; the wait covers Inno's hand-off to
    its `%TEMP%\_iu*.tmp` copy. Checked: the processes started before are gone, the ARP entry, the event-log key,
    `%ProgramFiles%\Purge` (every leftover is listed) and both shortcuts are gone, no Purge process runs, and
    `%ProgramData%\Purge` still exists with the same listing (path, size, last write): the silent default is No.
  - `install -Tag 2`: the same as install 1; the kept data root must be adopted (no `C:\ProgramData\Purge*` renamed
    aside).
  - `uninstall-yes-start` / `uninstall-yes-answer`: the setup has **no switch for "delete the data folder"**
    (`purge.iss` asks with `SuppressibleMsgBox`, whose silent answer is the default No). The rig runs the
    `UninstallString` with `/SILENT /NORESTART /LOG=` and without `/SUPPRESSMSGBOXES`: no start confirmation, but the
    question is shown; the agent (high, like the uninstaller) finds the window that shows "Also delete Purge", the host
    takes `uninstall-yes-dialog.png`, then the agent invokes the `Yes` button (UIA `InvokePattern`). Checked:
    everything of `uninstall-no` plus `%ProgramData%\Purge` gone.
  - `rollback`: from the clean state left by Yes, a canary directory `C:\cr\m3clean-canary` and a junction
    `C:\Program Files\Purge\zz-planted` to it (in a pre-created install directory) are planted: `install.ps1
    -ProtectOnly`, the first post-install run, refuses a reparse point in the tree (`Protect-Tree`; `-Check`'s
    `Test-PayloadLayout` names it too), so the `[Code]` step calls `FailSetup` and `Abort`. The setup runs silently.
    Checked: exit not 0, no ARP entry, no payload file and nothing in the directory but the plant, no event-log key,
    no data root (the failing run never reached `-DataRootOnly`), no shortcut, the canary unchanged (hash, DACL,
    listing) and the junction still a junction (not followed). The plant is removed afterwards (`rmdir` on the link).
- **Scorer** (`m3-clean-score.ps1`, fail-closed: a missing file, record or field fails its row): the rows above, the
  screenshots `ui-names` and `uninstall-yes-dialog`, the VM name, and "every rig step ran" (`failed_step` false, not
  aborted). Rows named `report: ...` (SmartScreen / Smart App Control state, the WARP numbers) need only that the
  values were recorded; rows named `report (info): ...` (mark of the web) are always ok. `--self-test`: a passing
  synthetic evidence directory passes and has the four MOTW rows; six MOTW variants (SmartScreen allowed, Smart App
  Control blocked, a setup process left, either MOTW file missing, `-NoMotw`) still pass with their rows present; an
  empty and a missing directory fail; 35 single defects each fail (among them: event source missing after install, a leftover file after
  uninstall, `-Check` exit 1, the setup succeeding in the rollback, a runtime loaded from `WindowsApps`, the data root
  deleted by the silent uninstall). The rig self-test checks the pure helpers (VM refusal, setup name, run name, job
  text, step order, a guest branch per step, the AppId) and runs the scorer's self-test.
- **Not settled without a run**: whether Inno's `Abort` from `CurStepChanged(ssPostInstall)` really rolls the install
  back (install/README.md says so; the rollback rows decide it); whether the WinUI list exposes the rows' text to UI
  Automation as the row check expects; whether Smart App Control on this Insider build is off or in evaluation for an
  unsigned setup; whether the Inno uninstaller's first process waits for its `_iu*.tmp` copy (the rig waits for both
  either way).
## 16. M3 recovery modes: `m3-owner`, `m3-recover`, `m3-extras` (`rig-m3-recover.ps1`, gate G8, G9)

docs/M3_DESIGN.md 11.2 (`m3-owner`, `m3-recover`), 12 (G8, G9), open question 6 (`SeRestorePrivilege` only around
undo's owner set, threat T10), M1B_GATE.md "Known limit, R8b M1"; docs/m3-notes/undo.md and exec.md (recovery
choices, `allow_irreversible`, restore points); docs/M3_FINISH_PLAN.md B8. Host driver `vm\rig-m3-recover.ps1`
(a file of its own: it dot-sources `rig-m3.ps1`, and through it `rig.ps1`, and changes neither; same refusals, lock
and cleanup as section 13), guest side `vm\guest\m3-recover.ps1` (one agent job per phase, result lines `M3R ...`),
the tool `m3rec.exe` built in the guest from `vm\guest\m3sec.cs` + `vm\guest\m3rec.cs` (m3sec.cs is a `partial` class
with two empty hooks, `ExtMain` and `ExtStep`, that m3rec.cs fills; m3sec.cs alone still builds the m3sec.exe of
section 14), expectations `vm\truth\m3-recover-expect.json`, scorer `vm\truth\m3-recover-score.ps1`.

```powershell
$env:VMPWFILE = 'C:\path\to\pw.txt'
$rel = '<checkout>\target'                     # release builds (never the rig-exec engine, never a fault-inject broker)
.\vm\rig-m3-recover.ps1 -Mode m3-owner   -Engine $rel\release\purge-engine.exe -Broker $rel\release\purge-broker.exe   # ~25 min
.\vm\rig-m3-recover.ps1 -Mode m3-recover -Engine $rel\release\purge-engine.exe -Broker $rel\release\purge-broker.exe -UiPublish $rel\release\Purge.exe   # ~6 min a round
.\vm\rig-m3-recover.ps1 -Mode m3-extras  -Engine $rel\release\purge-engine.exe -Broker $rel\release\purge-broker.exe   # ~45 min
powershell -NoProfile -File vm\truth\m3-recover-score.ps1 -Mode owner   -Evidence E:\purge-build\gate-evidence\m3-owner\<run>
powershell -NoProfile -File vm\truth\m3-recover-score.ps1 -Mode recover -Evidence E:\purge-build\gate-evidence\m3-recover\<run>
powershell -NoProfile -File vm\truth\m3-recover-score.ps1 -Mode extras  -Evidence E:\purge-build\gate-evidence\m3-extras\<run>
powershell -NoProfile -File vm\truth\m3-recover-score.ps1 --self-test
powershell -NoProfile -ExecutionPolicy Bypass -File vm\guest\tests\rig-m3-recover.tests.ps1     # host self-test, no VM
```

- **Evidence**: `E:\purge-build\gate-evidence\<mode>\<yyyyMMdd-HHmmss>\` (or `-Evidence`): `rig-m3-recover.log`,
  `*.png`, `jobs\*.log`, `summary.json` (shots, the keys sent at each dialog, the rounds, the plan), and `guest\`
  (owner, extras) or `rounds\<round>\guest\` (recover: the guest's `C:\cr\out\m3-recover\` after each round).
- **Layout** (phase `install`): as section 14, `C:\Program Files\Purge` with the rig client (`m3rec.exe client`) as
  `Purge.exe`, and with `-UiPublish` `C:\Program Files\PurgeUI` with the real UI and its own broker copy. Fixture
  programs (phase `fixture -Fix <id>`), broker route: `PurgeRig<Id>` with an ARP key whose uninstaller
  (`uninst.exe rec-uninstall <key>`) removes only that key and `app.exe`; files in `C:\Program Files\PurgeRig<Id>` and
  `C:\ProgramData\PurgeRig<Id>`; `HKLM\SOFTWARE\PurgeRig<Id>` (with a subkey) and `HKCU\Software\PurgeRig<Id>`.
  `own` adds the service `PurgeRigOwnSvc` (New-Service, own process, demand start, never started) with
  `Parameters\Guarded` set to `O:SYG:SYD:P(A;CI;0x7003f;;;SY)(A;CI;0x7003f;;;BA)(A;CI;KR;;;BU)` (owner SYSTEM, a
  protected DACL that grants nobody `WRITE_OWNER`: the key of R8b M1; set by `m3rec regsd` with the privilege enabled
  in that tool only). `rm` adds `bin\locked.dll` and `C:\ProgramData\PurgeRigRm\locked.dat`; `sr1`..`sr4` are small.
- **Disk truth** (`truth-<fixture>-<label>.json`): per root (the program folder without `app.exe`, the ProgramData
  folder, the HKLM and HKCU keys, the service key for `own`) whether it exists and its canonical lines: `D|rel`,
  `F|rel|sha256`, `K|rel[|sddl]`, `V|rel|name|kind|data`. The ARP key and `app.exe` are the uninstaller's, not
  Purge's.
- **m3rec.exe roles** (besides section 14's): `watch` (high; follows a session's `journal.jsonl` byte by byte and, at
  the n-th complete line or at a line matching `match_regex`, suspends the broker with `NtSuspendProcess`, optionally
  ends it; `record` only counts; the status file is written through and flushed so it survives the power cut),
  `privmon` (high; samples the broker's process token and every thread's impersonation token for
  `SeRestorePrivilege`, keeping per-thread episodes), `autopress` (high; answers each dialog of one install's brokers in
  turn by `TDM_*` messages: approve = tick the box when there is one, wait for the arming delay, press 100; cancel = 2;
  observes first), `focused` (the dialog as `observe` reads it plus the UI Automation focus), `uihist` (the real UI's
  History & undo page: "Check for interrupted cleanups", the banner "The session was not recorded completely.",
  Resume, Roll back), `hold` (a running app that holds a file open without delete sharing), `regsd`, `rec-uninstall`.
  Client steps (spec `steps[]`): `call` (one request, no dialog), `consent` (one request through the dialog, with
  `ready-<k>`/`go-<k>` as section 14), `scan_full` (every row kept), `execute` (`plan.create` of the rows `select`
  names: `all`, `kind:<k>`, `not-kind:<k>`, `name:<text>`; `allow_irreversible`, `restore_point`; then `plan.execute`;
  its session goes to `vars.session`), `sleep`; `"{session}"` in a parameter is `vars.session`.
- **Consent by the host's keys** (the recover dialogs of both modes): the guest reports the dialog and the focused
  element (`dialog-focus`), the host picks a key (`Get-RecKeyChoice`: Shift+Tab towards the primary button, Tab and
  Space for an unticked box, wait while the button is still disarmed, Space on the armed primary) and sends its set-1
  scancodes with `VBoxManage controlvm keyboardputscancode`, with a screenshot after each key, until the dialog is
  gone. A dialog that does not have the keyboard focus is brought to the front by the agent first and that is recorded
  (`refocused=True`).
- **Silent UAC and System Restore at mode start** (coordinator ruling 2026-11-22). `rig-base` is at the Windows UAC
  defaults (section 13) and has System Restore off. `Initialize-RecGuest` (all three modes, and the live base snapshot of
  m3-recover) runs guest phase `uac-silent` (`ConsentPromptBehaviorAdmin=0`, EnableLUA kept, before/after in
  `uac-silent.json`) before `uac-check`; m3-extras then runs `sr-enable` (`Enable-ComputerRestore C:\`,
  RPSessionInterval before/after in `sr-enable.json`). The scorer checks the recorded states: the silent set (owner,
  extras, and the calibration round's copy for recover) and, in every System Restore row, the enabled state at start.
  The scancode answers of the broker dialogs are unchanged.
- **`m3-owner`** (G8; from `rig-base`, UAC made silent at start). Fixture `own`. `own-exec`: prepare, uninstall, scan, execute of
  every non-blocked candidate (autopress), the service gone. `own-undo-cut`: `undo.run`, and the watcher suspends and
  ends the broker at the line `{"rec":"undo_intent","op":<the DeleteService op>}`; then the rest of that first attempt
  is put in place as R8b M1 describes it (the service as the attempt creates it, `Guarded` re-created by Administrators
  with the recorded group and DACL and the creator as owner, no values), every part found or set recorded, and
  `journal.pending` must list the session. `own-resume-start`: Sensitive Privilege Use auditing on, `privmon` started,
  the rig client asks `journal.pending` then `journal.resume` through the dialog ("Finish the cleanup"), answered by the
  host's keys. `own-resume-result`: privmon, Security log 4673/4674 naming `SeRestorePrivilege`, `Purge` events, the
  SDDL of `Guarded` and the whole service tree, `journal.pending` and `history.get`. Output `guest\m3-owner.json`.
- **`m3-recover`** (G9). Live snapshot `m3-recover-base` (child of `rig-base`: payload + fixture `rec`, agent
  running), rebuilt when missing, with `-Rebuild`, or when the payload hash (engine, broker, UI `Purge.exe`, guest
  files) recorded in `vm\runs\m3-recover-base.json` differs. Round `cal`: one run not cut (`crash-arm 0`, the watcher
  records): N = its journal's lines, the disk truth `complete`, the store. Round `k<NN>-<after>` for every k in 1..N
  (`-Steps` for a subset, which the scorer never passes) and each `-After` (resume, rollback): restore, `crash-arm k`
  (the uninstall, scan and execute approved by autopress; the watcher suspends the broker at k complete lines; the
  rig's output files flushed), hard power-off (`controlvm poweroff`), cold start, `after-boot` (boot time, the durable
  journal, `journal.pending` and `history.get` from a fresh broker; class `pending`, `none` (nothing durable),
  `finished` (committed and indexed) or `unindexed` (committed, index entry missing)). `pending`: `ui-check` (the real
  UI at medium, History & undo, Check: banner with Resume and Roll back; screenshot `-1-banner`), `recover-start -Via
  ui` (the UI's Resume or Roll back; `-NoUi`: the rig client's `journal.resume`/`journal.rollback`), the broker's dialog
  answered by the host's keys (screenshots `-2-dialog`, `-3-after-*`), `recover-result` (the broker exits; the UI's
  result; `journal.pending`, `history.get`, the store: journal lines, index entry and state, quarantine op folders with
  their files, registry backups; the disk truth `after`). `unindexed`: `bookkeeping` (`journal.resume` with no go file:
  it must run without a dialog). Each round's guest tree is pulled before the next restore.
- **`m3-extras`** (from `rig-base`). `allow_irreversible`: Notepad++ from the official installer in the rig cache
  (`vm\cache\inst\npp.exe`, or `-NppInstaller`), `prepare`, a forced scan, the package rows alone selected: the flag
  off (no dialog, "Leave alone"; the second scan still lists the package), the flag on (the first dialog is cancelled
  by autopress after it observed the box, the disabled button and "cannot be put back"; the second is approved), then
  `undo.run` (must not put the package back). Restart Manager (M3_DESIGN 7 answer 5: report-only): two lockers
  (`PurgeRigLocker.exe hold`, medium) hold `C:\ProgramData\PurgeRigRm\locked.dat` (user-writable ancestors: held for a
  retry) and `C:\Program Files\PurgeRigRm\bin\locked.dll` (admin-only: a boot-time move into quarantine); execute:
  `partial`, `held[]` names the locker's pid, both lockers still run, the PFRO pair into `\Purge\Quarantine\`; the
  rig ends the first locker (the user closing the app), `journal.retry_held` through the dialog moves the file; a
  restart, then the dll is in quarantine. System Restore (`restore_point` of `plan.execute`): `off` (NotRequested, no
  restore-point line in the dialog), `disabled` (`Disable-ComputerRestore C:\`; Disabled), `created`
  (`Enable-ComputerRestore`, `SystemRestorePointCreationFrequency=0`; Created with a sequence that
  `Get-ComputerRestorePoint` lists and did not before), `throttled` (the frequency value removed again: Throttled, no
  new point). Output `guest\m3-extras.json`.
- **Scorer** (fail-closed). owner: UAC silent; the fixture key owned by SY with no `WRITE_OWNER` ACE; execute removed
  the service; the cut at the service op's `undo_intent` and the session pending; the half state (owner not the
  recorded one, group and DACL equal); resume through the dialog ("Finish the cleanup", high), answered by scancode,
  `complete`, screenshots `own-2-dialog` and one after the keys; `Guarded`'s SDDL equal to the recorded one (owner
  included); the whole service tree as before; nothing pending, history `Undone`; T10: the process token never has
  the privilege enabled, no thread impersonates at the end, no impersonation with the privilege left open, every 4674
  of the broker names a key below `Services\PurgeRigOwnSvc`, and the privilege was seen in use at least once (a thread
  sample or a 4674); no broker start failure (20-27). recover: the calibration (recorded, N lines, committed, the run
  changed the disk); coverage of every k in 1..N for both afters, not a `-Steps` run, the real UI used; per round:
  suspended at its step, a cold start, the round started from the calibration's start state, the disk after is the
  start (rollback, `none`) or the finished run (resume, `finished`, `unindexed`) and never anything else (a half
  state), and for `pending` the banner and its screenshot, the dialog at high with the after's label and a footer
  code, its screenshot, answered by scancode, nothing pending after, the index listing the session as `Committed`
  (resume) or `Undone` (rollback) and `history.get` agreeing, the quarantine holding the finished run's op folders
  (resume) or no files (rollback), no start failures; for `unindexed` no dialog and the index entry written; at least
  one recovery reached per after. Two `pending` rounds need no dialog (the broker has no op to ask for): a rollback
  before the first durable intent must add only `aborted` to the journal, write the report, no registry backup and no
  quarantine op folder; a resume after the last `group_end` must find that `group_end` marked `registry_flushed`
  (guest store truth `last_group_end_flushed`; otherwise the product re-probes the unconfirmed registry ops and asks)
  and add only `commit`, the report and the index entry, the op folders and registry backups unchanged. extras: a package candidate; off: no dialog, package kept; on: box, disabled button,
  the text, a decline; approval removes it, undo does not bring it back; RM held with its locker, nothing closed, the
  boot-time move into quarantine done at the restart, the retry through consent; the four restore-point cases with
  the dialog line as expected. `--self-test`: a passing synthetic directory per mode, an empty and a missing directory
  fail, 31 single defects fail (among them a half state, a missing consent screenshot, an owner mismatch), and the two
  no-dialog cases pass and fail on each single defect (an extra record, a changed op, a registry backup, a dialog shown,
  an unfinished boot, an unflushed `group_end`).
- **Self-test** (`vm\guest\tests\rig-m3-recover.tests.ps1`, no VM): parse and ASCII of every file, the host's pure
  functions (phase text, steps, round names, the key choice, the payload hash), the laptop reserve with VBoxManage and
  the guest faked (no restore once stopped, the direct copy when the pack stops, a round not pulled ends the campaign),
  the guest's `Get-StoreTruth` on a temporary journal (the flush mark), host and guest agree on phases, roles
  and client steps, the labels are the broker's (`consent/view.rs`) and the UI strings the UI's, `csc` builds
  m3sec.cs + m3rec.cs and m3sec.cs alone without a warning, the scorer's self-test. `rig-selftest.ps1` parses
  `m3-recover.ps1` with the other guest scripts.
- **Not settled without a run**: whether the watcher reaches every step before the next line is written (the record
  keeps `lines_seen_at_hit`; a round past its step is still a crash, and the scorer requires the step reached, not
  exactness); the TaskDialog's tab order for the key loop; whether the scan of `PurgeRigOwn` offers the service and
  its intent names `DeleteService`; whether Windows audits the `SeRestorePrivilege` reopen as 4674 with the key's name
  (else the privmon sample must carry the positive row); whether Notepad++'s installer registers its sparse package in
  the snapshot's build and the forced scan offers it; whether the RM ladder takes the boot-time move for the Program
  Files file; the restore-point outcomes on this VM (System Restore off by default in rig-base).


## 17. M3 end to end through the UI: `m3-e2e` (`rig-m3.ps1`, gate G6, G7, G12; M3_FINISH_PLAN B7)

docs/M3_DESIGN.md 11.2 (row `m3-e2e`), 12 (G6, G7, G12) and 9.1 (timing rows); the ENGINE_PLAN 11.1 exit line "End-to-end
on the M1 apps via UI automation". Host driver `vm\rig-m3.ps1 -Mode m3-e2e`; guest side `vm\guest\m3-e2e.ps1` (one agent
job per phase, result lines `M3E ...`), the UI Automation driver `vm\guest\m3-e2e-ui.ps1` (PowerShell,
UIAutomationClient), the MSI fixtures `vm\guest\m3-e2e-msi.ps1`; expectations `vm\truth\m3-e2e-expect.json`; scorer
`vm\truth\m3-e2e-score.ps1`; label files `truth\labels\e2e-execapp.json` and `truth\labels\_m3-e2e.json`.

```powershell
$env:VMPWFILE = 'C:\path\to\pw.txt'
$t = '<checkout>\target'                        # release builds (never the rig-exec engine) + the UI publish folder
.\vm\rig-m3.ps1 -Mode m3-e2e -Engine $t\release\purge-engine.exe -Broker $t\release\purge-broker.exe -UiPublish $t\release\Purge.exe
#   -Apps npp,msi1603 (a subset), -UndoApps npp (default: the expectations' undo_apps), -RunName <name>, -UacOn (m3-uac-on)
powershell -NoProfile -File vm\truth\m3-e2e-score.ps1 -Evidence E:\purge-build\gate-evidence\m3-e2e\<run> -Collect
powershell -NoProfile -File vm\truth\m3-e2e-score.ps1 --self-test
```

**Pass criteria** (quoted; the expectations file holds the same quotes and the gate numbers):

- 11.2 `m3-e2e`: "UI automation from Uninstall click to undo on: VS Code (system), VS Code (user, medium route), Git,
  Firefox with Thunderbird installed, Notepad++, 7-Zip, and one M1b app with a service or task. Per app: the executed set
  equals the preselected set of the rig CLI plan on the same snapshot; collateral 0; undo through the UI;
  `undo_fidelity` 100 %."
- G6: "End to end: 7 apps, executed set equals the preselected set of the rig plan, `danger` 0, `collateral` 0,
  `undo_fidelity` 100 %". G7: "Medium route: the per-user uninstaller ran at medium integrity; a broker-route program is
  refused by the medium engine and the reverse". G12: "Engine timing: harvest at most 2x the walk floor of the same run and 20 s (9.1), scan at most 1.5x the walk
  floor of the same run and 20 s (9.1), first progress 100 ms".
- 9.1: "Harvest complete after the UAC click, VS Code | at most 2x the bare registry-walk floor measured on the same
  machine in the same run; absolute sanity cap 20 s"; "Post-uninstall scan, cold broker | at most 1.5x the bare
  registry-walk floor measured on the same machine in the same run (taken at finish); absolute sanity cap 20 s; first
  progress within 100 ms" (DECISIONS 2026-11-24, as the harvest row of 2026-11-23: the scan walks the same reference
  scope, so an absolute time measured the machine; e2e-final3 had 9.2 to 10.1 s against floors of 7.4 to 8.7 s) (measured as 9.1 says, from the broker's timing marks: `harvest_complete` of `uninstall.prepare` since
  the broker process was created; `scan_complete - scan_start` and `first_progress - scan_start` of its first
  `leftovers.scan`; the floor is `floor_ms` of the guest's `walk-floor.json`, the installed engine's `walk-floor`).
  **Timing chains run on a quiet host** (DECISIONS 2026-11-24): the VM's vCPUs share the host, so a gate run whose
  G12 rows count is started with nothing else heavy on the host (no build, no second VM, no other rig campaign); a
  timing row failed on a busy host is rerun on a quiet one, not explained away: the floor is taken at finish, so
  host load during the scan alone is not in it.
- B7 failed uninstallers: 1603 is reported as a failure (the error bar with the exit code) and nothing is purged; 3010
  is reported as restart-needed (the "A restart is needed." bar) and is not a failure.

**Apps** (in this order, one boot of `rig-base` each; the expectations file is the list): `vscode`, `vscode-user`
(medium route), `git`, `firefox-tb` (Thunderbird installed before snap 0, as M1a), `npp`, `7zip` (apps.ps1, official
installers: the host cache files are pushed with their manifest and checked by SHA-256, else the rig-base copy, else
the vendor URL; the installer's hash and signature are recorded), `execapp` (the M1b executor app `PurgeExecApp` of
`m1b-exec.ps1` with the service `svc-full` and the task `task-simple` of `truth\m1b-exec-cases.json`; its uninstaller is
`m3sec.exe fixture-uninstall PurgeExecApp`, which deletes only the ARP key and `app.exe`, so the service, the task and
the folder are the leftovers), `msi1603`, `msi3010` (below). Undo through the UI: `execapp` by default
(`-UndoApps`; expectations `undo_apps`). It was `npp` until 2026-11-23: npp's plan in `e2e-20261123-173417` had 4
Likely items and none preselected, so there was nothing to undo; design 11.2's undo should restore a service and a
task, which only `execapp` has. **Open point**: in that run execapp's CLI plan preselected 2 of 8 items (the CLSID
`InprocServer32` default value and `uninst.exe`); the service `PurgeExecSvcA`, its `ImagePath` and `Parameters\Paths`
segment, the task `\PurgeExecApp\Simple Update`, the CLSID key and the folder were offered unticked, so an undo of the
preselected set restores a value and a file, not the service or the task. An undo app needs items preselected: the
scorer fails both undo rows of an undo app with nothing preselected.

**MSI fixtures.** The repo has no WiX and no MSI fixture, so `m3-e2e-msi.ps1` writes both packages with the Windows
Installer automation interface (database in create mode, SQL `CREATE TABLE` / `INSERT`, summary stream `x64;1033`,
schema 200): a per-machine product with one registry-only component (`HKLM\SOFTWARE\PurgeE2eMsi\<variant>`, its key
path) and the standard execute sequence; `REBOOT=ReallySuppress` in the Property table; one empty Media row (disk 1,
LastSequence 0), because RegisterProduct queries Media and fails with error 2228 without it (`msiexec /i` exit 1603). `1603`: a type 19 custom action
(error, then failure) at 1550, condition `REMOVE="ALL"`: `msiexec /x` returns 1603, rolls back, the product stays.
`3010`: `ScheduleReboot` at 6590, condition `REMOVE="ALL"`: the product goes, no restart, msiexec returns 3010. Codes
are fixed. Built in the guest at install time; the rig self-test builds both on the host and reads them back.

**Flow per app** (host phases, a screenshot after each step into `<evidence>\<app>\NN-<step>.png`):
`setup` (m3sec.exe built, `install.ps1 -SkipBuild` with the release engine, the broker and the real UI as
`C:\Program Files\Purge\Purge.exe`, Edge update and telemetry paused, and Windows' background task families paused
for the run (`Suspend-E2eBackgroundTasks`, DECISIONS 2026-11-24: the scheduled tasks `\Microsoft\Windows\UpdateOrchestrator\*`,
`\Microsoft\Windows\Device Information\Device` (Census), `\Microsoft\Windows\Flighting\OneSettings\RefreshCache`,
`\Microsoft\Windows\PushToInstall\*` and `\Microsoft\Windows\Application Experience\*` disabled, a running one stopped
first, and the Update Orchestrator service UsoSvc stopped and set to Disabled where Windows allows it; DECISIONS
2026-11-28: Automatic Maintenance off (`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\Maintenance`
`MaintenanceDisabled` = 1, DWORD) and its task families disabled too (`.NET Framework\*`, `Servicing\StartComponentCleanup`,
`Kernel\La57Cleanup`, `Registry\RegIdleBackup`, `DiskCleanup\SilentCleanup`, `Defrag\ScheduledDefrag`,
`Maintenance\WinSAT`, `SystemRestore\SR`, `Diagnosis\Scheduled`, `DiskFootprint\*`, `AppxDeploymentClient\*`,
`LanguageComponentsInstaller\*`, `MUI\LPRemove`, `Chkdsk\ProactiveScan`, `Sysmain\*`, all under `\Microsoft\Windows\`),
since the 720 s settle floor puts every exec window at the start of the maintenance burst; DECISIONS 2026-11-28
(second entry, null-mt13): `Management\Provisioning\*` and the rest of the reviewed burst list disabled too, and
boot-file optimisation off (`HKLM\SOFTWARE\Microsoft\Dfrg\BootOptimizeFunction` `Enable` = "N", REG_SZ,
`boot_optimize`); what was disabled, each absent family, each value before and after, and each refusal, in `setup.json` / `e2e.json` `setup.background`; the same for gate and null runs, undone by
the next snapshot restore) - `prepare` (pre-apps, Defender idle, lists/snap
0, install or plant, launch at medium, lists/snap 1, rig CLI `inventory` and `harvest <program id> -o fp.json`) -
`ui-start` (the UI at medium through a one-shot task; `ProgramList` scrolled page by page with ScrollPattern until the
row whose text is the ARP DisplayName is realized, then SelectionItemPattern.Select; `01-programs-row`) - `ui-uninstall`
(`UninstallButton` invoked, the first-elevation dialog's `Continue` invoked; `02-uninstall-clicked`) - the UAC prompt
when one is up: the host answers the secure desktop by scancode (Alt+Y, Left+Enter only while `consent.exe` is still
up; `02u-uac-1-prompt`, `02u-uac-2-after-alt-y`) - `ui-await-confirm` (`03-confirm`), `ui-confirm` (the steps, the
command and the quiet toggle read, `PrimaryButton` "Uninstall" invoked (the Rust UI: `ConfirmUninstallButton`, docs\UI_RUST_PLAN.md "AutomationIds"); the route from the step text "Run its
uninstaller at your level" / "as administrator") - broker route: `consent-wait run` (`m3sec observe`, `04-consent-run`)
and `consent-approve run` (`m3sec press`: TDM_CLICK_VERIFICATION + TDM_CLICK_BUTTON 100 after the arming delay, from
the elevated agent; `05-run-approved`) - `ui-wait-scan` (until `MoveButton` or `EmptyTitle` exists, or a failure bar;
every text seen on the way is kept; the uninstaller processes started meanwhile are recorded with their integrity,
`m3sec procinfo`; `06-scan-done`) - executing apps: `capture-post` (lists/snap 2, run.json `entries_left`, the rig CLI
`scan --fp fp.json --mode post|forced` of the same machine state -> `plan-purge.json`, its preselected set (every
preselected, non-Blocked item, as the review page ticks it), the deep scope of those targets, the settle wait, snap A,
deep A) - `ui-move` (`MoveButton` invoked; waits for a "Confirm ... Purge security prompt" title; `07-move-waiting`) -
`consent-wait plan` (`08-consent-plan`), `consent-approve plan` - `ui-wait-result` (`ResultTitleText`; `09-result`) -
`capture-exec` (snap B, deep B, the new session's `journal.jsonl` and `report.json` copied, `rigtool execdiff` with the
m3-e2e ambient set (section 17.1) -> `execdiff.json`, the executed set = every item of the session's report, compared by target key with
the CLI's preselected set -> `run\executed.json`) - undo app: `ui-undo` (`UndoAllButton`; `10-undo-waiting`). The
completed move ended the page's broker (`ExitReason::CompletedChange`), so "Put back all" starts a new one in place
(DECISIONS 2026-11-24): the first-elevation explanation when this UI process has not shown it (its `Continue` focused,
state `continue-focused`, the host presses Space), then its UAC prompt (`10u-uac`, as `02u-uac`), then the restore
consent of the new broker (`consent-wait` / `-approve` take the newest `purge-broker`). `ui-undo` waits for any
"Confirm ... Purge security prompt" title (state `prompt`), the UAC prompt (`uac`) or the undone page, and fails fast
on an interrupted restore ("ended during the restore" / "ended while putting things back", state `interrupted`) and
on a refusal ("Not put back: ...", "Nothing was put back ...", a refused bar; state `refused`) - then
`consent-wait undo` (`11-consent-undo`), `consent-approve undo`, `ui-wait-undone` (`UndoTitleText` "Put back";
`12-undone`), `capture-undo` (deep C, `rigtool fidelity` deep A / deep C over the journal -> `fidelity.json`) - failing
uninstallers: `fail-check` (ARP entry, fixture key, new sessions, quarantine listing; the pipeline page stays shown for
`07-failure`) - `finish` (the broker's timing lines of the run, `broker-timings.ps1`; the walk floor of the G12 harvest and scan rows,
`purge-engine walk-floor -o walk-floor.json` with the installed engine, read-only, three walks; the UI closed; `e2e.json` with
every step record; the rigtool run directory copied in as `run\`; zipped and pulled to `<evidence>\<app>\guest\`). A
phase that throws still gets `finish` and the pull; the scorer fails the missing rows.

Rig fixes after the chain run `e2e-20261123-173417` (2026-11-23):

- **Fail fast.** After `prepare`, every host step of the app flow, the window and the undo branch is an
  `Invoke-M3E2eStep`: the phase, its screenshot (taken either way, it shows the failed state), then a throw when the
  result line is not a success (`Test-M3E2eStepLine`: `consent-wait` `found=True`, `ui-wait-result` `state=result`
  (null run `declined`), `ui-wait-undone` `state=undone`, every other phase `ok=True`; no line or `M3E REFUSED` is a
  failure). No step that depends on a failed one runs (that run lost 36 + 30 minutes waiting out npp's consent, result
  and undo timeouts after Move was never pressed); the catch records `host.json` `error` and `failed_step`, and the
  finally still runs `finish` and the pull. `setup`, `prepare`, `ui-wait-scan` (its state picks the branch),
  `fail-check` and `finish` stay plain phases.
- **Nothing preselected.** When `capture-post`'s rig CLI plan preselects nothing (`cli.preselected_n` 0), `ui-move`
  does not press Move: it reads `MoveButton` four times over 3 s and answers `state=skip-empty ok=True` only when the
  button is there and never enabled (the UI ticked nothing either; `move-enabled` or `no-move` otherwise, and a null run
  refuses the path, `empty-null`: it has no consent to cancel). The host then skips the plan UAC check, the plan
  consent and the result wait (`host.json empty_plan`; shots up to `07-move-waiting`) and runs `capture-exec`, which
  requires no new session, writes `run\executed.json` with no items (state `Empty`), compares it with the CLI's empty
  preselected set and runs `rigtool execdiff` over the window against the rig's own empty journal and report
  (`New-E2eEmptyExecDocs`: session `rig-empty-<app>`, a header and a commit of zero items, `empty-journal.jsonl` /
  `empty-report.json`), so collateral 0 still holds. An undo app is not undone on this path (`undo_skipped`).
- **Uninstaller watcher.** The uninstaller processes and their integrity (G7) are polled by a detached elevated
  PowerShell (`m3-e2e.ps1 -Phase watch-uninstallers`, `Start-E2eWatcher`), started in `ui-uninstall` before
  `UninstallButton` is invoked and checked again in `ui-confirm` before the confirm press; it rewrites
  `uninstallers-watch.json` whenever its list grows (log `watch.log`). `ui-wait-scan` polls itself only while no
  watcher runs, then stops it (stop file, 20 s, kill) and merges its records first (`Merge-E2eUninstallers`); `finish`
  stops one that is still running. Before, the scan's own polling started after the uninstall consent, and npp's
  2-second uninstaller was never seen.
- **Approval time.** `consent-approve` sets `t_approved_<step>` (and `consent-cancel` `t_cancelled_<step>`) only when
  m3sec found the dialog and pressed a button (`pressed=True` on the result line); `gone=` is printed only for a dialog
  that was found.
- **MSI smoke.** When the run drives `msi1603` or `msi3010`, the chain first spends one boot of the base snapshot on
  `Invoke-M3E2eMsiSmoke`: guest phase `msi-smoke` (app `msi-smoke`, its own folder) builds both packages and installs
  each with `msiexec /i /qn /L*v`; a package passes with exit 0 and its ARP entry (`M3E MSI-SMOKE msi-smoke ok=...
  msi1603=ok:0 msi3010=fail:1603`). A failing package's app is not booted: `host.json` records `error` ("msi smoke:
  msiexec /i of the msi1603 fixture exited 1603 ...") and `failed_step msi-smoke`, and the scorer's evidence row shows
  it. Evidence `<evidence>\msi-smoke\` (host.json, jobs, guest\ with `step-msi-smoke.json` and the MSI logs); summary
  `msi_smoke`. (The Media-table bug made `/i` exit 1603; prepare caught it, but two boots later and only in host.json.)
- **Boot flake**: `Restore-Base` retries a boot whose agent never shows, with diagnostics in the app's folder (section 9).

**UAC and the consent dialog.** (Ruling 2026-11-22: approving the broker's consent dialogs with the elevated
`m3sec press` is accepted: a high-integrity click is what the user's click is.) Design 11.2 runs `m3-e2e` UAC-silent; section 13 found `rig-base` at the Windows
defaults (5/1/1). The flow works either way: whenever `consent.exe` is up after a step that can start the broker, the
host answers it by scancode, and the scorer checks one UAC value per run and, with 5, the scancode answer and the
prompt screenshot per app. The broker's TaskDialog is approved by the elevated agent (`m3sec press`), the route the
design gives the rig ("an elevated driver can click the consent dialog"; m3-consent and m3-uac approve the same way),
not by host scancodes: the plan dialog's verification box has no accelerator and the primary custom button is not the
default (Cancel is), so a keyboard answer would need the focus placed on it by a program first, which is the same
elevated driver again.

**Scorer** (`m3-e2e-score.ps1`, fail-closed). `-Collect` (host, once per run): per app `cargo xtask broker-timings
<app>\guest\timings.jsonl --out <app>\timings.json` (`-Xtask <exe>` for a built xtask); per executing app
`<evidence>\runs\<app>\` from the pulled run directory, `rigtool truth` with `labels\<label>.json`, `_m3-e2e.json`
(Purge's own data root, install, settings, event source and prefetch are ambient while Purge runs), `_os-servicing.json`
and `_m1b-noise.json`, `truth\ambient.json`, `deny.json`; `plans\purge.json` (the CLI plan with its sidecar's actions, as
m1a.sh) and `plans\ui.json` (the executed set, preselected Safe, the CLI's action for the same target); one
`rigtool score --set ... --classes` -> `score-rigtool.json`. Rows per executing app: evidence pulled; the screenshots of
its flow; the UI steps (row, Uninstall, confirm, uninstall consent on the broker route); the route; the UAC answer
(scancode with 5, none with 0); G7 for `vscode-user` (at least one uninstaller process at medium, none high or system);
review, Move, plan consent, result "Moved ..."; **executed set == the CLI's preselected set** (by target key, both
non-empty); session `Committed`; **danger 0** (rigtool tool `ui`: `danger_offered` and `danger_preselected` 0; tool
`purge`: `danger_blocking` 0); **collateral 0** (`execdiff.json` `collateral` and `guard_escapes` 0); G12 cold scan
<= 1.5 x `floor_ms` and <= 20 s, first progress <= 100 ms, harvest after UAC <= 2 x `floor_ms` of the app's `guest\walk-floor.json`
(missing, not elevated or without a positive time: FAIL) and <= 20 s for `vscode` and `vscode-user`; the undo app: undo
through the UI and **undo_fidelity 100 %** (`fidelity.json` ok, every row pass). `msi1603`: the failure bar with exit
code 1603, the scan never reached (no review, no Move, no result), no new session, quarantine unchanged, the ARP entry
and the fixture key still there. `msi3010`: the restart bar with exit code 3010 and no failure bar, the scan reached,
the product gone, nothing executed, the G12 scan rows. Plus: one UAC value for the run; at least one undo app. Writes
`score-m3-e2e.json`; exit 0 PASS, 1 FAIL, 3 every row passes but `-Apps` scored a subset. `--self-test`: a synthetic
passing evidence directory (UAC silent, and UAC on answered by scancode) passes, empty / missing fail, and 34 single
defects each fail (among them a collateral item, missing timings, a 1603 shown as success, a 3010 without its bar, a
set mismatch, danger, a failing fidelity row, the medium-route uninstaller at high).

Scorer additions (2026-11-23): the evidence row names `host.json` `error` / `failed_step` (a failed boot, a step that
failed fast, the MSI smoke). **App events** (every app, `guest\app-events.json` from `finish`: "Purge" events other
than id 100, and Application Error / Windows Error Reporting / .NET Runtime events naming Purge): row `<app> app
events: no crash of a Purge process` fails on a crash (`Application Error` 1000 whose faulting application is
`Purge.exe` or `purge-*.exe`, `.NET Runtime` 1026 of Purge, a WER report `APPCRASH`, `BEX`, `BEX64`, `MoAppCrash` or
`CLR20r3` with P1 Purge.exe / purge-*.exe) and on a missing file; any other such event (the WER `RADAR_PRE_LEAK_64` of
Purge.exe that npp's long wait produced, a hang, Purge's own warnings) passes as a **warning row** (`warn` true, printed
`WARN`), never a gate failure. **Nothing preselected**: with `ui-move` `skip-empty`, the UI row is `review, nothing
preselected, Move disabled` (CLI `preselected_n` 0, Move present and `move_enabled` false, no plan consent or result
step), the set row passes with both sides empty only on this path (`capture-exec` `empty`; elsewhere both sides must be
non-empty, as before), `no session (nothing preselected)` replaces `session committed` (report state `Empty`, no new
session), collateral and danger are scored as always; Move enabled there (`move-enabled`) fails the UI row; an undo app
with nothing preselected fails both undo rows. Self-test: 99 checks; new defects (Move enabled with nothing
preselected, the empty path with Move recorded enabled, with CLI items, with a session, without the empty capture,
with collateral, with a plan consent after it; the undo app empty; a WER APPCRASH of Purge.exe, an Application Error
1000 of purge-broker.exe, app-events.json missing) and passes (npp on the empty path; a RADAR_PRE_LEAK_64 warning row;
the host error in the evidence row).

**The Rust UI** (bins\purge-ui, the UI the installer ships; 2026-11-28). `-UiPublish` takes the Rust `Purge.exe`, or a
folder holding it: the payload then carries `ui\Purge.exe` alone (a cargo `target\release` folder's engine, broker and
build files never ride along), and the guest's `install.ps1 -SkipBuild -Ui ui\Purge.exe` puts it beside
`purge-engine.exe` and `purge-broker.exe` in `C:\Program Files\Purge`, the layout of the Inno setup. Build the binaries as the release
does, one `cargo build --release --locked -p <package>` each (engine, broker, purge-ui), never one command for all.
Found by the host probe (`vm\guest\tests\ui-a11y-probe.ps1`, sample and `-RealEngine` read-only, both on a hidden
desktop through `tools\desk\run-hidden.ps1`): the Rust UI's process also has Win32 panes at the top level (winit's event
target, the input indicator windows), so every driver takes the process's `ControlType.Window` (`Get-E2eWindow`,
m3-clean `Find-UiWindow`, `m3sec.cs`, `m3rec.cs`); the confirmation arms its Uninstall 400 ms after it opens
(`screens::ARM_DELAY`; a disabled AccessKit button has no Invoke), so `ui-await-confirm` and `ui-confirm` wait for it
enabled; a bar is one Text "Title Message", which the scorer's 1603 / 3010 rows now match with `Test-E2eSaid`, as the
guest does. The ambient set's provenance names the UI's SHA-256, so a gate with the Rust UI needs null runs (section
17.1) of the same three binaries first.

**Not settled without a VM run**: whether WinUI exposes the x:Name ids (`ProgramList`, `MoveButton`, ...) and the
ContentDialog part `PrimaryButton` as UI Automation ids (the driver falls back to the button name, never to
coordinates); whether ScrollPattern on the virtualized `ProgramList` realizes every row; whether the restart bar is
still on the pipeline page when the driver reads it after the scan; whether the Inno uninstaller of `vscode-user` lives
long enough to have its integrity read (the scorer needs one medium record); whether Windows Installer returns 3010 for the fixture with
`REBOOT=ReallySuppress` (it should, as `/norestart` does). Snap A and B stay in the guest (only their execdiff leaves).
G7's second half (wrong-route refusals) is not a UI flow and is not scored here.

### 17.1 The m3-e2e ambient set: null runs of the e2e flow (2026-11-23)

The first VS Code run that reached the end (`e2e-20261123-065615`) passed every product check, but its execdiff had
collateral 19 and unexplained 2, all Windows and rig churn of the exec window: `~D %TEMP%` (mtime),
`StartupProfileData-NonInteractive`, `TASKLIST.EXE-*.pf`, `Wbem\Tracing\Providers\{CIMWin32, ScheduledTaskProv,
wfascim, Win32_WIN32_TERMINALSERVICE_Prov}`, `bam\State\UserSettings\<sid>` values of purge-broker.exe and cmd.exe,
UserAssist `Count`, the Compatibility Assistant `Store` value of purge-broker.exe, `+D %TEMP%\<random>`,
`+F ...\Comms\Unistore\data\AggregateCache.uca`. The run had pushed the M2 set (section 11.8), built from CLI null runs
that never saw the UI, the consent dialog or the broker. As M1b did for its executor (section 12.8, binding here too),
the e2e gets an ambient set from null runs of its own flow:

    $env:VMPWFILE = '<guest password file>'
    .\vm\rig-m3.ps1 -Mode m3-e2e-null -Count 2 -Engine <release engine> -Broker <release broker> -UiPublish <Purge.exe>
    #   2 runs en<k>-m3-e2e-<app>, k = 1..2, of each default app (vscode, vscode-user, git, firefox-tb, execapp: 10
    #   runs; the set needs 6 in all), each from a fresh restore of rig-base; then host rigtool
    #   `ambient --m2 --added --null vm\runs\en1-m3-e2e-vscode ...` -> vm\truth\m3-e2e-ambient.json
    .\vm\rig-m3.ps1 -Mode m3-e2e-ambient -Count 2      # host only: rebuild the file from those runs (same -Apps)
    .\vm\rig-m3.ps1 -Mode m3-e2e -Engine ... -Broker ... -UiPublish ...   # the gate pushes it (below)

- **A null run** is the gate's flow for one executing app (`-Apps`, default the gate's executing apps `vscode`,
  `vscode-user`, `git`, `firefox-tb`, `execapp` (`$M3E2eNullDefaultApps`, DECISIONS 2026-11-24): `vscode-user` is the
  medium route, whose window holds Windows' MuiCache / bam / UserAssist records for purge-broker.exe, started at Move,
  that broker-route null runs never see; it has no run consent, and its plan consent is cancelled as in every null run;
  a failing uninstaller has no exec window and is refused), every guest phase with `-NullRun`: setup, prepare (install, launch, harvest), the UI from the
  program row through Uninstall, UAC, confirm, the uninstall consent (approved: the uninstaller runs), the scan, the
  review page, `capture-post` (the rig CLI plan, settle wait, snap A, deep A). Then the window (next point). Evidence
  goes to `E:\purge-build\gate-evidence\m3-e2e-null\<-RunName>\<run>\<app>\`; the host then moves the window's snapshot
  pair to `vm\runs\<run>\snap-<run>-a|b.tsv.gz` beside a copy of the guest's `e2e.json` and its own `run.json`
  (`purge.rig.m3e2e.null/1`). Run names `<prefix><k>-m3-e2e-<app>` (`-RunPrefix`, default `en`); `-NullWaitSec` (default
  10 s, 1..600, refused otherwise on the host and passed to the guest unchanged, which refuses another value and has no
  default: the VS Code run's approve-to-result time was about 8 s of execution plus the job overhead) is the idle
  time in place of the execution. A fixed idle and null runs of the listed apps only are fail-closed for anything else: a
  gate execution that runs longer than the idle, or another app's window, can show Windows records the null runs never
  saw, and those stay collateral (rerun the null campaign with a longer `-NullWaitSec` or `-Apps` rather than widen
  the set). No ambient set is pushed to a null run (the guest's setup fails if it finds one), it
  is never undone, and a guest phase whose null flag differs from its prepare's is refused (`M3E REFUSED`).
- **Provenance** (Fable review 2026-11-23): each null run's `run.json` records `provenance` = the campaign id
  (`-RunName`), the VM, the snapshot, the SHA-256 of `purge-engine.exe`, `purge-broker.exe` and the UI's `Purge.exe`
  (`Get-M3E2eBinaryHashes`), and the null wait. The build requires every field (`Test-M3E2eProvenance`), the same
  values in every run dir (a mixed campaign, VM, snapshot, binaries or wait refuses the set) and the VM of the target
  file (`Get-M3E2eAmbientVm`), and copies them into the set's `provenance`. The gate records its own binaries' hashes in
  summary.json `binaries` (and logs a warning when the set's provenance differs); the scorer fails on a mismatch.
- **One window for both** (host `Invoke-M3E2eWindow`, as M1b's `Invoke-ExWindow`): everything between snap A / deep A
  (end of `capture-post`) and snap B / deep B (start of `capture-exec`), in the same order with the same screenshots:
  `ui-move` (`07-move-waiting`), the UAC check, `consent-wait plan` (`08-consent-plan`), then the gate's
  `consent-approve plan` (the engine executes) or the null run's `consent-cancel plan` (the same `m3sec press` from high,
  on the TaskDialog's Cancel, `IDCANCEL` 2, no tick; then the idle wait, step `null-wait`), `ui-wait-result` (the gate
  wants the result page, a null run the "Nothing was moved: the prompt was cancelled." bar, state `declined`;
  `09-result`), `capture-exec`. A null `capture-exec` takes snap B and deep B, fails if a new session exists, and keeps
  the pair for the host; no session copy, no execdiff. The guest agent jobs of these phases (PowerShell starts, CIM
  reads, `tasklist`, `cmd`) and the broker's own consent dialog run in both, so their churn lands in the null runs.
  **The broker's lifetime is not the same in both**: a completed execute ends purge-broker inside the gate's window
  (`ExitReason::CompletedChange`, `bins\purge-broker\src\lifetime.rs`), a declined consent does not, so the records
  Windows writes when the broker exits never reach a null run. execdiff authorises exactly those as `broker-exit`
  (`is_broker_exit`, beside the engine rules): a value under `HKLM\SYSTEM\<control set>\Services\bam\State\UserSettings\<sid>`
  whose name ends `\Program Files\Purge\purge-broker.exe`, and the value named `C:\Program Files\Purge\purge-broker.exe`
  under `HKU\<sid>\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store`, each added
  or changed only (the keys' LastWriteTime / value count then pass by the parent rule). A removal, or the value of any
  other image (cmd.exe, Purge.exe, purge-engine.exe), stays collateral (Rust unit tests in `execdiff.rs`).
  **Prefetch** (DECISIONS 2026-11-24): the prefetcher rewrites the `.pf` trace of whatever ran in the window
  (`SVCHOST.EXE-C5EEC15E.pf` in e2e-final3 git), so execdiff authorises, as ambient-class Windows bookkeeping
  `windows-prefetch` (`is_windows_prefetch`), a file directly in `<drive>:\Windows\Prefetch` named `*.pf` and changed
  (`~F`) in size and/or LastWriteTime only, whatever its 8-hex-digit hash. Purge's file ops only remove, so an added or
  removed `.pf`, another change (attributes, kind, reparse) or another file stays collateral.
- **The build** (`Invoke-M3E2eBuildAmbient`, the same refusals as `Invoke-XBuildAmbient`): each run dir must hold its
  snapshot pair and pass `Test-M3E2eNullRunDoc` (host run.json: schema, run, app, `null_run.null`, finished, no host
  error, pulled, the null name shape; guest e2e.json: `state.null_run`, steps `capture-post`, `ui-move`,
  `consent-wait-plan`, `consent-cancel-plan`, `null-wait`, `capture-exec` ok, `ui-wait-result` `declined`, no
  `consent-approve-plan` / undo step, no new session, no execdiff, no ambient set in the guest); at least 6 runs; the set
  (`rigtool ambient --m2 --added`: removed, changed and added records, exact or token-generalised, never a subtree) is
  built into a temporary file and refused if a record or pattern names a fixture (`PurgeExec*`, `PurgeE2eMsi`,
  `C:\ProgramData\Purge`, an `X:\.purge-q`) or one of the null runs' own plan objects (`capture-post` `cli.plan_keys`:
  every plan item's key, preselected or not, which the run check requires, one per plan item; a record on or under a
  Path / RegKey target, that RegValue, a Service's key, a Task's file; a pattern holding the path). Any refusal writes
  no file and leaves an older one as it was. One exception, decided after the first null run (`tn1-m3-e2e-vscode`,
  2026-11-23): the broker writes Purge's own store in a cancelled plan's window too, so every set would be refused.
  Exactly the known null-window records (`$M3E2eStoreAllowed`: `+F C:\ProgramData\Purge\sessions\writer.lock`,
  `~D C:\ProgramData\Purge\sessions`, `~D C:\ProgramData\Purge`; whole records, any case) are dropped from the built set
  (`Remove-M3E2eStoreEntries`, noted in the set's `note`): in a gate run execdiff judges every record under the store
  by its own store rule (authorised as `store`), never by the ambient set, and dropping entries only makes the set
  stricter. Any other record or pattern under `C:\ProgramData\Purge` or on an `X:\.purge-q` (another file, a removal,
  a changed `writer.lock`, a token pattern) refuses the set (`Get-M3E2eStoreRefusals`), as `PurgeExec*` and
  `PurgeE2eMsi` do, and the scorer fails a committed set that names the store. **One file per VM** (`Get-M3E2eAmbientFile`):
  Inbound `truth\m3-e2e-ambient.json`, Purge-CleanPro `truth\m3-e2e-ambient-cleanpro.json`; `-AmbientFile` names
  another. Regenerate it when rig-base, the UI's flow or the window changes.
- **The gate** (`-Mode m3-e2e`) refuses to start without the file (no fallback to the M2 set) and a `-RunName` of the
  null shape. rig-m3.ps1's `Get-M2AmbientFile` returns the resolved file, so rig.ps1 `Push-M2Ambient` copies it to
  `C:\cr\bin\m2-ambient.json`, where riglib `Invoke-M2Execdiff` passes it as `--ambient`. The host records
  `{file, sha256}` in summary.json and each app's host.json `ambient`; setup gets the hash (`-AmbientSha`), records it
  beside the guest copy's own hash (setup.json, e2e.json `ambient`: `declared.sha256`, `guest_sha256`) and fails when
  they differ.
- **The scorer** (`m3-e2e-score.ps1`; the committed set of summary.json's VM): a row for the set (schema
  `purge.rig.m2ambient/1`, at least `$E2eMinNullRuns` = 6 distinct run ids, each `<prefix><k>-m3-e2e-<executing
  app>`, no fixture name in any record or pattern, same expression as the host), a provenance row (the set's `vm` and
  `snapshot` == summary.json's, and the engine / broker / UI SHA-256 == summary.json `binaries` when recorded; a set
  without provenance fails) and per executing app a row `host.json ambient.sha256 == e2e.json ambient.declared.sha256 ==
  guest_sha256 ==` the set's SHA-256 and a row that execdiff.json `inputs.ambient` is set. `-AmbientFile` naming another
  file than the committed set scores against it but is "not a gate score" (exit 3, as `-Apps`); score-m3-e2e.json
  records `ambient` {file, sha256, committed}. Self-test: 27 more defects (the run's records: not recorded, another
  hash, guest copy differs or missing, declared missing, execdiff without `inputs.ambient` or without `inputs`; the
  set: missing, 5 runs, a run twice, a gate run id, a failing uninstaller's run, a fixture record, a store pattern, a
  `.purge-q` record, another schema; provenance: none, another VM, snapshot, engine, broker or UI, the run's snapshot
  changed or missing), and checks that `-AmbientFile` of the committed file is a gate score, of a copy is not, and a
  summary without `binaries` compares VM and snapshot only.
- Rig self-test (`vm\guest\tests\rig-selftest.ps1`, "m3-e2e null / ambient / window / gate / guest"): run names and
  shape, the gate's name refusal, one file per VM, the rigtool arguments, the `-NullRun` / `-AmbientSha` job text, the
  window (one call right after `capture-post`; `capture-exec`, the plan approval and the cancel only inside it; gate
  and null traces equal but for approve vs cancel + wait), the guest's cancel (wait 1..600, no default), null guard,
  `plan_keys` and null `capture-exec`, the null-run check with 24 bad-run controls (provenance and `plan_keys` among
  them), the fixture and plan-object refusals, the build against a stub rigtool (6 runs build with the provenance
  copied; a gate run among them, a missing pair, a non-null run.json, 5 runs, a fixture record, a preselected and a
  non-preselected plan object, another store record, a changed `writer.lock`, a `.purge-q` record, a store or
  `.purge-q` pattern, a mixed campaign, a mixed VM, runs of another VM than the file's, another snapshot, engine or
  null wait, a run without provenance: each refused with no file written), the exact store drop,
  `Save-M3E2eNullRun` with its provenance, `-NullWaitSec` 1..600, the binaries' hashes, the gate's refusal without the
  file, the push (a gate needs the set, a null run pushes none), and, when `vm\rigtool\target\release\rigtool.exe` is
  built, the real rigtool: 6 null runs of tiny snapshots -> `rigtool ambient` -> the PowerShell rewrite -> `rigtool
  execdiff --ambient` on a gate window loads the set (churn ambient, the broker's exit records `broker-exit`, the store
  `store`, collateral 0) and keeps a change the null runs never saw as collateral.

## 18. M3 gate G1, elevated half: `m3-elevated-ci` (`rig-m3-ci.ps1`)

Run `cargo xtask ci` on the unelevated host. It includes the debug workspace test suite for debug assertions and
overflow checks. The elevated half replays the release-profile Rust test executables on `Inbound-Win11-Test`
through `vm\guest\m3-ci.ps1`.

```powershell
$env:VMPWFILE = 'C:\path\to\pw.txt'
.\vm\rig.ps1 -Mode m3-elevated-ci [-RunPrefix x-] [-Snapshot rig-base]
.\vm\rig-m3-ci.ps1 -BuildOnly          # build and bundle on the host
.\vm\rig-m3-ci.ps1 -HostRun -Threads 2 # exercise the guest runner on the host
powershell -NoProfile -ExecutionPolicy Bypass -File vm\guest\tests\rig-m3-ci.tests.ps1
```

The guest runs the `workspace`, `engine-rig`, `exec-features` and `broker-toolkit` release test steps in gate order.
Source checks, Clippy, the debug workspace tests and doctests run on the host. `Get-M3CiUncovered` checks this split
against the gate before building. Ignored tests have their own procedures in sections 10, 11.9 and 12.8.

The checkout and Cargo target directory must use ASCII paths on C:. Rust tests can embed those paths. The driver
bundles tracked source and the optional fixtures listed by `Get-M3CiRepoExtras`. It archives each step's test and
support binaries separately so the guest can restore the right feature build before running that step.
`-AllowDirty` permits tracked changes. `-Threads` sets libtest's thread count, and the direct driver accepts
`-TimeoutBinSec`, `-AgentTimeoutSec`, `-StepCapSec`, `-StaleSec` and `-KeepBundle`.

The driver checks that the VM is idle again after the build, restores the requested snapshot, and checks free space
before pushing the bundle to `C:\cr\m3ci`. The guest phases are `unpack`, one `step` per test suite and `pack`. The
runner uses each package directory as the working directory and writes a heartbeat while tests run.

`vm\runs\<run>\` holds `m3-elevated-ci.json`, the manifest, build and job logs, and each binary's libtest output.
A pass requires the elevated interactive rig user, successful libtest summaries, the expected exclusion count, and
matching SHA-256 hashes for each test and support binary. The report's `why` field explains failures.

## 19. M5 VM run: the live watch (`rig-m5.ps1`, docs/M5_VM_RUN.md)

The checks of DECISIONS 2026-12-02 (M5-BROKER "VM checks open") and M5_PLAN §3 and §6 that unit tests cannot make:
ETW fields against the process handle and the header, the layouts on the VM's Windows build, watched NSIS uninstalls
on both routes reconciled with what really changed, a second real-time consumer, and stale sessions after a killed
broker. Host driver `vm\rig-m5.ps1` (dot-sources `rig.ps1`), guest phases `vm\guest\m5-watch.ps1` (result lines `M5 ...`),
the rig client `vm\guest\m5rig.cs` compiled with `m3sec.cs` into `m5sec.exe` (installed as `C:\Program Files\Purge\Purge.exe`,
the broker's accepted pipe client, as in section 14), the VM probe `bins\purge-broker\examples\etw_vm.rs`, the recorder
`examples\etw_record.rs`, and the host scorer `vm\truth\m5-reconcile.ps1`.

```powershell
$env:VMPWFILE = 'C:\path\to\pw.txt'
.\vm\rig-m5.ps1 -Bins E:\purge-gate-bins\m5-vm -Evidence E:\purge-evidence\m5-vm-<name> [-Phases live,probe,...]
powershell -NoProfile -File vm\truth\m5-reconcile.ps1 -Guest <evidence>\guest -Case broker -Diff diff-npp-before-npp-after.json -Tokens notepad++
powershell -NoProfile -File vm\truth\m5-reconcile.ps1 -Guest <evidence>\guest -Case medium -Diff diff-obs-before-obs-after.json -Tokens obsidian
```

`-Bins` holds the binaries built on the dev PC with `SHA256SUMS` (checked before anything is pushed). Include release
`purge-engine.exe`, `purge-broker.exe` and `purge-mcp.exe` (`cargo build --release --locked -p <package>`), `etw_record.exe` and `etw_vm.exe`
(`cargo build --release --locked -p purge-broker --example <name>`), `purge-win-live.exe` (the purge-win lib test exe of
`cargo test --release --locked -p purge-win --features etw --no-run`), `rigtool.exe` (vm\rigtool) and the repo's `kb\`;
`-Bins\inst` the installers with their own `SHA256SUMS` (Notepad++ from the rig cache, the Obsidian installer from its
vendor's GitHub release, hash as published there).

One boot of `rig-base`, UAC made silent by `setup` (as m3-broker), phases in order:

| Phase | What |
|---|---|
| `setup` | Build `m5sec.exe`, install the release engine, broker and MCP with m5sec as the pipe client, and record the Windows build (`setup.json`). A setup failure ends the phase plan. |
| `live` | `purge-win-live.exe --ignored --test-threads=1 etw::live::`, elevated (the six `#[ignore]`d live tests) |
| `probe` | `etw_vm probe` twice, the second with `tracerpt -rt <session>` attached as a second real-time consumer: 12 children started as the runner starts them (`JobProcess`, creation time from the retained handle) against their `ProcessStart.CreateTime`; known file operations (create, rename in and across folders, rename over a file, hard link, delete, overwrite, 2,000 creates, one create right before the stop) with every decoded event, `IssuingThreadId` against the header's thread, the names after each `RenamePath`, the delete classes; the census of every (provider, id, version) seen and the layouts it refused |
| `probe-reg` | `etw_record` over `reg.exe` key and value creates and deletes and `cmd.exe` file operations, then `etw_vm inspect --tree \reg.exe --tree \cmd.exe` |
| `install-app:npp` / `:obsidian` | Notepad++ machine-wide (elevated, `/S`); Obsidian per-user (`/S` at medium through a one-shot task) |
| `snap:<name>`, `diff:<a>+<b>` | `rigtool snap` (default roots) right before and after each uninstall, `rigtool diff --json` |
| `broker-run` | the rig client: `uninstall.prepare` of Notepad++, `uninstall.run` (watch by default), approved by `m5sec press`; `leftovers.scan` with every candidate kept; a logman file capture of the same three providers beside it, decoded by Windows (tracerpt XML) and summarised by `m5sec etlsum` |
| `medium-run` | the rig client: `uninstall.prepare` of Obsidian, `uninstall.watch`, a pause in which `etw_record` (own session) and `tracerpt -rt` (on the broker's session) are attached, then the medium engine (`purge-engine.exe --stdio`, a child of the client, as the UI starts it) with `uninstall.run_user`, then `uninstall.observed`, `leftovers.scan` |
| `cost:<npp\|obsidian>-<on\|off>` | Uninstall one installed vendor and write `guest\cost-<app>\cost.json`. An independent Kernel-Process capture supplies vendor timestamps in both modes. An optional second consumer counts events and payload bytes from the product session after attaching. |
| `crash-kill`, `crash-restart` | a medium watch started and the broker killed: the session stays (stale); the next broker's start stops it (name from `trace-session.txt`) |
| `crash-decoys` | a valid-name `PurgeTrace-` session, a prefix-only name and an unrelated name made with logman: the next broker's start stops the first only |
| `fail-stop` | a medium watch whose session's ETW security then denies the administrators (`EventAccessControl`), so the broker's stop fails: `uninstall.observed`'s time, the broker still answering, its exit; the denial removed and the next broker's sweep |
| `stop-elsewhere` | a medium watch whose session is stopped with logman before the uninstaller runs |

Evidence: `<evidence>\rig-m5-<stamp>.log`, `summary.json` (plan, hashes, every `M5` line), `jobs\`, a screenshot per
phase, `guest\` (the guest's `C:\cr\out\m5\`: `setup.json`, `live.json`, `probe-a\probe.json` and `probe.rec`,
`probe-b\` with `second.xml`, `probe-reg-inspect.json`, the snapshots and diffs, `broker\` and `medium\` with the client
records, the stored fingerprints with their traces, the raw captures and their summaries, the crash records).

For `cost`, compile the counter from a VS x64 developer prompt and add it to `-Bins` and `SHA256SUMS`.

```cmd
cl /nologo /std:c++17 /EHsc /O2 /MT /W4 /WX vm\guest\m5-trace-count.cpp advapi32.lib
```

Run matching on and off trials from `rig-base`, with the same phase order and versions in each boot. The release UI's
`--sample --script` checks the initial setting and medium watch flow on the dev PC with `tools/desk/run-hidden.ps1`.

## 20. Purge release UI run (1.0 and later) on the laptop

`Inbound-Win11-Test` starts and finishes powered off at `purge-022-base`. The snapshot is a child of
`m3-uac-on`. It contains the official [Purge 0.2.2 setup](https://github.com/Kaan88/purge/releases/tag/v0.2.2)
installed at its default path. The GitHub asset SHA-256 is
`8f1010a748ae81ce51e4ca9ee4f88e5b2ef9b748993f696f7df69b4f4672a753`. Snapshot prep used
`guest/ui-run-setup.ps1` with version and digest, followed by ACPI shutdown, a `poweroff` state check and
`VBoxManage snapshot Inbound-Win11-Test take purge-022-base`. The setup log and installed-file hashes are
in `E:\purge-evidence\ui-run-snapshot-prep` on the laptop.

Run from a PowerShell session opened over SSH to the laptop. The host driver can run directly in that
session. If a laptop scheduled task is used, register it over SSH. The guest jobs run through the
existing elevated desktop agent, and the installed Purge UI runs at medium integrity.

```powershell
$env:VMPWFILE = '<laptop guest password file>'
$env:RIG_CACHE_DIR = '<verified laptop installer cache>'
.\vm\rig-m3.ps1 -Mode ui-run -RunName release-1.0 -Setup 'C:\path\Purge-Setup-1.0.0.exe'
.\vm\rig-m3.ps1 -Mode ui-run -RunName release-1.1 -Setup 'C:\path\Purge-Setup-1.1.0.exe'
.\vm\rig-m3.ps1 -Mode ui-run -RunName dry-preview -DryRun -Setup 'C:\path\Purge-Setup-0.2.2.exe'
```

The rig pins the official [Notepad++ 8.9.9.1 x64 NSIS installer](https://github.com/notepad-plus-plus/notepad-plus-plus/releases/tag/v8.9.9.1) as
`npp.exe` and the official [7-Zip 24.08 x64 MSI](https://www.7-zip.org/a/7z2408-x64.msi) as `7zip.msi`.
It verifies both SHA-256 digests on the host and inside the guest. On the laptop, the verified pair is in
`C:\purge-build\purge-ui-run\cache`.

The release mode requires a stable Purge setup of version 1.0.0 or later (1.0.0 for the first release, 1.1.0 for the
second) built with Inno Setup 6.7.x; `Test-UiSetupVersion` in `rig-ui-run.ps1` is the gate. Preview mode exercises a 0.2.2-to-0.2.2
in-place install with a different UI binary. Before setup, the driver verifies the installed UI against
the official snapshot-prep hash. It uses the released 0.2.2 UI to uninstall 7-Zip, quarantine one app
file, and switch the appearance to Standard during the run. After setup it checks the migrated theme, committed
History report, and quarantined file digest, and verifies the seed batch is still listed in Quarantine.

A run passes when it verifies the single Installed apps entry and installed payload, both vendor
uninstalls, the review ticks and an unticked reason with evidence, the shipped consent renderer's
default Cancel with no cleanup, and the exact new batch and item in Quarantine. History must finish
Put back with a success title and no error before the rig hashes restored content. The Assistant
must display one response from the guest's loopback fake provider. The fake provider
uses the disposable guest user's profile and requires no credentials. The host checks free space at boot and UI
checkpoints and requires both drives to finish above 5 GiB.

Use a fresh run name for each attempt. Its evidence directory is `E:\purge-evidence\ui-run-<name>`.
There are phase logs, screenshots, installed-file hashes, copied guest records and journals,
`summary.json` with the run type and free-space samples, and `SHA256SUMS.txt`. On a failure, inspect
the failed step's log and any partial evidence. The driver validates screenshot size and pixel variation.
It attempts ACPI shutdown, uses VirtualBox poweroff if needed, and restores the offline snapshot in
either case. Budget about 16–25 minutes on the laptop for the release run, plus evidence review.

## 21. M4/M6 UI run (Package A) and task wrapper

Package A tests the second half of the M4/M6 UI flows on `Inbound-Win11-Test` starting and ending powered off
at `purge-022-base`: force remove of a listed program (Notepad++ via `DMoreButton` -> More menu -> `ForceUnderstandBox`),
force remove of a folder (Windows and installed-app refusals via `ForcePathError` with host UAC between submissions, then
a portable folder under `C:\Tools\PurgeRigPortable`), external removal (Programs `Commands` -> `"Record installed programs now"`
-> host UAC -> `RecordStateText` + 7-Zip fingerprint -> vendor uninstall of 7-Zip outside Purge -> write `assistant-settings.json`
-> restart Purge -> `RemovedCheck` `"Review leftovers"` -> `"Removed outside Purge."`), Assistant offline
(`http://127.0.0.1:11438` with no server), and Assistant suggestion (`AssistLookButton` / `Task::Look` against loopback
`vm/guest/ui-run-provider.ps1 -AnswerFile` returning the model wire schema `{opinions, places, warnings, answer}` with
`%PROGRAMFILES%\7-Zip\PurgeRigProbe` matching `crates/purge-scan/tests/probe/main.rs:171-195` and
`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` refused by `reg.run`, verifying `AssistBadge_<n>` `"Suggested"`,
refusal card, `requests == 1`, `"suggested by the assistant"` in the broker consent prompt, and clean Esc cancellation).
`-DryRun` runs the full suite and records `mode = "dry-run"` in `summary.json`.

### Building the setup under test on the PC (no upload or release)

Build `Purge-Setup-<version>.exe` from the current head on the PC with Inno Setup 6 (`ISCC.exe`) and record its
SHA-256 in `SHA256SUMS.txt` before copying it to the laptop (never set `CARGO_TARGET_DIR`):

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File install\inno\build-installer.ps1
$setup = Get-ChildItem -LiteralPath target\installer -Filter 'Purge-Setup-*.exe' | Select-Object -First 1
'{0}  {1}' -f (Get-FileHash -LiteralPath $setup.FullName -Algorithm SHA256).Hash, $setup.Name |
    Set-Content -LiteralPath target\installer\SHA256SUMS.txt -Encoding ASCII
```

### P0 task wrapper (`vm/rig-task.ps1`)

`vm/rig-task.ps1` generalises `vm/rig-post-recover-task.ps1` for any driver + scorer on `Inbound-Win11-Test`
(it never references `Purge-CleanPro`). It enforces the reserves (`RIG_C_RESERVE_GIB=8`, `RIG_E_RESERVE_GIB=5`,
`RIG_RAM_RESERVE_GIB=6`), checks free disk (C: >= 8 GiB, E: >= `-MinEGiB`, default 8 GiB or 19 GiB with `-Require19GiB`)
and RAM (>= 6 GiB), refuses active Purge tasks or running VMs, refuses an existing evidence directory, looks up the
scheduled-task principal before writing any launcher `.cmd`, and writes `<EvidenceRoot>\<RunName>.exit`.

- **Preflight (read-only on the laptop):**
  ```powershell
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File vm\rig-task.ps1 -Preflight
  ```
- **§20 rerun on the current-head setup:**
  ```powershell
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File vm\rig-task.ps1 `
    -RunName ui-run-head-01 `
    -Driver vm\rig-m3.ps1 `
    -DriverArgLine "-Mode ui-run -RunName head-01 -Setup C:\purge-build\setup\Purge-Setup-1.0.0.exe"
  ```
- **Package A dry runs (2x, fresh run names) and scored run:**
  ```powershell
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File vm\rig-task.ps1 `
    -RunName ui-m4-dry-01 `
    -Driver vm\rig-ui-m4.ps1 `
    -DriverArgLine "-Setup C:\purge-build\setup\Purge-Setup-1.0.0.exe -Evidence C:\purge-build\m4m6\ui-m4-dry-01 -DryRun" `
    -Scorer vm\truth\ui-m4-score.ps1 `
    -ScorerArgLine "-Evidence C:\purge-build\m4m6\ui-m4-dry-01"

  powershell.exe -NoProfile -ExecutionPolicy Bypass -File vm\rig-task.ps1 `
    -RunName ui-m4-dry-02 `
    -Driver vm\rig-ui-m4.ps1 `
    -DriverArgLine "-Setup C:\purge-build\setup\Purge-Setup-1.0.0.exe -Evidence C:\purge-build\m4m6\ui-m4-dry-02 -DryRun" `
    -Scorer vm\truth\ui-m4-score.ps1 `
    -ScorerArgLine "-Evidence C:\purge-build\m4m6\ui-m4-dry-02"

  powershell.exe -NoProfile -ExecutionPolicy Bypass -File vm\rig-task.ps1 `
    -RunName ui-m4-scored-01 `
    -Driver vm\rig-ui-m4.ps1 `
    -DriverArgLine "-Setup C:\purge-build\setup\Purge-Setup-1.0.0.exe -Evidence C:\purge-build\m4m6\ui-m4-scored-01" `
    -Scorer vm\truth\ui-m4-score.ps1 `
    -ScorerArgLine "-Evidence C:\purge-build\m4m6\ui-m4-scored-01"
  ```

### Evidence layout

Each run writes to `C:\purge-build\m4m6\<run>\`:
- `summary.json`: run mode, setup version/SHA-256, disk samples, consent records, screenshots, final VM state, snapshot restore flag and current snapshot name, result.
- `SHA256SUMS.txt`: SHA-256 of every file in the evidence directory.
- `host.log`, `setup.log`, `<phase>.log`: host and guest phase logs.
- `*.png`: screenshots validated for size (>= 4096 bytes) and pixel variation.
- `ui-m4\*.json`, `ui-m4\journals\forced-program-journal.jsonl`, `ui-run\`, `m3-e2e\`: guest records, scripted provider logs, and copied journals.
- `score-ui-m4.json`: output of `vm/truth/ui-m4-score.ps1` (rows: `evidence`, `forced_program`, `forced_folder`,
  `external`, `assist_offline`, `assist_suggest`, `safety`).

