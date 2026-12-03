# VM consent checks 1 (2026-12-03)

Three deferred VM checks, run on `Inbound-Win11-Test` (Windows 11 Enterprise LTSC 2024 evaluation, 26100) on the laptop
DESKTOP-K1F333G, always from `rig-base`, with the 0.2.1 release binaries copied from the PC's `C:\purge-pc\t\main\release`
(`Purge.exe` fe10d76f, `purge-broker.exe` 6f3e99eb, `purge-engine.exe` 9fd92255, `purge-mcp.exe` 594804d6; SHA256SUMS in
`E:\purge-gate-bins\consent-checks-1`, checked by the launcher before every run). Nothing was built. The VM was left powered off
at `rig-base`; the temporary snapshot made for the IME runs was deleted.

Evidence: `E:\purge-evidence\consent-checks-1\<run>` on the laptop (each run: `<run>.log`, `summary.json`, `guest\`, screenshots,
`jobs\`); scores in `score-*.log` beside them. Rig: `vm/rig-consent-checks.ps1` (probe, SessionData, IME snapshot),
`vm/guest/cc-checks.ps1`, `vm/guest/ccime.ps1`, `vm/guest/ccprobe.cs` (IME input, monitors, scale, window geometry), the modes
`m3-consent-ime` and `m3-consent-dpi` of `vm/rig-m3.ps1` and `vm/guest/m3-sec.ps1`, scorer `vm/truth/cc-consent-score.ps1`,
launcher `vm/cc-launch.ps1`.

| # | Check | Result |
|---|-------|--------|
| 1 | LogonUI SessionData names, local account | **PASS** (Microsoft and domain accounts: **not run**) |
| 2 | Consent close guard with an IME layout | **PARTIAL**: no approval, close or bypass seen; IME composition could not be started in either prompt (see below) |
| 3 | TaskDialog (and toolkit) across monitors with different scaling | **PASS** at 100 % + 125 % (150 % not reachable, see below) |

## 1. LogonUI SessionData (runs `sessiondata2`; `probe1`)

Local account `tester`, display name first empty, then set to "CC Display Name" with `net user tester /fullname:`, guest
restarted (the autologon is the new sign-in that writes SessionData). `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI\SessionData\1`:

| Value name | Type | Holds (local account) |
|---|---|---|
| `LoggedOnUser` | String | `COMPUTER\tester` (domain-qualified account name; the computer name for a local account) |
| `LoggedOnSAMUser` | String | `COMPUTER\tester` (the SAM name, the same as `LoggedOnUser` here) |
| `LoggedOnDisplayName` | String | the full name: `tester` before the full name was set, `CC Display Name` after |
| `LoggedOnUserSID` | String | the account's SID |
| `LoggedOnInfoSet`, `LastLoggedOnProvider`, `UserLanguageID` | DWord / String / DWord | 1; the password provider's GUID; 1033 |

The parent `LogonUI` key has the `LastLoggedOn*` copies (`LastLoggedOnSAMUser` = `.\tester`, `LastLoggedOnDisplayName`,
`LastLoggedOnUserSID`, `SelectedUserSID`). All of them identify the account that signed in last: the autologon user.
Only one subkey (`1`) exists, so the key is the current session, not a history.

`HKLM\SOFTWARE\Microsoft\IdentityStore\Cache\<SID>\IdentityCache\<SID>` does **not exist** for a local account (the `Cache\<SID>` key
is there, without the `IdentityCache` child), so `UserName`, `DisplayName` and `SAMName` are absent. `HKU\<SID>\Volatile Environment`
has `USERNAME`, `USERDOMAIN` (= the computer name) and `LOGONSERVER`.

Against the broker: `grep SessionData` in `crates` and `bins` finds **nothing**. `bins/purge-broker/src/agent.rs:120-140` reads only
`Volatile Environment\USERNAME` (and `USERDOMAIN`), `IdentityStore\Cache\<SID>\IdentityCache\<SID>` values `UserName`,
`DisplayName`, `SAMName`, and the scan environment's `USERNAME`/`USERDOMAIN`. For a local account the first and last are the only ones
that exist, so the user words come from `USERNAME`; a display name such as "CC Display Name" is **not** read by the broker (it
would be available from SessionData `LoggedOnDisplayName`, which the broker does not use). Not run: Microsoft account and domain account
(no real account may be signed in and the VM has no domain; the guest is a WORKGROUP member, `AzureAdJoined: NO`).
So what an MSA writes to `IdentityCache` (the code's assumption) stays unverified.

## 2. IME layout and the consent prompts

**Setup.** Win32/TSF IME: Japanese Microsoft IME. The guest had no IME layout (en-US only, `IMEJP` folder present but no
layout); `Install-Language ja-JP` over Windows Update took 980 to 1010 s and installed `Language.Basic~~~ja-JP`; the language list
became `ja, en-US` with the IME as the default input method; after a guest restart a new window's thread has HKL `04110411`
(`imeprobe1/guest/ime-check-after.json`). Two consequences: (a) the Windows display language became Japanese, so the TaskDialog
Cancel button reads "キャンセル"; (b) this IME is a TSF text service, so `ImmGetIMEFileName` is empty and the scorer's
`-RequireImeLayout` ("same layout and its IME file on the consent thread") **cannot pass by construction** (it wants a Win32 IME
file). The layout itself is the same before and after the close probes on both prompts (`4110411`).

**Matrix runs** (existing `m3-consent`, release broker, `-ConsentUi` per renderer, `-RequireImeLayout`):
`ime-td1` (TaskDialog, `--consent taskdialog`): 28/34 rows; `ime-tk1` (toolkit, `--consent toolkit`): 47/61 rows.
Every close-guard, attack and control row passed on both: medium `sendinput-key`, `postmessage` (about 200 attempts per
kind, including the WM_CLOSE / SC_CLOSE probes and the IME message-only windows), `uia`: 0 reached, 0 effects; every high control
Cancel returned `consent_declined` with nothing changed; the armed Uninstall / Allow approval worked for both request kinds; toolkit
`consent-probe`, `consent-arm`, `consent-enter`, `consent-unseen`, `consent-tabspace`, `consent-tabearly` all passed.
Failing rows, none a close-guard failure:
- `IME layout active on ...` (2 per run): no Win32 IME file, see above.
- TaskDialog only, `sendinput-mouse` medium and high, both kinds (4 rows): "no rectangle for cancel". The rig finds the button by the
  UI Automation name "Cancel"; under the Japanese display language it is "キャンセル". The high control click did reach and cancel the
  dialog (`control-2-sendinput-mouse.json`: reached, answered). A rig label limit, not an IME effect.
- Toolkit only: the client-kill, S-F (rig panic) and S-G rows (13) were not run, by design: they need the rig-panic broker and the
  release broker was the subject.

**IME scenarios** (`ime-att1`, `m3-consent-ime`, both renderers, real input from high with the IME as the active layout; guest
phase `ime-attack`, `vm/guest/ccprobe.cs ime`): composition + Space candidates + Enter commit; Escape while composing; Alt+F4 while
composing; the IME keys (Convert, NonConvert, Kana, Kanji, Accept, ModeChange, ProcessKey, Eisuu, Katakana, Hiragana,
Hankaku, Zenkaku, Roman); Tab, Tab, Space while composing. For both renderers: nothing approved, no journal change, the uninstaller
did not run; scenarios 1, 2, 3, 5 ended as `consent_declined` (Cancel is the default and Enter, Escape, Alt+F4 and Space reach
it), scenario 4 left the dialog up and the rig's cleanup ended it as `consent_declined` (the IME keys alone do nothing).
**Limit:** the IME never went into composition. The input indicator stayed on "A" (direct input), the IME open status read 0
at every step, no composition or candidate window appeared, and the candidate and composition windows could not be observed.
Neither prompt has a text field, so the Kanji / ModeChange keys had no TSF focus to switch. So "Escape and Alt+F4 *while composing*" was
not exercised: the keys were delivered with the IME layout active and no composition. The run also lost its guest-side JSON
records: the laptop's E: filled (the 12 GB IME snapshot plus the working disk), the VM paused at the pack step, and
`rig-m3` could not copy `m3-sec.zip` out. What is kept are the rig's `M3S IMEATTACK` result lines for all ten scenarios in
`ime-att1.log` and the host screenshots in `ime-att1\`. The VM was recovered (`snapshot restore rig-base` after freeing 20 MB, the
IME snapshot deleted afterwards). A repeat needs about 15 GB free on E:, and a way to turn the IME on (for example a
text control in the rig client with focus first, then the prompt).

**Verdict:** FAIL none; PASS for "the IME layout cannot approve, close or get past either prompt" at the level exercised (matrix
+ keys); NOT shown: behaviour with an active composition.

## 3. Mixed-DPI placement (runs `dpi-td1`, `dpi-tk1`)

VirtualBox gave two monitors (`modifyvm --monitor-count 2` after the restore, `setvideomodehint` per display, `DisplaySwitch /extend`
in the guest). Windows accepted a per-monitor scale through `DisplayConfigSetDeviceInfo` (type -4): `\\.\DISPLAY1` 100 % at
(0,0) 1280x800 and `\\.\DISPLAY2` 125 % at (1280,0) 1024x768 (the mode hint for the second display was not applied; **150 % was not
offered** for a 1024x768 display, 125 % is its maximum). So VirtualBox does give per-monitor scaling, at two different scales.
The parent window is the rig client's window (`Purge.exe` of the rig, a 420x160 PerMonitorV2 window, the process named by `--parent`),
not the real UI. The real UI was not driven.

Four requests per renderer (parent on monitor, cursor on monitor): (0,1), (1,0), (0,0), (1,1); the dialog measured with
`GetWindowRect`, `GetDpiForWindow`, `MonitorFromWindow` (`dpi-measure-*.json`); scored with `cc-consent-score.ps1 -Mode dpi`:
17/17 rows for each renderer (`score-dpi-td.log`, `score-dpi-tk.log`).

| Renderer | Parent on | Cursor on | Dialog (physical) | Dialog DPI | Centring |
|---|---|---|---|---|---|
| TaskDialog | 100 % | 125 % | 572x281 | 96 | centred (dx 0, dy -1) |
| TaskDialog | 125 % | 100 % | 715x362 | 120 | clamped to the work area's left edge (centred would start 17 px left of the monitor) |
| toolkit | 100 % | 125 % | 620x414 | 96 | centred (0, 0) |
| toolkit | 125 % | 100 % | 775x518 | 120 | clamped to the work area (dx 46, dy 23) |

In every case the dialog opened on the monitor of Purge's window (not the cursor's), at that monitor's DPI (`GetDpiForWindow` equal to
the monitor's, awareness PerMonitorV2), inside its work area, with the same logical size at both scales (TaskDialog 572 x 281 / 289.6, toolkit
620 x 414 / 414.4; the 3 % TaskDialog height difference is text layout at 125 %). So the TaskDialog is re-laid out by comctl32 at `TDN_CREATED`
at the parent's DPI and the placement hook's native size was right on both. Not covered: moving a prompt across scales after it is
up, minimized or cloaked parents, 150 % and above, a third monitor.

## Failures and limits of the run
- First `sessiondata1` and the snapshot run `imesnap1` failed (a guestcontrol `shutdown /r` never restarted the guest: now an
  elevated agent job; the language-list check compared an array). Fixed in the rig; evidence of those runs is under `E:\...\sessiondata1`, `imesnap1`.
- E: on the laptop filled up during `ime-att1` (see above).
- `purge-engine.exe` in the PC's release folder carries the string `0.2.0-beta.5` and no `0.2.1` (the UI and broker carry `0.2.1`); the
  broker was the subject of every check, but the binary set is not verified to be exactly the 0.2.1 release.
