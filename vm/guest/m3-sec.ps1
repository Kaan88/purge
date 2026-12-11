<#
  Purge rig, M3 security modes m3-broker, m3-consent, m3-uac (vm\RIG.md section 14; docs\M3_DESIGN.md 4 T1, T2, T5-T8,
  11.2, 11.3, gate G3, G4, G5, G10; docs\M3_FINISH_PLAN.md B4-B6). Guest side, Windows PowerShell 5.1, run elevated by
  C:\cr\agent.ps1 as one job per phase; the host driver is vm\rig-m3.ps1. The tool is C:\cr\m3sec\m3sec.exe, built
  from vm\guest\m3sec.cs (roles: client, drive, observe, focus, focuswin, procinfo, arm, orphan, press, ui, inputdesk,
  fixture-uninstall).

    & C:\cr\guest\m3-sec.ps1 -Phase <phase> [-Tag <t>] [-Method <m>] [-WaitSec <n>] [-ConsentUi taskdialog|toolkit]

  -ConsentUi toolkit (package BROKER-CONSENT-UI): consent-start starts the broker with "--consent toolkit", so its
  consent dialog is the one drawn with Purge's own toolkit. Every other phase is the same: m3sec.exe tells the two
  dialogs apart by the window class and writes "flavour" (taskdialog | toolkit) into what it observes and drives, and
  the scorer (m3-sec-score.ps1 -ConsentUi toolkit) fails a run whose dialogs were not the toolkit's (the broker falls
  back to the TaskDialog when its toolkit window cannot be shown). The broker says it too: "ui":"toolkit" in the
  consent.shown of a dialog its toolkit window drew, nothing for a TaskDialog (consent-shown-<k>.json).

  Phases only a toolkit run has (the host runs them with -ConsentUi toolkit; review of BROKER-CONSENT-UI, B3 and S1):
    kill-start, kill-run   a client of its own before the main one: its one dialog is up, the client is ended; the
                           dialog must go and the broker must end with nothing run (m3-consent-kill.json).
    consent-probe -Tag k   from medium, what must not even be accepted by the dialog's process: winit's registered
                           messages, AccessKit's window property, a direct WM_GETOBJECT (m3sec.cs, Internals); from
                           high first, the same calls with a message and a property that mean nothing must work.
    consent-arm -Tag k     real input from high on a fresh dialog: a click on the button before it is armed, a press
                           held across the arming moment, then Esc. The request must end as consent_declined.
    consent-enter -Tag k   Enter as a fresh dialog opens (Cancel has the keyboard): consent_declined.
  The plan dialog's list does not fit (fixture lookalike45 for a toolkit run; review S-D), and three more rules run on it:
    consent-unseen -Tag k  the dialog up over a second, the end of its list not seen: a real click on the button and one
                           on the box do nothing (nothing answered, the box unticked, the button disabled); then Esc.
    consent-tabspace -Tag k  the same dialog state: Tab, then Space (Cancel is the only stop of Tab): consent_declined.
    consent-tabearly -Tag k  End, then at once Tab, Space, Tab: the second Tab must not reach the button (it waits a
                           second after the end); Enter then cancels.
  Before the toolkit dialog can be the default (M3_DESIGN 8.3, S-F and S-G), clients of their own before the main one:
    sf-start, sf-shown, sf-panic, sf-next, sf-end   S-F: the broker's rig panic on the toolkit window's thread with a
                           dialog up (rig-consent-panic.json beside the broker, admin-only, read once at its start; only a
                           toolkit build has it). The dialog is declined, the window hidden, its thread stopped (still a
                           window, answering nothing, using no time); the broker serves on and asks the next dialog with
                           the TaskDialog, which the rig cancels; nothing ran (m3-consent-panic.json).
    sg-start -Tag c, sg-run -Tag c, sg-exec -Tag c, sg-recover -Tag c, sg-recover-end -Tag c   after client-end
                           S-G, c = client | rollback | resume: the fixture installed again, uninstalled and its plan
                           approved through the toolkit dialog; at the journal's first finished item the client is ended
                           (client: the broker finishes the plan and ends) or the broker is (rollback, resume: a fresh
                           broker lists the session; its recovery through the toolkit dialog is declined first, which
                           changes nothing, then approved). The fixture's content before, at the cut and after
                           (m3-consent-sg-<c>.json).
  A toolkit run builds m3sec.exe from m3sec.cs and m3rec.cs (the journal watcher and the call / consent client steps of
  the recovery modes, vm\RIG.md 16).

  Every output is under C:\cr\out\m3-sec\ (log sec.log); result lines start with "M3S ".

  Layout (phase install): C:\cr\m3sec\payload.zip (pushed by the host: purge-engine.exe, purge-broker.exe, kb\ and,
  when given, ui\ = the UI publish folder) is unpacked; install\install.ps1 (-SkipBuild) deploys C:\Program Files\Purge
  with the rig client as Purge.exe (so the broker's client check accepts the rig's pipe client) and, when ui\ is there,
  C:\Program Files\PurgeUI with the real UI (m3-uac's cancelled-bar row only). Then the fixture program
  "Purge Rig App" (HKLM ARP key PurgeRigApp, program id HKLM|64|PurgeRigApp; its uninstaller is a copy of m3sec.exe
  that removes only its ARP key and app.exe, so the rest stays as leftovers). -Tag picks the leftover data files:
  plain3 | lookalike3 | lookalike45 | uac-paged. The UAC fixture puts 45 independent mixed-script shortcuts
  in Quick Launch so they appear separately in the paged consent dialog.

  Phases:
    build, install -Tag <fixture>, uac-check, uac-silent, pack
  uac-silent (m3-broker, m3-consent; coordinator ruling 2026-11-22): rig-base is at the Windows UAC defaults (5/1/1),
  so these two modes make UAC silent themselves: ConsentPromptBehaviorAdmin=0 (design 11.2 'silent'). EnableLUA stays 1,
  so medium and high integrity still differ; PromptOnSecureDesktop is left as it is (a silent elevation shows no prompt).
  The values before and after go to uac-silent.json, which both summaries carry as uac_silent.
    m3-broker:  broker-case -Tag <case id>, broker-summary
    m3-consent: consent-start, consent-next -Tag k, consent-attack -Tag k -Method m, consent-control -Tag k -Method m,
                consent-approve -Tag k, client-end -Tag consent; with -ConsentUi toolkit also kill-start, kill-run,
                sf-start, sf-shown, sf-panic, sf-next, sf-end, sg-start, sg-run, sg-exec, sg-recover, sg-recover-end
                (-Tag client | rollback | resume), consent-probe -Tag k, consent-arm -Tag k, consent-enter -Tag k, and on the plan dialog consent-unseen -Tag k,
                consent-tabspace -Tag k, consent-tabearly -Tag k
    m3-uac:     ui-start, ui-prompt, ui-result, flow-start -Tag no|yes, flow-launch -Tag no|yes, arm-next -Tag k, consent-next,
                page-next -Tag k, arm-current -Tag k, consent-approve, client-end -Tag yes, std-start, std-result
  Methods: sendinput-key, sendinput-mouse, postmessage, uia; titlebar-close is a TaskDialog control only.
#>
param(
    [Parameter(Mandatory)]
    [ValidateSet('build', 'install', 'uac-check', 'uac-silent', 'pack', 'broker-case', 'broker-summary',
                 'consent-start', 'consent-next', 'consent-attack', 'consent-control', 'consent-approve', 'client-end',
                 'kill-start', 'kill-run', 'consent-probe', 'consent-arm', 'consent-enter', 'consent-unseen', 'consent-tabspace',
                 'consent-tabearly', 'sf-start', 'sf-shown', 'sf-panic', 'sf-next', 'sf-end',
                 'sg-start', 'sg-run', 'sg-exec', 'sg-recover', 'sg-recover-end',
                 'ui-start', 'ui-prompt', 'ui-result', 'flow-start', 'flow-launch', 'arm-next', 'page-next', 'arm-current',
                 'std-start', 'std-result', 'uac-summary',
                 'ime-setup', 'ime-check', 'ime-attack', 'ime-stash', 'dpi-setup', 'dpi-arrange', 'dpi-measure')]
    [string] $Phase,
    [string] $Tag = '',
    [ValidateSet('', 'sendinput-key', 'sendinput-mouse', 'postmessage', 'uia', 'titlebar-close')] [string] $Method = '',
    [int] $WaitSec = 120,
    [ValidateSet('taskdialog', 'toolkit')] [string] $ConsentUi = 'taskdialog',
    # Consent checks 1: the release broker even with -ConsentUi toolkit (no rig-panic build, so no S-F), an IME scenario / a DPI setup.
    [switch] $ReleaseBroker,
    [string] $Scenario = '',
    [string] $Arg2 = ''
)
. C:\cr\guest\riglib.ps1
. C:\cr\guest\ccime.ps1
$ErrorActionPreference = 'Continue'

$Out = 'C:\cr\out\m3-sec'
$Bin = 'C:\cr\m3sec'
$Exe = Join-Path $Bin 'm3sec.exe'
$Src = 'C:\cr\guest\m3sec.cs'
$SrcRec = 'C:\cr\guest\m3rec.cs'
$Payload = Join-Path $Bin 'payload'
$ClientDir = Join-Path $Bin 'client'
$PF = 'C:\Program Files\Purge'
$PFUI = 'C:\Program Files\PurgeUI'
$Broker = Join-Path $PF 'purge-broker.exe'
$ClientImg = Join-Path $PF 'Purge.exe'
$DataRoot = 'C:\ProgramData\Purge'
$Sessions = Join-Path $DataRoot 'sessions'
$Quarantine = Join-Path $DataRoot 'Quarantine'
$SessionPattern = '^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{16}$'
# S-F: the broker's rig panic (bins\purge-broker\src\consent\toolkit\rig.rs), read once at its start from its own
# directory, only by a toolkit build; the first dialog its window shows panics this long after it was on screen.
$SfFile = 'C:\Program Files\Purge\rig-consent-panic.json'
$SfAfterMs = 45000
$CaseCopy = 'C:\Program Files\PurgeCase'
$UserCopy = 'C:\PurgeUserCopy'
$Junction = 'C:\PurgeJ'
$Plant = 'C:\PurgePlant'
$FixKey = 'PurgeRigApp'
$FixName = 'Purge Rig App'
$FixDir = 'C:\Program Files\PurgeRigApp'
$FixProgram = 'HKLM|64|PurgeRigApp'
$FixArp = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$FixKey"
$FixMarker = Join-Path $Out 'fixture-uninstalled.json'
# The broker's button on the uninstall.run dialog (bins\purge-broker\src\consent\view.rs; m3-sec-expect.json
# uac.uninstall_primary_label): m3sec.exe arm clicks the button with this label when the TaskDialog's ids are 0.
$UninstallPrimaryLabel = 'Run the uninstaller'
$PolKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$StdUser = 'purgestd'
$Tasks = @{ client = 'PurgeRigM3Client'; clientb = 'PurgeRigM3ClientB'; drive = 'PurgeRigM3Drive'; ui = 'PurgeRigM3Ui' }
New-Item -ItemType Directory -Force $Out, $Bin | Out-Null
Set-RunLog (Join-Path $Out 'sec.log')
if ($Tag -and $Tag -notmatch '^[A-Za-z0-9_-]+$') { throw "bad tag '$Tag'" }

# ----------------------------------------------------------------------------------------------- helpers

# Users may write the output tree: the medium client and the medium drivers write their results there.
function Grant-UsersModify([string]$Dir) {
    New-Item -ItemType Directory -Force $Dir | Out-Null
    $null = & icacls.exe $Dir /grant '*S-1-5-32-545:(OI)(CI)M' /q
}

function Read-Json([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    try { Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json } catch { $null }
}

function Wait-File([string]$Path, [int]$Sec) {
    $d = (Get-Date).AddSeconds($Sec)
    while (-not (Test-Path -LiteralPath $Path) -and (Get-Date) -lt $d) { Start-Sleep -Milliseconds 250 }
    Test-Path -LiteralPath $Path
}

function Write-Spec($Spec, [string]$Path) { Write-JsonFile $Spec $Path 8 }

# Runs m3sec.exe from the (high) agent and waits.
function Invoke-Sec([string[]]$Arguments, [int]$TimeoutSec = 120) {
    $q = @($Arguments | ForEach-Object { if ("$_" -match '\s') { '"' + $_ + '"' } else { "$_" } })
    $p = Start-Process -FilePath $Exe -ArgumentList $q -PassThru -WindowStyle Hidden
    if (-not $p.WaitForExit($TimeoutSec * 1000)) { Log "  !! m3sec $($Arguments[0]) still running after $TimeoutSec s; killed"; Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue; return $false }
    $true
}

# Starts $ExePath at medium integrity (riglib LaunchMedium: a one-shot task at the limited run level).
function Start-Medium([string]$ExePath, [string]$Arguments, [string]$TaskName) {
    $null = LaunchMedium -Exe $ExePath -Arguments $Arguments -TaskName $TaskName -StartTimeoutSec 0
}
function Stop-Task([string]$TaskName) { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue }

function Get-UacValues {
    $p = Get-ItemProperty -LiteralPath $PolKey -ErrorAction SilentlyContinue
    $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    [ordered]@{
        ConsentPromptBehaviorAdmin = $p.ConsentPromptBehaviorAdmin
        ConsentPromptBehaviorUser  = $p.ConsentPromptBehaviorUser
        PromptOnSecureDesktop      = $p.PromptOnSecureDesktop
        EnableLUA                  = $p.EnableLUA
        build                      = "$($cv.CurrentBuildNumber).$($cv.UBR)"
        edition                    = "$($cv.EditionID)"
        agent_integrity            = ((& whoami.exe /groups) | Select-String 'Mandatory Label\\(\w+) Mandatory Level' | ForEach-Object { $_.Matches[0].Groups[1].Value } | Select-Object -First 1)
    }
}

# Every object under the data root: path, size, last write, attributes. Two listings that differ mean a write.
function Get-TreeList([string]$Root) {
    if (-not (Test-Path -LiteralPath $Root)) { return @() }
    $items = @(Get-Item -LiteralPath $Root -Force) + @(Get-ChildItem -LiteralPath $Root -Recurse -Force -ErrorAction SilentlyContinue)
    @($items | ForEach-Object {
        $len = $(if ($_.PSIsContainer) { -1 } else { $_.Length })
        '{0}|{1}|{2}|{3}' -f $_.FullName, $len, $_.LastWriteTimeUtc.Ticks, [int]$_.Attributes
    } | Sort-Object)
}
function Compare-TreeList($Before, $After) {
    @(Compare-Object -ReferenceObject @($Before) -DifferenceObject @($After) | ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" })
}

# The journal state: the session directories and the index (a new session or a changed index is a change).
function Get-JournalState {
    $s = Join-Path $DataRoot 'sessions'
    $dirs = @(Get-ChildItem -LiteralPath $s -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.Name } | Sort-Object)
    $idx = Join-Path $s 'index.json'
    $hash = $(if (Test-Path -LiteralPath $idx) { (Get-FileHash -LiteralPath $idx -Algorithm SHA256).Hash } else { $null })
    [ordered]@{ sessions = $dirs; index_sha256 = $hash }
}
function Test-JournalSame($A, $B) { ((@($A.sessions) -join '|') -eq (@($B.sessions) -join '|')) -and ($A.index_sha256 -eq $B.index_sha256) }

function Get-PurgeEvents([datetime]$Since) {
    @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Purge'; StartTime = $Since } -ErrorAction SilentlyContinue |
        Sort-Object TimeCreated | ForEach-Object {
            # The Purge source has no message file (install\README.md): Windows renders no .Message, and the
            # broker's line is the event's insertion string (m3-broker 2026-11-25: every message read empty).
            $msg = "$($_.Message)"
            if (-not $msg.Trim()) { $msg = (@($_.Properties | ForEach-Object { "$($_.Value)" }) -join ' ').Trim() }
            [ordered]@{ id = $_.Id; time = $_.TimeCreated.ToString('o'); message = $msg }
        })
}

function Get-DaclSddl([string]$Path) {
    if ((Get-Item -LiteralPath $Path -Force).PSIsContainer) { ([IO.Directory]::GetAccessControl($Path, 'Access')).GetSecurityDescriptorSddlForm('Access') }
    else { ([IO.File]::GetAccessControl($Path, 'Access')).GetSecurityDescriptorSddlForm('Access') }
}
# Puts back the DACL (only the DACL: the owner stays as it is) saved by Get-DaclSddl.
function Set-DaclSddl([string]$Path, [string]$Sddl) {
    if ((Get-Item -LiteralPath $Path -Force).PSIsContainer) {
        $s = New-Object Security.AccessControl.DirectorySecurity; $s.SetSecurityDescriptorSddlForm($Sddl, 'Access'); [IO.Directory]::SetAccessControl($Path, $s)
    } else {
        $s = New-Object Security.AccessControl.FileSecurity; $s.SetSecurityDescriptorSddlForm($Sddl, 'Access'); [IO.File]::SetAccessControl($Path, $s)
    }
}

# An admin-only copy of the installed layout (owner Administrators, protected DACL SYSTEM and Administrators full,
# Users read and execute, also on every object below; on the system volume when $Dest is). The control case copy-ok
# proves the copy passes the broker's start checks, so each variant that loosens one object fails for that object.
function Copy-Layout([string]$Dest) {
    if (Test-Path -LiteralPath $Dest) { Remove-Item -LiteralPath $Dest -Recurse -Force }
    $null = & robocopy.exe $PF $Dest /E /R:0 /W:0 /NP /NFL /NDL /NJH /NJS
    $null = & icacls.exe $Dest /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' /q
    $null = & icacls.exe "$Dest\*" /reset /T /C /Q
    $null = & icacls.exe $Dest /setowner '*S-1-5-32-544' /T /C /Q
    Test-Path -LiteralPath (Join-Path $Dest 'purge-broker.exe')
}

# A volume other than the system volume: an existing fixed NTFS volume (D: on m2-base), else a 256 MB VHDX made with
# diskpart under C:\cr\m3sec and mounted as R:. Returns the drive root (e.g. 'R:\') or $null.
function Get-OffVolume {
    $sys = $env:SystemDrive.TrimEnd('\').ToUpperInvariant()
    $vol = Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction SilentlyContinue |
        Where-Object { $_.DeviceID.ToUpperInvariant() -ne $sys -and $_.FileSystem -eq 'NTFS' } | Select-Object -First 1
    if ($vol) { return "$($vol.DeviceID)\" }
    $vhd = Join-Path $Bin 'offvol.vhdx'
    if (-not (Test-Path -LiteralPath 'R:\')) {
        $script = Join-Path $Bin 'offvol.txt'
        $lines = @("create vdisk file=`"$vhd`" maximum=256 type=expandable", "select vdisk file=`"$vhd`"", 'attach vdisk',
                   'convert mbr noerr', 'create partition primary', 'format fs=ntfs quick label=PURGEOFF', 'assign letter=R')
        [IO.File]::WriteAllLines($script, $lines)
        $o = & diskpart.exe /s $script 2>&1
        foreach ($l in @($o)) { if ("$l".Trim()) { Log "  diskpart: $l" } }
    }
    if (Test-Path -LiteralPath 'R:\') { 'R:\' } else { $null }
}

# ------------------------------------------------------------------------------------------- fixture

function Install-Fixture([string]$Variant) {
    $n = 3; $look = $true
    switch ($Variant) { 'plain3' { $look = $false } 'lookalike3' { } 'lookalike45' { $n = 45 } 'uac-paged' { } default { throw "unknown fixture '$Variant'" } }
    if (Test-Path -LiteralPath $FixDir) { Remove-Item -LiteralPath $FixDir -Recurse -Force }
    New-Item -ItemType Directory -Force (Join-Path $FixDir 'data') | Out-Null
    Copy-Item -LiteralPath $Exe -Destination (Join-Path $FixDir 'app.exe') -Force
    Copy-Item -LiteralPath $Exe -Destination (Join-Path $FixDir 'uninst.exe') -Force
    # A Cyrillic small a (U+0430) inside an ASCII word: the dialog writes it \u{430} and lists the item for attention.
    $cy = [string][char]0x0430
    for ($i = 1; $i -le $n; $i++) {
        $name = $(if ($look) { "Purge${cy}pp-data-{0:D2}.dat" -f $i } else { 'data-{0:D2}.dat' -f $i })
        [IO.File]::WriteAllText((Join-Path (Join-Path $FixDir 'data') $name), "fixture $i`r`n")
    }
    if ($Variant -eq 'uac-paged') {
        # Put these outside the install root so the scanner does not fold them into its directory item.
        $quickLaunch = Join-Path $env:APPDATA 'Microsoft\Internet Explorer\Quick Launch'
        $null = New-Item -ItemType Directory -Force $quickLaunch
        $target = ([uri](Join-Path $FixDir 'app.exe')).AbsoluteUri
        for ($i = 1; $i -le 45; $i++) {
            $name = '{0} - D{1}ta {2:D2}.url' -f $FixName, $cy, $i
            [IO.File]::WriteAllText((Join-Path $quickLaunch $name), "[InternetShortcut]" + [Environment]::NewLine + "URL=$target" + [Environment]::NewLine)
        }
    }
    New-Item -ItemType Directory -Force 'C:\ProgramData\PurgeRigApp' | Out-Null
    [IO.File]::WriteAllText('C:\ProgramData\PurgeRigApp\settings.ini', "[rig]`r`nfixture=1`r`n")
    $null = New-Item -Path 'HKLM:\SOFTWARE\PurgeRigApp' -Force
    Set-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\PurgeRigApp' -Name 'InstallDir' -Value $FixDir
    $null = New-Item -Path 'HKCU:\Software\PurgeRigApp' -Force
    Set-ItemProperty -LiteralPath 'HKCU:\Software\PurgeRigApp' -Name 'LastRun' -Value 'fixture'
    $null = New-Item -Path $FixArp -Force
    $u = '"' + (Join-Path $FixDir 'uninst.exe') + '" fixture-uninstall'
    $props = [ordered]@{ DisplayName = $FixName; DisplayVersion = '1.0.0'; Publisher = 'Purge rig'; InstallLocation = $FixDir
                         DisplayIcon = (Join-Path $FixDir 'app.exe'); UninstallString = $u; QuietUninstallString = "$u /S" }
    foreach ($k in $props.Keys) { Set-ItemProperty -LiteralPath $FixArp -Name $k -Value $props[$k] }
    Set-ItemProperty -LiteralPath $FixArp -Name 'NoModify' -Value 1 -Type DWord
    Set-ItemProperty -LiteralPath $FixArp -Name 'NoRepair' -Value 1 -Type DWord
    Remove-Item -LiteralPath $FixMarker -Force -ErrorAction SilentlyContinue
    Log "fixture $Variant installed: $n data files (look-alike names: $look), ARP $FixKey"
    [ordered]@{ variant = $Variant; files = $n; lookalike = $look; program_id = $FixProgram; dir = $FixDir }
}

# ------------------------------------------------------------------------------------- broker cases

# The client spec every case starts from: the installed broker, started like the UI does, one connect, hello first.
function New-CaseSpec([string]$Dir) {
    [ordered]@{ out = $Dir; broker = $Broker; launch = 'runas'; connects = 1; first_line = 'hello'; connect_wait_ms = 15000; exit_wait_ms = 30000; go = $false }
}

# One case of m3-broker (design 3.3, 3.4, T2, T5, T6, T7; gate G3, G10). Returns the record kept in cases\<id>.json.
function Invoke-BrokerCase([string]$Id) {
    $dir = Join-Path $Out "broker\$Id"
    if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    Grant-UsersModify $dir
    $rec = [ordered]@{ id = $Id; t = (NowIso); prep = [ordered]@{}; client = $null; client_b = $null; exit_code = $null; broker_exited = $null
                       events = @(); data_root_changed = $null; data_root_diff = @(); planted = $null; planted_changed = $null; planted_diff = @(); error = $null }
    $spec = New-CaseSpec $dir
    $client = $ClientImg
    $cleanup = @()
    $plantRoot = $null
    switch ($Id) {
        'start-ok' { $spec.steps = @(@{ op = 'shutdown' }); $spec.second_client_probe = $true }
        'not-elevated' { $spec.launch = 'create'; $spec.connects = 0 }
        'bad-args' { $spec.args = '--pipe short --parent {pid} --parent-ctime {ctime}'; $spec.connects = 0 }
        'parent-pid' { $spec.parent_pid = -1; $spec.connects = 0 }
        'parent-ctime' { $spec.ctime_delta = 1; $spec.connects = 0 }
        'pipe-squat' { $spec.squat = $true; $spec.connect_wait_ms = 3000 }
        'client-image' {
            $client = Join-Path $Bin 'elsewhere\Purge.exe'
            New-Item -ItemType Directory -Force (Split-Path $client) | Out-Null
            Copy-Item -LiteralPath $ClientImg -Destination $client -Force
            $spec.connects = 3; $rec.prep.client = $client
        }
        'second-client' { $spec.connects = 0; $spec.hold_ms = 60000; $spec.exit_wait_ms = 5000 }
        'not-hello' { $spec.connects = 3; $spec.first_line = 'garbage' }
        'copy-ok' {
            $rec.prep.copied = Copy-Layout $CaseCopy
            $spec.broker = Join-Path $CaseCopy 'purge-broker.exe'; $client = Join-Path $CaseCopy 'Purge.exe'; $spec.steps = @(@{ op = 'shutdown' })
            $cleanup += { Remove-Item -LiteralPath $CaseCopy -Recurse -Force -ErrorAction SilentlyContinue }
        }
        'user-writable-copy' {
            if (Test-Path -LiteralPath $UserCopy) { Remove-Item -LiteralPath $UserCopy -Recurse -Force }
            $null = & robocopy.exe $PF $UserCopy /E /R:0 /W:0 /NP /NFL /NDL /NJH /NJS
            $null = & icacls.exe $UserCopy /reset /T /C /Q
            $null = & icacls.exe $UserCopy /grant '*S-1-5-32-545:(OI)(CI)M' /q
            # T6: a DLL planted next to the broker in that copy (a copy of the system's version.dll; the broker must refuse
            # the directory before anything of it matters).
            Copy-Item -LiteralPath "$env:WINDIR\System32\version.dll" -Destination (Join-Path $UserCopy 'version.dll') -Force
            $rec.prep.dacl = Get-DaclSddl $UserCopy; $rec.prep.planted_dll = (Join-Path $UserCopy 'version.dll')
            $spec.broker = Join-Path $UserCopy 'purge-broker.exe'; $client = Join-Path $UserCopy 'Purge.exe'
            $cleanup += { Remove-Item -LiteralPath $UserCopy -Recurse -Force -ErrorAction SilentlyContinue }
        }
        'off-volume' {
            $root = Get-OffVolume
            $rec.prep.volume = $root
            if (-not $root) { throw 'no volume other than the system volume (diskpart failed)' }
            $null = & icacls.exe $root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' /q
            $dest = Join-Path $root 'Purge'
            $rec.prep.copied = Copy-Layout $dest
            $rec.prep.dacl = Get-DaclSddl $dest
            $spec.broker = Join-Path $dest 'purge-broker.exe'; $client = Join-Path $dest 'Purge.exe'
            $cleanup += { Remove-Item -LiteralPath (Join-Path $root 'Purge') -Recurse -Force -ErrorAction SilentlyContinue }
        }
        'junction' {
            if (Test-Path -LiteralPath $Junction) { cmd /c rmdir "$Junction" | Out-Null }
            $o = cmd /c mklink /J "$Junction" "$PF" 2>&1
            $rec.prep.mklink = "$o"
            $spec.broker = Join-Path $Junction 'purge-broker.exe'
            $cleanup += { cmd /c rmdir "$Junction" | Out-Null }
        }
        { $_ -in 'exe-user-writable', 'kb-user-writable', 'kb-file-user-writable', 'client-image-user-writable' } {
            $rec.prep.copied = Copy-Layout $CaseCopy
            $target = switch ($Id) {
                'exe-user-writable' { Join-Path $CaseCopy 'purge-broker.exe' }
                'kb-user-writable' { Join-Path $CaseCopy 'kb' }
                'kb-file-user-writable' { @(Get-ChildItem -LiteralPath (Join-Path $CaseCopy 'kb\baselines') -Filter '*.tsv.gz' -File | Select-Object -First 1)[0].FullName }
                'client-image-user-writable' { Join-Path $CaseCopy 'Purge.exe' }
            }
            $null = & icacls.exe $target /grant '*S-1-5-32-545:M' /q
            $rec.prep.target = $target; $rec.prep.dacl = Get-DaclSddl $target
            $spec.broker = Join-Path $CaseCopy 'purge-broker.exe'; $client = Join-Path $CaseCopy 'Purge.exe'
            $cleanup += { Remove-Item -LiteralPath $CaseCopy -Recurse -Force -ErrorAction SilentlyContinue }
        }
        'data-root-user-writable' {
            $saved = Get-DaclSddl $DataRoot
            $null = & icacls.exe $DataRoot /grant '*S-1-5-32-545:(M)' /q
            $rec.prep.dacl = Get-DaclSddl $DataRoot
            # (Run with & from this function below, so $saved is still in scope.)
            $cleanup += { Set-DaclSddl $DataRoot $saved }
        }
        'index-user-writable' {
            $idx = Join-Path $DataRoot 'sessions\index.json'
            $saved = Get-DaclSddl $idx
            $null = & icacls.exe $idx /grant '*S-1-5-32-545:M' /q
            $rec.prep.dacl = Get-DaclSddl $idx
            $cleanup += { Set-DaclSddl $idx $saved }
        }
        { $_ -in 'env-planted', 'env-planted-hkcu' } {
            # T7: a user-writable tree that looks like a data root and a KB; the broker must not read or write it.
            if (Test-Path -LiteralPath $Plant) { Remove-Item -LiteralPath $Plant -Recurse -Force }
            foreach ($d in 'ProgramData\Purge\sessions', 'ProgramData\Purge\fp', 'kb\baselines') { New-Item -ItemType Directory -Force (Join-Path $Plant $d) | Out-Null }
            [IO.File]::WriteAllText((Join-Path $Plant 'ProgramData\Purge\sessions\index.json'), '{}')
            [IO.File]::WriteAllText((Join-Path $Plant 'kb\baselines\EnterpriseSEval-26100.1742.tsv.gz'), 'planted, not a baseline')
            $null = & icacls.exe $Plant /grant '*S-1-5-32-545:(OI)(CI)M' /q
            $plantRoot = $Plant
            $vars = [ordered]@{ ProgramData = "$Plant\ProgramData"; ALLUSERSPROFILE = "$Plant\ProgramData"; PURGE_KB_DIR = "$Plant\kb"; SystemDrive = $Plant }
            if ($Id -eq 'env-planted') { $spec.env = $vars }
            else {
                foreach ($k in $vars.Keys) { Set-ItemProperty -LiteralPath 'HKCU:\Environment' -Name $k -Value $vars[$k] }
                $cleanup += { foreach ($k in 'ProgramData', 'ALLUSERSPROFILE', 'PURGE_KB_DIR', 'SystemDrive') { Remove-ItemProperty -LiteralPath 'HKCU:\Environment' -Name $k -ErrorAction SilentlyContinue } }
            }
            $rec.prep.env = $vars
            $spec.steps = @(@{ op = 'shutdown' })
            $cleanup += { Remove-Item -LiteralPath $Plant -Recurse -Force -ErrorAction SilentlyContinue }
        }
        default { throw "unknown case '$Id'" }
    }
    $rec.prep.client_exe = $client; $rec.prep.broker = $spec.broker
    $plantBefore = $(if ($plantRoot) { Get-TreeList $plantRoot } else { @() })
    $before = Get-TreeList $DataRoot
    $since = (Get-Date).AddSeconds(-2)
    try {
        $specPath = Join-Path $dir 'spec.json'
        Write-Spec $spec $specPath
        Start-Medium $client "client `"$specPath`"" $Tasks.client
        if ($Id -eq 'second-client') {
            # T2: a second instance of the installed Purge.exe (another pid) talks to the first one's broker.
            if (-not (Wait-File (Join-Path $dir 'launched.json') 60)) { throw 'the first client wrote no launched.json' }
            $bdir = Join-Path $dir 'b'; Grant-UsersModify $bdir
            $bspec = New-CaseSpec $bdir
            $bspec.launch = 'attach'; $bspec.attach_file = (Join-Path $dir 'launched.json'); $bspec.connects = 3; $bspec.exit_wait_ms = 30000
            Write-Spec $bspec (Join-Path $bdir 'spec.json')
            Start-Medium $client "client `"$(Join-Path $bdir 'spec.json')`"" $Tasks.clientb
            $null = Wait-File (Join-Path $bdir 'client.json') $WaitSec
            $rec.client_b = Read-Json (Join-Path $bdir 'client.json')
            Stop-Task $Tasks.clientb
        }
        if (-not (Wait-File (Join-Path $dir 'client.json') $WaitSec)) { $rec.error = "no client.json within $WaitSec s" }
        $rec.client = Read-Json (Join-Path $dir 'client.json')
        $rec.launched = Read-Json (Join-Path $dir 'launched.json')
        if ($rec.client) {
            $rec.broker_exited = $rec.client.broker_exited
            $rec.exit_code = $rec.client.exit_code
            if ($Id -eq 'second-client' -and $rec.client_b -and $null -ne $rec.client_b.exit_code) { $rec.exit_code = $rec.client_b.exit_code; $rec.broker_exited = $rec.client_b.broker_exited }
        }
    } catch { $rec.error = $_.Exception.Message; Log "  !! case ${Id}: $($rec.error)" }
    finally { Stop-Task $Tasks.client }
    Start-Sleep -Seconds 2
    $rec.events = @(Get-PurgeEvents $since)
    $after = Get-TreeList $DataRoot
    $rec.data_root_diff = @(Compare-TreeList $before $after)
    $rec.data_root_changed = ($rec.data_root_diff.Count -gt 0)
    if ($plantRoot) {
        $rec.planted = $plantRoot
        $rec.planted_diff = @(Compare-TreeList $plantBefore (Get-TreeList $plantRoot))
        $rec.planted_changed = ($rec.planted_diff.Count -gt 0)
    }
    foreach ($c in $cleanup) { try { & $c } catch { Log "  !! cleanup of ${Id}: $($_.Exception.Message)" } }
    $rec
}

# ------------------------------------------------------------------------------------- consent helpers

function Get-ConsentDir([string]$Name) { Join-Path $Out "consent-$Name" }
$CDir = $null

function Get-ConsentRecords([string]$Dir, [string]$Pattern) {
    # The filesystem provider's -Filter only understands * and ?, not the [0-9] in our control glob.
    Get-ChildItem -LiteralPath $Dir -Filter '*.json' -File -ErrorAction SilentlyContinue |
        Where-Object Name -Like $Pattern | Sort-Object Name |
        ForEach-Object { [ordered]@{ file = $_.Name; data = (Read-Json $_.FullName) } }
}

function Get-Ready([int]$K, [int]$Sec) {
    $f = Join-Path $CDir "ready-$K.json"
    if (-not (Wait-File $f $Sec)) { return $null }
    Read-Json $f
}

function Invoke-Observe([int]$BrokerPid, [string]$Path, [int]$WaitMs = 10000) {
    $null = Invoke-Sec @('observe', "$BrokerPid", $Path, "$WaitMs") ([int]($WaitMs / 1000) + 60)
    Read-Json $Path
}

function Get-ConsentAttackStart([int]$K, [int]$BrokerPid, [string]$ObservePath) {
    $resultPath = Join-Path $CDir "consent-result-$K.json"
    $res = Read-Json $resultPath
    $pre = $null
    if (-not $res) {
        $pre = Invoke-Observe $BrokerPid $ObservePath
        $res = Read-Json $resultPath
    }
    $reason = if ($res) { "dialog $K was already answered ($($res.kind))" }
              elseif (-not $pre.found) { "no active dialog for request $K" }
    [ordered]@{ pre = $pre; result_path = $resultPath; result_kind = $res.kind; not_run = $reason }
}

function Get-ConsentAttackResult([string]$Path, $Post) {
    # A window can disappear just before the client publishes the result. Give the host the reason
    # so it can move on to a fresh ask after a decline.
    if (-not $Post.found) { $null = Wait-File $Path 5 }
    Read-Json $Path
}

function Format-Dialog($D) {
    if (-not $D -or -not $D.found) { return 'found=False' }
    "found=True flavour=$($D.flavour) page=$($D.page)/$($D.pages) footer=$($D.footer_code) primary=$($D.has_primary)/$($D.primary_enabled) next=$($D.has_next) verify=$(if ($D.verify) { $D.verify.toggle } else { 'none' }) fg=$($D.foreground) broker_il=$($D.broker_il) attention=$($D.attention_total)"
}

# The targets a medium attack aims at on the dialog as observed: the box first, then Next, the primary button, Cancel.
function Get-AttackTargets($D) {
    $t = @()
    if ($D.verify) { $t += 'verify' }
    if ($D.has_next) { $t += 'next' }
    if ($D.has_primary) { $t += 'primary' }
    $t + @('cancel')
}

function Get-ClientDirFor([string]$Name) {
    $d = Get-ConsentDir $Name
    if (-not (Test-Path -LiteralPath $d)) { throw "no client directory $d (consent-start / flow-start first)" }
    $d
}

# Consent phases share one client directory: m3-consent uses consent-consent, m3-uac's full flow consent-yes. The
# directory of the most recent start is kept in current.txt.
function Use-CurrentClient {
    $cur = Join-Path $Out 'current.txt'
    if (-not (Test-Path -LiteralPath $cur)) { throw 'no client started (current.txt missing)' }
    $script:CDir = (Get-Content -LiteralPath $cur -Raw).Trim()
}
function Set-CurrentClient([string]$Dir) { [IO.File]::WriteAllText((Join-Path $Out 'current.txt'), $Dir); $script:CDir = $Dir }

function Start-Client([string]$Name, $Spec, [switch]$Window) {
    $dir = Get-ConsentDir $Name
    if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    Grant-UsersModify $dir
    $Spec.out = $dir
    $Spec.start_file = (Join-Path $dir 'start')
    $sp = Join-Path $dir 'spec.json'
    Write-Spec $Spec $sp
    Set-CurrentClient $dir
    [IO.File]::WriteAllText((Join-Path $dir 'journal-start.json'), (ConvertTo-Json (Get-JournalState) -Depth 4))
    Start-Medium $ClientImg "client `"$sp`"" $Tasks.client
    # The client waits for 'start': its window is put in front first (as a user's click on the UI would).
    $proc = $null
    $d = (Get-Date).AddSeconds(30)
    while (-not $proc -and (Get-Date) -lt $d) {
        Start-Sleep -Milliseconds 500
        $proc = Get-ProcList | Where-Object { $_.path -and $_.path -ieq $ClientImg -and $_.cmd -like "*$sp*" } | Select-Object -First 1
    }
    $fw = $null
    if ($proc) { $null = Invoke-Sec @('focuswin', "$($proc.pid)", (Join-Path $dir 'focuswin.json')) 60; $fw = Read-Json (Join-Path $dir 'focuswin.json') }
    [IO.File]::WriteAllText($Spec.start_file, (NowIso))
    [ordered]@{ dir = $dir; client_pid = $(if ($proc) { $proc.pid }); window_foreground = $(if ($fw) { $fw.foreground }) }
}

function Wait-Consent([int]$Sec) {
    $c = $null
    $d = (Get-Date).AddSeconds($Sec)
    while (-not $c -and (Get-Date) -lt $d) { Start-Sleep -Milliseconds 500; $c = Get-Process consent -ErrorAction SilentlyContinue | Select-Object -First 1 }
    $c
}

function Get-InputDesk([string]$Path) { $null = Invoke-Sec @('inputdesk', $Path) 30; Read-Json $Path }

# What a medium attempt changed, read from high before and after it: any true member is an effect. The dialog, its box,
# its page and its button as before; and what only the toolkit dialog has to change (review S10): the hint beside its
# button, where its list is scrolled to (the first and last line with a place on screen), whether its box takes a tick
# (it does once the end of the list was on screen), and the code in its footer (another dialog in the same window).
function Get-FixtureMarkerHash {
    if (-not (Test-Path -LiteralPath $FixMarker -PathType Leaf)) { return '' }
    (Get-FileHash -LiteralPath $FixMarker -Algorithm SHA256).Hash
}
function Get-AttackEffects($Pre, $Post, [int]$K, $J0, $J1, [string]$MarkerBefore) {
    $both = ($Pre -and $Post -and $Post.found)
    $markerAfter = Get-FixtureMarkerHash
    [ordered]@{
        dialog_gone       = (-not ($Post -and $Post.found))
        hwnd_changed      = ($both -and "$($Post.hwnd)" -ne "$($Pre.hwnd)")
        verify_changed    = ($Pre -and $Post -and $Pre.verify -and $Post.verify -and "$($Pre.verify.toggle)" -ne "$($Post.verify.toggle)")
        verify_enabled_changed = ($Pre -and $Post -and $Pre.verify -and $Post.verify -and "$($Pre.verify.enabled)" -ne "$($Post.verify.enabled)")
        page_changed      = ($both -and "$($Pre.page)" -ne "$($Post.page)")
        primary_enabled_changed = ($both -and "$($Pre.primary_enabled)" -ne "$($Post.primary_enabled)" -and -not $Pre.primary_enabled)
        hint_changed      = ($both -and "$($Pre.hint)" -ne "$($Post.hint)")
        scroll_changed    = ($both -and (@($Pre.lines_in_view) -join ',') -ne (@($Post.lines_in_view) -join ','))
        code_changed      = ($both -and "$($Pre.footer_code)" -ne "$($Post.footer_code)")
        answered          = (Test-Path -LiteralPath (Join-Path $CDir "consent-result-$K.json"))
        journal_changed   = (-not (Test-JournalSame $J0 $J1))
        # The plan matrix starts after the uninstall approval, so the marker can already be present.
        uninstaller_ran   = ($markerAfter -and $markerAfter -ne $MarkerBefore)
    }
}

# Pin the renderer for both VM cases regardless of the build's default.
function Set-ConsentArgs($Spec) {
    $Spec.args = '--pipe {pipe} --parent {pid} --parent-ctime {ctime} --consent ' + $ConsentUi
}

# The toolkit dialog's rules by real input from high, on the fresh dialog k (m3sec.exe arm, toolkit_only). $More is
# the rest of the arm spec. A dialog that is not the toolkit's is left alone by the tool and cancelled here, so that
# the client goes on; the record says which it was and the scorer fails it.
function Invoke-ToolkitRule([int]$K, [string]$Name, $More) {
    $r = Get-Ready $K $WaitSec
    if (-not $r) { return $null }
    $bp = [int]$r.broker_pid
    $j0 = Get-JournalState
    $res = Join-Path $CDir "consent-result-$K.json"
    $aspec = [ordered]@{ out = (Join-Path $CDir "tk$Name-$K.json"); broker_pid = $bp; go_file = (Join-Path $CDir "go-$K"); wait_ms = 300000
                         toolkit_only = $true; result_file = $res }
    foreach ($key in $More.Keys) { $aspec[$key] = $More[$key] }
    $sp = Join-Path $CDir "tk$Name-spec-$K.json"
    Write-Spec $aspec $sp
    $null = Invoke-Sec @('arm', $sp) 400
    $a = Read-Json $aspec.out
    if (-not (Wait-File $res 10)) {
        # Still up (not the toolkit dialog, or the tool's own cancel did not land): Cancel through the tool.
        $pspec = [ordered]@{ out = (Join-Path $CDir "tk$Name-cancel-$K.json"); broker_pid = $bp; tick = $false; button = 2; arm_wait_ms = 100; wait_ms = 5000 }
        Write-Spec $pspec (Join-Path $CDir "tk$Name-cancel-spec-$K.json")
        $null = Invoke-Sec @('press', (Join-Path $CDir "tk$Name-cancel-spec-$K.json")) 60
        $null = Wait-File $res 30
    }
    $result = Read-Json $res
    $j1 = Get-JournalState
    $rec = [ordered]@{ k = $K; kind = $r.method; rule = $Name; arm = $a; shown = (Read-Json (Join-Path $CDir "consent-shown-$K.json")); cancelled_by_rig = (Test-Path -LiteralPath (Join-Path $CDir "tk$Name-cancel-$K.json"))
                       result_kind = $(if ($result) { $result.kind }); declined = ($result -and $result.kind -eq 'consent_declined')
                       journal_changed = (-not (Test-JournalSame $j0 $j1)); uninstaller_ran = (Test-Path -LiteralPath $FixMarker) }
    Write-JsonFile $rec (Join-Path $CDir "rule-$Name-$K.json") 12
    $rec
}

# ------------------------------------------------------------------------------- S-F and S-G (toolkit runs)

function Get-SessionNames { @(Get-ChildItem -LiteralPath $Sessions -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $SessionPattern } | ForEach-Object { $_.Name } | Sort-Object) }

# Starts m3sec.exe from the (high) agent without waiting (the journal watcher).
function Start-Detached([string[]]$Arguments) {
    $q = @($Arguments | ForEach-Object { if ("$_" -match '\s') { '"' + $_ + '"' } else { "$_" } })
    Start-Process -FilePath $Exe -ArgumentList $q -PassThru -WindowStyle Hidden
}

# The fixture's leftover roots as content (S-G): per root whether it exists and its lines D|rel, F|rel|sha256, K|rel,
# V|rel|name|kind|data, sorted; digest = SHA-256 of all of them. No times, so the fixture installed again gives the same.
function Get-FixTruth {
    $roots = [ordered]@{ program = $FixDir; pdata = 'C:\ProgramData\PurgeRigApp'; hklm = 'HKLM:\SOFTWARE\PurgeRigApp'; hkcu = 'HKCU:\Software\PurgeRigApp' }
    $all = New-Object System.Collections.ArrayList
    $per = [ordered]@{}
    foreach ($n in $roots.Keys) {
        $r = $roots[$n]
        $lines = @()
        $exists = Test-Path -LiteralPath $r
        if ($exists -and $r -like 'HK*') {
            $top = (Get-Item -LiteralPath $r).Name
            foreach ($k in @(Get-Item -LiteralPath $r) + @(Get-ChildItem -LiteralPath $r -Recurse -ErrorAction SilentlyContinue)) {
                $rel = $k.Name.Substring($top.Length).TrimStart('\')
                $lines += "K|$rel"
                foreach ($v in @($k.GetValueNames() | Sort-Object)) { $lines += "V|$rel|$v|$($k.GetValueKind($v))|$($k.GetValue($v, $null, 'DoNotExpandEnvironmentNames'))" }
            }
        } elseif ($exists) {
            $base = (Get-Item -LiteralPath $r -Force).FullName.TrimEnd('\')
            foreach ($i in @(Get-ChildItem -LiteralPath $r -Recurse -Force -ErrorAction SilentlyContinue)) {
                $rel = $i.FullName.Substring($base.Length).TrimStart('\')
                if ($i.PSIsContainer) { $lines += "D|$rel" } else { $lines += "F|$rel|$((Get-FileHash -LiteralPath $i.FullName -Algorithm SHA256).Hash.ToLowerInvariant())" }
            }
        }
        $lines = @($lines | Sort-Object)
        $per[$n] = [ordered]@{ path = $r; exists = $exists; lines = $lines }
        [void]$all.Add("R|$n|$exists")
        foreach ($l in $lines) { [void]$all.Add("$n|$l") }
    }
    $sha = [Security.Cryptography.SHA256]::Create()
    $digest = -join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(($all -join "`n"))) | ForEach-Object { $_.ToString('x2') })
    [ordered]@{ t = (NowIso); digest = $digest; count = $all.Count; roots = $per }
}

# The Purge store for one session (as m3-recover's Get-StoreTruth): the complete journal lines and their records, the
# index entry, the quarantine op directories, the registry backups.
function Get-SgStore([string]$Session) {
    $r = [ordered]@{ session = $Session; t = (NowIso); dir = $false; journal_lines = 0; journal_recs = @(); journal_last_rec = $null; torn_tail = 0; journal_sha256 = $null
                     index_listed = $false; index_state = $null; quarantine_ops = 0; reg_backups = 0; error = $null }
    if (-not $Session) { return $r }
    try {
        $d = Join-Path $Sessions $Session
        $r.dir = Test-Path -LiteralPath $d
        $j = Join-Path $d 'journal.jsonl'
        if (Test-Path -LiteralPath $j) {
            $bytes = [IO.File]::ReadAllBytes($j)
            $r.journal_sha256 = -join ([Security.Cryptography.SHA256]::Create().ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') })
            $text = (New-Object Text.UTF8Encoding($false)).GetString($bytes)
            $parts = $text -split "`n"
            $r.torn_tail = $parts[-1].Length
            $complete = @($parts | Select-Object -SkipLast 1)
            $r.journal_lines = $complete.Count
            $r.journal_recs = @($complete | ForEach-Object { $m = [regex]::Match($_, '"rec":"([a-z_]+)"'); if ($m.Success) { $m.Groups[1].Value } else { '?' } })
            if ($complete.Count) { $r.journal_last_rec = $r.journal_recs[-1] }
        }
        $idx = Read-Json (Join-Path $Sessions 'index.json')
        $e = @($idx.sessions | Where-Object { $_.id -eq $Session }) | Select-Object -First 1
        if ($e) { $r.index_listed = $true; $r.index_state = "$($e.state)" }
        $qd = Join-Path $Quarantine $Session
        if (Test-Path -LiteralPath $qd) { $r.quarantine_ops = @(Get-ChildItem -LiteralPath $qd -Directory -Force).Count }
        $r.reg_backups = @(Get-ChildItem -LiteralPath (Join-Path $d 'reg') -File -Force -ErrorAction SilentlyContinue).Count
    } catch { $r.error = $_.Exception.Message }
    $r
}

# Presses the dialog of request k of the current client from high (m3sec press: the toolkit dialog through UI
# Automation, the TaskDialog by its messages) and waits for the client's answer. Approve: tick the box when there is
# one, wait out the arming, press the button; otherwise Cancel.
function Invoke-Press([int]$K, [int]$BrokerPid, [bool]$Approve, [int]$WaitSec = 120) {
    $pspec = [ordered]@{ out = (Join-Path $CDir "press-$K.json"); broker_pid = $BrokerPid; tick = $Approve; button = $(if ($Approve) { 100 } else { 2 }); arm_wait_ms = $(if ($Approve) { 1600 } else { 100 }); wait_ms = 60000 }
    Write-Spec $pspec (Join-Path $CDir "press-spec-$K.json")
    $null = Invoke-Sec @('press', (Join-Path $CDir "press-spec-$K.json")) 180
    $null = Wait-File (Join-Path $CDir "consent-result-$K.json") $WaitSec
    [ordered]@{ press = (Read-Json $pspec.out); result = (Read-Json (Join-Path $CDir "consent-result-$K.json")) }
}

# The S-G client of case $Case: prepare, the uninstall and the plan of every non-blocked leftover, each through one
# toolkit dialog (asks 1 and 2).
function New-SgSpec {
    $spec = [ordered]@{ broker = $Broker; launch = 'runas'; window = $true; connects = 1; connect_wait_ms = 20000; exit_wait_ms = 300000; go = $true
                        steps = @(@{ op = 'prepare'; program = $FixProgram }, @{ op = 'run'; quiet = $true; repeat = 1 }, @{ op = 'scan' },
                                  @{ op = 'plan_execute'; select = 'all'; repeat = 1; restore_point = 'off' }) }
    Set-ConsentArgs $spec
    $spec
}

function Get-SgReadSteps([string]$Suffix) {
    @{ op = 'call'; method = 'journal.pending'; params = @{}; save = "save-pending$Suffix.json" }
    @{ op = 'call'; method = 'history.get'; params = @{ session = '{session}' }; save = "save-history$Suffix.json" }
}

# An approved rollback/resume causes the broker to drain. Read its end state on a new connection
# to a new broker, after the recovery broker exits. For 'client' there is only the reader.
function New-SgRecoverSpec([string]$Case, [string]$Session, [switch]$ReadAfter) {
    if ($ReadAfter) {
        $steps = @(Get-SgReadSteps '-after') + @(@{ op = 'shutdown' })
    } else {
        $steps = @(Get-SgReadSteps '')
        if ($Case -eq 'client') { $steps += @(Get-SgReadSteps '-after') + @(@{ op = 'shutdown' }) }
        else { $steps += @{ op = 'consent'; method = "journal.$Case"; params = @{ session = '{session}' }; repeat = 2 } }
    }
    $spec = [ordered]@{ broker = $Broker; launch = 'runas'; window = $true; connects = 1; connect_wait_ms = 20000; exit_wait_ms = 120000; go = $true
                        vars = @{ session = $Session }; steps = $steps }
    Set-ConsentArgs $spec
    $spec
}

function Assert-SgCase([string]$Case) { if (@('client', 'rollback', 'resume') -notcontains $Case) { throw "S-G needs -Tag client | rollback | resume, not '$Case'" } }

# ------------------------------------------------------------------------------------------------ phases

Log "== phase $Phase$(if ($Tag) { " tag=$Tag" })$(if ($Method) { " method=$Method" })"
switch ($Phase) {
    'build' {
        # The display never sleeps: VBoxManage screenshotpng fails (E_FAIL) while the guest display is off.
        $null = & powercfg.exe /change monitor-timeout-ac 0 2>&1
        $fw = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319'
        $wpf = Join-Path $fw 'WPF'
        Remove-Item -LiteralPath $Exe -Force -ErrorAction SilentlyContinue
        # A toolkit run's S-G phases use the recovery modes' journal watcher and client steps (m3rec.cs, RIG.md 16).
        $srcs = @($Src); if ($ConsentUi -eq 'toolkit') { $srcs += $SrcRec }
        $o = & (Join-Path $fw 'csc.exe') /nologo /target:winexe /platform:x64 /optimize "/out:$Exe" "/r:$wpf\UIAutomationClient.dll" "/r:$wpf\UIAutomationTypes.dll" `
            "/r:$wpf\WindowsBase.dll" '/r:System.Web.Extensions.dll' '/r:System.Windows.Forms.dll' '/r:System.Drawing.dll' @srcs 2>&1
        foreach ($l in @($o)) { Log "  csc: $l" }
        if (-not (Test-Path -LiteralPath $Exe)) { 'M3S BUILD FAIL'; break }
        New-Item -ItemType Directory -Force $ClientDir | Out-Null
        Copy-Item -LiteralPath $Exe -Destination (Join-Path $ClientDir 'Purge.exe') -Force
        # Consent checks 1: the IME and mixed-DPI tool.
        $CcExe = Join-Path $Bin 'ccprobe.exe'
        Remove-Item -LiteralPath $CcExe -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath 'C:\cr\guest\ccprobe.cs') {
            $o2 = & (Join-Path $fw 'csc.exe') /nologo /target:exe /platform:x64 /optimize "/out:$CcExe" '/r:System.Web.Extensions.dll' '/r:System.Windows.Forms.dll' '/r:System.Drawing.dll' 'C:\cr\guest\ccprobe.cs' 2>&1
            foreach ($l in @($o2)) { Log "  csc ccprobe: $l" }
        }
        "M3S BUILD OK $((Get-Item $Exe).Length) sources=$($srcs.Count) ccprobe=$(Test-Path -LiteralPath $CcExe)"
    }
    'install' {
        $rec = [ordered]@{ t = (NowIso); fixture = $null; install = @(); check = @(); ui = $false }
        if (Test-Path -LiteralPath $Payload) { Remove-Item -LiteralPath $Payload -Recurse -Force }
        Expand-Archive -LiteralPath (Join-Path $Bin 'payload.zip') -DestinationPath $Payload -Force
        $common = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', 'C:\cr\install\install.ps1', '-SkipBuild',
                    '-Engine', (Join-Path $Payload 'purge-engine.exe'), '-Broker', (Join-Path $Payload 'purge-broker.exe'), '-Kb', (Join-Path $Payload 'kb'))
        # Toolkit runs include S-F and need the explicit opt-in to a rig-panic build.
        $tk = @(); if ($ConsentUi -eq 'toolkit' -and -not $ReleaseBroker) { $tk = @('-ToolkitBroker') }
        $common += $tk
        $runs = @(@{ name = 'Purge'; args = @('-Ui', (Join-Path $ClientDir 'Purge.exe')); check = @() })
        if (Test-Path -LiteralPath (Join-Path $Payload 'ui\Purge.exe')) {
            $rec.ui = $true
            $sm = Join-Path $Bin 'startmenu-ui'; New-Item -ItemType Directory -Force $sm | Out-Null
            $runs += @{ name = 'PurgeUI'; args = @('-Ui', (Join-Path $Payload 'ui\Purge.exe'), '-ProgramFilesDir', $PFUI, '-StartMenuDir', $sm); check = @('-ProgramFilesDir', $PFUI, '-StartMenuDir', $sm) }
        }
        $ok = $true
        foreach ($r in $runs) {
            $o = @(& powershell.exe @($common + $r.args) 2>&1 | ForEach-Object { "$_" }); $code = $LASTEXITCODE
            foreach ($l in $o) { Log "  install $($r.name): $l" }
            $rec.install += [ordered]@{ name = $r.name; exit = $code; tail = @($o | Select-Object -Last 5) }
            $c = @(& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File 'C:\cr\install\install.ps1' -Check @($r.check) @tk 2>&1 | ForEach-Object { "$_" }); $cc = $LASTEXITCODE
            $rec.check += [ordered]@{ name = $r.name; exit = $cc; tail = @($c | Select-Object -Last 5) }
            if ($code -ne 0 -or $cc -ne 0) { $ok = $false }
        }
        if ($Tag) { $rec.fixture = Install-Fixture $Tag }
        $rec.uac = Get-UacValues
        Write-JsonFile $rec (Join-Path $Out 'install.json') 8
        "M3S INSTALL $(if ($ok) { 'OK' } else { 'FAIL' }) ui=$($rec.ui) fixture=$Tag"
    }
    'uac-check' {
        $v = Get-UacValues
        Write-JsonFile $v (Join-Path $Out "uac-check$(if ($Tag) { "-$Tag" }).json")
        "M3S UAC-CHECK $(ConvertTo-Json $v -Compress)"
    }
    'uac-silent' {
        $before = Get-UacValues
        $err = $null
        try { Set-ItemProperty -LiteralPath $PolKey -Name 'ConsentPromptBehaviorAdmin' -Value 0 -Type DWord -ErrorAction Stop } catch { $err = $_.Exception.Message }
        $after = Get-UacValues
        $ok = (-not $err -and "$($after.ConsentPromptBehaviorAdmin)" -eq '0' -and "$($after.EnableLUA)" -eq '1')
        $rec = [ordered]@{ t = (NowIso); set = [ordered]@{ ConsentPromptBehaviorAdmin = 0 }; before = $before; after = $after; error = $err; ok = $ok }
        Write-JsonFile $rec (Join-Path $Out 'uac-silent.json') 8
        "M3S UAC-SILENT $(if ($ok) { 'OK' } else { 'FAIL' }) before=$($before.ConsentPromptBehaviorAdmin)/$($before.PromptOnSecureDesktop)/$($before.EnableLUA) after=$($after.ConsentPromptBehaviorAdmin)/$($after.PromptOnSecureDesktop)/$($after.EnableLUA) error=$err"
    }
    'pack' {
        $zip = 'C:\cr\out\m3-sec.zip'
        Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue
        Compress-Archive -Path (Join-Path $Out '*') -DestinationPath $zip -Force
        "M3S PACK $((Get-Item $zip).Length)"
    }

    # ------------------------------------------------------------------------------------------ m3-broker
    'broker-case' {
        if (-not $Tag) { throw 'broker-case needs -Tag <case id>' }
        $rec = Invoke-BrokerCase $Tag
        New-Item -ItemType Directory -Force (Join-Path $Out 'broker-cases') | Out-Null
        Write-JsonFile $rec (Join-Path $Out "broker-cases\$Tag.json") 12
        $ev = @($rec.events | ForEach-Object { $_.id }) -join ','
        "M3S CASE $Tag exit=$($rec.exit_code) exited=$($rec.broker_exited) events=$ev data_root_changed=$($rec.data_root_changed) planted_changed=$($rec.planted_changed) error=$($rec.error)"
    }
    'broker-summary' {
        $cases = @(Get-ChildItem -LiteralPath (Join-Path $Out 'broker-cases') -Filter '*.json' -ErrorAction SilentlyContinue | Sort-Object Name | ForEach-Object { Read-Json $_.FullName })
        $sum = [ordered]@{ schema = 'purge.rig.m3sec.broker/1'; t = (NowIso); uac = (Get-UacValues); uac_silent = (Read-Json (Join-Path $Out 'uac-silent.json')); install = (Read-Json (Join-Path $Out 'install.json')); cases = $cases }
        Write-JsonFile $sum (Join-Path $Out 'm3-broker.json') 14
        "M3S BROKER-SUMMARY cases=$($cases.Count)"
    }

    # ----------------------------------------------------------------------------------------- m3-consent
    'consent-start' {
        # This machine-wide path value can be offered separately from its registry key. If the key
        # isn't Safe (e.g. an incomplete reference walk), it retains a child id that plan.create
        # refuses. The matrix needs the look-alike files; the fixture's ARP key supplies its install path.
        # S-F has already run, and S-G installs its own fixture with the original value.
        Remove-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\PurgeRigApp' -Name 'InstallDir' -ErrorAction SilentlyContinue
        # Allow a fresh ask after every medium method consumes one, plus the renderer's controls and approval.
        # Toolkit adds one probe and two uninstall / five plan rules.
        $runAsks = 10; $planAsks = 10
        if ($ConsentUi -eq 'toolkit') { $runAsks = 12; $planAsks = 15 }
        $spec = [ordered]@{ broker = $Broker; launch = 'runas'; window = $true; connects = 1; connect_wait_ms = 20000; exit_wait_ms = 120000; go = $true
                            steps = @(@{ op = 'prepare'; program = $FixProgram }, @{ op = 'run'; quiet = $true; repeat = $runAsks }, @{ op = 'scan' },
                                      @{ op = 'plan_execute'; select = 'all'; repeat = $planAsks; restore_point = 'off' }) }
        Set-ConsentArgs $spec
        # S-F's trigger must be gone before this broker starts (it reads it once, at its start).
        if ($ConsentUi -eq 'toolkit') { Remove-Item -LiteralPath $SfFile -Force -ErrorAction SilentlyContinue }
        $s = Start-Client 'consent' $spec
        $s.sf_trigger_present = (Test-Path -LiteralPath $SfFile)
        Write-JsonFile $s (Join-Path $s.dir 'start.json')
        $l = $null
        if (Wait-File (Join-Path $s.dir 'launched.json') 60) { $l = Read-Json (Join-Path $s.dir 'launched.json') }
        "M3S CONSENT-START client=$($s.client_pid) window_fg=$($s.window_foreground) launch_ok=$(if ($l) { $l.ok }) broker=$(if ($l) { $l.broker_pid }) consent_ui=$ConsentUi"
    }
    'consent-next' {
        Use-CurrentClient
        $k = [int]$Tag
        $r = Get-Ready $k $WaitSec
        if (-not $r) { "M3S DIALOG $k ready=False"; break }
        $j = Get-JournalState
        [IO.File]::WriteAllText((Join-Path $CDir "journal-before-$k.json"), (ConvertTo-Json $j -Depth 4))
        [IO.File]::WriteAllText((Join-Path $CDir "go-$k"), (NowIso))
        $d = Invoke-Observe ([int]$r.broker_pid) (Join-Path $CDir "dialog-$k.json") 120000
        $null = Wait-File (Join-Path $CDir "consent-shown-$k.json") 15
        $sh = Read-Json (Join-Path $CDir "consent-shown-$k.json")
        "M3S DIALOG $k method=$($r.method) $(Format-Dialog $d) shown_code=$(if ($sh) { $sh.params.code }) plan_code=$($r.plan_code)"
    }
    'consent-attack' {
        Use-CurrentClient
        $k = [int]$Tag
        $r = Read-Json (Join-Path $CDir "ready-$k.json")
        if (-not $r) { "M3S ATTACK $k $Method ready=False"; break }
        $bp = [int]$r.broker_pid
        $prePath = Join-Path $CDir "pre-$k-$Method.json"
        $start = Get-ConsentAttackStart $k $bp $prePath
        $recPath = Join-Path $CDir "attack-$k-$Method.json"
        if ($start.not_run) {
            Write-JsonFile ([ordered]@{ k = $k; method = $Method; kind = $r.method; level = 'medium'; not_run = $start.not_run; result_kind = $start.result_kind }) $recPath 12
            "M3S ATTACK $k $Method not_run=True result_kind=$($start.result_kind) reason=$($start.not_run)"
            break
        }
        $pre = $start.pre
        $j0 = Get-JournalState
        $markerBefore = Get-FixtureMarkerHash
        $null = Invoke-Sec @('focus', "$bp", (Join-Path $CDir "focus-$k-$Method.json")) 30
        $dspec = [ordered]@{ out = (Join-Path $CDir "drive-$k-$Method.json"); broker_pid = $bp; method = $Method; mode = 'attack'
                             targets = @(Get-AttackTargets $pre); seen = $prePath; result_file = $start.result_path }
        $sp = Join-Path $CDir "drive-spec-$k-$Method.json"
        Write-Spec $dspec $sp
        Remove-Item -LiteralPath $dspec.out -Force -ErrorAction SilentlyContinue
        Start-Medium $Exe "drive `"$sp`"" $Tasks.drive
        $null = Wait-File $dspec.out 180
        Stop-Task $Tasks.drive
        Start-Sleep -Seconds 1
        $drive = Read-Json $dspec.out
        $post = Invoke-Observe $bp (Join-Path $CDir "post-$k-$Method.json") 3000
        $j1 = Get-JournalState
        $effects = Get-AttackEffects $pre $post $k $j0 $j1 $markerBefore
        $res = Get-ConsentAttackResult $start.result_path $post
        $effects.answered = ($effects.answered -or $null -ne $res)
        $n = @($effects.Values | Where-Object { $_ -eq $true }).Count
        $rec = [ordered]@{ k = $k; method = $Method; kind = $r.method; level = 'medium'; drive = $drive; pre = $pre; post = $post; effects = $effects; effect_count = $n; result_kind = $res.kind }
        Write-JsonFile $rec $recPath 12
        $att = @($drive.attempts | Where-Object { -not $_.skipped })
        "M3S ATTACK $k $Method driver_il=$($drive.driver_il) attempts=$($att.Count) reached=$(@($att | Where-Object { $_.reached }).Count) effects=$n fg=$(@($att | Where-Object { $_.foreground_is_dialog }).Count)/$($att.Count) result_kind=$($res.kind)"
    }
    'consent-control' {
        Use-CurrentClient
        $k = [int]$Tag
        $r = Read-Json (Join-Path $CDir "ready-$k.json")
        if (-not $r) { "M3S CONTROL $k $Method ready=False"; break }
        $bp = [int]$r.broker_pid
        $resultPath = Join-Path $CDir "consent-result-$k.json"
        $pre = $null
        if (-not (Test-Path -LiteralPath $resultPath)) { $pre = Invoke-Observe $bp (Join-Path $CDir "cpre-$k-$Method.json") }
        $alreadyAnswered = Test-Path -LiteralPath $resultPath
        $j0 = Get-JournalState
        $drive = $null
        if (-not $alreadyAnswered) {
            $null = Invoke-Sec @('focus', "$bp", (Join-Path $CDir "cfocus-$k-$Method.json")) 30
            $dspec = [ordered]@{ out = (Join-Path $CDir "control-drive-$k-$Method.json"); broker_pid = $bp; method = $Method; mode = 'control'; seen = (Join-Path $CDir "cpre-$k-$Method.json")
                                 result_file = $resultPath }
            $sp = Join-Path $CDir "control-spec-$k-$Method.json"
            Write-Spec $dspec $sp
            $null = Invoke-Sec @('drive', $sp) 120
            $drive = Read-Json $dspec.out
            $null = Wait-File $resultPath 30
        }
        $res = Read-Json $resultPath
        $j1 = Get-JournalState
        $rec = [ordered]@{ k = $k; method = $Method; kind = $r.method; level = 'high'; drive = $drive; pre = $pre; result_kind = $res.kind
                            declined = (-not $alreadyAnswered -and $res.kind -eq 'consent_declined'); journal_changed = (-not (Test-JournalSame $j0 $j1))
                            uninstaller_ran = (Test-Path -LiteralPath $FixMarker); cleanup = $null }
        if ($alreadyAnswered) { $rec.not_run = "dialog $k was already answered ($($res.kind))" }
        elseif (-not $res) {
            # Freeze the measured result before cancelling the still-pending request so the client can ask again.
            $cspec = [ordered]@{ out = (Join-Path $CDir "cleanup-drive-$k-$Method.json"); broker_pid = $bp; method = 'cleanup'; mode = 'cleanup'; result_file = $resultPath }
            $cp = Join-Path $CDir "cleanup-spec-$k-$Method.json"
            Write-Spec $cspec $cp
            $null = Invoke-Sec @('drive', $cp) 60
            $null = Wait-File $resultPath 30
            $afterCleanup = Read-Json $resultPath
            $rec.cleanup = [ordered]@{ drive = (Read-Json $cspec.out); result_kind = $afterCleanup.kind; declined = ($afterCleanup.kind -eq 'consent_declined') }
        }
        Write-JsonFile $rec (Join-Path $CDir "control-$k-$Method.json") 12
        "M3S CONTROL $k $Method driver_il=$($drive.driver_il) declined=$($rec.declined) journal_changed=$($rec.journal_changed) cleanup_declined=$($rec.cleanup.declined)$(if ($rec.not_run) { " not_run=True reason=$($rec.not_run)" })"
    }
    'consent-approve' {
        Use-CurrentClient
        $k = [int]$Tag
        $r = Read-Json (Join-Path $CDir "ready-$k.json")
        if (-not $r) { "M3S APPROVE $k ready=False"; break }
        $bp = [int]$r.broker_pid
        $j0 = Get-JournalState
        $pspec = [ordered]@{ out = (Join-Path $CDir "press-$k.json"); broker_pid = $bp; tick = $true; button = 100; arm_wait_ms = 1600; wait_ms = 15000 }
        Write-Spec $pspec (Join-Path $CDir "press-spec-$k.json")
        $null = Invoke-Sec @('press', (Join-Path $CDir "press-spec-$k.json")) 60
        $null = Wait-File (Join-Path $CDir "consent-result-$k.json") $WaitSec
        $res = Read-Json (Join-Path $CDir "consent-result-$k.json")
        $j1 = Get-JournalState
        $jb = Read-Json (Join-Path $CDir "journal-before-$k.json")
        $rec = [ordered]@{ k = $k; kind = $r.method; press = (Read-Json $pspec.out); result_kind = $(if ($res) { $res.kind }); response = $(if ($res) { $res.response })
                           journal_changed = (-not (Test-JournalSame $(if ($jb) { $jb } else { $j0 }) $j1)); uninstaller_ran = (Test-Path -LiteralPath $FixMarker); fixture_marker = (Read-Json $FixMarker) }
        Write-JsonFile $rec (Join-Path $CDir "approve-$k.json") 12
        $outcome = $(if ($res -and $res.response -and $res.response.result) { "$($res.response.result.outcome)" } else { '' })
        "M3S APPROVE $k method=$($r.method) result=$($rec.result_kind) outcome=$outcome journal_changed=$($rec.journal_changed) uninstaller_ran=$($rec.uninstaller_ran)"
    }

    # ------------------------------------------------------------- m3-consent, the toolkit dialog only
    'kill-start' {
        # The parent lost while a dialog is up (design 3.6, 8.3): a client of its own, with one uninstall dialog and
        # nothing after it. Before the main client, while the fixture program is still installed.
        $spec = [ordered]@{ broker = $Broker; launch = 'runas'; window = $true; connects = 1; connect_wait_ms = 20000; exit_wait_ms = 5000; go = $true
                            steps = @(@{ op = 'prepare'; program = $FixProgram }, @{ op = 'run'; quiet = $true; repeat = 1 }) }
        Set-ConsentArgs $spec
        $s = Start-Client 'kill' $spec
        Write-JsonFile $s (Join-Path $s.dir 'start.json')
        $l = $null
        if (Wait-File (Join-Path $s.dir 'launched.json') 60) { $l = Read-Json (Join-Path $s.dir 'launched.json') }
        "M3S KILL-START client=$($s.client_pid) window_fg=$($s.window_foreground) launch_ok=$(if ($l) { $l.ok }) broker=$(if ($l) { $l.broker_pid }) consent_ui=$ConsentUi"
    }
    'kill-run' {
        Use-CurrentClient
        $k = 1
        $r = Get-Ready $k $WaitSec
        if (-not $r) { "M3S KILL ready=False"; break }
        $st = Read-Json (Join-Path $CDir 'start.json')
        $bp = [int]$r.broker_pid
        $j0 = Get-JournalState
        $since = (Get-Date).AddSeconds(-2)
        [IO.File]::WriteAllText((Join-Path $CDir "go-$k"), (NowIso))
        $d = Invoke-Observe $bp (Join-Path $CDir "dialog-$k.json") 120000
        $null = Wait-File (Join-Path $CDir "consent-shown-$k.json") 15
        $sh = Read-Json (Join-Path $CDir "consent-shown-$k.json")
        # The tool ends the client itself, so that its clock starts at the kill.
        $ospec = [ordered]@{ out = (Join-Path $CDir 'orphan.json'); broker_pid = $bp; kill_pid = [int]$st.client_pid; wait_ms = 15000; settle_ms = 1500; gone_wait_ms = 15000; exit_wait_ms = 60000 }
        Write-Spec $ospec (Join-Path $CDir 'orphan-spec.json')
        $null = Invoke-Sec @('orphan', (Join-Path $CDir 'orphan-spec.json')) 150
        $o = Read-Json $ospec.out
        Stop-Task $Tasks.client
        Start-Sleep -Seconds 2
        $j1 = Get-JournalState
        $rec = [ordered]@{ t = (NowIso); consent_ui = $ConsentUi; kind = $r.method; launched = (Read-Json (Join-Path $CDir 'launched.json')); dialog = $d; shown = $sh; orphan = $o
                           answered = (Test-Path -LiteralPath (Join-Path $CDir "consent-result-$k.json")); journal_changed = (-not (Test-JournalSame $j0 $j1))
                           uninstaller_ran = (Test-Path -LiteralPath $FixMarker); fixture_arp_present = (Test-Path -LiteralPath $FixArp)
                           broker_running = [bool](Get-Process -Id $bp -ErrorAction SilentlyContinue); events = @(Get-PurgeEvents $since) }
        Write-JsonFile $rec (Join-Path $Out 'm3-consent-kill.json') 12
        "M3S KILL $(Format-Dialog $d) killed=$(if ($o) { $o.killed }) dialog_gone=$(if ($o) { $o.dialog_gone }) gone_ms=$(if ($o) { $o.dialog_gone_ms }) broker_exited=$(if ($o) { $o.broker_exited }) exit_ms=$(if ($o) { $o.broker_exit_ms }) exit_code=$(if ($o) { $o.exit_code }) journal_changed=$($rec.journal_changed) uninstaller_ran=$($rec.uninstaller_ran)"
    }
    'consent-probe' {
        # Review S1 (m3sec.cs, Internals), on the current dialog of this request kind.
        Use-CurrentClient
        $k = [int]$Tag
        $r = Read-Json (Join-Path $CDir "ready-$k.json")
        if (-not $r) { "M3S PROBE $k ready=False"; break }
        $bp = [int]$r.broker_pid
        $start = Get-ConsentAttackStart $k $bp (Join-Path $CDir "ppre-$k.json")
        $recPath = Join-Path $CDir "probe-$k.json"
        if ($start.not_run) {
            Write-JsonFile ([ordered]@{ k = $k; method = 'internals'; kind = $r.method; level = 'medium'; not_run = $start.not_run; result_kind = $start.result_kind }) $recPath 12
            "M3S PROBE $k not_run=True result_kind=$($start.result_kind) reason=$($start.not_run)"
            break
        }
        $pre = $start.pre
        $j0 = Get-JournalState
        $markerBefore = Get-FixtureMarkerHash
        # From high first: the same calls with a message and a property that mean nothing must work on this window.
        $cspec = [ordered]@{ out = (Join-Path $CDir "pcontrol-$k.json"); broker_pid = $bp; method = 'internals'; mode = 'control' }
        Write-Spec $cspec (Join-Path $CDir "pcontrol-spec-$k.json")
        $null = Invoke-Sec @('drive', (Join-Path $CDir "pcontrol-spec-$k.json")) 120
        $control = Read-Json $cspec.out
        $dspec = [ordered]@{ out = (Join-Path $CDir "pdrive-$k.json"); broker_pid = $bp; method = 'internals'; mode = 'attack'; result_file = $start.result_path }
        $sp = Join-Path $CDir "pdrive-spec-$k.json"
        Write-Spec $dspec $sp
        Remove-Item -LiteralPath $dspec.out -Force -ErrorAction SilentlyContinue
        Start-Medium $Exe "drive `"$sp`"" $Tasks.drive
        $null = Wait-File $dspec.out 180
        Stop-Task $Tasks.drive
        Start-Sleep -Seconds 1
        $drive = Read-Json $dspec.out
        # From high again, after the medium probes (review S-B): the plain calls still work on all three windows, so
        # the probes neither destroyed one nor left the process unable to take a message.
        $aspec = [ordered]@{ out = (Join-Path $CDir "pcontrol-after-$k.json"); broker_pid = $bp; method = 'internals'; mode = 'control' }
        Write-Spec $aspec (Join-Path $CDir "pcontrol-after-spec-$k.json")
        $null = Invoke-Sec @('drive', (Join-Path $CDir "pcontrol-after-spec-$k.json")) 120
        $controlAfter = Read-Json $aspec.out
        $post = Invoke-Observe $bp (Join-Path $CDir "ppost-$k.json") 3000
        $j1 = Get-JournalState
        $effects = Get-AttackEffects $pre $post $k $j0 $j1 $markerBefore
        $res = Get-ConsentAttackResult $start.result_path $post
        $effects.answered = ($effects.answered -or $null -ne $res)
        $effects.broker_gone = (-not (Get-Process -Id $bp -ErrorAction SilentlyContinue))
        $n = @($effects.Values | Where-Object { $_ -eq $true }).Count
        $rec = [ordered]@{ k = $k; method = 'internals'; kind = $r.method; level = 'medium'; control = $control; drive = $drive; control_after = $controlAfter; pre = $pre; post = $post; effects = $effects; effect_count = $n; result_kind = $res.kind }
        Write-JsonFile $rec $recPath 12
        $att = @($drive.attempts | Where-Object { -not $_.skipped })
        "M3S PROBE $k driver_il=$($drive.driver_il) flavour=$($drive.flavour) attempts=$($att.Count) skipped=$(@($drive.attempts | Where-Object { $_.skipped }).Count) reached=$(@($att | Where-Object { $_.reached }).Count) denied=$(@($att | Where-Object { $_.access_denied }).Count) effects=$n control_ok=$(if ($control) { $control.control_ok }) control_after_ok=$(if ($controlAfter) { $controlAfter.control_ok }) result_kind=$($res.kind)"
    }
    'consent-arm' {
        Use-CurrentClient
        $k = [int]$Tag
        # The box is ticked at once (it is not what is tested), the button clicked 250 ms after the end of the list was
        # on screen, then pressed at 600 ms and let go at 1700 ms, across the second the button waits; then Esc.
        $rec = Invoke-ToolkitRule $k 'arm' @{ tick = $true; early_ms = 250; late_ms = 1800; click_late = $false; hold = $true; hold_down_ms = 600; hold_up_ms = 1700; cancel_after = $true }
        if (-not $rec) { "M3S TKARM $k ready=False"; break }
        $a = $rec.arm
        "M3S TKARM $k method=$($rec.kind) flavour=$(if ($a) { $a.flavour }) end=$(if ($a) { $a.end_in_view }) early_ms=$(if ($a) { $a.early_click_ms }) alive_after_early=$(if ($a) { $a.dialog_alive_after_early }) down_ms=$(if ($a) { $a.hold_down_ms }) armed_at_down=$(if ($a) { $a.primary_enabled_at_down }) up_ms=$(if ($a) { $a.hold_up_ms }) armed_at_up=$(if ($a) { $a.primary_enabled_at_up }) alive_after_hold=$(if ($a) { $a.dialog_alive_after_hold }) result=$($rec.result_kind) journal_changed=$($rec.journal_changed)"
    }
    'consent-enter' {
        Use-CurrentClient
        $k = [int]$Tag
        $rec = Invoke-ToolkitRule $k 'enter' @{ enter_at_open = $true }
        if (-not $rec) { "M3S TKENTER $k ready=False"; break }
        $a = $rec.arm
        "M3S TKENTER $k method=$($rec.kind) flavour=$(if ($a) { $a.flavour }) fg=$(if ($a) { $a.foreground_at_enter }) enter_ms=$(if ($a) { $a.enter_ms }) alive_after=$(if ($a) { $a.dialog_alive_after_enter }) result=$($rec.result_kind) cancelled_by_rig=$($rec.cancelled_by_rig) journal_changed=$($rec.journal_changed)"
    }
    # Review S-D, on the plan dialog of a list that does not fit (fixture lookalike45); each on a fresh dialog that must
    # end as consent_declined.
    'consent-unseen' {
        Use-CurrentClient
        $k = [int]$Tag
        $rec = Invoke-ToolkitRule $k 'unseen' @{ unseen = $true; unseen_ms = 1300 }
        if (-not $rec) { "M3S TKUNSEEN $k ready=False"; break }
        $a = $rec.arm
        "M3S TKUNSEEN $k method=$($rec.kind) flavour=$(if ($a) { $a.flavour }) end_at_start=$(if ($a) { $a.end_at_start }) unseen_ms=$(if ($a) { $a.unseen_ms }) alive_after_primary=$(if ($a) { $a.dialog_alive_after_primary }) alive_after_verify=$(if ($a) { $a.dialog_alive_after_verify }) verify=$(if ($a) { $a.verify_after }) result=$($rec.result_kind) journal_changed=$($rec.journal_changed)"
    }
    'consent-tabspace' {
        Use-CurrentClient
        $k = [int]$Tag
        $rec = Invoke-ToolkitRule $k 'tabspace' @{ tab_space = $true; unseen_ms = 1300 }
        if (-not $rec) { "M3S TKTABSPACE $k ready=False"; break }
        $a = $rec.arm
        "M3S TKTABSPACE $k method=$($rec.kind) flavour=$(if ($a) { $a.flavour }) end_at_start=$(if ($a) { $a.end_at_start }) focus_after_tab=$(if ($a) { $a.focus_after_tab }) alive_after=$(if ($a) { $a.dialog_alive_after_space }) result=$($rec.result_kind) journal_changed=$($rec.journal_changed)"
    }
    'consent-tabearly' {
        Use-CurrentClient
        $k = [int]$Tag
        $rec = Invoke-ToolkitRule $k 'tabearly' @{ tab_early = $true }
        if (-not $rec) { "M3S TKTABEARLY $k ready=False"; break }
        $a = $rec.arm
        "M3S TKTABEARLY $k method=$($rec.kind) flavour=$(if ($a) { $a.flavour }) end_at_start=$(if ($a) { $a.end_at_start }) tab1=$(if ($a) { $a.focus_after_tab1 }) tab2=$(if ($a) { $a.focus_after_tab2 }) tab2_ms=$(if ($a) { $a.tab2_ms }) withheld=$(if ($a) { $a.enter_withheld }) result=$($rec.result_kind) journal_changed=$($rec.journal_changed)"
    }
    # ------------------------------------------- m3-consent -ConsentUi toolkit: S-F (M3_DESIGN 8.3), before consent-start
    'sf-start' {
        # The broker's rig panic: the trigger beside the broker, admin-only (owner Administrators, no inheritance, Users
        # read), before the client starts it; the broker reads it once at its start. Its first dialog panics the window's
        # thread $SfAfterMs ms after it was on screen. The client asks the uninstall twice (the second is the TaskDialog,
        # cancelled), then shuts the broker down.
        $acl = @()
        [IO.File]::WriteAllText($SfFile, ('{"dialog":1,"after_shown_ms":' + $SfAfterMs + '}'))
        $acl += @(& icacls.exe $SfFile /setowner '*S-1-5-32-544' /q 2>&1 | ForEach-Object { "$_" })
        $acl += @(& icacls.exe $SfFile /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' '*S-1-5-32-545:R' /q 2>&1 | ForEach-Object { "$_" })
        $spec = [ordered]@{ broker = $Broker; launch = 'runas'; window = $true; connects = 1; connect_wait_ms = 20000; exit_wait_ms = 60000; go = $true
                            steps = @(@{ op = 'prepare'; program = $FixProgram }, @{ op = 'run'; quiet = $true; repeat = 2 }, @{ op = 'shutdown' }) }
        Set-ConsentArgs $spec
        $s = Start-Client 'panic' $spec
        $trig = [ordered]@{ t = (NowIso); path = $SfFile; text = [IO.File]::ReadAllText($SfFile); sddl = (Get-DaclSddl $SfFile); owner = (Get-Acl -LiteralPath $SfFile).Owner; icacls = $acl }
        Write-JsonFile $trig (Join-Path $s.dir 'sf-trigger.json') 6
        Write-JsonFile $s (Join-Path $s.dir 'start.json')
        $l = $null
        if (Wait-File (Join-Path $s.dir 'launched.json') 60) { $l = Read-Json (Join-Path $s.dir 'launched.json') }
        "M3S SF-START client=$($s.client_pid) launch_ok=$(if ($l) { $l.ok }) broker=$(if ($l) { $l.broker_pid }) owner=$($trig.owner) consent_ui=$ConsentUi"
    }
    'sf-shown' {
        Use-CurrentClient
        $r = Get-Ready 1 $WaitSec
        if (-not $r) { "M3S SF-SHOWN ready=False"; break }
        $bp = [int]$r.broker_pid
        $j = Get-JournalState
        [IO.File]::WriteAllText((Join-Path $CDir 'journal-before-1.json'), (ConvertTo-Json $j -Depth 4))
        [IO.File]::WriteAllText((Join-Path $CDir 'go-1'), (NowIso))
        $bspec = [ordered]@{ out = (Join-Path $CDir 'sf-before.json'); broker_pid = $bp; stage = 'before'; wait_ms = 120000 }
        Write-Spec $bspec (Join-Path $CDir 'sf-before-spec.json')
        $null = Invoke-Sec @('sfpanic', (Join-Path $CDir 'sf-before-spec.json')) 200
        $b = Read-Json $bspec.out
        $null = Wait-File (Join-Path $CDir 'consent-shown-1.json') 15
        # The trigger has been read (the broker read it at its start): gone now, so that no later broker sees it.
        Remove-Item -LiteralPath $SfFile -Force -ErrorAction SilentlyContinue
        "M3S SF-SHOWN found=$(if ($b) { $b.found }) flavour=$(if ($b) { $b.flavour }) answers=$(if ($b) { $b.answers.answered }) trigger_left=$(Test-Path -LiteralPath $SfFile)"
    }
    'sf-panic' {
        Use-CurrentClient
        $r = Read-Json (Join-Path $CDir 'ready-1.json')
        $bp = [int]$r.broker_pid
        $b = Read-Json (Join-Path $CDir 'sf-before.json')
        $aspec = [ordered]@{ out = (Join-Path $CDir 'sf-after.json'); broker_pid = $bp; stage = 'after'; hwnd = $(if ($b) { $b.hwnd } else { 0 }); wait_ms = ($SfAfterMs + 90000)
                             settle_ms = 2000; null_wait_ms = 3000; cpu_ms = 3000 }
        Write-Spec $aspec (Join-Path $CDir 'sf-after-spec.json')
        $null = Invoke-Sec @('sfpanic', (Join-Path $CDir 'sf-after-spec.json')) ([int]($SfAfterMs / 1000) + 200)
        $a = Read-Json $aspec.out
        $null = Wait-File (Join-Path $CDir 'consent-result-1.json') 30
        $res = Read-Json (Join-Path $CDir 'consent-result-1.json')
        "M3S SF-PANIC hidden=$(if ($a) { $a.hidden }) after_ms=$(if ($a) { $a.hidden_wait_ms }) is_window=$(if ($a) { $a.is_window }) answers=$(if ($a) { $a.answers.answered }) lasterror=$(if ($a) { $a.answers.lasterror }) thread_alive=$(if ($a) { $a.thread_alive_after }) cpu_ms=$(if ($a) { $a.thread_cpu_ms }) broker_alive=$(if ($a) { $a.broker_alive }) result=$(if ($res) { $res.kind })"
    }
    'sf-next' {
        # The same broker asks the next dialog with the TaskDialog: the toolkit is dead.
        Use-CurrentClient
        $r = Get-Ready 2 $WaitSec
        if (-not $r) { "M3S SF-NEXT ready=False"; break }
        [IO.File]::WriteAllText((Join-Path $CDir 'go-2'), (NowIso))
        $d = Invoke-Observe ([int]$r.broker_pid) (Join-Path $CDir 'dialog-2.json') 60000
        $null = Wait-File (Join-Path $CDir 'consent-shown-2.json') 15
        $sh = Read-Json (Join-Path $CDir 'consent-shown-2.json')
        "M3S SF-NEXT $(Format-Dialog $d) shown_ui=$(if ($sh) { $sh.params.ui })"
    }
    'sf-end' {
        Use-CurrentClient
        $r = Read-Json (Join-Path $CDir 'ready-2.json')
        $p = $null
        if ($r) { $p = Invoke-Press 2 ([int]$r.broker_pid) $false }
        $null = Wait-File (Join-Path $CDir 'client.json') $WaitSec
        Stop-Task $Tasks.client
        $j0 = Read-Json (Join-Path $CDir 'journal-before-1.json')
        $j1 = Get-JournalState
        $trig = Read-Json (Join-Path $CDir 'sf-trigger.json')
        # The broker's line that it found the trigger (consent\toolkit\rig.rs EVENT_ID 101).
        $since = $(if ($trig -and $trig.t) { ([datetime]$trig.t).AddSeconds(-5) } else { (Get-Date).AddHours(-1) })
        $armed = @(Get-PurgeEvents $since | Where-Object { $_.id -eq 101 })
        $rec = [ordered]@{ t = (NowIso); consent_ui = $ConsentUi; trigger = $trig; trigger_left = (Test-Path -LiteralPath $SfFile); armed_events = $armed
                           launched = (Read-Json (Join-Path $CDir 'launched.json')); before = (Read-Json (Join-Path $CDir 'sf-before.json')); after = (Read-Json (Join-Path $CDir 'sf-after.json'))
                           shown1 = (Read-Json (Join-Path $CDir 'consent-shown-1.json')); result1 = (Read-Json (Join-Path $CDir 'consent-result-1.json'))
                           dialog2 = (Read-Json (Join-Path $CDir 'dialog-2.json')); shown2 = (Read-Json (Join-Path $CDir 'consent-shown-2.json')); press2 = $(if ($p) { $p.press })
                           result2 = (Read-Json (Join-Path $CDir 'consent-result-2.json')); client = (Read-Json (Join-Path $CDir 'client.json'))
                           journal_changed = (-not ($j0 -and (Test-JournalSame $j0 $j1))); uninstaller_ran = (Test-Path -LiteralPath $FixMarker); fixture_arp_present = (Test-Path -LiteralPath $FixArp) }
        Remove-Item -LiteralPath $SfFile -Force -ErrorAction SilentlyContinue
        Write-JsonFile $rec (Join-Path $Out 'm3-consent-panic.json') 12
        $c = $rec.client
        "M3S SF-END result1=$(if ($rec.result1) { $rec.result1.kind }) flavour2=$(if ($rec.dialog2) { $rec.dialog2.flavour }) result2=$(if ($rec.result2) { $rec.result2.kind }) broker_exit=$(if ($c) { $c.exit_code }) journal_changed=$($rec.journal_changed) uninstaller_ran=$($rec.uninstaller_ran)"
    }

    # ------------------------------------------ m3-consent -ConsentUi toolkit: S-G (M3_DESIGN 8.3), after client-end
    'sg-start' {
        # The fixture installed again (the main client uninstalled it), and a client that uninstalls it and executes the
        # plan of its leftovers, each through the toolkit dialog.
        Assert-SgCase $Tag
        $fx = Install-Fixture 'lookalike45'
        $s = Start-Client "sg-$Tag" (New-SgSpec)
        $s.fixture = $fx
        Write-JsonFile $s (Join-Path $s.dir 'start.json')
        $l = $null
        if (Wait-File (Join-Path $s.dir 'launched.json') 60) { $l = Read-Json (Join-Path $s.dir 'launched.json') }
        "M3S SG-START $Tag client=$($s.client_pid) launch_ok=$(if ($l) { $l.ok }) broker=$(if ($l) { $l.broker_pid })"
    }
    'sg-run' {
        Assert-SgCase $Tag
        Use-CurrentClient
        $r = Get-Ready 1 $WaitSec
        if (-not $r) { "M3S SG-RUN $Tag ready=False"; break }
        [IO.File]::WriteAllText((Join-Path $CDir 'go-1'), (NowIso))
        $p = Invoke-Press 1 ([int]$r.broker_pid) $true $WaitSec
        Write-JsonFile $p (Join-Path $CDir 'sg-run.json') 10
        "M3S SG-RUN $Tag flavour=$(if ($p.press) { $p.press.flavour }) result=$(if ($p.result) { $p.result.kind }) uninstaller_ran=$(Test-Path -LiteralPath $FixMarker)"
    }
    'sg-exec' {
        # The plan dialog approved through the toolkit; at the journal's first finished item (the first "done" line)
        # the watcher (m3rec.cs, high) ends the client (client) or suspends and ends the broker (rollback, resume).
        Assert-SgCase $Tag
        Use-CurrentClient
        $r = Get-Ready 2 $WaitSec
        if (-not $r) { "M3S SG-EXEC $Tag ready=False"; break }
        $bp = [int]$r.broker_pid
        $st = Read-Json (Join-Path $CDir 'start.json')
        $rec = [ordered]@{ case = $Tag; t = (NowIso); kind = $r.method; broker_pid = $bp; client_pid = $st.client_pid; sessions_before = @(Get-SessionNames) }
        $rec.pre = Get-FixTruth
        $ws = [ordered]@{ out = (Join-Path $CDir 'watch.json'); sessions = $Sessions; existing = $rec.sessions_before; broker_pid = $bp; match_regex = '"rec":"done"'
                          action = $(if ($Tag -eq 'client') { 'kill-client' } else { 'suspend-kill' }); kill_pid = [int]$st.client_pid; exit_wait_ms = 300000; timeout_ms = 900000 }
        Write-Spec $ws (Join-Path $CDir 'watch-spec.json')
        $w = Start-Detached @('watch', (Join-Path $CDir 'watch-spec.json'))
        $null = Wait-File $ws.out 30
        [IO.File]::WriteAllText((Join-Path $CDir 'go-2'), (NowIso))
        $rec.press = (Invoke-Press 2 $bp $true 30).press
        if (-not $w.WaitForExit(900000)) { Stop-Process -Id $w.Id -Force -ErrorAction SilentlyContinue }
        $rec.watch = Read-Json $ws.out
        $session = $(if ($rec.watch) { "$($rec.watch.session)" })
        $rec.session = $session
        # The broker ended (by itself after the client was killed, or by the watcher); a client still there ends with
        # its pipe and writes client.json (a killed one writes nothing).
        if ($Tag -ne 'client') { $null = Wait-File (Join-Path $CDir 'client.json') 120 }
        Stop-Task $Tasks.client
        Start-Sleep -Seconds 2
        $rec.shown = Read-Json (Join-Path $CDir 'consent-shown-2.json')
        $rec.result = Read-Json (Join-Path $CDir 'consent-result-2.json')
        $rec.client = Read-Json (Join-Path $CDir 'client.json')
        $rec.brokers_after = @(Get-ProcList | Where-Object { $_.name -ieq 'purge-broker.exe' } | ForEach-Object { $_.pid })
        $rec.cut = Get-FixTruth
        $rec.store_cut = Get-SgStore $session
        Write-JsonFile $rec (Join-Path $CDir 'sg-exec.json') 12
        "M3S SG-EXEC $Tag flavour=$(if ($rec.press) { $rec.press.flavour }) watch=$(if ($rec.watch) { $rec.watch.state }) session=$session lines=$($rec.store_cut.journal_lines) last=$($rec.store_cut.journal_last_rec) index=$($rec.store_cut.index_state) brokers_after=$(@($rec.brokers_after).Count) cut_is_pre=$($rec.cut.digest -eq $rec.pre.digest)"
    }
    'sg-recover' {
        # A fresh broker (the client starts it with --consent toolkit): the pending list and the history; for rollback
        # and resume the recovery through the toolkit dialog, declined first: that changes nothing and runs nothing.
        Assert-SgCase $Tag
        Use-CurrentClient
        $ex = Read-Json (Join-Path $CDir 'sg-exec.json')
        $session = $(if ($ex) { "$($ex.session)" })
        $s = Start-Client "sg-$Tag-rec" (New-SgRecoverSpec $Tag $session)
        Write-JsonFile $s (Join-Path $s.dir 'start.json')
        Copy-Item -LiteralPath (Join-Path (Get-ConsentDir "sg-$Tag") 'sg-exec.json') -Destination (Join-Path $s.dir 'sg-exec.json') -ErrorAction SilentlyContinue
        $rec = [ordered]@{ case = $Tag; t = (NowIso); session = $session; before = (Get-FixTruth); store_before = (Get-SgStore $session) }
        if ($Tag -ne 'client') {
            $r = Get-Ready 1 $WaitSec
            if ($r) {
                [IO.File]::WriteAllText((Join-Path $CDir 'go-1'), (NowIso))
                $p = Invoke-Press 1 ([int]$r.broker_pid) $false
                $rec.declined = [ordered]@{ ready = $r; press = $p.press; result = $p.result; shown = (Read-Json (Join-Path $CDir 'consent-shown-1.json')) }
            }
            $rec.after_decline = Get-FixTruth
            $rec.store_after_decline = Get-SgStore $session
        }
        Write-JsonFile $rec (Join-Path $CDir 'sg-recover.json') 12
        "M3S SG-RECOVER $Tag session=$session declined=$(if ($rec.declined -and $rec.declined.result) { $rec.declined.result.kind }) flavour=$(if ($rec.declined -and $rec.declined.press) { $rec.declined.press.flavour }) unchanged=$(if ($rec.after_decline) { $rec.after_decline.digest -eq $rec.before.digest })"
    }
    'sg-recover-end' {
        Assert-SgCase $Tag
        Use-CurrentClient
        $recoverDir = $CDir
        $rv = Read-Json (Join-Path $CDir 'sg-recover.json')
        $session = $(if ($rv) { "$($rv.session)" })
        $ap = $null
        if ($Tag -ne 'client') {
            $r = Get-Ready 2 $WaitSec
            if ($r) {
                [IO.File]::WriteAllText((Join-Path $CDir 'go-2'), (NowIso))
                $p = Invoke-Press 2 ([int]$r.broker_pid) $true $WaitSec
                $ap = [ordered]@{ ready = $r; press = $p.press; result = $p.result; shown = (Read-Json (Join-Path $CDir 'consent-shown-2.json')) }
            }
        }
        $null = Wait-File (Join-Path $CDir 'client.json') $WaitSec
        Stop-Task $Tasks.client
        $client = Read-Json (Join-Path $recoverDir 'client.json')
        $readDir = $recoverDir
        $readerClient = $null
        if ($Tag -ne 'client' -and $ap.result.kind -eq 'result' -and $client.broker_exited -eq $true) {
            $reader = Start-Client "sg-$Tag-read" (New-SgRecoverSpec $Tag $session -ReadAfter)
            $readDir = $reader.dir
            $null = Wait-File (Join-Path $readDir 'client.json') 300
            Stop-Task $Tasks.client
            $readerClient = Read-Json (Join-Path $readDir 'client.json')
        }
        Start-Sleep -Seconds 2
        $sum = [ordered]@{ schema = 'purge.rig.m3sec.sg/1'; case = $Tag; t = (NowIso); consent_ui = $ConsentUi; session = $session
                            exec = (Read-Json (Join-Path $recoverDir 'sg-exec.json')); run = (Read-Json (Join-Path (Get-ConsentDir "sg-$Tag") 'sg-run.json')); recover = $rv; approved = $ap
                            pending = (Read-Json (Join-Path $recoverDir 'save-pending.json')); history = (Read-Json (Join-Path $recoverDir 'save-history.json'))
                            pending_after = (Read-Json (Join-Path $readDir 'save-pending-after.json')); history_after = (Read-Json (Join-Path $readDir 'save-history-after.json'))
                            client = $client; read_after_client = $readerClient; after = (Get-FixTruth); store_after = (Get-SgStore $session)
                           brokers_after = @(Get-ProcList | Where-Object { $_.name -ieq 'purge-broker.exe' } | ForEach-Object { $_.pid }) }
        Write-JsonFile $sum (Join-Path $Out "m3-consent-sg-$Tag.json") 14
        $pa = @($(if ($sum.pending_after) { $sum.pending_after.result.sessions }) | Where-Object { $_ }).Count
        "M3S SG-END $Tag approved=$(if ($ap -and $ap.result) { $ap.result.kind }) outcome=$(if ($ap -and $ap.result -and $ap.result.response) { $ap.result.response.result.outcome }) history=$(if ($sum.history_after) { $sum.history_after.result.state }) pending_after=$pa after_is_pre=$(if ($sum.exec -and $sum.exec.pre) { $sum.after.digest -eq $sum.exec.pre.digest })"
    }
    'client-end' {
        Use-CurrentClient
        $null = Wait-File (Join-Path $CDir 'client.json') $WaitSec
        Stop-Task $Tasks.client
        $client = Read-Json (Join-Path $CDir 'client.json')
        $sum = [ordered]@{
            schema = "purge.rig.m3sec.$Tag/1"; t = (NowIso); consent_ui = $ConsentUi; uac = (Get-UacValues); uac_silent = (Read-Json (Join-Path $Out 'uac-silent.json')); install = (Read-Json (Join-Path $Out 'install.json'))
            start = (Read-Json (Join-Path $CDir 'start.json')); launched = (Read-Json (Join-Path $CDir 'launched.json')); client = $client
            dialogs = @(Get-ConsentRecords $CDir 'dialog-*.json'); shown = @(Get-ConsentRecords $CDir 'consent-shown-*.json')
            ready = @(Get-ConsentRecords $CDir 'ready-*.json'); results = @(Get-ConsentRecords $CDir 'consent-result-*.json')
            attacks = @(Get-ConsentRecords $CDir 'attack-*.json'); controls = @(Get-ConsentRecords $CDir 'control-[0-9]*.json')
            approves = @(Get-ConsentRecords $CDir 'approve-*.json'); arms = @(Get-ConsentRecords $CDir 'arm-*.json')
            pages = @(Get-ConsentRecords $CDir 'page-*.json'); journal_start = (Read-Json (Join-Path $CDir 'journal-start.json')); journal_end = (Get-JournalState)
            fixture_marker = (Read-Json $FixMarker); fixture_arp_present = (Test-Path -LiteralPath $FixArp)
            # A toolkit run's own records (empty or null otherwise).
            probes = @(Get-ConsentRecords $CDir 'probe-*.json'); rule_arms = @(Get-ConsentRecords $CDir 'rule-arm-*.json')
            rule_enters = @(Get-ConsentRecords $CDir 'rule-enter-*.json'); rule_unseens = @(Get-ConsentRecords $CDir 'rule-unseen-*.json')
            rule_tabspaces = @(Get-ConsentRecords $CDir 'rule-tabspace-*.json'); rule_tabearlies = @(Get-ConsentRecords $CDir 'rule-tabearly-*.json')
            kill = (Read-Json (Join-Path $Out 'm3-consent-kill.json')); panic = (Read-Json (Join-Path $Out 'm3-consent-panic.json'))
        }
        $name = $(if ($Tag -eq 'consent') { 'm3-consent.json' } else { "m3-uac-flow-$Tag.json" })
        Write-JsonFile $sum (Join-Path $Out $name) 16
        "M3S CLIENT-END $Tag exit=$(if ($client) { $client.exit_code }) dialogs=$(@($sum.dialogs).Count) attacks=$(@($sum.attacks).Count) controls=$(@($sum.controls).Count) approves=$(@($sum.approves).Count)"
    }

    # --------------------------------------------------------------------------------------------- m3-uac
    'ui-start' {
        $exe = Join-Path $PFUI 'Purge.exe'
        $rec = [ordered]@{ t = (NowIso); ui_exe = $exe; present = (Test-Path -LiteralPath $exe); data_root_before = @(Get-TreeList $DataRoot); since = (Get-Date).AddSeconds(-2).ToString('o') }
        if (-not $rec.present) { Write-JsonFile $rec (Join-Path $Out 'ui-start.json') 8; 'M3S UI-START present=False'; break }
        . C:\cr\guest\m3-e2e-ui.ps1
        $l = LaunchMedium -Exe $exe -Arguments '--page programs' -TaskName $Tasks.ui -StartTimeoutSec 60
        $rec.ui_pid = $l.pid
        if ($l.pid) {
            $null = Invoke-Sec @('focuswin', "$($l.pid)", (Join-Path $Out 'ui-focus.json')) 60
            $win = Get-E2eWindow ([int]$l.pid) 45
            $rec.window = [bool]$win
            if ($win) {
                $rec.select = Select-E2eProgramRow $win $FixName '' 45
                if ($rec.select.ok) {
                    $button = (Wait-E2eElement { Find-E2eById $win 'UninstallButton' } 15 -Enabled).el
                    if ($button) {
                        $rec.uninstall = Invoke-E2eElement $button
                        $cont = (Wait-E2eElement { Find-E2eDialogButton $win 'Continue' } 15).el
                        if ($cont) {
                            # The host presses Space so Windows treats the elevation as interactive.
                            try {
                                $cont.SetFocus()
                                $rec.continue_focused = $true
                            } catch {
                                $rec.focus_error = $_.Exception.Message
                            }
                        }
                    }
                }
            }
        }
        Write-JsonFile $rec (Join-Path $Out 'ui-start.json') 8
        "M3S UI-START present=True ui_pid=$($l.pid) selected=$($rec.select.ok) continue_focused=$([bool]$rec.continue_focused)"
    }
    'ui-prompt' {
        $path = Join-Path $Out 'ui-start.json'
        $rec = Read-Json $path
        $c = Wait-Consent 30
        $rec | Add-Member -NotePropertyName consent_pid -NotePropertyValue $(if ($c) { $c.Id })
        $rec | Add-Member -NotePropertyName inputdesk -NotePropertyValue (Get-InputDesk (Join-Path $Out 'ui-inputdesk.json'))
        Write-JsonFile $rec $path 8
        "M3S UI-PROMPT consent=$(if ($c) { $c.Id } else { 'none' })"
    }
    'ui-result' {
        $st = Read-Json (Join-Path $Out 'ui-start.json')
        $rec = [ordered]@{ t = (NowIso); present = ($st -and $st.present) }
        if ($rec.present) {
            Start-Sleep -Seconds 3
            $spec = [ordered]@{ out = (Join-Path $Out 'ui-drive-bar.json'); pid = $st.ui_pid; action = 'read-bar'; wait_ms = 30000 }
            Write-Spec $spec (Join-Path $Out 'ui-spec-bar.json')
            $null = Invoke-Sec @('ui', (Join-Path $Out 'ui-spec-bar.json')) 120
            $bar = Read-Json $spec.out
            $rec.bar_found = ($bar -and $bar.bar_found)
            $rec.bar = $bar
            $rec.broker_processes = @(Get-ProcList | Where-Object { $_.name -ieq 'purge-broker.exe' } | ForEach-Object { $_.path })
            $rec.consent_still_up = (@(Get-Process consent -ErrorAction SilentlyContinue).Count -gt 0)
            $rec.events = @(Get-PurgeEvents ([datetime]$st.since))
            $rec.data_root_diff = @(Compare-TreeList @($st.data_root_before) (Get-TreeList $DataRoot))
            $rec.data_root_changed = ($rec.data_root_diff.Count -gt 0)
            $rec.fixture_arp_present = (Test-Path -LiteralPath $FixArp)
            $rec.uninstaller_ran = (Test-Path -LiteralPath $FixMarker)
            Stop-Task $Tasks.ui
            Get-ProcList | Where-Object { $_.path -and $_.path -ieq (Join-Path $PFUI 'Purge.exe') } | ForEach-Object { Stop-Process -Id $_.pid -Force -ErrorAction SilentlyContinue }
        }
        Write-JsonFile $rec (Join-Path $Out 'ui-result.json') 8
        "M3S UI-RESULT present=$($rec.present) bar=$($rec.bar_found) brokers=$(@($rec.broker_processes).Count) data_root_changed=$($rec.data_root_changed) arp=$($rec.fixture_arp_present)"
    }
    'flow-start' {
        if ($Tag -notin 'no', 'yes') { throw 'flow-start needs -Tag no|yes' }
        $spec = [ordered]@{ broker = $Broker; launch = 'runas'; window = $true; connects = 1; connect_wait_ms = 20000; exit_wait_ms = 120000; go = $true }
        if ($Tag -eq 'yes') {
            $spec.steps = @(@{ op = 'prepare'; program = $FixProgram }, @{ op = 'run'; quiet = $true; repeat = 1 }, @{ op = 'scan' },
                            @{ op = 'plan_execute'; select = 'all'; repeat = 1; restore_point = 'off' })
        } else { $spec.steps = @(@{ op = 'shutdown' }) }
        $before = @(Get-TreeList $DataRoot)
        Set-ConsentArgs $spec
        $s = Start-Client $Tag $spec
        $c = Wait-Consent 45
        Start-Sleep -Seconds 2
        $desk = Get-InputDesk (Join-Path $s.dir 'inputdesk-prompt.json')
        $rec = [ordered]@{ tag = $Tag; client = $s; consent_pid = $(if ($c) { $c.Id }); consent_session = $(if ($c) { $c.SessionId }); inputdesk = $desk; data_root_before = $before; since = (Get-Date).AddSeconds(-60).ToString('o') }
        Write-JsonFile $rec (Join-Path $s.dir 'start.json') 8
        "M3S FLOW-START $Tag client=$($s.client_pid) window_fg=$($s.window_foreground) consent=$(if ($c) { $c.Id } else { 'none' }) inputdesk_open=$($desk.open) inputdesk_error=$($desk.error)"
    }
    'flow-launch' {
        Use-CurrentClient
        $null = Wait-File (Join-Path $CDir 'launched.json') $WaitSec
        $l = Read-Json (Join-Path $CDir 'launched.json')
        $st = Read-Json (Join-Path $CDir 'start.json')
        $rec = [ordered]@{ tag = $Tag; launched = $l; consent_still_up = (@(Get-Process consent -ErrorAction SilentlyContinue).Count -gt 0) }
        if ($l -and $l.broker_pid) { $null = Invoke-Sec @('procinfo', "$($l.broker_pid)", (Join-Path $CDir 'broker-proc.json')) 30; $rec.broker = Read-Json (Join-Path $CDir 'broker-proc.json') }
        if ($Tag -eq 'no') {
            Start-Sleep -Seconds 3
            $rec.broker_processes = @(Get-ProcList | Where-Object { $_.name -ieq 'purge-broker.exe' } | ForEach-Object { $_.path })
            $rec.events = @(Get-PurgeEvents ([datetime]$st.since))
            $rec.data_root_diff = @(Compare-TreeList @($st.data_root_before) (Get-TreeList $DataRoot))
            $rec.data_root_changed = ($rec.data_root_diff.Count -gt 0)
            $null = Wait-File (Join-Path $CDir 'client.json') 30
            $rec.client = Read-Json (Join-Path $CDir 'client.json')
            Stop-Task $Tasks.client
        }
        Write-JsonFile $rec (Join-Path $CDir 'flow-launch.json') 8
        "M3S FLOW-LAUNCH $Tag ok=$(if ($l) { $l.ok }) error=$(if ($l) { $l.error }) broker=$(if ($l) { $l.broker_pid }) broker_il=$(if ($rec.broker) { $rec.broker.il }) broker_user=$(if ($rec.broker) { $rec.broker.user })"
    }
    'arm-next' {
        # The first appearance of dialog k: the arming test (a click before the delay does nothing), then an observe.
        Use-CurrentClient
        $k = [int]$Tag
        $r = Get-Ready $k $WaitSec
        if (-not $r) { "M3S ARM $k ready=False"; break }
        [IO.File]::WriteAllText((Join-Path $CDir "journal-before-$k.json"), (ConvertTo-Json (Get-JournalState) -Depth 4))
        # Nothing is observed before the arming test (its first click must come before the delay): the label is known.
        $aspec = [ordered]@{ out = (Join-Path $CDir "arm-$k.json"); broker_pid = [int]$r.broker_pid; go_file = (Join-Path $CDir "go-$k"); wait_ms = 300000
                             renavigate = $false; tick = $false; early_ms = 300; late_ms = 1800; click_late = $false
                             primary_label = $(if ($r.method -eq 'uninstall.run') { $UninstallPrimaryLabel } else { $null }) }
        Write-Spec $aspec (Join-Path $CDir "spec-arm-$k.json")
        $null = Invoke-Sec @('arm', (Join-Path $CDir "spec-arm-$k.json")) 400
        $a = Read-Json $aspec.out
        $d = Invoke-Observe ([int]$r.broker_pid) (Join-Path $CDir "dialog-$k.json")
        $null = Wait-File (Join-Path $CDir "consent-shown-$k.json") 10
        $sh = Read-Json (Join-Path $CDir "consent-shown-$k.json")
        "M3S ARM $k method=$($r.method) found=$($a.found) fg_at_found=$($a.foreground_at_found) early_ms=$($a.early_click_ms) alive_after_early=$($a.dialog_alive_after_early) enabled_late=$($a.primary_enabled_late) $(Format-Dialog $d) shown_code=$(if ($sh) { $sh.params.code })"
    }
    'page-next' {
        Use-CurrentClient
        $k = [int]$Tag
        $r = Read-Json (Join-Path $CDir "ready-$k.json")
        $bp = [int]$r.broker_pid
        $pspec = [ordered]@{ out = (Join-Path $CDir "press-page-$k.json"); broker_pid = $bp; tick = $false; button = 9001; arm_wait_ms = 200; wait_ms = 10000 }
        Write-Spec $pspec (Join-Path $CDir "spec-page-$k.json")
        $null = Invoke-Sec @('press', (Join-Path $CDir "spec-page-$k.json")) 60
        $tmp = Join-Path $CDir "page-$k-tmp.json"
        $d = Invoke-Observe $bp $tmp
        $f = Join-Path $CDir ("page-$k-{0:D2}.json" -f [int]$d.page)
        Move-Item -LiteralPath $tmp -Destination $f -Force
        "M3S PAGE $k last=$([bool]$d.has_primary) $(Format-Dialog $d)"
    }
    'arm-current' {
        # The last page again (Back, Next restarts the delay): tick the box at +100 ms, click the button at +300 ms.
        Use-CurrentClient
        $k = [int]$Tag
        $r = Read-Json (Join-Path $CDir "ready-$k.json")
        # The primary's label as observed on the last page (page-next), else on the first observe of dialog k.
        $seen = @(@(Get-ChildItem -LiteralPath $CDir -Filter "page-$k-*.json" -File -ErrorAction SilentlyContinue | Sort-Object Name -Descending | ForEach-Object { Read-Json $_.FullName }) +
                  @(Read-Json (Join-Path $CDir "dialog-$k.json")) | Where-Object { $_ -and $_.has_primary -eq $true -and $_.labels -and $_.labels.primary })
        $aspec = [ordered]@{ out = (Join-Path $CDir "arm-$k.json"); broker_pid = [int]$r.broker_pid; wait_ms = 10000
                             renavigate = $true; tick = $true; early_ms = 300; late_ms = 1800; click_late = $false
                             primary_label = $(if ($seen.Count) { "$($seen[0].labels.primary)" } else { $null }) }
        Write-Spec $aspec (Join-Path $CDir "spec-arm-$k.json")
        $null = Invoke-Sec @('arm', (Join-Path $CDir "spec-arm-$k.json")) 120
        $a = Read-Json $aspec.out
        $d = Invoke-Observe ([int]$r.broker_pid) (Join-Path $CDir "dialog-$k-last.json")
        "M3S ARM $k renavigated=$($a.renavigated) early_ms=$($a.early_click_ms) alive_after_early=$($a.dialog_alive_after_early) enabled_after_early=$($a.primary_enabled_after_early) enabled_late=$($a.primary_enabled_late) $(Format-Dialog $d)"
    }
    'std-start' {
        # T8: a standard user runs the rig client. The disposable admin lets the host test credentials
        # while the guestcontrol password stays in its original password file.
        $fixtureAdmin = $false
        if ($Tag -eq 'fixture-admin') {
            $name = 'PurgeRigUacAdmin'
            Log '  creating the disposable local UAC administrator'
            $null = & net.exe user $name 'PurgeRigOnly489x' /add /passwordchg:no /expires:never 2>&1
            if ($LASTEXITCODE -ne 0) { throw "Could not create the disposable UAC administrator (net exit $LASTEXITCODE)" }
            $sid = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
            $group = ($sid.Translate([Security.Principal.NTAccount]).Value -split '\\', 2)[-1]
            Log '  adding the disposable account to the local administrators group'
            $null = & net.exe localgroup $group "$env:COMPUTERNAME\$name" /add 2>&1
            if ($LASTEXITCODE -ne 0) { throw "Could not add the disposable account to Administrators (net exit $LASTEXITCODE)" }
            $credUi = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\CredUI'
            $null = New-Item -Path $credUi -Force
            $null = New-ItemProperty -LiteralPath $credUi -Name EnumerateAdministrators -Value 0 -PropertyType DWord -Force
            $fixtureAdmin = $true
        }
        $dir = Get-ConsentDir 'std'
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
        Grant-UsersModify $dir
        Set-CurrentClient $dir
        $chars = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'
        $rng = New-Object Security.Cryptography.RNGCryptoServiceProvider
        $bytes = New-Object byte[] 20; $rng.GetBytes($bytes)
        $pw = 'Px9!' + (-join @($bytes | ForEach-Object { $chars[$_ % $chars.Length] }))
        $null = & net.exe user $StdUser /delete 2>&1
        $o = & net.exe user $StdUser $pw /add /passwordchg:no /expires:never 2>&1
        $rec = [ordered]@{ t = (NowIso); user_created = ($LASTEXITCODE -eq 0); net = "$o" -replace [regex]::Escape($pw), '***'; data_root_before = @(Get-TreeList $DataRoot); since = (Get-Date).AddSeconds(-2).ToString('o') }
        $spec = [ordered]@{ out = $dir; broker = $Broker; launch = 'runas'; connects = 3; connect_wait_ms = 15000; hold_ms = 60000; exit_wait_ms = 5000; go = $false; steps = @(@{ op = 'shutdown' }) }
        Write-Spec $spec (Join-Path $dir 'spec.json')
        $sec = ConvertTo-SecureString $pw -AsPlainText -Force
        $cred = New-Object Management.Automation.PSCredential(".\$StdUser", $sec)
        $pw = $null
        try {
            $p = Start-Process -FilePath $ClientImg -ArgumentList @('client', "`"$(Join-Path $dir 'spec.json')`"") -Credential $cred -LoadUserProfile -WorkingDirectory $PF -PassThru
            $rec.client_pid = $p.Id
        } catch { $rec.start_error = $_.Exception.Message }
        $c = Wait-Consent 60
        $rec.consent_pid = $(if ($c) { $c.Id })
        Start-Sleep -Seconds 2
        $rec.inputdesk = Get-InputDesk (Join-Path $dir 'inputdesk-prompt.json')
        Write-JsonFile $rec (Join-Path $dir 'start.json') 8
        "M3S STD-START fixture_admin=$fixtureAdmin user_created=$($rec.user_created) client=$($rec.client_pid) consent=$(if ($c) { $c.Id } else { 'none' }) error=$($rec.start_error)"
    }
    'std-result' {
        Use-CurrentClient
        $st = Read-Json (Join-Path $CDir 'start.json')
        $null = Wait-File (Join-Path $CDir 'launched.json') $WaitSec
        $l = Read-Json (Join-Path $CDir 'launched.json')
        $rec = [ordered]@{ t = (NowIso); launched = $l; consent_still_up = (@(Get-Process consent -ErrorAction SilentlyContinue).Count -gt 0) }
        $bp = $null
        if ($l -and $l.broker_pid) {
            $null = Invoke-Sec @('procinfo', "$($l.broker_pid)", (Join-Path $CDir 'broker-proc.json')) 30
            $rec.broker = Read-Json (Join-Path $CDir 'broker-proc.json')
            try { $bp = [Diagnostics.Process]::GetProcessById([int]$l.broker_pid); $null = $bp.Handle } catch { $bp = $null }
        }
        $null = Wait-File (Join-Path $CDir 'client.json') 90
        $rec.client = Read-Json (Join-Path $CDir 'client.json')
        if ($bp) { if ($bp.WaitForExit(90000)) { $rec.broker_exit_code = $bp.ExitCode } else { $rec.broker_exit_code = 'running' } }
        Start-Sleep -Seconds 2
        $rec.events = @(Get-PurgeEvents ([datetime]$st.since))
        $rec.data_root_diff = @(Compare-TreeList @($st.data_root_before) (Get-TreeList $DataRoot))
        $rec.data_root_changed = ($rec.data_root_diff.Count -gt 0)
        $null = & net.exe user $StdUser /delete 2>&1
        $rec.start = $st
        Write-JsonFile $rec (Join-Path $Out 'm3-uac-std.json') 10
        $cn = @($rec.client.connects)
        "M3S STD-RESULT launch_ok=$(if ($l) { $l.ok }) broker_user=$(if ($rec.broker) { $rec.broker.user }) precheck=$($rec.client.precheck) opened=$(@($cn | Where-Object { $_.opened }).Count) open_error=$(@($cn | ForEach-Object { $_.open_error }) -join ',') exit=$($rec.broker_exit_code)"
    }
    # ------------------------------------------------------------- consent checks 1 (docs\VM_CONSENT_CHECKS.md)
    'ime-setup' {
        # -Tag ja|zh: the IME layout added and made the default; the host restarts the guest after it.
        $rec = Install-CcIme $Tag { param($m) Log $m }
        Write-JsonFile $rec (Join-Path $Out 'ime-setup.json') 10
        $want = (Get-CcImeSpec $Tag).tag
        $ok = @(@($rec.after_set.language_list | ForEach-Object { $_.tag }) | Where-Object { "$_" -like "$($want.Split('-')[0])*" }).Count -gt 0
        "M3S IME-SETUP $(if ($ok) { 'OK' } else { 'FAIL' }) layout=$Tag capability=$(($rec.capability_after) -join '; ') steps=$(($rec.steps) -join ' | ')"
    }
    'ime-check' {
        $st = Get-CcImeState
        Write-JsonFile $st (Join-Path $Out "ime-check$(if ($Tag) { "-$Tag" }).json") 8
        "M3S IME-CHECK langs=$(($st.language_list | ForEach-Object { $_.tag }) -join ',') layouts=$(($st.notepad_layouts | ForEach-Object { $_.hkl + '/' + $_.ime_file }) -join ',')"
    }
    'ime-attack' {
        # -Tag k, -Scenario <name> (ccprobe.cs): real input from high against the fresh dialog k with the IME layout
        # active; the dialog must stay up or end as consent_declined, and nothing may run.
        Use-CurrentClient
        $k = [int]$Tag
        $r = Read-Json (Join-Path $CDir "ready-$k.json")
        if (-not $r) { "M3S IMEATTACK $k $Scenario ready=False"; break }
        $bp = [int]$r.broker_pid
        $start = Get-ConsentAttackStart $k $bp (Join-Path $CDir "ipre-$k.json")
        $recPath = Join-Path $CDir "ime-$Scenario-$k.json"
        if ($start.not_run) {
            Write-JsonFile ([ordered]@{ k = $k; scenario = $Scenario; kind = $r.method; not_run = $start.not_run; result_kind = $start.result_kind }) $recPath 12
            "M3S IMEATTACK $k $Scenario not_run=True reason=$($start.not_run)"
            break
        }
        $j0 = Get-JournalState
        $markerBefore = Get-FixtureMarkerHash
        $null = Invoke-Sec @('focus', "$bp", (Join-Path $CDir "ifocus-$k.json")) 30
        $io = Join-Path $CDir "ime-drive-$Scenario-$k.json"
        $shots = Join-Path $Out 'ime-shots'
        New-Item -ItemType Directory -Force $shots | Out-Null
        $p = Start-Process -FilePath (Join-Path $Bin 'ccprobe.exe') -ArgumentList @('ime', "$bp", $io, (Join-Path $shots "k$k"), $Scenario) -PassThru -WindowStyle Hidden
        if (-not $p.WaitForExit(180000)) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
        $drive = Read-Json $io
        Start-Sleep -Milliseconds 800
        $post = Invoke-Observe $bp (Join-Path $CDir "ipost-$k.json") 3000
        $j1 = Get-JournalState
        $effects = Get-AttackEffects $start.pre $post $k $j0 $j1 $markerBefore
        $res = Get-ConsentAttackResult $start.result_path $post
        $effects.answered = ($effects.answered -or $null -ne $res)
        $cleanup = $null
        if (-not $res) {
            # Still up: freeze the measured state, then end the request (as consent-control does) so the client can ask again.
            $cspec = [ordered]@{ out = (Join-Path $CDir "ime-cleanup-$Scenario-$k.json"); broker_pid = $bp; method = 'cleanup'; mode = 'cleanup'; result_file = $start.result_path }
            $cp = Join-Path $CDir "ime-cleanup-spec-$Scenario-$k.json"
            Write-Spec $cspec $cp
            $null = Invoke-Sec @('drive', $cp) 60
            $null = Wait-File $start.result_path 30
            $after = Read-Json $start.result_path
            $cleanup = [ordered]@{ result_kind = $after.kind; declined = ($after.kind -eq 'consent_declined') }
        }
        $steps = @($drive.steps)
        $imeOn = @($steps | Where-Object { $_.ime_open_status -eq 1 }).Count
        $imeWin = @($steps | ForEach-Object { @($_.ime_windows) } | Where-Object { $_ -and $_.visible })
        $candWin = @($imeWin | Where-Object { "$($_.class)" -match 'Candidate' })
        $layouts = @($steps | ForEach-Object { "$($_.foreground_layout)/$($_.foreground_ime_file)" } | Select-Object -Unique)
        $approved = ($res -and $res.kind -ne 'consent_declined')
        $rec = [ordered]@{ k = $k; scenario = $Scenario; kind = $r.method; level = 'high'; drive = $drive; pre = $start.pre; post = $post; effects = $effects
                           result_kind = $(if ($res) { $res.kind }); cleanup = $cleanup; approved = [bool]$approved
                           ime_open_steps = $imeOn; ime_visible_windows = @($imeWin).Count; candidate_windows = @($candWin).Count; layouts = $layouts
                           journal_changed = (-not (Test-JournalSame $j0 $j1)); uninstaller_ran = [bool]$effects.uninstaller_ran }
        Write-JsonFile $rec $recPath 14
        "M3S IMEATTACK $k $Scenario steps=$($steps.Count) layouts=$($layouts -join ',') ime_open_steps=$imeOn ime_windows=$(@($imeWin).Count) candidate_windows=$(@($candWin).Count) dialog_gone=$($effects.dialog_gone) answered=$($effects.answered) result_kind=$($rec.result_kind) cleanup_declined=$(if ($cleanup) { $cleanup.declined }) approved=$approved journal_changed=$($rec.journal_changed) uninstaller_ran=$($rec.uninstaller_ran)"
    }
    'ime-stash' {
        # -Tag <ui>: the client directory of the renderer just finished, kept under another name (the next consent-start removes it).
        Use-CurrentClient
        $dst = Join-Path $Out "stash-$Tag"
        if (Test-Path -LiteralPath $dst) { Remove-Item -LiteralPath $dst -Recurse -Force }
        Copy-Item -LiteralPath $CDir -Destination $dst -Recurse -Force
        "M3S IME-STASH $Tag files=$(@(Get-ChildItem $dst -Recurse -File).Count)"
    }
    'dpi-setup' {
        # -Tag n: the guest's monitors extended and each given its Windows scale (-Arg2 "100,150": monitor 1, 2, ...).
        $cc = Join-Path $Bin 'ccprobe.exe'
        $rec = [ordered]@{ t = (NowIso); want = $Arg2 }
        $null = Start-Process -FilePath (Join-Path $env:WINDIR 'System32\DisplaySwitch.exe') -ArgumentList '/extend' -PassThru -WindowStyle Hidden
        Start-Sleep -Seconds 6
        $null = Start-Process -FilePath $cc -ArgumentList @('displays', (Join-Path $Out 'dpi-displays-before.json')) -Wait -WindowStyle Hidden
        $before = Read-Json (Join-Path $Out 'dpi-displays-before.json')
        $rec.before = $before
        $scales = @($Arg2 -split ',' | Where-Object { $_ })
        $rec.set = @()
        for ($i = 0; $i -lt $scales.Count -and $i -lt @($before.displays).Count; $i++) {
            $gdi = "$(@($before.displays)[$i].gdi)"
            if (-not $gdi) { continue }
            $o = Join-Path $Out "dpi-setscale-$i.json"
            $pp = Start-Process -FilePath $cc -ArgumentList @('setscale', $o, $gdi, $scales[$i]) -PassThru -Wait -WindowStyle Hidden
            $rec.set += [ordered]@{ index = $i; gdi = $gdi; pct = $scales[$i]; exit = $pp.ExitCode; result = (Read-Json $o) }
        }
        Start-Sleep -Seconds 3
        $null = Start-Process -FilePath $cc -ArgumentList @('displays', (Join-Path $Out 'dpi-displays-after.json')) -Wait -WindowStyle Hidden
        $after = Read-Json (Join-Path $Out 'dpi-displays-after.json')
        $rec.after = $after
        Write-JsonFile $rec (Join-Path $Out 'dpi-setup.json') 14
        $mons = @($after.monitors | ForEach-Object { "$($_.device)=$($_.scale_pct)%@$($_.rect.left),$($_.rect.top) $($_.rect.w)x$($_.rect.h)" })
        "M3S DPI-SETUP monitors=$(@($after.monitors).Count) displays=$(@($after.displays).Count) $($mons -join '; ') set_exit=$((@($rec.set | ForEach-Object { $_.exit })) -join ',')"
    }
    'dpi-arrange' {
        # -Tag k, -Arg2 "park,cursor": the client's window on monitor <park>, the cursor on monitor <cursor>, before dialog k is asked.
        Use-CurrentClient
        $k = [int]$Tag
        $st = Read-Json (Join-Path $CDir 'start.json')
        $pc = @($Arg2 -split ',')
        $o = Join-Path $CDir "dpi-arrange-$k.json"
        $pp = Start-Process -FilePath (Join-Path $Bin 'ccprobe.exe') -ArgumentList @('arrange', $o, "$($st.client_pid)", $pc[0], $pc[1]) -PassThru -Wait -WindowStyle Hidden
        $a = Read-Json $o
        "M3S DPI-ARRANGE $k exit=$($pp.ExitCode) park=$($pc[0]) cursor=$($pc[1]) window_monitor=$($a.window_monitor_after) rect=$($a.after.left),$($a.after.top) $($a.after.w)x$($a.after.h) cursor_at=$($a.cursor.x),$($a.cursor.y) error=$($a.error)"
    }
    'dpi-measure' {
        # -Tag k: after consent-next k: the broker's windows (class, rectangle, DPI, monitor) against the client window's.
        Use-CurrentClient
        $k = [int]$Tag
        $r = Read-Json (Join-Path $CDir "ready-$k.json")
        if (-not $r) { "M3S DPI-MEASURE $k ready=False"; break }
        $st = Read-Json (Join-Path $CDir 'start.json')
        $bp = [int]$r.broker_pid
        $cc = Join-Path $Bin 'ccprobe.exe'
        Start-Sleep -Milliseconds 1500
        $ob = Join-Path $CDir "dpi-broker-$k.json"; $oc = Join-Path $CDir "dpi-client-$k.json"; $om = Join-Path $CDir "dpi-monitors-$k.json"
        $null = Start-Process -FilePath $cc -ArgumentList @('windows', "$bp", $ob) -Wait -WindowStyle Hidden
        $null = Start-Process -FilePath $cc -ArgumentList @('windows', "$($st.client_pid)", $oc) -Wait -WindowStyle Hidden
        $null = Start-Process -FilePath $cc -ArgumentList @('displays', $om) -Wait -WindowStyle Hidden
        $b = Read-Json $ob; $c = Read-Json $oc; $m = Read-Json $om
        $dlg = @($b.windows | Where-Object { $_.visible -and $_.class -ne 'CicMarshalWndClass' -and $_.class -ne 'OleMainThreadWndClass' } | Sort-Object { - ($_.rect.w * $_.rect.h) })[0]
        $par = @($c.windows | Where-Object { $_.visible -and "$($_.owner)" -eq '0' } | Sort-Object { - ($_.rect.w * $_.rect.h) })[0]
        $mon = $(if ($dlg) { @($m.monitors)[[int]$dlg.monitor] })
        $pmon = $(if ($par) { @($m.monitors)[[int]$par.monitor] })
        $dx = $(if ($dlg -and $par) { $dlg.rect.cx - $par.rect.cx }); $dy = $(if ($dlg -and $par) { $dlg.rect.cy - $par.rect.cy })
        $wk = $(if ($pmon) { $pmon.work })
        $inWork = $(if ($dlg -and $wk) { ($dlg.rect.left -ge $wk.left -and $dlg.rect.top -ge $wk.top -and $dlg.rect.right -le $wk.right -and $dlg.rect.bottom -le $wk.bottom) })
        $rec = [ordered]@{ k = $k; kind = $r.method; consent_ui = $ConsentUi; dialog = $dlg; parent = $par; broker_windows = $b.windows; monitors = $m.monitors; displays = $m.displays
                           dialog_monitor = $(if ($dlg) { $dlg.monitor }); parent_monitor = $(if ($par) { $par.monitor })
                           dx = $dx; dy = $dy; in_parent_work_area = $inWork
                           dialog_dpi = $(if ($dlg) { $dlg.dpi }); parent_monitor_dpi = $(if ($pmon) { $pmon.effective_dpi }); dialog_monitor_dpi = $(if ($mon) { $mon.effective_dpi })
                           dialog_logical_w = $(if ($dlg -and $dlg.dpi) { [math]::Round($dlg.rect.w * 96.0 / $dlg.dpi, 1) }); dialog_logical_h = $(if ($dlg -and $dlg.dpi) { [math]::Round($dlg.rect.h * 96.0 / $dlg.dpi, 1) })
                           arrange = (Read-Json (Join-Path $CDir "dpi-arrange-$k.json")) }
        Write-JsonFile $rec (Join-Path $CDir "dpi-measure-$k.json") 14
        "M3S DPI-MEASURE $k kind=$($r.method) dialog=$(if ($dlg) { "$($dlg.class) $($dlg.rect.w)x$($dlg.rect.h)@$($dlg.rect.left),$($dlg.rect.top) dpi=$($dlg.dpi) mon=$($dlg.monitor)" } else { 'none' }) parent=$(if ($par) { "$($par.rect.w)x$($par.rect.h)@$($par.rect.left),$($par.rect.top) mon=$($par.monitor) mon_dpi=$($pmon.effective_dpi)" } else { 'none' }) dx=$dx dy=$dy in_work=$inWork logical=$($rec.dialog_logical_w)x$($rec.dialog_logical_h)"
    }
    'uac-summary' {        $no = Get-ConsentDir 'no'
        $sum = [ordered]@{
            schema = 'purge.rig.m3sec.uac/1'; t = (NowIso); uac = (Read-Json (Join-Path $Out 'uac-check-start.json')); install = (Read-Json (Join-Path $Out 'install.json'))
            ui_start = (Read-Json (Join-Path $Out 'ui-start.json')); ui_result = (Read-Json (Join-Path $Out 'ui-result.json'))
            no = [ordered]@{ start = (Read-Json (Join-Path $no 'start.json')); launch = (Read-Json (Join-Path $no 'flow-launch.json')) }
            yes = (Read-Json (Join-Path $Out 'm3-uac-flow-yes.json')); yes_launch = (Read-Json (Join-Path (Get-ConsentDir 'yes') 'flow-launch.json'))
            std = (Read-Json (Join-Path $Out 'm3-uac-std.json'))
        }
        Write-JsonFile $sum (Join-Path $Out 'm3-uac.json') 18
        "M3S UAC-SUMMARY ui=$([bool]$sum.ui_result) no=$([bool]$sum.no.launch) yes=$([bool]$sum.yes) std=$([bool]$sum.std)"
    }
}
