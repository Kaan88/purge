<#
  Package A host driver: M4/M6 UI run, second half (vm/RIG.md section 21, docs/M4M6_VM_PLAN.md sections 2A, 5).
  Dot-sources rig-m3.ps1 and rig-ui-run.ps1; all VM operations target Inbound-Win11-Test at purge-022-base.
  ASCII only: Windows PowerShell 5.1 reads BOM-less scripts as ANSI.

  Usage:
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File vm\rig-ui-m4.ps1 `
      -Setup C:\purge-build\setup\Purge-Setup-1.0.0.exe `
      -Evidence C:\purge-build\m4m6\ui-m4-run1 [-DryRun] [-KeepFailedState]
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Setup,
    [Parameter(Mandatory)][string]$Evidence,
    [switch]$DryRun,
    [switch]$KeepFailedState
)
$ErrorActionPreference = 'Stop'
# Save parameters before dot-sourcing rig-m3.ps1 (which declares its own $Setup and $DryRun).
$m4SetupArg = $Setup
$m4EvidenceArg = $Evidence
$m4DryRunArg = [bool]$DryRun
$m4KeepFailedArg = [bool]$KeepFailedState

. (Join-Path $PSScriptRoot 'rig-m3.ps1')
. (Join-Path $PSScriptRoot 'rig-ui-run.ps1')

function Send-M4File([string]$Source, [string]$Destination) {
    $r = Invoke-Guest @('copyto', $Source, $Destination)
    if ($r.code -ne 0) { throw "Could not copy $Source to guest: $($r.out -join ' ')" }
}

function Save-M4GuestDir([string]$Label, [string]$SubPath, [switch]$Required) {
    # VirtualBox copyfrom --recursive C:\cr\out\<SubPath> <dst> copies the folder's contents directly
    # into <dst>, so pass <uiEvidence>\<SubPath> to preserve the ui-m4\, ui-run\, m3-e2e\ layout.
    $dst = Join-Path $uiEvidence $SubPath
    $null = New-Item -ItemType Directory -Force -Path $dst
    $r = Invoke-Guest @('copyfrom', '--recursive', "C:\cr\out\$SubPath", $dst)
    if ($r.code -ne 0) {
        if ($Required) { throw "$Label evidence transfer failed: $($r.out -join ' ')" }
        Write-RigLog "  partial $Label evidence: $($r.out -join ' ')"
    }
}

function Assert-M4Disk {
    try {
        Assert-UiDisk
    } catch {
        $script:M4ReserveStop = $true
        $script:RigDiskStop = $true
        throw
    }
}

function Get-M4CurrentSnapshot {
    $r = Invoke-VBox @('showvminfo', $M3Vm, '--machinereadable')
    if ($r.code -ne 0) { return $null }
    (ConvertFrom-MachineReadable $r.out)['CurrentSnapshotName']
}

function Invoke-M4Guest([string]$Phase, [string]$Arguments = '', [string]$Shot = '', [int]$TimeoutSec = 180) {
    Assert-M4Disk
    $job = Invoke-GuestJob -Text "& 'C:\cr\guest\ui-m4.ps1' -Phase '$Phase' $Arguments" `
        -Name "ui-m4-$Phase" -TimeoutSec $TimeoutSec -LogCopy (Join-Path $uiEvidence "$Phase.log")
    if ($Shot) { Save-M3E2eShot $Shot }
    if (-not $job.done -or $job.log -notmatch "(?m)^UIM4 OK $Phase\s*$") {
        throw "Guest phase $Phase failed; see $($job.log_file)"
    }
    if ($job.log -match '(?m)^UIM4 CONTINUE\s*$') {
        if (-not (Send-M3Keys 'space')) { throw "Could not send Continue key for $Phase" }
    }
}

# Validate inputs and VMPWFILE before creating the evidence directory.
$setupFile = Get-Item -LiteralPath $m4SetupArg
if ($setupFile.PSIsContainer) { throw '-Setup must be an installer file' }
$setupVersion = $setupFile.VersionInfo.ProductVersion.Trim()
$setupSha = (Get-FileHash -LiteralPath $setupFile.FullName -Algorithm SHA256).Hash

if (-not $env:VMPWFILE -or -not (Test-Path -LiteralPath $env:VMPWFILE -PathType Leaf)) {
    throw 'VMPWFILE must name the laptop guest password file'
}
if ([IO.File]::ReadAllText($env:VMPWFILE) -match '(?im)^\s*password\s*=') {
    throw 'This driver requires a bare VirtualBox password file'
}
$script:PwFile = $env:VMPWFILE

$uiEvidence = [IO.Path]::GetFullPath($m4EvidenceArg).TrimEnd('\')
if (Test-Path -LiteralPath $uiEvidence) { throw "Evidence already exists: $uiEvidence" }
$null = New-Item -ItemType Directory -Force -Path $uiEvidence
$script:RigLogFile = Join-Path $uiEvidence 'host.log'
$script:E2eDir = $uiEvidence
$script:E2eShots = New-Object System.Collections.ArrayList
$script:E2eLines = New-Object System.Collections.ArrayList
$script:E2eNull = $false

$uiSummary = [ordered]@{
    package = 'A'
    mode = $(if ($m4DryRunArg) { 'dry-run' } else { 'scored' })
    vm = $M3Vm
    snapshot = $UiSnapshot
    snapshot_restored = $false
    vm_current_snapshot = $null
    setup_path = $setupFile.FullName
    setup_version = $setupVersion
    setup_sha256 = $setupSha
    result = 'failed'
    started = (Get-Date).ToString('o')
    disk = (New-Object System.Collections.ArrayList)
    consent = (New-Object System.Collections.ArrayList)
    checks = [ordered]@{}
}

$ownsVm = $false
$script:M4ReserveStop = $false
# Chain rig.ps1's existing poll hook (C:/E: env reserves) rather than replacing it.
$prevPollCheck = $script:RigGuestPollCheck
$script:RigGuestPollCheck = {
    try {
        if ($prevPollCheck) { & $prevPollCheck }
        $free = (Get-PSDrive E).Free
        if ($free -lt 5GB) {
            $script:RigDiskStop = $true
            throw "E: reached the 5 GiB free-space floor ($free bytes remain)"
        }
    } catch {
        $script:M4ReserveStop = $true
        throw
    }
}

try {
    Assert-M3Start
    Assert-M4Disk
    if ($uiSummary.disk[0].E -lt 8GB) { throw 'Need 8 GiB free on E: before starting the VM' }
    if ((Get-VmState) -ne 'poweroff') { throw "$M3Vm must be powered off before restore" }

    $prepPath = 'E:\purge-evidence\ui-run-snapshot-prep\setup.json'
    $prep = Read-M3Json $prepPath
    $baseSha = $prep.files.'Purge.exe'.sha256
    if (-not $prep.ok -or $prep.upgrade -or $prep.version -ne '0.2.2' -or
        $prep.sha256 -ne '8F1010A748AE81CE51E4CA9EE4F88E5B2EF9B748993F696F7DF69B4F4672A753' -or
        $baseSha -notmatch '^[0-9a-f]{64}$') {
        throw 'Invalid offline snapshot provenance'
    }

    $installers = [ordered]@{}
    foreach ($app in '7zip', 'npp') { $installers[$app] = Get-UiInstaller $app }

    $ownsVm = $true
    Restore-Base -Snapshot $UiSnapshot -No3D -DiagDir $uiEvidence
    $r = Invoke-Guest @('mkdir', '--parents', 'C:\cr\ui-run')
    if ($r.code -ne 0) { throw ($r.out -join ' ') }

    $guestFiles = 'riglib.ps1','inno-setup.ps1','m3-e2e.ps1','m3-e2e-ui.ps1','m3-e2e-msi.ps1','apps.ps1','m1b-exec.ps1','m3sec.cs','ui-run.ps1','ui-run-setup.ps1','ui-run-provider.ps1','ui-m4.ps1'
    $r = Invoke-Guest (@('copyto', '--target-directory', 'C:\cr\guest\') + @($guestFiles | ForEach-Object { Join-Path $PSScriptRoot "guest\$_" }))
    if ($r.code -ne 0) { throw ($r.out -join ' ') }

    Send-M4File $setupFile.FullName 'C:\cr\ui-run\setup.exe'
    foreach ($app in '7zip', 'npp') {
        $pkg = $installers[$app]
        $manifest = Join-Path $uiEvidence "$app-input.json"
        $pkg | ConvertTo-Json | Set-Content -LiteralPath $manifest -Encoding UTF8
        Send-M4File $pkg.source $pkg.path
        Send-M4File $manifest "C:\cr\ui-run\$app.json"
    }

    $job = Invoke-GuestJob -Text "& 'C:\cr\guest\ui-run-setup.ps1' -Version '$setupVersion' -Sha256 '$setupSha' -ExpectedBaseSha '$baseSha' -Upgrade" `
        -Name 'ui-m4-setup' -TimeoutSec 650 -LogCopy (Join-Path $uiEvidence 'setup.log')
    if (-not $job.done -or $job.log -notmatch '(?m)^UIRUN OK setup\s*$') { throw 'Setup upgrade did not pass' }
    $uiSummary.checks.setup = $true

    # Install 7-Zip and Notepad++ for flows 1-5.
    foreach ($app in '7zip', 'npp') {
        $null = Invoke-M3E2eStep 'release-prepare' $app -TimeoutSec 450
    }
    Invoke-M4Guest 'prepare-portable'

    # Flow 1: Forced remove of a listed program (Notepad++).
    Invoke-M4Guest 'forced-program-open' '' '01-forced-program-dialog'
    $null = Invoke-M3E2eUac '02-forced-program-uac' 'npp' 'run'
    Invoke-M4Guest 'forced-program-review' '' '03-forced-program-leftovers' -TimeoutSec 300
    $null = Invoke-M3E2eUac '04-forced-program-move-uac' 'npp' 'plan'
    Wait-UiConsent 'npp' 'plan' '05-forced-program-consent'
    $null = Invoke-M3E2eStep 'consent-approve' 'npp' 'plan' -TimeoutSec 100
    Invoke-M4Guest 'forced-program-history' '' '06-forced-program-history' -TimeoutSec 180
    $null = Invoke-M3E2eUac '07-forced-program-restore-uac' 'npp' 'undo'
    Wait-UiConsent 'npp' 'undo' '08-forced-program-restore-consent'
    $null = Invoke-M3E2eStep 'consent-approve' 'npp' 'undo' -TimeoutSec 100
    Invoke-M4Guest 'forced-program-restore' '' '09-forced-program-restored'
    $uiSummary.checks.forced_program = $true

    # Flow 2: Forced remove of a folder (split for host UAC on broker refusals and portable scan).
    Invoke-M4Guest 'forced-folder-submit-windows' '' '10a-forced-folder-win-submit'
    $null = Invoke-M3E2eUac '10b-forced-folder-win-uac' 'npp' 'run'
    Invoke-M4Guest 'forced-folder-check-windows' '' '10c-forced-folder-win-refusal'
    $null = Invoke-M3E2eUac '10d-forced-folder-app-uac' 'npp' 'run'
    Invoke-M4Guest 'forced-folder-check-app' '' '10e-forced-folder-app-refusal'
    $null = Invoke-M3E2eUac '11-forced-folder-uac' 'npp' 'run'
    Invoke-M4Guest 'forced-folder-scan' '' '12-forced-folder-leftovers' -TimeoutSec 300
    $uiSummary.checks.forced_folder = $true

    # Flow 3: External (split for host UAC on Record now; write assistant-settings.json before restart).
    Invoke-M4Guest 'external-record-start'
    $null = Invoke-M3E2eUac '13a-external-record-uac' '7zip' 'run'
    Invoke-M4Guest 'external-record-wait' '' '13-external-record' -TimeoutSec 240
    Invoke-M4Guest 'external-vendor-uninstall'
    Invoke-M4Guest 'assist-offline-setup'
    Invoke-M4Guest 'external-open' '' '14-external-removed-group'
    $null = Invoke-M3E2eUac '15-external-uac' '7zip' 'run'
    Invoke-M4Guest 'external-review' '' '16-external-leftovers' -TimeoutSec 300
    $uiSummary.checks.external = $true

    # Flow 4: Assistant offline (loopback, no server; settings loaded when external-open restarted Purge).
    Invoke-M4Guest 'assist-offline-ask' '' '17-assist-offline'
    $uiSummary.checks.assist_offline = $true

    # Flow 5: Assistant suggestion (Task::Look, one accepted, one refused, consent mark, verified cancel).
    Invoke-M4Guest 'assist-suggest-setup'
    Invoke-M4Guest 'assist-suggest-ask' '' '18-assist-suggest'
    Invoke-M4Guest 'assist-suggest-tick'
    $null = Invoke-M3E2eUac '19-assist-suggest-uac' '7zip' 'plan'
    Wait-UiConsent '7zip' 'plan' '20-assist-suggest-consent'
    Invoke-M4Guest 'assist-suggest-consent'
    if (-not (Send-M3Keys 'esc')) { throw 'Could not cancel assistant suggestion consent dialog with Esc' }
    Start-Sleep -Seconds 2
    Invoke-M4Guest 'assist-suggest-cancelled' '' '21-assist-suggest-cancelled'
    Invoke-M4Guest 'close'
    $uiSummary.checks.assist_suggest = $true

    Assert-M4Disk
    $uiSummary.result = 'passed'
} catch {
    $uiSummary.error = $_.Exception.Message
    Write-RigLog $uiSummary.error
    if ($ownsVm -and (Get-VmState) -eq 'running') { Save-M3E2eShot 'failure' }
} finally {
    try {
        if ($ownsVm) {
            $evidenceSaveFailed = $false
            try {
                if ((Get-VmState) -eq 'running') {
                    try {
                        Save-M4GuestDir 'ui-m4 phases' 'ui-m4' -Required:($uiSummary.result -eq 'passed')
                        Save-M4GuestDir 'ui-run setup' 'ui-run' -Required:($uiSummary.result -eq 'passed')
                        Save-M4GuestDir 'm3-e2e consent' 'm3-e2e' -Required:($uiSummary.result -eq 'passed')
                    } catch { $evidenceSaveFailed = $true; throw }
                }
            } finally {
                Stop-UiVm
                $reserveStopped = ($script:M4ReserveStop -or $script:RigDiskStop -or $script:RigRamStop)
                if ($evidenceSaveFailed) {
                    Write-RigLog "  kept the state of ${M3Vm}: required guest evidence was not saved (no restore of $UiSnapshot)"
                } elseif ($reserveStopped) {
                    Write-RigLog "  kept the state of ${M3Vm}: reserve/disk/RAM stop (no restore of $UiSnapshot)"
                } elseif (-not $m4KeepFailedArg -or $uiSummary.result -eq 'passed') {
                    $r = Invoke-VBox @('snapshot', $M3Vm, 'restore', $UiSnapshot)
                    if ($r.code -ne 0) { throw ($r.out -join ' ') }
                    $uiSummary.snapshot_restored = $true
                }
                Wait-UiPoweroff
                $uiSummary.vm_final_state = Get-VmState
                $uiSummary.vm_current_snapshot = Get-M4CurrentSnapshot
                Assert-M4Disk
            }
        }
        if ($script:E2eShots.Count) { Assert-UiScreenshots }
    } catch {
        $uiSummary.result = 'failed'
        $uiSummary.finalization_error = $_.Exception.Message
        Write-RigLog $uiSummary.finalization_error
    } finally {
        if ($script:M3Lock) { $script:M3Lock.Dispose(); $script:M3Lock = $null }
        $uiSummary.ended = (Get-Date).ToString('o')
        $uiSummary.screenshots = $script:E2eShots
        $uiSummary | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $uiEvidence 'summary.json') -Encoding UTF8
        $sumsPath = Join-Path $uiEvidence 'SHA256SUMS.txt'
        $hashes = @(Get-ChildItem -LiteralPath $uiEvidence -Recurse -File |
            Where-Object { $_.FullName -ne $sumsPath } |
            Sort-Object FullName |
            ForEach-Object {
                '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash, $_.FullName.Substring($uiEvidence.Length + 1)
            })
        [IO.File]::WriteAllLines($sumsPath, [string[]]$hashes)
    }
}
if ($uiSummary.result -ne 'passed') { exit 1 }
