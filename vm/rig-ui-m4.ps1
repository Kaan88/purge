<#
  Package A host driver: M4/M6 UI run, second half (vm/RIG.md §21, docs/M4M6_VM_PLAN.md §2A, §5).
  Dot-sources rig-m3.ps1 and rig-ui-run.ps1; all VM operations target Inbound-Win11-Test at purge-022-base.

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
$m4EvidenceArg = $Evidence
. (Join-Path $PSScriptRoot 'rig-m3.ps1')
. (Join-Path $PSScriptRoot 'rig-ui-run.ps1')

function Send-M4File([string]$Source, [string]$Destination) {
    $r = Invoke-Guest @('copyto', $Source, $Destination)
    if ($r.code -ne 0) { throw "Could not copy $Source to guest: $($r.out -join ' ')" }
}

function Invoke-M4Guest([string]$Phase, [string]$Arguments = '', [string]$Shot = '', [int]$TimeoutSec = 180) {
    Assert-UiDisk
    $job = Invoke-GuestJob -Text "& 'C:\cr\guest\ui-m4.ps1' -Phase '$Phase' $Arguments" `
        -Name "ui-m4-$Phase" -TimeoutSec $TimeoutSec -LogCopy (Join-Path $uiEvidence "$Phase.log")
    if ($Shot) { Save-M3E2eShot $Shot }
    if (-not $job.done -or $job.log -notmatch "(?m)^UIM4 OK $Phase\s*$") {
        throw "Guest phase $Phase failed; see $($job.log_file)"
    }
}

$setupFile = Get-Item -LiteralPath $Setup
if ($setupFile.PSIsContainer) { throw '-Setup must be an installer file' }
$setupVersion = $setupFile.VersionInfo.ProductVersion.Trim()
$setupSha = (Get-FileHash -LiteralPath $setupFile.FullName -Algorithm SHA256).Hash

$uiEvidence = [IO.Path]::GetFullPath($m4EvidenceArg)
if (Test-Path -LiteralPath $uiEvidence) { throw "Evidence already exists: $uiEvidence" }
$null = New-Item -ItemType Directory -Force -Path $uiEvidence
$script:RigLogFile = Join-Path $uiEvidence 'host.log'
$script:E2eDir = $uiEvidence
$script:E2eShots = New-Object System.Collections.ArrayList
$script:E2eLines = New-Object System.Collections.ArrayList
$script:E2eNull = $false

$uiSummary = [ordered]@{
    package = 'A'
    mode = $(if ($DryRun) { 'dry-run' } else { 'scored' })
    vm = $M3Vm
    snapshot = $UiSnapshot
    setup_path = $setupFile.FullName
    setup_version = $setupVersion
    setup_sha256 = $setupSha
    result = 'failed'
    started = (Get-Date).ToString('o')
    disk = (New-Object System.Collections.ArrayList)
    consent = (New-Object System.Collections.ArrayList)
    checks = [ordered]@{}
}

if (-not (Test-Path -LiteralPath $env:VMPWFILE -PathType Leaf)) { throw 'VMPWFILE must name the laptop guest password file' }
if ([IO.File]::ReadAllText($env:VMPWFILE) -match '(?im)^\s*password\s*=') { throw 'This driver requires a bare VirtualBox password file' }
$script:PwFile = $env:VMPWFILE

$ownsVm = $false
$script:M4DiskLow = $false
$script:RigGuestPollCheck = {
    $free = (Get-PSDrive E).Free
    if ($free -lt 5GB) {
        $script:M4DiskLow = $true
        throw "E: reached the 5 GiB free-space floor ($free bytes remain)"
    }
}

try {
    Assert-M3Start
    Assert-UiDisk
    if ($uiSummary.disk[0].E -lt 8GB) { throw 'Need 8 GiB free on E: before starting the VM' }
    if ((Get-VmState) -ne 'poweroff') { throw "$M3Vm must be powered off before restore" }

    $prepPath = 'E:\purge-evidence\ui-run-snapshot-prep\setup.json'
    $prep = Read-M3Json $prepPath
    $baseSha = $prep.files.'Purge.exe'.sha256
    if (-not $prep.ok -or $prep.upgrade -or $prep.version -ne '0.2.2' -or $baseSha -notmatch '^[0-9a-f]{64}$') {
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
    Invoke-M4Guest 'forced-program-review' '' '03-forced-program-leftovers'
    $null = Invoke-M3E2eUac '04-forced-program-move-uac' 'npp' 'plan'
    Wait-UiConsent 'npp' 'plan' '05-forced-program-consent'
    $null = Invoke-M3E2eStep 'consent-approve' 'npp' 'plan' -TimeoutSec 100
    $null = Invoke-M3E2eStep 'ui-wait-result' 'npp' -WaitSec 90 -TimeoutSec 130 -Shot '06-forced-program-result'
    Invoke-UiGuest 'history-open' 'npp' '07-forced-program-history'
    Invoke-UiGuest 'restore-start' 'npp'
    $null = Invoke-M3E2eUac '08-forced-program-restore-uac' 'npp' 'undo'
    Wait-UiConsent 'npp' 'undo' '09-forced-program-restore-consent'
    $null = Invoke-M3E2eStep 'consent-approve' 'npp' 'undo' -TimeoutSec 100
    Invoke-UiGuest 'restored' 'npp' '10-forced-program-restored'
    Invoke-M4Guest 'forced-program-restore'
    $uiSummary.checks.forced_program = $true

    # Flow 2: Forced remove of a folder (refusals + portable folder).
    Invoke-M4Guest 'forced-folder-refusals' '' '11-forced-folder-dialog'
    $null = Invoke-M3E2eUac '12-forced-folder-uac' 'npp' 'run'
    Invoke-M4Guest 'forced-folder-scan' '' '13-forced-folder-leftovers'
    $uiSummary.checks.forced_folder = $true

    # Flow 3: External (Record now -> outside vendor uninstall of 7-Zip -> Removed group -> external scan).
    Invoke-M4Guest 'external-record' '' '14-external-record'
    Invoke-M4Guest 'external-vendor-uninstall'
    Invoke-M4Guest 'external-open' '' '15-external-removed-group'
    $null = Invoke-M3E2eUac '16-external-uac' '7zip' 'run'
    Invoke-M4Guest 'external-review' '' '17-external-leftovers'
    $uiSummary.checks.external = $true

    # Flow 4: Assistant offline (loopback, no server).
    Invoke-M4Guest 'assist-offline-setup'
    Invoke-M4Guest 'assist-offline-ask' '' '18-assist-offline'
    $uiSummary.checks.assist_offline = $true

    # Flow 5: Assistant suggestion (one accepted, one refused, consent mark).
    Invoke-M4Guest 'assist-suggest-setup'
    Invoke-M4Guest 'assist-suggest-ask' '' '19-assist-suggest'
    Invoke-M4Guest 'assist-suggest-tick'
    $null = Invoke-M3E2eUac '20-assist-suggest-uac' '7zip' 'plan'
    Wait-UiConsent '7zip' 'plan' '21-assist-suggest-consent'
    Invoke-M4Guest 'assist-suggest-consent'
    $null = Invoke-M3E2eStep 'consent-cancel' '7zip' 'plan' -TimeoutSec 60
    Invoke-M4Guest 'close'
    $uiSummary.checks.assist_suggest = $true

    Assert-UiDisk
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
                        Save-UiGuestEvidence 'ui-m4 phases' 'ui-m4' -Required:($uiSummary.result -eq 'passed')
                        Save-UiGuestEvidence 'ui-run setup' 'ui-run' -Required:($uiSummary.result -eq 'passed')
                        Save-UiGuestEvidence 'm3-e2e consent' 'm3-e2e'
                    } catch { $evidenceSaveFailed = $true; throw }
                }
            } finally {
                Stop-UiVm
                if ($evidenceSaveFailed) {
                    Write-RigLog "  kept the state of ${M3Vm}: required guest evidence was not saved (no restore of $UiSnapshot)"
                } elseif (-not $script:M4DiskLow -and (-not $KeepFailedState -or $uiSummary.result -eq 'passed')) {
                    $r = Invoke-VBox @('snapshot', $M3Vm, 'restore', $UiSnapshot)
                    if ($r.code -ne 0) { throw ($r.out -join ' ') }
                }
                Wait-UiPoweroff
                $uiSummary.vm_final_state = Get-VmState
                Assert-UiDisk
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
        Get-ChildItem -LiteralPath $uiEvidence -Recurse -File | Sort-Object FullName | ForEach-Object {
            '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName).Hash, $_.FullName.Substring($uiEvidence.Length + 1)
        } | Set-Content -LiteralPath (Join-Path $uiEvidence 'SHA256SUMS.txt') -Encoding UTF8
    }
}
if ($uiSummary.result -ne 'passed') { exit 1 }
