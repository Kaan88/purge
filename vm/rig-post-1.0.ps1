[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('downgrade', 'scaling')][string]$Check,
    [Parameter(Mandatory)][string]$Assets,
    [Parameter(Mandatory)][string]$Evidence,
    [switch]$KeepFailedState
)
$ErrorActionPreference = 'Stop'
$postEvidence = $Evidence
. (Join-Path $PSScriptRoot 'rig-m3.ps1')
. (Join-Path $PSScriptRoot 'rig-ui-run.ps1')

function Send-CheckedFile([string]$Source, [string]$Destination) {
    $r = Invoke-Guest @('copyto', $Source, $Destination)
    if ($r.code -ne 0) { throw "Could not copy $Source to guest: $($r.out -join ' ')" }
}

function Invoke-PostGuest([string]$Phase, [string]$Arguments = '', [string]$Shot = '') {
    Assert-UiDisk
    $timeout = if ($Phase -eq 'install-022') { 650 } else { 150 }
    $job = Invoke-GuestJob -Text "& 'C:\cr\guest\ui-post-1.0.ps1' -Phase '$Phase' $Arguments" -Name "post-$Phase" -TimeoutSec $timeout -LogCopy (Join-Path $uiEvidence "$Phase.log")
    if ($Shot) { Save-M3E2eShot $Shot }
    if (-not $job.done -or $job.log -notmatch "(?m)^POST OK $Phase\s*$") { throw "Guest phase $Phase failed; see $($job.log_file)" }
}

$uiEvidence = [IO.Path]::GetFullPath($postEvidence)
if (Test-Path -LiteralPath $uiEvidence) { throw "Evidence already exists: $uiEvidence" }
$null = New-Item -ItemType Directory -Path $uiEvidence
$script:RigLogFile = Join-Path $uiEvidence 'host.log'
$script:E2eDir = $uiEvidence
$script:E2eShots = New-Object System.Collections.ArrayList
$script:E2eLines = New-Object System.Collections.ArrayList
$script:E2eNull = $false
$uiSummary = [ordered]@{
    check = $Check; vm = $M3Vm; snapshot = $UiSnapshot; result = 'failed'
    started = ((Get-Date).ToString('o')); disk = (New-Object System.Collections.ArrayList)
    consent = (New-Object System.Collections.ArrayList); checks = [ordered]@{}
}
$assetsHashes = @{
    '1.0.0' = '4a4387ce241a37ce36f5754d2eadf58815037b719607dc05abd7fdba58324104'
    '0.2.2' = '8f1010a748ae81ce51e4ca9ee4f88e5b2ef9b748993f696f7df69b4f4672a753'
}

# Keep the existing password file in place. This driver never makes a converted copy.
if (-not (Test-Path -LiteralPath $env:VMPWFILE -PathType Leaf)) { throw 'VMPWFILE must name the laptop guest password file' }
if ([IO.File]::ReadAllText($env:VMPWFILE) -match '(?im)^\s*password\s*=') { throw 'This driver requires a bare VirtualBox password file' }
$script:PwFile = $env:VMPWFILE
$ownsVm = $false
$script:PostDiskLow = $false
$script:RigGuestPollCheck = {
    $free = (Get-PSDrive E).Free
    if ($free -lt 5GB) {
        $script:PostDiskLow = $true
        throw "E: reached the 5 GiB free-space floor ($free bytes remain)"
    }
}
try {
    Assert-M3Start
    Assert-UiDisk
    if ($uiSummary.disk[0].E -lt 8GB) { throw 'Need 8 GiB free on E: before starting the release VM' }
    if ((Get-VmState) -ne 'poweroff') { throw 'Inbound must be powered off before restore' }
    $versions = if ($Check -eq 'downgrade') { '1.0.0', '0.2.2' } else { '1.0.0' }
    foreach ($version in $versions) {
        $path = Join-Path $Assets "Purge-Setup-$version.exe"
        if ((Get-FileHash -LiteralPath $path).Hash -ne $assetsHashes[$version]) { throw "Official asset hash mismatch: $version" }
    }
    $prepPath = 'E:\purge-evidence\ui-run-snapshot-prep\setup.json'
    $prep = Read-M3Json $prepPath
    $baseSha = $prep.files.'Purge.exe'.sha256
    if (-not $prep.ok -or $prep.upgrade -or $prep.version -ne '0.2.2' -or
        $prep.sha256 -ne $assetsHashes['0.2.2'] -or $baseSha -notmatch '^[0-9a-f]{64}$') { throw 'Invalid offline snapshot provenance' }
    $ownsVm = $true
    Restore-Base -Snapshot $UiSnapshot -No3D -DiagDir $uiEvidence
    $r = Invoke-Guest @('mkdir', '--parents', 'C:\cr\ui-run')
    if ($r.code -ne 0) { throw ($r.out -join ' ') }
    $guestFiles = 'riglib.ps1','inno-setup.ps1','m3-e2e.ps1','m3-e2e-ui.ps1','m3-e2e-msi.ps1','apps.ps1','m1b-exec.ps1','m3sec.cs','ui-run.ps1','ui-run-setup.ps1','ui-post-1.0.ps1'
    if ($Check -eq 'scaling') { $guestFiles += 'ccprobe.cs' }
    $r = Invoke-Guest (@('copyto', '--target-directory', 'C:\cr\guest\') + @($guestFiles | ForEach-Object { Join-Path $PSScriptRoot "guest\$_" }))
    if ($r.code -ne 0) { throw ($r.out -join ' ') }

    Send-CheckedFile (Join-Path $Assets 'Purge-Setup-1.0.0.exe') 'C:\cr\ui-run\setup.exe'
    $job = Invoke-GuestJob -Text "& 'C:\cr\guest\ui-run-setup.ps1' -Version '1.0.0' -Sha256 '$($assetsHashes['1.0.0'])' -ExpectedBaseSha '$baseSha' -Upgrade" -Name 'post-install-1.0.0' -TimeoutSec 650 -LogCopy (Join-Path $uiEvidence 'install-1.0.0.log')
    if (-not $job.done -or $job.log -notmatch '(?m)^UIRUN OK setup\s*$') { throw 'Install of 1.0.0 did not pass' }
    $uiSummary.checks.install_1 = $true

    if ($Check -eq 'downgrade') {
        Invoke-PostGuest 'seed-1'
        $uiSummary.checks.seed_1 = $true
        $pkg = Get-UiInstaller '7zip'
        $manifest = Join-Path $uiEvidence '7zip-input.json'
        $pkg | ConvertTo-Json | Set-Content -LiteralPath $manifest -Encoding UTF8
        Send-CheckedFile $pkg.source $pkg.path
        Send-CheckedFile $manifest 'C:\cr\ui-run\7zip.json'
        $app = '7zip-seed'
        $null = Invoke-M3E2eStep 'release-prepare' $app -TimeoutSec 450
        Invoke-UiUninstall $app
        Invoke-UiGuest 'select' $app '08-selection'
        $null = Invoke-M3E2eStep 'ui-move' $app -WaitSec 90 -TimeoutSec 140
        $null = Invoke-M3E2eUac '09-plan-uac' $app 'plan'
        Wait-UiConsent $app 'plan' '13-approve'
        $null = Invoke-M3E2eStep 'consent-approve' $app 'plan' -TimeoutSec 100
        $null = Invoke-M3E2eStep 'ui-wait-result' $app -WaitSec 90 -TimeoutSec 130 -Shot '14-result'
        Invoke-UiGuest 'close' $app
        Invoke-PostGuest 'record-quarantine'
        $uiSummary.checks.quarantine_1 = $true
        Send-CheckedFile (Join-Path $Assets 'Purge-Setup-0.2.2.exe') 'C:\cr\ui-run\downgrade.exe'
        Invoke-PostGuest 'install-022' "-Sha256 '$($assetsHashes['0.2.2'])' -BaseSha '$baseSha'"
        $uiSummary.checks.install_022 = $true
        Invoke-PostGuest 'read-022'
        $uiSummary.checks.read_022 = $true
        Invoke-PostGuest 'save-022'
        $uiSummary.checks.save_022 = $true
    } else {
        $r = Invoke-VBox @('controlvm', $M3Vm, 'setvideomodehint', '1600', '1000', '32')
        if ($r.code -ne 0) { throw ($r.out -join ' ') }
        $problems = @()
        foreach ($scale in 125, 150) {
            $success = $true
            try {
                Invoke-PostGuest "scale-$scale"
                foreach ($page in 'Programs','Uninstall','History','Settings') {
                    try { Invoke-PostGuest "page-$scale-$page" '' "$scale-$page" }
                    catch {
                        if ($script:PostDiskLow) { throw }
                        $success = $false
                        $problems += $_.Exception.Message
                    }
                }
            } catch {
                if ($script:PostDiskLow) { throw }
                $success = $false
                $problems += $_.Exception.Message
            } finally {
                if (-not $script:PostDiskLow) { Invoke-PostGuest 'close-scaling' }
            }
            $uiSummary.checks["scale_$scale"] = $success
        }
        if ($problems.Count) { throw ($problems -join ' | ') }
    }
    $uiSummary.result = 'passed'
} catch {
    $uiSummary.error = $_.Exception.Message
    Write-RigLog $uiSummary.error
    if ($ownsVm -and (Get-VmState) -eq 'running') { Save-M3E2eShot 'failure' }
} finally {
    try {
        if ($ownsVm) {
            # A required save that failed keeps the VM state (no restore): the evidence is still on its disk.
            $evidenceSaveFailed = $false
            try {
                if ((Get-VmState) -eq 'running') {
                    try {
                        Save-UiGuestEvidence 'post-release phases' 'post-1.0' -Required:($uiSummary.result -eq 'passed')
                        Save-UiGuestEvidence 'release setup' 'ui-run' -Required:($uiSummary.result -eq 'passed')
                    } catch { $evidenceSaveFailed = $true; throw }
                    if ($Check -eq 'downgrade') { Save-UiGuestEvidence 'quarantine phases' 'm3-e2e' }
                }
            } finally {
                Stop-UiVm
                if ($evidenceSaveFailed) { Write-RigLog "  kept the state of ${M3Vm}: required guest evidence was not saved (no restore of $UiSnapshot)" }
                elseif (-not $script:PostDiskLow -and (-not $KeepFailedState -or $uiSummary.result -eq 'passed')) {
                    $r = Invoke-VBox @('snapshot', $M3Vm, 'restore', $UiSnapshot)
                    if ($r.code -ne 0) { throw ($r.out -join ' ') }
                }
                Wait-UiPoweroff
                Assert-UiDisk
            }
        }
        if ($script:E2eShots.Count) { Assert-UiScreenshots }
    } catch {
        $uiSummary.result = 'failed'
        $uiSummary.finalization_error = $_.Exception.Message
        Write-RigLog $uiSummary.finalization_error
    } finally {
        if ($script:M3Lock) { $script:M3Lock.Dispose() }
        $uiSummary.ended = ((Get-Date).ToString('o'))
        $uiSummary.screenshots = $script:E2eShots
        $uiSummary | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $uiEvidence 'summary.json') -Encoding UTF8
        Get-ChildItem -LiteralPath $uiEvidence -Recurse -File | Sort-Object FullName | ForEach-Object {
            '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName).Hash, $_.FullName.Substring($uiEvidence.Length + 1)
        } | Set-Content -LiteralPath (Join-Path $uiEvidence 'SHA256SUMS.txt') -Encoding UTF8
    }
}
if ($uiSummary.result -ne 'passed') { exit 1 }
