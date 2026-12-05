# Loaded by rig-m3.ps1. All host operations belong to Inbound-Win11-Test.
$UiSnapshot = 'purge-022-base'

function Assert-UiDisk {
    $sample = [ordered]@{ time = (Get-Date).ToString('o') }
    foreach ($drive in 'C', 'E') {
        $sample[$drive] = [long](Get-PSDrive -Name $drive).Free
    }
    [void]$uiSummary.disk.Add($sample)
    foreach ($drive in 'C', 'E') {
        if ($sample[$drive] -le 5GB) { throw "Host ${drive}: reached the 5 GiB free-space floor" }
    }
}

function Get-UiInstaller([string]$App) {
    if ($App -eq '7zip') {
        # The vendor download and the upstream maintainer's tagged GitHub asset are byte-identical.
        $file = '7zip.msi'
        $url = 'https://www.7-zip.org/a/7z2408-x64.msi'
        $sha = '98330E7E6DB3507B444D576DC437A9AC4D82333A88A6BB6EF36A91FE3D85FA92'
    } else {
        $file = 'npp.exe'
        $manifest = Read-M3Json (Join-Path $script:CacheDir 'cache-sources.json')
        $entry = $manifest.'npp.exe'
        $url = "$($entry.url)"
        $sha = "$($entry.sha256)"
        if ($url -cnotmatch '^https://github\.com/notepad-plus-plus/notepad-plus-plus/releases/download/v[0-9.]+/npp\.[0-9.]+\.Installer\.x64\.exe$' -or
            $sha -notmatch '^[0-9a-f]{64}$') { throw 'Notepad++ requires the official x64 installer in the verified rig cache' }
    }
    $local = Join-Path $script:CacheDir $file
    if ((Get-FileHash -LiteralPath $local -Algorithm SHA256).Hash -ne $sha) { throw "Cache hash mismatch for $file" }
    [ordered]@{ source = $local; path = "C:\cr\ui-run\$file"; url = $url; sha256 = $sha }
}

function Invoke-UiGuest([string]$Phase, [string]$App = 'npp', [string]$Shot = '', [switch]$PassThru) {
    Assert-UiDisk
    $job = Invoke-GuestJob -Text "& 'C:\cr\guest\ui-run.ps1' -Phase '$Phase' -App '$App'" -Name "ui-$Phase" -TimeoutSec 150 `
        -LogCopy (Join-Path $script:E2eDir "$Phase.log")
    if ($Shot) { Save-M3E2eShot $Shot }
    if (-not $job.done -or $job.log -notmatch "(?m)^UIRUN OK $Phase\s*$") { throw "$App/$Phase failed (see $($job.log_file))" }
    if ($PassThru) { $job.log }
}

function Save-UiGuestEvidence([string]$App, [string]$Path, [switch]$Required) {
    $r = Invoke-Guest @('copyfrom', '--recursive', "C:\cr\out\$Path", $uiEvidence)
    if ($r.code -ne 0) {
        if ($Required) { throw "$App evidence transfer failed: $($r.out -join ' ')" }
        Write-RigLog "  partial $App evidence: $($r.out -join ' ')"
    }
}

function Wait-UiPoweroff {
    $deadline = (Get-Date).AddSeconds(120)
    do {
        try { if ((Get-VmState) -eq 'poweroff') { return } }
        catch { Write-RigLog "  waiting for VirtualBox session to unlock: $($_.Exception.Message)" }
        Start-Sleep -Seconds 2
    } while ((Get-Date) -lt $deadline)
    throw 'ACPI shutdown did not reach poweroff'
}

function Invoke-UiReleaseRun([string]$Setup, [switch]$DryRun) {
    if (-not $Setup) { throw '-Setup is required' }
    $setupFile = Get-Item -LiteralPath $Setup
    if ($setupFile.PSIsContainer) { throw '-Setup must be an installer file' }
    $version = $setupFile.VersionInfo.ProductVersion.Trim()
    if (($DryRun -and $version -notin '0.2.2', '1.0.0') -or (-not $DryRun -and $version -ne '1.0.0')) {
        throw "Unexpected setup product version $version for dry-run=$([bool]$DryRun)"
    }
    $sha = (Get-FileHash -LiteralPath $setupFile.FullName -Algorithm SHA256).Hash
    $uiEvidence = "E:\purge-evidence\ui-run-$($M3.run)"
    if (Test-Path -LiteralPath $uiEvidence) { throw "Evidence directory already exists: $uiEvidence" }
    $uiSummary = [ordered]@{ mode = $(if ($DryRun) { 'dry-run' } else { 'release' }); snapshot = $UiSnapshot
                              vm = $M3Vm; setup_sha256 = $sha; version = $version; started = (Get-Date).ToString('o')
                              disk = (New-Object System.Collections.ArrayList); installers = [ordered]@{}; checks = [ordered]@{}; result = 'failed' }
    $script:E2eShots = New-Object System.Collections.ArrayList
    $script:E2eLines = New-Object System.Collections.ArrayList
    $script:E2eNull = $false
    Assert-M3Start
    $ownedBoot = $false
    try {
        Assert-UiDisk
        if ($uiSummary.disk[0].E -lt 8GB) { throw 'Need 8 GiB free on E: before boot to leave room for guest writes' }
        foreach ($app in '7zip', 'npp') { $uiSummary.installers[$app] = Get-UiInstaller $app }
        if ((Get-VmState) -ne 'poweroff') { throw 'Inbound must be powered off before restore' }
        $null = New-Item -ItemType Directory $uiEvidence
        $script:RigLogFile = Join-Path $uiEvidence 'host.log'
        $ownedBoot = $true
        Restore-Base -Snapshot $UiSnapshot -No3D -DiagDir $uiEvidence
        $r = Invoke-Guest @('mkdir', '--parents', 'C:\cr\ui-run')
        if ($r.code -ne 0) { throw ($r.out -join ' ') }
        $files = 'riglib.ps1','inno-setup.ps1','m3-e2e.ps1','m3-e2e-ui.ps1','m3-e2e-msi.ps1','apps.ps1','m1b-exec.ps1','m3sec.cs','ui-run.ps1','ui-run-setup.ps1','ui-run-provider.ps1'
        $files = @($files | ForEach-Object { Join-Path $script:RigDir "guest\$_" })
        $r = Invoke-Guest (@('copyto', '--target-directory', 'C:\cr\guest\') + $files)
        if ($r.code -ne 0) { throw ($r.out -join ' ') }
        $r = Invoke-Guest @('copyto', $setupFile.FullName, 'C:\cr\ui-run\setup.exe')
        if ($r.code -ne 0) { throw ($r.out -join ' ') }
        foreach ($app in '7zip', 'npp') {
            $pkg = $uiSummary.installers[$app]
            $manifestPath = Join-Path $uiEvidence "$app-input.json"
            $pkg | ConvertTo-Json | Set-Content -LiteralPath $manifestPath -Encoding UTF8
            $r = Invoke-Guest @('copyto', $pkg.source, $pkg.path)
            if ($r.code -ne 0) { throw ($r.out -join ' ') }
            $r = Invoke-Guest @('copyto', $manifestPath, "C:\cr\ui-run\$app.json")
            if ($r.code -ne 0) { throw ($r.out -join ' ') }
        }
        $job = Invoke-GuestJob -Text "& 'C:\cr\guest\ui-run-setup.ps1' -Version '$version' -Sha256 '$sha' -Upgrade" -Name 'ui-setup' -TimeoutSec 650 `
            -LogCopy (Join-Path $uiEvidence 'setup.log')
        if (-not $job.done -or $job.log -notmatch '(?m)^UIRUN OK setup\s*$') { throw 'Upgrade verification failed' }
        $uiSummary.checks.upgrade = $true
        foreach ($app in '7zip', 'npp') {
            Assert-UiDisk
            $script:E2eDir = Join-Path $uiEvidence $app
            $null = New-Item -ItemType Directory $script:E2eDir
            $null = Invoke-M3E2eStep 'release-prepare' $app -TimeoutSec 450
        }
        Invoke-UiGuest 'provider'
        foreach ($app in '7zip', 'npp') {
            $script:E2eDir = Join-Path $uiEvidence $app
            Invoke-UiAppFlow $app
            $uiSummary.checks[$app] = $true
        }
        if (@($script:E2eShots | Where-Object { -not $_.bytes }).Count) { throw 'A required screenshot failed' }
        Assert-UiDisk
        $uiSummary.result = 'passed'
    } catch {
        $uiSummary.error = $_.Exception.Message
        if ($ownedBoot -and (Get-VmState) -eq 'running') {
            $script:E2eDir = $uiEvidence
            Save-M3E2eShot 'failure'
        }
        throw
    } finally {
        try {
            if ($ownedBoot -and (Get-VmState) -eq 'running') {
                try {
                    Save-UiGuestEvidence 'upgrade and release checks' 'ui-run' -Required:($uiSummary.result -eq 'passed')
                    Save-UiGuestEvidence 'M3 phases' 'm3-e2e' -Required:($uiSummary.result -eq 'passed')
                } finally {
                    $r = Invoke-VBox @('controlvm', $M3Vm, 'acpipowerbutton')
                    if ($r.code -ne 0) { throw ($r.out -join ' ') }
                    Wait-UiPoweroff
                }
            }
            if ($ownedBoot) {
                $r = Invoke-VBox @('snapshot', $M3Vm, 'restore', $UiSnapshot)
                if ($r.code -ne 0) { throw "Could not restore ${UiSnapshot}: $($r.out -join ' ')" }
                Wait-UiPoweroff
                Assert-UiDisk
            }
        } catch {
            $uiSummary.result = 'failed'
            $uiSummary.finalization_error = $_.Exception.Message
            throw
        } finally {
            Remove-PwTemp
            if ($script:M3Lock) { $script:M3Lock.Dispose(); $script:M3Lock = $null }
            if (Test-Path -LiteralPath $uiEvidence) {
                $uiSummary.ended = (Get-Date).ToString('o')
                $uiSummary.screenshots = $script:E2eShots
                $uiSummary | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $uiEvidence 'summary.json') -Encoding UTF8
                $hashes = @(Get-ChildItem -LiteralPath $uiEvidence -File -Recurse | Sort-Object FullName | ForEach-Object {
                    '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName).Hash, $_.FullName.Substring($uiEvidence.Length + 1)
                })
                [IO.File]::WriteAllLines((Join-Path $uiEvidence 'SHA256SUMS.txt'), [string[]]$hashes)
            }
        }
    }
}

function Invoke-UiAppFlow([string]$App) {
    Assert-UiDisk
    $null = Invoke-M3E2eStep 'ui-start' $App -TimeoutSec 270 -Shot '01-program'
    $line = Invoke-M3E2eStep 'ui-uninstall' $App -TimeoutSec 320 -Shot '02-uninstall'
    if ((Get-M3E2eField $line 'state') -eq 'continue-focused' -and -not (Send-M3Keys 'space')) { throw 'Could not send Continue key' }
    $null = Invoke-M3E2eUac '03-uac' $App 'run'
    $null = Invoke-M3E2eStep 'ui-await-confirm' $App -WaitSec 150 -TimeoutSec 195 -Shot '04-confirm'
    $line = Invoke-M3E2eStep 'ui-confirm' $App -TimeoutSec 60
    if ((Get-M3E2eField $line 'quiet') -ne 'On') { throw "$App did not use the vendor's quiet uninstaller" }
    switch (Get-M3E2eField $line 'route') {
        'broker' {
            $consent = Invoke-M3E2eStep 'consent-wait' $App 'run' -WaitSec 45 -TimeoutSec 110 -Shot '05-run-consent'
            if ((Get-M3E2eField $consent 'renderer') -ne 'toolkit') { throw "$App uninstall did not display the toolkit consent renderer" }
            $null = Invoke-M3E2eStep 'consent-approve' $App 'run' -TimeoutSec 100
        }
        'medium' {}
        default { throw "Unrecognized uninstall route for $App" }
    }
    $scan = Invoke-M3E2ePhase 'ui-wait-scan' $App -WaitSec 240 -TimeoutSec 300
    if ((Get-M3E2eField $scan 'state') -notin 'review', 'empty') { throw "$App scan failed: $scan" }
    Invoke-UiGuest 'review' $App '06-review'
    if ($App -eq 'npp') {
        Invoke-UiGuest 'assistant' $App '07-fake-assistant'
        Invoke-UiGuest 'select' $App '08-selection'
        $null = Invoke-M3E2eStep 'ui-move' $App -WaitSec 90 -TimeoutSec 140
        $null = Invoke-M3E2eUac '09-plan-uac' $App 'plan'
        $null = Invoke-M3E2eStep 'consent-wait' $App 'plan' -WaitSec 45 -TimeoutSec 110 -Shot '10-default-cancel'
        Invoke-UiGuest 'cancel-default' $App
        if (-not (Send-M3Keys 'enter')) { throw 'Could not send Enter to the focused Cancel button' }
        Invoke-UiGuest 'cancelled' $App '11-cancelled'
        $null = Invoke-M3E2eStep 'ui-move' $App -WaitSec 90 -TimeoutSec 140
        $null = Invoke-M3E2eUac '12-plan-uac' $App 'plan'
        $null = Invoke-M3E2eStep 'consent-wait' $App 'plan' -WaitSec 45 -TimeoutSec 110 -Shot '13-approve'
        $null = Invoke-M3E2eStep 'consent-approve' $App 'plan' -TimeoutSec 100
        $null = Invoke-M3E2eStep 'ui-wait-result' $App -WaitSec 90 -TimeoutSec 130 -Shot '14-result'
        Invoke-UiGuest 'quarantine' $App '15-quarantine'
        Invoke-UiHistoryUac 'history-open' $App '16-history-uac'
        Invoke-UiGuest 'history' $App '16-history-selected'
        Invoke-UiHistoryUac 'restore-start' $App '17-restore-uac'
        $null = Invoke-M3E2eStep 'consent-wait' $App 'undo' -WaitSec 45 -TimeoutSec 110 -Shot '18-restore-consent'
        $null = Invoke-M3E2eStep 'consent-approve' $App 'undo' -TimeoutSec 100
        Invoke-UiGuest 'restored' $App '19-restored'
    }
    Invoke-UiGuest 'close' $App
}

function Invoke-UiHistoryUac([string]$Phase, [string]$App, [string]$Shot) {
    $log = Invoke-UiGuest $Phase $App -PassThru
    if ($log -match '(?m)^UIRUN CONTINUE\s*$' -and -not (Send-M3Keys 'space')) { throw "Could not send Continue for $Phase" }
    if ($Phase -eq 'restore-start' -or $log -match '(?m)^UIRUN (CONTINUE|UAC)\s*$') {
        $null = Invoke-M3E2eUac $Shot $App 'undo'
    }
}
