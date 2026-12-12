<#
  Purge rig, consent checks 1 (docs\VM_CONSENT_CHECKS.md): the host driver for the checks that need no consent dialog
  (the probe of the guest and the LogonUI SessionData check). Windows PowerShell 5.1. Dot-sources rig.ps1. One boot of
  rig-base on Inbound-Win11-Test (the only VM it accepts), the guest phases of vm\guest\cc-checks.ps1 in order, the
  guest's C:\cr\out\cc pulled to the evidence folder, the VM powered off and restored to rig-base (left off).

    $env:VMPWFILE = 'C:\path\to\pw.txt'
    .\vm\rig-consent-checks.ps1 -Check probe       -Evidence E:\purge-evidence\consent-checks-1\probe
    .\vm\rig-consent-checks.ps1 -Check sessiondata -Evidence E:\purge-evidence\consent-checks-1\sessiondata

  sessiondata: dump before, set the account's full name, reboot (the autologon is a new sign-in, which is when LogonUI
  writes SessionData), dump after. Refuses (exit 2) unless VMPWFILE names a readable file, the VM exists and no
  VirtualBox VM is running. Exit 0 when every phase wrote its result line.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidateSet('probe', 'sessiondata', 'imeprobe', 'imesnap')] [string] $Check,
    [Parameter(Mandatory)] [string] $Evidence
)
$ErrorActionPreference = 'Stop'
$CcVm = 'Inbound-Win11-Test'
. (Join-Path $PSScriptRoot 'rig.ps1') -VmName $CcVm
$script:CcLines = New-Object System.Collections.ArrayList
$script:CcFail = $false

function Stop-Cc([int]$Code, [string]$Why) { Write-RigLog $Why; Remove-PwTemp; exit $Code }

function Invoke-CcPhase([string]$Phase, [string]$Tag = '') {
    $text = "& 'C:\cr\guest\cc-checks.ps1' -Phase '$Phase'$(if ($Tag) { " -Tag '$Tag'" })"
    $name = "cc-$Phase$(if ($Tag) { '-' + ($Tag -replace '[^\w-]', '_') })"
    $jobs = Join-Path $Evidence 'jobs'
    New-Item -ItemType Directory -Force $jobs | Out-Null
    Write-RigLog "phase $Phase $Tag"
    $j = Invoke-GuestJob -Text $text -Name $name -TimeoutSec 2400 -LogCopy (Join-Path $jobs "$name-$(Get-Date -Format 'HHmmss').log")
    $lines = @("$($j.log)" -split "`r?`n" | Where-Object { $_ -match '^CC ' })
    foreach ($l in $lines) { Write-RigLog "  $l"; [void]$script:CcLines.Add($l) }
    if (-not $j.done) { Write-RigLog "  !! phase $name did not finish"; $script:CcFail = $true }
    elseif (-not $lines.Count) { Write-RigLog "  !! phase $name wrote no result line; log: $($j.log_file)"; $script:CcFail = $true }
    $null = Invoke-VBox @('controlvm', $CcVm, 'screenshotpng', (Join-Path $Evidence "$name.png"))
    $lines
}

function Get-CcBoot {
    $cmd = 'powershell.exe -NoProfile -Command "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString(''o'')"'
    $r = Invoke-GuestCmd $cmd 60
    @($r.out | ForEach-Object { "$_".Trim() } | Where-Object { $_ -match '^\d{4}-\d\d-\d\dT' }) | Select-Object -First 1
}

# Restart the guest the way a user would (shutdown /r), wait for the new boot and the agent: the autologon is a new sign-in.
function Restart-CcGuest {
    $before = Get-CcBoot
    Write-RigLog "guest restart (boot $before)"
    $null = Invoke-GuestJob -Text '& shutdown.exe /r /t 15 /d p:4:1 /c "consent checks"' -Name 'restart' -TimeoutSec 120
    $null = Wait-GuestReboot -BootBefore $before -TimeoutSec 900
}

function Push-CcFiles {
    foreach ($d in 'C:\cr\guest', 'C:\cr\out') { $null = Invoke-Guest @('mkdir', '--parents', $d) }
    $files = @('riglib.ps1', 'cc-checks.ps1', 'ccime.ps1') | ForEach-Object { Join-Path $script:RigDir "guest\$_" }
    $r = Invoke-Guest (@('copyto', '--target-directory', 'C:\cr\guest\') + $files)
    if ($r.code -ne 0) { throw "copy guest scripts failed: $($r.out -join ' ')" }
}

if ($MyInvocation.InvocationName -eq '.') { return }
New-Item -ItemType Directory -Force $Evidence | Out-Null
$script:RigLogFile = Join-Path $Evidence ("rig-cc-{0}.log" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
Write-RigLog "rig-consent-checks check=$Check vm=$CcVm evidence=$Evidence"
if (-not $env:VMPWFILE -or -not (Test-Path -LiteralPath $env:VMPWFILE -PathType Leaf)) { Stop-Cc 2 'REFUSED: $env:VMPWFILE does not name a readable file' }
$vms = (Invoke-VBox @('list', 'vms')).out -join "`n"
if ($vms -notmatch ('"' + [regex]::Escape($CcVm) + '"')) { Stop-Cc 2 "REFUSED: VM $CcVm not found" }
$running = (Invoke-VBox @('list', 'runningvms')).out -join "`n"
if ($running.Trim()) { Stop-Cc 2 "REFUSED: a VM is running ($running); one VM at a time" }
$started = (Get-Date).ToString('o')
$code = 0
try {
    Restore-Base -Snapshot 'rig-base' -No3D -DiagDir (Join-Path $Evidence 'boot-diag')
    Push-CcFiles
    switch ($Check) {
        'probe' { $null = Invoke-CcPhase 'probe' }
        'imeprobe' {
            # What the IME run does before its dialogs: the layout set up, the guest restarted, the layout checked.
            $null = Invoke-CcPhase 'ime-check' 'before'
            $null = Invoke-CcPhase 'ime-setup' 'ja'
            Restart-CcGuest
            $null = Invoke-CcPhase 'ime-check' 'after'
        }
        'imesnap' {
            # The IME set up once (the language download takes ~17 min) and kept as the snapshot cc-ime-ja (child of rig-base,
            # taken powered off after the restart); the consent runs start from it (-Base cc-ime-ja). Deleted by -Check imesnap-drop.
            $null = Invoke-CcPhase 'ime-check' 'before'
            $s = @(Invoke-CcPhase 'ime-setup' 'ja') | Select-Object -First 1
            if ("$s" -notmatch 'IME-SETUP OK') { throw "ime-setup failed: $s" }
            Restart-CcGuest
            $null = Invoke-CcPhase 'ime-check' 'after'
            $null = Invoke-CcPhase 'pack'
            $z = Join-Path $Evidence 'guest.zip'
            $null = Invoke-Guest @('copyfrom', 'C:\cr\out\cc.zip', $z)
            if (Test-Path -LiteralPath $z) { Expand-Archive -LiteralPath $z -DestinationPath (Join-Path $Evidence 'guest') -Force; Remove-Item $z -Force }
            $null = Invoke-GuestJob -Text '& shutdown.exe /s /t 10 /d p:4:1 /c "consent checks snapshot"' -Name 'poweroff' -TimeoutSec 120
            $st = Wait-VmState @('poweroff', 'aborted') 300
            Write-RigLog "VM state after shutdown: $st"
            Assert-VmNetworkConnected -Vm $CcVm
            $r = Invoke-VBox @('snapshot', $CcVm, 'take', 'cc-ime-ja', '--description', 'rig-base + Japanese language features + Microsoft IME as the default input method (consent checks 1); delete after use')
            Write-RigLog "snapshot take cc-ime-ja: exit $($r.code) $($r.out -join ' ')"
            if ($r.code -ne 0) { throw 'snapshot take failed' }
        }
        'sessiondata' {
            $null = Invoke-CcPhase 'sd-dump' 'before'
            $null = Invoke-CcPhase 'sd-setname' 'CC_Display_Name'
            Restart-CcGuest
            $null = Invoke-CcPhase 'sd-dump' 'after'
            $null = Invoke-CcPhase 'sd-probe-types'
        }
    }
    $null = Invoke-CcPhase 'pack'
    $zip = Join-Path $Evidence 'guest.zip'
    $c = Invoke-Guest @('copyfrom', 'C:\cr\out\cc.zip', $zip)
    if ($c.code -eq 0 -and (Test-Path -LiteralPath $zip)) {
        $g = Join-Path $Evidence 'guest'
        if (Test-Path -LiteralPath $g) { Remove-Item -LiteralPath $g -Recurse -Force }
        Expand-Archive -LiteralPath $zip -DestinationPath $g
        Remove-Item -LiteralPath $zip -Force
        Write-RigLog "  guest outputs in $g"
    } else { Write-RigLog "  !! copyfrom of the guest zip failed: $($c.out -join ' ')"; $script:CcFail = $true }
} catch {
    Write-RigLog "!! $($_.Exception.Message)"
    $code = 1
} finally {
    $sum = [ordered]@{ schema = 'purge.rig.cc.summary/1'; check = $Check; vm = $CcVm; snapshot = 'rig-base'; started = $started; ended = (Get-Date).ToString('o')
                       failed = ($script:CcFail -or $code -ne 0); lines = $script:CcLines }
    [IO.File]::WriteAllText((Join-Path $Evidence 'summary.json'), (ConvertTo-Json $sum -Depth 6), (New-Object System.Text.UTF8Encoding($false)))
    try {
        Write-RigLog 'power off and restore rig-base (left off)'
        if ((Get-VmState) -in 'running', 'paused', 'stuck') { $null = Invoke-VBox @('controlvm', $CcVm, 'poweroff'); $null = Wait-VmState @('poweroff', 'aborted') 120 }
        Start-Sleep -Seconds 3
        $r = Invoke-VBox @('snapshot', $CcVm, 'restore', 'rig-base')
        if ($r.code -ne 0) { Write-RigLog "  !! restore rig-base: $($r.out -join ' ')" }
    } catch { Write-RigLog "  !! cleanup: $($_.Exception.Message)" }
}
if ($script:CcFail -and $code -eq 0) { $code = 1 }
Stop-Cc $code "rig-consent-checks done, exit $code"
