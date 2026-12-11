<#
  Purge rig, M5 VM run (docs\M5_VM_RUN.md; vm\RIG.md section 19): the host driver, Windows PowerShell 5.1. Dot-sources
  rig.ps1 for the VM helpers. One boot of rig-base on Inbound-Win11-Test (the only VM it accepts), the guest phases of
  vm\guest\m5-watch.ps1 in order, the guest's C:\cr\out\m5 pulled to the evidence folder, the VM powered off and
  restored to rig-base (left off).

    $env:VMPWFILE = 'C:\path\to\pw.txt'
    .\vm\rig-m5.ps1 -Bins E:\purge-gate-bins\m5-vm -Evidence E:\purge-evidence\m5-vm-<name> [-Phases setup,live,...]

  -Bins holds the exact binaries built on the dev PC and a SHA256SUMS file (sha256sum format) naming each:
  purge-engine.exe, purge-broker.exe, purge-mcp.exe (release, cargo build --release --locked -p ...), etw_record.exe and etw_vm.exe
  (cargo build --release --locked -p purge-broker --example ...), purge-win-live.exe (cargo test --release --locked
  -p purge-win --features etw --no-run, the lib test exe renamed), rigtool.exe; and kb\ (the repo's kb folder, copied
  whole). Every listed hash is checked before anything is pushed. -Inst holds npp.exe and the Obsidian installer
  (official vendor files) with their SHA256SUMS. -Phases runs a subset (setup is always first).

  Refuses (exit 2) unless VMPWFILE names a readable file, the VM exists and no VirtualBox VM is running. Exit 0 when
  every phase wrote its result line, 1 otherwise (the results themselves are in summary.json either way).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Bins,
    [Parameter(Mandatory)] [string] $Evidence,
    [string] $Inst = '',
    [string[]] $Phases = @()
)
$ErrorActionPreference = 'Stop'
$M5Vm = 'Inbound-Win11-Test'
. (Join-Path $PSScriptRoot 'rig.ps1') -VmName $M5Vm

$M5All = @('setup', 'live', 'probe', 'probe-reg', 'install-app:npp', 'snap:npp-before', 'broker-run', 'snap:npp-after', 'diff:npp-before+npp-after',
           'install-app:obsidian', 'snap:obs-before', 'medium-run', 'snap:obs-after', 'diff:obs-before+obs-after',
           'install-app:obsidian', 'crash-kill', 'crash-restart', 'crash-decoys', 'fail-stop', 'install-app:obsidian', 'stop-elsewhere')
$M5Wait = @{ 'setup' = 900; 'live' = 900; 'probe' = 900; 'probe-reg' = 600; 'install-app' = 900; 'snap' = 1800; 'diff' = 1800; 'broker-run' = 1800
             'medium-run' = 1800; 'cost' = 600; 'crash-kill' = 600; 'crash-restart' = 600; 'crash-decoys' = 600; 'fail-stop' = 1200; 'stop-elsewhere' = 1200 }
$script:M5Lines = New-Object System.Collections.ArrayList
$script:M5Fail = $false

function Stop-M5([int]$Code, [string]$Why) { Write-RigLog $Why; Remove-PwTemp; exit $Code }

# sha256sum lines ("<hex>  <name>"): every named file must exist under $Dir with that hash. Returns the map.
function Test-M5Sums([string]$Dir) {
    $sums = Join-Path $Dir 'SHA256SUMS'
    if (-not (Test-Path -LiteralPath $sums)) { throw "no $sums" }
    $map = [ordered]@{}
    foreach ($l in Get-Content -LiteralPath $sums) {
        if ($l -notmatch '^([0-9a-fA-F]{64})\s+\*?(.+)$') { continue }
        $want = $Matches[1].ToLowerInvariant(); $name = $Matches[2].Trim()
        $f = Join-Path $Dir $name
        if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { throw "missing $f (listed in $sums)" }
        $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $f).Hash.ToLowerInvariant()
        if ($got -ne $want) { throw "hash mismatch for ${f}: $got, SHA256SUMS says $want" }
        $map[$name] = $got
    }
    $map
}

function New-M5Payload {
    $stage = Join-Path (Get-HostTemp) "m5-payload-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
    New-Item -ItemType Directory -Force (Join-Path $stage 'tools') | Out-Null
    foreach ($t in 'purge-engine.exe', 'purge-broker.exe', 'purge-mcp.exe') {
        Copy-Item -LiteralPath (Join-Path $Bins $t) -Destination $stage
    }
    Copy-Item -LiteralPath (Join-Path $Bins 'kb') -Destination (Join-Path $stage 'kb') -Recurse
    foreach ($t in 'etw_record.exe', 'etw_vm.exe', 'purge-win-live.exe', 'rigtool.exe') { Copy-Item -LiteralPath (Join-Path $Bins $t) -Destination (Join-Path $stage 'tools') }
    $counter = Join-Path $Bins 'm5-trace-count.exe'
    if (Test-Path -LiteralPath $counter) { Copy-Item -LiteralPath $counter -Destination (Join-Path $stage 'tools') }
    $zip = "$stage.zip"
    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip -Force
    Remove-Item -LiteralPath $stage -Recurse -Force
    $zip
}

function Push-M5Files {
    foreach ($d in 'C:\cr\guest', 'C:\cr\m5', 'C:\cr\out', 'C:\cr\inst') { $null = Invoke-Guest @('mkdir', '--parents', $d) }
    $files = @('riglib.ps1', 'm5-watch.ps1', 'm3sec.cs', 'm5rig.cs') | ForEach-Object { Join-Path $script:RigDir "guest\$_" }
    $r = Invoke-Guest (@('copyto', '--target-directory', 'C:\cr\guest\') + $files)
    if ($r.code -ne 0) { throw "copy guest scripts failed: $($r.out -join ' ')" }
    Push-M2Install
    $zip = New-M5Payload
    try {
        $null = Invoke-GuestCmd 'del /f /q C:\cr\m5\payload.zip'
        $r = Invoke-Guest @('copyto', $zip, 'C:\cr\m5\payload.zip')
        if ($r.code -ne 0) { throw "copy payload failed: $($r.out -join ' ')" }
    } finally { Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue }
    $inst = @(Get-ChildItem -LiteralPath $Inst -File | Where-Object { $_.Name -ne 'SHA256SUMS' } | ForEach-Object { $_.FullName })
    $r = Invoke-Guest (@('copyto', '--target-directory', 'C:\cr\inst\') + $inst)
    if ($r.code -ne 0) { throw "copy installers failed: $($r.out -join ' ')" }
    Write-RigLog "  pushed guest scripts, install.ps1, payload.zip, $(($inst | ForEach-Object { Split-Path -Leaf $_ }) -join ', ')"
}

function Invoke-M5Phase([string]$Phase, [string]$Tag = '') {
    $w = $M5Wait[$Phase]; if (-not $w) { $w = 900 }
    $text = "& 'C:\cr\guest\m5-watch.ps1' -Phase '$Phase'$(if ($Tag) { " -Tag '$Tag'" }) -WaitSec $w"
    $name = "m5-$Phase$(if ($Tag) { '-' + ($Tag -replace '[^\w-]', '_') })"
    $jobs = Join-Path $Evidence 'jobs'
    New-Item -ItemType Directory -Force $jobs | Out-Null
    Write-RigLog "phase $Phase $Tag"
    $j = Invoke-GuestJob -Text $text -Name $name -TimeoutSec ($w + 600) -LogCopy (Join-Path $jobs "$name-$(Get-Date -Format 'HHmmss').log")
    $lines = @("$($j.log)" -split "`r?`n" | Where-Object { $_ -match '^M5 ' })
    foreach ($l in $lines) { Write-RigLog "  $l"; [void]$script:M5Lines.Add($l) }
    if (-not $j.done) { Write-RigLog "  !! phase $name did not finish"; $script:M5Fail = $true }
    elseif (-not $lines.Count) { Write-RigLog "  !! phase $name wrote no result line; log: $($j.log_file)"; $script:M5Fail = $true }
    $shot = Join-Path $Evidence "$name.png"
    $null = Invoke-VBox @('controlvm', $M5Vm, 'screenshotpng', $shot)
    $lines
}

# ------------------------------------------------------------------------------------------------- main
if ($MyInvocation.InvocationName -eq '.') { return }
if (-not $Inst) { $Inst = Join-Path $Bins 'inst' }
New-Item -ItemType Directory -Force $Evidence | Out-Null
$script:RigLogFile = Join-Path $Evidence ("rig-m5-{0}.log" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
Write-RigLog "rig-m5 vm=$M5Vm evidence=$Evidence bins=$Bins inst=$Inst"
if (-not $env:VMPWFILE -or -not (Test-Path -LiteralPath $env:VMPWFILE -PathType Leaf)) { Stop-M5 2 'REFUSED: $env:VMPWFILE does not name a readable file' }
$vms = (Invoke-VBox @('list', 'vms')).out -join "`n"
if ($vms -notmatch ('"' + [regex]::Escape($M5Vm) + '"')) { Stop-M5 2 "REFUSED: VM $M5Vm not found" }
$running = (Invoke-VBox @('list', 'runningvms')).out -join "`n"
if ($running.Trim()) { Stop-M5 2 "REFUSED: a VM is running ($running); one VM at a time" }
$sums = [ordered]@{ bins = (Test-M5Sums $Bins); inst = (Test-M5Sums $Inst) }
Write-RigLog "  hashes ok: $(($sums.bins.Keys + $sums.inst.Keys) -join ', ')"
$plan = $(if ($Phases.Count) { @('setup') + @($Phases | ForEach-Object { "$_" -split ',' } | Where-Object { $_ -and $_ -ne 'setup' }) } else { $M5All })
$started = (Get-Date).ToString('o')
$code = 0
try {
    Restore-Base -Snapshot 'rig-base' -No3D -DiagDir (Join-Path $Evidence 'boot-diag')
    Push-M5Files
    foreach ($p in $plan) {
        $ph, $tag = "$p" -split ':', 2
        $result = @(Invoke-M5Phase $ph "$tag")
        if ($ph -eq 'setup' -and -not ($result -match '^M5 SETUP OK\b')) {
            Write-RigLog '  !! setup failed; collecting its evidence without running vendor phases'
            $script:M5Fail = $true
            break
        }
    }
    $null = Invoke-M5Phase 'pack'
    $zip = Join-Path $Evidence 'guest.zip'
    $c = Invoke-Guest @('copyfrom', 'C:\cr\out\m5.zip', $zip)
    if ($c.code -eq 0 -and (Test-Path -LiteralPath $zip)) {
        $g = Join-Path $Evidence 'guest'
        if (Test-Path -LiteralPath $g) { Remove-Item -LiteralPath $g -Recurse -Force }
        Expand-Archive -LiteralPath $zip -DestinationPath $g
        Remove-Item -LiteralPath $zip -Force
        Write-RigLog "  guest outputs in $g"
    } else { Write-RigLog "  !! copyfrom of the guest zip failed: $($c.out -join ' ')"; $script:M5Fail = $true }
} catch {
    Write-RigLog "!! $($_.Exception.Message)"
    $code = 1
} finally {
    $sum = [ordered]@{ schema = 'purge.rig.m5.summary/1'; vm = $M5Vm; snapshot = 'rig-base'; started = $started; ended = (Get-Date).ToString('o')
                       plan = $plan; sha256 = $sums; failed = ($script:M5Fail -or $code -ne 0); lines = $script:M5Lines }
    [IO.File]::WriteAllText((Join-Path $Evidence 'summary.json'), (ConvertTo-Json $sum -Depth 8), (New-Object System.Text.UTF8Encoding($false)))
    try {
        Write-RigLog 'power off and restore rig-base (left off)'
        if ((Get-VmState) -in 'running', 'paused', 'stuck') { $null = Invoke-VBox @('controlvm', $M5Vm, 'poweroff'); $null = Wait-VmState @('poweroff', 'aborted') 120 }
        Start-Sleep -Seconds 3
        if (-not $script:RigDiskStop) {
            $r = Invoke-VBox @('snapshot', $M5Vm, 'restore', 'rig-base')
            if ($r.code -ne 0) { Write-RigLog "  !! restore rig-base: $($r.out -join ' ')" }
        }
    } catch { Write-RigLog "  !! cleanup: $($_.Exception.Message)" }
}
if ($script:M5Fail -and $code -eq 0) { $code = 1 }
Stop-M5 $code "rig-m5 done, exit $code"
