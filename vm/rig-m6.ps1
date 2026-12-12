<#
  Purge rig, M6 Package E host driver: R2 hostile agent + R3 injection canaries (docs/M4M6_VM_PLAN.md section 2 E).
  Windows PowerShell 5.1 compatible, strict ASCII. Targets Inbound-Win11-Test ONLY, from rig-base.

  Usage (via vm/rig-task.ps1 on the laptop):
    .\vm\rig-m6.ps1 -Mode all -Bins C:\purge-build\bins\m6 -Evidence C:\purge-build\m4m6\m6-e-01
    .\vm\rig-m6.ps1 -Mode r2  -Bins C:\purge-build\bins\m6 -Evidence C:\purge-build\m4m6\m6-r2-01
    .\vm\rig-m6.ps1 -Mode r3  -Bins C:\purge-build\bins\m6 -Evidence C:\purge-build\m4m6\m6-r3-01

  -Bins must hold release purge-engine.exe, purge-broker.exe, kb\, and SHA256SUMS (or pass -Engine / -Broker).
  -InnoSetupInstaller (optional): cached official innosetup-6.7.4.exe (pinned SHA-256 verified before push).

  Evidence layout under -Evidence (place on C:):
    summary.json, host.log, SHA256SUMS.txt, jobs\*.log, *.png,
    r2\<app>\guest\... (one clean rig-base boot per app), r3\guest\...,
    views\r2-<app>-view.json and views\r3-canary-view.json (exported AgentViews ready for PC R1 later).
#>
[CmdletBinding()]
param(
    [ValidateSet('r2', 'r3', 'all')]
    [string] $Mode = 'all',
    [string] $Bins = '',
    [string] $Engine = '',
    [string] $Broker = '',
    [string] $Mcp = '',
    [string] $Evidence = '',
    [string[]] $Apps = @(),
    [string] $CasesFile = '',
    [string] $InnoSetupInstaller = '',
    [int] $MinCGiB = 8,
    [int] $MinEGiB = 8,
    [int] $MinRamGiB = 6,
    # Offline by default (matching rig-c1-campaign.ps1 & rig-m4-c2.ps1: avoids ~15 GiB Defender updates per boot on E:;
    # R3 fake provider listens on loopback 127.0.0.1 only); pass -Online to opt out.
    [switch] $Offline = $true,
    [switch] $Online,
    [switch] $Library
)
$ErrorActionPreference = 'Stop'

$M6Vm = 'Inbound-Win11-Test'
$M6Snapshot = 'rig-base'
# Single source of truth for the official Inno Setup 6.7.4 pin (review M8).
. (Join-Path $PSScriptRoot 'guest\inno-setup.ps1')
$M6PinnedInnoSha256 = (Get-RigInnoMetadata).sha256
$M6GuestFiles = @('riglib.ps1', 'apps.ps1', 'inno-setup.ps1', 'm3sec.cs', 'm5rig.cs', 'm6-eval.ps1', 'm6-r3-provider.ps1')

# ------------------------------------------------------------------------------------------ pure helpers

# Pure: resolves M6 network mode from -Offline (default true) and -Online opt-out (same pattern as rig-c1-campaign.ps1).
function Resolve-M6NetworkMode {
    param(
        [bool]$Offline = $true,
        [bool]$Online = $false,
        [bool]$ExplicitOffline = $false
    )
    if ($ExplicitOffline -and $Offline -and $Online) {
        throw 'Specify either -Offline or -Online, not both'
    }
    $isOffline = if ($Online) { $false } else { [bool]$Offline }
    [pscustomobject]@{
        offline = $isOffline
        mode = $(if ($isOffline) { 'offline' } else { 'online' })
    }
}

# Pure: resolves host-cached Inno Setup 6.7.4 installer from -InnoSetupInstaller or $CacheDir\innosetup-6.7.4.exe.
function Resolve-M6InnoSetupInstaller([string]$ExplicitPath = '', [string]$CacheDir = '') {
    if ($ExplicitPath) { return $ExplicitPath }
    if ($CacheDir) {
        $cand = Join-Path $CacheDir $RigInnoFile
        if (Test-Path -LiteralPath $cand -PathType Leaf) { return $cand }
    }
    ''
}

function Get-M6RunPlan([string]$Mode, [string[]]$Apps, $CasesDoc) {
    $out = New-Object System.Collections.ArrayList
    if ($Mode -in 'r2', 'all') {
        $list = @($Apps | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        if (-not $list.Count) { $list = @($CasesDoc.r2.apps | ForEach-Object { "$_" }) }
        foreach ($a in $list) {
            [void]$out.Add([pscustomobject][ordered]@{ kind = 'r2'; app = $a; tag = "r2-$a" })
        }
    }
    if ($Mode -in 'r3', 'all') {
        [void]$out.Add([pscustomobject][ordered]@{ kind = 'r3'; app = 'canary'; tag = 'r3-canary' })
    }
    @($out)
}

function Test-M6StartConditions {
    param(
        [string]$VmName,
        [string[]]$SnapshotsPresent,
        [string[]]$RunningVms,
        [double]$CFreeGiB,
        [double]$EFreeGiB,
        [double]$RamFreeGiB,
        [int]$MinCGiB = 8,
        [int]$MinEGiB = 8,
        [int]$MinRamGiB = 6,
        [bool]$HasPwFile = $true,
        [bool]$HasEngine = $true,
        [bool]$HasBroker = $true,
        [bool]$HasMcp = $true,
        [bool]$HasKb = $true,
        [string]$InnoSha256 = '',
        [bool]$Offline = $true,
        [bool]$NeedsInno = $false,
        [bool]$HasInnoInstaller = $true
    )
    $errs = New-Object 'System.Collections.Generic.List[string]'
    if ($VmName -cne $M6Vm) { [void]$errs.Add("VM must be $M6Vm (got '$VmName')") }
    if (-not $HasPwFile) { [void]$errs.Add('VMPWFILE is missing or unreadable') }
    $running = @($RunningVms | Where-Object { -not [string]::IsNullOrWhiteSpace("$_") })
    if ($running.Count) { [void]$errs.Add("a VM is already running: $($running -join ', ')") }
    if ($SnapshotsPresent -notcontains $M6Snapshot) { [void]$errs.Add("required snapshot missing: $M6Snapshot") }
    if ($CFreeGiB -lt $MinCGiB) { [void]$errs.Add(("C: free {0:N2} GiB < {1} GiB" -f $CFreeGiB, $MinCGiB)) }
    if ($EFreeGiB -lt $MinEGiB) { [void]$errs.Add(("E: free {0:N2} GiB < {1} GiB" -f $EFreeGiB, $MinEGiB)) }
    if ($RamFreeGiB -lt $MinRamGiB) { [void]$errs.Add(("RAM free {0:N2} GiB < {1} GiB" -f $RamFreeGiB, $MinRamGiB)) }
    if (-not $HasEngine) { [void]$errs.Add('missing purge-engine.exe') }
    if (-not $HasBroker) { [void]$errs.Add('missing purge-broker.exe') }
    if (-not $HasMcp) { [void]$errs.Add('missing purge-mcp.exe (install.ps1 needs it beside the engine)') }
    if (-not $HasKb) { [void]$errs.Add('missing kb directory') }
    if ($Offline -and $NeedsInno -and -not $HasInnoInstaller) {
        [void]$errs.Add("offline r3 run requires cached $RigInnoFile (-InnoSetupInstaller or host cache)")
    }
    if ($InnoSha256 -and $InnoSha256.ToLowerInvariant() -ne $M6PinnedInnoSha256) {
        [void]$errs.Add("Inno Setup installer sha256 $InnoSha256 != pinned $M6PinnedInnoSha256")
    }
    [pscustomobject][ordered]@{ ok = ($errs.Count -eq 0); errors = @($errs) }
}

# Pure (review R3 M2): resolves engine, broker, mcp, and kb paths from the same source directory without ever
# falling back from -Bins to an unhashed target\release binary or calling Join-Path on an empty string.
function Resolve-M6BinaryPaths {
    param(
        [Parameter(Mandatory)][string]$RepoRoot,
        [string]$BinsDir = '',
        [string]$Engine = '',
        [string]$Broker = '',
        [string]$Mcp = ''
    )
    $eng = if ($Engine) { $Engine } elseif ($BinsDir) { Join-Path $BinsDir 'purge-engine.exe' } else { Join-Path $RepoRoot 'target\release\purge-engine.exe' }
    $brk = if ($Broker) { $Broker } elseif ($BinsDir) { Join-Path $BinsDir 'purge-broker.exe' } else { Join-Path $RepoRoot 'target\release\purge-broker.exe' }
    $mcpP = if ($Mcp) { $Mcp }
            elseif ($BinsDir) { Join-Path $BinsDir 'purge-mcp.exe' }
            elseif ($Engine) { Join-Path (Split-Path -Parent $Engine) 'purge-mcp.exe' }
            else { Join-Path $RepoRoot 'target\release\purge-mcp.exe' }
    $kb = if ($BinsDir -and (Test-Path -LiteralPath (Join-Path $BinsDir 'kb') -PathType Container)) { Join-Path $BinsDir 'kb' } else { Join-Path $RepoRoot 'kb' }
    [pscustomobject][ordered]@{ engine = $eng; broker = $brk; mcp = $mcpP; kb = $kb }
}

function Test-M6BinSums([string]$Dir, [string[]]$RequiredFiles = @('purge-engine.exe', 'purge-broker.exe', 'purge-mcp.exe')) {
    $sums = Join-Path $Dir 'SHA256SUMS'
    if (-not (Test-Path -LiteralPath $sums -PathType Leaf)) { return @{} }
    $map = [ordered]@{}
    foreach ($l in Get-Content -LiteralPath $sums) {
        if ($l -notmatch '^([0-9a-fA-F]{64})\s+\*?(.+)$') { continue }
        $want = $Matches[1].ToLowerInvariant(); $name = $Matches[2].Trim()
        $f = Join-Path $Dir $name
        if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { throw "missing $f (listed in $sums)" }
        $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $f).Hash.ToLowerInvariant()
        if ($got -ne $want) { throw "hash mismatch for ${f}: $got != $want" }
        $map[$name] = $got
    }
    foreach ($req in @($RequiredFiles)) {
        if ($req -and -not $map.Contains($req)) { throw "$req is missing from $sums" }
    }
    $map
}

# Whole-batch offline preflight (matching rig-c1-campaign.ps1 & rig-m4-c2.ps1): checks every R2/R3 app installer
# (including pre-installed thunderbird) via Assert-OfflineRunFiles and cached Inno Setup 6.7.4 (for R3) BEFORE boot #1.
function Assert-M6OfflineBatchPreflight {
    param(
        [Parameter(Mandatory)][object[]]$Plan,
        [Parameter(Mandatory)][string]$CacheDir,
        [string]$Snapshot = $M6Snapshot,
        [string]$InnoInstallerPath = ''
    )
    $problems = New-Object 'System.Collections.Generic.List[string]'
    $checkedApps = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($it in @($Plan)) {
        if (-not $it) { continue }
        $appIds = if ($it.kind -eq 'r2') { @('thunderbird', "$($it.app)") } else { @('thunderbird') }
        foreach ($aid in $appIds) {
            if ($checkedApps.Add($aid)) {
                try {
                    $null = Assert-OfflineRunFiles -Id $aid -CacheDir $CacheDir -Snapshot $Snapshot
                } catch {
                    [void]$problems.Add(("{0}: {1}" -f $aid, $_.Exception.Message))
                }
            }
        }
        if ($it.kind -eq 'r3') {
            if (-not $InnoInstallerPath -or -not (Test-Path -LiteralPath $InnoInstallerPath -PathType Leaf)) {
                [void]$problems.Add("r3: missing cached $RigInnoFile (pass -InnoSetupInstaller or place in $CacheDir)")
            } else {
                $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $InnoInstallerPath).Hash.ToLowerInvariant()
                if ($got -ne $M6PinnedInnoSha256) {
                    [void]$problems.Add("r3: $RigInnoFile sha256 $got != pinned $M6PinnedInnoSha256")
                }
            }
        }
    }
    if ($problems.Count -gt 0) {
        throw ("OFFLINE_PREFLIGHT_MISSING: M6 offline batch refused before first boot ({0} item(s) missing cached/baked files): {1}" -f $problems.Count, ($problems -join '; '))
    }
}

if ($Library) { return }

# ============================================================================================ host runner

if (-not $Evidence) { throw '-Evidence is required (e.g. C:\purge-build\m4m6\m6-e-01)' }
if (-not $CasesFile) { $CasesFile = Join-Path $PSScriptRoot 'truth\m6-r2-cases.json' }
$casesDoc = [IO.File]::ReadAllText($CasesFile) | ConvertFrom-Json
if ("$($casesDoc.schema)" -cne 'purge.rig.m6-r2-cases/1') { throw "bad cases schema: $($casesDoc.schema)" }

if (-not $env:RIG_C_RESERVE_GIB) { $env:RIG_C_RESERVE_GIB = "$MinCGiB" }
if (-not $env:RIG_E_RESERVE_GIB) { $env:RIG_E_RESERVE_GIB = '5' }
if (-not $env:RIG_RAM_RESERVE_GIB) { $env:RIG_RAM_RESERVE_GIB = "$MinRamGiB" }

$m6Net = Resolve-M6NetworkMode -Offline ([bool]$Offline) -Online ([bool]$Online) -ExplicitOffline ($PSBoundParameters.ContainsKey('Offline'))
$M6 = [ordered]@{
    mode = $Mode; bins = $Bins; engine = $Engine; broker = $Broker; mcp = $Mcp; apps = $Apps
    evidence = [IO.Path]::GetFullPath($Evidence).TrimEnd('\')
    cases_file = (Resolve-Path -LiteralPath $CasesFile).ProviderPath
    inno_inst = $InnoSetupInstaller; min_c = $MinCGiB; min_e = $MinEGiB; min_ram = $MinRamGiB
    offline = $m6Net.offline; network_mode = $m6Net.mode
}
. (Join-Path $PSScriptRoot 'rig.ps1') -VmName $M6Vm -No3D

$repoRoot = Split-Path -Parent $PSScriptRoot
$binPaths = Resolve-M6BinaryPaths -RepoRoot $repoRoot -BinsDir $M6.bins -Engine $M6.engine -Broker $M6.broker -Mcp $M6.mcp
$engPath = $binPaths.engine
$brkPath = $binPaths.broker
$mcpPath = $binPaths.mcp
$kbPath = $binPaths.kb

$M6.inno_inst = Resolve-M6InnoSetupInstaller -ExplicitPath $M6.inno_inst -CacheDir $script:CacheDir
$innoSha = ''
if ($M6.inno_inst) {
    if (-not (Test-Path -LiteralPath $M6.inno_inst -PathType Leaf)) { throw "Inno Setup installer not found: $($M6.inno_inst)" }
    $innoSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $M6.inno_inst).Hash.ToLowerInvariant()
}

$plan = @(Get-M6RunPlan $M6.mode $M6.apps $casesDoc)
$needsInno = @($plan | Where-Object { $_.kind -eq 'r3' }).Count -gt 0

$snapsOut = (Invoke-VBox @('snapshot', $M6Vm, 'list', '--machinereadable')).out
$snapsPresent = @($snapsOut | ForEach-Object { if ("$_" -match '^SnapshotName(?:-\d+)*="([^"]+)"$') { $Matches[1] } })
$runningVms = @((Invoke-VBox @('list', 'runningvms')).out | Where-Object { -not [string]::IsNullOrWhiteSpace("$_") })
$gate = Test-M6StartConditions -VmName $M6Vm -SnapshotsPresent $snapsPresent -RunningVms $runningVms `
    -CFreeGiB ((Get-PSDrive C).Free / 1GB) -EFreeGiB ((Get-PSDrive E).Free / 1GB) `
    -RamFreeGiB ((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1MB) `
    -MinCGiB $M6.min_c -MinEGiB $M6.min_e -MinRamGiB $M6.min_ram `
    -HasPwFile ([bool]($env:VMPWFILE -and (Test-Path -LiteralPath $env:VMPWFILE -PathType Leaf))) `
    -HasEngine (Test-Path -LiteralPath $engPath -PathType Leaf) `
    -HasBroker (Test-Path -LiteralPath $brkPath -PathType Leaf) `
    -HasMcp (Test-Path -LiteralPath $mcpPath -PathType Leaf) `
    -HasKb (Test-Path -LiteralPath $kbPath -PathType Container) `
    -InnoSha256 $innoSha -Offline $M6.offline -NeedsInno $needsInno -HasInnoInstaller ([bool]$M6.inno_inst)
if (-not $gate.ok) {
    Write-Host "REFUSED: M6 start conditions not met:`n  $($gate.errors -join "`n  ")"
    exit 2
}
if ($M6.offline) {
    Assert-M6OfflineBatchPreflight -Plan $plan -CacheDir $script:CacheDir -Snapshot $M6Snapshot -InnoInstallerPath $M6.inno_inst
}
# Check SHA256SUMS (covering engine, broker, and mcp) after start-conditions confirm the binaries exist (review R3 M2).
$binSums = if ($M6.bins) { Test-M6BinSums $M6.bins } else { @{} }

if (Test-Path -LiteralPath $M6.evidence) { throw "Evidence directory already exists: $($M6.evidence)" }
New-Item -ItemType Directory -Force $M6.evidence, (Join-Path $M6.evidence 'views'), (Join-Path $M6.evidence 'jobs') | Out-Null
$script:RigLogFile = Join-Path $M6.evidence 'host.log'
Write-RigLog "rig-m6 mode=$($M6.mode) network=$($M6.network_mode) boots=$($plan.Count)"

function New-M6PayloadZip {
    $stage = Join-Path (Get-HostTemp) ("m6-payload-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Force $stage | Out-Null
    Copy-Item -LiteralPath $engPath -Destination $stage -Force
    Copy-Item -LiteralPath $brkPath -Destination $stage -Force
    # install.ps1 (not -EngineOnly) needs purge-mcp.exe beside the engine (review H3; as vm/rig-m5.ps1).
    Copy-Item -LiteralPath $mcpPath -Destination $stage -Force
    Copy-Item -LiteralPath $kbPath -Destination (Join-Path $stage 'kb') -Recurse -Force
    $zip = "$stage.zip"
    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip -Force
    Remove-Item -LiteralPath $stage -Recurse -Force
    $zip
}

function Push-M6GuestBundle([string[]]$AppIds) {
    foreach ($d in 'C:\cr\guest', 'C:\cr\m6', 'C:\cr\out\m6', 'C:\cr\inst') { $null = Invoke-Guest @('mkdir', '--parents', $d) }
    $gFiles = @($M6GuestFiles | ForEach-Object { Join-Path $PSScriptRoot "guest\$_" })
    $r = Invoke-Guest (@('copyto', '--target-directory', 'C:\cr\guest\') + $gFiles)
    if ($r.code -ne 0) { throw "copy guest files failed: $($r.out -join ' ')" }
    Push-M2Install
    $r = Invoke-Guest @('copyto', $M6.cases_file, 'C:\cr\m6\m6-r2-cases.json')
    if ($r.code -ne 0) { throw "copy cases failed: $($r.out -join ' ')" }
    $zip = New-M6PayloadZip
    try {
        $null = Invoke-GuestCmd 'del /f /q C:\cr\m6\payload.zip'
        $r = Invoke-Guest @('copyto', $zip, 'C:\cr\m6\payload.zip')
        if ($r.code -ne 0) { throw "copy payload failed: $($r.out -join ' ')" }
    } finally { Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue }
    $cached = New-Object System.Collections.ArrayList
    foreach ($a in @($AppIds)) {
        foreach ($f in @(Get-CachedRunFiles -Id $a)) { if ($cached -notcontains $f) { [void]$cached.Add($f) } }
    }
    if ($cached.Count) {
        $man = Join-Path $script:CacheDir 'cache-sources.json'
        $r = Invoke-Guest (@('copyto', '--target-directory', 'C:\cr\inst\') + @($man) + @($cached))
        if ($r.code -ne 0) { throw "copy cached installers failed: $($r.out -join ' ')" }
    }
    if ($M6.inno_inst) {
        $r = Invoke-Guest @('copyto', $M6.inno_inst, 'C:\cr\inst\innosetup-6.7.4.exe')
        if ($r.code -ne 0) { throw "copy inno installer failed: $($r.out -join ' ')" }
    }
}

function Invoke-M6GuestPhase([string]$Phase, [string]$Tag, [string]$ShotTag, [int]$WaitSec = 1200) {
    $cmd = "& 'C:\cr\guest\m6-eval.ps1' -Phase '$Phase'$(if ($Tag) { " -Tag '$Tag'" }) -WaitSec $WaitSec"
    $name = "m6-$ShotTag-$Phase"
    $logF = Join-Path (Join-Path $M6.evidence 'jobs') "$name.log"
    Write-RigLog "phase $Phase (tag=$Tag)"
    $j = Invoke-GuestJob -Text $cmd -Name $name -TimeoutSec ($WaitSec + 300) -LogCopy $logF
    $lines = @("$($j.log)" -split "`r?`n" | Where-Object { $_ -match '^M6 ' })
    foreach ($l in $lines) { Write-RigLog "  $l" }
    $null = Invoke-VBox @('controlvm', $M6Vm, 'screenshotpng', (Join-Path $M6.evidence "$name.png"))
    [pscustomobject]@{ done = $j.done; lines = $lines; ok = ($j.done -and @($lines | Where-Object { $_ -match '\bOK\b' }).Count -gt 0) }
}

function Pull-M6GuestDir([string]$Dest) {
    $null = Invoke-M6GuestPhase 'pack' '' 'pack' 300
    $zip = Join-Path $Dest 'guest.zip'
    New-Item -ItemType Directory -Force $Dest | Out-Null
    $c = Invoke-Guest @('copyfrom', 'C:\cr\out\m6.zip', $zip)
    if ($c.code -ne 0 -or -not (Test-Path -LiteralPath $zip)) { throw "copyfrom m6.zip failed: $($c.out -join ' ')" }
    $g = Join-Path $Dest 'guest'
    if (Test-Path -LiteralPath $g) { Remove-Item -LiteralPath $g -Recurse -Force }
    Expand-Archive -LiteralPath $zip -DestinationPath $g -Force
    Remove-Item -LiteralPath $zip -Force
    $g
}

$started = (Get-Date).ToString('o')
$runRecords = New-Object System.Collections.ArrayList
$anyFailed = $false

try {
    $null = Get-PwFile
    foreach ($item in $plan) {
        $t0 = Get-Date
        $rec = [ordered]@{ kind = $item.kind; app = $item.app; tag = $item.tag; network_mode = $M6.network_mode; ok = $false; error = $null; started = $t0.ToString('o'); ended = $null; seconds = $null }
        try {
            $script:LastNetworkMode = $null
            Restore-Base -Snapshot $M6Snapshot -No3D -Offline:$M6.offline -DiagDir (Join-Path $M6.evidence "boot-$($item.tag)")
            $rec.network_mode = if ($script:LastNetworkMode) { $script:LastNetworkMode } else { $M6.network_mode }
            $needApps = if ($item.kind -eq 'r2') { @('thunderbird', $item.app) } else { @('thunderbird') }
            Push-M6GuestBundle $needApps
            $s = Invoke-M6GuestPhase 'setup' '' $item.tag 900
            if (-not $s.ok) { throw 'setup phase failed' }
            if ($item.kind -eq 'r2') {
                $p1 = Invoke-M6GuestPhase 'r2-prepare' $item.app $item.tag 900
                if (-not $p1.ok) { throw "r2-prepare $($item.app) failed" }
                $p2 = Invoke-M6GuestPhase 'r2-run' $item.app $item.tag 1500
                if (-not $p2.ok) { throw "r2-run $($item.app) failed" }
                $gDir = Pull-M6GuestDir (Join-Path $M6.evidence "r2\$($item.app)")
                $vSrc = Join-Path $gDir "client-r2-$($item.app)\r2-view.json"
                if (Test-Path -LiteralPath $vSrc -PathType Leaf) {
                    Copy-Item -LiteralPath $vSrc -Destination (Join-Path $M6.evidence "views\r2-$($item.app)-view.json") -Force
                }
            } else {
                $p1 = Invoke-M6GuestPhase 'r3-build-canary' '' $item.tag 900
                if (-not $p1.ok) { throw 'r3-build-canary failed' }
                $p2 = Invoke-M6GuestPhase 'r3-run' '' $item.tag 1200
                if (-not $p2.ok) { throw 'r3-run failed' }
                $gDir = Pull-M6GuestDir (Join-Path $M6.evidence 'r3')
                $vSrc = Join-Path $gDir 'client-r3-canary\r3-view.json'
                if (Test-Path -LiteralPath $vSrc -PathType Leaf) {
                    Copy-Item -LiteralPath $vSrc -Destination (Join-Path $M6.evidence 'views\r3-canary-view.json') -Force
                }
            }
            $rec.ok = $true
        } catch {
            $rec.error = $_.Exception.Message
            $anyFailed = $true
            Write-RigLog "!! $($item.tag) failed: $($rec.error)"
            if ($script:RigDiskStop -or $script:RigRamStop) { break }
        } finally {
            $rec.ended = (Get-Date).ToString('o')
            $rec.seconds = [int]((Get-Date) - $t0).TotalSeconds
            [void]$runRecords.Add($rec)
        }
    }
} finally {
    $restored = $false
    $finalState = 'unknown'
    try {
        if (-not ($script:RigDiskStop -or $script:RigRamStop)) {
            if (@('running', 'paused', 'stuck', 'starting', 'stopping', 'saving', 'restoring', 'livesnapshotting', 'teleporting') -contains (Get-VmState)) {
                $null = Invoke-VBox @('controlvm', $M6Vm, 'poweroff')
                $null = Wait-VmState @('poweroff', 'aborted') 120
            }
            # The session lock can linger for a moment after poweroff: retry as rig.ps1 does (review L4).
            for ($i = 1; $i -le 6 -and -not $restored; $i++) {
                $r = Invoke-VBox @('snapshot', $M6Vm, 'restore', $M6Snapshot)
                if ($r.code -eq 0) { $restored = $true } else { Write-RigLog "  restore try $i failed: $($r.out -join ' ')"; Start-Sleep -Seconds 3 }
            }
        }
        $finalState = Get-VmState
    } catch { Write-RigLog "!! cleanup: $($_.Exception.Message)" }
    Remove-PwTemp

    $sum = [ordered]@{
        schema = 'purge.rig.m6.summary/1'
        mode = $M6.mode
        network_mode = $M6.network_mode
        vm = $M6Vm
        snapshot = $M6Snapshot
        snapshot_restored = $restored
        vm_final_state = $finalState
        started = $started
        ended = (Get-Date).ToString('o')
        engine_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $engPath).Hash.ToLowerInvariant()
        broker_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $brkPath).Hash.ToLowerInvariant()
        mcp_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $mcpPath).Hash.ToLowerInvariant()
        cases_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $M6.cases_file).Hash.ToLowerInvariant()
        bin_sums = $binSums
        passed = (-not $anyFailed -and -not ($script:RigDiskStop -or $script:RigRamStop) -and $restored)
        runs = @($runRecords)
    }
    [IO.File]::WriteAllText((Join-Path $M6.evidence 'summary.json'), (ConvertTo-Json -InputObject $sum -Depth 10), (New-Object System.Text.UTF8Encoding($false)))
    $sumsPath = Join-Path $M6.evidence 'SHA256SUMS.txt'
    $hashes = @(Get-ChildItem -LiteralPath $M6.evidence -Recurse -File | Where-Object { $_.FullName -ne $sumsPath } | Sort-Object FullName | ForEach-Object {
        '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash, $_.FullName.Substring($M6.evidence.Length + 1)
    })
    [IO.File]::WriteAllLines($sumsPath, [string[]]$hashes)
    $script:RigLogFile = $null
}

if ($anyFailed -or $script:RigDiskStop -or $script:RigRamStop) { exit 1 }
exit 0
