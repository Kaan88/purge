<#
  Package C1 campaign driver: resumable overnight batch runner for the M4 C1 R0 corpus campaign
  (docs/M4M6_VM_PLAN.md section 2 C1, vm/RIG.md section 4a).
  Runs through vm/rig-task.ps1 with reserves (C 8 / E 5 GiB, RAM 6 GiB, up to 10 h).
  ASCII only: Windows PowerShell 5.1 reads BOM-less scripts as ANSI.

  Sync the 9 new C1 installers into vm\cache\inst\cache-sources.json (no VM):
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File vm\rig-c1-campaign.ps1 -SyncCache

  Run one overnight batch (clean corpus on rig-base, 8.5 h soft budget inside 10 h task limit):
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File vm\rig-task.ps1 `
      -RunName c1-clean-b1 `
      -Driver vm\rig-c1-campaign.ps1 `
      -DriverArgLine "-Phase clean -Evidence C:\purge-build\m4m6\c1-clean-b1 -Engine target\rig-exec\release\purge-engine.exe -MaxMinutes 510" `
      -TimeoutHours 10

  Resume next night (skips every already-completed run automatically):
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File vm\rig-task.ps1 `
      -RunName c1-clean-b2 `
      -Driver vm\rig-c1-campaign.ps1 `
      -DriverArgLine "-Phase clean -Evidence C:\purge-build\m4m6\c1-clean-b2 -Engine target\rig-exec\release\purge-engine.exe -MaxMinutes 510" `
      -TimeoutHours 10

  Run the dirty-base danger subset:
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File vm\rig-task.ps1 `
      -RunName c1-dirty-b1 `
      -Driver vm\rig-c1-campaign.ps1 `
      -DriverArgLine "-Phase dirty -Evidence C:\purge-build\m4m6\c1-dirty-b1 -Engine target\rig-exec\release\purge-engine.exe -MaxMinutes 510" `
      -TimeoutHours 10
#>
[CmdletBinding()]
param(
    [switch] $SyncCache,
    [switch] $VerifyCacheOnly,
    [ValidateSet('clean', 'dirty')] [string] $Phase = 'clean',
    [string] $Evidence = '',
    [string[]] $Ids = @(),
    [string] $Snapshot = '',
    [string] $RunPrefix = '',
    [string] $Engine = '',
    [int] $Nulls = 3,
    [ValidateSet('first', 'spread')] [string] $NullOrder = 'spread',
    [int] $NullWaitSec = 120,
    [int] $MaxMinutes = 510,
    [int] $MaxRuns = 0,
    [switch] $AllowReleaseEngine,
    [switch] $No3D = $true,
    [switch] $Offline = $true,
    [switch] $Online,
    [string] $VmName = 'Inbound-Win11-Test'
)
$ErrorActionPreference = 'Stop'

$script:C1VmDir = $PSScriptRoot
$script:C1RepoRoot = Split-Path -Parent $PSScriptRoot
$script:C1TrackedCacheManifest = Join-Path $PSScriptRoot 'truth\c1-cache-sources.json'

function Get-C1CleanApps {
    @(
        'firefox', 'firefox-tb', 'npp', 'vlc', 'obs',
        'vscode', 'vscode-user', 'git', 'winmerge',
        '7zip', 'node', 'powershell', 'temurin', 'chrome',
        'python', 'python313', 'vcredist', 'dotnet-desktop', 'dotnet-hosting', 'powertoys',
        'obsidian', 'github-desktop', 'discord', 'procexp'
    )
}

function Get-C1DirtyApps {
    @(
        'firefox', 'vscode', 'git', 'npp', '7zip',
        'python', 'chrome', 'powertoys', 'obsidian', 'discord'
    )
}

# Pure: resolves C1 network mode from -Offline (default true) and -Online opt-out.
function Resolve-C1NetworkMode {
    param(
        [bool] $Offline = $true,
        [bool] $Online = $false,
        [bool] $ExplicitOffline = $false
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

function Write-C1EvidenceSums([string]$Dir) {
    $sumsPath = Join-Path $Dir 'SHA256SUMS.txt'
    $hashes = @(Get-ChildItem -LiteralPath $Dir -Recurse -File |
        Where-Object { $_.FullName -ne $sumsPath } |
        Sort-Object FullName |
        ForEach-Object {
            '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash, $_.FullName.Substring($Dir.Length + 1)
        })
    [IO.File]::WriteAllLines($sumsPath, [string[]]$hashes)
}

# Pure: checks whether a prior run under $RunsDir\$RunName is already complete and valid so a resumed
# overnight batch can skip it cleanly without re-running the VM.
# Checks required terminal phases (not just run.json `finished`, which Save-Run writes after every phase),
# strict Defender presence + stability (matching m4.sh defender_ok), edge pause, snapshots, plan+sidecar,
# engine SHA-256, and (for portable apps only) rig_version >= 2 + extra_snap_roots containing $PortableDir.
function Test-C1RunComplete {
    param(
        [Parameter(Mandatory)][string] $RunsDir,
        [Parameter(Mandatory)][string] $RunName,
        [bool] $IsNull = $false,
        [string] $ExpectedEngineSha = '',
        [string] $PortableDir = ''
    )
    $dir = Join-Path $RunsDir $RunName
    $rjPath = Join-Path $dir 'run.json'
    if (-not (Test-Path -LiteralPath $rjPath -PathType Leaf)) {
        return [pscustomobject]@{ complete = $false; reason = 'missing run.json' }
    }
    try {
        $rj = [IO.File]::ReadAllText($rjPath) | ConvertFrom-Json
    } catch {
        return [pscustomobject]@{ complete = $false; reason = "unreadable run.json: $($_.Exception.Message)" }
    }
    if ("$($rj.run)" -ne $RunName) {
        return [pscustomobject]@{ complete = $false; reason = "run.json names '$($rj.run)', not '$RunName'" }
    }
    $phases = @($rj.phases | Where-Object { $_ })
    $failed = @($phases | Where-Object { -not $_.ok } | ForEach-Object { "$($_.name)" })
    if ($failed.Count -gt 0) {
        return [pscustomobject]@{ complete = $false; reason = "failed phases: $($failed -join ', ')" }
    }
    $okNames = @($phases | Where-Object { $_.ok } | ForEach-Object { "$($_.name)" })
    $reqPhases = if ($IsNull) { @('snap0', 'snap2') } else { @('snap0', 'snap1', 'snap2', 'entries', 'engine-scan') }
    $missingPhases = @($reqPhases | Where-Object { $okNames -notcontains $_ })
    if ($missingPhases.Count -gt 0) {
        return [pscustomobject]@{ complete = $false; reason = "incomplete phases (missing: $($missingPhases -join ', '))" }
    }
    if ($rj.edge_pause -and $rj.edge_pause.held -eq $false) {
        return [pscustomobject]@{ complete = $false; reason = 'edge pause did not hold' }
    }
    if (-not $rj.defender -or -not $rj.defender.snap0 -or -not $rj.defender.snap2) {
        return [pscustomobject]@{ complete = $false; reason = 'missing defender snap0/snap2 versions' }
    }
    $av0 = "$($rj.defender.snap0.av_signature)".Trim()
    $av2 = "$($rj.defender.snap2.av_signature)".Trim()
    if (-not $av0 -or -not $av2) {
        return [pscustomobject]@{ complete = $false; reason = 'missing defender av_signature' }
    }
    foreach ($k in 'av_signature', 'engine', 'platform') {
        $v0 = "$($rj.defender.snap0.$k)".Trim()
        $v2 = "$($rj.defender.snap2.$k)".Trim()
        if ($v0 -ne $v2) {
            return [pscustomobject]@{ complete = $false; reason = "defender $k drifted ($v0 -> $v2)" }
        }
    }
    foreach ($phase in $(if ($IsNull) { @('0', '2') } else { @('0', '1', '2') })) {
        $snap = Join-Path $dir ("snap-{0}-{1}.tsv.gz" -f $RunName, $phase)
        if (-not (Test-Path -LiteralPath $snap -PathType Leaf)) {
            return [pscustomobject]@{ complete = $false; reason = "missing snap-$RunName-$phase.tsv.gz" }
        }
    }
    if (-not $IsNull) {
        if ($PortableDir) {
            $wantDir = [Environment]::ExpandEnvironmentVariables($PortableDir).TrimEnd('\')
            $rv = if ($null -ne $rj.rig_version) { [int]$rj.rig_version } else { 0 }
            $extraRoots = @($rj.extra_snap_roots | Where-Object { $_ } | ForEach-Object { "$_".TrimEnd('\') })
            $hasRoot = (@($extraRoots | Where-Object { $_ -ieq $wantDir }).Count -gt 0)
            if ($rv -lt 2 -or -not $hasRoot) {
                return [pscustomobject]@{ complete = $false; reason = "portable app missing extra_snap_roots for $wantDir (rig_version=$rv)" }
            }
        }
        foreach ($f in 'plan-purge.json', 'plan-purge.scan.json') {
            if (-not (Test-Path -LiteralPath (Join-Path $dir $f) -PathType Leaf)) {
                return [pscustomobject]@{ complete = $false; reason = "missing $f" }
            }
        }
        if ($ExpectedEngineSha) {
            $bldPath = Join-Path $dir 'm4-build.json'
            if (-not (Test-Path -LiteralPath $bldPath -PathType Leaf)) {
                return [pscustomobject]@{ complete = $false; reason = 'missing m4-build.json' }
            }
            try {
                $bld = [IO.File]::ReadAllText($bldPath) | ConvertFrom-Json
                if ("$($bld.engine_sha256)".ToLowerInvariant() -ne $ExpectedEngineSha.ToLowerInvariant()) {
                    return [pscustomobject]@{ complete = $false; reason = 'engine SHA-256 differs from current build' }
                }
            } catch {
                return [pscustomobject]@{ complete = $false; reason = 'unreadable m4-build.json' }
            }
        }
    }
    return [pscustomobject]@{ complete = $true; reason = 'complete' }
}

# Pure: partitions an ordered campaign plan into skipped (already complete), batch (to run now),
# and deferred (beyond $MaxRuns).
function Select-C1BatchPlan {
    param(
        [Parameter(Mandatory)][object[]] $Plan,
        [Parameter(Mandatory)][string] $RunsDir,
        [string] $ExpectedEngineSha = '',
        [int] $MaxRuns = 0,
        [hashtable] $PortableDirs = @{}
    )
    $skipped = New-Object 'System.Collections.Generic.List[object]'
    $pending = New-Object 'System.Collections.Generic.List[object]'
    foreach ($item in @($Plan)) {
        if (-not $item) { continue }
        $isNull = [bool]($item.null -gt 0)
        $pdir = ''
        if (-not $isNull -and $item.id -and $PortableDirs.ContainsKey("$($item.id)")) {
            $pdir = "$($PortableDirs["$($item.id)"])"
        }
        $chk = Test-C1RunComplete -RunsDir $RunsDir -RunName "$($item.run)" -IsNull $isNull -ExpectedEngineSha $ExpectedEngineSha -PortableDir $pdir
        if ($chk.complete) {
            [void]$skipped.Add($item)
        } else {
            [void]$pending.Add($item)
        }
    }
    $batch = New-Object 'System.Collections.Generic.List[object]'
    $deferred = New-Object 'System.Collections.Generic.List[object]'
    for ($i = 0; $i -lt $pending.Count; $i++) {
        if ($MaxRuns -gt 0 -and $batch.Count -ge $MaxRuns) {
            [void]$deferred.Add($pending[$i])
        } else {
            [void]$batch.Add($pending[$i])
        }
    }
    return [pscustomobject]@{
        skipped = $skipped.ToArray()
        batch = $batch.ToArray()
        deferred = $deferred.ToArray()
    }
}

# Pure: enforces mid-campaign installer hash immutability (docs/M4M6_VM_PLAN.md section 3 "Unpinned installers").
function Test-C1HashLock {
    param(
        [Parameter(Mandatory)][hashtable] $LockedHashes,
        [Parameter(Mandatory)][string] $AppId,
        [Parameter(Mandatory)][string] $ActualSha256
    )
    $norm = $ActualSha256.Trim().ToLowerInvariant()
    if (-not $norm) { throw "HASH_DRIFT: Empty installer SHA-256 for app '$AppId'" }
    if ($LockedHashes.ContainsKey($AppId)) {
        $prev = "$($LockedHashes[$AppId])".Trim().ToLowerInvariant()
        if ($prev -ne $norm) {
            throw ("HASH_DRIFT: Mid-campaign installer hash change refused for '{0}': expected {1}, got {2}" -f $AppId, $prev, $norm)
        }
    } else {
        $LockedHashes[$AppId] = $norm
    }
    return $norm
}

# Pre-boot check (M3): verifies any host-cached installer for $AppId against its pinned SHA-256,
# cache-sources.json, and $LockedHashes BEFORE booting the VM. Throws HASH_DRIFT on mismatch.
function Assert-C1PreBootHash {
    param(
        [Parameter(Mandatory)][string] $AppId,
        [Parameter(Mandatory)][string] $InstallerFile,
        [Parameter(Mandatory)][string] $CacheDir,
        [Parameter(Mandatory)][hashtable] $LockedHashes,
        [string] $PinnedSha256 = '',
        [switch] $RequireCached
    )
    $cachedPath = Join-Path $CacheDir $InstallerFile
    if (-not (Test-Path -LiteralPath $cachedPath -PathType Leaf)) {
        if ($RequireCached) {
            throw ("OFFLINE_MISSING_FILE: Offline run of '{0}' requires cached installer '{1}' in '{2}'" -f $AppId, $InstallerFile, $CacheDir)
        }
        return $null
    }
    $gotSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $cachedPath).Hash.ToLowerInvariant()
    if ($PinnedSha256) {
        $wantPin = $PinnedSha256.Trim().ToLowerInvariant()
        if ($gotSha -ne $wantPin) {
            throw ("HASH_DRIFT: Pre-boot host cache mismatch for '{0}' ({1}): file={2} != pinned={3}" -f $AppId, $InstallerFile, $gotSha, $wantPin)
        }
    }
    $manPath = Join-Path $CacheDir 'cache-sources.json'
    if (Test-Path -LiteralPath $manPath -PathType Leaf) {
        $cj = [IO.File]::ReadAllText($manPath) | ConvertFrom-Json
        foreach ($pr in @($cj.PSObject.Properties)) {
            if ($pr.Name -ieq $InstallerFile -and $pr.Value -and $pr.Value.sha256) {
                $wantMan = "$($pr.Value.sha256)".Trim().ToLowerInvariant()
                if ($gotSha -ne $wantMan) {
                    throw ("HASH_DRIFT: Pre-boot host cache mismatch for '{0}' ({1}): file={2} != cache-sources.json={3}" -f $AppId, $InstallerFile, $gotSha, $wantMan)
                }
                break
            }
        }
    }
    return (Test-C1HashLock -LockedHashes $LockedHashes -AppId $AppId -ActualSha256 $gotSha)
}

# Whole-batch offline preflight (M2): checks Assert-OfflineRunFiles across every pending app run before the
# first boot and refuses to start with a named list of all missing files if any are unavailable offline.
function Assert-C1OfflineBatchPreflight {
    param(
        [Parameter(Mandatory)][object[]] $Pending,
        [Parameter(Mandatory)][string] $CacheDir,
        [string] $Snapshot = 'rig-base'
    )
    $problems = New-Object 'System.Collections.Generic.List[string]'
    foreach ($item in @($Pending)) {
        if (-not $item -or -not $item.id) { continue }
        try {
            $null = Assert-OfflineRunFiles -Id "$($item.id)" -CacheDir $CacheDir -Snapshot $Snapshot
        } catch {
            [void]$problems.Add(("{0}: {1}" -f $item.run, $_.Exception.Message))
        }
    }
    if ($problems.Count -gt 0) {
        throw ("OFFLINE_PREFLIGHT_MISSING: Offline batch refused before first boot ({0} run(s) missing cached/baked files): {1}" -f $problems.Count, ($problems -join '; '))
    }
}

# Downloads missing C1 installers from official vendor URLs in $TrackedManifestPath, verifies SHA-256,
# and merges their entries into $CacheDir\cache-sources.json without losing existing M0/M1a/M1b entries.
function Sync-C1InstallerCache {
    param(
        [string] $TrackedManifestPath = $script:C1TrackedCacheManifest,
        [string] $CacheDir = '',
        [switch] $VerifyOnly
    )
    if (-not $CacheDir) {
        $CacheDir = if ($env:RIG_CACHE_DIR) { $env:RIG_CACHE_DIR } else { Join-Path $script:C1VmDir 'cache\inst' }
    }
    if (-not (Test-Path -LiteralPath $TrackedManifestPath -PathType Leaf)) {
        throw "Tracked C1 cache manifest not found: $TrackedManifestPath"
    }
    $tracked = [IO.File]::ReadAllText($TrackedManifestPath) | ConvertFrom-Json
    $null = New-Item -ItemType Directory -Force -Path $CacheDir

    $merged = [ordered]@{}
    $cacheManPath = Join-Path $CacheDir 'cache-sources.json'
    if (Test-Path -LiteralPath $cacheManPath -PathType Leaf) {
        $existing = [IO.File]::ReadAllText($cacheManPath) | ConvertFrom-Json
        foreach ($p in @($existing.PSObject.Properties)) {
            $merged[$p.Name] = $p.Value
        }
    }

    $checked = 0
    $downloaded = 0
    foreach ($p in @($tracked.PSObject.Properties)) {
        $fname = $p.Name
        $entry = $p.Value
        $wantSha = "$($entry.sha256)".Trim().ToLowerInvariant()
        $dst = Join-Path $CacheDir $fname
        $needDl = $true
        if (Test-Path -LiteralPath $dst -PathType Leaf) {
            $gotSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $dst).Hash.ToLowerInvariant()
            if ($gotSha -eq $wantSha) {
                $needDl = $false
            } elseif ($VerifyOnly) {
                throw "Cache SHA-256 mismatch for ${fname}: got $gotSha, expected $wantSha"
            } else {
                Write-Host "  [cache] $fname hash mismatch ($gotSha != $wantSha); re-downloading from official URL"
                Remove-Item -LiteralPath $dst -Force
            }
        } elseif ($VerifyOnly) {
            throw "Missing cached C1 installer: $dst (run vm\rig-c1-campaign.ps1 -SyncCache)"
        }
        if ($needDl) {
            $urls = @("$($entry.url)")
            if ($entry.fallback_url) { $urls += "$($entry.fallback_url)" }
            $ok = $false
            foreach ($u in $urls) {
                Write-Host "  [cache] downloading $fname from $u"
                & curl.exe -fsSL --retry 3 -o $dst $u
                if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $dst -PathType Leaf)) {
                    $gotSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $dst).Hash.ToLowerInvariant()
                    if ($gotSha -eq $wantSha) {
                        $ok = $true
                        $downloaded++
                        break
                    }
                    Write-Host "  [cache] !! SHA-256 mismatch from $u ($gotSha != $wantSha)"
                    Remove-Item -LiteralPath $dst -Force -ErrorAction SilentlyContinue
                }
            }
            if (-not $ok) {
                throw "Failed to download verified $fname (expected SHA-256 $wantSha)"
            }
        }
        $merged[$fname] = [ordered]@{
            url = "$($entry.url)"
            version = "$($entry.version)"
            size = [long]$entry.size
            sha256 = $wantSha
        }
        $checked++
    }
    if (-not $VerifyOnly) {
        [IO.File]::WriteAllText($cacheManPath, ($merged | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding($false)))
    }
    return [pscustomobject]@{
        cache_dir = $CacheDir
        manifest = $cacheManPath
        checked = $checked
        downloaded = $downloaded
    }
}

if ($MyInvocation.InvocationName -eq '.') { return }

if ($SyncCache -or $VerifyCacheOnly) {
    $res = Sync-C1InstallerCache -VerifyOnly:$VerifyCacheOnly
    Write-Host ("C1 cache ready: {0} verified, {1} downloaded -> {2}" -f $res.checked, $res.downloaded, $res.manifest)
    exit 0
}

# Save parameters before dot-sourcing rig.ps1 (which declares its own $Snapshot, $RunPrefix, $Engine, $Ids, $Nulls, etc.)
$c1Phase = $Phase
$c1EvidenceArg = $Evidence
$c1IdsArg = @($Ids)
$c1SnapArg = $Snapshot
$c1PrefixArg = $RunPrefix
$c1EngineArg = $Engine
$c1NullsArg = $Nulls
$c1NullOrderArg = $NullOrder
$c1NullWaitArg = $NullWaitSec
$c1MaxMin = $MaxMinutes
$c1MaxRuns = $MaxRuns
$c1AllowRel = [bool]$AllowReleaseEngine
$c1No3D = [bool]$No3D
$c1Net = Resolve-C1NetworkMode -Offline ([bool]$Offline) -Online ([bool]$Online) -ExplicitOffline ($PSBoundParameters.ContainsKey('Offline'))
$c1Offline = $c1Net.offline
$c1NetworkMode = $c1Net.mode
$c1VmName = $VmName

. (Join-Path $PSScriptRoot 'rig.ps1') -VmName $c1VmName

if (-not $c1SnapArg) {
    $c1SnapArg = if ($c1Phase -eq 'dirty') { 'dirty-base' } else { 'rig-base' }
}
if (-not $c1PrefixArg) {
    $c1PrefixArg = if ($c1Phase -eq 'dirty') { 'm4r0d-' } else { 'm4r0-' }
}
if ($c1IdsArg.Count -eq 0) {
    $c1IdsArg = if ($c1Phase -eq 'dirty') { Get-C1DirtyApps } else { Get-C1CleanApps }
}
if (-not $c1EngineArg) {
    $c1EngineArg = Join-Path $script:C1RepoRoot 'target\rig-exec\release\purge-engine.exe'
}
$engineFull = (Resolve-Path -LiteralPath $c1EngineArg).Path
if ((Split-Path -Leaf $engineFull) -ne 'purge-engine.exe') {
    throw "Engine must be named purge-engine.exe: $engineFull"
}
if (-not $c1AllowRel) {
    $verOut = (& $engineFull --version 2>&1 | ForEach-Object { "$_" }) -join ' '
    if ($verOut -notmatch 'rig-exec build') {
        throw "Refusing non-rig-exec engine ($engineFull): C1 needs rig-exec for uncapped sidecars (pass -AllowReleaseEngine to override)"
    }
}
$engineSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $engineFull).Hash.ToLowerInvariant()

$gitCommit = ''
$gitDirty = $true
try {
    $gitCommit = (& git -C $script:C1RepoRoot rev-parse HEAD 2>$null | Select-Object -First 1).Trim()
    $stOut = @(& git -C $script:C1RepoRoot status --porcelain --untracked-files=no -- .cargo crates bins tools kb Cargo.toml Cargo.lock rust-toolchain.toml 2>$null)
    $gitDirty = ($stOut.Count -gt 0)
} catch { }

$started = Get-Date
if (-not $c1EvidenceArg) {
    $c1EvidenceArg = Join-Path 'C:\purge-build\m4m6' ("c1-{0}-{1}" -f $c1Phase, $started.ToString('yyyyMMdd-HHmmss'))
}
$evDir = [IO.Path]::GetFullPath($c1EvidenceArg).TrimEnd('\')
if (Test-Path -LiteralPath $evDir) { throw "Evidence directory already exists: $evDir" }
$null = New-Item -ItemType Directory -Force -Path $evDir
$script:RigLogFile = Join-Path $evDir 'host.log'

# Build full ordered plan matching Invoke-Campaign's recipe (RIG.md section 4a)
$nullPlan = @()
if ($c1NullsArg -gt 0) {
    foreach ($n in 1..$c1NullsArg) {
        $nullPlan += [pscustomobject]@{ run = (Get-NullRunName -N $n -RunPrefix $c1PrefixArg); null = $n; id = $null }
    }
}
$appPlan = @()
foreach ($id in $c1IdsArg) {
    if ($id) {
        $appPlan += [pscustomobject]@{ run = (Get-RunName -Id $id -RunPrefix $c1PrefixArg -Engine); null = 0; id = $id }
    }
}
$appDefs = & {
    . (Join-Path $script:C1VmDir 'guest\apps.ps1')
    $map = @{}
    foreach ($id in $c1IdsArg) {
        if ($id) { $map[$id] = Get-App $id }
    }
    $map
}
$portableDirs = @{}
foreach ($k in $appDefs.Keys) {
    if ($appDefs[$k].portable_dir) { $portableDirs[$k] = "$($appDefs[$k].portable_dir)" }
}

$fullPlan = @(Get-CampaignOrder -Nulls $nullPlan -Apps $appPlan -NullOrder $c1NullOrderArg)
$sel = Select-C1BatchPlan -Plan $fullPlan -RunsDir $script:RunsDir -ExpectedEngineSha $engineSha -MaxRuns $c1MaxRuns -PortableDirs $portableDirs

# Load or initialize campaign hash lock file
$hashLockPath = Join-Path $script:RunsDir ("{0}hashes.json" -f $c1PrefixArg)
$lockedHashes = @{}
if (Test-Path -LiteralPath $hashLockPath -PathType Leaf) {
    $rawLocks = [IO.File]::ReadAllText($hashLockPath) | ConvertFrom-Json
    foreach ($p in @($rawLocks.PSObject.Properties)) { $lockedHashes[$p.Name] = "$($p.Value)" }
}

$summary = [ordered]@{
    package = 'C1'
    phase = $c1Phase
    vm = $script:VmName
    snapshot = $c1SnapArg
    run_prefix = $c1PrefixArg
    network_mode = $c1NetworkMode
    engine_path = $engineFull
    engine_sha256 = $engineSha
    commit = $gitCommit
    source_dirty = $gitDirty
    max_minutes = $c1MaxMin
    started = $started.ToString('o')
    ended = $null
    total_planned = $fullPlan.Count
    skipped_complete = @($sel.skipped | ForEach-Object { $_.run })
    attempted = (New-Object 'System.Collections.ArrayList')
    deferred_budget = (New-Object 'System.Collections.ArrayList')
    failed_runs = (New-Object 'System.Collections.ArrayList')
    reserve_stopped = $false
    hash_drift_stopped = $false
    result = 'failed'
    error = $null
}

$saveSummary = {
    $summary | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $evDir 'summary.json') -Encoding UTF8
}

Write-RigLog ("C1 batch ({0}): total={1} skipped={2} pending={3} snapshot={4} prefix={5} network={6} engine={7}" -f $c1Phase, $fullPlan.Count, $sel.skipped.Count, $sel.batch.Count, $c1SnapArg, $c1PrefixArg, $c1NetworkMode, $engineSha.Substring(0, 12))
& $saveSummary

$ownsVm = $false
try {
    $pending = @($sel.batch)
    if ($c1Offline -and $pending.Count -gt 0) {
        Assert-C1OfflineBatchPreflight -Pending $pending -CacheDir $script:CacheDir -Snapshot $c1SnapArg
    }
    $null = Get-PwFile
    for ($idx = 0; $idx -lt $pending.Count; $idx++) {
        $p = $pending[$idx]
        $elapsedMin = ((Get-Date) - $started).TotalMinutes
        if ($c1MaxMin -gt 0 -and $elapsedMin -ge $c1MaxMin -and $idx -gt 0) {
            Write-RigLog ("soft time budget reached ({0:N1} min >= {1} min); deferring {2} remaining run(s) to next overnight batch" -f $elapsedMin, $c1MaxMin, ($pending.Count - $idx))
            for ($j = $idx; $j -lt $pending.Count; $j++) {
                [void]$summary.deferred_budget.Add($pending[$j].run)
            }
            break
        }
        if ($script:RigDiskStop -or $script:RigRamStop) {
            $summary.reserve_stopped = $true
            Write-RigLog 'laptop resource reserve triggered; stopping batch and keeping VM state for inspection'
            for ($j = $idx; $j -lt $pending.Count; $j++) {
                [void]$summary.deferred_budget.Add($pending[$j].run)
            }
            break
        }

        $t = Get-Date
        $rec = [ordered]@{
            run = $p.run; id = $p.id; is_null = ($p.null -gt 0); network_mode = $c1NetworkMode
            ok = $false; error = $null; start = $t.ToString('o'); end = $null; seconds = $null
            pulled = 0; failed_phases = @(); installer_sha256 = $null
        }
        $driftDetected = $false
        $preBootRefused = $false
        try {
            # M3: fail fast before boot if an offline run lacks any installer/plant file Get-AppFiles needs.
            if ($c1Offline -and $p.id) {
                $null = Assert-OfflineRunFiles -Id $p.id -CacheDir $script:CacheDir -Snapshot $c1SnapArg
            }
            # M3: verify host-cached installer hash against pin + cache-sources.json + campaign lock BEFORE booting.
            if ($p.id -and $appDefs.ContainsKey($p.id)) {
                $def = $appDefs[$p.id]
                $pinSha = if ($def.sha256) { "$($def.sha256)" } else { '' }
                $reqCached = ($c1Offline -and ($pinSha -or ($script:RigSnapshotBakedFiles -notcontains "$($def.file)")))
                $preHash = Assert-C1PreBootHash -AppId $p.id -InstallerFile "$($def.file)" -CacheDir $script:CacheDir -LockedHashes $lockedHashes -PinnedSha256 $pinSha -RequireCached:$reqCached
                if ($preHash) {
                    $rec.installer_sha256 = $preHash
                    [IO.File]::WriteAllText($hashLockPath, ($lockedHashes | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding($false)))
                }
            }
            $null = Move-RunToOld -Run $p.run
            $ownsVm = $true
            $script:LastNetworkMode = $null
            Restore-Base -Snapshot $c1SnapArg -No3D:$c1No3D -Offline:$c1Offline
            $runNetMode = if ($script:LastNetworkMode) { $script:LastNetworkMode } else { $c1NetworkMode }
            $runOffline = ($runNetMode -eq 'offline')
            $rec.network_mode = $runNetMode
            $inst = @()
            if ($p.id) { $inst = @(Get-CachedRunFiles -Id $p.id) }
            Push-Tools -Engine $engineFull -Installers $inst
            if ($p.id) {
                $res = Invoke-Run -Id $p.id -RunPrefix $c1PrefixArg -Engine -Offline:$runOffline
            } else {
                $res = Invoke-Run -NullRun $p.null -RunPrefix $c1PrefixArg -NullWaitSec $c1NullWaitArg -Offline:$runOffline
            }
            $rec.pulled = @($res.pulled).Count
            $chk = Test-RunResult -Run $p.run -NotBefore $t
            $rec.failed_phases = @($chk.failed_phases)
            $rec.ok = ($res.done -and $chk.ok)
            if (-not $rec.ok) {
                $rec.error = "job done=$($res.done); $(if ($chk.error) { $chk.error } else { 'run.json ok' })"
            }

            if ($p.id) {
                $runDir = Join-Path $script:RunsDir $p.run
                $rjPath = Join-Path $runDir 'run.json'
                $rjSha = if (Test-Path -LiteralPath $rjPath) { (Get-FileHash -Algorithm SHA256 -LiteralPath $rjPath).Hash.ToLowerInvariant() } else { $null }
                if (Test-Path -LiteralPath $rjPath) {
                    $rjDoc = [IO.File]::ReadAllText($rjPath) | ConvertFrom-Json
                    if ($rjDoc.installer_sha256) {
                        $rec.installer_sha256 = Test-C1HashLock -LockedHashes $lockedHashes -AppId $p.id -ActualSha256 "$($rjDoc.installer_sha256)"
                        [IO.File]::WriteAllText($hashLockPath, ($lockedHashes | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding($false)))
                    }
                }
                $engShaAfter = (Get-FileHash -Algorithm SHA256 -LiteralPath $engineFull).Hash.ToLowerInvariant()
                if ($engShaAfter -ne $engineSha) { throw "Engine binary changed during run ($engineSha -> $engShaAfter)" }
                $bldDoc = [ordered]@{
                    schema = 'purge.rig.m4-build/1'
                    run = $p.run
                    id = $p.id
                    network_mode = $runNetMode
                    engine_path = $engineFull
                    engine_sha256 = $engineSha
                    engine_sha256_after = $engShaAfter
                    commit = $gitCommit
                    source_dirty = $gitDirty
                    run_json_sha256 = $rjSha
                    recorded = (Get-Date).ToString('o')
                }
                [IO.File]::WriteAllText((Join-Path $runDir 'm4-build.json'), ($bldDoc | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding($false)))
            }
        } catch {
            $rec.error = $_.Exception.Message
            Write-RigLog "!! run $($p.run) failed: $($rec.error)"
            if ($rec.error -like 'HASH_DRIFT:*') { $driftDetected = $true; $summary.hash_drift_stopped = $true }
            if ($rec.error -like 'OFFLINE_MISSING_FILE:*') { $preBootRefused = $true }
            if ($script:RigDiskStop -or $script:RigRamStop) { $summary.reserve_stopped = $true }
            if (-not $driftDetected -and -not $preBootRefused -and $ownsVm) {
                try { $rec.pulled = @(Pull-Run -Run $p.run).Count } catch { }
            }
        }
        $rec.end = (Get-Date).ToString('o')
        $rec.seconds = [int]((Get-Date) - $t).TotalSeconds
        [void]$summary.attempted.Add($rec)
        if (-not $rec.ok) { [void]$summary.failed_runs.Add($p.run) }
        & $saveSummary
        Write-RigLog ("run {0}: ok={1} in {2} s{3}" -f $p.run, $rec.ok, $rec.seconds, $(if ($rec.error) { " - $($rec.error)" } else { '' }))
        if ($driftDetected) {
            Write-RigLog 'installer hash drift detected; stopping batch immediately'
            for ($j = $idx + 1; $j -lt $pending.Count; $j++) {
                [void]$summary.deferred_budget.Add($pending[$j].run)
            }
            break
        }
    }

    foreach ($d in @($sel.deferred)) { [void]$summary.deferred_budget.Add($d.run) }

    if ($summary.hash_drift_stopped) {
        $summary.result = 'failed'
        $summary.error = 'stopped due to installer hash drift'
    } elseif ($summary.reserve_stopped) {
        $summary.result = 'failed'
        $summary.error = 'stopped by laptop disk/RAM reserve'
    } elseif ($summary.failed_runs.Count -gt 0) {
        $summary.result = 'failed'
        $summary.error = ("{0} run(s) failed: {1}" -f $summary.failed_runs.Count, ($summary.failed_runs -join ', '))
    } elseif ($summary.deferred_budget.Count -gt 0) {
        $summary.result = 'partial_budget'
    } else {
        $summary.result = 'passed'
    }
} catch {
    $summary.result = 'failed'
    $summary.error = $_.Exception.Message
    Write-RigLog "C1 batch error: $($summary.error)"
} finally {
    Remove-PwTemp
    if ($ownsVm -and -not ($summary.reserve_stopped -or $script:RigDiskStop -or $script:RigRamStop)) {
        try {
            $st = Get-VmState
            if ($st -ne 'poweroff') {
                $null = Invoke-VBox @('controlvm', $script:VmName, 'poweroff')
                $null = Wait-VmState @('poweroff', 'aborted', 'saved') 120
            }
            $ok = $false; $r = $null
            for ($i = 1; $i -le 6 -and -not $ok; $i++) {
                $r = Invoke-VBox @('snapshot', $script:VmName, 'restore', $c1SnapArg)
                if ($r.code -eq 0) { $ok = $true } else { Write-RigLog "  final restore try $i failed: $($r.out -join ' ')"; Start-Sleep -Seconds 3 }
            }
            if (-not $ok) { Write-RigLog "!! final restore of $c1SnapArg failed: $($r.out -join ' ')" }
            else { Write-RigLog "VM powered off and restored to $c1SnapArg" }
        } catch {
            Write-RigLog "!! final VM cleanup error: $($_.Exception.Message)"
        }
    }
    $summary.ended = (Get-Date).ToString('o')
    & $saveSummary
    Write-C1EvidenceSums $evDir
    $script:RigLogFile = $null
}

if ($summary.result -eq 'failed') { exit 1 }
exit 0
