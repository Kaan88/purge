<#
  Purge rig, M4 Package C2 overnight resumable batch driver (docs/M4M6_VM_PLAN.md section 2 C2).
  Windows PowerShell 5.1 compatible, strict ASCII. Targets Inbound-Win11-Test ONLY.

  Runs C2 stages in resumable overnight batches with start-condition enforcement:
    - ext      R-ext campaign (run-app.ps1 -Flow ext, rig-base -> vm\runs\m4ext-<app>)
    - force    R-force campaign (run-app.ps1 -Flow force, rig-base -> vm\runs\m4force-<app>)
    - exec     execute + undo round trips on ext and force plans (m2-base, exec-run.ps1 with -PlanFile + -Fp)
    - crash    reduced 18-round crash matrix on one real app (m2-base, m4-app-crash.ps1)
    - traps    all feasible M4 installer-built traps (m2-base, m4-traps.ps1 + inno-setup.ps1, second-profile last)
    - all      all five stages in order

  Start conditions (docs/M4M6_VM_PLAN.md sections 2 C2, 3):
    - VM is Inbound-Win11-Test, powered off, no other VM running
    - m2-base snapshot present (plus rig-base for ext/force)
    - E: free >= 19 GiB whenever any m2-base stage is in the batch (default -MinEGiB 19), C: >= 8 GiB, RAM >= 6 GiB
    - Live reserves enforced on every boot and poll via rig.ps1 (RIG_C_RESERVE_GIB=8, RIG_E_RESERVE_GIB=5, RIG_RAM_RESERVE_GIB=6)
    - On a reserve stop, further restores are refused so VM state is preserved for inspection
    - Otherwise ends powered off at base snapshot; never creates or deletes snapshots
    - Evidence (summary.json, state, host.log, SHA256SUMS.txt) goes to C: (e.g. C:\purge-build\m4m6\c2-night1)

  Examples (via vm/rig-task.ps1 -Require19GiB on the laptop):
    .\vm\rig-m4-c2.ps1 -Stage all -Engine .\target\release\purge-engine.exe `
      -ExecEngine .\target\rig-exec\release\purge-engine.exe `
      -StateFile C:\purge-build\m4m6\c2-state.json -Evidence C:\purge-build\m4m6\c2-night1 -MaxMinutes 540
    # Next night:
    .\vm\rig-m4-c2.ps1 -Stage all -Resume -Engine .\target\release\purge-engine.exe `
      -ExecEngine .\target\rig-exec\release\purge-engine.exe `
      -StateFile C:\purge-build\m4m6\c2-state.json -Evidence C:\purge-build\m4m6\c2-night2 -MaxMinutes 540
#>
[CmdletBinding()]
param(
    [ValidateSet('ext', 'force', 'exec', 'crash', 'traps', 'all')]
    [string] $Stage = 'all',
    [string[]] $Apps = @(),
    [string[]] $ExecApps = @('npp', '7zip'),
    [string] $CrashApp = 'npp',
    [ValidateSet('ext', 'force')]
    [string] $CrashFlow = 'ext',
    [int] $CrashBatchSize = 6,
    [switch] $HardPowerOff,
    [string] $Engine = '',
    [string] $ExecEngine = '',
    [string] $InnoSetupInstaller = '',
    [string] $StateFile = '',
    [string] $Evidence = '',
    [switch] $Resume,
    [switch] $RetryFailed,
    [int] $MaxMinutes = 540,
    [int] $MaxItems = 0,
    [int] $MinEGiB = 8,
    [int] $MinCGiB = 8,
    [int] $MinRamGiB = 6,
    [switch] $NoUninstaller,
    # Offline by default (matching rig-c1-campaign.ps1: avoids ~15 GiB Defender updates per boot on E:);
    # pass -Online to opt out.
    [switch] $Offline = $true,
    [switch] $Online,
    [switch] $Library
)
$ErrorActionPreference = 'Stop'

$C2Vm = 'Inbound-Win11-Test'
$C2DefaultApps = @('npp', '7zip', 'vscode', 'vscode-user', 'git', 'firefox', 'vlc', 'python', 'node', 'vcredist', 'powershell', 'temurin')
# Apps with no per-app install folder (system runtime DLLs under C:\Windows\System32) are excluded from -Flow force (review L2).
$C2ForceExclude = @('vcredist')
# Single source of truth for the official Inno Setup 6.7.4 pin (review M8).
. (Join-Path $PSScriptRoot 'guest\inno-setup.ps1')
$C2PinnedInnoSha256 = (Get-RigInnoMetadata).sha256

# ------------------------------------------------------------------------------------------ pure helpers

function Split-C2List([string[]]$Items) {
    @($Items | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}

# Pure: resolves C2 network mode from -Offline (default true) and -Online opt-out (same pattern as rig-c1-campaign.ps1).
function Resolve-C2NetworkMode {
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

# Pure: resolves the host-cached Inno Setup 6.7.4 installer from -InnoSetupInstaller or $CacheDir\innosetup-6.7.4.exe.
function Resolve-C2InnoSetupInstaller([string]$ExplicitPath = '', [string]$CacheDir = '') {
    if ($ExplicitPath) { return $ExplicitPath }
    if ($CacheDir) {
        $cand = Join-Path $CacheDir $RigInnoFile
        if (Test-Path -LiteralPath $cand -PathType Leaf) { return $cand }
    }
    ''
}

# Pure: builds the ordered list of C2 work items for the requested stage.
function New-C2WorkPlan {
    param(
        [ValidateSet('ext', 'force', 'exec', 'crash', 'traps', 'all')][string]$Stage = 'all',
        [string[]]$Apps = @(),
        [string[]]$ExecApps = @('npp', '7zip'),
        [string]$CrashApp = 'npp',
        [ValidateSet('ext', 'force')][string]$CrashFlow = 'ext'
    )
    $appList = @(Split-C2List $Apps)
    if (-not $appList.Count) { $appList = $C2DefaultApps }
    $execList = @(Split-C2List $ExecApps)
    $plan = New-Object System.Collections.ArrayList

    $stages = if ($Stage -eq 'all') { @('traps', 'exec', 'crash', 'ext', 'force') } else { @($Stage) }
    foreach ($st in $stages) {
        switch ($st) {
            'ext' {
                foreach ($a in $appList) {
                    [void]$plan.Add([ordered]@{ id = "ext:$a"; kind = 'ext'; app = $a; snapshot = 'rig-base'; run = "m4ext-$a"; status = 'pending'; started = $null; ended = $null; seconds = $null; error = $null })
                }
            }
            'force' {
                foreach ($a in $appList) {
                    if ($C2ForceExclude -contains $a) { continue }
                    [void]$plan.Add([ordered]@{ id = "force:$a"; kind = 'force'; app = $a; snapshot = 'rig-base'; run = "m4force-$a"; status = 'pending'; started = $null; ended = $null; seconds = $null; error = $null })
                }
            }
            'exec' {
                foreach ($a in $execList) {
                    [void]$plan.Add([ordered]@{ id = "exec-ext:$a"; kind = 'exec-ext'; app = $a; snapshot = 'm2-base'; run = "m4c2-exec-ext-$a"; status = 'pending'; started = $null; ended = $null; seconds = $null; error = $null })
                    [void]$plan.Add([ordered]@{ id = "exec-force:$a"; kind = 'exec-force'; app = $a; snapshot = 'm2-base'; run = "m4c2-exec-force-$a"; status = 'pending'; started = $null; ended = $null; seconds = $null; error = $null })
                }
            }
            'crash' {
                [void]$plan.Add([ordered]@{ id = "crash:$CrashApp"; kind = 'crash'; app = $CrashApp; flow = $CrashFlow; snapshot = 'm2-base'; run = 'm4c2-crash'; status = 'pending'; started = $null; ended = $null; seconds = $null; error = $null })
            }
            'traps' {
                [void]$plan.Add([ordered]@{ id = 'traps:m4'; kind = 'traps'; app = 'm4-traps'; snapshot = 'm2-base'; run = 'm4c2-traps'; status = 'pending'; started = $null; ended = $null; seconds = $null; error = $null })
            }
        }
    }
    @($plan)
}

# Pure: merges a saved c2-state.json into a freshly built work plan so -Resume skips passed items,
# retries 'interrupted' (reserve-stop) and 'running' items automatically (review M3), and preserves 'failed' unless -RetryFailed.
function Merge-C2ResumeState([object[]]$Plan, $PriorState, [switch]$RetryFailed) {
    $byId = @{}
    if ($PriorState -and $PriorState.items) {
        foreach ($it in @($PriorState.items)) {
            if ($it -and $it.id) { $byId["$($it.id)"] = $it }
        }
    }
    $out = New-Object System.Collections.ArrayList
    foreach ($p in @($Plan)) {
        $copy = [ordered]@{}
        foreach ($k in $p.Keys) { $copy[$k] = $p[$k] }
        if ($byId.ContainsKey($copy.id)) {
            $old = $byId[$copy.id]
            $st = "$($old.status)"
            if ($st -eq 'passed' -or ($st -eq 'failed' -and -not $RetryFailed)) {
                $copy.status = $st
                $copy.started = $old.started
                $copy.ended = $old.ended
                $copy.seconds = $old.seconds
                $copy.error = $old.error
            }
            # 'interrupted' (reserve stop) or 'running' (killed mid-run) reset cleanly to 'pending' so -Resume retries them.
        }
        [void]$out.Add($copy)
    }
    @($out)
}

# Pure: checks all C2 start conditions; returns { ok, required_snapshots, min_e_gib, errors[] }.
function Test-C2StartConditions {
    param(
        [object[]]$Items,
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
        [string]$EnginePath = '',
        [string]$ExecEnginePath = '',
        [string]$InnoSha256 = '',
        [switch]$NoUninstaller,
        [bool]$Offline = $true,
        [bool]$HasInnoInstaller = $true
    )
    $errs = New-Object 'System.Collections.Generic.List[string]'
    if ($VmName -cne $C2Vm) { [void]$errs.Add("VM must be $C2Vm (got '$VmName')") }
    if (-not $HasPwFile) { [void]$errs.Add('VMPWFILE is missing or unreadable') }
    $running = @($RunningVms | Where-Object { -not [string]::IsNullOrWhiteSpace("$_") })
    if ($running.Count) { [void]$errs.Add("a VM is already running: $($running -join ', ')") }

    $pending = @($Items | Where-Object { $_.status -eq 'pending' })
    $needSnaps = @($pending | ForEach-Object { "$($_.snapshot)" } | Sort-Object -Unique)
    $needsM2 = ($needSnaps -contains 'm2-base')
    $effMinE = if ($needsM2) { [Math]::Max(19, $MinEGiB) } else { [Math]::Max(8, $MinEGiB) }

    foreach ($sn in $needSnaps) {
        if ($SnapshotsPresent -notcontains $sn) { [void]$errs.Add("required snapshot missing: $sn") }
    }
    if ($CFreeGiB -lt $MinCGiB) { [void]$errs.Add(("C: free {0:N2} GiB < {1} GiB" -f $CFreeGiB, $MinCGiB)) }
    if ($EFreeGiB -lt $effMinE) { [void]$errs.Add(("E: free {0:N2} GiB < {1} GiB (m2-base requires 19 GiB)" -f $EFreeGiB, $effMinE)) }
    if ($RamFreeGiB -lt $MinRamGiB) { [void]$errs.Add(("free RAM {0:N2} GiB < {1} GiB" -f $RamFreeGiB, $MinRamGiB)) }

    # -NoUninstaller requires the rig-exec engine for force and traps too (review M1).
    $needScanEng = @($pending | Where-Object { $_.kind -eq 'ext' -or ((-not $NoUninstaller) -and ($_.kind -in 'force', 'traps')) }).Count -gt 0
    $needExecEng = @($pending | Where-Object { ($_.kind -in 'exec-ext', 'exec-force', 'crash') -or ($NoUninstaller -and ($_.kind -in 'force', 'traps')) }).Count -gt 0
    if ($needScanEng -and -not $EnginePath) { [void]$errs.Add('missing -Engine for release scan work items') }
    if ($needExecEng -and -not $ExecEnginePath) { [void]$errs.Add('missing -ExecEngine (rig-exec build) for exec/crash/-NoUninstaller work items') }
    $needTraps = @($pending | Where-Object { $_.kind -eq 'traps' }).Count -gt 0
    if ($Offline -and $needTraps -and -not $HasInnoInstaller) {
        [void]$errs.Add("offline traps stage requires cached $RigInnoFile (-InnoSetupInstaller or host cache)")
    }
    if ($InnoSha256 -and $InnoSha256.ToLowerInvariant() -ne $C2PinnedInnoSha256) {
        [void]$errs.Add("Inno Setup installer sha256 $InnoSha256 != pinned $C2PinnedInnoSha256")
    }

    [pscustomobject][ordered]@{
        ok = ($errs.Count -eq 0)
        required_snapshots = $needSnaps
        min_e_gib = $effMinE
        errors = @($errs)
    }
}

# Pure: decides whether the batch loop should pause cleanly before starting the next work item.
function Test-C2BatchBudget([double]$ElapsedMinutes, [int]$MaxMinutes, [int]$RanCount, [int]$MaxItems) {
    if ($MaxMinutes -gt 0 -and $ElapsedMinutes -ge $MaxMinutes) { return 'time_budget' }
    if ($MaxItems -gt 0 -and $RanCount -ge $MaxItems) { return 'item_budget' }
    $null
}

# Pure / filesystem helper (review R3 M5): copies campaign logs/summaries written during an ext/force item into
# <evidence>\campaigns so they live inside the evidence folder and are hashed in SHA256SUMS.txt.
function Copy-C2CampaignLogs([string]$RunsDir, [string]$EvDir, [datetime]$Since, [string]$ItemRun) {
    if (-not $RunsDir -or -not $EvDir -or -not (Test-Path -LiteralPath $RunsDir -PathType Container)) { return @() }
    $dstDir = Join-Path $EvDir 'campaigns'
    $copied = @()
    $files = @(Get-ChildItem -LiteralPath $RunsDir -File -Filter 'campaign-*' | Where-Object { $_.LastWriteTime -ge $Since.AddSeconds(-2) })
    if ($files.Count) {
        New-Item -ItemType Directory -Force $dstDir | Out-Null
        foreach ($f in $files) {
            $dst = Join-Path $dstDir ($ItemRun + '-' + $f.Name)
            Copy-Item -LiteralPath $f.FullName -Destination $dst -Force
            $copied += $dst
        }
    }
    @($copied)
}

# Whole-batch offline preflight (matching rig-c1-campaign.ps1): checks every pending item's installers (via
# Assert-OfflineRunFiles) and cached Inno Setup 6.7.4 (for traps) BEFORE the first boot.
function Assert-C2OfflineBatchPreflight {
    param(
        [Parameter(Mandatory)][object[]]$Items,
        [Parameter(Mandatory)][string]$CacheDir,
        [string]$InnoInstallerPath = ''
    )
    $problems = New-Object 'System.Collections.Generic.List[string]'
    foreach ($it in @($Items | Where-Object { $_ -and $_.status -eq 'pending' })) {
        if ($it.kind -eq 'traps') {
            if (-not $InnoInstallerPath -or -not (Test-Path -LiteralPath $InnoInstallerPath -PathType Leaf)) {
                [void]$problems.Add("traps: missing cached $RigInnoFile (pass -InnoSetupInstaller or place in $CacheDir)")
            } else {
                $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $InnoInstallerPath).Hash.ToLowerInvariant()
                if ($got -ne $C2PinnedInnoSha256) {
                    [void]$problems.Add("traps: $RigInnoFile sha256 $got != pinned $C2PinnedInnoSha256")
                }
            }
        } elseif ($it.app) {
            try {
                $null = Assert-OfflineRunFiles -Id "$($it.app)" -CacheDir $CacheDir -Snapshot "$($it.snapshot)"
            } catch {
                [void]$problems.Add(("{0}: {1}" -f $it.id, $_.Exception.Message))
            }
        }
    }
    if ($problems.Count -gt 0) {
        throw ("OFFLINE_PREFLIGHT_MISSING: C2 offline batch refused before first boot ({0} item(s) missing cached/baked files): {1}" -f $problems.Count, ($problems -join '; '))
    }
}

if ($Library) { return }

# ============================================================================================ host runner

if (-not $Evidence) { throw '-Evidence is required (place on C:, e.g. C:\purge-build\m4m6\c2-night1)' }
if (-not $StateFile) { $StateFile = Join-Path $Evidence 'c2-state.json' }

# Enforce laptop reserves via rig.ps1 env vars before dot-sourcing rig.ps1.
if (-not $env:RIG_C_RESERVE_GIB) { $env:RIG_C_RESERVE_GIB = "$MinCGiB" }
if (-not $env:RIG_E_RESERVE_GIB) { $env:RIG_E_RESERVE_GIB = '5' }
if (-not $env:RIG_RAM_RESERVE_GIB) { $env:RIG_RAM_RESERVE_GIB = "$MinRamGiB" }

# Save our script params before dot-sourcing rig.ps1 (which declares $Engine, $Apps, $Offline, etc.).
$c2Net = Resolve-C2NetworkMode -Offline ([bool]$Offline) -Online ([bool]$Online) -ExplicitOffline ($PSBoundParameters.ContainsKey('Offline'))
$C2 = [ordered]@{
    stage = $Stage; apps = $Apps; exec_apps = $ExecApps; crash_app = $CrashApp; crash_flow = $CrashFlow
    crash_batch = $CrashBatchSize; hard_po = [bool]$HardPowerOff; engine = $Engine; exec_engine = $ExecEngine
    inno_inst = $InnoSetupInstaller; state = $StateFile; evidence = [IO.Path]::GetFullPath($Evidence).TrimEnd('\')
    resume = [bool]$Resume; retry_failed = [bool]$RetryFailed; max_min = $MaxMinutes; max_items = $MaxItems
    min_e = $MinEGiB; min_c = $MinCGiB; min_ram = $MinRamGiB; no_uninst = [bool]$NoUninstaller
    offline = $c2Net.offline; network_mode = $c2Net.mode
}

. (Join-Path $PSScriptRoot 'rig.ps1') -VmName $C2Vm -No3D

function Save-C2State($Items, [string]$Status) {
    $parent = Split-Path -Parent $C2.state
    if ($parent -and -not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Force $parent | Out-Null }
    $doc = [ordered]@{
        schema = 'purge.rig.m4-c2-state/1'
        vm = $C2Vm
        stage = $C2.stage
        network_mode = $C2.network_mode
        updated = (Get-Date).ToString('o')
        status = $Status
        items = @($Items)
    }
    [IO.File]::WriteAllText($C2.state, (ConvertTo-Json -InputObject $doc -Depth 8), (New-Object System.Text.UTF8Encoding($false)))
}

function Write-C2Sha256Sums([string]$Dir) {
    $sumsPath = Join-Path $Dir 'SHA256SUMS.txt'
    $hashes = @(Get-ChildItem -LiteralPath $Dir -Recurse -File |
        Where-Object { $_.FullName -ne $sumsPath } |
        Sort-Object FullName |
        ForEach-Object {
            '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash, $_.FullName.Substring($Dir.Length + 1)
        })
    [IO.File]::WriteAllLines($sumsPath, [string[]]$hashes)
}

function Stop-C2VmToSnapshot([string]$Snap) {
    if ($script:RigDiskStop -or $script:RigRamStop) {
        Write-RigLog "  reserve stop active: leaving $C2Vm state intact (no poweroff/restore of $Snap)"
        return $false
    }
    try {
        $st = Get-VmState
        if (@('running', 'paused', 'stuck', 'starting', 'stopping', 'saving', 'restoring', 'livesnapshotting', 'teleporting') -contains $st) {
            $null = Invoke-VBox @('controlvm', $C2Vm, 'poweroff')
            $null = Wait-VmState @('poweroff', 'aborted', 'saved') 120
        }
        # The session lock can linger for a moment after poweroff: retry the restore as rig.ps1 does.
        $ok = $false
        for ($i = 1; $i -le 6 -and -not $ok; $i++) {
            $r = Invoke-VBox @('snapshot', $C2Vm, 'restore', $Snap)
            if ($r.code -eq 0) { $ok = $true } else { Write-RigLog "  restore try $i failed: $($r.out -join ' ')"; Start-Sleep -Seconds 3 }
        }
        if (-not $ok) { return $false }
        Write-RigLog "  VM $C2Vm powered off and restored to $Snap"
        return $true
    } catch {
        Write-RigLog "  !! cleanup restore $Snap failed: $($_.Exception.Message)"
        return $false
    }
}

# Build / merge work plan
$rawPlan = @(New-C2WorkPlan -Stage $C2.stage -Apps $C2.apps -ExecApps $C2.exec_apps -CrashApp $C2.crash_app -CrashFlow $C2.crash_flow)
$prior = $null
if ($C2.resume -and (Test-Path -LiteralPath $C2.state -PathType Leaf)) {
    $prior = [IO.File]::ReadAllText($C2.state) | ConvertFrom-Json
}
$workItems = @(Merge-C2ResumeState $rawPlan $prior -RetryFailed:$C2.retry_failed)

# Resolve engines & Inno installer hash before touching VM
$scanEng = ''
if ($C2.engine) { $scanEng = (Get-EnginePush -Engine $C2.engine).engine }
elseif ((Get-EnginePush).engine) { $scanEng = (Get-EnginePush).engine }

$execEng = ''
if (@($workItems | Where-Object { $_.status -eq 'pending' -and (($_.kind -in 'exec-ext', 'exec-force', 'crash') -or ($C2.no_uninst -and ($_.kind -in 'force', 'traps'))) }).Count -gt 0) {
    $execEng = Get-M2Engine -Engine $C2.exec_engine
}

$C2.inno_inst = Resolve-C2InnoSetupInstaller -ExplicitPath $C2.inno_inst -CacheDir $script:CacheDir
$innoSha = ''
if ($C2.inno_inst) {
    if (-not (Test-Path -LiteralPath $C2.inno_inst -PathType Leaf)) { throw "Inno Setup installer not found: $($C2.inno_inst)" }
    $innoSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $C2.inno_inst).Hash.ToLowerInvariant()
}

# Check VBox state + snapshots + disk/RAM start conditions
$snapsOut = (Invoke-VBox @('snapshot', $C2Vm, 'list', '--machinereadable')).out
$snapsPresent = @($snapsOut | ForEach-Object { if ("$_" -match '^SnapshotName(?:-\d+)*="([^"]+)"$') { $Matches[1] } })
$runningVms = @((Invoke-VBox @('list', 'runningvms')).out | Where-Object { -not [string]::IsNullOrWhiteSpace("$_") })
$cFree = (Get-PSDrive C).Free / 1GB
$eFree = (Get-PSDrive E).Free / 1GB
$ramFree = (Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1MB
$hasPw = [bool]($env:VMPWFILE -and (Test-Path -LiteralPath $env:VMPWFILE -PathType Leaf))

$gate = Test-C2StartConditions -Items $workItems -VmName $C2Vm -SnapshotsPresent $snapsPresent -RunningVms $runningVms `
    -CFreeGiB $cFree -EFreeGiB $eFree -RamFreeGiB $ramFree -MinCGiB $C2.min_c -MinEGiB $C2.min_e -MinRamGiB $C2.min_ram `
    -HasPwFile $hasPw -EnginePath $scanEng -ExecEnginePath $execEng -InnoSha256 $innoSha -NoUninstaller:$C2.no_uninst `
    -Offline $C2.offline -HasInnoInstaller ([bool]$C2.inno_inst)
if (-not $gate.ok) {
    Write-Host "REFUSED: C2 start conditions not met:`n  $($gate.errors -join "`n  ")"
    exit 2
}
if ($C2.offline) {
    Assert-C2OfflineBatchPreflight -Items $workItems -CacheDir $script:CacheDir -InnoInstallerPath $C2.inno_inst
}

if (Test-Path -LiteralPath $C2.evidence) { throw "Evidence directory already exists: $($C2.evidence)" }
New-Item -ItemType Directory -Force $C2.evidence | Out-Null
$script:RigLogFile = Join-Path $C2.evidence 'host.log'
Write-RigLog ("rig-m4-c2 stage={0} network={1} resume={2} pending={3}/{4} C={5:N2}GiB E={6:N2}GiB RAM={7:N2}GiB" -f $C2.stage, $C2.network_mode, $C2.resume, @($workItems | Where-Object { $_.status -eq 'pending' }).Count, $workItems.Count, $cFree, $eFree, $ramFree)

$batchStart = Get-Date
$ranCount = 0
$pauseReason = $null
# Track the snapshot actually booted (review M2): $null until a work item boots a VM.
$activeSnap = $null
$failedCount = 0

try {
    $null = Get-PwFile
    Save-C2State $workItems 'running'
    foreach ($it in $workItems) {
        if ($it.status -ne 'pending') { continue }
        $elapsed = ((Get-Date) - $batchStart).TotalMinutes
        $pauseReason = Test-C2BatchBudget $elapsed $C2.max_min $ranCount $C2.max_items
        if ($pauseReason) {
            Write-RigLog "pausing batch before $($it.id): $pauseReason (elapsed $([int]$elapsed) min, ran $ranCount item(s))"
            break
        }
        $activeSnap = "$($it.snapshot)"
        $t0 = Get-Date
        $it.started = $t0.ToString('o')
        $it.status = 'running'
        Save-C2State $workItems 'running'
        Write-RigLog "=== C2 item $($it.id) (run=$($it.run), snapshot=$($it.snapshot)) ==="
        try {
            $it.network_mode = $C2.network_mode
            switch ($it.kind) {
                'ext' {
                    $res = @(Invoke-Campaign -Ids @($it.app) -Nulls 0 -Snapshot 'rig-base' -RunPrefix 'm4ext-' -Engine $scanEng -Flow 'ext' -No3D -Offline:$C2.offline)
                    $copiedLogs = @(Copy-C2CampaignLogs $script:RunsDir $C2.evidence $t0 $it.run)
                    if ($copiedLogs.Count) { Write-RigLog "  archived campaign log(s): $($copiedLogs -join ', ')" }
                    if (-not ($res.Count -eq 1 -and $res[0].ok)) { throw "ext campaign failed: $($res[0].error)" }
                }
                'force' {
                    # -NoUninstaller requires the rig-exec engine (review M1).
                    $forceEng = if ($C2.no_uninst) { $execEng } else { $scanEng }
                    $res = @(Invoke-Campaign -Ids @($it.app) -Nulls 0 -Snapshot 'rig-base' -RunPrefix 'm4force-' -Engine $forceEng -Flow 'force' -NoUninstaller:$C2.no_uninst -No3D -Offline:$C2.offline)
                    $copiedLogs = @(Copy-C2CampaignLogs $script:RunsDir $C2.evidence $t0 $it.run)
                    if ($copiedLogs.Count) { Write-RigLog "  archived campaign log(s): $($copiedLogs -join ', ')" }
                    if (-not ($res.Count -eq 1 -and $res[0].ok)) { throw "force campaign failed: $($res[0].error)" }
                }
                { $_ -in 'exec-ext', 'exec-force' } {
                    $flow = if ($it.kind -eq 'exec-force') { 'force' } else { 'ext' }
                    $null = Move-RunToOld -Run $it.run
                    Restore-Base -Snapshot 'm2-base' -No3D -Offline:$C2.offline -DiagDir (Join-Path $C2.evidence 'boot-diag')
                    $inst = @(Get-CachedRunFiles -Id $it.app)
                    Push-Tools -Engine $execEng -Installers $inst
                    Push-M2Install
                    $null = Push-M2Ambient
                    $x = Invoke-Run -Id $it.app -RunPrefix "$($it.run)-scan-" -Engine -Flow $flow -NoUninstaller:($flow -eq 'force' -and $C2.no_uninst) -Offline:$C2.offline
                    $chkScan = Test-RunResult -Run $x.run -NotBefore $t0
                    if (-not $chkScan.ok) { throw "scan run $($x.run): $($chkScan.error)" }
                    # data_root_only (review H2): install.ps1 -EngineOnly rejects rig-exec builds.
                    $j = Invoke-M2Job -Run $it.run -Mode 'm2-fidelity' -Stage 'app' -Opts ([ordered]@{
                        mode = 'm2-fidelity'; app = $it.app; app_run = $x.run; plan_file = 'plan-purge.json'; fp = 'fp.json'; data_root_only = $true
                    }) -TimeoutSec 7200 -Offline:$C2.offline
                    $null = Pull-Run -Run $it.run
                    if ($j.error) { throw "exec-run failed: $($j.error)" }
                    $chkExec = Test-RunResult -Run $it.run -NotBefore $t0
                    if (-not $chkExec.ok) { throw "exec round trip $($it.run): $($chkExec.error)" }
                }
                'crash' {
                    $crashInst = @(Get-CachedRunFiles -Id $it.app)
                    $opts = [ordered]@{ mode = 'm4-app-crash'; snapshot = 'm2-base'; app = $it.app; flow = $it.flow; batch = $C2.crash_batch; hard_poweroff = $C2.hard_po }
                    $rec = Invoke-SnapshotJob -Run $it.run -Mode 'm4-app-crash' -Opts $opts -Template 'm4-app-crash.ps1' `
                        -Snapshot 'm2-base' -Engine $execEng -HardPowerOff:$C2.hard_po -No3D -Offline:$C2.offline -Installers $crashInst -TimeoutSec 14400
                    if (-not $rec.ok) { throw "crash matrix failed: $($rec.error)" }
                }
                'traps' {
                    $null = Move-RunToOld -Run $it.run
                    Restore-Base -Snapshot 'm2-base' -No3D -Offline:$C2.offline -DiagDir (Join-Path $C2.evidence 'boot-diag')
                    # -NoUninstaller requires rig-exec (review M1); push Inno directly without -Installers (review M4).
                    $trapsEng = if ($C2.no_uninst) { $execEng } else { $scanEng }
                    Push-Tools -Engine $trapsEng
                    if ($C2.inno_inst) {
                        $null = Invoke-Guest @('mkdir', '--parents', 'C:\cr\inst')
                        $rCopy = Invoke-Guest @('copyto', $C2.inno_inst, 'C:\cr\inst\innosetup-6.7.4.exe')
                        if ($rCopy.code -ne 0) { throw "copy inno installer failed: $($rCopy.out -join ' ')" }
                    }
                    $trCmd = "& 'C:\cr\guest\m4-traps.ps1' -OutDir 'C:\cr\out\$($it.run)'$(if ($C2.no_uninst) { ' -UseNoUninstaller' })"
                    $j = Invoke-GuestJob -Text $trCmd -Name $it.run -TimeoutSec 7200 -LogCopy (Join-Path $C2.evidence 'traps.log')
                    $null = Pull-Run -Run $it.run
                    if (-not $j.done) { throw 'm4-traps guest job timed out' }
                    $rf = Join-Path (Join-Path $script:RunsDir $it.run) 'm4-traps-results.json'
                    if (-not (Test-Path -LiteralPath $rf -PathType Leaf)) { throw 'm4-traps-results.json not pulled' }
                    $res = [IO.File]::ReadAllText($rf) | ConvertFrom-Json
                    if ($res.pass -ne $true) { throw "m4-traps failed: $(@($res.cases | Where-Object { -not $_.pass } | ForEach-Object { $_.id }) -join ', ')" }
                }
            }
            $it.status = 'passed'
            $it.error = $null
        } catch {
            $it.error = $_.Exception.Message
            if ($script:RigDiskStop -or $script:RigRamStop) {
                # Mark reserve-stopped item 'interrupted' so -Resume retries it automatically (review M3).
                $it.status = 'interrupted'
                $pauseReason = 'reserve_stop'
                Write-RigLog "!! C2 item $($it.id) interrupted by laptop reserve: $($it.error)"
                break
            }
            $it.status = 'failed'
            $failedCount++
            Write-RigLog "!! C2 item $($it.id) failed: $($it.error)"
        } finally {
            $it.ended = (Get-Date).ToString('o')
            $it.seconds = [int]((Get-Date) - $t0).TotalSeconds
            $ranCount++
            Save-C2State $workItems $(if ($pauseReason) { "paused_$pauseReason" } else { 'running' })
        }
    }
} finally {
    $restored = if ($activeSnap) { Stop-C2VmToSnapshot $activeSnap } else { $true }
    Remove-PwTemp
    $remaining = @($workItems | Where-Object { $_.status -in 'pending', 'interrupted' } | ForEach-Object { $_.id })
    $finalStatus = if ($script:RigDiskStop -or $script:RigRamStop) { 'reserve_stop' } elseif ($remaining.Count -gt 0) { "paused_$pauseReason" } elseif ($failedCount -gt 0) { 'failed' } else { 'completed' }
    Save-C2State $workItems $finalStatus
    $summary = [ordered]@{
        schema = 'purge.rig.m4-c2-batch/1'
        vm = $C2Vm
        stage = $C2.stage
        network_mode = $C2.network_mode
        status = $finalStatus
        resumable = ($remaining.Count -gt 0)
        completed = ($remaining.Count -eq 0 -and $failedCount -eq 0)
        started = $batchStart.ToString('o')
        ended = (Get-Date).ToString('o')
        ran_count = $ranCount
        failed_count = $failedCount
        remaining = $remaining
        state_file = $C2.state
        snapshot_restored = $restored
        last_snapshot = $activeSnap
        items = @($workItems)
    }
    [IO.File]::WriteAllText((Join-Path $C2.evidence 'summary.json'), (ConvertTo-Json -InputObject $summary -Depth 8), (New-Object System.Text.UTF8Encoding($false)))
    Copy-Item -LiteralPath $C2.state -Destination (Join-Path $C2.evidence 'c2-state-snapshot.json') -Force -ErrorAction SilentlyContinue
    Write-C2Sha256Sums $C2.evidence
    $script:RigLogFile = $null
}

if ($failedCount -gt 0 -or $script:RigDiskStop -or $script:RigRamStop) { exit 1 }
exit 0
