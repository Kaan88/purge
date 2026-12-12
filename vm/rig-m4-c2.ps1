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
    [int] $MinEGiB = 19,
    [int] $MinCGiB = 8,
    [int] $MinRamGiB = 6,
    [switch] $NoUninstaller,
    [switch] $Library
)
$ErrorActionPreference = 'Stop'

$C2Vm = 'Inbound-Win11-Test'
$C2DefaultApps = @('npp', '7zip', 'vscode', 'vscode-user', 'git', 'firefox', 'vlc', 'python', 'node', 'vcredist', 'powershell', 'temurin')
$C2PinnedInnoSha256 = 'a549929319f9120716677c685535ca4671e4b937b5fdc87e2585f32d8eb30e8c'

# ------------------------------------------------------------------------------------------ pure helpers

function Split-C2List([string[]]$Items) {
    @($Items | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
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

# Pure: merges a saved c2-state.json into a freshly built work plan so -Resume skips passed items.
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
        [int]$MinEGiB = 19,
        [int]$MinRamGiB = 6,
        [bool]$HasPwFile = $true,
        [string]$EnginePath = '',
        [string]$ExecEnginePath = '',
        [string]$InnoSha256 = ''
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

    $needScanEng = @($pending | Where-Object { $_.kind -in 'ext', 'force', 'traps' }).Count -gt 0
    $needExecEng = @($pending | Where-Object { $_.kind -in 'exec-ext', 'exec-force', 'crash' }).Count -gt 0
    if ($needScanEng -and -not $EnginePath) { [void]$errs.Add('missing -Engine for ext/force/traps work items') }
    if ($needExecEng -and -not $ExecEnginePath) { [void]$errs.Add('missing -ExecEngine (rig-exec build) for exec/crash work items') }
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

if ($Library) { return }

# ============================================================================================ host runner

if (-not $Evidence) { throw '-Evidence is required (place on C:, e.g. C:\purge-build\m4m6\c2-night1)' }
if (-not $StateFile) { $StateFile = Join-Path $Evidence 'c2-state.json' }

# Enforce laptop reserves via rig.ps1 env vars before dot-sourcing rig.ps1.
if (-not $env:RIG_C_RESERVE_GIB) { $env:RIG_C_RESERVE_GIB = "$MinCGiB" }
if (-not $env:RIG_E_RESERVE_GIB) { $env:RIG_E_RESERVE_GIB = '5' }
if (-not $env:RIG_RAM_RESERVE_GIB) { $env:RIG_RAM_RESERVE_GIB = "$MinRamGiB" }

# Save our script params before dot-sourcing rig.ps1 (which declares $Engine, $Apps, etc.).
$C2 = [ordered]@{
    stage = $Stage; apps = $Apps; exec_apps = $ExecApps; crash_app = $CrashApp; crash_flow = $CrashFlow
    crash_batch = $CrashBatchSize; hard_po = [bool]$HardPowerOff; engine = $Engine; exec_engine = $ExecEngine
    inno_inst = $InnoSetupInstaller; state = $StateFile; evidence = [IO.Path]::GetFullPath($Evidence).TrimEnd('\')
    resume = [bool]$Resume; retry_failed = [bool]$RetryFailed; max_min = $MaxMinutes; max_items = $MaxItems
    min_e = $MinEGiB; min_c = $MinCGiB; min_ram = $MinRamGiB; no_uninst = [bool]$NoUninstaller
}

. (Join-Path $PSScriptRoot 'rig.ps1') -VmName $C2Vm -No3D

function Save-C2State($Items, [string]$Status) {
    $parent = Split-Path -Parent $C2.state
    if ($parent -and -not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Force $parent | Out-Null }
    $doc = [ordered]@{
        schema = 'purge.rig.m4-c2-state/1'
        vm = $C2Vm
        stage = $C2.stage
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
        if ($st -in 'running', 'paused', 'stuck', 'starting', 'stopping', 'saving', 'restoring') {
            $null = Invoke-VBox @('controlvm', $C2Vm, 'poweroff')
            $null = Wait-VmState @('poweroff', 'aborted', 'saved') 120
        }
        $r = Invoke-VBox @('snapshot', $C2Vm, 'restore', $Snap)
        if ($r.code -ne 0) { Write-RigLog "  !! restore $Snap failed: $($r.out -join ' ')"; return $false }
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
if (@($workItems | Where-Object { $_.status -eq 'pending' -and $_.kind -in 'exec-ext', 'exec-force', 'crash' }).Count -gt 0) {
    $execEng = Get-M2Engine -Engine $C2.exec_engine
}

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
    -HasPwFile $hasPw -EnginePath $scanEng -ExecEnginePath $execEng -InnoSha256 $innoSha
if (-not $gate.ok) {
    Write-Host "REFUSED: C2 start conditions not met:`n  $($gate.errors -join "`n  ")"
    exit 2
}

if (Test-Path -LiteralPath $C2.evidence) { throw "Evidence directory already exists: $($C2.evidence)" }
New-Item -ItemType Directory -Force $C2.evidence | Out-Null
$script:RigLogFile = Join-Path $C2.evidence 'host.log'
Write-RigLog ("rig-m4-c2 stage={0} resume={1} pending={2}/{3} C={4:N2}GiB E={5:N2}GiB RAM={6:N2}GiB" -f $C2.stage, $C2.resume, @($workItems | Where-Object { $_.status -eq 'pending' }).Count, $workItems.Count, $cFree, $eFree, $ramFree)

$batchStart = Get-Date
$ranCount = 0
$pauseReason = $null
$lastSnap = 'm2-base'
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
        $lastSnap = "$($it.snapshot)"
        $t0 = Get-Date
        $it.started = $t0.ToString('o')
        $it.status = 'running'
        Save-C2State $workItems 'running'
        Write-RigLog "=== C2 item $($it.id) (run=$($it.run), snapshot=$($it.snapshot)) ==="
        try {
            switch ($it.kind) {
                'ext' {
                    $res = @(Invoke-Campaign -Ids @($it.app) -Nulls 0 -Snapshot 'rig-base' -RunPrefix 'm4ext-' -Engine $scanEng -Flow 'ext' -No3D)
                    if (-not ($res.Count -eq 1 -and $res[0].ok)) { throw "ext campaign failed: $($res[0].error)" }
                }
                'force' {
                    $res = @(Invoke-Campaign -Ids @($it.app) -Nulls 0 -Snapshot 'rig-base' -RunPrefix 'm4force-' -Engine $scanEng -Flow 'force' -NoUninstaller:$C2.no_uninst -No3D)
                    if (-not ($res.Count -eq 1 -and $res[0].ok)) { throw "force campaign failed: $($res[0].error)" }
                }
                { $_ -in 'exec-ext', 'exec-force' } {
                    $flow = if ($it.kind -eq 'exec-force') { 'force' } else { 'ext' }
                    $null = Move-RunToOld -Run $it.run
                    Restore-Base -Snapshot 'm2-base' -No3D -DiagDir (Join-Path $C2.evidence 'boot-diag')
                    $inst = @(Get-CachedRunFiles -Id $it.app)
                    Push-Tools -Engine $execEng -Installers $inst
                    Push-M2Install
                    $null = Push-M2Ambient
                    $x = Invoke-Run -Id $it.app -RunPrefix "$($it.run)-scan-" -Engine -Flow $flow -NoUninstaller:($flow -eq 'force' -and $C2.no_uninst)
                    $chkScan = Test-RunResult -Run $x.run -NotBefore $t0
                    if (-not $chkScan.ok) { throw "scan run $($x.run): $($chkScan.error)" }
                    $j = Invoke-M2Job -Run $it.run -Mode 'm2-fidelity' -Stage 'app' -Opts ([ordered]@{
                        mode = 'm2-fidelity'; app = $it.app; app_run = $x.run; plan_file = 'plan-purge.json'; fp = 'fp.json'; install_if_missing = $true
                    }) -TimeoutSec 7200
                    $null = Pull-Run -Run $it.run
                    if ($j.error) { throw "exec-run failed: $($j.error)" }
                    $chkExec = Test-RunResult -Run $it.run -NotBefore $t0
                    if (-not $chkExec.ok) { throw "exec round trip $($it.run): $($chkExec.error)" }
                }
                'crash' {
                    $opts = [ordered]@{ mode = 'm4-app-crash'; snapshot = 'm2-base'; app = $it.app; flow = $it.flow; batch = $C2.crash_batch; hard_poweroff = $C2.hard_po }
                    $rec = Invoke-SnapshotJob -Run $it.run -Mode 'm4-app-crash' -Opts $opts -Template 'm4-app-crash.ps1' `
                        -Snapshot 'm2-base' -Engine $execEng -HardPowerOff:$C2.hard_po -No3D -TimeoutSec 14400
                    if (-not $rec.ok) { throw "crash matrix failed: $($rec.error)" }
                }
                'traps' {
                    $null = Move-RunToOld -Run $it.run
                    Restore-Base -Snapshot 'm2-base' -No3D -DiagDir (Join-Path $C2.evidence 'boot-diag')
                    $extraInst = if ($C2.inno_inst) { @($C2.inno_inst) } else { @() }
                    Push-Tools -Engine $scanEng -Installers $extraInst
                    if ($C2.inno_inst) {
                        $null = Invoke-Guest @('mkdir', '--parents', 'C:\cr\inst')
                        $null = Invoke-Guest @('copyto', $C2.inno_inst, 'C:\cr\inst\innosetup-6.7.4.exe')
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
            $it.status = 'failed'
            $it.error = $_.Exception.Message
            $failedCount++
            Write-RigLog "!! C2 item $($it.id) failed: $($it.error)"
            if ($script:RigDiskStop -or $script:RigRamStop) {
                $pauseReason = 'reserve_stop'
                break
            }
        } finally {
            $it.ended = (Get-Date).ToString('o')
            $it.seconds = [int]((Get-Date) - $t0).TotalSeconds
            $ranCount++
            Save-C2State $workItems $(if ($pauseReason) { "paused_$pauseReason" } else { 'running' })
        }
    }
} finally {
    $restored = Stop-C2VmToSnapshot $lastSnap
    Remove-PwTemp
    $remaining = @($workItems | Where-Object { $_.status -eq 'pending' } | ForEach-Object { $_.id })
    $finalStatus = if ($script:RigDiskStop -or $script:RigRamStop) { 'reserve_stop' } elseif ($remaining.Count -gt 0) { "paused_$pauseReason" } elseif ($failedCount -gt 0) { 'failed' } else { 'completed' }
    Save-C2State $workItems $finalStatus
    $summary = [ordered]@{
        schema = 'purge.rig.m4-c2-batch/1'
        vm = $C2Vm
        stage = $C2.stage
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
        last_snapshot = $lastSnap
        items = @($workItems)
    }
    [IO.File]::WriteAllText((Join-Path $C2.evidence 'summary.json'), (ConvertTo-Json -InputObject $summary -Depth 8), (New-Object System.Text.UTF8Encoding($false)))
    Copy-Item -LiteralPath $C2.state -Destination (Join-Path $C2.evidence 'c2-state-snapshot.json') -Force -ErrorAction SilentlyContinue
    Write-C2Sha256Sums $C2.evidence
    $script:RigLogFile = $null
}

if ($failedCount -gt 0 -or $script:RigDiskStop -or $script:RigRamStop) { exit 1 }
exit 0
