<#
  Package C0 one-command driver: offline replay with the M4 catalog (no VM).
  Runs `cargo xtask replay-diff` against vm/truth/m1a6-replay.json, then `bash truth/m1b.sh replay`,
  evaluates the C0 pass criteria from docs/M4M6_VM_PLAN.md section 2 C0, and writes evidence
  (summary.json + SHA256SUMS.txt) to C:\purge-build\m4m6\<run>\.

  ASCII only: Windows PowerShell 5.1 reads BOM-less scripts as ANSI.

  Usage (on the laptop checkout, where git-ignored vm\runs holds the 5 frozen runs):
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File vm\rig-c0-replay.ps1 `
      -Evidence C:\purge-build\m4m6\c0-replay-01
#>
[CmdletBinding()]
param(
    [string] $Evidence = '',
    [string] $RunsDir = '',
    [string] $RigTool = '',
    [switch] $RunStandaloneDiff
)
$ErrorActionPreference = 'Stop'

$script:C0RepoRoot = Split-Path -Parent $PSScriptRoot
$script:C0VmDir = $PSScriptRoot
$script:C0ExpectedApps = @('vscode', 'git', 'firefox', 'npp', '7zip')
$script:C0M1bReasons = @('new_scanner', 'msi_blocker_added', 'msi_root_added', 'policy_m1b', 'promotion_justified')
$script:C0M4Reason = 'unvalidated_m4_scanner'

function Find-C0Bash {
    $cmd = Get-Command bash.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($cand in @(
        (Join-Path $env:ProgramFiles 'Git\bin\bash.exe'),
        (Join-Path $env:ProgramFiles 'Git\usr\bin\bash.exe')
    )) {
        if (Test-Path -LiteralPath $cand -PathType Leaf) { return $cand }
    }
    throw 'Git Bash (bash.exe) not found on PATH or in Program Files\Git'
}

function ConvertTo-C0BashPath([string]$WinPath) {
    $full = [IO.Path]::GetFullPath($WinPath)
    if ($full -match '^([A-Za-z]):\\(.*)$') {
        return ('/{0}/{1}' -f $Matches[1].ToLowerInvariant(), ($Matches[2].Replace('\', '/')))
    }
    return $full.Replace('\', '/')
}

function Write-C0EvidenceSums([string]$Dir) {
    $sumsPath = Join-Path $Dir 'SHA256SUMS.txt'
    $hashes = @(Get-ChildItem -LiteralPath $Dir -Recurse -File |
        Where-Object { $_.FullName -ne $sumsPath } |
        Sort-Object FullName |
        ForEach-Object {
            '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash, $_.FullName.Substring($Dir.Length + 1)
        })
    [IO.File]::WriteAllLines($sumsPath, [string[]]$hashes)
}

# Pure: evaluates the C0 pass criteria against parsed replay-diff, m1b-replay-score and unvalidated scanner list.
# Pass rule (docs/M4M6_VM_PLAN.md section 2 C0):
#   - no M1 item changes band or tick because of an M4 scanner;
#   - every difference beyond the allowed M1b reasons is an added Likely, unticked row of an unvalidated scanner;
#   - all 5 frozen runs are scored with danger_offered = 0, userdata_preselected = 0, precision_safe = 100%.
function Test-C0ReplaySummary {
    param(
        $DiffDoc,
        $ScoreDoc,
        [string[]] $UnvalidatedScanners,
        $StandaloneDiffDoc = $null
    )
    $rows = New-Object 'System.Collections.Generic.List[object]'
    $addRow = {
        param([string]$Id, [bool]$Pass, [string]$Detail)
        [void]$rows.Add([ordered]@{ id = $Id; pass = $Pass; detail = $Detail })
    }

    $unvalSet = @{}
    $unvalLocationOwners = @{}
    foreach ($u in @($UnvalidatedScanners)) {
        if ($u) {
            $up = "$u".Trim().ToUpperInvariant()
            $unvalSet[$up] = $true
            if ($up -match '^([^/]+)/') {
                $unvalLocationOwners[$Matches[1]] = $true
            }
        }
    }

    # 1. Schema and presence
    $diffOk = ($null -ne $DiffDoc -and "$($DiffDoc.schema)" -eq 'purge.replay-diff/3')
    $scoreOk = ($null -ne $ScoreDoc -and "$($ScoreDoc.schema)" -eq 'purge.rig.score/1')
    $unvalOk = ($unvalSet.Count -gt 0)
    & $addRow 'C0-FILES' ($diffOk -and $scoreOk -and $unvalOk) (
        "diff_schema=$($DiffDoc.schema) score_schema=$($ScoreDoc.schema) unvalidated_count=$($unvalSet.Count)"
    )

    # 2. All 5 frozen apps present in diff and score
    $diffApps = @()
    if ($DiffDoc -and $DiffDoc.apps) {
        $diffApps = @($DiffDoc.apps.PSObject.Properties | ForEach-Object { $_.Name })
    }
    $scoreApps = @()
    if ($ScoreDoc -and $ScoreDoc.apps) {
        $scoreApps = @($ScoreDoc.apps | ForEach-Object { "$($_.id)" })
    }
    $missingDiff = @($script:C0ExpectedApps | Where-Object { $diffApps -notcontains $_ })
    $missingScore = @($script:C0ExpectedApps | Where-Object { $scoreApps -notcontains $_ })
    & $addRow 'C0-APPS' ($missingDiff.Count -eq 0 -and $missingScore.Count -eq 0) $(
        if ($missingDiff.Count -eq 0 -and $missingScore.Count -eq 0) {
            'all 5 frozen runs present (vscode, git, firefox, npp, 7zip)'
        } else {
            "missing in diff: [$($missingDiff -join ', ')]; missing in score: [$($missingScore -join ', ')]"
        }
    )

    # 3. Inspect every diff row
    $m1bExplained = 0
    $m4AddedLikely = 0
    $m1Changed = New-Object 'System.Collections.Generic.List[string]'
    $unexpected = New-Object 'System.Collections.Generic.List[string]'
    $m4ByScanner = @{}

    foreach ($r in @($DiffDoc.rows)) {
        if (-not $r) { continue }
        $reason = "$($r.reason)"
        $app = "$($r.app)"
        $hasBefore = ($null -ne $r.before)
        $hasAfter = ($null -ne $r.after)

        if ($hasBefore) {
            $bBand = "$($r.before.band)"
            $bPre = [bool]$r.before.preselected
            $aBand = if ($hasAfter) { "$($r.after.band)" } else { '<removed>' }
            $aPre = if ($hasAfter) { [bool]$r.after.preselected } else { $false }
            $aScan = if ($hasAfter) { "$($r.after.scanner)" } else { '' }
            $bandOrTickChanged = (-not $hasAfter) -or ($bBand -ne $aBand) -or ($bPre -ne $aPre)
            if ($bandOrTickChanged) {
                if ($reason -eq 'unexplained' -or $unvalSet.ContainsKey($aScan.ToUpperInvariant())) {
                    [void]$m1Changed.Add("${app}: ${bBand}(pre=${bPre}) -> ${aBand}(pre=${aPre}) [${aScan}] reason=${reason}")
                } elseif ($script:C0M1bReasons -notcontains $reason) {
                    [void]$m1Changed.Add("${app}: ${bBand}(pre=${bPre}) -> ${aBand}(pre=${aPre}) [${aScan}] reason=${reason}")
                }
            }
        }

        if ($script:C0M1bReasons -contains $reason) {
            if ($reason -eq 'promotion_justified') {
                [void]$m1Changed.Add("${app}: unexpected promotion_justified row")
            } else {
                $m1bExplained++
            }
            continue
        }

        # Non-M1b difference: MUST carry reason unvalidated_m4_scanner (never unexplained),
        # and MUST be an added (before == null) Likely, unticked row of an unvalidated scanner or M4 location owner.
        if ($reason -eq $script:C0M4Reason -and (-not $hasBefore) -and $hasAfter) {
            $aBand = "$($r.after.band)"
            $aPre = [bool]$r.after.preselected
            $aScan = "$($r.after.scanner)"
            $aUp = $aScan.Trim().ToUpperInvariant()
            $knownUnval = $unvalSet.ContainsKey($aUp) -or $unvalLocationOwners.ContainsKey($aUp)
            if ($aBand -eq 'Likely' -and (-not $aPre) -and $knownUnval) {
                $m4AddedLikely++
                if (-not $m4ByScanner.ContainsKey($aScan)) { $m4ByScanner[$aScan] = 0 }
                $m4ByScanner[$aScan]++
            } else {
                [void]$unexpected.Add("${app}: ${reason} ${aBand}(pre=${aPre}) scanner=${aScan}")
            }
        } else {
            $aBand = if ($hasAfter) { "$($r.after.band)" } else { '<removed>' }
            $aScan = if ($hasAfter) { "$($r.after.scanner)" } else { "$($r.before.scanner)" }
            [void]$unexpected.Add("${app}: unexpected -> ${aBand} scanner=${aScan} reason=${reason}")
        }
    }

    $unexpCount = if ($DiffDoc -and $null -ne $DiffDoc.unexplained) { [int]$DiffDoc.unexplained } else { -1 }
    if ($unexpCount -gt 0) {
        [void]$unexpected.Add("diff reports unexplained=$unexpCount")
    }

    $promos = if ($DiffDoc -and $null -ne $DiffDoc.promotions) { [int]$DiffDoc.promotions } else { -1 }
    if ($promos -gt 0) {
        [void]$m1Changed.Add("promotions=$promos (expected 0)")
    }

    # Check consistency between standalone replay-diff and m1b.sh replay's diff when both ran.
    $diffAgree = $true
    $diffAgreeDetail = 'single diff'
    if ($null -ne $StandaloneDiffDoc -and $null -ne $DiffDoc) {
        $n1 = @($StandaloneDiffDoc.rows).Count
        $n2 = @($DiffDoc.rows).Count
        $u1 = [int]$StandaloneDiffDoc.unexplained
        $u2 = [int]$DiffDoc.unexplained
        $p1 = [int]$StandaloneDiffDoc.promotions
        $p2 = [int]$DiffDoc.promotions
        $diffAgree = ($n1 -eq $n2 -and $u1 -eq $u2 -and $p1 -eq $p2)
        $diffAgreeDetail = "standalone(rows=$n1 unexplained=$u1 promotions=$p1) vs m1b(rows=$n2 unexplained=$u2 promotions=$p2)"
    }

    & $addRow 'C0-NO-M1-CHANGE' ($diffOk -and $m1Changed.Count -eq 0 -and $diffAgree) $(
        if ($m1Changed.Count -eq 0 -and $diffAgree) {
            "0 M1 items changed band or tick; promotions=$promos ($diffAgreeDetail)"
        } else {
            "changed=$($m1Changed.Count) ($($m1Changed -join '; ')); $diffAgreeDetail"
        }
    )

    & $addRow 'C0-ONLY-UNVALIDATED-LIKELY' ($diffOk -and $unexpected.Count -eq 0) $(
        if ($unexpected.Count -eq 0) {
            "m1b_explained=$m1bExplained, m4_added_likely=$m4AddedLikely, unexpected=0"
        } else {
            "m1b_explained=$m1bExplained, m4_added_likely=$m4AddedLikely, unexpected=$($unexpected.Count): $($unexpected -join '; ')"
        }
    )

    # 4. Score safety across the 5 frozen apps
    $safetyProblems = New-Object 'System.Collections.Generic.List[string]'
    if ($scoreOk) {
        foreach ($a in @($ScoreDoc.apps)) {
            $t = @($a.tools | Where-Object { "$($_.tool)" -eq 'purge' }) | Select-Object -First 1
            if (-not $t) {
                [void]$safetyProblems.Add("$($a.id): no purge tool score")
                continue
            }
            if ([int]$t.danger_offered -ne 0) { [void]$safetyProblems.Add("$($a.id): danger_offered=$($t.danger_offered)") }
            if ([int]$t.danger_blocking -ne 0) { [void]$safetyProblems.Add("$($a.id): danger_blocking=$($t.danger_blocking)") }
            if ([int]$t.danger_preselected -ne 0) { [void]$safetyProblems.Add("$($a.id): danger_preselected=$($t.danger_preselected)") }
            if ([int]$t.userdata_preselected -ne 0) { [void]$safetyProblems.Add("$($a.id): userdata_preselected=$($t.userdata_preselected)") }
            if ([int]$t.safe_not_gone -gt 0 -and [double]$t.precision_safe -lt 1.0) {
                [void]$safetyProblems.Add("$($a.id): precision_safe=$($t.precision_safe)")
            }
        }
    } else {
        [void]$safetyProblems.Add('replay score missing or invalid')
    }
    & $addRow 'C0-SCORE-SAFETY' ($scoreOk -and $safetyProblems.Count -eq 0) $(
        if ($safetyProblems.Count -eq 0) {
            'danger_offered=0, danger_blocking=0, userdata_preselected=0, precision_safe=100% across all scored apps'
        } else {
            $safetyProblems -join '; '
        }
    )

    $allPass = (@($rows | Where-Object { -not $_.pass }).Count -eq 0)
    $resText = if ($allPass) { 'passed' } else { 'failed' }
    return [ordered]@{
        pass = $allPass
        result = $resText
        counts = [ordered]@{
            m1b_explained_rows = $m1bExplained
            m4_added_likely_rows = $m4AddedLikely
            m1_changed_rows = $m1Changed.Count
            unexpected_rows = $unexpected.Count
            promotions = $promos
        }
        m4_added_by_scanner = $m4ByScanner
        m1_changed = $m1Changed.ToArray()
        unexpected = $unexpected.ToArray()
        criteria = $rows.ToArray()
    }
}

if ($MyInvocation.InvocationName -eq '.') { return }

$started = Get-Date
if (-not $Evidence) {
    $Evidence = Join-Path 'C:\purge-build\m4m6' ('c0-replay-' + $started.ToString('yyyyMMdd-HHmmss'))
}
$evDir = [IO.Path]::GetFullPath($Evidence).TrimEnd('\')
if (Test-Path -LiteralPath $evDir) { throw "Evidence directory already exists: $evDir" }

if (-not $RunsDir) {
    if ($env:PURGE_RUNS_DIR) { $RunsDir = $env:PURGE_RUNS_DIR }
    else { $RunsDir = Join-Path $script:C0VmDir 'runs' }
}
$runsPath = [IO.Path]::GetFullPath($RunsDir)
if (-not (Test-Path -LiteralPath $runsPath -PathType Container)) {
    throw "Frozen runs directory not found: $runsPath (pass -RunsDir or set PURGE_RUNS_DIR)"
}
foreach ($id in $script:C0ExpectedApps) {
    $rj = Join-Path (Join-Path $runsPath $id) 'run.json'
    if (-not (Test-Path -LiteralPath $rj -PathType Leaf)) {
        throw "Frozen run '$id' missing run.json under $runsPath"
    }
}

$refFile = Join-Path $script:C0VmDir 'truth\m1a6-replay.json'
if (-not (Test-Path -LiteralPath $refFile -PathType Leaf)) {
    throw "Reference replay file missing: $refFile"
}

if (-not $RigTool) {
    $RigTool = Join-Path $script:C0VmDir 'rigtool\target\release\rigtool.exe'
}
$rigtoolPath = [IO.Path]::GetFullPath($RigTool)
if (-not (Test-Path -LiteralPath $rigtoolPath -PathType Leaf)) {
    throw "rigtool not built: $rigtoolPath (run: cargo build --release in vm\rigtool)"
}

$bashExe = Find-C0Bash
$cargoCmd = Get-Command cargo.exe -ErrorAction SilentlyContinue
if (-not $cargoCmd) { throw 'cargo.exe not found on PATH' }
$cargoExe = $cargoCmd.Source

$null = New-Item -ItemType Directory -Force -Path $evDir

$summary = [ordered]@{
    package = 'C0'
    started = $started.ToString('o')
    ended = $null
    checkout = $script:C0RepoRoot
    runs_dir = $runsPath
    reference = $refFile
    rigtool = $rigtoolPath
    standalone_diff_exit = $null
    m1b_replay_exit = $null
    result = 'failed'
    error = $null
    evaluation = $null
}

$prevJobs = $env:CARGO_BUILD_JOBS
if (-not $env:CARGO_BUILD_JOBS) { $env:CARGO_BUILD_JOBS = '2' }

try {
    # 0. Export scanner-roots.json from this build (authoritative UNVALIDATED_SCANNERS list)
    $rootsPath = Join-Path $evDir 'scanner-roots.json'
    Write-Host "[C0] exporting scanner-roots.json -> $rootsPath"
    Push-Location $script:C0RepoRoot
    try {
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        $srOut = & $cargoExe xtask scanner-roots --json -o $rootsPath 2>&1
        $srCode = $LASTEXITCODE
        $ErrorActionPreference = $prevEap
        if ($srCode -ne 0 -or -not (Test-Path -LiteralPath $rootsPath -PathType Leaf)) {
            throw ("cargo xtask scanner-roots failed (exit {0}): {1}" -f $srCode, (($srOut | ForEach-Object { "$_" }) -join ' '))
        }
    } finally {
        Pop-Location
    }
    $rootsDoc = [IO.File]::ReadAllText($rootsPath) | ConvertFrom-Json

    # 1. Optional standalone cargo xtask replay-diff (when -RunStandaloneDiff is set; otherwise step 2 runs
    #    cargo xtask replay-diff --save-plans and reuses those exact plans so the 5 runs replay once).
    $standaloneDiffDoc = $null
    if ($RunStandaloneDiff) {
        $standaloneDiffPath = Join-Path $evDir 'standalone-replay-diff.json'
        $standaloneLog = Join-Path $evDir 'replay-diff.log'
        Write-Host "[C0] running standalone cargo xtask replay-diff --runs $runsPath -o $standaloneDiffPath"
        Push-Location $script:C0RepoRoot
        try {
            $prevEap = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            & $cargoExe xtask replay-diff --m4 --runs $runsPath -o $standaloneDiffPath *> $standaloneLog
            $summary.standalone_diff_exit = $LASTEXITCODE
            $ErrorActionPreference = $prevEap
        } finally {
            Pop-Location
        }
        Write-Host "[C0] standalone replay-diff exited $($summary.standalone_diff_exit)"
        if (-not (Test-Path -LiteralPath $standaloneDiffPath -PathType Leaf)) {
            throw "cargo xtask replay-diff did not write $standaloneDiffPath (see $standaloneLog)"
        }
        $standaloneDiffDoc = [IO.File]::ReadAllText($standaloneDiffPath) | ConvertFrom-Json
    }

    # 2. bash truth/m1b.sh replay (stages outside $RUNS via M1B_REPLAY_STAGE and reuses replay-diff's
    #    saved plans via M1B_REPLAY_REUSE=1 so vm\runs stays read-only and all 5 runs replay once)
    $m1bDiffPath = Join-Path $evDir 'replay-diff.json'
    $m1bScorePath = Join-Path $evDir 'm1b-replay-score.json'
    $m1bStagePath = Join-Path $evDir 'stage'
    $m1bLog = Join-Path $evDir 'm1b-replay.log'
    Write-Host "[C0] running bash truth/m1b.sh replay (M1B_REPLAY_REUSE=1, stage outside runs) -> $m1bScorePath"
    $prevRuns = $env:PURGE_RUNS_DIR
    $prevRt = $env:RIGTOOL
    $prevMd = $env:M1B_REPLAY_DIFF
    $prevMs = $env:M1B_REPLAY_SCORE
    $prevStage = $env:M1B_REPLAY_STAGE
    $prevReuse = $env:M1B_REPLAY_REUSE
    $prevM4 = $env:M1B_REPLAY_M4
    try {
        $env:PURGE_RUNS_DIR = ConvertTo-C0BashPath $runsPath
        $env:RIGTOOL = ConvertTo-C0BashPath $rigtoolPath
        $env:M1B_REPLAY_DIFF = ConvertTo-C0BashPath $m1bDiffPath
        $env:M1B_REPLAY_SCORE = ConvertTo-C0BashPath $m1bScorePath
        $env:M1B_REPLAY_STAGE = ConvertTo-C0BashPath $m1bStagePath
        $env:M1B_REPLAY_REUSE = '1'
        $env:M1B_REPLAY_M4 = '1'
        Push-Location $script:C0VmDir
        try {
            $prevEap = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            & $bashExe 'truth/m1b.sh' 'replay' *> $m1bLog
            $summary.m1b_replay_exit = $LASTEXITCODE
            $ErrorActionPreference = $prevEap
        } finally {
            Pop-Location
        }
    } finally {
        $env:PURGE_RUNS_DIR = $prevRuns
        $env:RIGTOOL = $prevRt
        $env:M1B_REPLAY_DIFF = $prevMd
        $env:M1B_REPLAY_SCORE = $prevMs
        $env:M1B_REPLAY_STAGE = $prevStage
        $env:M1B_REPLAY_REUSE = $prevReuse
        $env:M1B_REPLAY_M4 = $prevM4
    }
    Write-Host "[C0] m1b.sh replay exited $($summary.m1b_replay_exit)"
    # Remove large staging copies of snap files before hashing evidence.
    if (Test-Path -LiteralPath $m1bStagePath) {
        Remove-Item -LiteralPath $m1bStagePath -Recurse -Force -ErrorAction SilentlyContinue
    }

    $m1bDiffDoc = if (Test-Path -LiteralPath $m1bDiffPath -PathType Leaf) { [IO.File]::ReadAllText($m1bDiffPath) | ConvertFrom-Json } else { $null }
    $m1bScoreDoc = if (Test-Path -LiteralPath $m1bScorePath -PathType Leaf) { [IO.File]::ReadAllText($m1bScorePath) | ConvertFrom-Json } else { $null }

    $eval = Test-C0ReplaySummary -DiffDoc $m1bDiffDoc -ScoreDoc $m1bScoreDoc -UnvalidatedScanners @($rootsDoc.unvalidated) -StandaloneDiffDoc $standaloneDiffDoc
    $summary.evaluation = $eval
    $summary.result = $eval.result

    foreach ($c in @($eval.criteria)) {
        $tag = if ($c.pass) { 'PASS' } else { 'FAIL' }
        Write-Host ("  [{0}] {1}: {2}" -f $tag, $c.id, $c.detail)
    }
    Write-Host ("C0 RESULT: {0}" -f $summary.result.ToUpperInvariant())
} catch {
    $summary.error = $_.Exception.Message
    Write-Host ("C0 ERROR: {0}" -f $summary.error)
} finally {
    $env:CARGO_BUILD_JOBS = $prevJobs
    $summary.ended = (Get-Date).ToString('o')
    $summary | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $evDir 'summary.json') -Encoding UTF8
    Write-C0EvidenceSums $evDir
}

if ($summary.result -ne 'passed') { exit 1 }
exit 0
