# Host self-test for P0, C0, and C1 rig scripts:
#   vm\rig-task.ps1, vm\rig-c0-replay.ps1, vm\rig-c1-campaign.ps1,
#   vm\guest\apps.ps1, vm\guest\run-app.ps1, vm\truth\c1-cache-sources.json.
# Needs no VM, no VBoxManage, no SSH, and no network.
# Windows PowerShell 5.1:
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File vm\guest\tests\rig-c0-c1.tests.ps1
$ErrorActionPreference = 'Stop'
$Vm = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Repo = Split-Path -Parent $Vm
$Guest = Join-Path $Vm 'guest'
$Truth = Join-Path $Vm 'truth'
$script:passes = 0; $script:fails = 0

function Check([string]$Name, [bool]$Cond, [string]$Detail = '') {
    if ($Cond) { $script:passes++; Write-Host "ok   $Name" }
    else { $script:fails++; Write-Host "FAIL $Name  $Detail" }
}

function Expect-Throw([string]$Name, [scriptblock]$Body) {
    $threw = $false
    try { $null = & $Body } catch { $threw = $true }
    Check $Name $threw
}

Write-Host "PowerShell $($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition))"

# ------------------------------------------------------------------------ 1. parse & strict ASCII
$targets = @(
    (Join-Path $Vm 'rig-task.ps1'),
    (Join-Path $Vm 'rig-c0-replay.ps1'),
    (Join-Path $Vm 'rig-c1-campaign.ps1'),
    (Join-Path $Guest 'apps.ps1'),
    (Join-Path $Guest 'run-app.ps1'),
    $PSCommandPath
)
foreach ($f in $targets) {
    $tok = $null; $err = $null
    $null = [Management.Automation.Language.Parser]::ParseFile($f, [ref]$tok, [ref]$err)
    $leaf = Split-Path -Leaf $f
    Check "parse $leaf" (@($err).Count -eq 0) (@($err | ForEach-Object { "line $($_.Extent.StartLineNumber): $($_.Message)" }) -join '; ')
    if ($leaf -notin 'apps.ps1', 'run-app.ps1') {
        Check "ascii $leaf" (-not ([IO.File]::ReadAllText($f) -match '[^\x00-\x7F]'))
    }
}

# ------------------------------------------------------------------------ 2. P0 rig-task.ps1 Win32_Process & reserves
& {
    . (Join-Path $Vm 'rig-task.ps1')
    $ErrorActionPreference = 'Stop'
    $taskText = [IO.File]::ReadAllText((Join-Path $Vm 'rig-task.ps1'))
    Check 'rig-task.ps1 defines Start-RigDetachedProcess using Win32_Process Create and never calls Start-Process' (
        [bool](Get-Command Start-RigDetachedProcess -CommandType Function -ErrorAction SilentlyContinue) -and
        $taskText.Contains('Invoke-CimMethod -ClassName Win32_Process -MethodName Create') -and
        -not ($taskText -match '(?m)^\s*[^#\r\n]*\bStart-Process\b')
    )
    Check 'rig-task.ps1 preflight expects all 5 Inbound snapshots' (
        $taskText.Contains("'rig-base', 'dirty-base', 'm2-base', 'm3-uac-on', 'purge-022-base'")
    )
    Expect-Throw 'Start-RigDetachedProcess rejects metacharacters in launcher path' {
        Start-RigDetachedProcess -LauncherPath 'C:\purge-build\bad&cmd.cmd'
    }
}

# ------------------------------------------------------------------------ 3. C0 rig-c0-replay.ps1 evaluator
& {
    . (Join-Path $Vm 'rig-c0-replay.ps1')
    $ErrorActionPreference = 'Stop'

    $c0Text = [IO.File]::ReadAllText((Join-Path $Vm 'rig-c0-replay.ps1'))
    Check 'rig-c0-replay.ps1 stages outside runs and reuses replay-diff plans' (
        $c0Text.Contains('M1B_REPLAY_STAGE') -and $c0Text.Contains("M1B_REPLAY_REUSE = '1'")
    )

    $unval = @('FS-PREFETCH', 'FS-DOTFILES', 'REG-PRIVACY/M4', 'REG-DIAG/M4', 'COM-SHELLEX/M4')
    $mkScore = {
        param([int]$Danger = 0, [double]$Prec = 1.0, [string[]]$Apps = @('vscode', 'git', 'firefox', 'npp', '7zip'))
        $arr = @()
        foreach ($id in $Apps) {
            $arr += [pscustomobject]@{
                id = $id
                tools = @([pscustomobject]@{
                    tool = 'purge'; danger_offered = $Danger; danger_blocking = $Danger
                    danger_preselected = 0; userdata_preselected = 0
                    safe_not_gone = 3; precision_safe = $Prec
                })
            }
        }
        [pscustomobject]@{ schema = 'purge.rig.score/1'; apps = $arr }
    }
    $mkDiff = {
        param([object[]]$Rows, [int]$Unexplained = 0, [int]$Promos = 0)
        [pscustomobject]@{
            schema = 'purge.replay-diff/3'
            apps = [pscustomobject]@{ vscode = @(244,244); git = @(6,8); firefox = @(27,28); npp = @(2,4); '7zip' = @(0,1) }
            unexplained = $Unexplained
            promotions = $Promos
            rows = $Rows
        }
    }

    $validRows = @(
        [pscustomobject]@{
            app = 'firefox'; before = $null
            after = [pscustomobject]@{ band = 'Likely'; preselected = $false; scanner = 'SYS-FIREWALL' }
            reason = 'new_scanner'
        },
        [pscustomobject]@{
            app = 'git'; before = $null
            after = [pscustomobject]@{ band = 'Likely'; preselected = $false; scanner = 'FS-PREFETCH' }
            reason = 'unvalidated_m4_scanner'
        },
        [pscustomobject]@{
            app = 'npp'; before = $null
            after = [pscustomobject]@{ band = 'Likely'; preselected = $false; scanner = 'REG-PRIVACY' }
            reason = 'unvalidated_m4_scanner'
        }
    )
    $evOk = Test-C0ReplaySummary -DiffDoc (& $mkDiff $validRows 0 0) -ScoreDoc (& $mkScore) -UnvalidatedScanners $unval
    Check 'C0 passes on M1b rows + added Likely unticked unvalidated_m4_scanner rows' (
        $evOk.pass -and $evOk.counts.m1b_explained_rows -eq 1 -and $evOk.counts.m4_added_likely_rows -eq 2
    ) ($evOk | ConvertTo-Json -Compress -Depth 6)

    # Fails if an existing M1 item changes band/tick
    $changedRow = [pscustomobject]@{
        app = 'git'
        before = [pscustomobject]@{ band = 'Safe'; preselected = $true; scanner = 'REG-SOFTWARE' }
        after = [pscustomobject]@{ band = 'Likely'; preselected = $false; scanner = 'FS-PREFETCH' }
        reason = 'unexplained'
    }
    $evCh = Test-C0ReplaySummary -DiffDoc (& $mkDiff @($changedRow) 1 0) -ScoreDoc (& $mkScore) -UnvalidatedScanners $unval
    $noCh = $evCh.criteria | Where-Object { $_.id -eq 'C0-NO-M1-CHANGE' } | Select-Object -First 1
    Check 'C0 fails when an M1 item changes band or tick' ((-not $evCh.pass) -and (-not $noCh.pass))

    # Fails if an unvalidated M4 row is Safe or preselected
    $safeM4Row = [pscustomobject]@{
        app = 'git'; before = $null
        after = [pscustomobject]@{ band = 'Safe'; preselected = $true; scanner = 'FS-PREFETCH' }
        reason = 'unvalidated_m4_scanner'
    }
    $evSafe = Test-C0ReplaySummary -DiffDoc (& $mkDiff @($safeM4Row) 0 0) -ScoreDoc (& $mkScore) -UnvalidatedScanners $unval
    $onlyLik = $evSafe.criteria | Where-Object { $_.id -eq 'C0-ONLY-UNVALIDATED-LIKELY' } | Select-Object -First 1
    Check 'C0 fails when an unvalidated_m4_scanner row is Safe/ticked' ((-not $evSafe.pass) -and (-not $onlyLik.pass))

    # Fails if a frozen app is missing from score
    $evMiss = Test-C0ReplaySummary -DiffDoc (& $mkDiff $validRows 0 0) -ScoreDoc (& $mkScore 0 1.0 @('vscode', 'git', 'firefox', 'npp')) -UnvalidatedScanners $unval
    $appsRow = $evMiss.criteria | Where-Object { $_.id -eq 'C0-APPS' } | Select-Object -First 1
    Check 'C0 fails when a frozen app is missing from score' ((-not $evMiss.pass) -and (-not $appsRow.pass))

    # Fails if score has danger > 0 or precision < 1.0
    $evDang = Test-C0ReplaySummary -DiffDoc (& $mkDiff $validRows 0 0) -ScoreDoc (& $mkScore 1 1.0) -UnvalidatedScanners $unval
    $evPrec = Test-C0ReplaySummary -DiffDoc (& $mkDiff $validRows 0 0) -ScoreDoc (& $mkScore 0 0.9) -UnvalidatedScanners $unval
    Check 'C0 fails when replay score has danger > 0 or precision < 100%' ((-not $evDang.pass) -and (-not $evPrec.pass))
}

# ------------------------------------------------------------------------ 4. C1 apps.ps1 + c1-cache-sources.json + labels + portable support
& {
    . (Join-Path $Guest 'apps.ps1')
    . (Join-Path $Vm 'rig-c1-campaign.ps1')
    $ErrorActionPreference = 'Stop'

    $c1New = @('obs', 'chrome', 'dotnet-desktop', 'dotnet-hosting', 'powertoys', 'obsidian', 'github-desktop', 'discord', 'procexp')
    $tracked = [IO.File]::ReadAllText((Join-Path $Truth 'c1-cache-sources.json')) | ConvertFrom-Json
    $trackedByFile = @{}
    foreach ($p in @($tracked.PSObject.Properties)) { $trackedByFile[$p.Name] = $p.Value }

    foreach ($id in $c1New) {
        $a = Get-App $id
        $urls = @(& $a.url)
        $hasHttps = ($urls.Count -ge 1 -and @($urls | Where-Object { $_ -like 'https://*' }).Count -eq $urls.Count)
        $hasSha = ("$($a.sha256)" -cmatch '^[0-9a-f]{64}$')
        $man = $trackedByFile[$a.file]
        $manMatch = ($null -ne $man -and "$($man.id)" -ceq $id -and "$($man.sha256)" -ceq "$($a.sha256)" -and "$($man.url)" -ceq "$($urls[0])")
        Check "C1 app '$id' pinned in apps.ps1 and matches c1-cache-sources.json" ($hasHttps -and $hasSha -and $manMatch) "file=$($a.file) sha=$($a.sha256)"
    }

    $cleanApps = @(Get-C1CleanApps)
    $dirtyApps = @(Get-C1DirtyApps)
    Check 'Get-C1CleanApps returns all 24 C1 corpus apps' ($cleanApps.Count -eq 24) "count=$($cleanApps.Count)"
    $missingDefs = @()
    $missingLabels = @()
    foreach ($id in $cleanApps) {
        try { $null = Get-App $id } catch { $missingDefs += $id }
        $lf = Join-Path $Truth "labels\$id.json"
        if (-not (Test-Path -LiteralPath $lf -PathType Leaf)) { $missingLabels += $id }
        else { $null = [IO.File]::ReadAllText($lf) | ConvertFrom-Json }
    }
    Check 'Every one of the 24 C1 apps has an apps.ps1 entry and valid label JSON' (
        $missingDefs.Count -eq 0 -and $missingLabels.Count -eq 0
    ) "missingDefs=$($missingDefs -join ',') missingLabels=$($missingLabels -join ',')"

    $dirtyOutside = @($dirtyApps | Where-Object { $cleanApps -notcontains $_ })
    Check 'Get-C1DirtyApps is a non-empty subset of Get-C1CleanApps' ($dirtyApps.Count -ge 6 -and $dirtyOutside.Count -eq 0)

    $pe = Get-App 'procexp'
    $runAppText = [IO.File]::ReadAllText((Join-Path $Guest 'run-app.ps1'))
    Check 'procexp is Portable zip and run-app.ps1 handles portable_dir + scan --path' (
        $pe.tech -eq 'Portable' -and $pe.install -eq 'zip' -and $pe.portable_dir -eq 'C:\Tools\ProcessExplorer' -and
        $runAppText.Contains("scan --path ") -and $runAppText.Contains("Expand-Archive -LiteralPath")
    )
}

# ------------------------------------------------------------------------ 5. C1 campaign driver helpers (resumability, hash lock, cache sync)
& {
    . (Join-Path $Vm 'rig-c1-campaign.ps1')
    $ErrorActionPreference = 'Stop'

    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('c1-test-' + [guid]::NewGuid().ToString('N'))
    $runsDir = Join-Path $tmp 'runs'
    $cacheDir = Join-Path $tmp 'cache'
    New-Item -ItemType Directory -Force -Path $runsDir, $cacheDir | Out-Null
    try {
        $engSha = 'a' * 64
        $mkRun = {
            param([string]$RunName, [bool]$IsNull, [bool]$Finished = $true, [bool]$PhaseOk = $true, [string]$Def2 = '1.465.100.0', [string]$BldSha = $engSha)
            $d = Join-Path $runsDir $RunName
            New-Item -ItemType Directory -Force -Path $d | Out-Null
            $rj = [ordered]@{
                run = $RunName
                finished = $(if ($Finished) { '2026-12-12T04:00:00Z' } else { $null })
                phases = @([ordered]@{ name = 'snap0'; ok = $PhaseOk })
                edge_pause = [ordered]@{ held = $true }
                defender = [ordered]@{
                    snap0 = [ordered]@{ av_signature = '1.465.100.0'; engine = '1.1.1'; platform = '4.18.1' }
                    snap2 = [ordered]@{ av_signature = $Def2; engine = '1.1.1'; platform = '4.18.1' }
                }
            }
            [IO.File]::WriteAllText((Join-Path $d 'run.json'), ($rj | ConvertTo-Json -Depth 6))
            [IO.File]::WriteAllText((Join-Path $d "snap-$RunName-0.tsv.gz"), 'x')
            [IO.File]::WriteAllText((Join-Path $d "snap-$RunName-2.tsv.gz"), 'x')
            if (-not $IsNull) {
                [IO.File]::WriteAllText((Join-Path $d "snap-$RunName-1.tsv.gz"), 'x')
                [IO.File]::WriteAllText((Join-Path $d 'plan-purge.json'), '{}')
                [IO.File]::WriteAllText((Join-Path $d 'plan-purge.scan.json'), '{}')
                [IO.File]::WriteAllText((Join-Path $d 'm4-build.json'), (@{ engine_sha256 = $BldSha } | ConvertTo-Json))
            }
        }

        & $mkRun 'm4r0-null1' $true
        & $mkRun 'm4r0-firefox' $false
        & $mkRun 'm4r0-git' $false $false
        & $mkRun 'm4r0-npp' $false $true $true '1.465.999.0'
        & $mkRun 'm4r0-vlc' $false $true $true '1.465.100.0' ('b' * 64)

        Check 'Test-C1RunComplete accepts finished valid null run' (Test-C1RunComplete -RunsDir $runsDir -RunName 'm4r0-null1' -IsNull $true).complete
        Check 'Test-C1RunComplete accepts finished valid app run with matching engine' (Test-C1RunComplete -RunsDir $runsDir -RunName 'm4r0-firefox' -IsNull $false -ExpectedEngineSha $engSha).complete
        Check 'Test-C1RunComplete rejects unfinished run' (-not (Test-C1RunComplete -RunsDir $runsDir -RunName 'm4r0-git' -IsNull $false -ExpectedEngineSha $engSha).complete)
        Check 'Test-C1RunComplete rejects run with Defender drift' (-not (Test-C1RunComplete -RunsDir $runsDir -RunName 'm4r0-npp' -IsNull $false -ExpectedEngineSha $engSha).complete)
        Check 'Test-C1RunComplete rejects run built with different engine SHA-256' (-not (Test-C1RunComplete -RunsDir $runsDir -RunName 'm4r0-vlc' -IsNull $false -ExpectedEngineSha $engSha).complete)

        $plan = @(
            [pscustomobject]@{ run = 'm4r0-null1'; null = 1; id = $null },
            [pscustomobject]@{ run = 'm4r0-firefox'; null = 0; id = 'firefox' },
            [pscustomobject]@{ run = 'm4r0-git'; null = 0; id = 'git' },
            [pscustomobject]@{ run = 'm4r0-npp'; null = 0; id = 'npp' },
            [pscustomobject]@{ run = 'm4r0-vlc'; null = 0; id = 'vlc' }
        )
        $sel = Select-C1BatchPlan -Plan $plan -RunsDir $runsDir -ExpectedEngineSha $engSha -MaxRuns 2
        Check 'Select-C1BatchPlan skips 2 finished runs, schedules 2, defers 1' (
            $sel.skipped.Count -eq 2 -and $sel.batch.Count -eq 2 -and $sel.deferred.Count -eq 1 -and
            $sel.batch[0].run -eq 'm4r0-git' -and $sel.deferred[0].run -eq 'm4r0-vlc'
        ) "skipped=$($sel.skipped.Count) batch=$($sel.batch.Count) deferred=$($sel.deferred.Count)"

        # Mid-campaign hash lock
        $locks = @{}
        $h1 = Test-C1HashLock -LockedHashes $locks -AppId 'discord' -ActualSha256 ('AB' * 32)
        $h2 = Test-C1HashLock -LockedHashes $locks -AppId 'discord' -ActualSha256 ('ab' * 32)
        Check 'Test-C1HashLock accepts matching hash (case-insensitive)' ($h1 -ceq $h2)
        Expect-Throw 'Test-C1HashLock refuses mid-campaign hash drift' {
            Test-C1HashLock -LockedHashes $locks -AppId 'discord' -ActualSha256 ('cd' * 32)
        }

        # Sync-C1InstallerCache preserves existing M0/M1b entries and verifies SHA-256
        $dummyFile = Join-Path $cacheDir 'dummy.exe'
        [IO.File]::WriteAllText($dummyFile, 'synthetic-installer-bytes')
        $dummySha = (Get-FileHash -Algorithm SHA256 -LiteralPath $dummyFile).Hash.ToLowerInvariant()
        $existingCache = [ordered]@{ '7zip.msi' = [ordered]@{ url = 'https://www.7-zip.org/a/7z2408-x64.msi'; sha256 = '0' * 64 } }
        [IO.File]::WriteAllText((Join-Path $cacheDir 'cache-sources.json'), ($existingCache | ConvertTo-Json -Depth 4))
        $trackedPath = Join-Path $tmp 'tracked.json'
        $trackedObj = [ordered]@{ 'dummy.exe' = [ordered]@{ id = 'dummy'; url = 'https://example.invalid/dummy.exe'; version = '1.0'; size = 25; sha256 = $dummySha } }
        [IO.File]::WriteAllText($trackedPath, ($trackedObj | ConvertTo-Json -Depth 4))

        $syncRes = Sync-C1InstallerCache -TrackedManifestPath $trackedPath -CacheDir $cacheDir
        $merged = [IO.File]::ReadAllText((Join-Path $cacheDir 'cache-sources.json')) | ConvertFrom-Json
        Check 'Sync-C1InstallerCache verifies cached file and preserves existing manifest entries' (
            $syncRes.checked -eq 1 -and $syncRes.downloaded -eq 0 -and
            $null -ne $merged.'7zip.msi' -and "$($merged.'dummy.exe'.sha256)" -ceq $dummySha
        )
        [IO.File]::WriteAllText($dummyFile, 'tampered-bytes')
        Expect-Throw 'Sync-C1InstallerCache -VerifyOnly refuses tampered cached file' {
            Sync-C1InstallerCache -TrackedManifestPath $trackedPath -CacheDir $cacheDir -VerifyOnly
        }
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "$($script:passes) passed, $($script:fails) failed"
if ($script:fails -ne 0) { exit 1 }
