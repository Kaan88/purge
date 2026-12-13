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

function Expect-Throw([string]$Name, [scriptblock]$Body, [string]$Match = '') {
    $threw = $false; $msg = ''
    try { $null = & $Body } catch { $threw = $true; $msg = $_.Exception.Message }
    $ok = $threw -and (-not $Match -or ($msg -match $Match))
    Check $Name $ok "threw=$threw msg=$msg"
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
    Check 'rig-task.ps1 active-run guard checks Get-ActiveRigDetachedRuns' (
        $taskText.Contains('Get-ActiveRigDetachedRuns -EvidenceRoot $EvidenceRoot')
    )

    # M1 live test: detached marker active-run guard + timeout watchdog kills hung process and cleans marker.
    $wdTmp = Join-Path ([IO.Path]::GetTempPath()) ('rig-wd-test-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $wdTmp | Out-Null
    $hungPid = 0
    try {
        # (a) Stale marker with non-existent PID is cleaned up and does not block.
        $staleMarker = Join-Path $wdTmp '.active-stale.json'
        [IO.File]::WriteAllText($staleMarker, (@{ run = 'stale'; pid = 99999999; started = (Get-Date).ToString('o') } | ConvertTo-Json))
        $staleRes = @(Get-ActiveRigDetachedRuns -EvidenceRoot $wdTmp)
        Check 'Get-ActiveRigDetachedRuns ignores and cleans stale dead-PID marker' (
            $staleRes.Count -eq 0 -and (-not (Test-Path -LiteralPath $staleMarker))
        )

        # (b) Live detached process is seen by Get-ActiveRigDetachedRuns, then killed by watchdog at timeout.
        $hangCmd = Join-Path $wdTmp 'hang.cmd'
        $liveMarker = Join-Path $wdTmp '.active-live.json'
        $timeoutLog = Join-Path $wdTmp 'live-timeout.log'
        [IO.File]::WriteAllLines($hangCmd, [string[]]@('@echo off', 'ping -n 30 127.0.0.1 >nul'))
        $launched = Start-RigDetachedProcess -LauncherPath $hangCmd
        $hungPid = [int]$launched.pid
        $procObj = Get-Process -Id $hungPid -ErrorAction SilentlyContinue
        $startUtc = if ($procObj) { $procObj.StartTime.ToUniversalTime().ToString('o') } else { '' }
        [IO.File]::WriteAllText($liveMarker, (@{ run = 'live'; pid = $hungPid; start_time_utc = $startUtc } | ConvertTo-Json))
        $seenActive = @(Get-ActiveRigDetachedRuns -EvidenceRoot $wdTmp)
        Check 'Get-ActiveRigDetachedRuns detects live detached process' (
            $seenActive.Count -eq 1 -and [int]$seenActive[0].pid -eq $hungPid
        ) "count=$($seenActive.Count) pid=$hungPid"

        $wd = Start-RigDetachedWatchdog -TargetPid $hungPid -TimeoutSec 2 -MarkerPath $liveMarker -TimeoutLogPath $timeoutLog -PollMs 250
        $deadline = (Get-Date).AddSeconds(15)
        while ((Get-Date) -lt $deadline) {
            $still = Get-Process -Id $hungPid -ErrorAction SilentlyContinue
            if ((-not $still) -and (-not (Test-Path -LiteralPath $liveMarker))) { break }
            Start-Sleep -Milliseconds 300
        }
        $stillAlive = [bool](Get-Process -Id $hungPid -ErrorAction SilentlyContinue)
        $markerGone = (-not (Test-Path -LiteralPath $liveMarker))
        $logOk = (Test-Path -LiteralPath $timeoutLog) -and ([IO.File]::ReadAllText($timeoutLog) -match 'DETACHED TIMEOUT')
        Check 'Start-RigDetachedWatchdog kills hung process on timeout, writes timeout log, and removes marker' (
            (-not $stillAlive) -and $markerGone -and $logOk -and $wd.watchdog_pid -gt 0
        ) "alive=$stillAlive markerGone=$markerGone logOk=$logOk"
    } finally {
        if ($hungPid -gt 0 -and (Get-Process -Id $hungPid -ErrorAction SilentlyContinue)) {
            $prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
            try { & taskkill.exe /PID $hungPid /T /F 2>$null | Out-Null } finally { $ErrorActionPreference = $prevEap }
        }
        Remove-Item -LiteralPath $wdTmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# ------------------------------------------------------------------------ 3. C0 rig-c0-replay.ps1 evaluator
& {
    . (Join-Path $Vm 'rig-c0-replay.ps1')
    $ErrorActionPreference = 'Stop'

    $c0Text = [IO.File]::ReadAllText((Join-Path $Vm 'rig-c0-replay.ps1'))
    Check 'rig-c0-replay.ps1 stages outside runs, enables M1B_REPLAY_M4 and reuses replay-diff plans' (
        $c0Text.Contains('M1B_REPLAY_STAGE') -and $c0Text.Contains("M1B_REPLAY_REUSE = '1'") -and $c0Text.Contains("M1B_REPLAY_M4 = '1'")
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

    $powerToys = Get-App 'powertoys'
    Check 'C1 PowerToys uses quiet Burn switches without rebooting' ($powerToys.install -ceq '/quiet /norestart') "install=$($powerToys.install)"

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

    # M2: every non-baked installer/plant file needed offline by C1 (clean + dirty) is in c1-cache-sources.json with official HTTPS URL and matching apps.ps1 sha256 when pinned
    $bakedFiles = @('npp.exe', '7zip.msi', 'vscode.exe', 'git.exe', 'vlc.exe', 'python.exe', 'node.msi', 'vc_redist.exe', 'firefox.exe', 'vs_community.exe')
    $extraOfflineFiles = @('python313.exe', 'thunderbird.exe', 'vlc-3.0.21-win64.exe', 'vscode-user.exe', 'winmerge.exe', 'powershell.msi', 'temurin21.msi')
    $c1CacheMissing = @(); $c1CacheBad = @()
    foreach ($id in @($cleanApps + $dirtyApps | Select-Object -Unique)) {
        foreach ($fn in @(Get-AppFiles $id)) {
            if ($bakedFiles -contains $fn.ToLowerInvariant()) { continue }
            $man = $trackedByFile[$fn]
            if ($null -eq $man) { $c1CacheMissing += "${id}:${fn}"; continue }
            if ("$($man.url)" -notlike 'https://*' -or "$($man.sha256)" -cnotmatch '^[0-9a-f]{64}$') { $c1CacheBad += "${fn}:bad-url-or-sha" }
            $def = Get-App "$($man.id)"
            if ($def.sha256 -and "$($def.sha256)" -cne "$($man.sha256)") { $c1CacheBad += "${fn}:sha-mismatch" }
        }
    }
    foreach ($ef in $extraOfflineFiles) {
        if (-not $trackedByFile.ContainsKey($ef)) { $c1CacheMissing += $ef }
    }
    Check 'M2 c1-cache-sources.json covers every non-baked C1 offline file with HTTPS URLs and matching apps.ps1 hashes' (
        $c1CacheMissing.Count -eq 0 -and $c1CacheBad.Count -eq 0
    ) "missing=$($c1CacheMissing -join ',') bad=$($c1CacheBad -join ',')"

    $pe = Get-App 'procexp'
    $runAppText = [IO.File]::ReadAllText((Join-Path $Guest 'run-app.ps1'))
    $peLabel = [IO.File]::ReadAllText((Join-Path $Truth 'labels\procexp.json')) | ConvertFrom-Json
    $hasToolsSplit = (@($peLabel.rules | Where-Object { $_.label -eq 'ambient' -and $_.split -eq $true -and $_.match -match 'Tools' }).Count -ge 1)
    Check 'procexp is Portable zip, splits C:\Tools in labels, and run-app.ps1 captures extra_snap_roots + scan --path' (
        $pe.tech -eq 'Portable' -and $pe.install -eq 'zip' -and $pe.portable_dir -eq 'C:\Tools\ProcessExplorer' -and
        $hasToolsSplit -and $runAppText.Contains("scan --path ") -and $runAppText.Contains("Expand-Archive -LiteralPath") -and
        $runAppText.Contains('$script:RigExtraSnapRoots = $ExtraSnapRoots') -and $runAppText.Contains('rig_version = 2')
    )

    # M2: Test-InstallerFile accepts SHA-256-pinned ZIP ('PK\x03\x04') and rejects unpinned/wrong-hash/non-zip files.
    . (Join-Path $Guest 'riglib.ps1')
    $zipTmp = Join-Path ([IO.Path]::GetTempPath()) ('m2-zip-test-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $zipTmp | Out-Null
    try {
        $zPath = Join-Path $zipTmp 'ProcessExplorer.zip'
        $bytes = New-Object byte[] (128 * 1024)
        $bytes[0] = 0x50; $bytes[1] = 0x4B; $bytes[2] = 0x03; $bytes[3] = 0x04
        [IO.File]::WriteAllBytes($zPath, $bytes)
        $zSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $zPath).Hash.ToLowerInvariant()
        Check 'M2 Test-InstallerFile rejects unpinned zip' (-not (Test-InstallerFile $zPath))
        Check 'M2 Test-InstallerFile rejects zip with mismatched SHA-256' (-not (Test-InstallerFile $zPath ('0' * 64)))
        Check 'M2 Test-InstallerFile accepts zip with PK magic and matching SHA-256' (Test-InstallerFile $zPath $zSha)
        $htmlPath = Join-Path $zipTmp 'bad.zip'
        $hBytes = New-Object byte[] (128 * 1024)
        $hBytes[0] = 0x3C; $hBytes[1] = 0x68; $hBytes[2] = 0x74; $hBytes[3] = 0x6D
        [IO.File]::WriteAllBytes($htmlPath, $hBytes)
        $hSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $htmlPath).Hash.ToLowerInvariant()
        Check 'M2 Test-InstallerFile rejects HTML even when SHA-256 matches' (-not (Test-InstallerFile $htmlPath $hSha))
    } finally {
        Remove-Item -LiteralPath $zipTmp -Recurse -Force -ErrorAction SilentlyContinue
    }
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
            param(
                [string]$RunName,
                [bool]$IsNull,
                [bool]$AllPhases = $true,
                [bool]$PhaseOk = $true,
                [string]$Def2 = '1.465.100.0',
                [string]$BldSha = $engSha,
                [bool]$IncludeDefender = $true,
                [int]$RigVersion = 0,
                [string[]]$ExtraRoots = @()
            )
            $d = Join-Path $runsDir $RunName
            New-Item -ItemType Directory -Force -Path $d | Out-Null
            $phaseNames = if ($IsNull) {
                if ($AllPhases) { @('snap0', 'snap2') } else { @('snap0') }
            } else {
                if ($AllPhases) { @('snap0', 'snap1', 'snap2', 'entries', 'engine-scan') } else { @('setup', 'snap0') }
            }
            $phaseList = @($phaseNames | ForEach-Object { [ordered]@{ name = $_; ok = $PhaseOk } })
            $rj = [ordered]@{
                run = $RunName
                finished = '2026-12-12T04:00:00Z'
                phases = $phaseList
                edge_pause = [ordered]@{ held = $true }
                defender = $(if ($IncludeDefender) {
                    [ordered]@{
                        snap0 = [ordered]@{ av_signature = '1.465.100.0'; engine = '1.1.1'; platform = '4.18.1' }
                        snap2 = [ordered]@{ av_signature = $Def2; engine = '1.1.1'; platform = '4.18.1' }
                    }
                } else { $null })
            }
            if ($RigVersion -gt 0) { $rj.rig_version = $RigVersion }
            if ($ExtraRoots.Count -gt 0) { $rj.extra_snap_roots = $ExtraRoots }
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
        & $mkRun 'm4r0-node' $false $true $true '1.465.100.0' $engSha $false
        & $mkRun 'm4r0-procexp' $false $true $true '1.465.100.0' $engSha $true 0 @()
        & $mkRun 'm4r0-procexp-v2' $false $true $true '1.465.100.0' $engSha $true 2 @('C:\Tools\ProcessExplorer')

        Check 'Test-C1RunComplete accepts finished valid null run' (Test-C1RunComplete -RunsDir $runsDir -RunName 'm4r0-null1' -IsNull $true).complete
        Check 'Test-C1RunComplete accepts Night-1 non-portable app run without rig_version' (Test-C1RunComplete -RunsDir $runsDir -RunName 'm4r0-firefox' -IsNull $false -ExpectedEngineSha $engSha).complete
        Check 'Test-C1RunComplete rejects half-finished run even when Save-Run populated finished (L2)' (-not (Test-C1RunComplete -RunsDir $runsDir -RunName 'm4r0-git' -IsNull $false -ExpectedEngineSha $engSha).complete)
        Check 'Test-C1RunComplete rejects run with Defender drift' (-not (Test-C1RunComplete -RunsDir $runsDir -RunName 'm4r0-npp' -IsNull $false -ExpectedEngineSha $engSha).complete)
        Check 'Test-C1RunComplete rejects run with missing Defender block' (-not (Test-C1RunComplete -RunsDir $runsDir -RunName 'm4r0-node' -IsNull $false -ExpectedEngineSha $engSha).complete)
        Check 'Test-C1RunComplete rejects run built with different engine SHA-256' (-not (Test-C1RunComplete -RunsDir $runsDir -RunName 'm4r0-vlc' -IsNull $false -ExpectedEngineSha $engSha).complete)
        Check 'H2 Test-C1RunComplete rejects old procexp run lacking extra_snap_roots' (-not (Test-C1RunComplete -RunsDir $runsDir -RunName 'm4r0-procexp' -IsNull $false -ExpectedEngineSha $engSha -PortableDir 'C:\Tools\ProcessExplorer').complete)
        Check 'H2 Test-C1RunComplete accepts v2 procexp run with extra_snap_roots' (Test-C1RunComplete -RunsDir $runsDir -RunName 'm4r0-procexp-v2' -IsNull $false -ExpectedEngineSha $engSha -PortableDir 'C:\Tools\ProcessExplorer').complete

        $plan = @(
            [pscustomobject]@{ run = 'm4r0-null1'; null = 1; id = $null },
            [pscustomobject]@{ run = 'm4r0-firefox'; null = 0; id = 'firefox' },
            [pscustomobject]@{ run = 'm4r0-procexp'; null = 0; id = 'procexp' },
            [pscustomobject]@{ run = 'm4r0-git'; null = 0; id = 'git' },
            [pscustomobject]@{ run = 'm4r0-npp'; null = 0; id = 'npp' }
        )
        $sel = Select-C1BatchPlan -Plan $plan -RunsDir $runsDir -ExpectedEngineSha $engSha -MaxRuns 2 -PortableDirs @{ procexp = 'C:\Tools\ProcessExplorer' }
        Check 'Select-C1BatchPlan skips Night-1 firefox+null1, schedules old procexp + git, defers npp' (
            $sel.skipped.Count -eq 2 -and $sel.batch.Count -eq 2 -and $sel.deferred.Count -eq 1 -and
            $sel.batch[0].run -eq 'm4r0-procexp' -and $sel.batch[1].run -eq 'm4r0-git' -and $sel.deferred[0].run -eq 'm4r0-npp'
        ) "skipped=$($sel.skipped.Count) batch=$($sel.batch.Count) deferred=$($sel.deferred.Count)"

        # Mid-campaign hash lock & M3 pre-boot host cache check
        $locks = @{}
        $h1 = Test-C1HashLock -LockedHashes $locks -AppId 'discord' -ActualSha256 ('AB' * 32)
        $h2 = Test-C1HashLock -LockedHashes $locks -AppId 'discord' -ActualSha256 ('ab' * 32)
        Check 'Test-C1HashLock accepts matching hash (case-insensitive)' ($h1 -ceq $h2)
        Expect-Throw 'Test-C1HashLock refuses mid-campaign hash drift' {
            Test-C1HashLock -LockedHashes $locks -AppId 'discord' -ActualSha256 ('cd' * 32)
        }

        $preFile = Join-Path $cacheDir 'discord-setup.exe'
        [IO.File]::WriteAllText($preFile, 'discord-bytes-v1')
        $preSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $preFile).Hash.ToLowerInvariant()
        $preLocks = @{}
        $lockedPre = Assert-C1PreBootHash -AppId 'discord' -InstallerFile 'discord-setup.exe' -CacheDir $cacheDir -LockedHashes $preLocks -PinnedSha256 $preSha
        Check 'M3 Assert-C1PreBootHash accepts matching host-cached installer and locks hash' ($lockedPre -ceq $preSha -and $preLocks['discord'] -ceq $preSha)
        Expect-Throw 'M3 Assert-C1PreBootHash refuses pinned SHA-256 mismatch before boot' {
            Assert-C1PreBootHash -AppId 'discord' -InstallerFile 'discord-setup.exe' -CacheDir $cacheDir -LockedHashes @{} -PinnedSha256 ('9' * 64)
        }
        [IO.File]::WriteAllText($preFile, 'discord-bytes-v2-drifted')
        Expect-Throw 'M3 Assert-C1PreBootHash refuses mid-campaign drift against lock before boot' {
            Assert-C1PreBootHash -AppId 'discord' -InstallerFile 'discord-setup.exe' -CacheDir $cacheDir -LockedHashes $preLocks
        }
        $c1Text = [IO.File]::ReadAllText((Join-Path $Vm 'rig-c1-campaign.ps1'))
        Check 'M3 rig-c1-campaign.ps1 checks Assert-C1PreBootHash before Restore-Base and breaks on drift' (
            $c1Text.IndexOf('Assert-C1PreBootHash') -gt 0 -and
            $c1Text.IndexOf('Assert-C1PreBootHash') -lt $c1Text.IndexOf('Restore-Base -Snapshot') -and
            $c1Text.Contains("if (`$driftDetected)")
        )

        # Offline-by-default network mode, opt-out (-Online / -Offline:$false), threading, recorded mode, and Night-1 resume compatibility
        $nmDef = Resolve-C1NetworkMode
        $nmOn1 = Resolve-C1NetworkMode -Offline $true -Online $true
        $nmOn2 = Resolve-C1NetworkMode -Offline $false -Online $false
        $nmOff = Resolve-C1NetworkMode -Offline $true -Online $false -ExplicitOffline $true
        Check 'C1 network mode defaults to offline and honors -Online and -Offline:$false opt-outs' (
            $nmDef.offline -eq $true -and $nmDef.mode -ceq 'offline' -and
            $nmOn1.offline -eq $false -and $nmOn1.mode -ceq 'online' -and
            $nmOn2.offline -eq $false -and $nmOn2.mode -ceq 'online' -and
            $nmOff.offline -eq $true -and $nmOff.mode -ceq 'offline'
        )
        Expect-Throw 'Resolve-C1NetworkMode rejects explicit -Offline combined with -Online' {
            Resolve-C1NetworkMode -Offline $true -Online $true -ExplicitOffline $true
        }
        Check 'rig-c1-campaign.ps1 threads -Offline into Restore-Base and Invoke-Run, uses applied mode, and records network_mode' (
            $c1Text.Contains('[switch] $Offline = $true') -and
            $c1Text.Contains('[switch] $Online') -and
            $c1Text.Contains('Restore-Base -Snapshot $c1SnapArg -No3D:$c1No3D -Offline:$c1Offline') -and
            $c1Text.Contains('$runNetMode = if ($script:LastNetworkMode)') -and
            $c1Text.Contains('Invoke-Run -Id $p.id -RunPrefix $c1PrefixArg -Engine -Offline:$runOffline') -and
            $c1Text.Contains('Invoke-Run -NullRun $p.null -RunPrefix $c1PrefixArg -NullWaitSec $c1NullWaitArg -Offline:$runOffline') -and
            $c1Text.Contains('network_mode = $c1NetworkMode') -and
            $c1Text.Contains('network_mode = $runNetMode')
        )
        Check 'M3 rig-c1-campaign.ps1 calls Assert-OfflineRunFiles before Restore-Base and passes -RequireCached' (
            $c1Text.IndexOf('Assert-OfflineRunFiles') -gt 0 -and
            $c1Text.IndexOf('Assert-OfflineRunFiles') -lt $c1Text.IndexOf('Restore-Base -Snapshot') -and
            $c1Text.Contains('-RequireCached:$reqCached')
        )
        Check 'M1 rig-c1-campaign.ps1 source_dirty git status pathspec includes .cargo' (
            $c1Text.Contains('-- .cargo crates bins tools kb Cargo.toml Cargo.lock rust-toolchain.toml')
        )
        Check 'M2 rig-c1-campaign.ps1 runs Assert-C1OfflineBatchPreflight before the first boot loop' (
            $c1Text.IndexOf('Assert-C1OfflineBatchPreflight -Pending') -gt 0 -and
            $c1Text.IndexOf('Assert-C1OfflineBatchPreflight -Pending') -lt $c1Text.IndexOf('for ($idx = 0; $idx -lt $pending.Count; $idx++)')
        )
        Expect-Throw 'M3 Assert-C1PreBootHash -RequireCached throws OFFLINE_MISSING_FILE when expected file is absent' {
            Assert-C1PreBootHash -AppId 'chrome' -InstallerFile 'missing-chrome.msi' -CacheDir $cacheDir -LockedHashes @{} -RequireCached
        } -Match 'OFFLINE_MISSING_FILE'
        $optNull = Assert-C1PreBootHash -AppId 'firefox' -InstallerFile 'not-in-cache.exe' -CacheDir $cacheDir -LockedHashes @{}
        Check 'M3 Assert-C1PreBootHash without -RequireCached returns null when file is absent' ($null -eq $optNull)

        # M2: whole-batch offline preflight refuses before first boot with a named list of all missing files
        & {
            . (Join-Path $Vm 'rig.ps1')
            $pfCache = Join-Path $tmp 'pf-cache'
            New-Item -ItemType Directory -Force -Path $pfCache | Out-Null
            [IO.File]::WriteAllText((Join-Path $pfCache 'cache-sources.json'), '{}')
            $pfPending = @(
                [pscustomobject]@{ run = 'm4r0-null3'; null = 3; id = $null },
                [pscustomobject]@{ run = 'm4r0-firefox'; null = 0; id = 'firefox' },
                [pscustomobject]@{ run = 'm4r0-chrome'; null = 0; id = 'chrome' },
                [pscustomobject]@{ run = 'm4r0-python313'; null = 0; id = 'python313' },
                [pscustomobject]@{ run = 'm4r0-firefox-tb'; null = 0; id = 'firefox-tb' }
            )
            Expect-Throw 'M2 Assert-C1OfflineBatchPreflight refuses batch before first boot naming all missing files' {
                Assert-C1OfflineBatchPreflight -Pending $pfPending -CacheDir $pfCache -Snapshot 'rig-base'
            } -Match 'OFFLINE_PREFLIGHT_MISSING.*chrome-enterprise64\.msi.*python313\.exe.*thunderbird\.exe'
            $tb = Join-Path $pfCache 'thunderbird.exe'
            [IO.File]::WriteAllText($tb, ('MZ' + ('x' * 100KB)))
            $sha = (Get-FileHash -Algorithm SHA256 -LiteralPath $tb).Hash
            [IO.File]::WriteAllText((Join-Path $pfCache 'cache-sources.json'), (@{ 'thunderbird.exe' = @{ sha256 = $sha } } | ConvertTo-Json))
            $pfWithBakedApps = @($pfPending | Where-Object { $_.id -notin 'chrome', 'python313' })
            $pfThrew = $false
            try { Assert-C1OfflineBatchPreflight -Pending $pfWithBakedApps -CacheDir $pfCache -Snapshot 'rig-base' } catch { $pfThrew = $_.Exception.Message }
            Check 'M2 Assert-C1OfflineBatchPreflight passes with a verified cached dependency and baked apps' (-not $pfThrew) "$pfThrew"
        }

        Check 'LOW rig-c1-campaign.ps1 final snapshot restore uses 6-try retry loop with 3 s sleep' (
            $c1Text.Contains('for ($i = 1; $i -le 6 -and -not $ok; $i++)') -and
            $c1Text.Contains('final restore try $i failed') -and
            $c1Text.Contains('Start-Sleep -Seconds 3')
        )

        # Night-1-style run (no network_mode in run.json or m4-build.json) + Night-2 offline run (stale base Defender 1.463.242.0 unchanged snap0==snap2)
        $n1Dir = Join-Path $runsDir 'm4r0-n1-legacy'
        New-Item -ItemType Directory -Force -Path $n1Dir | Out-Null
        $n1Rj = [ordered]@{
            run = 'm4r0-n1-legacy'
            finished = '2026-12-12T19:03:21Z'
            phases = @(@('snap0', 'snap1', 'snap2', 'entries', 'engine-scan') | ForEach-Object { [ordered]@{ name = $_; ok = $true } })
            edge_pause = [ordered]@{ held = $true }
            defender = [ordered]@{
                snap0 = [ordered]@{ av_signature = '1.465.62.0'; engine = '1.1.26110.6'; platform = '4.18.26100.4' }
                snap2 = [ordered]@{ av_signature = '1.465.62.0'; engine = '1.1.26110.6'; platform = '4.18.26100.4' }
            }
        }
        [IO.File]::WriteAllText((Join-Path $n1Dir 'run.json'), ($n1Rj | ConvertTo-Json -Depth 6))
        foreach ($ph in '0', '1', '2') { [IO.File]::WriteAllText((Join-Path $n1Dir "snap-m4r0-n1-legacy-$ph.tsv.gz"), 'x') }
        [IO.File]::WriteAllText((Join-Path $n1Dir 'plan-purge.json'), '{}')
        [IO.File]::WriteAllText((Join-Path $n1Dir 'plan-purge.scan.json'), '{}')
        [IO.File]::WriteAllText((Join-Path $n1Dir 'm4-build.json'), (@{ schema = 'purge.rig.m4-build/1'; engine_sha256 = $engSha } | ConvertTo-Json))

        $n2Dir = Join-Path $runsDir 'm4r0-n2-offline'
        New-Item -ItemType Directory -Force -Path $n2Dir | Out-Null
        $n2Rj = [ordered]@{
            run = 'm4r0-n2-offline'
            network_mode = 'offline'
            finished = '2026-12-12T22:10:00Z'
            phases = @(@('snap0', 'snap1', 'snap2', 'entries', 'engine-scan') | ForEach-Object { [ordered]@{ name = $_; ok = $true } })
            edge_pause = [ordered]@{ held = $true }
            defender = [ordered]@{
                idle = [ordered]@{ offline = $true; stable = $true; current = $false; bounded = $false; attempts = @() }
                snap0 = [ordered]@{ av_signature = '1.463.242.0'; engine = '1.1.26100.4'; platform = '4.18.26100.4' }
                snap2 = [ordered]@{ av_signature = '1.463.242.0'; engine = '1.1.26100.4'; platform = '4.18.26100.4' }
            }
        }
        [IO.File]::WriteAllText((Join-Path $n2Dir 'run.json'), ($n2Rj | ConvertTo-Json -Depth 6))
        foreach ($ph in '0', '1', '2') { [IO.File]::WriteAllText((Join-Path $n2Dir "snap-m4r0-n2-offline-$ph.tsv.gz"), 'x') }
        [IO.File]::WriteAllText((Join-Path $n2Dir 'plan-purge.json'), '{}')
        [IO.File]::WriteAllText((Join-Path $n2Dir 'plan-purge.scan.json'), '{}')
        [IO.File]::WriteAllText((Join-Path $n2Dir 'm4-build.json'), (@{ schema = 'purge.rig.m4-build/1'; network_mode = 'offline'; engine_sha256 = $engSha } | ConvertTo-Json))

        $chkN1 = Test-C1RunComplete -RunsDir $runsDir -RunName 'm4r0-n1-legacy' -IsNull $false -ExpectedEngineSha $engSha
        $chkN2 = Test-C1RunComplete -RunsDir $runsDir -RunName 'm4r0-n2-offline' -IsNull $false -ExpectedEngineSha $engSha
        $mixPlan = @(
            [pscustomobject]@{ run = 'm4r0-n1-legacy'; null = 0; id = 'firefox' },
            [pscustomobject]@{ run = 'm4r0-n2-offline'; null = 0; id = 'chrome' },
            [pscustomobject]@{ run = 'm4r0-git'; null = 0; id = 'git' }
        )
        $mixSel = Select-C1BatchPlan -Plan $mixPlan -RunsDir $runsDir -ExpectedEngineSha $engSha
        Check 'Resume accepts Night-1 run without network_mode and Night-2 offline run with stale unchanged Defender' (
            $chkN1.complete -and $chkN2.complete -and
            $mixSel.skipped.Count -eq 2 -and $mixSel.batch.Count -eq 1 -and $mixSel.batch[0].run -ceq 'm4r0-git'
        ) "n1=$($chkN1.reason) n2=$($chkN2.reason) skipped=$($mixSel.skipped.Count) batch=$($mixSel.batch.Count)"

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
