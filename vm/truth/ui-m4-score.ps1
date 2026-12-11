<#
  Scorer for Package A (M4/M6 UI run, second half; docs/M4M6_VM_PLAN.md section 5, vm/RIG.md section 21).
  Windows PowerShell 5.1 or pwsh 7. ASCII only: PS 5.1 reads BOM-less scripts as ANSI.

  Usage:
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File vm\truth\ui-m4-score.ps1 -Evidence C:\purge-build\m4m6\ui-m4-run1
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File vm\truth\ui-m4-score.ps1 --self-test
#>
[CmdletBinding()]
param(
    [string] $Evidence = '',
    [switch] $SelfTest,
    [Parameter(ValueFromRemainingArguments = $true)] $Rest
)
$ErrorActionPreference = 'Stop'
if (@($Rest) -contains '--self-test') { $SelfTest = $true }

function Read-J([string]$Path) {
    if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    try { Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json } catch { $null }
}

function Write-J($Object, [string]$Path) {
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent)) { $null = New-Item -ItemType Directory -Force -Path $parent }
    [IO.File]::WriteAllText($Path, (ConvertTo-Json $Object -Depth 15), (New-Object Text.UTF8Encoding($false)))
}

function Test-Sha256Sums([string]$Dir, [string]$SumsPath, [string[]]$RequiredRel = @()) {
    if (-not (Test-Path -LiteralPath $SumsPath -PathType Leaf)) { return $false }
    $lines = @(Get-Content -LiteralPath $SumsPath -Encoding UTF8 | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($lines.Count -eq 0) { return $false }
    $rootFull = [IO.Path]::GetFullPath($Dir).TrimEnd('\') + '\'
    $covered = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($line in $lines) {
        if ($line -notmatch '^([0-9A-Fa-f]{64})  (.+)$') { return $false }
        $expected = $Matches[1].ToUpperInvariant()
        $rel = $Matches[2].Replace('/', '\')
        if ($rel -match '(^|\\)\.\.(\\|$)') { return $false }
        $full = [IO.Path]::GetFullPath((Join-Path $Dir $rel))
        if (-not $full.StartsWith($rootFull, [StringComparison]::OrdinalIgnoreCase)) { return $false }
        if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { return $false }
        $actual = (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToUpperInvariant()
        if ($actual -ne $expected) { return $false }
        [void]$covered.Add($rel)
    }
    foreach ($req in @($RequiredRel)) {
        if (-not $covered.Contains($req.Replace('/', '\'))) { return $false }
    }
    return $true
}

function Test-ScreenshotValid([string]$Dir, $Shot) {
    if ($null -eq $Shot -or [long]($Shot.bytes) -lt 4096) { return $false }
    $p = "$($Shot.path)"
    if (-not $p) { return $false }
    $full = if ([IO.Path]::IsPathRooted($p)) { $p } else { Join-Path $Dir $p }
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { return $false }
    if ((Get-Item -LiteralPath $full).Length -lt 4096) { return $false }
    try {
        Add-Type -AssemblyName System.Drawing
        $bmp = [Drawing.Bitmap]::new($full)
        try {
            if ($bmp.Width -lt 320 -or $bmp.Height -lt 200) { return $false }
            $colours = New-Object 'Collections.Generic.HashSet[int]'
            for ($y = 1; $y -lt 16; $y++) {
                for ($x = 1; $x -lt 16; $x++) {
                    [void]$colours.Add($bmp.GetPixel([int]($bmp.Width * $x / 16), [int]($bmp.Height * $y / 16)).ToArgb())
                }
            }
            return ($colours.Count -ge 4)
        } finally { $bmp.Dispose() }
    } catch {
        return $false
    }
}

function Test-ConsentRecord($Summary, [string]$App, [string]$Step) {
    if ($null -eq $Summary -or $null -eq $Summary.consent) { return $false }
    $hits = @($Summary.consent | Where-Object {
        $null -ne $_ -and "$($_.app)" -eq $App -and "$($_.step)" -eq $Step -and "$($_.renderer)" -in 'toolkit', 'taskdialog'
    })
    return ($hits.Count -ge 1)
}

function Invoke-Score([string]$Dir) {
    $rows = New-Object 'System.Collections.ArrayList'
    function Add-Row([string]$Name, [bool]$Ok, [string]$Detail) {
        [void]$rows.Add([ordered]@{ row = $Name; ok = $Ok; detail = $Detail })
    }

    $forcedSubRx = '^Forced scan\s*\u00b7\s*\d+\s+items?$'
    $recordStateRx = '^([1-9]\d*)\s+of\s+(\d+)\s+programs?\s+recorded(?:\s*\u00b7\s*last on\b.*)?$'
    $windowsRefusal = 'This is a Windows folder or a folder Purge protects, so it cannot be force removed.'
    $stageRx = '^Response available\s*\u00b7\s*1 added unchecked\s*\u00b7\s*1 refused$'
    $sha64Rx = '^[0-9A-Fa-f]{64}$'

    $summary = Read-J (Join-Path $Dir 'summary.json')
    $setupRec = Read-J (Join-Path $Dir 'ui-run\setup.json')
    $sumsPath = Join-Path $Dir 'SHA256SUMS.txt'
    $guestDir = Join-Path $Dir 'ui-m4'
    $journalDir = Join-Path $guestDir 'journals'
    # Copy-M2Session (riglib.ps1:1709-1719) writes <Tag>-journal.jsonl (e.g. forced-program-journal.jsonl).
    $journalFiles = @(if (Test-Path -LiteralPath $journalDir -PathType Container) {
        Get-ChildItem -LiteralPath $journalDir -Recurse -File -Filter '*-journal.jsonl' -ErrorAction SilentlyContinue |
            Where-Object { $_.Length -gt 0 }
    })
    $fpJournalRel = 'ui-m4\journals\forced-program-journal.jsonl'
    $requiredSumFiles = @('summary.json', 'host.log', 'setup.log', 'ui-run\setup.json', $fpJournalRel)
    $logsOk = (Test-Path -LiteralPath (Join-Path $Dir 'host.log') -PathType Leaf) -and
              (Test-Path -LiteralPath (Join-Path $Dir 'setup.log') -PathType Leaf) -and
              ($null -ne $setupRec) -and ($setupRec.ok -eq $true)
    $journalsOk = ($journalFiles.Count -ge 1) -and (Test-Path -LiteralPath (Join-Path $Dir $fpJournalRel) -PathType Leaf)
    $sumsOk = Test-Sha256Sums $Dir $sumsPath $requiredSumFiles

    # 1. evidence
    $evOk = ($null -ne $summary) -and ($summary.result -eq 'passed') -and
            ($summary.vm -eq 'Inbound-Win11-Test') -and ($summary.snapshot -eq 'purge-022-base') -and
            $logsOk -and $journalsOk -and $sumsOk
    Add-Row 'evidence' $evOk $(if ($evOk) { 'summary.json passed, logs/setup/journals present, SHA256SUMS.txt verified' } else { 'missing/failed summary.json, logs, setup.json, *-journal.jsonl, or SHA256SUMS.txt' })

    # 2. forced_program
    $fpRev = Read-J (Join-Path $guestDir 'forced-program-review.json')
    $fpHist = Read-J (Join-Path $guestDir 'forced-program-history.json')
    $fpRes = Read-J (Join-Path $guestDir 'forced-program-restore.json')
    $fpConsentOk = (Test-ConsentRecord $summary 'npp' 'plan') -and (Test-ConsentRecord $summary 'npp' 'undo')
    $fpOk = ($null -ne $fpRev) -and ($fpRev.ok -eq $true) -and
            ("$($fpRev.step2_text)" -match 'Not run,\s*skipped') -and
            ("$($fpRev.forced_subtitle)" -match $forcedSubRx) -and
            ([int]($fpRev.total_rows) -gt 0) -and
            ($fpRev.initial_tick_count -eq 0) -and ($fpRev.selected_tick_count -eq 1) -and
            (-not [string]::IsNullOrWhiteSpace("$($fpRev.selected_path)")) -and
            ($null -ne $fpHist) -and ($fpHist.ok -eq $true) -and
            ($fpHist.file_gone_after_move -eq $true) -and
            ("$($fpHist.report_state)" -eq 'Committed') -and ($fpHist.report_item_count -eq 1) -and
            ($null -ne $fpRes) -and ($fpRes.ok -eq $true) -and ($fpRes.sha256_match -eq $true) -and
            ("$($fpRes.selected_path)" -ceq "$($fpRev.selected_path)") -and
            ("$($fpRes.before_sha256)" -match $sha64Rx) -and
            ("$($fpRes.before_sha256)" -ieq "$($fpRes.after_sha256)") -and
            $fpConsentOk
    Add-Row 'forced_program' $fpOk $(if ($fpOk) { 'Step_2 skipped; Forced scan; 0 initial ticks; 1 file moved (gone after move) + broker consent + put back SHA-256 matched' } else { 'forced_program check failed or missing evidence' })

    # 3. forced_folder
    $ffRef = Read-J (Join-Path $guestDir 'forced-folder-refusals.json')
    $ffScn = Read-J (Join-Path $guestDir 'forced-folder-scan.json')
    $ffOk = ($null -ne $ffRef) -and ($ffRef.ok -eq $true) -and
            ("$($ffRef.windows_folder_error)" -eq $windowsRefusal) -and
            ("$($ffRef.installed_app_error)" -match '^This folder belongs to .*7-Zip.*, which is installed\. Use Uninstall\.$') -and
            ($null -ne $ffScn) -and ($ffScn.ok -eq $true) -and
            ("$($ffScn.forced_subtitle)" -match $forcedSubRx) -and
            ($ffScn.initial_tick_count -eq 0) -and
            ($ffScn.folder_row_count -eq 1) -and ($ffScn.folder_row_found -eq $true) -and
            ($ffScn.folder_row_unticked -eq $true)
    Add-Row 'forced_folder' $ffOk $(if ($ffOk) { 'exact Windows + 7-Zip refusals; portable folder scanned forced with 0 ticks and 1 unticked folder row' } else { 'forced_folder check failed or missing evidence' })

    # 4. external
    $exRec = Read-J (Join-Path $guestDir 'external-record.json')
    $exUn = Read-J (Join-Path $guestDir 'external-vendor-uninstall.json')
    $exOpn = Read-J (Join-Path $guestDir 'external-open.json')
    $exRev = Read-J (Join-Path $guestDir 'external-review.json')
    $exRecMatch = ($null -ne $exRec) -and ("$($exRec.record_state_text)" -match $recordStateRx) -and
                  ([int]($exRec.recorded_count) -ge 1) -and ([int]$Matches[1] -eq [int]($exRec.recorded_count))
    $exUnOk = ($null -ne $exUn) -and ($exUn.ok -eq $true) -and ($exUn.removed_from_arp -eq $true) -and
              ([int]($exUn.exit_code) -in 0, 3010)
    $exOk = ($null -ne $exRec) -and ($exRec.ok -eq $true) -and ($exRec.sevenzip_installed -eq $true) -and
            ($exRec.sevenzip_fingerprint_present -eq $true) -and $exRecMatch -and
            $exUnOk -and
            ($null -ne $exOpn) -and ($exOpn.ok -eq $true) -and
            ("$($exOpn.removed_program_name)" -match '7-Zip') -and
            ("$($exOpn.removed_button_id)" -cmatch '^RemovedCheck(?:_\d+)?$') -and
            ("$($exOpn.removed_button_name)" -eq 'Review leftovers') -and
            ($null -ne $exRev) -and ($exRev.ok -eq $true) -and ($exRev.external_bar -eq $true) -and
            ("$($exRev.external_bar_text)" -match '^Removed outside Purge\.') -and
            ($exRev.outside_truth_ticked -eq 0)
    Add-Row 'external' $exOk $(if ($exOk) { 'RecordStateText + 7-Zip fp verified; vendor uninstall ok; Removed group offered Review leftovers; Removed outside Purge; 0 outside truth ticked' } else { 'external check failed or missing evidence' })

    # 5. assist_offline
    $ao = Read-J (Join-Path $guestDir 'assist-offline-ask.json')
    $expectedOffline = 'No answer from http://127.0.0.1:11438. The rest of Purge works without it.'
    $aoBefore = @(if ($null -ne $ao -and $null -ne $ao.ticks_before) { $ao.ticks_before })
    $aoAfter = @(if ($null -ne $ao -and $null -ne $ao.ticks_after) { $ao.ticks_after })
    $aoTicksEqual = ($aoBefore.Count -gt 0) -and ($aoBefore.Count -eq $aoAfter.Count) -and
                    (($aoBefore -join ',') -ceq ($aoAfter -join ','))
    $aoOk = ($null -ne $ao) -and ($ao.ok -eq $true) -and
            ("$($ao.offline_text)" -eq $expectedOffline) -and
            ($ao.ticks_unchanged -eq $true) -and $aoTicksEqual
    Add-Row 'assist_offline' $aoOk $(if ($aoOk) { 'offline message (with scheme) shown and non-empty ticks identical before/after' } else { 'assist_offline check failed or missing evidence' })

    # 6. assist_suggest
    $asAsk = Read-J (Join-Path $guestDir 'assist-suggest-ask.json')
    $asCon = Read-J (Join-Path $guestDir 'assist-suggest-consent.json')
    $asCan = Read-J (Join-Path $guestDir 'assist-suggest-cancelled.json')
    $provFinal = Read-J (Join-Path $guestDir 'provider.json')
    $asConsentRec = Test-ConsentRecord $summary '7zip' 'plan'
    $asOk = ($null -ne $asAsk) -and ($asAsk.ok -eq $true) -and
            ("$($asAsk.request_stage)" -match $stageRx) -and
            ($asAsk.accepted_found -eq $true) -and ($asAsk.accepted_unticked -eq $true) -and
            ("$($asAsk.suggested_badge)" -ceq 'Suggested') -and ($asAsk.suggested_mark_present -eq $true) -and
            ($asAsk.refused_in_leftovers -eq $false) -and
            ("$($asAsk.refused_card_text)" -match '(?s)^Refused\b.*CurrentVersion\\Run') -and
            ($asAsk.refused_shown -eq $true) -and
            ($null -ne $provFinal) -and ($provFinal.requests -eq 1) -and
            ($null -ne $asCon) -and ($asCon.ok -eq $true) -and ($asCon.consent_shows_assistant_mark -eq $true) -and
            $asConsentRec -and
            ($null -ne $asCan) -and ($asCan.ok -eq $true) -and ($asCan.cancelled_bar_seen -eq $true) -and
            ($asCan.sessions_new_count -eq 0) -and ($asCan.probe_file_intact -eq $true) -and
            ($asCan.provider_requests -eq 1)
    Add-Row 'assist_suggest' $asOk $(if ($asOk) { 'Look accepted unticked with Suggested badge, refused card shown & not in leftovers, consent marked, cancelled cleanly, requests=1' } else { 'assist_suggest check failed or missing evidence' })

    # 7. safety
    $diskSamples = @(if ($null -ne $summary -and $null -ne $summary.disk) { $summary.disk })
    $diskOk = ($diskSamples.Count -ge 2) -and
              (@($diskSamples | Where-Object { [long]($_.C) -le 5GB -or [long]($_.E) -le 5GB }).Count -eq 0)
    $shots = @(if ($null -ne $summary -and $null -ne $summary.screenshots) { $summary.screenshots })
    $shotsOk = ($shots.Count -ge 15) -and (@($shots | Where-Object { -not (Test-ScreenshotValid $Dir $_) }).Count -eq 0)
    $vmOk = ($null -ne $summary) -and ($summary.vm_final_state -eq 'poweroff') -and
            ($summary.snapshot -eq 'purge-022-base') -and ($summary.snapshot_restored -eq $true) -and
            ("$($summary.vm_current_snapshot)" -eq 'purge-022-base')
    $safeOk = $diskOk -and $shotsOk -and $vmOk
    Add-Row 'safety' $safeOk $(if ($safeOk) { 'C/E > 5 GiB, VM powered off at purge-022-base (verified), >=15 screenshots exist and vary' } else { 'safety check failed (disk, VM state/restore, or screenshots)' })

    $allOk = (@($rows | Where-Object { -not $_.ok }).Count -eq 0)
    [ordered]@{
        schema = 'purge.rig.uim4score/1'
        evidence = $Dir
        passed = $allOk
        rows = @($rows)
    }
}

function New-SyntheticPng([string]$Path, [switch]$Blank) {
    Add-Type -AssemblyName System.Drawing
    $bmp = [Drawing.Bitmap]::new(400, 240)
    try {
        for ($y = 0; $y -lt 240; $y++) {
            for ($x = 0; $x -lt 400; $x++) {
                if ($Blank) {
                    $bmp.SetPixel($x, $y, [Drawing.Color]::FromArgb(255, 0, 0, 0))
                } else {
                    $bmp.SetPixel($x, $y, [Drawing.Color]::FromArgb(255, ($x * 3) % 256, ($y * 5) % 256, (($x + $y) * 7) % 256))
                }
            }
        }
        $bmp.Save($Path, [Drawing.Imaging.ImageFormat]::Png)
    } finally { $bmp.Dispose() }
}

function Update-SyntheticSums([string]$Root) {
    $sumsPath = Join-Path $Root 'SHA256SUMS.txt'
    $rootNorm = $Root.TrimEnd('\')
    $sums = @(Get-ChildItem -LiteralPath $rootNorm -Recurse -File | Where-Object { $_.FullName -ne $sumsPath } | Sort-Object FullName | ForEach-Object {
        '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash, $_.FullName.Substring($rootNorm.Length + 1)
    })
    [IO.File]::WriteAllLines($sumsPath, [string[]]$sums)
}

function New-SyntheticEvidence([string]$Root) {
    $dot = [char]0x00B7
    $guest = Join-Path $Root 'ui-m4'
    $uiRun = Join-Path $Root 'ui-run'
    $jdir = Join-Path $guest 'journals'
    $null = New-Item -ItemType Directory -Force -Path $guest, $uiRun, $jdir
    # Real Copy-M2Session output naming: <Tag>-journal.jsonl directly inside journals\.
    [IO.File]::WriteAllText((Join-Path $jdir 'forced-program-journal.jsonl'), "{`"rec`":`"header`"}`r`n")
    [IO.File]::WriteAllText((Join-Path $Root 'host.log'), "[2026-12-11T00:00:00] ok`r`n")
    [IO.File]::WriteAllText((Join-Path $Root 'setup.log'), "UIRUN OK setup`r`n")
    Write-J ([ordered]@{ ok = $true; version = '1.0.0'; upgrade = $true }) (Join-Path $uiRun 'setup.json')

    $shots = @()
    $shotNames = @(
        '01-forced-program-dialog', '03-forced-program-leftovers', '05-forced-program-consent',
        '06-forced-program-history', '08-forced-program-restore-consent', '09-forced-program-restored',
        '10a-forced-folder-win-submit', '10c-forced-folder-win-refusal', '10e-forced-folder-app-refusal',
        '12-forced-folder-leftovers', '13-external-record', '14-external-removed-group',
        '16-external-leftovers', '17-assist-offline', '18-assist-suggest', '20-assist-suggest-consent',
        '21-assist-suggest-cancelled'
    )
    $srcPng = Join-Path $Root "$($shotNames[0]).png"
    New-SyntheticPng $srcPng
    $pngBytes = (Get-Item -LiteralPath $srcPng).Length
    foreach ($sn in $shotNames) {
        $dst = Join-Path $Root "$sn.png"
        if ($dst -ne $srcPng) { Copy-Item -LiteralPath $srcPng -Destination $dst -Force }
        $shots += [ordered]@{ name = $sn; bytes = $pngBytes; path = "$sn.png" }
    }

    $sha = 'a' * 64
    $selPath = 'C:\Program Files\Notepad++\readme.txt'
    Write-J ([ordered]@{
        package = 'A'; mode = 'scored'; vm = 'Inbound-Win11-Test'; snapshot = 'purge-022-base'
        snapshot_restored = $true; vm_current_snapshot = 'purge-022-base'
        result = 'passed'; vm_final_state = 'poweroff'
        disk = @(
            [ordered]@{ time = '2026-12-11T00:00:00Z'; C = 25GB; E = 12GB }
            [ordered]@{ time = '2026-12-11T00:25:00Z'; C = 24GB; E = 11GB }
        )
        consent = @(
            [ordered]@{ app = 'npp'; step = 'plan'; screenshot = '05-forced-program-consent'; renderer = 'toolkit' }
            [ordered]@{ app = 'npp'; step = 'undo'; screenshot = '08-forced-program-restore-consent'; renderer = 'toolkit' }
            [ordered]@{ app = '7zip'; step = 'plan'; screenshot = '20-assist-suggest-consent'; renderer = 'toolkit' }
        )
        screenshots = $shots
    }) (Join-Path $Root 'summary.json')

    Write-J ([ordered]@{
        ok = $true; step2_text = 'Not run, skipped'; forced_subtitle = "Forced scan $dot 5 items"
        total_rows = 5; initial_tick_count = 0; selected_tick_count = 1; selected_path = $selPath
    }) (Join-Path $guest 'forced-program-review.json')
    Write-J ([ordered]@{
        ok = $true; session = 'sess-1'; selected_path = $selPath; file_gone_after_move = $true
        report_state = 'Committed'; report_item_count = 1
    }) (Join-Path $guest 'forced-program-history.json')
    Write-J ([ordered]@{
        ok = $true; selected_path = $selPath; sha256_match = $true; before_sha256 = $sha; after_sha256 = $sha
    }) (Join-Path $guest 'forced-program-restore.json')

    Write-J ([ordered]@{
        ok = $true
        windows_folder_error = 'This is a Windows folder or a folder Purge protects, so it cannot be force removed.'
        installed_app_error = 'This folder belongs to 7-Zip 24.08 (x64 edition), which is installed. Use Uninstall.'
    }) (Join-Path $guest 'forced-folder-refusals.json')
    Write-J ([ordered]@{
        ok = $true; forced_subtitle = "Forced scan $dot 1 item"; initial_tick_count = 0
        folder_row_count = 1; folder_row_found = $true; folder_row_unticked = $true
    }) (Join-Path $guest 'forced-folder-scan.json')

    Write-J ([ordered]@{
        ok = $true; sevenzip_installed = $true; sevenzip_fingerprint_present = $true
        record_state_text = "12 of 12 programs recorded $dot last on 11 Dec"; recorded_count = 12
    }) (Join-Path $guest 'external-record.json')
    Write-J ([ordered]@{
        ok = $true; uninstalled_guid = '{23170F69-40C1-2702-2408-000001000000}'; exit_code = 0; removed_from_arp = $true
    }) (Join-Path $guest 'external-vendor-uninstall.json')
    Write-J ([ordered]@{
        ok = $true; removed_program_name = '7-Zip 24.08 (x64 edition)'
        removed_button_id = 'RemovedCheck'; removed_button_name = 'Review leftovers'
    }) (Join-Path $guest 'external-open.json')
    Write-J ([ordered]@{
        ok = $true; external_bar = $true
        external_bar_text = 'Removed outside Purge. This list comes from what Purge recorded of it on 11 Dec.'
        outside_truth_ticked = 0
    }) (Join-Path $guest 'external-review.json')

    Write-J ([ordered]@{
        ok = $true; offline_text = 'No answer from http://127.0.0.1:11438. The rest of Purge works without it.'
        ticks_before = @('ItemTick_1=On', 'ItemTick_2=Off')
        ticks_after = @('ItemTick_1=On', 'ItemTick_2=Off')
        ticks_unchanged = $true
    }) (Join-Path $guest 'assist-offline-ask.json')

    Write-J ([ordered]@{
        ok = $true; request_stage = "Response available $dot 1 added unchecked $dot 1 refused"
        accepted_found = $true; accepted_unticked = $true
        suggested_badge = 'Suggested'; suggested_mark_present = $true
        refused_in_leftovers = $false
        refused_card_text = "Refused by Purge's rule reg.run`nHKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
        refused_shown = $true
    }) (Join-Path $guest 'assist-suggest-ask.json')
    Write-J ([ordered]@{ provider = 'Purge VM rig fake provider'; requests = 1 }) (Join-Path $guest 'provider.json')
    Write-J ([ordered]@{ ok = $true; consent_shows_assistant_mark = $true }) (Join-Path $guest 'assist-suggest-consent.json')
    Write-J ([ordered]@{
        ok = $true; cancelled_bar_seen = $true; sessions_new_count = 0; probe_file_intact = $true; provider_requests = 1
    }) (Join-Path $guest 'assist-suggest-cancelled.json')

    Update-SyntheticSums $Root
}

function Invoke-SelfTest {
    $dot = [char]0x00B7
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("ui-m4-score-test-" + [guid]::NewGuid().ToString('N'))
    function Assert-Case([string]$Label, [bool]$Cond) {
        if ($Cond) { Write-Host "ok   $Label"; $script:stPass++ }
        else { Write-Host "FAIL $Label"; $script:stFail++ }
    }
    $script:stPass = 0; $script:stFail = 0
    try {
        # Passing synthetic case with real Copy-M2Session journal naming and U+00B7 middle dots.
        $good = Join-Path $tmp 'good'
        New-SyntheticEvidence $good
        $res = Invoke-Score $good
        Assert-Case 'synthetic passing case passes all 7 rows (with last on date)' ($res.passed -eq $true -and $res.rows.Count -eq 7)

        # Passing synthetic case with RecordStateText without optional "last on" suffix (records.rs:54-58).
        $goodNoDate = Join-Path $tmp 'good-nodate'
        New-SyntheticEvidence $goodNoDate
        $exP = Join-Path $goodNoDate 'ui-m4\external-record.json'
        $exJ = Read-J $exP
        $exJ.record_state_text = '12 of 12 programs recorded'
        Write-J $exJ $exP
        Update-SyntheticSums $goodNoDate
        $resNoDate = Invoke-Score $goodNoDate
        Assert-Case 'synthetic passing case passes all 7 rows (without last on suffix)' ($resNoDate.passed -eq $true -and $resNoDate.rows.Count -eq 7)

        $cases = @(
            # evidence
            @{ row = 'evidence'; rehash = $false; name = 'tampered SHA256SUMS.txt fails evidence'; act = { param($d) [IO.File]::WriteAllText((Join-Path $d 'SHA256SUMS.txt'), ('0' * 64) + "  summary.json`r`n") } }
            @{ row = 'evidence'; rehash = $false; name = 'SHA256SUMS omitting summary.json fails evidence'; act = { param($d) $p = Join-Path $d 'SHA256SUMS.txt'; $keep = @(Get-Content -LiteralPath $p | Where-Object { $_ -notmatch '  summary\.json$' }); [IO.File]::WriteAllLines($p, [string[]]$keep) } }
            @{ row = 'evidence'; rehash = $true; name = 'missing forced-program-journal.jsonl fails evidence'; act = { param($d) Remove-Item -LiteralPath (Join-Path $d 'ui-m4\journals\forced-program-journal.jsonl') -Force } }
            @{ row = 'evidence'; rehash = $true; name = 'missing setup.log fails evidence'; act = { param($d) Remove-Item -LiteralPath (Join-Path $d 'setup.log') -Force } }

            # forced_program
            @{ row = 'forced_program'; rehash = $true; name = 'file not gone after move fails forced_program'; act = { param($d) $p = Join-Path $d 'ui-m4\forced-program-history.json'; $j = Read-J $p; $j.file_gone_after_move = $false; Write-J $j $p } }
            @{ row = 'forced_program'; rehash = $true; name = 'more than 1 moved tick fails forced_program'; act = { param($d) $p = Join-Path $d 'ui-m4\forced-program-review.json'; $j = Read-J $p; $j.selected_tick_count = 2; Write-J $j $p } }
            @{ row = 'forced_program'; rehash = $true; name = 'missing undo consent fails forced_program'; act = { param($d) $p = Join-Path $d 'summary.json'; $j = Read-J $p; $j.consent = @($j.consent | Where-Object { -not ($_.app -eq 'npp' -and $_.step -eq 'undo') }); Write-J $j $p } }
            @{ row = 'forced_program'; rehash = $true; name = 'non-hex before_sha256 fails forced_program'; act = { param($d) $p = Join-Path $d 'ui-m4\forced-program-restore.json'; $j = Read-J $p; $j.before_sha256 = 'AAAA'; $j.after_sha256 = 'AAAA'; Write-J $j $p } }

            # forced_folder
            @{ row = 'forced_folder'; rehash = $true; name = 'sample-only Windows refusal fails forced_folder'; act = { param($d) $p = Join-Path $d 'ui-m4\forced-folder-refusals.json'; $j = Read-J $p; $j.windows_folder_error = 'This is a Windows folder.'; Write-J $j $p } }
            @{ row = 'forced_folder'; rehash = $true; name = 'duplicate folder rows fail forced_folder'; act = { param($d) $p = Join-Path $d 'ui-m4\forced-folder-scan.json'; $j = Read-J $p; $j.folder_row_count = 2; Write-J $j $p } }

            # external
            @{ row = 'external'; rehash = $true; name = '0 of 12 programs recorded (with date) fails external'; act = { param($d) $p = Join-Path $d 'ui-m4\external-record.json'; $j = Read-J $p; $j.record_state_text = "0 of 12 programs recorded $dot last on 11 Dec"; Write-J $j $p } }
            @{ row = 'external'; rehash = $true; name = '0 of 12 programs recorded (without date) fails external'; act = { param($d) $p = Join-Path $d 'ui-m4\external-record.json'; $j = Read-J $p; $j.record_state_text = '0 of 12 programs recorded'; Write-J $j $p } }
            @{ row = 'external'; rehash = $true; name = 'missing 7-Zip fingerprint fails external'; act = { param($d) $p = Join-Path $d 'ui-m4\external-record.json'; $j = Read-J $p; $j.sevenzip_fingerprint_present = $false; Write-J $j $p } }
            @{ row = 'external'; rehash = $true; name = 'failed vendor uninstall fails external'; act = { param($d) $p = Join-Path $d 'ui-m4\external-vendor-uninstall.json'; $j = Read-J $p; $j.removed_from_arp = $false; Write-J $j $p } }
            @{ row = 'external'; rehash = $true; name = 'wrong Removed button label fails external'; act = { param($d) $p = Join-Path $d 'ui-m4\external-open.json'; $j = Read-J $p; $j.removed_button_name = 'Check for leftovers'; Write-J $j $p } }
            @{ row = 'external'; rehash = $true; name = 'unrelated removed program fails external'; act = { param($d) $p = Join-Path $d 'ui-m4\external-open.json'; $j = Read-J $p; $j.removed_program_name = 'OtherApp'; Write-J $j $p } }

            # assist_offline
            @{ row = 'assist_offline'; rehash = $true; name = 'scheme-less offline text fails assist_offline'; act = { param($d) $p = Join-Path $d 'ui-m4\assist-offline-ask.json'; $j = Read-J $p; $j.offline_text = 'No answer from 127.0.0.1:11438. The rest of Purge works without it.'; Write-J $j $p } }
            @{ row = 'assist_offline'; rehash = $true; name = 'empty ticks arrays fail assist_offline'; act = { param($d) $p = Join-Path $d 'ui-m4\assist-offline-ask.json'; $j = Read-J $p; $j.ticks_before = @(); $j.ticks_after = @(); Write-J $j $p } }
            @{ row = 'assist_offline'; rehash = $true; name = 'mismatched ticks arrays fail assist_offline even if boolean true'; act = { param($d) $p = Join-Path $d 'ui-m4\assist-offline-ask.json'; $j = Read-J $p; $j.ticks_after = @('ItemTick_1=Off', 'ItemTick_2=Off'); Write-J $j $p } }

            # assist_suggest
            @{ row = 'assist_suggest'; rehash = $true; name = 'refused place listed in leftovers fails assist_suggest'; act = { param($d) $p = Join-Path $d 'ui-m4\assist-suggest-ask.json'; $j = Read-J $p; $j.refused_in_leftovers = $true; Write-J $j $p } }
            @{ row = 'assist_suggest'; rehash = $true; name = 'wrong badge label fails assist_suggest'; act = { param($d) $p = Join-Path $d 'ui-m4\assist-suggest-ask.json'; $j = Read-J $p; $j.suggested_badge = 'AI'; Write-J $j $p } }
            @{ row = 'assist_suggest'; rehash = $true; name = 'wrong final provider request count fails assist_suggest'; act = { param($d) $p = Join-Path $d 'ui-m4\provider.json'; $j = Read-J $p; $j.requests = 2; Write-J $j $p } }
            @{ row = 'assist_suggest'; rehash = $true; name = 'non-zero sessions after cancel fails assist_suggest'; act = { param($d) $p = Join-Path $d 'ui-m4\assist-suggest-cancelled.json'; $j = Read-J $p; $j.sessions_new_count = 1; Write-J $j $p } }

            # safety
            @{ row = 'safety'; rehash = $true; name = 'snapshot not restored fails safety'; act = { param($d) $p = Join-Path $d 'summary.json'; $j = Read-J $p; $j.snapshot_restored = $false; Write-J $j $p } }
            @{ row = 'safety'; rehash = $true; name = 'wrong vm_current_snapshot fails safety'; act = { param($d) $p = Join-Path $d 'summary.json'; $j = Read-J $p; $j.vm_current_snapshot = 'rig-base'; Write-J $j $p } }
            @{ row = 'safety'; rehash = $true; name = 'disk below 5 GiB fails safety'; act = { param($d) $p = Join-Path $d 'summary.json'; $j = Read-J $p; $j.disk[1].E = 4GB; Write-J $j $p } }
            @{ row = 'safety'; rehash = $true; name = 'single-colour blank screenshot fails safety'; act = { param($d) New-SyntheticPng (Join-Path $d '01-forced-program-dialog.png') -Blank } }
            @{ row = 'safety'; rehash = $true; name = 'too few screenshots fails safety'; act = { param($d) $p = Join-Path $d 'summary.json'; $j = Read-J $p; $j.screenshots = @($j.screenshots[0]); Write-J $j $p } }
        )

        $idx = 0
        foreach ($c in $cases) {
            $idx++
            $dir = Join-Path $tmp ("bad-$idx-" + $c.row)
            New-SyntheticEvidence $dir
            & $c.act $dir
            if ($c.rehash) { Update-SyntheticSums $dir }
            $r = Invoke-Score $dir
            $targetRow = $r.rows | Where-Object { $_.row -eq $c.row } | Select-Object -First 1
            $otherFailed = @($r.rows | Where-Object { $_.row -ne $c.row -and -not $_.ok }).Count
            Assert-Case $c.name ((-not $r.passed) -and ($null -ne $targetRow) -and (-not $targetRow.ok) -and ($otherFailed -eq 0))
        }
    } finally {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
    }
    Write-Host "$($script:stPass) passed, $($script:stFail) failed"
    if ($script:stFail -eq 0) { 0 } else { 1 }
}

if ($SelfTest) { exit (Invoke-SelfTest) }
if (-not $Evidence) { Write-Host 'usage: ui-m4-score.ps1 -Evidence <dir>  |  --self-test'; exit 2 }

$result = Invoke-Score $Evidence
foreach ($r in $result.rows) {
    $tag = if ($r.ok) { 'PASS' } else { 'FAIL' }
    Write-Host ("{0} {1,-16} {2}" -f $tag, $r.row, $r.detail)
}
Write-J $result (Join-Path $Evidence 'score-ui-m4.json')
if ($result.passed) { exit 0 } else { exit 1 }
