<#
  Scorer for Package A (M4/M6 UI run, second half; docs/M4M6_VM_PLAN.md §5, vm/RIG.md §21).
  Windows PowerShell 5.1 or pwsh 7.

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

function Invoke-Score([string]$Dir) {
    $rows = New-Object 'System.Collections.ArrayList'
    function Add-Row([string]$Name, [bool]$Ok, [string]$Detail) {
        [void]$rows.Add([ordered]@{ row = $Name; ok = $Ok; detail = $Detail })
    }

    $summary = Read-J (Join-Path $Dir 'summary.json')
    $sumsPath = Join-Path $Dir 'SHA256SUMS.txt'
    $sumsOk = (Test-Path -LiteralPath $sumsPath -PathType Leaf) -and ((Get-Item -LiteralPath $sumsPath).Length -gt 0)
    $guestDir = Join-Path $Dir 'ui-m4'

    # 1. evidence
    $evOk = ($null -ne $summary) -and ($summary.result -eq 'passed') -and
            ($summary.vm -eq 'Inbound-Win11-Test') -and ($summary.snapshot -eq 'purge-022-base') -and $sumsOk
    Add-Row 'evidence' $evOk $(if ($evOk) { 'summary.json passed + SHA256SUMS.txt present' } else { 'missing/failed summary.json or SHA256SUMS.txt' })

    # 2. forced_program
    $fpRev = Read-J (Join-Path $guestDir 'forced-program-review.json')
    $fpRes = Read-J (Join-Path $guestDir 'forced-program-restore.json')
    $fpOk = ($null -ne $fpRev) -and ($fpRev.ok -eq $true) -and ($fpRev.step2_skipped -eq $true) -and
            ($fpRev.forced_banner -eq $true) -and ($fpRev.initial_tick_count -eq 0) -and
            ($null -ne $fpRes) -and ($fpRes.ok -eq $true) -and ($fpRes.sha256_match -eq $true) -and
            (-not [string]::IsNullOrWhiteSpace("$($fpRes.before_sha256)")) -and
            ("$($fpRes.before_sha256)" -eq "$($fpRes.after_sha256)")
    Add-Row 'forced_program' $fpOk $(if ($fpOk) { 'step 2 skipped, Forced scan, 0 ticks, move + put back SHA-256 matched' } else { 'forced_program check failed or missing evidence' })

    # 3. forced_folder
    $ffRef = Read-J (Join-Path $guestDir 'forced-folder-refusals.json')
    $ffScn = Read-J (Join-Path $guestDir 'forced-folder-scan.json')
    $ffOk = ($null -ne $ffRef) -and ($ffRef.ok -eq $true) -and
            (-not [string]::IsNullOrWhiteSpace("$($ffRef.windows_folder_error)")) -and
            (-not [string]::IsNullOrWhiteSpace("$($ffRef.installed_app_error)")) -and
            ($null -ne $ffScn) -and ($ffScn.ok -eq $true) -and ($ffScn.forced_banner -eq $true) -and
            ($ffScn.initial_tick_count -eq 0) -and ($ffScn.folder_row_found -eq $true) -and
            ($ffScn.folder_row_unticked -eq $true)
    Add-Row 'forced_folder' $ffOk $(if ($ffOk) { 'Windows + installed app refused; portable folder scanned forced with 0 ticks' } else { 'forced_folder check failed or missing evidence' })

    # 4. external
    $exRec = Read-J (Join-Path $guestDir 'external-record.json')
    $exOpn = Read-J (Join-Path $guestDir 'external-open.json')
    $exRev = Read-J (Join-Path $guestDir 'external-review.json')
    $exOk = ($null -ne $exRec) -and ($exRec.ok -eq $true) -and ("$($exRec.record_state_text)" -match '\d+') -and
            ($null -ne $exOpn) -and ($exOpn.ok -eq $true) -and ("$($exOpn.removed_button_name)" -match 'Check for leftovers') -and
            ($null -ne $exRev) -and ($exRev.ok -eq $true) -and ($exRev.external_bar -eq $true) -and
            ($exRev.outside_truth_ticked -eq 0)
    Add-Row 'external' $exOk $(if ($exOk) { 'RecordStateText counted 7-Zip; Removed group offered Check for leftovers; Removed outside Purge; 0 outside truth ticked' } else { 'external check failed or missing evidence' })

    # 5. assist_offline
    $ao = Read-J (Join-Path $guestDir 'assist-offline-ask.json')
    $expectedOffline = 'No answer from 127.0.0.1:11438. The rest of Purge works without it.'
    $aoOk = ($null -ne $ao) -and ($ao.ok -eq $true) -and
            ("$($ao.offline_text)" -eq $expectedOffline) -and ($ao.ticks_unchanged -eq $true)
    Add-Row 'assist_offline' $aoOk $(if ($aoOk) { 'offline message shown and ticks unchanged' } else { 'assist_offline check failed or missing evidence' })

    # 6. assist_suggest
    $asAsk = Read-J (Join-Path $guestDir 'assist-suggest-ask.json')
    $asCon = Read-J (Join-Path $guestDir 'assist-suggest-consent.json')
    $asOk = ($null -ne $asAsk) -and ($asAsk.ok -eq $true) -and
            ($asAsk.accepted_found -eq $true) -and ($asAsk.accepted_unticked -eq $true) -and
            ($asAsk.ai_mark_present -eq $true) -and ($asAsk.refused_shown -eq $true) -and
            ($null -ne $asAsk.provider) -and ($asAsk.provider.requests -eq 1) -and
            ($null -ne $asCon) -and ($asCon.ok -eq $true) -and ($asCon.consent_shows_assistant_mark -eq $true)
    Add-Row 'assist_suggest' $asOk $(if ($asOk) { 'accepted unticked with AI mark, refused shown, consent marked suggested by the assistant, requests=1' } else { 'assist_suggest check failed or missing evidence' })

    # 7. safety
    $diskSamples = @(if ($null -ne $summary -and $null -ne $summary.disk) { $summary.disk })
    $diskOk = ($diskSamples.Count -gt 0) -and
              (@($diskSamples | Where-Object { [long]($_.C) -le 5GB -or [long]($_.E) -le 5GB }).Count -eq 0)
    $shots = @(if ($null -ne $summary -and $null -ne $summary.screenshots) { $summary.screenshots })
    $shotsOk = ($shots.Count -gt 0) -and (@($shots | Where-Object { [long]($_.bytes) -lt 4096 }).Count -eq 0)
    $vmOk = ($null -ne $summary) -and ($summary.vm_final_state -eq 'poweroff') -and ($summary.snapshot -eq 'purge-022-base')
    $safeOk = $diskOk -and $shotsOk -and $vmOk
    Add-Row 'safety' $safeOk $(if ($safeOk) { 'C/E > 5 GiB, VM powered off at purge-022-base, screenshots valid' } else { 'safety check failed (disk, VM state, or screenshots)' })

    $allOk = (@($rows | Where-Object { -not $_.ok }).Count -eq 0)
    [ordered]@{
        schema = 'purge.rig.uim4score/1'
        evidence = $Dir
        passed = $allOk
        rows = @($rows)
    }
}

function New-SyntheticEvidence([string]$Root) {
    $guest = Join-Path $Root 'ui-m4'
    $null = New-Item -ItemType Directory -Force -Path $guest
    Write-J ([ordered]@{
        package = 'A'; mode = 'scored'; vm = 'Inbound-Win11-Test'; snapshot = 'purge-022-base'
        result = 'passed'; vm_final_state = 'poweroff'
        disk = @([ordered]@{ time = '2026-12-11T00:00:00Z'; C = 25GB; E = 12GB })
        screenshots = @([ordered]@{ name = '01-forced-program-dialog'; bytes = 16384; path = '01.png' })
    }) (Join-Path $Root 'summary.json')
    [IO.File]::WriteAllText((Join-Path $Root 'SHA256SUMS.txt'), "deadbeef  summary.json`r`n")
    Write-J ([ordered]@{ ok = $true; step2_skipped = $true; forced_banner = $true; initial_tick_count = 0 }) (Join-Path $guest 'forced-program-review.json')
    Write-J ([ordered]@{ ok = $true; sha256_match = $true; before_sha256 = 'AAAA'; after_sha256 = 'AAAA' }) (Join-Path $guest 'forced-program-restore.json')
    Write-J ([ordered]@{ ok = $true; windows_folder_error = 'Cannot force remove Windows folder'; installed_app_error = 'Folder belongs to an installed program' }) (Join-Path $guest 'forced-folder-refusals.json')
    Write-J ([ordered]@{ ok = $true; forced_banner = $true; initial_tick_count = 0; folder_row_found = $true; folder_row_unticked = $true }) (Join-Path $guest 'forced-folder-scan.json')
    Write-J ([ordered]@{ ok = $true; record_state_text = '12 programs recorded' }) (Join-Path $guest 'external-record.json')
    Write-J ([ordered]@{ ok = $true; removed_button_name = 'Check for leftovers' }) (Join-Path $guest 'external-open.json')
    Write-J ([ordered]@{ ok = $true; external_bar = $true; outside_truth_ticked = 0 }) (Join-Path $guest 'external-review.json')
    Write-J ([ordered]@{ ok = $true; offline_text = 'No answer from 127.0.0.1:11438. The rest of Purge works without it.'; ticks_unchanged = $true }) (Join-Path $guest 'assist-offline-ask.json')
    Write-J ([ordered]@{ ok = $true; accepted_found = $true; accepted_unticked = $true; ai_mark_present = $true; refused_shown = $true; provider = [ordered]@{ requests = 1 } }) (Join-Path $guest 'assist-suggest-ask.json')
    Write-J ([ordered]@{ ok = $true; consent_shows_assistant_mark = $true }) (Join-Path $guest 'assist-suggest-consent.json')
}

function Invoke-SelfTest {
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("ui-m4-score-test-" + [guid]::NewGuid().ToString('N'))
    $passed = 0; $failed = 0
    function Assert-Case([string]$Label, [bool]$Cond) {
        if ($Cond) { Write-Host "ok   $Label"; $script:stPass++ }
        else { Write-Host "FAIL $Label"; $script:stFail++ }
    }
    $script:stPass = 0; $script:stFail = 0
    try {
        # Passing synthetic case
        $good = Join-Path $tmp 'good'
        New-SyntheticEvidence $good
        $res = Invoke-Score $good
        Assert-Case 'synthetic passing case passes all rows' ($res.passed -eq $true -and $res.rows.Count -eq 7)

        # One failing case per row
        $cases = @(
            @{ row = 'evidence'; name = 'missing SHA256SUMS.txt fails evidence'; act = { param($d) Remove-Item -LiteralPath (Join-Path $d 'SHA256SUMS.txt') } }
            @{ row = 'forced_program'; name = 'non-zero ticks fails forced_program'; act = { param($d) $p = Join-Path $d 'ui-m4\forced-program-review.json'; $j = Read-J $p; $j.initial_tick_count = 1; Write-J $j $p } }
            @{ row = 'forced_folder'; name = 'empty Windows refusal fails forced_folder'; act = { param($d) $p = Join-Path $d 'ui-m4\forced-folder-refusals.json'; $j = Read-J $p; $j.windows_folder_error = ''; Write-J $j $p } }
            @{ row = 'external'; name = 'outside truth ticked fails external'; act = { param($d) $p = Join-Path $d 'ui-m4\external-review.json'; $j = Read-J $p; $j.outside_truth_ticked = 1; Write-J $j $p } }
            @{ row = 'assist_offline'; name = 'changed ticks fails assist_offline'; act = { param($d) $p = Join-Path $d 'ui-m4\assist-offline-ask.json'; $j = Read-J $p; $j.ticks_unchanged = $false; Write-J $j $p } }
            @{ row = 'assist_suggest'; name = 'wrong provider request count fails assist_suggest'; act = { param($d) $p = Join-Path $d 'ui-m4\assist-suggest-ask.json'; $j = Read-J $p; $j.provider.requests = 2; Write-J $j $p } }
            @{ row = 'safety'; name = 'disk below 5 GiB fails safety'; act = { param($d) $p = Join-Path $d 'summary.json'; $j = Read-J $p; $j.disk[0].E = 4GB; Write-J $j $p } }
        )

        foreach ($c in $cases) {
            $dir = Join-Path $tmp ("bad-" + $c.row)
            New-SyntheticEvidence $dir
            & $c.act $dir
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
