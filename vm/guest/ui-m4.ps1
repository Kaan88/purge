<#
  Guest phases for Package A (M4/M6 UI run, second half).
  Reuses UIA helpers from C:\cr\guest\m3-e2e-ui.ps1 and C:\cr\guest\riglib.ps1.
  Writes per-phase JSON records to C:\cr\out\ui-m4\.
#>
param(
    [Parameter(Mandatory)][ValidateSet(
        'prepare-portable', 'forced-program-open', 'forced-program-review',
        'forced-program-history', 'forced-program-restore',
        'forced-folder-refusals', 'forced-folder-scan',
        'external-record', 'external-vendor-uninstall', 'external-open', 'external-review',
        'assist-offline-setup', 'assist-offline-ask',
        'assist-suggest-setup', 'assist-suggest-ask', 'assist-suggest-tick', 'assist-suggest-consent',
        'close'
    )][string]$Phase,
    [string]$App = 'npp',
    [string]$PortableDir = 'C:\Tools\PurgeRigPortable',
    [string]$InstalledAppDir = 'C:\Program Files\7-Zip'
)
$ErrorActionPreference = 'Stop'
. C:\cr\guest\riglib.ps1
. C:\cr\guest\m3-e2e-ui.ps1
Initialize-E2eUia

$out = 'C:\cr\out\ui-m4'
$null = New-Item -ItemType Directory -Force -Path $out
$record = [ordered]@{ phase = $Phase; app = $App; time = (NowIso); ok = $false }

function Read-M4Json([string]$File) { Get-Content -LiteralPath $File -Raw -Encoding UTF8 | ConvertFrom-Json }

function Invoke-M4Control([string]$Id, [int]$TimeoutSec = 25) {
    $w = Wait-E2eElement { Find-E2eById $win $Id } $TimeoutSec -Enabled
    if (-not $w -or -not (Invoke-E2eElement $w.el)) { throw "Could not invoke $Id" }
    $w.el
}

function Invoke-M4DismissDialogs {
    # Handle "This needs administrator permission" Continue dialog or takeover ("End it") if shown.
    for ($i = 0; $i -lt 4; $i++) {
        $takeover = Find-E2eById $win 'TakeoverEndButton'
        if ($takeover -and $takeover.Current.IsEnabled) {
            $null = Invoke-E2eElement $takeover
            Start-Sleep -Milliseconds 400
            continue
        }
        $cont = Find-E2eDialogButton $win 'Continue'
        if ($cont -and $cont.Current.IsEnabled) {
            $null = Invoke-E2eElement $cont
            Start-Sleep -Milliseconds 400
            continue
        }
        break
    }
}

function Set-M4TextField([string]$Id, [string]$Text) {
    $el = (Wait-E2eElement { Find-E2eById $win $Id } 20 -Enabled).el
    if (-not $el) { throw "Text field not found: $Id" }
    $vp = $null
    if ($el.TryGetCurrentPattern([Windows.Automation.ValuePattern]::Pattern, [ref]$vp)) {
        $vp.SetValue($Text)
    } else {
        $el.SetFocus()
        Add-Type -AssemblyName System.Windows.Forms
        [Windows.Forms.SendKeys]::SendWait('^a')
        Start-Sleep -Milliseconds 150
        [Windows.Forms.SendKeys]::SendWait($Text)
    }
    Start-Sleep -Milliseconds 400
}

function Invoke-M4MenuItem([string]$MenuButtonId, [string]$NamePattern) {
    $null = Invoke-M4Control $MenuButtonId
    Start-Sleep -Milliseconds 400
    $item = (Wait-E2eElement {
        $win.FindAll([Windows.Automation.TreeScope]::Descendants, [Windows.Automation.Condition]::TrueCondition) |
            Where-Object { $_.Current.Name -match $NamePattern -and $_.Current.IsEnabled } |
            Select-Object -First 1
    } 15).el
    if (-not $item -or -not (Invoke-E2eElement $item)) { throw "Could not pick menu item matching '$NamePattern' from $MenuButtonId" }
}

function Read-M4Ticks {
    foreach ($e in $win.FindAll([Windows.Automation.TreeScope]::Descendants, [Windows.Automation.Condition]::TrueCondition)) {
        $info = $e.Current
        if ($info.AutomationId -notmatch '^ItemTick_(\d+)$') { continue }
        $n = $Matches[1]
        [pscustomobject]@{
            id = $info.AutomationId
            n = $n
            name = $info.Name
            enabled = $info.IsEnabled
            state = (Get-E2eToggle $e)
            reason = (Get-E2eName (Find-E2eById $win "ItemTickReason_$n"))
        }
    }
}

function Show-M4LeftoverRow($Row) {
    # Row activation opens the detail pane and toggles a movable item's checkbox; restore prior state.
    $null = Invoke-M4Control "Item_$($Row.n)"
    Start-Sleep -Milliseconds 350
    $tick = Find-E2eById $win $Row.id
    if ($Row.enabled -and (Get-E2eToggle $tick) -ne $Row.state) {
        $null = Invoke-M4Control $Row.id
        Start-Sleep -Milliseconds 350
    }
    if ((Get-E2eToggle (Find-E2eById $win $Row.id)) -ne $Row.state) {
        throw "Detail inspection changed the tick on $($Row.id)"
    }
}

function Get-M4PurgeWindow {
    $proc = Get-Process -Name 'Purge' -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $proc) { throw 'Purge.exe is not running' }
    $w = Get-E2eWindow $proc.Id 20
    if (-not $w) { throw 'Purge window not found' }
    $w
}

function Ensure-M4PurgeWindow([switch]$Restart) {
    if ($Restart) {
        Get-Process -Name 'Purge' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 600
    }
    $proc = Get-Process -Name 'Purge' -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $proc) {
        $launch = LaunchMedium -Exe 'C:\Program Files\Purge\Purge.exe' -Arguments '' -TaskName 'PurgeRigM4Ui'
        $w = Get-E2eWindow ([int]$launch.pid) 25
        if (-not $w) { throw 'Purge window did not appear' }
        return $w
    }
    Get-E2eWindow $proc.Id 20
}

try {
    switch ($Phase) {
        'prepare-portable' {
            $null = New-Item -ItemType Directory -Force -Path $PortableDir
            $sampleFile = Join-Path $PortableDir 'portable-tool.txt'
            [IO.File]::WriteAllText($sampleFile, "Purge M4 portable folder fixture`r`n", (New-Object Text.UTF8Encoding($false)))
            $record.portable_dir = $PortableDir
            $record.sample_file = $sampleFile
            $record.sample_sha256 = (Get-FileHash -LiteralPath $sampleFile -Algorithm SHA256).Hash
        }
        'forced-program-open' {
            $win = Ensure-M4PurgeWindow
            $null = Invoke-M4Control 'NavPrograms'
            $row = Select-E2eProgramRow $win 'Notepad++' 'Notepad\+\+' 60
            if (-not $row) { throw 'Could not select Notepad++ in Programs list' }
            Start-Sleep -Milliseconds 500
            Invoke-M4MenuItem 'DMoreButton' 'Force remove'
            $null = Invoke-M4Control 'ForceUnderstandBox'
            # DialogPrimaryButton waits for ARM_DELAY after ForceUnderstandBox is ticked.
            $null = Invoke-M4Control 'DialogPrimaryButton' 30
            Start-Sleep -Milliseconds 400
            Invoke-M4DismissDialogs
            # Capture Step_2 text while the stepper is visible (if already painted).
            $s2 = Find-E2eById $win 'Step_2'
            if ($s2) { $record.step2_text = Get-E2eName $s2 }
            $record.program = 'Notepad++'
        }
        'forced-program-review' {
            $win = Get-M4PurgeWindow
            $step2Text = ''
            $seen = Watch-E2eWindow $win {
                $s2 = Find-E2eById $win 'Step_2'
                if ($s2) {
                    $t = Get-E2eName $s2
                    if ($t) { $script:capturedStep2 = $t }
                }
                $texts = @(Get-E2eTexts $win)
                if ($texts | Where-Object { $_ -match '^Forced scan\b' }) { return 'forced' }
                $null
            } 240
            if ($seen.state -ne 'forced') { throw 'Leftovers page did not show Forced scan' }
            $texts = @(Get-E2eTexts $win)
            $subtitle = ($texts | Where-Object { $_ -match '^Forced scan\s*·\s*\d+\s+items?$' } | Select-Object -First 1)
            if (-not $subtitle) { $subtitle = ($texts | Where-Object { $_ -match '^Forced scan\b' } | Select-Object -First 1) }
            $openRecPath = Join-Path $out 'forced-program-open.json'
            if ($script:capturedStep2) { $step2Text = $script:capturedStep2 }
            elseif (Test-Path -LiteralPath $openRecPath) {
                $or = Read-M4Json $openRecPath
                if ($or.step2_text) { $step2Text = "$($or.step2_text)" }
            }
            $ticks = @(Read-M4Ticks)
            $ticked = @($ticks | Where-Object state -eq 'On')
            $record.forced_subtitle = "$subtitle"
            $record.forced_banner = ($subtitle -match '^Forced scan\s*·\s*\d+\s+items?$')
            $record.step2_text = $step2Text
            $record.step2_skipped = ($step2Text -match 'Not run,\s*skipped')
            $record.initial_tick_count = $ticked.Count
            $record.total_rows = $ticks.Count
            if (-not $record.forced_banner -or $ticked.Count -ne 0) {
                throw "Expected 'Forced scan · N items' with 0 ticks, got subtitle='$subtitle' ticked=$($ticked.Count)"
            }
            # Hand-tick exactly one file belonging to Notepad++; untick every inspected row first.
            $choice = $null
            foreach ($r in @($ticks | Where-Object { $_.enabled })) {
                Show-M4LeftoverRow $r
                $p = Get-E2eName (Find-E2eById $win 'DPath')
                if ($p -and (Test-Path -LiteralPath $p -PathType Leaf)) {
                    $choice = $r
                    $record.selected_path = $p
                    $record.selected_sha256 = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash
                    break
                }
            }
            if (-not $choice) { throw 'No movable file row found in forced scan of Notepad++' }
            foreach ($t in @(Read-M4Ticks)) {
                if (($t.state -eq 'On') -ne ($t.id -eq $choice.id)) {
                    $null = Invoke-M4Control $t.id
                    Start-Sleep -Milliseconds 250
                }
            }
            $finalTicks = @(Read-M4Ticks | Where-Object state -eq 'On')
            $footer = Get-E2eName (Find-E2eById $win 'FooterCount')
            if ($finalTicks.Count -ne 1 -or $finalTicks[0].id -ne $choice.id -or $footer -notmatch '^1 of \d+ selected\b') {
                throw "Expected exactly 1 selected item before Move, got count=$($finalTicks.Count) footer='$footer'"
            }
            $record.selected_id = $choice.id
            $record.selected_tick_count = $finalTicks.Count
            $record.footer = $footer
            $record.sessions_before = @(Get-M2Sessions)
            Write-JsonFile $record (Join-Path $out 'forced-program-selected.json')
            $null = Invoke-M4Control 'MoveButton'
            Start-Sleep -Milliseconds 400
            Invoke-M4DismissDialogs
        }
        'forced-program-history' {
            $win = Get-M4PurgeWindow
            $sel = Read-M4Json (Join-Path $out 'forced-program-selected.json')
            $openHist = (Wait-E2eElement { Find-E2eById $win 'OpenHistory' } 120 -Enabled).el
            if (-not $openHist) { throw 'Result page did not show OpenHistory' }
            $newSessions = @(Get-M2Sessions | Where-Object { $_ -notin @($sel.sessions_before) })
            if ($newSessions.Count -ne 1) { throw "Expected 1 new session after forced move, found $($newSessions.Count)" }
            $record.session = $newSessions[0]
            $journalDir = Join-Path $out 'journals'
            $null = New-Item -ItemType Directory -Force -Path $journalDir
            $null = Copy-M2Session $record.session $journalDir 'forced-program'
            if (-not (Invoke-E2eElement $openHist)) { throw 'Could not click OpenHistory' }
            Start-Sleep -Milliseconds 600
            $putBack = (Wait-E2eElement {
                $win.FindAll([Windows.Automation.TreeScope]::Descendants, [Windows.Automation.Condition]::TrueCondition) |
                    Where-Object { $_.Current.Name -match '^Put back\b' -and $_.Current.IsEnabled } |
                    Select-Object -First 1
            } 30).el
            if (-not $putBack -or -not (Invoke-E2eElement $putBack)) { throw 'Could not click Put back in History' }
            Start-Sleep -Milliseconds 400
            Invoke-M4DismissDialogs
        }
        'forced-program-restore' {
            $win = Get-M4PurgeWindow
            $sel = Read-M4Json (Join-Path $out 'forced-program-selected.json')
            $deadline = (Get-Date).AddSeconds(90)
            while ((Get-Date) -lt $deadline -and -not (Test-Path -LiteralPath $sel.selected_path -PathType Leaf)) {
                Start-Sleep -Milliseconds 500
            }
            if (-not (Test-Path -LiteralPath $sel.selected_path -PathType Leaf)) {
                throw "Restored file not found at $($sel.selected_path)"
            }
            $restoredSha = (Get-FileHash -LiteralPath $sel.selected_path -Algorithm SHA256).Hash
            $record.selected_path = $sel.selected_path
            $record.before_sha256 = $sel.selected_sha256
            $record.after_sha256 = $restoredSha
            $record.sha256_match = ($restoredSha -eq $sel.selected_sha256)
            if (-not $record.sha256_match) { throw 'Restored file SHA-256 mismatch' }
        }
        'forced-folder-refusals' {
            $win = Ensure-M4PurgeWindow
            $null = Invoke-M4Control 'NavPrograms'
            Invoke-M4MenuItem 'Commands' 'Force remove a folder'

            # Refusal 1: Windows folder (submit through broker if error is not shown immediately).
            Set-M4TextField 'ForcePathField' 'C:\Windows'
            $winErr = Get-E2eName (Find-E2eById $win 'ForcePathError')
            if ([string]::IsNullOrWhiteSpace($winErr)) {
                $box = Find-E2eById $win 'ForceUnderstandBox'
                if ($box -and (Get-E2eToggle $box) -ne 'On') { $null = Invoke-M4Control 'ForceUnderstandBox' }
                $null = Invoke-M4Control 'DialogPrimaryButton' 30
                Start-Sleep -Milliseconds 600
                $winErr = Get-E2eName (Find-E2eById $win 'ForcePathError')
            }
            $record.windows_folder_error = "$winErr"
            if ($record.windows_folder_error -ne 'This is a Windows folder.') {
                throw "Unexpected Windows folder refusal: '$($record.windows_folder_error)'"
            }

            # Refusal 2: Installed app's folder (7-Zip).
            Set-M4TextField 'ForcePathField' $InstalledAppDir
            $appErr = Get-E2eName (Find-E2eById $win 'ForcePathError')
            if ([string]::IsNullOrWhiteSpace($appErr)) {
                $box = Find-E2eById $win 'ForceUnderstandBox'
                if ($box -and (Get-E2eToggle $box) -ne 'On') { $null = Invoke-M4Control 'ForceUnderstandBox' }
                $null = Invoke-M4Control 'DialogPrimaryButton' 30
                Start-Sleep -Milliseconds 600
                $appErr = Get-E2eName (Find-E2eById $win 'ForcePathError')
            }
            $record.installed_app_error = "$appErr"
            if ($record.installed_app_error -notmatch '^This folder belongs to .+, which is installed\. Use Uninstall\.$') {
                throw "Unexpected installed app folder refusal: '$($record.installed_app_error)'"
            }

            # Portable folder: error clears, submit to start forced scan.
            Set-M4TextField 'ForcePathField' $PortableDir
            Start-Sleep -Milliseconds 500
            $portErr = Get-E2eName (Find-E2eById $win 'ForcePathError')
            if (-not [string]::IsNullOrWhiteSpace($portErr)) { throw "Unexpected ForcePathError for $PortableDir`: $portErr" }
            $box = Find-E2eById $win 'ForceUnderstandBox'
            if ($box -and (Get-E2eToggle $box) -ne 'On') { $null = Invoke-M4Control 'ForceUnderstandBox' }
            $null = Invoke-M4Control 'DialogPrimaryButton' 30
            Start-Sleep -Milliseconds 400
            Invoke-M4DismissDialogs
            $record.portable_dir = $PortableDir
        }
        'forced-folder-scan' {
            $win = Get-M4PurgeWindow
            $seen = Watch-E2eWindow $win {
                if ((Get-E2eTexts $win) | Where-Object { $_ -match '^Forced scan\b' }) { return 'forced' }
                $null
            } 240
            if ($seen.state -ne 'forced') { throw 'Portable folder scan did not show Forced scan' }
            $texts = @(Get-E2eTexts $win)
            $subtitle = ($texts | Where-Object { $_ -match '^Forced scan\s*·\s*\d+\s+items?$' } | Select-Object -First 1)
            $ticks = @(Read-M4Ticks)
            $ticked = @($ticks | Where-Object state -eq 'On')
            $folderRow = $ticks | Where-Object { $_.name -match [regex]::Escape($PortableDir) -or $_.name -match 'PurgeRigPortable' } | Select-Object -First 1
            $record.forced_subtitle = "$subtitle"
            $record.forced_banner = ($subtitle -match '^Forced scan\s*·\s*\d+\s+items?$')
            $record.initial_tick_count = $ticked.Count
            $record.folder_row_found = ($null -ne $folderRow)
            $record.folder_row_unticked = ($null -ne $folderRow -and $folderRow.state -eq 'Off')
            if (-not $record.forced_banner -or $ticked.Count -ne 0 -or -not $record.folder_row_unticked) {
                throw "Expected 'Forced scan · N items' with 0 ticks and unticked portable folder row; subtitle='$subtitle' ticked=$($ticked.Count)"
            }
        }
        'external-record' {
            $win = Ensure-M4PurgeWindow
            $record.sevenzip_installed = [bool](UninstallEntries | Where-Object { $_.name -match '7-Zip' })
            if (-not $record.sevenzip_installed) { throw '7-Zip must be installed before Record now' }
            $null = Invoke-M4Control 'NavSettings'
            $null = Invoke-M4Control 'RecordNowButton'
            Start-Sleep -Milliseconds 400
            Invoke-M4DismissDialogs
            $done = Watch-E2eWindow $win {
                Invoke-M4DismissDialogs
                if (Find-E2eById $win 'RecordNowButton') {
                    $st = Get-E2eName (Find-E2eById $win 'RecordStateText')
                    if ($st -and $st -match '\b([1-9]\d*)\s+program') { return 'recorded' }
                }
                $null
            } 180
            if ($done.state -ne 'recorded') { throw 'Record now did not complete' }
            $stText = Get-E2eName (Find-E2eById $win 'RecordStateText')
            $record.record_state_text = "$stText"
            $record.recorded_count = if ($stText -match '\b(\d+)\s+program') { [int]$Matches[1] } else { 0 }
        }
        'external-vendor-uninstall' {
            $entries = @(UninstallEntries | Where-Object { $_.name -match '7-Zip' })
            if (-not $entries.Count) { throw '7-Zip is not installed for external uninstall' }
            $guid = ($entries[0].key -split '\\')[-1]
            $p = Start-Process msiexec.exe -ArgumentList "/x $guid /qn /norestart" -Wait -PassThru
            if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) { throw "msiexec /x $guid exited $($p.ExitCode)" }
            $record.uninstalled_guid = $guid
            $record.exit_code = $p.ExitCode
        }
        'external-open' {
            # Restart Purge so startup inventory.changes computes the Removed group.
            $win = Ensure-M4PurgeWindow -Restart
            $null = Invoke-M4Control 'NavPrograms'
            $btn = (Wait-E2eElement { Find-E2eById $win 'RemovedCheck_0' } 45 -Enabled).el
            if (-not $btn) { throw 'RemovedCheck_0 ("Review leftovers") not found in Removed group' }
            $record.removed_button_name = Get-E2eName $btn
            if ($record.removed_button_name -ne 'Review leftovers') {
                throw "Expected RemovedCheck_0 label 'Review leftovers', got '$($record.removed_button_name)'"
            }
            if (-not (Invoke-E2eElement $btn)) { throw 'Could not invoke RemovedCheck_0' }
            Start-Sleep -Milliseconds 400
            Invoke-M4DismissDialogs
        }
        'external-review' {
            $win = Get-M4PurgeWindow
            $seen = Watch-E2eWindow $win {
                if ((Get-E2eTexts $win) -contains 'Removed outside Purge.') { return 'external' }
                $null
            } 240
            if ($seen.state -ne 'external') { throw 'External scan bar did not read "Removed outside Purge."' }
            $ticks = @(Read-M4Ticks)
            $ticked = @($ticks | Where-Object state -eq 'On')
            $outside = @($ticked | Where-Object { $_.name -notmatch '7-?Zip|7z' })
            $record.external_bar = $true
            $record.ticked_count = $ticked.Count
            $record.outside_truth_ticked = $outside.Count
            if ($outside.Count -gt 0) { throw "Ticked item outside 7-Zip truth: $($outside[0].name)" }
        }
        'assist-offline-setup' {
            $settings = Join-Path $env:LOCALAPPDATA 'Purge\assistant-settings.json'
            $null = New-Item -ItemType Directory -Force (Split-Path -Parent $settings)
            $endpoint = 'http://127.0.0.1:11438'
            $config = @{
                mode = 'Local'; active = 1; next_id = 2; consents = @($endpoint)
                endpoints = @(@{
                    id = 1; name = 'Purge VM rig fake provider'; kind = 'Ollama'; preset = $null
                    address = $endpoint; model = 'purge-rig-fake'; has_key = $false
                })
            }
            Write-JsonFile $config $settings
            $record.endpoint = $endpoint
        }
        'assist-offline-ask' {
            $win = Get-M4PurgeWindow
            $before = @(Read-M4Ticks | ForEach-Object { "$($_.id)=$($_.state)" })
            $record.ticks_before = $before
            $null = Invoke-M4Control 'AssistantToggle'
            Set-M4TextField 'AssistPromptField' 'Check leftovers offline'
            $null = Invoke-M4Control 'AssistSendButton'
            $send = (Wait-E2eElement {
                $b = Find-E2eById $win 'DialogPrimaryButton'
                if ((Get-E2eName $b) -in 'Send to Purge VM rig fake provider', 'Send request') { $b }
            } 15 -Enabled).el
            if (-not $send -or -not (Invoke-E2eElement $send)) { throw 'Could not confirm offline assistant request' }
            $expected = 'No answer from http://127.0.0.1:11438. The rest of Purge works without it.'
            $seen = Watch-E2eWindow $win {
                if ((Get-E2eTexts $win) -contains $expected) { return 'offline' }
                $null
            } 30
            if ($seen.state -ne 'offline') { throw "Offline message not shown: $expected" }
            $after = @(Read-M4Ticks | ForEach-Object { "$($_.id)=$($_.state)" })
            $record.offline_text = $expected
            $record.ticks_after = $after
            $record.ticks_unchanged = (($before -join ',') -ceq ($after -join ','))
            if (-not $record.ticks_unchanged) { throw 'Ticks changed during offline assistant request' }
        }
        'assist-suggest-setup' {
            # Plant a folder matching the positive case in crates/purge-scan/tests/probe/main.rs
            $probeDir = Join-Path $env:APPDATA '7-Zip\PurgeRigProbe'
            $null = New-Item -ItemType Directory -Force -Path $probeDir
            [IO.File]::WriteAllText((Join-Path $probeDir 'probe.txt'), 'probe', (New-Object Text.UTF8Encoding($false)))
            $answerPath = Join-Path $out 'scripted-answer.json'
            $scripted = [ordered]@{
                schema = 'purge.assist-out/1'
                probes = [ordered]@{
                    schema = 'purge.probes/1'
                    scan_id = '__SCAN_ID__'
                    model = 'purge-rig-fake'
                    probes = @(
                        [ordered]@{ id = 1; kind = 'dir'; base = '%APPDATA%'; rest = @('7-Zip', 'PurgeRigProbe'); reason = 'named_after_app' }
                        [ordered]@{ id = 2; kind = 'key'; base = 'HKLM\SOFTWARE'; rest = @('Microsoft', 'Windows', 'CurrentVersion', 'Run'); reason = 'registration' }
                    )
                }
                flags = @()
                answer = 'Purge VM rig scripted suggestion response.'
            }
            Write-JsonFile $scripted $answerPath
            $ready = Join-Path $out 'provider-ready'
            if (Test-Path -LiteralPath $ready) { Remove-Item -LiteralPath $ready -Force }
            $proc = Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File C:\cr\guest\ui-run-provider.ps1 -Out $out -AnswerFile $answerPath" -WindowStyle Hidden -PassThru
            for ($i = 0; $i -lt 20 -and -not (Test-Path -LiteralPath $ready) -and -not $proc.HasExited; $i++) { Start-Sleep -Milliseconds 500 }
            if (-not (Test-Path -LiteralPath $ready)) { throw 'Scripted loopback provider did not start' }
            $record.probe_dir = $probeDir
            $record.answer_file = $answerPath
        }
        'assist-suggest-ask' {
            $win = Get-M4PurgeWindow
            Set-M4TextField 'AssistPromptField' 'Suggest extra places'
            $null = Invoke-M4Control 'AssistSendButton'
            $send = (Wait-E2eElement {
                $b = Find-E2eById $win 'DialogPrimaryButton'
                if ((Get-E2eName $b) -in 'Send to Purge VM rig fake provider', 'Send request') { $b }
            } 15 -Enabled).el
            if (-not $send -or -not (Invoke-E2eElement $send)) { throw 'Could not confirm scripted assistant request' }
            $seen = Watch-E2eWindow $win {
                $texts = @(Get-E2eTexts $win)
                if ($texts -contains "Done. Every suggestion went through Purge's own rules.") { return 'done' }
                $null
            } 60
            if ($seen.state -ne 'done') { throw 'Assistant suggestion evaluation did not finish' }
            $texts = @(Get-E2eTexts $win)
            $ticks = @(Read-M4Ticks)
            $aiRow = $ticks | Where-Object { $_.name -match 'PurgeRigProbe' } | Select-Object -First 1
            $badgeEl = if ($aiRow) { Find-E2eById $win "AssistBadge_$($aiRow.n)" } else { $null }
            $badgeLabel = if ($badgeEl) { Get-E2eName $badgeEl } else { '' }
            $record.accepted_found = ($null -ne $aiRow)
            $record.accepted_unticked = ($null -ne $aiRow -and $aiRow.state -eq 'Off')
            $record.suggested_badge = $badgeLabel
            $record.suggested_mark_present = ($badgeLabel -eq 'Suggested') -or [bool]($texts -contains 'Suggested')
            $record.refused_shown = [bool]($texts | Where-Object { $_ -match 'CurrentVersion\\Run|reg\.run|refused' })
            $record.provider = Read-M4Json (Join-Path $out 'provider.json')
            if (-not $record.accepted_unticked -or -not $record.suggested_mark_present -or -not $record.refused_shown -or $record.provider.requests -ne 1) {
                throw 'Assistant suggestion verification failed'
            }
            $record.accepted_id = $aiRow.id
            Write-JsonFile $record (Join-Path $out 'assist-suggest-state.json')
        }
        'assist-suggest-tick' {
            $win = Get-M4PurgeWindow
            $st = Read-M4Json (Join-Path $out 'assist-suggest-state.json')
            foreach ($t in @(Read-M4Ticks)) {
                if (($t.state -eq 'On') -ne ($t.id -eq $st.accepted_id)) {
                    $null = Invoke-M4Control $t.id
                    Start-Sleep -Milliseconds 250
                }
            }
            $finalTicks = @(Read-M4Ticks | Where-Object state -eq 'On')
            if ($finalTicks.Count -ne 1 -or $finalTicks[0].id -ne $st.accepted_id) {
                throw "Expected exactly 1 ticked suggested row, got $($finalTicks.Count)"
            }
            $null = Invoke-M4Control 'MoveButton'
            Start-Sleep -Milliseconds 400
            Invoke-M4DismissDialogs
            $record.ticked_id = $st.accepted_id
            $record.ticked_count = $finalTicks.Count
        }
        'assist-suggest-consent' {
            $dialog = Read-M4Json 'C:\cr\out\m3-e2e\7zip\dialog-plan.json'
            $record.dialog = $dialog
            $hasMark = [bool](($dialog | ConvertTo-Json -Depth 6) -match 'suggested by the assistant')
            $record.consent_shows_assistant_mark = $hasMark
            if (-not $hasMark) { throw 'Consent dialog did not show "suggested by the assistant"' }
        }
        'close' {
            Get-Process -Name 'Purge' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
            $ready = Join-Path $out 'provider-ready'
            if (Test-Path -LiteralPath $ready) {
                $provPid = [int](Get-Content -LiteralPath $ready -Raw).Trim()
                Stop-Process -Id $provPid -Force -ErrorAction SilentlyContinue
            }
        }
    }
    $record.ok = $true
} catch {
    $record.error = $_.Exception.Message
    throw
} finally {
    Write-JsonFile $record (Join-Path $out "$Phase.json")
}
"UIM4 OK $Phase"
