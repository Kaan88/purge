<#
  Guest phases for Package A (M4/M6 UI run, second half).
  Reuses UIA helpers from C:\cr\guest\m3-e2e-ui.ps1 and C:\cr\guest\riglib.ps1.
  Writes per-phase JSON records to C:\cr\out\ui-m4\.
#>
param(
    [Parameter(Mandatory)][ValidateSet(
        'prepare-portable', 'forced-program-open', 'forced-program-review', 'forced-program-restore',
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

function Get-M4PurgeWindow {
    $proc = Get-Process -Name 'Purge' -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $proc) { throw 'Purge.exe is not running' }
    $w = Get-E2eWindow $proc.Id 20
    if (-not $w) { throw 'Purge window not found' }
    $w
}

function Ensure-M4PurgeWindow {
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
            Set-M4TextField 'SearchBox' 'Notepad++'
            Start-Sleep -Milliseconds 600
            $row = (Wait-E2eElement {
                $win.FindAll([Windows.Automation.TreeScope]::Descendants, [Windows.Automation.Condition]::TrueCondition) |
                    Where-Object { $_.Current.AutomationId -match '^Program_\d+$' -and $_.Current.Name -match 'Notepad\+\+' } |
                    Select-Object -First 1
            } 20).el
            if (-not $row -or -not (Invoke-E2eElement $row)) { throw 'Could not select Notepad++ in Programs list' }
            Start-Sleep -Milliseconds 500
            Invoke-M4MenuItem 'DMoreButton' 'Force remove'
            $null = Invoke-M4Control 'ForceUnderstandBox'
            # DialogPrimaryButton waits for ARM_DELAY after ForceUnderstandBox is ticked.
            $null = Invoke-M4Control 'DialogPrimaryButton' 30
            $record.program = 'Notepad++'
        }
        'forced-program-review' {
            $win = Get-M4PurgeWindow
            $seen = Watch-E2eWindow $win {
                $texts = Get-E2eTexts $win
                if ($texts -contains 'Forced scan') { return 'forced' }
                $null
            } 60
            if ($seen.state -ne 'forced') { throw 'Leftovers page did not show Forced scan' }
            $texts = @(Get-E2eTexts $win)
            $ticks = @(Read-M4Ticks)
            $ticked = @($ticks | Where-Object state -eq 'On')
            $record.forced_banner = ($texts -contains 'Forced scan')
            $record.step2_skipped = [bool]($texts | Where-Object { $_ -match '(?i)skipped' })
            $record.initial_tick_count = $ticked.Count
            $record.total_rows = $ticks.Count
            if (-not $record.forced_banner -or $ticked.Count -ne 0) {
                throw "Expected Forced scan with 0 ticks, got banner=$($record.forced_banner) ticked=$($ticked.Count)"
            }
            # Hand-tick one file belonging to Notepad++ and record its SHA-256.
            $choice = $null
            foreach ($r in @($ticks | Where-Object { $_.enabled })) {
                $null = Invoke-M4Control "Item_$($r.n)"
                Start-Sleep -Milliseconds 350
                $p = Get-E2eName (Find-E2eById $win 'DPath')
                if ($p -and (Test-Path -LiteralPath $p -PathType Leaf)) {
                    $choice = $r
                    $record.selected_path = $p
                    $record.selected_sha256 = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash
                    break
                }
            }
            if (-not $choice) { throw 'No movable file row found in forced scan of Notepad++' }
            $curState = Get-E2eToggle (Find-E2eById $win $choice.id)
            if ($curState -ne 'On') { $null = Invoke-M4Control $choice.id }
            $record.selected_id = $choice.id
            Write-JsonFile $record (Join-Path $out 'forced-program-selected.json')
            $null = Invoke-M4Control 'MoveButton'
        }
        'forced-program-restore' {
            $sel = Read-M4Json (Join-Path $out 'forced-program-selected.json')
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
            Set-M4TextField 'ForcePathField' 'C:\Windows'
            Start-Sleep -Milliseconds 500
            $winErr = Get-E2eName (Find-E2eById $win 'ForcePathError')
            if ([string]::IsNullOrWhiteSpace($winErr)) { throw 'Expected ForcePathError for C:\Windows' }
            $record.windows_folder_error = $winErr

            Set-M4TextField 'ForcePathField' $InstalledAppDir
            Start-Sleep -Milliseconds 500
            $appErr = Get-E2eName (Find-E2eById $win 'ForcePathError')
            if ([string]::IsNullOrWhiteSpace($appErr)) { throw "Expected ForcePathError for $InstalledAppDir" }
            $record.installed_app_error = $appErr

            Set-M4TextField 'ForcePathField' $PortableDir
            Start-Sleep -Milliseconds 500
            $portErr = Get-E2eName (Find-E2eById $win 'ForcePathError')
            if (-not [string]::IsNullOrWhiteSpace($portErr)) { throw "Unexpected ForcePathError for $PortableDir`: $portErr" }
            $null = Invoke-M4Control 'ForceUnderstandBox'
            $null = Invoke-M4Control 'DialogPrimaryButton' 30
            $record.portable_dir = $PortableDir
        }
        'forced-folder-scan' {
            $win = Get-M4PurgeWindow
            $seen = Watch-E2eWindow $win {
                if ((Get-E2eTexts $win) -contains 'Forced scan') { return 'forced' }
                $null
            } 60
            if ($seen.state -ne 'forced') { throw 'Portable folder scan did not show Forced scan' }
            $ticks = @(Read-M4Ticks)
            $ticked = @($ticks | Where-Object state -eq 'On')
            $folderRow = $ticks | Where-Object { $_.name -match [regex]::Escape($PortableDir) -or $_.name -match 'PurgeRigPortable' } | Select-Object -First 1
            $record.forced_banner = $true
            $record.initial_tick_count = $ticked.Count
            $record.folder_row_found = ($null -ne $folderRow)
            $record.folder_row_unticked = ($null -ne $folderRow -and $folderRow.state -eq 'Off')
            if ($ticked.Count -ne 0 -or -not $record.folder_row_unticked) {
                throw "Expected 0 ticks and unticked portable folder row; ticked=$($ticked.Count) found=$($record.folder_row_found)"
            }
        }
        'external-record' {
            $win = Ensure-M4PurgeWindow
            $null = Invoke-M4Control 'NavSettings'
            $null = Invoke-M4Control 'RecordNowButton'
            $done = Watch-E2eWindow $win {
                if (Find-E2eById $win 'RecordNowButton') {
                    $st = Get-E2eName (Find-E2eById $win 'RecordStateText')
                    if ($st -and $st -match '\d+') { return 'recorded' }
                }
                $null
            } 120
            if ($done.state -ne 'recorded') { throw 'Record now did not complete' }
            $record.record_state_text = Get-E2eName (Find-E2eById $win 'RecordStateText')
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
            $win = Ensure-M4PurgeWindow
            $null = Invoke-M4Control 'NavPrograms'
            $btn = (Wait-E2eElement { Find-E2eById $win 'RemovedCheck_0' } 30 -Enabled).el
            if (-not $btn) { throw 'RemovedCheck_0 ("Check for leftovers") not found in Removed group' }
            $record.removed_button_name = Get-E2eName $btn
            if (-not (Invoke-E2eElement $btn)) { throw 'Could not invoke RemovedCheck_0' }
        }
        'external-review' {
            $win = Get-M4PurgeWindow
            $seen = Watch-E2eWindow $win {
                $texts = Get-E2eTexts $win
                if ($texts -contains 'Removed outside Purge.') { return 'external' }
                $null
            } 60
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
            $expected = 'No answer from 127.0.0.1:11438. The rest of Purge works without it.'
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
            $scripted = @{
                opinions = @()
                places = @(
                    @{ kind = 'dir'; base = 'AppData'; segments = @('7-Zip', 'PurgeRigProbe'); reason = 'Rig positive probe' }
                    @{ kind = 'dir'; base = 'Windows'; segments = @('System32'); reason = 'Rig refused probe' }
                )
                warnings = @()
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
                $texts = Get-E2eTexts $win
                if ($texts -contains "Done. Every suggestion went through Purge's own rules.") { return 'done' }
                $null
            } 45
            if ($seen.state -ne 'done') { throw 'Assistant suggestion evaluation did not finish' }
            $texts = @(Get-E2eTexts $win)
            $ticks = @(Read-M4Ticks)
            $aiRow = $ticks | Where-Object { $_.name -match 'PurgeRigProbe' } | Select-Object -First 1
            $record.accepted_found = ($null -ne $aiRow)
            $record.accepted_unticked = ($null -ne $aiRow -and $aiRow.state -eq 'Off')
            $record.ai_mark_present = [bool]($texts -contains 'AI')
            $record.refused_shown = [bool]($texts | Where-Object { $_ -match 'System32' })
            $record.provider = Read-M4Json (Join-Path $out 'provider.json')
            if (-not $record.accepted_unticked -or -not $record.ai_mark_present -or -not $record.refused_shown -or $record.provider.requests -ne 1) {
                throw 'Assistant suggestion verification failed'
            }
            $record.accepted_id = $aiRow.id
            Write-JsonFile $record (Join-Path $out 'assist-suggest-state.json')
        }
        'assist-suggest-tick' {
            $win = Get-M4PurgeWindow
            $st = Read-M4Json (Join-Path $out 'assist-suggest-state.json')
            $null = Invoke-M4Control $st.accepted_id
            $null = Invoke-M4Control 'MoveButton'
            $record.ticked_id = $st.accepted_id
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
