param(
    [ValidateSet('', 'provider', 'review', 'assistant', 'select', 'cancel-default', 'cancelled',
        'quarantine', 'quarantine-items', 'history-open', 'history', 'restore-start', 'restored', 'close',
        'seed-setting', 'seed-record', 'seed-check')][string]$Phase = '',
    [ValidateSet('7zip', 'npp', '7zip-seed')][string]$App = 'npp'
)
$ErrorActionPreference = 'Stop'

# Starts ui-run-provider.ps1 in a detached hidden PowerShell 5.1 process and waits up to $TimeoutSec
# (wall-clock, default 60 s) for a non-empty provider-ready file while the process stays alive.
# Stops an orphaned process on timeout and surfaces exit code + stderr so failures are diagnosable.
function Start-UiLoopbackProvider {
    param(
        [Parameter(Mandatory)][string]$ProviderScript,
        [Parameter(Mandatory)][string]$OutDir,
        [int]$TimeoutSec = 60,
        [int]$PollMs = 250
    )
    $null = New-Item -ItemType Directory -Force -Path $OutDir
    $ready = Join-Path $OutDir 'provider-ready'
    if (Test-Path -LiteralPath $ready) { Remove-Item -LiteralPath $ready -Force }
    $errLog = Join-Path ([IO.Path]::GetTempPath()) ('ui-provider-err-' + [guid]::NewGuid().ToString('N') + '.log')
    $esc = { param([string]$s) $s.Replace("'", "''") }
    $invoke = "& '$((& $esc $ProviderScript))' -Out '$((& $esc $OutDir))'"
    $body = "`$ErrorActionPreference = 'Stop'; try { $invoke } catch { [IO.File]::WriteAllText('$((& $esc $errLog))', (`$_ | Out-String).Trim()); exit 1 }"
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($body))
    $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $started = Get-Date
    $proc = Start-Process -FilePath $psExe -ArgumentList @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $enc) -WindowStyle Hidden -PassThru
    $readReady = {
        if (-not (Test-Path -LiteralPath $ready -PathType Leaf)) { return $null }
        try {
            $txt = [IO.File]::ReadAllText($ready).Trim()
            if ($txt) { return $txt }
        } catch { }
        $null
    }
    $deadline = $started.AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $readyPid = & $readReady
        if ($readyPid -and -not $proc.HasExited) {
            Remove-Item -LiteralPath $errLog -Force -ErrorAction SilentlyContinue
            return [pscustomobject]@{
                pid = $proc.Id
                ready_file = $ready
                ready_pid = $readyPid
                elapsed_ms = [int]((Get-Date) - $started).TotalMilliseconds
            }
        }
        if ($proc.HasExited) { break }
        Start-Sleep -Milliseconds $PollMs
    }
    $readyPid = & $readReady
    if ($readyPid -and -not $proc.HasExited) {
        Remove-Item -LiteralPath $errLog -Force -ErrorAction SilentlyContinue
        return [pscustomobject]@{
            pid = $proc.Id
            ready_file = $ready
            ready_pid = $readyPid
            elapsed_ms = [int]((Get-Date) - $started).TotalMilliseconds
        }
    }
    $exited = $proc.HasExited
    $exitCode = if ($exited) { $proc.ExitCode } else { 'running' }
    if (-not $exited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        $null = $proc.WaitForExit(3000)
    }
    $stderrTxt = ''
    if (Test-Path -LiteralPath $errLog -PathType Leaf) {
        $raw = Get-Content -LiteralPath $errLog -Raw -ErrorAction SilentlyContinue
        if ($null -ne $raw) { $stderrTxt = "$raw".Trim() }
        Remove-Item -LiteralPath $errLog -Force -ErrorAction SilentlyContinue
    }
    $elapsedSec = [math]::Round(((Get-Date) - $started).TotalSeconds, 1)
    throw ("Loopback fake provider did not start within {0}s (pid={1} exited={2} exit={3} elapsed={4}s err='{5}')" -f $TimeoutSec, $proc.Id, $exited, $exitCode, $elapsedSec, $stderrTxt)
}

if ($MyInvocation.InvocationName -eq '.') { return }
if (-not $Phase) { throw '-Phase is required' }

. C:\cr\guest\riglib.ps1
. C:\cr\guest\m3-e2e-ui.ps1
Initialize-E2eUia
$out = 'C:\cr\out\ui-run'
$m3out = "C:\cr\out\m3-e2e\$App"
$selectionPath = Join-Path $out "$App-selection.json"
$seedPath = Join-Path $out 'upgrade-seed.json'
$themePath = Join-Path $env:LOCALAPPDATA 'Purge\ui-settings.ini'
$answer = 'Purge VM rig fake provider answered this request.'
$record = [ordered]@{ app = $App; phase = $Phase; time = (NowIso); ok = $false }

function Read-UiJson([string]$File) { Get-Content -LiteralPath $File -Raw -Encoding UTF8 | ConvertFrom-Json }

function Invoke-UiControl([string]$Id) {
    $w = Wait-E2eElement { Find-E2eById $win $Id } 25 -Enabled
    if (-not (Invoke-E2eElement $w.el)) { throw "Could not invoke $Id" }
}

function Read-UiTicks([string]$Prefix) {
    foreach ($e in $win.FindAll([Windows.Automation.TreeScope]::Descendants, [Windows.Automation.Condition]::TrueCondition)) {
        $info = $e.Current
        if ($info.AutomationId -notmatch "^$($Prefix)_(\d+)$") { continue }
        $n = $Matches[1]
        [pscustomobject]@{ id = $info.AutomationId; n = $n; name = $info.Name; enabled = $info.IsEnabled
                          state = (Get-E2eToggle $e); reason = (Get-E2eName (Find-E2eById $win "ItemTickReason_$n")) }
    }
}

function Show-UiLeftover($Row) {
    # Row activation opens the detail pane and toggles a movable item's checkbox.
    Invoke-UiControl "Item_$($Row.n)"
    Start-Sleep -Milliseconds 400
    $tick = Find-E2eById $win $Row.id
    if ($Row.enabled -and (Get-E2eToggle $tick) -ne $Row.state) {
        Invoke-UiControl $Row.id
        Start-Sleep -Milliseconds 400
    }
    if ((Get-E2eToggle (Find-E2eById $win $Row.id)) -ne $Row.state) { throw 'Detail inspection changed the tick' }
}

function Assert-UiOneMove([string]$TickId) {
    $ticks = @(Read-UiTicks 'ItemTick' | Where-Object state -eq 'On')
    $footer = Get-E2eName (Find-E2eById $win 'FooterCount')
    $deleteAfter = Get-E2eToggle (Find-E2eById $win 'DeleteAfterBox')
    if ($ticks.Count -ne 1 -or $ticks[0].id -ne $TickId -or $footer -notmatch '^1 of \d+ selected\b' -or $deleteAfter -ne 'Off') {
        throw 'Expected one selected item and Delete files after moving turned off'
    }
    [ordered]@{ tick = $ticks[0]; footer = $footer; delete_after = $deleteAfter }
}

function Get-UiFileHashes([string]$Path) {
    $root = Get-Item -LiteralPath $Path
    if ($root.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Reparse point at $Path" }
    if ($root.PSIsContainer) {
        foreach ($child in Get-ChildItem -LiteralPath $Path -Force | Sort-Object Name) { Get-UiFileHashes $child.FullName }
    } else {
        [pscustomobject]@{ path = $root.FullName; sha256 = (Get-FileHash -LiteralPath $root.FullName).Hash }
    }
}

function Assert-UiContents($Selection) {
    $actual = @(Get-UiFileHashes $Selection.path)
    if (-not $actual.Count -or (Compare-Object @($Selection.files) $actual -Property path,sha256)) {
        throw 'File paths or content hashes differ'
    }
    $actual
}

function Get-UiQuarantineEntries {
    $listing = Get-M2QuarantineListing
    if ($listing.truncated -or @($listing.entries | Where-Object { $_.error }).Count) {
        throw 'Quarantine contents could not be fully read'
    }
    $listing.entries | Sort-Object { $_.path }
}

function Get-UiSavedSetting([string]$Name) {
    if (Test-Path -LiteralPath $themePath) {
        $line = Get-Content -LiteralPath $themePath | Where-Object { $_.StartsWith("$Name=") } | Select-Object -Last 1
        if ($line) { $line.Substring($Name.Length + 1).Trim() }
    }
}

function Find-UiVaultBatch([string]$Name) {
    $rows = @($win.FindAll([Windows.Automation.TreeScope]::Descendants, [Windows.Automation.Condition]::TrueCondition) |
        Where-Object { $_.Current.AutomationId -match '^Batch_\d+$' -and
            $_.Current.Name.StartsWith("$Name, ", [StringComparison]::OrdinalIgnoreCase) })
    if ($rows.Count -eq 1) { $rows[0] }
}

function Wait-UiHistoryAction([string]$Next) {
    $promptReady = (Get-Date).AddSeconds(4)
    $watch = Watch-E2eWindow $win {
        $continue = Find-E2eDialogButton $win 'Continue'
        if ($continue -and $continue.Current.IsEnabled) {
            $continue.SetFocus()
            return 'continue'
        }
        if (Get-Process -Name consent -ErrorAction SilentlyContinue) { return 'uac' }
        if ($Next -eq 'items' -and (Find-E2eById $win 'DItemTick_1')) { return 'items' }
        if ($Next -eq 'vault-items' -and (Find-E2eById $win 'ItemDelete_1')) { return 'vault-items' }
        if ($Next -eq 'prompt' -and (Get-Date) -ge $promptReady -and
            ((Get-E2eTexts $win) | Where-Object { $_ -like '*Confirm*Purge security prompt*' })) { return 'prompt' }
        $null
    } 25
    if ($watch.state -notin 'continue', 'uac', $Next) { throw "History action did not reach $Next or Windows elevation" }
    $record.state = $watch.state
    if ($watch.state -in 'continue', 'uac') { "UIRUN $($watch.state.ToUpperInvariant())" }
}

try {
    if ($Phase -eq 'provider') {
        $settings = Join-Path $env:LOCALAPPDATA 'Purge\assistant-settings.json'
        if (Test-Path -LiteralPath $settings) { throw 'Expected a fresh Assistant settings file' }
        $null = New-Item -ItemType Directory -Force (Split-Path -Parent $settings)
        $endpoint = 'http://127.0.0.1:11438'
        $config = @{ mode = 'Local'; active = 1; next_id = 2; consents = @($endpoint)
                     endpoints = @(@{ id = 1; name = 'Purge VM rig fake provider'; kind = 'Ollama'; preset = $null
                                      address = $endpoint; model = 'purge-rig-fake'; has_key = $false }) }
        Write-JsonFile $config $settings
        $prov = Start-UiLoopbackProvider -ProviderScript 'C:\cr\guest\ui-run-provider.ps1' -OutDir $out -TimeoutSec 60
        $record.endpoint = $endpoint
        $record.provider_pid = $prov.pid
        $record.provider_start_ms = $prov.elapsed_ms
    } elseif ($Phase -ne 'seed-check') {
        $state = Read-UiJson (Join-Path $m3out 'state.json')
        $win = Get-E2eWindow ([int]$state.ui_pid) 20
        if (-not $win) { throw 'Installed Purge window not found' }
        if ($Phase -in 'cancelled', 'quarantine', 'quarantine-items', 'history', 'restored', 'seed-record') { $selection = Read-UiJson $selectionPath }
    }
    switch ($Phase) {
        'seed-setting' {
            $record.before = Get-UiSavedSetting 'design'
            if ($record.before -eq 'standard') { throw 'The seed design was already Standard' }
            Invoke-UiControl 'NavSettings'
            # The new UI migrates the old Standard design with its System theme to Use Windows setting.
            $standard = (Wait-E2eElement { Find-E2eById $win 'LookChoice_1' } 20 -Enabled).el
            if ((Get-E2eName $standard) -ne 'Standard' -or -not (Invoke-E2eElement $standard)) {
                throw 'Could not select Standard in the released UI'
            }
            $deadline = (Get-Date).AddSeconds(15)
            do {
                $record.after = Get-UiSavedSetting 'design'
                $record.theme = Get-UiSavedSetting 'theme'
                if ($record.after -eq 'standard' -and $record.theme -eq 'system') { break }
                Start-Sleep -Milliseconds 500
            } while ((Get-Date) -lt $deadline)
            if ($record.after -ne 'standard' -or $record.theme -ne 'system') {
                throw 'Released UI did not save Standard with the System theme'
            }
        }
        'seed-record' {
            $sessions = @(Get-M2Sessions | Where-Object { $_ -notin @($selection.sessions) })
            if ($sessions.Count -ne 1 -or (Test-Path -LiteralPath $selection.path)) {
                throw 'The released UI did not create the seed cleanup'
            }
            $record.session = $sessions[0]
            $record.program = $state.program.name
            $dir = Get-M2SessionDir $record.session
            $reportPath = Join-Path $dir 'report.json'
            $report = Read-UiJson $reportPath
            $journal = @(Get-Content -LiteralPath (Join-Path $dir 'journal.jsonl') -Encoding UTF8 | ForEach-Object { ConvertFrom-Json $_ })
            $header = $journal | Where-Object rec -eq 'header' | Select-Object -First 1
            $intent = @($journal | Where-Object rec -eq 'intent')
            if ($header.engine_version -ne '0.2.2' -or $report.state -ne 'Committed' -or
                @($report.items).Count -ne 1 -or $report.items[0].outcome.kind -ne 'Done' -or
                $intent.Count -ne 1 -or $intent[0].inverse.original_path -ne $selection.path -or
                $intent[0].inverse.kind -ne 'MoveBack' -or $selection.files.Count -ne 1) {
                throw 'Expected one committed quarantine move made by the released 0.2.2 engine'
            }
            $record.report_sha256 = (Get-FileHash -LiteralPath $reportPath).Hash
            $record.quarantine_path = $intent[0].inverse.quarantine_path
            $record.quarantine_sha256 = (Get-FileHash -LiteralPath $record.quarantine_path).Hash
            $record.theme = Get-UiSavedSetting 'theme'
            $record.design = Get-UiSavedSetting 'design'
            if ($record.quarantine_sha256 -ne $selection.files[0].sha256 -or $record.theme -ne 'system' -or $record.design -ne 'standard') {
                throw 'Seed quarantine content or changed design is missing'
            }
            $null = Copy-M2Session $record.session $out 'seed'
        }
        'seed-check' {
            $seed = Read-UiJson $seedPath
            $record.session = $seed.session
            if (-not $seed.ok -or $seed.session -notin @(Get-M2Sessions)) { throw 'The seed History entry is missing after setup' }
            $record.theme = Get-UiSavedSetting 'theme'
            $record.design = Get-UiSavedSetting 'design'
            $record.report_sha256 = (Get-FileHash -LiteralPath (Join-Path (Get-M2SessionDir $seed.session) 'report.json')).Hash
            $record.quarantine_sha256 = (Get-FileHash -LiteralPath $seed.quarantine_path).Hash
            if ($record.theme -ne $seed.theme -or $record.design -ne $seed.design -or
                $record.report_sha256 -ne $seed.report_sha256 -or
                $record.quarantine_sha256 -ne $seed.quarantine_sha256) { throw 'The seeded setting, History report or quarantine payload changed during setup' }

            $launch = LaunchMedium -Exe 'C:\Program Files\Purge\Purge.exe' -Arguments '--page settings' -TaskName 'PurgeRigUpgradeTheme'
            try {
                $win = Get-E2eWindow ([int]$launch.pid) 25
                $system = (Wait-E2eElement { Find-E2eById $win 'ThemeChoice_1' } 20 -Enabled).el
                $pattern = $null
                if ((Get-E2eName $system) -ne 'Use Windows setting' -or
                    -not $system.TryGetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern, [ref]$pattern) -or
                    -not $pattern.Current.IsSelected) { throw 'The installed UI did not migrate the Standard appearance to Use Windows setting' }
                $record.displayed_theme = Get-E2eName $system
            } finally { $null = Stop-Launch $launch }
        }
        'review' {
            $scan = Read-UiJson (Join-Path $m3out 'step-ui-wait-scan.json')
            $record.entry = $state.program
            $record.uninstallers = @($scan.uninstallers)
            $expected = if ($App -like '7zip*') { '^msiexec\.exe$' } else { '^(uninstall|au_|un_a)\.exe$' }
            if (-not @($record.uninstallers | Where-Object { $_.name -match $expected }).Count -or
                @(UninstallEntries | Where-Object { $_.key -eq $state.program.key -or $_.name -match $state.match }).Count -or
                (Test-Path -LiteralPath $state.main_exe)) { throw 'Could not verify the vendor uninstaller, removed entry and removed executable' }
            # The review first paints during the scan result handoff. Capture the defaults after they settle.
            $last = $null
            for ($i = 0; $i -lt 10; $i++) {
                $record.initial = @(Read-UiTicks 'ItemTick')
                $record.footer = Get-E2eName (Find-E2eById $win 'FooterCount')
                $sample = @{ footer = $record.footer; ticks = $record.initial } | ConvertTo-Json -Depth 5 -Compress
                if ($i -ge 2 -and $sample -ceq $last) { break }
                $last = $sample
                Start-Sleep -Seconds 1
            }
            if (-not $record.initial.Count -and (Find-E2eById $win 'WeakButton')) {
                Invoke-UiControl 'WeakButton'
                Start-Sleep -Seconds 1
                $record.revealed = @(Read-UiTicks 'ItemTick')
            }
            $candidates = @($record.initial) + @($record.revealed | Where-Object { $_ })
            $unticked = $candidates | Where-Object { $_.state -eq 'Off' -and $_.reason } | Select-Object -First 1
            if (-not $unticked) { $unticked = $candidates | Where-Object state -eq 'Off' | Select-Object -First 1 }
            if ($unticked) {
                Show-UiLeftover $unticked
                $record.preselection = Get-E2eName (Find-E2eById $win 'DPreselect')
                $record.reason = Get-E2eName (Find-E2eById $win 'DUntickedReason_1')
                if (-not $record.reason) { $record.reason = $unticked.reason }
                if (-not $record.reason) { $record.reason = Get-E2eName (Find-E2eById $win 'DNote_1') }
                $record.evidence = Get-E2eName (Find-E2eById $win 'DEvidence')
                $record.path = Get-E2eName (Find-E2eById $win 'DPath')
                $record.item_name = Get-E2eName (Find-E2eById $win 'DTitle')
            }
            if ($App -eq 'npp') {
                $itemLabels = @($record.item_name, $record.path, ($unticked.name -replace '^Move\s+', '')) |
                    ForEach-Object { "$_".Trim() }
                if ([string]::IsNullOrWhiteSpace($record.reason) -or $record.reason.Trim() -in $itemLabels -or
                    [string]::IsNullOrWhiteSpace($record.evidence)) {
                    throw 'Expected an unticked reason distinct from the item name and path, and a populated evidence pane'
                }
            }
        }
        'assistant' {
            $question = 'What does this Notepad++ leftovers review show?'
            Invoke-UiControl 'AssistantToggle'
            $field = (Wait-E2eElement { Find-E2eById $win 'AssistPromptField' } 20 -Enabled).el
            if (-not $field) {
                $tab = Find-E2eById $win 'AssistResultsTab'
                if ($tab) { $null = Invoke-E2eElement $tab }
                $field = (Wait-E2eElement { Find-E2eById $win 'AssistPromptField' } 10 -Enabled).el
            }
            if (-not $field) { throw 'Assistant prompt field not found' }
            $value = $null
            if ($field.TryGetCurrentPattern([Windows.Automation.ValuePattern]::Pattern, [ref]$value)) {
                $value.SetValue($question)
            } else {
                $field.SetFocus()
                Add-Type -AssemblyName System.Windows.Forms
                [Windows.Forms.SendKeys]::SendWait($question)
            }
            Invoke-UiControl 'AssistSendButton'
            $preview = (Wait-E2eElement { Find-E2eById $win 'AssistDestination' } 20).el
            $record.destination = Get-E2eName $preview
            if ($record.destination -notmatch '127\.0\.0\.1:11438') { throw 'Assistant preview did not name the loopback endpoint' }
            $send = (Wait-E2eElement {
                $button = Find-E2eById $win 'DialogPrimaryButton'
                if ((Get-E2eName $button) -in 'Send to Purge VM rig fake provider', 'Send request') { $button }
            } 15 -Enabled).el
            if (-not (Invoke-E2eElement $send)) { throw 'Could not confirm the fake provider request' }
            $result = Watch-E2eWindow $win {
                $text = Get-E2eTexts $win
                if ($text -like "*$answer*") { return 'answered' }
                $open = Find-E2eById $win 'AssistReadAnswer_1'
                if ($open) { $null = Invoke-E2eElement $open }
                $null
            } 45
            $record.provider = Read-UiJson (Join-Path $out 'provider.json')
            $record.answer = @($result.seen | Where-Object { $_ -like "*$answer*" })
            if ($result.state -ne 'answered' -or $record.provider.requests -ne 1) { throw 'Expected one answered fake provider request' }
        }
        'select' {
            $tab = Find-E2eById $win 'AssistEvidenceTab'
            if ($tab) { $null = Invoke-E2eElement $tab }
            $active = Find-E2eById $win 'AssistantPane'
            if ($active) { Invoke-UiControl 'AssistantToggle' }
            $appData = Join-Path $env:APPDATA 'Notepad++'
            $prefetch = Join-Path $env:WINDIR 'Prefetch'
            $image = if ($App -eq '7zip-seed') { '7ZFM.EXE' } else { 'NOTEPAD++.EXE' }
            $prefetchPattern = '^' + [regex]::Escape("$prefetch\$image-") + '[0-9a-f]{8}\.pf$'
            $rowPattern = if ($App -eq '7zip-seed') { [regex]::Escape($image) } else { 'Notepad\+\+' }
            $choice = $null
            $rows = @(Read-UiTicks 'ItemTick' | Where-Object { $_.enabled -and $_.name -match $rowPattern })
            # Prefer application data. The quiet NSIS build may leave only the application's Windows prefetch file.
            foreach ($row in $rows | Sort-Object { $_.name -match 'Prefetch\\' }) {
                Show-UiLeftover $row
                $p = Get-E2eName (Find-E2eById $win 'DPath')
                if (-not $p -or -not (Test-Path -LiteralPath $p)) { continue }
                $owned = $p -ieq $appData -or $p.StartsWith("$appData\", [StringComparison]::OrdinalIgnoreCase)
                if ($owned -or $p -match $prefetchPattern) {
                    $choice = $row
                    $record.path = $p
                    $record.source = if ($owned) { 'Notepad++ AppData' } else { "$image prefetch" }
                    break
                }
            }
            if (-not $choice) { throw "No movable app-specific item was found for $App" }
            foreach ($tick in @(Read-UiTicks 'ItemTick')) {
                if (($tick.state -eq 'On') -ne ($tick.id -eq $choice.id)) {
                    Invoke-UiControl $tick.id
                    Start-Sleep -Milliseconds 250
                }
            }
            $record.selection = Assert-UiOneMove $choice.id
            $record.files = @(Get-UiFileHashes $record.path)
            if (-not $record.files.Count) { throw 'Selected item contains no content to verify' }
            $record.sessions = @(Get-M2Sessions)
            $record.quarantine = @(Get-UiQuarantineEntries)
        }
        'cancel-default' {
            $dialog = Read-UiJson (Join-Path $m3out 'dialog-plan.json')
            $record.dialog = $dialog
            if ($dialog.flavour -notin 'toolkit', 'taskdialog' -or -not $dialog.foreground -or -not $dialog.cancel_focused) {
                throw 'Expected a recognized consent dialog in front with Cancel focused'
            }
        }
        'cancelled' {
            $seen = Watch-E2eWindow $win {
                if (Test-E2eSaid (Get-E2eTexts $win) 'Nothing was moved: the prompt was cancelled.') { return 'cancelled' }
                $null
            } 30
            $record.quarantine = @(Get-UiQuarantineEntries)
            $record.sessions_new = @(Get-M2Sessions | Where-Object { $_ -notin @($selection.sessions) })
            if ($seen.state -ne 'cancelled' -or $record.sessions_new.Count -or
                ((ConvertTo-Json -InputObject $record.quarantine -Depth 6 -Compress) -cne
                 (ConvertTo-Json -InputObject @($selection.quarantine) -Depth 6 -Compress))) {
                throw 'Cancel did not return to review without a cleanup'
            }
            $record.files = @(Assert-UiContents $selection)
            $record.visible = @($seen.seen | Where-Object { $_ -like '*prompt was cancelled*' })
            $record.selection = Assert-UiOneMove $selection.selection.tick.id
        }
        'quarantine' {
            $sessions = @(Get-M2Sessions | Where-Object { $_ -notin @($selection.sessions) })
            if ($sessions.Count -ne 1 -or (Test-Path -LiteralPath $selection.path)) { throw 'Expected one cleanup and the selected item to be moved' }
            $record.session = $sessions[0]
            $null = Copy-M2Session $record.session $out 'cleanup'
            $report = Read-UiJson (Join-Path (Get-M2SessionDir $record.session) 'report.json')
            $record.items = @($report.items)
            if ($report.state -ne 'Committed' -or $record.items.Count -ne 1 -or $record.items[0].outcome.kind -ne 'Done' -or
                "$($record.items[0].target.path)".TrimEnd('\') -ne $selection.path.TrimEnd('\')) {
                throw 'Cleanup report differs from the one selected file-system target'
            }
            Invoke-UiControl 'OpenHistory'
            Invoke-UiControl 'OpenStorage'
            $batch = (Wait-E2eElement { Find-UiVaultBatch $state.program.name } 25 -Enabled).el
            if (-not $batch) { throw 'Quarantine has no unique batch for the new cleanup' }
            $record.batch = Get-E2eName $batch
            $seed = Read-UiJson $seedPath
            $seedBatch = Find-UiVaultBatch $seed.program
            if (-not $seedBatch) { throw 'Quarantine does not show the batch preserved from 0.2.2' }
            $record.seed_batch = Get-E2eName $seedBatch
            $null = Invoke-E2eElement $batch
            Invoke-UiControl 'VChooseItems'
            Wait-UiHistoryAction 'vault-items'
        }
        'quarantine-items' {
            $batch = Find-UiVaultBatch $state.program.name
            $item = (Wait-E2eElement { Find-E2eById $win 'ItemDelete_1' } 25).el
            $record.batch = Get-E2eName $batch
            $record.item = Get-E2eName $item
            $record.list = Get-E2eName (Find-E2eById $win 'ItemsListTitle')
            if (-not $batch -or $record.list -ne "In quarantine from $($state.program.name)" -or
                $record.item -ne "Delete $($selection.path) now" -or (Find-E2eById $win 'ItemDelete_2')) {
                throw 'Quarantine did not list exactly the selected path in the new cleanup'
            }
        }
        'history-open' {
            Invoke-UiControl 'ItemsClose'
            Invoke-UiControl 'VDetails'
            if (-not (Find-E2eById $win 'DItemTick_1')) { Invoke-UiControl 'ShowItems' }
            Wait-UiHistoryAction 'items'
        }
        'history' {
            $row = (Wait-E2eElement { Find-E2eById $win 'DItemTick_1' } 25 -Enabled).el
            $record.item = Get-E2eName $row
            if (-not $row -or $record.item -notlike "*$($selection.path)*") { throw 'History does not show the selected path' }
            if ((Get-E2eToggle $row) -eq 'Off') { Invoke-UiControl 'DItemTick_1' }
            if (-not (Wait-E2eElement { Find-E2eById $win 'RestoreSelected' } 15 -Enabled).el) { throw 'History did not offer Put back selected' }
        }
        'restore-start' {
            Invoke-UiControl 'RestoreSelected'
            Wait-UiHistoryAction 'prompt'
        }
        'restored' {
            $cleanup = Read-UiJson (Join-Path $out 'npp-quarantine.json')
            $errorPattern = "^(?:Couldn't|Could not|Error|Failed)\b|^Put back, with conflicts\b|^Partly put back\b|^The session was not recorded completely\b|^Nothing was put back:"
            $readySince = $null
            $finished = $false
            $deadline = (Get-Date).AddSeconds(45)
            try {
                do {
                    $record.texts = @(Get-E2eTexts $win)
                    $errors = @($record.texts | Where-Object { $_ -match $errorPattern })
                    if ($errors.Count) { throw "History reported an error after Put back: $($errors -join ' | ')" }
                    # The success title can appear before the automatic History reread finishes.
                    $idle = Find-E2eById $win 'CheckInterrupted'
                    if ($idle -and $idle.Current.IsEnabled -and
                        $record.texts -contains 'Put back What you chose is back where it was.') {
                        if (-not $readySince) { $readySince = Get-Date }
                        if (((Get-Date) - $readySince).TotalSeconds -ge 2) { $finished = $true; break }
                    } else { $readySince = $null }
                    Start-Sleep -Milliseconds 500
                } while ((Get-Date) -lt $deadline)
                if (-not $finished) { throw 'History did not settle on the Put back success result' }
                $record.files = @(Assert-UiContents $selection)
                $record.texts = @(Get-E2eTexts $win)
                $errors = @($record.texts | Where-Object { $_ -match $errorPattern })
                if ($errors.Count) { throw "History reported an error after Put back: $($errors -join ' | ')" }
            } finally {
                $null = Copy-M2Session $cleanup.session $out 'restored'
            }
        }
        'close' {
            $proc = Get-Process -Id ([int]$state.ui_pid)
            $null = $proc.CloseMainWindow()
            if (-not $proc.WaitForExit(12000)) { throw 'Purge did not close' }
            Unregister-ScheduledTask -TaskName 'PurgeRigM3E2eUi' -Confirm:$false -ErrorAction SilentlyContinue
        }
    }
    $record.ok = $true
    "UIRUN OK $Phase"
} catch {
    $record.error = $_.Exception.Message
    if ($win) { $record.visible = @(Get-E2eTexts $win) }
    throw
} finally {
    $file = if ($Phase -eq 'select') { $selectionPath } elseif ($Phase -eq 'seed-record') { $seedPath } else { Join-Path $out "$App-$Phase.json" }
    Write-JsonFile $record $file 12
}
