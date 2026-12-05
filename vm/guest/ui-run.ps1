param(
    [Parameter(Mandatory)][ValidateSet('provider', 'review', 'assistant', 'select', 'cancel-default', 'cancelled',
        'quarantine', 'history-open', 'history', 'restore-start', 'restored', 'close')][string]$Phase,
    [ValidateSet('7zip', 'npp')][string]$App = 'npp'
)
$ErrorActionPreference = 'Stop'
. C:\cr\guest\riglib.ps1
. C:\cr\guest\m3-e2e-ui.ps1
Initialize-E2eUia
$out = 'C:\cr\out\ui-run'
$m3out = "C:\cr\out\m3-e2e\$App"
$selectionPath = Join-Path $out 'selection.json'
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
        $ready = Join-Path $out 'provider-ready'
        $settings = Join-Path $env:LOCALAPPDATA 'Purge\assistant-settings.json'
        if (Test-Path -LiteralPath $settings) { throw 'Expected a fresh Assistant settings file' }
        $null = New-Item -ItemType Directory -Force (Split-Path -Parent $settings)
        $endpoint = 'http://127.0.0.1:11438'
        $config = @{ mode = 'Local'; active = 1; next_id = 2; consents = @($endpoint)
                     endpoints = @(@{ id = 1; name = 'Purge VM rig fake provider'; kind = 'Ollama'; preset = $null
                                      address = $endpoint; model = 'purge-rig-fake'; has_key = $false }) }
        Write-JsonFile $config $settings
        $proc = Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File C:\cr\guest\ui-run-provider.ps1 -Out $out" -WindowStyle Hidden -PassThru
        for ($i = 0; $i -lt 20 -and -not (Test-Path -LiteralPath $ready) -and -not $proc.HasExited; $i++) { Start-Sleep -Milliseconds 500 }
        if (-not (Test-Path -LiteralPath $ready)) { throw 'Loopback fake provider did not start' }
        $record.endpoint = $endpoint
    } else {
        $state = Read-UiJson (Join-Path $m3out 'state.json')
        $win = Get-E2eWindow ([int]$state.ui_pid) 20
        if (-not $win) { throw 'Installed Purge window not found' }
        if ($Phase -in 'cancelled', 'quarantine', 'history', 'restored') { $selection = Read-UiJson $selectionPath }
    }
    switch ($Phase) {
        'review' {
            $scan = Read-UiJson (Join-Path $m3out 'step-ui-wait-scan.json')
            $record.entry = $state.program
            $record.uninstallers = @($scan.uninstallers)
            $expected = if ($App -eq '7zip') { '^msiexec\.exe$' } else { '^(uninstall|au_|un_a)\.exe$' }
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
            }
            if ($App -eq 'npp' -and (-not $record.reason -or -not $record.evidence)) { throw 'Unticked reason or evidence pane is missing' }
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
            $prefetchPattern = '^' + [regex]::Escape("$prefetch\NOTEPAD++.EXE-") + '[0-9a-f]{8}\.pf$'
            $choice = $null
            $rows = @(Read-UiTicks 'ItemTick' | Where-Object { $_.enabled -and $_.name -match 'Notepad\+\+' })
            # Prefer application data. The quiet NSIS build may leave only the application's Windows prefetch file.
            foreach ($row in $rows | Sort-Object { $_.name -match 'Prefetch\\' }) {
                Show-UiLeftover $row
                $p = Get-E2eName (Find-E2eById $win 'DPath')
                if (-not $p -or -not (Test-Path -LiteralPath $p)) { continue }
                $owned = $p -ieq $appData -or $p.StartsWith("$appData\", [StringComparison]::OrdinalIgnoreCase)
                if ($owned -or $p -match $prefetchPattern) {
                    $choice = $row
                    $record.path = $p
                    $record.source = if ($owned) { 'Notepad++ AppData' } else { 'Notepad++ prefetch' }
                    break
                }
            }
            if (-not $choice) { throw 'No movable Notepad++ AppData item or app-specific prefetch file was found' }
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
            if ($dialog.flavour -ne 'toolkit' -or -not $dialog.foreground -or $dialog.focused_id -ne 'ConsentCancel') {
                throw 'Expected the toolkit consent dialog in front with Cancel focused'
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
            if ($record.items.Count -ne 1 -or "$($record.items[0].target.path)".TrimEnd('\') -ne $selection.path.TrimEnd('\')) {
                throw 'Cleanup report differs from the one selected file-system target'
            }
            Invoke-UiControl 'OpenHistory'
            Invoke-UiControl 'OpenStorage'
            $batches = (Wait-E2eElement { Find-E2eById $win 'Batches' } 25).el
            if (-not $batches) { throw 'Quarantine did not show its cleanup batches' }
            $record.texts = @(Get-E2eTexts $win)
        }
        'history-open' {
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
            for ($i = 0; $i -lt 30 -and -not (Test-Path -LiteralPath $selection.path); $i++) { Start-Sleep -Seconds 1 }
            $record.files = @(Assert-UiContents $selection)
            $cleanup = Read-UiJson (Join-Path $out 'npp-quarantine.json')
            $null = Copy-M2Session $cleanup.session $out 'restored'
            $record.texts = @(Get-E2eTexts $win)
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
    $file = if ($Phase -eq 'select' -and $record.ok) { $selectionPath } else { Join-Path $out "$App-$Phase.json" }
    Write-JsonFile $record $file 12
}
