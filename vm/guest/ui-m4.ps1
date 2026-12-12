<#
  Guest phases for Package A (M4/M6 UI run, second half).
  Reuses UIA helpers from C:\cr\guest\m3-e2e-ui.ps1 and C:\cr\guest\riglib.ps1.
  Writes per-phase JSON records to C:\cr\out\ui-m4\.
  ASCII only: Windows PowerShell 5.1 reads BOM-less scripts as ANSI.
#>
param(
    [ValidateSet(
        '', 'watch-step2', 'prepare-portable',
        'forced-program-open', 'forced-program-review',
        'forced-program-history', 'forced-program-restore',
        'forced-folder-submit-windows', 'forced-folder-check-windows', 'forced-folder-check-app',
        'forced-folder-scan',
        'external-record-start', 'external-record-wait', 'external-vendor-uninstall',
        'external-open', 'external-review',
        'assist-offline-setup', 'assist-offline-ask',
        'assist-suggest-setup', 'assist-suggest-ask', 'assist-suggest-tick',
        'assist-suggest-consent', 'assist-suggest-cancelled',
        'close'
    )][string]$Phase = '',
    [string]$App = 'npp',
    [string]$PortableDir = 'C:\Tools\PurgeRigPortable',
    [string]$InstalledAppDir = 'C:\Program Files\7-Zip'
)
$ErrorActionPreference = 'Stop'

# Pure helpers (safe to dot-source in host self-tests without guest files or UIA).
function ConvertTo-M4SendKeysLiteral([string]$Text) {
    if ($null -eq $Text) { return '' }
    [regex]::Replace($Text, '([+^%~(){}\[\]])', '{$1}')
}

function ConvertTo-M4ProgramId([string]$UninstallKey) {
    if ($UninstallKey -match '(?i)^HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\(.+)$') {
        return "HKLM|32|$($Matches[1])"
    }
    if ($UninstallKey -match '(?i)^HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\(.+)$') {
        return "HKLM|64|$($Matches[1])"
    }
    if ($UninstallKey -match '(?i)^HKU\\([^\\]+)\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\(.+)$') {
        return "HKU|$($Matches[1])|$($Matches[2])"
    }
    return $null
}

function Get-M4FingerprintFileName([string]$ProgramId) {
    if (-not $ProgramId) { return $null }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($ProgramId)
        $hex = -join ($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') })
        return "fp-$hex.json"
    } finally {
        $sha.Dispose()
    }
}

function Test-M4SevenZipTruthPath([string]$Path, [string]$Guid = '') {
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    if ($Guid -and $Path.IndexOf($Guid, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true }
    if ($Path -match '(?i)\\7-Zip(\\|$)') { return $true }
    if ($Path -match '(?i)\\Prefetch\\7ZFM\.EXE-[0-9A-F]{8}\.pf$') { return $true }
    if ($Path -match '(?i)\\7z(FM|G)?\.exe(\b|$)') { return $true }
    if ($Path -match '(?i)\\AutomaticDestinations\\5bb830f67194431a\.automaticDestinations-ms$') { return $true }
    return $false
}

function Get-M4RemovedCheckId([string]$RemovedNameId) {
    if ($RemovedNameId -ceq 'RemovedName') { return 'RemovedCheck' }
    if ($RemovedNameId -cmatch '^RemovedName_(\d+)$') { return "RemovedCheck_$($Matches[1])" }
    return $null
}

# Starts ui-run-provider.ps1 in a detached hidden PowerShell 5.1 process and waits up to $TimeoutSec
# (wall-clock, default 60 s) for a non-empty provider-ready file while the process stays alive.
# Stops an orphaned process on timeout and surfaces exit code + stderr so failures are diagnosable.
function Start-M4LoopbackProvider {
    param(
        [Parameter(Mandatory)][string]$ProviderScript,
        [Parameter(Mandatory)][string]$OutDir,
        [string]$AnswerFile = '',
        [int]$TimeoutSec = 60,
        [int]$PollMs = 250
    )
    $null = New-Item -ItemType Directory -Force -Path $OutDir
    $ready = Join-Path $OutDir 'provider-ready'
    if (Test-Path -LiteralPath $ready) { Remove-Item -LiteralPath $ready -Force }
    $errLog = Join-Path ([IO.Path]::GetTempPath()) ('m4-provider-err-' + [guid]::NewGuid().ToString('N') + '.log')
    $esc = { param([string]$s) $s.Replace("'", "''") }
    $invoke = "& '$((& $esc $ProviderScript))' -Out '$((& $esc $OutDir))'"
    if ($AnswerFile) { $invoke += " -AnswerFile '$((& $esc $AnswerFile))'" }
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
    throw ("Scripted loopback provider did not start within {0}s (pid={1} exited={2} exit={3} elapsed={4}s err='{5}')" -f $TimeoutSec, $proc.Id, $exited, $exitCode, $elapsedSec, $stderrTxt)
}

if ($MyInvocation.InvocationName -eq '.') { return }
if (-not $Phase) { throw '-Phase is required' }

. C:\cr\guest\riglib.ps1
. C:\cr\guest\m3-e2e-ui.ps1
Initialize-E2eUia

$out = 'C:\cr\out\ui-m4'
$null = New-Item -ItemType Directory -Force -Path $out
$step2WatchFile = Join-Path $out 'step2-watch.json'
$step2WatchStop = Join-Path $out 'step2-watch.stop'
$step2WatchPidFile = Join-Path $out 'step2-watch.pid'
$record = [ordered]@{ phase = $Phase; app = $App; time = (NowIso); ok = $false }

function Read-M4Json([string]$File) { Get-Content -LiteralPath $File -Raw -Encoding UTF8 | ConvertFrom-Json }

# AccessKit Role::ListItem nodes built via a11y::text (Role::Entry, e.g. Step_2 in StepperHost)
# expose their text via ValuePattern.Current.Value while NameProperty is empty (app.rs:3495-3499;
# accesskit_windows node.rs:404-413, 592-612). Check Name first, then ValuePattern, then HelpText.
function Get-M4ElementText($El) {
    if (-not $El) { return '' }
    $n = Get-E2eName $El
    if (-not [string]::IsNullOrWhiteSpace($n)) { return $n }
    $vp = $null
    try {
        if ($El.TryGetCurrentPattern([Windows.Automation.ValuePattern]::Pattern, [ref]$vp)) {
            $v = "$($vp.Current.Value)"
            if (-not [string]::IsNullOrWhiteSpace($v)) { return $v }
        }
    } catch { }
    try {
        $ht = "$($El.Current.HelpText)"
        if (-not [string]::IsNullOrWhiteSpace($ht)) { return $ht }
    } catch { }
    return ''
}

function Invoke-M4Control([string]$Id, [int]$TimeoutSec = 25) {
    $w = Wait-E2eElement { Find-E2eById $win $Id } $TimeoutSec -Enabled
    if (-not $w -or -not (Invoke-E2eElement $w.el)) { throw "Could not invoke $Id" }
    $w.el
}

# Polls up to $TimeoutSec for in-UI takeover ("End it"), first-elevation "Continue", UAC (consent.exe),
# or an optional $Ready condition. Focuses "Continue" and returns 'continue-focused' so the host sends
# a real keystroke (preventing a flashing taskbar UAC prompt).
function Wait-M4BrokerPrompt($Win, [int]$TimeoutSec = 15, [scriptblock]$Ready = $null) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $takeover = Find-E2eById $Win 'TakeoverEndButton'
        if ($takeover -and $takeover.Current.IsEnabled) {
            $null = Invoke-E2eElement $takeover
            Start-Sleep -Milliseconds 400
            continue
        }
        $cont = Find-E2eDialogButton $Win 'Continue'
        if ($cont -and $cont.Current.IsEnabled) {
            try { $cont.SetFocus(); return 'continue-focused' } catch { $null = Invoke-E2eElement $cont; Start-Sleep -Milliseconds 400; continue }
        }
        if (Get-Process -Name 'consent' -ErrorAction SilentlyContinue) {
            return 'uac'
        }
        if ($Ready) {
            $r = $null
            try { $r = & $Ready } catch { $r = $null }
            if ($r) { return 'ready' }
        }
        Start-Sleep -Milliseconds 300
    }
    return 'timeout'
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
        [Windows.Forms.SendKeys]::SendWait((ConvertTo-M4SendKeysLiteral $Text))
    }
    Start-Sleep -Milliseconds 400
}

function Invoke-M4MenuItem([string]$MenuButtonId, [string]$NamePattern) {
    $null = Invoke-M4Control $MenuButtonId
    Start-Sleep -Milliseconds 400
    $menuCond = New-Object Windows.Automation.PropertyCondition(
        [Windows.Automation.AutomationElement]::ControlTypeProperty,
        [Windows.Automation.ControlType]::MenuItem
    )
    $item = (Wait-E2eElement {
        $win.FindAll([Windows.Automation.TreeScope]::Descendants, $menuCond) |
            Where-Object { $_.Current.Name -match $NamePattern -and $_.Current.IsEnabled } |
            Select-Object -First 1
    } 15).el
    if (-not $item -or -not (Invoke-E2eElement $item)) { throw "Could not pick MenuItem matching '$NamePattern' from $MenuButtonId" }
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

function Start-M4Step2Watcher {
    Remove-Item -LiteralPath $step2WatchStop, $step2WatchFile, $step2WatchPidFile -Force -ErrorAction SilentlyContinue
    $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $watchArgs = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', 'C:\cr\guest\ui-m4.ps1', '-Phase', 'watch-step2')
    $p = Start-Process -FilePath $psExe -ArgumentList $watchArgs -PassThru -WindowStyle Hidden
    [IO.File]::WriteAllText($step2WatchPidFile, "$($p.Id)")
    $p.Id
}

function Stop-M4Step2Watcher {
    [IO.File]::WriteAllText($step2WatchStop, (NowIso))
    if (Test-Path -LiteralPath $step2WatchPidFile -PathType Leaf) {
        $wpid = [int](Get-Content -LiteralPath $step2WatchPidFile -Raw).Trim()
        $cim = Get-CimInstance Win32_Process -Filter "ProcessId = $wpid" -ErrorAction SilentlyContinue
        if ($cim -and "$($cim.CommandLine)" -match 'ui-m4\.ps1' -and "$($cim.CommandLine)" -match 'watch-step2') {
            $p = Get-Process -Id $wpid -ErrorAction SilentlyContinue
            if ($p -and -not $p.WaitForExit(10000)) {
                $cim2 = Get-CimInstance Win32_Process -Filter "ProcessId = $wpid" -ErrorAction SilentlyContinue
                if ($cim2 -and "$($cim2.CommandLine)" -match 'ui-m4\.ps1' -and "$($cim2.CommandLine)" -match 'watch-step2') {
                    Stop-Process -Id $wpid -Force -ErrorAction SilentlyContinue
                }
            }
        }
    }
    if (Test-Path -LiteralPath $step2WatchFile -PathType Leaf) { return (Read-M4Json $step2WatchFile) }
    return $null
}

$emitContinue = $false
$forcedSubRx = '^Forced scan\s*\u00b7\s*\d+\s+items?$'
$recordStateRx = '^([1-9]\d*)\s+of\s+(\d+)\s+programs?\s+recorded(?:\s*\u00b7\s*last on\b.*)?$'
$windowsRefusal = 'This is a Windows folder or a folder Purge protects, so it cannot be force removed.'

if ($Phase -eq 'watch-step2') {
    $seenList = New-Object 'System.Collections.Generic.List[string]'
    $errList = New-Object 'System.Collections.Generic.List[string]'
    $skippedText = ''
    $polls = 0
    $deadline = (Get-Date).AddSeconds(240)
    $doc = [ordered]@{ started = (NowIso); ended = $null; polls = 0; texts = @(); skipped_text = ''; errors = @() }
    $cachedWin = $null
    while ((Get-Date) -lt $deadline) {
        if (Test-Path -LiteralPath $step2WatchStop) { break }
        $polls++
        try {
            if (-not $cachedWin) {
                $proc = Get-Process -Name 'Purge' -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($proc) { $cachedWin = Get-E2eWindow $proc.Id 2 }
            }
            if ($cachedWin) {
                $s2 = Find-E2eById $cachedWin 'Step_2'
                if ($s2) {
                    $t = Get-M4ElementText $s2
                    if ($t -and -not $seenList.Contains($t)) {
                        [void]$seenList.Add($t)
                        if ($t -match 'Not run,\s*skipped') { $skippedText = $t }
                        $doc.polls = $polls
                        $doc.texts = @($seenList)
                        $doc.skipped_text = $skippedText
                        Write-JsonFile $doc $step2WatchFile
                    }
                }
            }
        } catch {
            $cachedWin = $null
            if ($errList.Count -lt 5) { [void]$errList.Add($_.Exception.Message) }
        }
        Start-Sleep -Milliseconds 200
    }
    $doc.ended = NowIso
    $doc.polls = $polls
    $doc.texts = @($seenList)
    $doc.skipped_text = $skippedText
    $doc.errors = @($errList)
    Write-JsonFile $doc $step2WatchFile
    exit 0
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
            $record.select = $row
            if (-not $row -or -not $row.ok) { throw "Could not select Notepad++ in Programs list: $($row.how)" }
            Start-Sleep -Milliseconds 500
            Invoke-M4MenuItem 'DMoreButton' 'Force remove'
            $null = Invoke-M4Control 'ForceUnderstandBox'
            # DialogPrimaryButton waits for ARM_DELAY after ForceUnderstandBox is ticked.
            $null = Invoke-M4Control 'DialogPrimaryButton' 30
            $record.watch_pid = Start-M4Step2Watcher
            $ps = Wait-M4BrokerPrompt $win 15
            $record.prompt_state = $ps
            if ($ps -eq 'continue-focused') { $emitContinue = $true }
            $record.program = 'Notepad++'
        }
        'forced-program-review' {
            $win = Get-M4PurgeWindow
            $script:capturedStep2 = ''
            try {
                $seen = Watch-E2eWindow $win {
                    $s2 = Find-E2eById $win 'Step_2'
                    if ($s2) {
                        $t = Get-M4ElementText $s2
                        if ($t -and $t -match 'Not run,\s*skipped') { $script:capturedStep2 = $t }
                    }
                    $texts = @(Get-E2eTexts $win)
                    if ($texts | Where-Object { $_ -match $forcedSubRx }) { return 'forced' }
                    $null
                } 240
            } finally {
                $watchRec = Stop-M4Step2Watcher
            }
            if ($seen.state -ne 'forced') { throw 'Leftovers page did not show Forced scan' }
            $texts = @(Get-E2eTexts $win)
            $subtitle = ($texts | Where-Object { $_ -match $forcedSubRx } | Select-Object -First 1)
            $step2Text = ''
            if ($script:capturedStep2) { $step2Text = $script:capturedStep2 }
            elseif ($watchRec -and $watchRec.skipped_text) { $step2Text = "$($watchRec.skipped_text)" }
            elseif ($watchRec -and @($watchRec.texts).Count) {
                $hit = @($watchRec.texts | Where-Object { $_ -match 'Not run,\s*skipped' } | Select-Object -First 1)
                if ($hit.Count) { $step2Text = "$($hit[0])" } else { $step2Text = "$(@($watchRec.texts)[-1])" }
            }
            $ticks = @(Read-M4Ticks)
            $ticked = @($ticks | Where-Object state -eq 'On')
            $record.forced_subtitle = "$subtitle"
            $record.forced_banner = ($subtitle -match $forcedSubRx)
            $record.step2_text = $step2Text
            $record.step2_skipped = ($step2Text -match 'Not run,\s*skipped')
            $record.step2_watch = $watchRec
            $record.initial_tick_count = $ticked.Count
            $record.total_rows = $ticks.Count
            if (-not $record.forced_banner -or -not $record.step2_skipped -or $ticks.Count -le 0 -or $ticked.Count -ne 0) {
                throw "Expected Step_2 skipped and Forced scan with >0 rows and 0 ticks; subtitle='$subtitle' step2='$step2Text' total=$($ticks.Count) ticked=$($ticked.Count)"
            }
            # Hand-tick exactly one file-system item belonging to Notepad++ (prefer leaf file; else folder with a file).
            $choice = $null
            $dirFallback = $null
            foreach ($r in @($ticks | Where-Object { $_.enabled })) {
                Show-M4LeftoverRow $r
                $p = Get-E2eName (Find-E2eById $win 'DPath')
                if (-not $p) { continue }
                if (Test-Path -LiteralPath $p -PathType Leaf) {
                    $choice = $r
                    $record.selected_path = $p
                    $record.hash_path = $p
                    $record.selected_sha256 = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash
                    break
                }
                if (-not $dirFallback -and (Test-Path -LiteralPath $p -PathType Container)) {
                    $firstFile = Get-ChildItem -LiteralPath $p -Recurse -File -Force -ErrorAction SilentlyContinue |
                        Sort-Object FullName | Select-Object -First 1
                    if ($firstFile) {
                        $dirFallback = [ordered]@{ row = $r; path = $p; hash_path = $firstFile.FullName; sha = (Get-FileHash -LiteralPath $firstFile.FullName -Algorithm SHA256).Hash }
                    }
                }
            }
            if (-not $choice -and $dirFallback) {
                $choice = $dirFallback.row
                $record.selected_path = $dirFallback.path
                $record.hash_path = $dirFallback.hash_path
                $record.selected_sha256 = $dirFallback.sha
            }
            if (-not $choice) { throw 'No movable file-system row found in forced scan of Notepad++' }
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
            $ps = Wait-M4BrokerPrompt $win 10 { (Get-E2eTexts $win) | Where-Object { $_ -like '*Purge security prompt*' } }
            $record.prompt_state = $ps
            if ($ps -eq 'continue-focused') { $emitContinue = $true }
        }
        'forced-program-history' {
            $win = Get-M4PurgeWindow
            $sel = Read-M4Json (Join-Path $out 'forced-program-selected.json')
            $openHist = (Wait-E2eElement { Find-E2eById $win 'OpenHistory' } 120 -Enabled).el
            if (-not $openHist) { throw 'Result page did not show OpenHistory' }
            $newSessions = @(Get-M2Sessions | Where-Object { $_ -notin @($sel.sessions_before) })
            if ($newSessions.Count -ne 1) { throw "Expected 1 new session after forced move, found $($newSessions.Count)" }
            $record.session = $newSessions[0]
            $record.selected_path = $sel.selected_path
            $record.file_gone_after_move = (-not (Test-Path -LiteralPath $sel.selected_path))
            if (-not $record.file_gone_after_move) {
                throw "Moved file is still present at $($sel.selected_path)"
            }
            $journalDir = Join-Path $out 'journals'
            $null = New-Item -ItemType Directory -Force -Path $journalDir
            $copied = @(Copy-M2Session $record.session $journalDir 'forced-program')
            $record.copied_session_files = $copied
            $repPath = Join-Path $journalDir 'forced-program-report.json'
            if (-not (Test-Path -LiteralPath $repPath -PathType Leaf)) { throw 'Missing copied forced-program-report.json' }
            $rep = Read-M4Json $repPath
            $repItems = @($rep.items | Where-Object { $null -ne $_ })
            $record.report_state = "$($rep.state)"
            $record.report_item_count = $repItems.Count
            if ($rep.state -ne 'Committed' -or $repItems.Count -ne 1 -or $repItems[0].outcome.kind -ne 'Done') {
                throw "Unexpected forced move report: state=$($rep.state) items=$($repItems.Count)"
            }
            if (-not (Invoke-E2eElement $openHist)) { throw 'Could not click OpenHistory' }
            $null = Invoke-M4Control 'RestoreAll' 30
            $ps = Wait-M4BrokerPrompt $win 15 { (Get-E2eTexts $win) | Where-Object { $_ -like '*Purge security prompt*' } }
            $record.prompt_state = $ps
            if ($ps -eq 'continue-focused') { $emitContinue = $true }
        }
        'forced-program-restore' {
            $win = Get-M4PurgeWindow
            $sel = Read-M4Json (Join-Path $out 'forced-program-selected.json')
            $hist = Read-M4Json (Join-Path $out 'forced-program-history.json')
            $hashPath = if ($sel.PSObject.Properties['hash_path'] -and $sel.hash_path) { "$($sel.hash_path)" } else { "$($sel.selected_path)" }
            $deadline = (Get-Date).AddSeconds(90)
            while ((Get-Date) -lt $deadline -and -not (Test-Path -LiteralPath $hashPath -PathType Leaf)) {
                Start-Sleep -Milliseconds 500
            }
            if (-not (Test-Path -LiteralPath $hashPath -PathType Leaf)) {
                throw "Restored file not found at $hashPath"
            }
            Start-Sleep -Seconds 2
            $restoredSha = (Get-FileHash -LiteralPath $hashPath -Algorithm SHA256).Hash
            $journalDir = Join-Path $out 'journals'
            $null = Copy-M2Session $hist.session $journalDir 'forced-program-restored'
            $record.selected_path = $sel.selected_path
            $record.hash_path = $hashPath
            $record.file_gone_after_move = [bool]$hist.file_gone_after_move
            $record.before_sha256 = $sel.selected_sha256
            $record.after_sha256 = $restoredSha
            $record.sha256_match = ($restoredSha -eq $sel.selected_sha256)
            if (-not $record.sha256_match) { throw 'Restored file SHA-256 mismatch' }
        }
        'forced-folder-submit-windows' {
            $win = Ensure-M4PurgeWindow
            $null = Invoke-M4Control 'NavPrograms'
            Invoke-M4MenuItem 'Commands' 'Force remove a folder'
            Set-M4TextField 'ForcePathField' 'C:\Windows'
            $box = Find-E2eById $win 'ForceUnderstandBox'
            if ($box -and (Get-E2eToggle $box) -ne 'On') { $null = Invoke-M4Control 'ForceUnderstandBox' }
            $null = Invoke-M4Control 'DialogPrimaryButton' 30
            $ps = Wait-M4BrokerPrompt $win 15 { Find-E2eById $win 'ForcePathError' }
            $record.prompt_state = $ps
            if ($ps -eq 'continue-focused') { $emitContinue = $true }
            $record.submitted_path = 'C:\Windows'
        }
        'forced-folder-check-windows' {
            $win = Get-M4PurgeWindow
            $errEl = (Wait-E2eElement { Find-E2eById $win 'ForcePathError' } 30).el
            $winErr = Get-E2eName $errEl
            $record.windows_folder_error = "$winErr"
            if ($record.windows_folder_error -ne $windowsRefusal) {
                throw "Unexpected Windows folder refusal: '$($record.windows_folder_error)'"
            }
            # Submit installed app folder (7-Zip) so the host can answer UAC if a new broker launches.
            Set-M4TextField 'ForcePathField' $InstalledAppDir
            $box = Find-E2eById $win 'ForceUnderstandBox'
            if ($box -and (Get-E2eToggle $box) -ne 'On') { $null = Invoke-M4Control 'ForceUnderstandBox' }
            $null = Invoke-M4Control 'DialogPrimaryButton' 30
            $ps = Wait-M4BrokerPrompt $win 15 { Find-E2eById $win 'ForcePathError' }
            $record.prompt_state = $ps
            if ($ps -eq 'continue-focused') { $emitContinue = $true }
            $record.submitted_path = $InstalledAppDir
        }
        'forced-folder-check-app' {
            $win = Get-M4PurgeWindow
            $winRec = Read-M4Json (Join-Path $out 'forced-folder-check-windows.json')
            $errEl = (Wait-E2eElement { Find-E2eById $win 'ForcePathError' } 30).el
            $appErr = Get-E2eName $errEl
            $record.windows_folder_error = "$($winRec.windows_folder_error)"
            $record.installed_app_error = "$appErr"
            if ($record.installed_app_error -notmatch '^This folder belongs to .*7-Zip.*, which is installed\. Use Uninstall\.$') {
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
            $ps = Wait-M4BrokerPrompt $win 15 { (Get-E2eTexts $win) | Where-Object { $_ -match '^Forced scan\b' } }
            $record.prompt_state = $ps
            if ($ps -eq 'continue-focused') { $emitContinue = $true }
            $record.portable_dir = $PortableDir
            $refSummary = [ordered]@{
                phase = 'forced-folder-refusals'
                time = (NowIso)
                ok = $true
                windows_folder_error = $record.windows_folder_error
                installed_app_error = $record.installed_app_error
                portable_dir = $PortableDir
            }
            Write-JsonFile $refSummary (Join-Path $out 'forced-folder-refusals.json')
        }
        'forced-folder-scan' {
            $win = Get-M4PurgeWindow
            $seen = Watch-E2eWindow $win {
                if ((Get-E2eTexts $win) | Where-Object { $_ -match $forcedSubRx }) { return 'forced' }
                $null
            } 240
            if ($seen.state -ne 'forced') { throw 'Portable folder scan did not show Forced scan' }
            $texts = @(Get-E2eTexts $win)
            $subtitle = ($texts | Where-Object { $_ -match $forcedSubRx } | Select-Object -First 1)
            $ticks = @(Read-M4Ticks)
            $ticked = @($ticks | Where-Object state -eq 'On')
            $expectedRowName = "Move $PortableDir"
            $folderRows = @($ticks | Where-Object { $_.name -ieq $expectedRowName })
            $record.forced_subtitle = "$subtitle"
            $record.forced_banner = ($subtitle -match $forcedSubRx)
            $record.initial_tick_count = $ticked.Count
            $record.total_rows = $ticks.Count
            $record.folder_row_count = $folderRows.Count
            $record.folder_row_found = ($folderRows.Count -eq 1)
            $record.folder_row_unticked = ($folderRows.Count -eq 1 -and $folderRows[0].state -eq 'Off')
            if (-not $record.forced_banner -or $ticked.Count -ne 0 -or -not $record.folder_row_unticked) {
                throw "Expected Forced scan with 0 ticks and exactly 1 unticked folder row '$expectedRowName'; subtitle='$subtitle' ticked=$($ticked.Count) folder_rows=$($folderRows.Count)"
            }
        }
        'external-record-start' {
            $win = Ensure-M4PurgeWindow
            $entries = @(UninstallEntries | Where-Object { $_.name -match '7-Zip' })
            $record.sevenzip_installed = ($entries.Count -gt 0)
            if (-not $record.sevenzip_installed) { throw '7-Zip must be installed before Record now' }
            $progId = ConvertTo-M4ProgramId "$($entries[0].key)"
            $fpName = Get-M4FingerprintFileName $progId
            if (-not $fpName) { throw "Could not derive fingerprint file name for $($entries[0].key)" }
            $fpPath = Join-Path (Join-Path $env:ProgramData 'Purge\fp') $fpName
            $record.sevenzip_key = "$($entries[0].key)"
            $record.sevenzip_program_id = $progId
            $record.sevenzip_fingerprint_path = $fpPath
            Write-JsonFile $record (Join-Path $out 'external-record-target.json')
            # Use Programs Commands -> "Record installed programs now" (app/programs.rs:622-629), which
            # starts recording and scrolls Settings directly to Anchor::Records so RecordStateText is in view.
            $null = Invoke-M4Control 'NavPrograms'
            Invoke-M4MenuItem 'Commands' 'Record installed programs now'
            $ps = Wait-M4BrokerPrompt $win 15 { Find-E2eById $win 'RecordCancelButton' }
            $record.prompt_state = $ps
            if ($ps -eq 'continue-focused') { $emitContinue = $true }
        }
        'external-record-wait' {
            $win = Get-M4PurgeWindow
            $target = Read-M4Json (Join-Path $out 'external-record-target.json')
            $done = Watch-E2eWindow $win {
                $btn = Find-E2eById $win 'RecordNowButton'
                if ($btn -and $btn.Current.IsEnabled) {
                    $st = Get-E2eName (Find-E2eById $win 'RecordStateText')
                    if ($st -and $st -match $recordStateRx -and (Test-Path -LiteralPath $target.sevenzip_fingerprint_path -PathType Leaf)) { return 'recorded' }
                }
                $null
            } 180
            if ($done.state -ne 'recorded') { throw 'Record now did not complete with recorded count and 7-Zip fingerprint' }
            $stText = Get-E2eName (Find-E2eById $win 'RecordStateText')
            $recCount = 0
            $totCount = 0
            if ($stText -match $recordStateRx) {
                $recCount = [int]$Matches[1]
                $totCount = [int]$Matches[2]
            }
            $fpExists = Test-Path -LiteralPath $target.sevenzip_fingerprint_path -PathType Leaf
            $record.sevenzip_installed = [bool]$target.sevenzip_installed
            $record.sevenzip_program_id = $target.sevenzip_program_id
            $record.sevenzip_fingerprint_path = $target.sevenzip_fingerprint_path
            $record.sevenzip_fingerprint_present = $fpExists
            $record.record_state_text = "$stText"
            $record.recorded_count = $recCount
            $record.total_programs = $totCount
            if ($recCount -lt 1 -or -not $fpExists) {
                throw "Record now did not record 7-Zip: state='$stText' fp_exists=$fpExists"
            }
            $record.ok = $true
            Write-JsonFile $record (Join-Path $out 'external-record.json')
        }
        'external-vendor-uninstall' {
            $entries = @(UninstallEntries | Where-Object { $_.name -match '7-Zip' })
            if (-not $entries.Count) { throw '7-Zip is not installed for external uninstall' }
            $guid = if ($entries[0].msi) { "$($entries[0].msi)" } else { ($entries[0].key -split '\\')[-1] }
            $p = Start-Process msiexec.exe -ArgumentList "/x $guid /qn /norestart" -Wait -PassThru
            if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) { throw "msiexec /x $guid exited $($p.ExitCode)" }
            Start-Sleep -Seconds 2
            $after = @(UninstallEntries | Where-Object { $_.name -match '7-Zip' })
            $record.uninstalled_guid = $guid
            $record.exit_code = $p.ExitCode
            $record.removed_from_arp = ($after.Count -eq 0)
            if (-not $record.removed_from_arp) { throw '7-Zip is still present in ARP after vendor uninstall' }
        }
        'assist-offline-setup' {
            # Written before external-open restarts Purge so PurgeApp::new loads it at startup (app.rs:593).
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
        'external-open' {
            # Restart Purge so startup inventory.changes computes the Removed group AND loads assistant-settings.json.
            $win = Ensure-M4PurgeWindow -Restart
            $null = Invoke-M4Control 'NavPrograms'
            $nameEl = (Wait-E2eElement {
                $win.FindAll([Windows.Automation.TreeScope]::Descendants, [Windows.Automation.Condition]::TrueCondition) |
                    Where-Object { $_.Current.AutomationId -cmatch '^RemovedName(?:_\d+)?$' -and $_.Current.Name -match '7-Zip' } |
                    Select-Object -First 1
            } 45).el
            if (-not $nameEl) { throw 'RemovedName matching 7-Zip not found in Removed group' }
            $nameId = $nameEl.Current.AutomationId
            $checkId = Get-M4RemovedCheckId $nameId
            if (-not $checkId) { throw "Could not map $nameId to RemovedCheck id" }
            $btn = (Wait-E2eElement { Find-E2eById $win $checkId } 20 -Enabled).el
            if (-not $btn) { throw "$checkId ('Review leftovers') not found in Removed group" }
            $record.removed_program_name = Get-E2eName $nameEl
            $record.removed_name_id = $nameId
            $record.removed_button_id = $checkId
            $record.removed_button_name = Get-E2eName $btn
            if ($record.removed_button_name -ne 'Review leftovers') {
                throw "Expected $checkId label 'Review leftovers', got '$($record.removed_button_name)'"
            }
            if (-not (Invoke-E2eElement $btn)) { throw "Could not invoke $checkId" }
            # Fresh Purge process shows the first-elevation Continue dialog before UAC.
            $ps = Wait-M4BrokerPrompt $win 15
            $record.prompt_state = $ps
            if ($ps -eq 'continue-focused') { $emitContinue = $true }
        }
        'external-review' {
            $win = Get-M4PurgeWindow
            $unRec = Read-M4Json (Join-Path $out 'external-vendor-uninstall.json')
            $seen = Watch-E2eWindow $win {
                $texts = @(Get-E2eTexts $win)
                if (Test-E2eSaid $texts 'Removed outside Purge.') { return 'external' }
                $null
            } 240
            if ($seen.state -ne 'external') { throw 'External scan bar did not read "Removed outside Purge."' }
            $texts = @(Get-E2eTexts $win)
            $barText = ($texts | Where-Object { $_ -ceq 'Removed outside Purge.' -or $_.StartsWith('Removed outside Purge. ', [StringComparison]::Ordinal) } | Select-Object -First 1)
            $ticks = @(Read-M4Ticks)
            $ticked = @($ticks | Where-Object state -eq 'On')
            $tickedPaths = New-Object 'System.Collections.Generic.List[string]'
            $outside = New-Object 'System.Collections.Generic.List[string]'
            foreach ($r in $ticked) {
                Show-M4LeftoverRow $r
                $p = Get-E2eName (Find-E2eById $win 'DPath')
                if (-not $p) { $p = ($r.name -replace '^Move\s+', '') }
                [void]$tickedPaths.Add($p)
                if (-not (Test-M4SevenZipTruthPath $p "$($unRec.uninstalled_guid)")) {
                    [void]$outside.Add($p)
                }
            }
            $record.external_bar = $true
            $record.external_bar_text = "$barText"
            $record.total_rows = $ticks.Count
            $record.ticked_count = $ticked.Count
            $record.ticked_paths = @($tickedPaths)
            $record.outside_truth_paths = @($outside)
            $record.outside_truth_ticked = $outside.Count
            if ($outside.Count -gt 0) { throw "Ticked item outside 7-Zip truth: $($outside[0])" }
        }
        'assist-offline-ask' {
            $win = Get-M4PurgeWindow
            $before = @(Read-M4Ticks | ForEach-Object { "$($_.id)=$($_.state)" })
            if ($before.Count -eq 0) { throw 'Expected leftover rows before offline assistant check' }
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
            # Plant a folder inside 7-Zip's install root (verified gone in Flow 3), matching
            # crates/purge-scan/tests/probe/main.rs:171-195 (InsideInstallRoot -> Band::Likely, unticked).
            $probeDir = Join-Path $env:ProgramFiles '7-Zip\PurgeRigProbe'
            $null = New-Item -ItemType Directory -Force -Path $probeDir
            [IO.File]::WriteAllText((Join-Path $probeDir 'probe.txt'), 'probe', (New-Object Text.UTF8Encoding($false)))
            $answerPath = Join-Path $out 'scripted-answer.json'
            # Model wire schema checked by crates/purge-assist/src/check.rs:247-261 and prompt.rs:248-254.
            $scripted = [ordered]@{
                opinions = @()
                places = @(
                    [ordered]@{ kind = 'dir'; base = '%PROGRAMFILES%'; rest = @('7-Zip', 'PurgeRigProbe'); reason = 'other' }
                    [ordered]@{ kind = 'key'; base = 'HKLM\SOFTWARE'; rest = @('Microsoft', 'Windows', 'CurrentVersion', 'Run'); reason = 'registration' }
                )
                warnings = @()
                answer = $null
            }
            Write-JsonFile $scripted $answerPath
            $prov = Start-M4LoopbackProvider -ProviderScript 'C:\cr\guest\ui-run-provider.ps1' -OutDir $out -AnswerFile $answerPath -TimeoutSec 60
            $record.probe_dir = $probeDir
            $record.answer_file = $answerPath
            $record.provider_pid = $prov.pid
            $record.provider_start_ms = $prov.elapsed_ms
        }
        'assist-suggest-ask' {
            $win = Get-M4PurgeWindow
            # Invoke Task::Look ("Suggest places to check", screens/assist.rs:768); check.rs:126-134 accepts places only for Look.
            $null = Invoke-M4Control 'AssistLookButton'
            $send = (Wait-E2eElement {
                $b = Find-E2eById $win 'DialogPrimaryButton'
                if ((Get-E2eName $b) -in 'Send to Purge VM rig fake provider', 'Send request') { $b }
            } 15 -Enabled).el
            if (-not $send -or -not (Invoke-E2eElement $send)) { throw 'Could not confirm scripted assistant Look request' }
            $stageRx = '^Response available\s*\u00b7\s*1 added unchecked\s*\u00b7\s*1 refused$'
            $seen = Watch-E2eWindow $win {
                $el = $win.FindAll([Windows.Automation.TreeScope]::Descendants, [Windows.Automation.Condition]::TrueCondition) |
                    Where-Object { $_.Current.AutomationId -cmatch '^AssistRequestStage_\d+$' -and $_.Current.Name -match $stageRx } |
                    Select-Object -First 1
                if ($el) { return 'done' }
                $null
            } 60
            if ($seen.state -ne 'done') { throw 'Assistant Look request did not settle on 1 added unchecked and 1 refused' }
            $stageEl = $win.FindAll([Windows.Automation.TreeScope]::Descendants, [Windows.Automation.Condition]::TrueCondition) |
                Where-Object { $_.Current.AutomationId -cmatch '^AssistRequestStage_\d+$' -and $_.Current.Name -match $stageRx } |
                Select-Object -First 1
            $ticks = @(Read-M4Ticks)
            $aiRow = $ticks | Where-Object { $_.name -match '(?i)7-Zip\\PurgeRigProbe$' } | Select-Object -First 1
            $badgeEl = if ($aiRow) { Find-E2eById $win "AssistBadge_$($aiRow.n)" } else { $null }
            $badgeLabel = if ($badgeEl) { Get-E2eName $badgeEl } else { '' }
            $refusedInLeftovers = (@($ticks | Where-Object { $_.name -match '(?i)CurrentVersion\\Run' }).Count -gt 0)
            $refusedCard = $win.FindAll([Windows.Automation.TreeScope]::Descendants, [Windows.Automation.Condition]::TrueCondition) |
                Where-Object { $_.Current.AutomationId -cmatch '^AssistCard_\d+$' -and $_.Current.Name -match '(?s)^Refused\b.*CurrentVersion\\Run' } |
                Select-Object -First 1
            $refusedText = if ($refusedCard) { Get-E2eName $refusedCard } else { '' }
            $record.request_stage = Get-E2eName $stageEl
            $record.accepted_found = ($null -ne $aiRow)
            $record.accepted_unticked = ($null -ne $aiRow -and $aiRow.state -eq 'Off')
            $record.suggested_badge = "$badgeLabel"
            $record.suggested_mark_present = ($badgeLabel -ceq 'Suggested')
            $record.refused_in_leftovers = $refusedInLeftovers
            $record.refused_card_text = "$refusedText"
            $record.refused_shown = (-not $refusedInLeftovers -and ($refusedText -match '(?s)^Refused\b.*CurrentVersion\\Run'))
            $record.provider = Read-M4Json (Join-Path $out 'provider.json')
            if (-not $record.accepted_unticked -or -not $record.suggested_mark_present -or -not $record.refused_shown -or $record.provider.requests -ne 1) {
                throw "Assistant suggestion verification failed: found=$($record.accepted_found) badge='$badgeLabel' refused='$refusedText' in_leftovers=$refusedInLeftovers req=$($record.provider.requests)"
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
            $record.sessions_before = @(Get-M2Sessions)
            $record.ticked_id = $st.accepted_id
            $record.ticked_count = $finalTicks.Count
            $null = Invoke-M4Control 'MoveButton'
            $ps = Wait-M4BrokerPrompt $win 10 { (Get-E2eTexts $win) | Where-Object { $_ -like '*Purge security prompt*' } }
            $record.prompt_state = $ps
            if ($ps -eq 'continue-focused') { $emitContinue = $true }
        }
        'assist-suggest-consent' {
            $dialog = Read-M4Json 'C:\cr\out\m3-e2e\7zip\dialog-plan.json'
            $record.dialog = $dialog
            $hasMark = [bool](($dialog | ConvertTo-Json -Depth 6) -match 'suggested by the assistant')
            $record.consent_shows_assistant_mark = $hasMark
            if (-not $hasMark) { throw 'Consent dialog did not show "suggested by the assistant"' }
        }
        'assist-suggest-cancelled' {
            $win = Get-M4PurgeWindow
            $tickRec = Read-M4Json (Join-Path $out 'assist-suggest-tick.json')
            $seen = Watch-E2eWindow $win {
                if (Test-E2eSaid (Get-E2eTexts $win) 'Nothing was moved: the prompt was cancelled.') { return 'cancelled' }
                $null
            } 30
            $newSessions = @(Get-M2Sessions | Where-Object { $_ -notin @($tickRec.sessions_before) })
            $probeFile = Join-Path $env:ProgramFiles '7-Zip\PurgeRigProbe\probe.txt'
            $prov = Read-M4Json (Join-Path $out 'provider.json')
            $record.cancelled_bar_seen = ($seen.state -eq 'cancelled')
            $record.sessions_new_count = $newSessions.Count
            $record.probe_file_intact = (Test-Path -LiteralPath $probeFile -PathType Leaf)
            $record.provider_requests = [int]$prov.requests
            if (-not $record.cancelled_bar_seen -or $newSessions.Count -ne 0 -or -not $record.probe_file_intact -or $record.provider_requests -ne 1) {
                throw "Expected cancelled consent with 0 new sessions and probe intact; bar=$($record.cancelled_bar_seen) sessions=$($newSessions.Count) req=$($record.provider_requests)"
            }
        }
        'close' {
            $proc = Get-Process -Name 'Purge' -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($proc) {
                $null = $proc.CloseMainWindow()
                if (-not $proc.WaitForExit(8000)) { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue }
            }
            Unregister-ScheduledTask -TaskName 'PurgeRigM4Ui' -Confirm:$false -ErrorAction SilentlyContinue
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
if ($emitContinue) { 'UIM4 CONTINUE' }
"UIM4 OK $Phase"
