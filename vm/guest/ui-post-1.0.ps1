param(
    [Parameter(Mandatory)][ValidatePattern('^(seed-1|record-quarantine|install-022|read-022|save-022|scale-(125|150)|page-(125|150)-(Programs|Uninstall|History|Settings)|close-scaling)$')][string]$Phase,
    [string]$Sha256,
    [string]$BaseSha
)
$ErrorActionPreference = 'Stop'
. C:\cr\guest\riglib.ps1
. C:\cr\guest\inno-setup.ps1
. C:\cr\guest\m3-e2e-ui.ps1
$ErrorActionPreference = 'Stop'
Initialize-E2eUia
$out = 'C:\cr\out\post-1.0'
$null = New-Item -ItemType Directory -Force $out
$appRoot = 'C:\Program Files\Purge'
$settings = Join-Path $env:LOCALAPPDATA 'Purge\assistant-settings.json'
$prefs = Join-Path $env:LOCALAPPDATA 'Purge\ui-settings.ini'
$dummy = 'purge-vm-post-release-dummy-key'
$profileName = 'Purge downgrade fixture'
$statePath = Join-Path $out 'seed-1.json'
$launchPath = Join-Path $out 'scaling-launch.json'
$record = [ordered]@{ phase = $Phase; ok = $false; time = (NowIso) }

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class PurgePostDesktop {
    [DllImport("user32.dll")] public static extern bool ShowWindowAsync(IntPtr hwnd, int command);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hwnd);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint flags, int x, int y, int data, IntPtr extra);
    [DllImport("user32.dll")] public static extern int GetDpiForWindow(IntPtr hwnd);
    [StructLayout(LayoutKind.Sequential)] struct Credential {
        public uint flags, type;
        public IntPtr target, comment;
        public System.Runtime.InteropServices.ComTypes.FILETIME written;
        public uint size;
        public IntPtr blob;
    }
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true, EntryPoint="CredReadW")]
    static extern bool CredRead(string target, uint type, uint flags, out IntPtr credential);
    [DllImport("advapi32.dll")] static extern void CredFree(IntPtr credential);
    public static bool MatchesKey(string target, string expected) {
        IntPtr ptr;
        if (!CredRead(target, 1, 0, out ptr)) return false;
        try {
            var c = (Credential)Marshal.PtrToStructure(ptr, typeof(Credential));
            var want = Encoding.ASCII.GetBytes(expected);
            if (c.size != want.Length) return false;
            for (int i = 0; i < want.Length; i++)
                if (Marshal.ReadByte(c.blob, i) != want[i]) return false;
            return true;
        } finally { CredFree(ptr); }
    }
}
"@

function Read-PostJson([string]$Path) { Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json }

function Find-PostControl([string]$Id, [switch]$Scroll) {
    $el = (Wait-E2eElement { Find-E2eById $win $Id } 3 -Enabled).el
    if (-not $el -and $Scroll) {
        $bounds = $win.Current.BoundingRectangle
        $null = [PurgePostDesktop]::SetCursorPos([int]($bounds.Left + $bounds.Width * 0.70), [int]($bounds.Top + $bounds.Height * 0.62))
        for ($step = 0; $step -lt 12 -and -not $el; $step++) {
            [PurgePostDesktop]::mouse_event(0x800, 0, 0, -120, [IntPtr]::Zero)
            $el = (Wait-E2eElement { Find-E2eById $win $Id } 1 -Enabled).el
        }
    }
    if (-not $el) { throw "UI control $Id is missing or disabled" }
    $el
}

function Invoke-PostControl([string]$Id, [switch]$Scroll) {
    $record.last_control = $Id
    Write-Host "POST CONTROL $Id"
    $el = Find-PostControl $Id -Scroll:$Scroll
    if (-not (Invoke-E2eElement $el)) { throw "Could not activate $Id" }
    Start-Sleep -Milliseconds 600
}

function Wait-PostTexts([string]$Pattern) {
    $deadline = (Get-Date).AddSeconds(15)
    do {
        $hits = @(Get-E2eTexts $win | Where-Object { $_ -match $Pattern })
        if ($hits.Count) { return $hits }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)
}

function Set-PostField([string]$Id, [string]$Text, [switch]$Scroll) {
    $record.last_control = $Id
    Write-Host "POST CONTROL $Id"
    $el = Find-PostControl $Id -Scroll:$Scroll
    $value = $null
    if ($Id -ne 'AssistKeyField' -and $el.TryGetCurrentPattern([Windows.Automation.ValuePattern]::Pattern, [ref]$value)) {
        $value.SetValue($Text)
    } else {
        $el.SetFocus()
        Add-Type -AssemblyName System.Windows.Forms
        Start-Sleep -Milliseconds 250
        [Windows.Forms.SendKeys]::SendWait('^a')
        [Windows.Forms.SendKeys]::SendWait($Text)
    }
}

function Stop-PostUi($Launch) {
    if ($Launch.pid) {
        $proc = Get-Process -Id ([int]$Launch.pid) -ErrorAction SilentlyContinue
        if ($proc -and $proc.Path -ieq "$appRoot\Purge.exe" -and
            $proc.StartTime.Ticks -eq [long]$Launch.process_ticks) {
            $null = $proc.CloseMainWindow()
            if (-not $proc.WaitForExit(10000)) { Stop-Process -Id $proc.Id -Force }
        }
    }
    Unregister-ScheduledTask -TaskName 'PurgeRigPostRelease' -Confirm:$false -ErrorAction SilentlyContinue
}

function Open-PostUi([string]$Page) {
    $launch = LaunchMedium -Exe "$appRoot\Purge.exe" -Arguments "--page $Page" -TaskName 'PurgeRigPostRelease'
    $proc = if ($launch.pid) { Get-Process -Id ([int]$launch.pid) -ErrorAction SilentlyContinue }
    $launchState = [ordered]@{ pid = $launch.pid; process_ticks = $(if ($proc) { $proc.StartTime.Ticks }) }
    try {
        $window = Get-E2eWindow ([int]$launch.pid) 30
        if (-not $window) { throw 'Installed Purge did not open a window' }
        $hwnd = [IntPtr]$window.Current.NativeWindowHandle
        $null = [PurgePostDesktop]::ShowWindowAsync($hwnd, 3)
        $null = [PurgePostDesktop]::SetForegroundWindow($hwnd)
        Start-Sleep -Milliseconds 700
        [pscustomobject]@{ launch = $launchState; win = $window }
    } catch {
        Stop-PostUi $launchState
        throw
    }
}

function Get-PostQuarantine {
    $selection = Read-PostJson 'C:\cr\out\ui-run\7zip-seed-selection.json'
    $sessions = @(Get-M2Sessions | Where-Object { $_ -notin @($selection.sessions) })
    if ($sessions.Count -ne 1 -or (Test-Path -LiteralPath $selection.path)) { throw 'Expected one new cleanup with the selected target moved' }
    $dir = Get-M2SessionDir $sessions[0]
    $reportPath = Join-Path $dir 'report.json'
    $report = Read-PostJson $reportPath
    $journal = @(Get-Content -LiteralPath (Join-Path $dir 'journal.jsonl') -Encoding UTF8 | ForEach-Object { ConvertFrom-Json $_ })
    $header = $journal | Where-Object rec -eq 'header' | Select-Object -First 1
    $intents = @($journal | Where-Object rec -eq 'intent')
    if ($header.engine_version -ne '1.0.0' -or $report.state -ne 'Committed' -or @($report.items).Count -ne 1 -or
        $report.items[0].outcome.kind -ne 'Done' -or $intents.Count -ne 1 -or $selection.files.Count -ne 1 -or
        $intents[0].inverse.kind -ne 'MoveBack' -or $intents[0].inverse.original_path -ne $selection.path) {
        throw 'Expected one committed quarantine file move from 1.0.0'
    }
    $quarantinePath = $intents[0].inverse.quarantine_path
    $sha = (Get-FileHash -LiteralPath $quarantinePath).Hash
    if ($sha -ne $selection.files[0].sha256) { throw 'Quarantine file digest differs from its original content' }
    [ordered]@{ session = $sessions[0]; original = $selection.path; quarantine = $quarantinePath; payload_sha256 = $sha
                report_sha256 = (Get-FileHash -LiteralPath $reportPath).Hash }
}

function Assert-PostQuarantine($Seed) {
    $current = Get-PostQuarantine
    foreach ($key in $current.Keys) {
        if ($current[$key] -ne $Seed.$key) { throw "Quarantine changed after downgrade: $key" }
    }
    $current
}

function Invoke-PostDisplayProbe([string[]]$Arguments) {
    $probe = Join-Path $out 'ccprobe.exe'
    if (-not (Test-Path -LiteralPath $probe)) {
        $compiler = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
        & $compiler /nologo /target:exe /platform:x64 /optimize "/out:$probe" '/r:System.Web.Extensions.dll' '/r:System.Windows.Forms.dll' '/r:System.Drawing.dll' 'C:\cr\guest\ccprobe.cs'
        if ($LASTEXITCODE -ne 0) { throw 'Could not compile the existing Windows display probe' }
    }
    $process = Start-Process -FilePath $probe -ArgumentList $Arguments -PassThru -Wait -WindowStyle Hidden
    if ($process.ExitCode -ne 0) { throw "Display probe $($Arguments[0]) failed: $($process.ExitCode)" }
}

$ui = $null
try {
    switch -Regex ($Phase) {
        '^seed-1$' {
            $ui = Open-PostUi 'settings'
            $win = $ui.win
            Invoke-PostControl 'ThemeChoice_3'
            $record.theme = @([IO.File]::ReadAllLines($prefs) | Where-Object { $_ -match '^(theme|design)=' })
            if ('theme=dark' -notin $record.theme -or 'design=standard' -notin $record.theme) { throw '1.0.0 did not save the Dark theme' }
            Invoke-PostControl 'SettingsSection_3'
            Invoke-PostControl 'AssistServiceBox' -Scroll
            Invoke-PostControl 'AssistProvider_2'
            Set-PostField 'AssistServiceNameField' $profileName
            $endpointAddress = 'http://127.0.0.1:11438'
            Set-PostField 'AssistAddressField' $endpointAddress
            Set-PostField 'AssistKeyField' $dummy -Scroll
            Set-PostField 'AssistModelBox' 'purge-vm-fixture-model' -Scroll
            Invoke-PostControl 'AssistUse' -Scroll
            $allow = Find-E2eById $win 'DialogPrimaryButton'
            if ((Get-E2eName $allow) -eq 'Allow') {
                $title = Get-E2eName (Find-E2eById $win 'DialogTitle')
                $texts = @(Get-E2eTexts $win)
                if ($title -notlike "*$profileName*" -or -not ($texts -like "*$endpointAddress*")) {
                    throw 'Assistant consent did not name the disposable service and loopback address'
                }
                Invoke-PostControl 'DialogPrimaryButton'
                $record.local_consent = $true
            }
            $deadline = (Get-Date).AddSeconds(15)
            # Not $profile: that is PowerShell's automatic variable (the profile path) when the file never appears.
            $savedSettings = $null
            do {
                if (Test-Path -LiteralPath $settings) { $savedSettings = Read-PostJson $settings; break }
                Start-Sleep -Milliseconds 400
            } while ((Get-Date) -lt $deadline)
            $endpoint = @($savedSettings.endpoints | Where-Object name -eq $profileName)
            if ($endpoint.Count -ne 1 -or -not $savedSettings.credential_profile -or -not $endpoint[0].has_key -or
                $endpoint[0].credential_id -notmatch '^profile-[a-f0-9]+/slot-') { throw '1.0 did not save the scoped Assistant profile' }
            $record.credential_target = 'Purge/assistant/' + $endpoint[0].credential_id
            $record.key_matches = [PurgePostDesktop]::MatchesKey($record.credential_target, $dummy)
            if (-not $record.key_matches -or (Get-Content -LiteralPath $settings -Raw).Contains($dummy)) {
                throw 'Dummy key was not stored exclusively in its Credential Manager target'
            }
            $record.settings_sha256 = (Get-FileHash -LiteralPath $settings).Hash
            Copy-Item -LiteralPath $settings -Destination (Join-Path $out 'assistant-settings-1.0.0.json')
        }
        '^record-quarantine$' {
            $record.quarantine = Get-PostQuarantine
        }
        '^install-022$' {
            $setup = 'C:\cr\ui-run\downgrade.exe'
            if ((Get-FileHash -LiteralPath $setup).Hash -ne $Sha256) { throw '0.2.2 setup hash mismatch' }
            $record.before_version = (Get-Item -LiteralPath "$appRoot\Purge.exe").VersionInfo.ProductVersion.Trim()
            if ($record.before_version -ne '1.0.0') { throw 'Expected 1.0.0 already installed' }
            $proc = Start-Native $setup (Get-RigInnoSilentArguments (Join-Path $out 'inno-0.2.2.log'))
            if (-not $proc.WaitForExit(600000)) { throw '0.2.2 setup exceeded ten minutes' }
            $record.exit = $proc.ExitCode
            if ($record.exit -ne 0) { throw "0.2.2 setup returned $($record.exit)" }
            $record.entries = @(UninstallEntries | Where-Object name -eq 'Purge')
            $record.installed_ui_sha256 = (Get-FileHash -LiteralPath "$appRoot\Purge.exe").Hash
            if ($record.entries.Count -ne 1 -or $record.entries[0].version -ne '0.2.2' -or
                $record.entries[0].loc.TrimEnd('\') -ne $appRoot -or $record.installed_ui_sha256 -ne $BaseSha) {
                throw '0.2.2 installer did not restore the original UI and single Installed apps entry'
            }
            foreach ($file in 'purge-engine.exe','purge-broker.exe','purge-mcp.exe') {
                if ((Get-Item -LiteralPath "$appRoot\$file").VersionInfo.ProductVersion.Trim() -ne '0.2.2') {
                    throw "Installed $file did not downgrade to 0.2.2"
                }
            }
        }
        '^read-022$' {
            $seed = Read-PostJson $statePath
            $ui = Open-PostUi 'settings'
            $win = $ui.win
            $theme = Find-PostControl 'ThemeChoice_3'
            $pattern = $null
            $record.dark_selected = $theme.TryGetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern, [ref]$pattern) -and $pattern.Current.IsSelected
            if (-not $record.dark_selected) { throw '0.2.2 did not select the saved Dark theme' }
            Invoke-PostControl 'OpenAssistantSettings'
            $null = Find-PostControl 'AssistModeOff'
            $record.assistant_text = @(Get-E2eTexts $win | Where-Object { $_ -match 'Assistant|service' })
            if ($record.assistant_text -like "*$profileName*") { throw '0.2.2 unexpectedly displays the 1.0 profile' }
            $record.settings_unchanged = (Get-FileHash -LiteralPath $settings).Hash -eq $seed.settings_sha256
            $record.key_matches = [PurgePostDesktop]::MatchesKey($seed.credential_target, $dummy)
            $record.quarantine = Assert-PostQuarantine (Read-PostJson (Join-Path $out 'record-quarantine.json')).quarantine
            if (-not ($record.settings_unchanged -and $record.key_matches)) { throw '0.2.2 startup changed the 1.0 Assistant profile or key' }
            Invoke-PostControl 'NavHistory'
            $record.history = @(Wait-PostTexts '7-Zip')
            if (-not $record.history.Count) { throw '0.2.2 did not display the 1.0 cleanup in History' }
            Invoke-PostControl 'NavVault'
            $record.vault = @(Wait-PostTexts '7-Zip')
            if (-not $record.vault.Count) { throw '0.2.2 did not display the 1.0 quarantine batch' }
        }
        '^save-022$' {
            $seed = Read-PostJson $statePath
            $ui = Open-PostUi 'settings'
            $win = $ui.win
            Invoke-PostControl 'OpenAssistantSettings'
            Invoke-PostControl 'AssistModeOff'
            $deadline = (Get-Date).AddSeconds(15)
            do {
                $record.settings_sha256 = (Get-FileHash -LiteralPath $settings).Hash
                if ($record.settings_sha256 -ne $seed.settings_sha256) { break }
                Start-Sleep -Milliseconds 400
            } while ((Get-Date) -lt $deadline)
            $old = Read-PostJson $settings
            $record.legacy_endpoints = @($old.endpoints | ForEach-Object name)
            $record.key_matches = [PurgePostDesktop]::MatchesKey($seed.credential_target, $dummy)
            $record.quarantine = Assert-PostQuarantine (Read-PostJson (Join-Path $out 'record-quarantine.json')).quarantine
            if ($record.settings_sha256 -eq $seed.settings_sha256 -or $old.credential_profile -or
                $profileName -in $record.legacy_endpoints -or -not $record.key_matches) {
                throw 'Expected a legacy settings overwrite while the original scoped key survived'
            }
            Copy-Item -LiteralPath $settings -Destination (Join-Path $out 'assistant-settings-0.2.2.json')
        }
        '^scale-(125|150)$' {
            $percent = [int]$Matches[1]
            $before = Join-Path $out "display-$percent-before.json"
            $after = Join-Path $out "display-$percent-after.json"
            Invoke-PostDisplayProbe @('displays', $before)
            $displays = Read-PostJson $before
            if (@($displays.displays).Count -ne 1) { throw 'Expected one guest display' }
            Invoke-PostDisplayProbe @('setscale', (Join-Path $out "setscale-$percent.json"), $displays.displays[0].gdi, "$percent")
            Start-Sleep -Seconds 3
            Invoke-PostDisplayProbe @('displays', $after)
            $record.displays = Read-PostJson $after
            $ui = Open-PostUi 'programs'
            $record.window_dpi = [PurgePostDesktop]::GetDpiForWindow([IntPtr]$ui.win.Current.NativeWindowHandle)
            if ($record.window_dpi -ne (96 * $percent / 100) -or $record.displays.monitors[0].scale_pct -ne $percent) {
                throw "Windows and Purge did not report the requested $percent% scale"
            }
            Write-JsonFile $ui.launch $launchPath
            $ui = $null
        }
        '^page-(125|150)-(Programs|Uninstall|History|Settings)$' {
            $percent = [int]$Matches[1]
            $page = $Matches[2]
            $launch = Read-PostJson $launchPath
            $win = Get-E2eWindow ([int]$launch.pid) 15
            if (-not $win) { throw 'Purge window was lost during the display walk' }
            $nav = @{ Programs = 'NavPrograms'; Uninstall = 'NavQueue'; History = 'NavHistory'; Settings = 'NavSettings' }
            Invoke-PostControl $nav[$page]
            $record.window_dpi = [PurgePostDesktop]::GetDpiForWindow([IntPtr]$win.Current.NativeWindowHandle)
            $r = $win.Current.BoundingRectangle
            $record.bounds = @{ x = $r.X; y = $r.Y; width = $r.Width; height = $r.Height }
            $record.texts = @(Get-E2eTexts $win)
            $marker = @{ Programs = 'ProgramList'; Uninstall = 'GoPrograms'; History = 'CheckInterrupted'; Settings = 'SettingsSection_1' }
            $pageControl = Find-E2eById $win $marker[$page]
            $record.page_marker = Get-E2eName $pageControl
            $record.page_marker_id = $marker[$page]
            if ($record.window_dpi -ne (96 * $percent / 100) -or -not $pageControl) {
                throw "The $page page or its requested DPI was not observed"
            }
        }
        '^close-scaling$' {
            if (Test-Path -LiteralPath $launchPath) {
                $launch = Read-PostJson $launchPath
                Stop-PostUi $launch
                Remove-Item -LiteralPath $launchPath
            }
        }
    }
    $record.ok = $true
} catch {
    $record.error = $_.Exception.Message
    Write-Warning $record.error
    throw
} finally {
    Write-Host "POST writing $Phase evidence"
    Write-JsonFile $record (Join-Path $out "$Phase.json") 8
    if ($ui -and $record.ok) {
        Write-Host "POST closing $Phase UI"
        Stop-PostUi $ui.launch
    }
    if ($record.ok) { "POST OK $Phase" }
}
