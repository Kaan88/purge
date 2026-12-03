# Purge rig, consent checks 1: an IME keyboard layout for the guest user (dot-sourced by cc-checks.ps1 and m3-sec.ps1).
# Windows PowerShell 5.1, elevated. The rig's guest user is the same account the agent runs as, so the language list set
# here is the one the next sign-in (the autologon after a restart) starts its session with, and so the one a broker
# started with "runas" gets on its consent thread.

Add-Type -Namespace CcIme -Name Native -MemberDefinition @'
[DllImport("user32.dll")] public static extern IntPtr GetKeyboardLayout(uint thread);
[DllImport("imm32.dll", CharSet = CharSet.Unicode)] public static extern uint ImmGetIMEFileName(IntPtr layout, System.Text.StringBuilder name, uint capacity);
'@ -ErrorAction SilentlyContinue

# Tag -> Windows language tag and the input method tip of its IME.
function Get-CcImeSpec([string]$Layout) {
    switch ($Layout) {
        'ja' { [ordered]@{ tag = 'ja-JP'; tip = '0411:E0010411'; klid = 'E0010411'; name = 'Japanese (Microsoft IME)' } }
        'zh' { [ordered]@{ tag = 'zh-CN'; tip = '0804:{81D4E9C9-1D3B-41BC-9E6C-4B40BF79E35E}{FA550B04-5AD7-411F-A5AC-CA038EC515D7}'; klid = 'E00E0804'; name = 'Chinese Simplified (Microsoft Pinyin)' } }
        default { throw "unknown IME layout '$Layout' (ja or zh)" }
    }
}

# The layout and IME file of the threads of one process (a window's thread is where the layout lives).
function Get-CcProcessLayouts([int]$ProcessId) {
    $p = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
    if (-not $p) { return @() }
    @($p.Threads | ForEach-Object {
        $h = [CcIme.Native]::GetKeyboardLayout([uint32]$_.Id)
        $sb = New-Object System.Text.StringBuilder 260
        $f = $(if ($h -ne [IntPtr]::Zero -and [CcIme.Native]::ImmGetIMEFileName($h, $sb, 260) -ne 0) { $sb.ToString() } else { '' })
        [ordered]@{ tid = $_.Id; hkl = $h.ToInt64().ToString('X'); ime_file = $f }
    } | Group-Object { "$($_.hkl)|$($_.ime_file)" } | ForEach-Object { $x = $_.Group[0]; $x.threads = $_.Count; $x })
}

# What a new GUI process in this session gets: the layout of its threads.
function Get-CcImeState {
    $st = [ordered]@{ t = (Get-Date).ToString('o') }
    $st.language_list = @(Get-WinUserLanguageList | ForEach-Object { [ordered]@{ tag = $_.LanguageTag; input_methods = @($_.InputMethodTips) } })
    $st.preload = @((Get-Item 'HKCU:\Keyboard Layout\Preload' -ErrorAction SilentlyContinue).GetValueNames() | ForEach-Object { "$_=" + (Get-ItemProperty 'HKCU:\Keyboard Layout\Preload').$_ })
    $st.default_override = $(try { "$(Get-WinDefaultInputMethodOverride)" } catch { "error: $($_.Exception.Message)" })
    $np = Start-Process -FilePath (Join-Path $env:WINDIR 'System32\notepad.exe') -PassThru
    Start-Sleep -Seconds 4
    $st.notepad_layouts = @(Get-CcProcessLayouts $np.Id)
    Get-Process -Name notepad -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    $st
}

# Adds the language (the Windows download when the language features are missing), puts its IME first and makes it the
# default input method. The caller restarts the guest. Returns a record.
function Install-CcIme([string]$Layout, [scriptblock]$Log) {
    $s = Get-CcImeSpec $Layout
    $rec = [ordered]@{ layout = $Layout; spec = $s; steps = @() }
    $rec.before = Get-CcImeState
    $cap = @(Get-WindowsCapability -Online -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "Language.Basic~~~$($s.tag)*" } | ForEach-Object { "$($_.Name) $($_.State)" })
    $rec.capability_before = $cap
    if ($cap -match 'NotPresent') {
        & $Log "  Install-Language $($s.tag) (download; can take minutes)"
        $t0 = Get-Date
        try {
            $r = Install-Language -Language $s.tag -ErrorAction Stop
            $rec.steps += "Install-Language: $($r.Status) $($r.Message) after $([int]((Get-Date) - $t0).TotalSeconds) s"
        } catch { $rec.steps += "Install-Language error: $($_.Exception.Message)"; & $Log "  Install-Language error: $($_.Exception.Message)" }
    }
    $rec.capability_after = @(Get-WindowsCapability -Online -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "Language.Basic~~~$($s.tag)*" } | ForEach-Object { "$($_.Name) $($_.State)" })
    try {
        $new = New-WinUserLanguageList -Language $s.tag
        $list = New-Object 'System.Collections.Generic.List[Microsoft.InternationalSettings.Commands.WinUserLanguage]'
        $list.Add($new[0])
        foreach ($l in (Get-WinUserLanguageList)) { if ($l.LanguageTag -ne $s.tag) { $list.Add($l) } }
        Set-WinUserLanguageList -LanguageList $list -Force -ErrorAction Stop
        $rec.steps += 'Set-WinUserLanguageList: the IME language first'
    } catch { $rec.steps += "Set-WinUserLanguageList error: $($_.Exception.Message)"; & $Log "  Set-WinUserLanguageList error: $($_.Exception.Message)" }
    try { Set-WinDefaultInputMethodOverride -InputTip $s.tip -ErrorAction Stop; $rec.steps += "Set-WinDefaultInputMethodOverride $($s.tip)" }
    catch { $rec.steps += "Set-WinDefaultInputMethodOverride error: $($_.Exception.Message)" }
    $rec.after_set = [ordered]@{
        language_list = @(Get-WinUserLanguageList | ForEach-Object { [ordered]@{ tag = $_.LanguageTag; input_methods = @($_.InputMethodTips) } })
        preload = @((Get-Item 'HKCU:\Keyboard Layout\Preload' -ErrorAction SilentlyContinue).GetValueNames() | ForEach-Object { "$_=" + (Get-ItemProperty 'HKCU:\Keyboard Layout\Preload').$_ })
    }
    $rec
}
