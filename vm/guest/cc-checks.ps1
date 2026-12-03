<#
  Purge rig, consent checks 1 (docs\VM_CONSENT_CHECKS.md): the guest side of the checks that need no consent dialog.
  Windows PowerShell 5.1, run elevated by C:\cr\agent.ps1, one job per phase; the host driver is vm\rig-consent-checks.ps1.
  Result lines start with "CC ". Outputs are under C:\cr\out\cc\ and packed by phase pack to C:\cr\out\cc.zip.

    probe                 what the guest has: build, language list, keyboard layouts with an IME file and whether the file
                          is there, the IME folders, language capabilities, a network check, the display adapter and monitors
    sd-dump -Tag <t>      LOGONUI SessionData (every subkey: each value name, type and data), the IdentityStore cache entry
                          the broker reads, Volatile Environment, the account (SID, Get-LocalUser, Win32_UserAccount,
                          Win32_ComputerSystem, join state) -> sessiondata-<t>.json
    sd-setname -Tag <full name>  net user <current user> /fullname:<Tag with _ for blanks>: the display name differs from
                          the account name before the next sign-in
    sd-probe-types        a second local account with another full name, created and removed again, to show what a different
                          account looks like in the registry facts that need no sign-in (IdentityStore is only written at
                          sign-in, so this records only what exists without one)
    pack                  zip C:\cr\out\cc to C:\cr\out\cc.zip
#>
param(
    [Parameter(Mandatory)] [ValidateSet('probe', 'sd-dump', 'sd-setname', 'sd-probe-types', 'ime-setup', 'ime-check', 'pack')] [string] $Phase,
    [string] $Tag = ''
)
$ErrorActionPreference = 'Continue'
$Out = 'C:\cr\out\cc'
New-Item -ItemType Directory -Force $Out | Out-Null
$LogFile = Join-Path $Out 'cc.log'
function Log([string]$M) { ('[{0}] {1}' -f (Get-Date -Format 'HH:mm:ss'), $M) | Out-File -FilePath $LogFile -Append -Encoding utf8 }
function Save-Json($Obj, [string]$Name, [int]$Depth = 8) {
    $p = Join-Path $Out $Name
    [IO.File]::WriteAllText($p, (ConvertTo-Json $Obj -Depth $Depth), (New-Object Text.UTF8Encoding($false)))
}
if ($Tag -and $Tag -notmatch '^[A-Za-z0-9_.-]+$') { throw "bad tag '$Tag'" }

. C:\cr\guest\ccime.ps1

function Get-ValueDump([string]$Path) {
    # Every value of one key: name, kind, data (binary as hex, capped).
    $k = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $k) { return $null }
    $vals = [ordered]@{}
    foreach ($n in $k.GetValueNames()) {
        $kind = $k.GetValueKind($n).ToString()
        $v = $k.GetValue($n, $null, 'DoNotExpandEnvironmentNames')
        if ($v -is [byte[]]) { $v = ((@($v | Select-Object -First 64) | ForEach-Object { $_.ToString('x2') }) -join '') }
        $name = $(if ($n -eq '') { '(Default)' } else { $n })
        $vals[$name] = [ordered]@{ kind = $kind; data = $v }
    }
    $vals
}

switch ($Phase) {
    'probe' {
        $rec = [ordered]@{ t = (Get-Date).ToString('o') }
        $os = Get-CimInstance Win32_OperatingSystem
        $rec.os = [ordered]@{ caption = $os.Caption; build = $os.BuildNumber; version = $os.Version; ui_culture = (Get-UICulture).Name; culture = (Get-Culture).Name }
        $rec.whoami = (& whoami.exe /user /fo csv /nh 2>&1) -join ' '
        $rec.language_list = @(try { Get-WinUserLanguageList | ForEach-Object { [ordered]@{ tag = $_.LanguageTag; input_methods = @($_.InputMethodTips) } } } catch { "error: $($_.Exception.Message)" })
        $rec.preload = Get-ValueDump 'HKCU:\Keyboard Layout\Preload'
        $rec.substitutes = Get-ValueDump 'HKCU:\Keyboard Layout\Substitutes'
        # Installed layouts that name an IME file (the Win32 IME the scorer's -RequireImeLayout wants).
        $kl = 'HKLM:\SYSTEM\CurrentControlSet\Control\Keyboard Layouts'
        $rec.ime_layouts = @(Get-ChildItem $kl -ErrorAction SilentlyContinue | ForEach-Object {
            $p = Get-ItemProperty -LiteralPath $_.PSPath
            if ($p.'IME File') {
                $f = Join-Path $env:WINDIR "System32\$($p.'IME File')"
                [ordered]@{ klid = $_.PSChildName; text = $p.'Layout Text'; ime_file = $p.'IME File'; layout_file = $p.'Layout File'; ime_file_present = (Test-Path -LiteralPath $f) }
            }
        })
        $rec.ime_dirs = @(Get-ChildItem (Join-Path $env:WINDIR 'System32\IME') -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.Name + ' (' + @(Get-ChildItem $_.FullName -File -ErrorAction SilentlyContinue).Count + ' files)' })
        $rec.ime_files = @(Get-ChildItem (Join-Path $env:WINDIR 'System32') -Filter '*.ime' -File -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
        $rec.capabilities = @(try { Get-WindowsCapability -Online -ErrorAction Stop | Where-Object { $_.Name -match 'Language\.(Basic|Handwriting|OCR|Speech|TextToSpeech|Fonts)~~~(ja-JP|zh-CN)' -or $_.Name -match 'InputMethod' } | ForEach-Object { "$($_.Name) $($_.State)" } } catch { "error: $($_.Exception.Message)" })
        $rec.installed_language = @(try { Get-InstalledLanguage | ForEach-Object { "$($_.LanguageId) $($_.LanguagePacks)" } } catch { "error: $($_.Exception.Message)" })
        $net = $null
        try { $r = Invoke-WebRequest -UseBasicParsing -Uri 'https://www.microsoft.com' -TimeoutSec 15; $net = "http $($r.StatusCode)" } catch { $net = "error: $($_.Exception.Message)" }
        $rec.network = $net
        $rec.wu_policy = Get-ValueDump 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
        $rec.wu_au_policy = Get-ValueDump 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
        $rec.adapters = @(Get-CimInstance Win32_VideoController | ForEach-Object { [ordered]@{ name = $_.Name; driver = $_.DriverVersion; mode = "$($_.CurrentHorizontalResolution)x$($_.CurrentVerticalResolution)" } })
        $rec.monitors = @(Get-CimInstance Win32_DesktopMonitor | ForEach-Object { [ordered]@{ name = $_.Name; id = $_.PNPDeviceID; w = $_.ScreenWidth; h = $_.ScreenHeight } })
        $rec.logpixels = Get-ValueDump 'HKCU:\Control Panel\Desktop'
        $rec.per_monitor = Get-ValueDump 'HKCU:\Control Panel\Desktop\PerMonitorSettings'
        Save-Json $rec 'probe.json' 10
        "CC PROBE OK build=$($os.BuildNumber) langs=$(@($rec.language_list).Count) ime_layouts=$(@($rec.ime_layouts).Count) ime_present=$(@($rec.ime_layouts | Where-Object { $_.ime_file_present }).Count) net='$net' adapters=$((@($rec.adapters | ForEach-Object { $_.name })) -join ',')"
    }
    'sd-dump' {
        $sid = ([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
        $rec = [ordered]@{ t = (Get-Date).ToString('o'); tag = $Tag; sid = $sid; user = [Security.Principal.WindowsIdentity]::GetCurrent().Name; computer = $env:COMPUTERNAME }
        $rec.boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')
        $sd = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI\SessionData'
        $rec.session_data_key_present = (Test-Path -LiteralPath $sd)
        $rec.session_data = @(Get-ChildItem -LiteralPath $sd -ErrorAction SilentlyContinue | ForEach-Object { [ordered]@{ key = $_.PSChildName; values = (Get-ValueDump $_.PSPath) } })
        $rec.logonui = Get-ValueDump 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI'
        $idc = "HKLM:\SOFTWARE\Microsoft\IdentityStore\Cache\$sid\IdentityCache\$sid"
        $rec.identity_cache_path = $idc
        $rec.identity_cache = Get-ValueDump $idc
        $rec.identity_cache_sids = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\IdentityStore\Cache' -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName })
        $rec.volatile_env = Get-ValueDump "Registry::HKEY_USERS\$sid\Volatile Environment"
        $rec.local_users = @(Get-LocalUser | ForEach-Object { [ordered]@{ name = $_.Name; full_name = $_.FullName; sid = $_.SID.Value; enabled = $_.Enabled; source = "$($_.PrincipalSource)" } })
        $rec.win32_useraccount = @(Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True" | ForEach-Object { [ordered]@{ name = $_.Name; full_name = $_.FullName; domain = $_.Domain; sid = $_.SID } })
        $cs = Get-CimInstance Win32_ComputerSystem
        $rec.computer_system = [ordered]@{ user_name = $cs.UserName; domain = $cs.Domain; part_of_domain = $cs.PartOfDomain }
        $rec.dsreg = @((& dsregcmd.exe /status 2>&1) | Where-Object { "$_" -match 'AzureAdJoined|DomainJoined|WorkplaceJoined|NgcSet|TenantName' } | ForEach-Object { "$_".Trim() })
        $rec.env = [ordered]@{ USERNAME = $env:USERNAME; USERDOMAIN = $env:USERDOMAIN; COMPUTERNAME = $env:COMPUTERNAME }
        $safe = $(if ($Tag) { $Tag } else { 'x' })
        Save-Json $rec "sessiondata-$safe.json" 10
        $first = @($rec.session_data) | Select-Object -First 1
        $names = $(if ($first -and $first.values) { @($first.values.Keys) -join ',' } else { 'none' })
        "CC SD-DUMP tag=$Tag sessions=$(@($rec.session_data).Count) first_values=$names identity_cache=$([bool]$rec.identity_cache) fullname='$(@($rec.local_users | Where-Object { $_.sid -eq $sid })[0].full_name)'"
    }
    'sd-setname' {
        $full = $Tag -replace '_', ' '
        $o = & net.exe user $env:USERNAME "/fullname:$full" 2>&1
        "CC SD-SETNAME user=$env:USERNAME fullname='$full' result='$($o -join ' ')'"
    }
    'sd-probe-types' {
        $rec = [ordered]@{ t = (Get-Date).ToString('o'); note = 'Microsoft and domain accounts cannot be set up on this VM (no sign-in to any real account); only local accounts exist.' }
        $rec.account_types_present = @(Get-LocalUser | ForEach-Object { "$($_.Name): $($_.PrincipalSource)" })
        $rec.join = @((& dsregcmd.exe /status 2>&1) | Where-Object { "$_" -match 'AzureAdJoined|DomainJoined' } | ForEach-Object { "$_".Trim() })
        Save-Json $rec 'sessiondata-types.json'
        "CC SD-TYPES OK $($rec.account_types_present -join '; ')"
    }
    'ime-setup' {
        $rec = Install-CcIme $Tag { param($m) Log $m }
        Save-Json $rec 'ime-setup.json' 10
        $tagWant = (Get-CcImeSpec $Tag).tag
        $ok = @(@($rec.after_set.language_list | ForEach-Object { $_.tag }) | Where-Object { "$_" -like "$($tagWant.Split('-')[0])*" }).Count -gt 0
        "CC IME-SETUP $(if ($ok) { 'OK' } else { 'FAIL' }) layout=$Tag capability=$(($rec.capability_after) -join '; ') steps=$(($rec.steps) -join ' | ')"
    }
    'ime-check' {
        $st = Get-CcImeState
        Save-Json $st "ime-check-$Tag.json" 8
        "CC IME-CHECK langs=$(($st.language_list | ForEach-Object { $_.tag }) -join ',') layouts=$(($st.notepad_layouts | ForEach-Object { $_.hkl + '/' + $_.ime_file }) -join ',')"
    }
    'pack' {
        $zip = 'C:\cr\out\cc.zip'
        Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue
        Compress-Archive -Path (Join-Path $Out '*') -DestinationPath $zip -Force
        "CC PACK OK $((Get-Item $zip).Length)"
    }
}
