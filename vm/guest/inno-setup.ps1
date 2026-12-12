# Shared by the clean-install gate, the release-upgrade rig, and M4/M6 guest-built Inno Setup fixtures.
# Windows PowerShell 5.1 compatible, strict ASCII.

$RigInnoVersion = '6.7.4'
$RigInnoFile = 'innosetup-6.7.4.exe'
$RigInnoUrl = 'https://github.com/jrsoftware/issrc/releases/download/is-6_7_4/innosetup-6.7.4.exe'
$RigInnoSha256 = 'a549929319f9120716677c685535ca4671e4b937b5fdc87e2585f32d8eb30e8c'
$RigInnoSize = 10604576
$RigInnoSigner = 'Pyrsys B.V.'
$RigInnoVmComputers = @('INBOUND-WIN11-T', 'PURGE-CLEANPRO')

function Assert-RigInnoVm([string]$Name = "$env:COMPUTERNAME") {
    $n = "$Name".ToUpperInvariant()
    if ($RigInnoVmComputers -notcontains $n) {
        throw "inno-setup: computer '$n' is not a rig VM ($($RigInnoVmComputers -join ', ')); refusing to install Inno Setup"
    }
}

function Get-RigInnoSilentArguments([string]$Log) {
    "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG=`"$Log`""
}

function Get-RigInnoMetadata {
    [ordered]@{
        version = $RigInnoVersion
        file = $RigInnoFile
        url = $RigInnoUrl
        sha256 = $RigInnoSha256
        size = $RigInnoSize
        signer = $RigInnoSigner
    }
}

# Looks up ISCC.exe (Inno Setup 6 compiler). Checks $InstallDir first (default rig-owned C:\cr\tools\inno6),
# then standard Inno Setup 6 install paths, then PATH. Returns full path or $null.
function Find-RigInnoCompiler([string]$InstallDir = 'C:\cr\tools\inno6', [switch]$RequireUsable) {
    $candidates = New-Object System.Collections.ArrayList
    if ($InstallDir) { [void]$candidates.Add((Join-Path $InstallDir 'ISCC.exe')) }
    if (${env:ProgramFiles(x86)}) { [void]$candidates.Add((Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe')) }
    if ($env:ProgramFiles) { [void]$candidates.Add((Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe')) }
    if ($env:LOCALAPPDATA) { [void]$candidates.Add((Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe')) }
    $commands = @(Get-Command ISCC.exe -CommandType Application -All -ErrorAction SilentlyContinue)
    foreach ($cmd in $commands) { if ($cmd.Source) { [void]$candidates.Add($cmd.Source) } }
    foreach ($p in ($candidates | Select-Object -Unique)) {
        if ((Test-Path -LiteralPath $p -PathType Leaf) -and (-not $RequireUsable -or (Test-RigInnoCompiler $p))) {
            return $p
        }
    }
    $null
}

function Test-RigInnoCompiler([string]$Compiler) {
    $iss = Join-Path ([IO.Path]::GetTempPath()) ("rig-inno-$([guid]::NewGuid().ToString('N')).iss")
    try {
        Write-RigInnoScript -Path $iss -IssText @'
[Setup]
AppName=Purge rig compiler probe
AppVersion=1.0
DefaultDirName={autopf}\Purge rig compiler probe
Output=no
'@
        $null = Invoke-RigInnoCompile -IssPath $iss -Compiler $Compiler
        $true
    } catch {
        $false
    } finally {
        Remove-Item -LiteralPath $iss -Force -ErrorAction SilentlyContinue
    }
}

function Test-RigInnoInstaller([string]$Path) {
    (Test-Path -LiteralPath $Path -PathType Leaf) -and
        ((Get-FileHash -Algorithm SHA256 -LiteralPath $Path -ErrorAction Stop).Hash -eq $RigInnoSha256)
}

# Ensures Inno Setup 6 (ISCC.exe) is installed in the guest under $InstallDir (default C:\cr\tools\inno6, rig-owned).
# Verifies the official vendor installer SHA-256 against $RigInnoSha256 before running it.
function Install-RigInnoCompiler([string]$InstallDir = 'C:\cr\tools\inno6', [string]$InstDir = 'C:\cr\inst') {
    Assert-RigInnoVm
    $existing = Find-RigInnoCompiler $InstallDir -RequireUsable
    if ($existing) { return $existing }
    New-Item -ItemType Directory -Force $InstDir | Out-Null
    $installer = Join-Path $InstDir $RigInnoFile
    if ((Test-Path -LiteralPath $installer -PathType Leaf) -and -not (Test-RigInnoInstaller $installer)) {
        Remove-Item -LiteralPath $installer -Force
    }
    if (-not (Test-Path -LiteralPath $installer -PathType Leaf)) {
        if (Get-Command Fetch -CommandType Function -ErrorAction SilentlyContinue) {
            $null = Fetch @($RigInnoUrl) $RigInnoFile $InstDir
        } else {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -Uri $RigInnoUrl -OutFile $installer -UseBasicParsing
        }
    }
    if (-not (Test-Path -LiteralPath $installer -PathType Leaf)) {
        throw "inno-setup: installer missing after fetch: $installer"
    }
    $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $installer).Hash.ToLowerInvariant()
    if ($got -ne $RigInnoSha256) {
        Remove-Item -LiteralPath $installer -Force -ErrorAction SilentlyContinue
        throw "inno-setup: $RigInnoFile sha256 $got != pinned $RigInnoSha256"
    }
    New-Item -ItemType Directory -Force $InstallDir | Out-Null
    $log = Join-Path $InstallDir 'inno-install.log'
    $args = "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP- /NOICONS /DIR=`"$InstallDir`" /LOG=`"$log`""
    $p = Start-Process -FilePath $installer -ArgumentList $args -PassThru -Wait -WindowStyle Hidden
    if ($p.ExitCode -ne 0) {
        throw "inno-setup: installer exited $($p.ExitCode) (log: $log)"
    }
    $iscc = Join-Path $InstallDir 'ISCC.exe'
    if (-not (Test-Path -LiteralPath $iscc -PathType Leaf)) {
        throw "inno-setup: ISCC.exe not found at $iscc after install"
    }
    $iscc
}

function ConvertTo-RigInnoString([string]$Value) {
    if ($null -eq $Value) { return '' }
    $Value.Replace('"', '""')
}

# Pure: builds a valid Inno Setup 6 .iss script from a hashtable spec:
#   AppId, AppName, DefaultDirName, OutputBaseFilename (required)
#   AppVersion, AppPublisher, OutputDir, PrivilegesRequired, DisableDirPage, DisableProgramGroupPage,
#   Uninstallable, ArchitecturesAllowed, ArchitecturesInstallIn64BitMode, Compression,
#   Files[], Dirs[], Registry[], ExtraSetup[], ExtraCode
function New-RigInnoScript([hashtable]$Spec) {
    foreach ($req in 'AppId', 'AppName', 'DefaultDirName', 'OutputBaseFilename') {
        if (-not $Spec.ContainsKey($req) -or [string]::IsNullOrWhiteSpace("$($Spec[$req])")) {
            throw "New-RigInnoScript: missing required key '$req'"
        }
    }
    $ver = if ($Spec['AppVersion']) { "$($Spec['AppVersion'])" } else { '1.0.0' }
    $pub = if ($Spec['AppPublisher']) { "$($Spec['AppPublisher'])" } else { 'PurgeTrap' }
    $priv = if ($Spec['PrivilegesRequired']) { "$($Spec['PrivilegesRequired'])" } else { 'admin' }
    $disDir = if ($Spec['DisableDirPage']) { "$($Spec['DisableDirPage'])" } else { 'yes' }
    $disPg = if ($Spec['DisableProgramGroupPage']) { "$($Spec['DisableProgramGroupPage'])" } else { 'yes' }
    $uninst = if ($Spec['Uninstallable']) { "$($Spec['Uninstallable'])" } else { 'yes' }
    $arch = if ($Spec['ArchitecturesAllowed']) { "$($Spec['ArchitecturesAllowed'])" } else { 'x64compatible' }
    $arch64 = if ($Spec['ArchitecturesInstallIn64BitMode']) { "$($Spec['ArchitecturesInstallIn64BitMode'])" } else { 'x64compatible' }
    $comp = if ($Spec['Compression']) { "$($Spec['Compression'])" } else { 'none' }

    $lines = New-Object 'System.Collections.Generic.List[string]'
    [void]$lines.Add('[Setup]')
    [void]$lines.Add("AppId=$($Spec['AppId'])")
    [void]$lines.Add("AppName=$($Spec['AppName'])")
    [void]$lines.Add("AppVersion=$ver")
    [void]$lines.Add("AppPublisher=$pub")
    [void]$lines.Add("DefaultDirName=$($Spec['DefaultDirName'])")
    [void]$lines.Add("DisableDirPage=$disDir")
    [void]$lines.Add("DisableProgramGroupPage=$disPg")
    [void]$lines.Add("PrivilegesRequired=$priv")
    [void]$lines.Add("Uninstallable=$uninst")
    [void]$lines.Add("ArchitecturesAllowed=$arch")
    [void]$lines.Add("ArchitecturesInstallIn64BitMode=$arch64")
    [void]$lines.Add("Compression=$comp")
    [void]$lines.Add("OutputBaseFilename=$($Spec['OutputBaseFilename'])")
    if ($Spec['OutputDir']) { [void]$lines.Add("OutputDir=$($Spec['OutputDir'])") }
    if ($Spec['UninstallDisplayIcon']) { [void]$lines.Add("UninstallDisplayIcon=$($Spec['UninstallDisplayIcon'])") }
    foreach ($extra in @($Spec['ExtraSetup'])) {
        if ($extra) { [void]$lines.Add("$extra") }
    }

    $dirs = @($Spec['Dirs'] | Where-Object { $_ })
    if ($dirs.Count) {
        [void]$lines.Add('')
        [void]$lines.Add('[Dirs]')
        foreach ($d in $dirs) {
            if ($d -is [string]) {
                [void]$lines.Add(('Name: "{0}"' -f (ConvertTo-RigInnoString $d)))
            } else {
                $row = 'Name: "{0}"' -f (ConvertTo-RigInnoString "$($d['Name'])")
                if ($d['Flags']) { $row += "; Flags: $($d['Flags'])" }
                [void]$lines.Add($row)
            }
        }
    }

    $files = @($Spec['Files'] | Where-Object { $_ })
    if ($files.Count) {
        [void]$lines.Add('')
        [void]$lines.Add('[Files]')
        foreach ($f in $files) {
            $dd = if ($f['DestDir']) { "$($f['DestDir'])" } else { '{app}' }
            $row = 'Source: "{0}"; DestDir: "{1}"' -f (ConvertTo-RigInnoString "$($f['Source'])"), (ConvertTo-RigInnoString $dd)
            if ($f['DestName']) { $row += '; DestName: "{0}"' -f (ConvertTo-RigInnoString "$($f['DestName'])") }
            $fl = if ($f['Flags']) { "$($f['Flags'])" } else { 'ignoreversion' }
            $row += "; Flags: $fl"
            [void]$lines.Add($row)
        }
    }

    $regs = @($Spec['Registry'] | Where-Object { $_ })
    if ($regs.Count) {
        [void]$lines.Add('')
        [void]$lines.Add('[Registry]')
        foreach ($r in $regs) {
            $root = if ($r['Root']) { "$($r['Root'])" } else { 'HKLM' }
            $row = 'Root: {0}; Subkey: "{1}"' -f $root, (ConvertTo-RigInnoString "$($r['Subkey'])")
            if ($r['ValueType']) { $row += "; ValueType: $($r['ValueType'])" }
            if ($null -ne $r['ValueName']) { $row += '; ValueName: "{0}"' -f (ConvertTo-RigInnoString "$($r['ValueName'])") }
            if ($null -ne $r['ValueData']) { $row += '; ValueData: "{0}"' -f (ConvertTo-RigInnoString "$($r['ValueData'])") }
            if ($r['Flags']) { $row += "; Flags: $($r['Flags'])" }
            [void]$lines.Add($row)
        }
    }

    if ($Spec['ExtraCode']) {
        [void]$lines.Add('')
        [void]$lines.Add('[Code]')
        [void]$lines.Add("$($Spec['ExtraCode'])")
    }

    ($lines -join "`r`n") + "`r`n"
}

# Writes .iss text as UTF-8 with BOM so Inno Setup 6 preserves Unicode strings (including bidi controls for R3).
function Write-RigInnoScript([string]$IssText, [string]$Path) {
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Force $parent | Out-Null }
    [IO.File]::WriteAllText($Path, $IssText, (New-Object System.Text.UTF8Encoding($true)))
}

# Compiles an .iss file with ISCC.exe. Returns { ok, exit, compiler, iss, out_dir, output }.
function Invoke-RigInnoCompile([string]$IssPath, [string]$OutDir = '', [string]$Compiler = '') {
    if (-not (Test-Path -LiteralPath $IssPath -PathType Leaf)) { throw "inno-setup: missing .iss file: $IssPath" }
    $iscc = if ($Compiler) { $Compiler } else { Find-RigInnoCompiler }
    if (-not $iscc -or -not (Test-Path -LiteralPath $iscc -PathType Leaf)) {
        throw 'inno-setup: ISCC.exe not found (run Install-RigInnoCompiler first)'
    }
    $a = @('/Q')
    if ($OutDir) {
        New-Item -ItemType Directory -Force $OutDir | Out-Null
        $a += "/O$OutDir"
    }
    $a += $IssPath
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = @(& $iscc @a 2>&1 | ForEach-Object { "$_" })
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prev
    }
    if ($code -ne 0) {
        throw "ISCC.exe failed (exit $code) on ${IssPath}: $($out -join ' | ')"
    }
    [pscustomobject][ordered]@{
        ok = $true
        exit = $code
        compiler = $iscc
        iss = $IssPath
        out_dir = $OutDir
        output = @($out)
    }
}

# Builds a tiny PE executable using the .NET Framework 4 csc.exe present on Windows 11.
# Mode 'noop' exits 0; mode 'modify' swaps plugins\extra.dll -> plugins\new.dll, touches an ARP value, and exits 0.
function Build-RigInnoHelperExe([string]$OutPath, [ValidateSet('noop', 'modify')][string]$Mode = 'noop', [string]$WorkDir = '') {
    $csc = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    if (-not (Test-Path -LiteralPath $csc -PathType Leaf)) { throw "csc.exe not found at $csc" }
    $dir = Split-Path -Parent $OutPath
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force $dir | Out-Null }
    $w = if ($WorkDir) { $WorkDir } else { $dir }
    New-Item -ItemType Directory -Force $w | Out-Null
    $src = Join-Path $w ("helper-$Mode-" + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.cs')
    if ($Mode -eq 'noop') {
        $cs = "public static class Program { public static int Main(string[] args) { return 0; } }`r`n"
    } else {
        $cs = @'
using System;
using System.IO;
using Microsoft.Win32;
public static class Program {
    public static int Main(string[] args) {
        string dir = AppDomain.CurrentDomain.BaseDirectory;
        string plugins = Path.Combine(dir, "plugins");
        if (Directory.Exists(plugins)) {
            string extra = Path.Combine(plugins, "extra.dll");
            if (File.Exists(extra)) { try { File.Delete(extra); } catch { } }
            try { File.WriteAllText(Path.Combine(plugins, "new.dll"), "modified-feature"); } catch { }
        }
        try {
            using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PurgeTrapStudio_is1", true)) {
                if (k != null) k.SetValue("PurgeTrapModified", "1");
            }
        } catch { }
        return 0;
    }
}
'@
    }
    [IO.File]::WriteAllText($src, $cs, (New-Object System.Text.UTF8Encoding($false)))
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = @(& $csc /nologo /target:exe /optimize "/out:$OutPath" $src 2>&1 | ForEach-Object { "$_" })
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prev
        Remove-Item -LiteralPath $src -Force -ErrorAction SilentlyContinue
    }
    if ($code -ne 0 -or -not (Test-Path -LiteralPath $OutPath -PathType Leaf)) {
        throw "csc.exe failed (exit $code) building ${OutPath}: $($out -join ' | ')"
    }
    $OutPath
}
