<#
  Purge rig, M5 VM run (docs\M5_VM_RUN.md; vm\RIG.md section 19): the guest side. One phase per agent job (elevated),
  driven by vm\rig-m5.ps1; result lines start with "M5 ". Outputs in C:\cr\out\m5\, packed to C:\cr\out\m5.zip.

  The rig client is m5sec.exe (vm\guest\m3sec.cs + vm\guest\m5rig.cs, built here), installed as
  C:\Program Files\Purge\Purge.exe so the broker accepts it as its pipe client, started at medium integrity through a
  one-shot task. It starts the broker ("runas", UAC made silent by phase setup) with --consent taskdialog, which the
  agent approves (m5sec press, as m3-sec does). Payload (C:\cr\m5\payload.zip, from the host): purge-engine.exe,
  purge-broker.exe, purge-mcp.exe, kb\, tools\etw_record.exe, tools\etw_vm.exe, tools\purge-win-live.exe (the purge-win lib tests
  built with --features etw), tools\rigtool.exe; installers in C:\cr\inst\ (npp.exe, the Obsidian installer).

  Phases:
    setup                        UAC silent, m5sec.exe built, Purge installed (install.ps1 -SkipBuild), Windows build
    live                         purge-win's #[ignore]d live ETW tests, elevated, one thread
    probe                        etw_vm probe (alone, then with tracerpt -rt attached as a second consumer)
    probe-reg                    etw_record over reg.exe and cmd.exe key and file operations, then etw_vm inspect
    install-app -Tag npp|obsidian
    snap -Tag <name>             rigtool snap (default roots) -> <name>.tsv.gz
    diff -Tag <a>+<b>            rigtool diff --json a b -> diff-<a>-<b>.json
    broker-run                   Notepad++ through the broker route (uninstall.run, watch by default) with a logman
                                 file capture of the same providers beside it (tracerpt -> XML -> m5sec etlsum)
    medium-run                   Obsidian (per-user) through the medium route: uninstall.watch, then etw_record and
                                 tracerpt -rt (the second real-time consumer) attached to the broker's session, then
                                 the medium engine's uninstall.run_user and uninstall.observed
    cost -Tag <app>-<on|off>      time an uninstall, record process resources and count the watch session's ETW traffic
    crash-kill                   a medium watch started, the broker killed: the session must stay (stale)
    crash-restart                a new broker: its start must stop the stale session (trace-session.txt)
    crash-decoys                 a valid-name PurgeTrace- session, a prefix-only name and another name: the next
                                 broker start must stop the first only
    fail-stop                    a medium watch whose session's ETW security denies the broker; the run, observed
                                 and the broker's answers timed (does a failed stop hang ProcessTrace?)
    stop-elsewhere               a medium watch whose session is stopped with logman before the uninstaller runs
    pack
#>
param(
    [Parameter(Mandatory)]
    [ValidateSet('setup', 'live', 'probe', 'probe-reg', 'install-app', 'snap', 'diff', 'broker-run', 'medium-run', 'cost',
                 'crash-kill', 'crash-restart', 'crash-decoys', 'fail-stop', 'stop-elsewhere', 'pack')]
    [string] $Phase,
    [string] $Tag = '',
    [int] $WaitSec = 900
)
. C:\cr\guest\riglib.ps1
$ErrorActionPreference = 'Continue'

$Out = 'C:\cr\out\m5'
$Bin = 'C:\cr\m5'
$Exe = Join-Path $Bin 'm5sec.exe'
$Payload = Join-Path $Bin 'payload'
$Tools = Join-Path $Payload 'tools'
$ClientDir = Join-Path $Bin 'client'
$PF = 'C:\Program Files\Purge'
$Broker = Join-Path $PF 'purge-broker.exe'
$ClientImg = Join-Path $PF 'Purge.exe'
$EngineImg = Join-Path $PF 'purge-engine.exe'
$DataRoot = 'C:\ProgramData\Purge'
$PolKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$ObsInst = 'C:\cr\inst\Obsidian-1.15.1.exe'
$NppProgram = 'HKLM|64|Notepad++'
$ClientTask = 'PurgeRigM5Client'
$Providers = @(
    '{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716} 0x10 0x5',
    '{edd08927-9cc4-4e65-b970-c2560fb5c289} 0x1C10 0x5',
    '{70eb4f03-c1de-4f73-a051-33d13d5413bd} 0x7201 0x5'
)
New-Item -ItemType Directory -Force $Out, $Bin | Out-Null
Set-RunLog (Join-Path $Out 'm5.log')

# ------------------------------------------------------------------------------------------------ helpers

function Read-Json([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    try { Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json } catch { $null }
}

function Wait-File([string]$Path, [int]$Sec) {
    $d = (Get-Date).AddSeconds($Sec)
    while (-not (Test-Path -LiteralPath $Path) -and (Get-Date) -lt $d) { Start-Sleep -Milliseconds 250 }
    Test-Path -LiteralPath $Path
}

function Get-OsFacts {
    $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $p = Get-ItemProperty -LiteralPath $PolKey -ErrorAction SilentlyContinue
    [ordered]@{
        product = "$($cv.ProductName)"; edition = "$($cv.EditionID)"; display_version = "$($cv.DisplayVersion)"
        build = "$($cv.CurrentBuildNumber)"; ubr = $cv.UBR; build_ubr = "$($cv.CurrentBuildNumber).$($cv.UBR)"
        lab = "$($cv.BuildLabEx)"; uac_admin = $p.ConsentPromptBehaviorAdmin; enable_lua = $p.EnableLUA
        c_free_gb = [math]::Round((Get-PSDrive C).Free / 1GB, 1)
    }
}

# The PurgeTrace- (and every other) ETW session names, from logman query -ets.
function Get-EtwSessions {
    $lines = @(& logman.exe query -ets 2>&1 | ForEach-Object { "$_" })
    @($lines | ForEach-Object { if ($_ -match '^\s*(\S+)\s+Trace\s+') { $Matches[1] } })
}
function Get-PurgeSessions { @(Get-EtwSessions | Where-Object { $_ -like 'PurgeTrace-*' }) }

function Get-TraceMarker {
    $f = Get-ChildItem -LiteralPath $DataRoot -Recurse -Force -Filter 'trace-session.txt' -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $f) { return [ordered]@{ path = $null; text = $null } }
    [ordered]@{ path = $f.FullName; text = ([IO.File]::ReadAllText($f.FullName)).Trim() }
}

function Get-PerUserProgram([string]$Match) {
    $sid = ([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
    $k = Get-ChildItem -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall' -ErrorAction SilentlyContinue |
        Where-Object { "$((Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue).DisplayName)" -match $Match } | Select-Object -First 1
    if (-not $k) { return $null }
    $p = Get-ItemProperty -LiteralPath $k.PSPath
    [ordered]@{ id = "HKU:$sid|64|$($k.PSChildName)"; key = $k.Name; display = "$($p.DisplayName)"; version = "$($p.DisplayVersion)"
                uninstall = "$($p.UninstallString)"; quiet = "$($p.QuietUninstallString)"; location = "$($p.InstallLocation)" }
}

function Start-M5Client([string]$Name, $Spec) {
    $dir = Join-Path $Out "client-$Name"
    if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    New-Item -ItemType Directory -Force $dir | Out-Null
    $null = & icacls.exe $dir /grant '*S-1-5-32-545:(OI)(CI)M' /q
    $Spec.out = $dir
    $sp = Join-Path $dir 'spec.json'
    Write-JsonFile $Spec $sp 8
    $null = LaunchMedium -Exe $ClientImg -Arguments "client `"$sp`"" -TaskName $ClientTask -StartTimeoutSec 0
    $dir
}

function New-Spec([object[]]$Steps) {
    [ordered]@{ broker = $Broker; launch = 'runas'; window = $true; connects = 1; connect_wait_ms = 30000; exit_wait_ms = 120000; go = $false
                args = '--pipe {pipe} --parent {pid} --parent-ctime {ctime} --consent taskdialog'; steps = $Steps }
}

# Approves the consent dialog k of the client in $Dir (the TaskDialog, from this elevated agent: m5sec press).
function Approve-Consent([string]$Dir, [int]$K, [int]$Sec = 300) {
    if (-not (Wait-File (Join-Path $Dir "ready-$K.json") $Sec)) { return [ordered]@{ ready = $false } }
    $r = Read-Json (Join-Path $Dir "ready-$K.json")
    $pspec = [ordered]@{ out = (Join-Path $Dir "press-$K.json"); broker_pid = [int]$r.broker_pid; tick = $true; button = 100; arm_wait_ms = 1600; wait_ms = 60000 }
    Write-JsonFile $pspec (Join-Path $Dir "press-spec-$K.json") 4
    $p = Start-Process -FilePath $Exe -ArgumentList @('press', "`"$(Join-Path $Dir "press-spec-$K.json")`"") -PassThru -WindowStyle Hidden
    $null = $p.Handle   # caches the handle: ExitCode is read after the process ended
    $null = $p.WaitForExit(120000)
    [ordered]@{ ready = $true; press = (Read-Json $pspec.out) }
}

function Wait-ClientEnd([string]$Dir, [int]$Sec) {
    $ok = Wait-File (Join-Path $Dir 'client.json') $Sec
    Unregister-ScheduledTask -TaskName $ClientTask -Confirm:$false -ErrorAction SilentlyContinue
    if (-not $ok) { Get-Process -Name 'Purge' -ErrorAction SilentlyContinue | Where-Object { $_.Path -ieq $ClientImg } | Stop-Process -Force -ErrorAction SilentlyContinue }
    Read-Json (Join-Path $Dir 'client.json')
}

# The fingerprints the broker wrote since $Since (plain JSON in the admin-only fp store), copied to $Dest.
function Copy-Fingerprints([datetime]$Since, [string]$Dest) {
    New-Item -ItemType Directory -Force $Dest | Out-Null
    $files = @(Get-ChildItem -LiteralPath $DataRoot -Recurse -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $Since })
    $copied = @()
    foreach ($f in $files) {
        $rel = $f.FullName.Substring($DataRoot.Length).TrimStart('\') -replace '[\\:]', '__'
        Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $Dest $rel) -Force -ErrorAction SilentlyContinue
        $copied += [ordered]@{ path = $f.FullName; bytes = $f.Length; t = $f.LastWriteTime.ToString('o') }
    }
    $traces = @()
    foreach ($f in $files) {
        if ($f.Length -gt 50MB) { continue }
        $t = [IO.File]::ReadAllText($f.FullName)
        if ($t -match '"purge\.trace/1"') {
            try { $j = $t | ConvertFrom-Json; if ($j.trace) { $traces += [ordered]@{ file = $f.FullName; trace = $j.trace } } } catch { }
        }
    }
    Write-JsonFile ([ordered]@{ files = $copied; traces = $traces }) (Join-Path $Dest 'fingerprints.json') 30
    $traces
}

function Format-Trace($T) {
    if (-not $T) { return 'trace=none' }
    "state=$($T.state) reason=$($T.reason) lost=$($T.lost) processes=$($T.processes) foreign=$($T.foreign_children) unparsed=$($T.unparsed) unreadable_file_keys=$([uint64]$T.diagnostics.unreadable_file_keys) unparsed_file_events=$([uint64]$T.diagnostics.unparsed_file_events) file_attribution_stopped=$($T.diagnostics.file_attribution_stopped) unresolved=$($T.unresolved) created=$(@($T.created).Count) cleared=$(@($T.cleared).Count)"
}

function Start-Logman([string]$Name, [string]$Etl) {
    $pf = Join-Path $Out "providers-$Name.txt"
    [IO.File]::WriteAllLines($pf, $Providers)
    & logman.exe stop $Name -ets 2>&1 | Out-Null
    $o = @(& logman.exe start $Name -pf $pf -o $Etl -ets -bs 1024 -nb 64 512 2>&1 | ForEach-Object { "$_" })
    Log "logman start ${Name}: $($o -join ' | ')"
    $LASTEXITCODE
}

function Stop-Logman([string]$Name) {
    $o = @(& logman.exe stop $Name -ets 2>&1 | ForEach-Object { "$_" })
    Log "logman stop ${Name}: $($o -join ' | ')"
    $LASTEXITCODE
}

# tracerpt over an .etl (or a real-time dump already in XML), then m5sec etlsum over the XML.
function Invoke-EtlSum([string]$Xml, [string]$Json, [string[]]$Parts) {
    $a = @('etlsum', "`"$Xml`"", "`"$Json`"") + @($Parts | ForEach-Object { "`"$_`"" })
    $p = Start-Process -FilePath $Exe -ArgumentList $a -PassThru -WindowStyle Hidden
    $null = $p.Handle   # caches the handle: ExitCode is read after the process ended
    if (-not $p.WaitForExit(1800000)) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    Read-Json $Json
}

function Invoke-Tool([string]$File, [string[]]$Arguments, [string]$LogPath, [int]$TimeoutSec = 600) {
    $q = @($Arguments | ForEach-Object { if ("$_" -match '\s') { '"' + $_ + '"' } else { "$_" } })
    $p = Start-Process -FilePath $File -ArgumentList $q -PassThru -WindowStyle Hidden -RedirectStandardOutput $LogPath -RedirectStandardError "$LogPath.err"
    $null = $p.Handle   # caches the handle: ExitCode is read after the process ended
    if (-not $p.WaitForExit($TimeoutSec * 1000)) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue; return -1 }
    $p.ExitCode
}

function Get-ToolLine([string]$LogPath, [string]$Prefix) {
    @(Get-Content -LiteralPath $LogPath -ErrorAction SilentlyContinue | Where-Object { $_ -like "$Prefix*" }) | Select-Object -Last 1
}

# The session GUID of a PurgeTrace- name (its 32 hex digits, in textual order; DECISIONS M5-ETW).
function Get-SessionGuid([string]$Name) {
    $h = $Name.Substring('PurgeTrace-'.Length)
    [guid]("{0}-{1}-{2}-{3}-{4}" -f $h.Substring(0, 8), $h.Substring(8, 4), $h.Substring(12, 4), $h.Substring(16, 4), $h.Substring(20, 12))
}

$EtwAclSrc = @'
using System;
using System.Runtime.InteropServices;
public static class M5EtwAcl {
    [DllImport("advapi32.dll")] static extern uint EventAccessControl(ref Guid guid, uint operation, byte[] sid, uint rights, bool allowOrDeny);
    public static uint Deny(Guid g, string sid, uint rights) {
        var s = new System.Security.Principal.SecurityIdentifier(sid);
        var b = new byte[s.BinaryLength]; s.GetBinaryForm(b, 0);
        return EventAccessControl(ref g, 2, b, rights, false);   // EventSecurityAddDACL, deny
    }
}
'@

# The disposition experiment (phase probe-reg), run as its own powershell.exe: one file or folder per case under
# C:\m5dispo, in order; dispo.json says, per case, what was called and whether the target exists afterwards.
$DispoScript = @'
param([string]$Out)
Add-Type -TypeDefinition @"
using System; using System.IO; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public static class M5Dispo {
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern SafeFileHandle CreateFileW(string n, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr t);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetFileInformationByHandle(SafeFileHandle h, int cls, ref uint info, uint size);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetFileInformationByHandle(SafeFileHandle h, int cls, ref byte info, uint size);
    const uint DELETE = 0x00010000, READ = 0x80000000, SHARE = 7, OPEN_EXISTING = 3, BACKUP = 0x02000000, DELETE_ON_CLOSE = 0x04000000;
    static SafeFileHandle Open(string p, bool dir, uint extra) {
        var h = CreateFileW(p, DELETE | READ, SHARE, IntPtr.Zero, OPEN_EXISTING, (dir ? BACKUP : 0) | extra, IntPtr.Zero);
        if (h.IsInvalid) throw new IOException("open " + p + " " + Marshal.GetLastWin32Error());
        return h;
    }
    // FILE_INFO_BY_HANDLE_CLASS FileDispositionInfo = 4 (kernel class 13), FileDispositionInfoEx = 21 (kernel class 64).
    public static string Ex(string p, bool dir, uint[] flags) {
        using (var h = Open(p, dir, 0)) { var r = ""; foreach (var f in flags) { uint v = f; r += SetFileInformationByHandle(h, 21, ref v, 4) ? "ok " : "err" + Marshal.GetLastWin32Error() + " "; } return r; }
    }
    public static string Legacy(string p, bool dir, byte[] values) {
        using (var h = Open(p, dir, 0)) { var r = ""; foreach (var b in values) { byte v = b; r += SetFileInformationByHandle(h, 4, ref v, 1) ? "ok " : "err" + Marshal.GetLastWin32Error() + " "; } return r; }
    }
    public static string OnClose(string p) { using (var h = Open(p, false, DELETE_ON_CLOSE)) { } return "ok"; }
    // A failed open of a name that does not exist: the Win32 error (2 file, 3 path), and no handle.
    public static string TryOpen(string p, uint access) {
        using (var h = CreateFileW(p, access, SHARE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero)) { return h.IsInvalid ? "err" + Marshal.GetLastWin32Error() : "opened"; }
    }
}
"@
$root = 'C:\m5dispo'
if (Test-Path $root) { Remove-Item $root -Recurse -Force }
New-Item -ItemType Directory -Force $root | Out-Null
$cases = @(
    @{ n = 'a-ex-set-then-clear.txt'; f = { param($p) [M5Dispo]::Ex($p, $false, [uint32[]]@(1, 0)) } },
    @{ n = 'b-ex-delete-posix.txt'; f = { param($p) [M5Dispo]::Ex($p, $false, [uint32[]]@(3)) } },
    @{ n = 'c-legacy-set-then-clear.txt'; f = { param($p) [M5Dispo]::Legacy($p, $false, [byte[]]@(1, 0)) } },
    @{ n = 'd-legacy-set.txt'; f = { param($p) [M5Dispo]::Legacy($p, $false, [byte[]]@(1)) } },
    @{ n = 'e-delete-on-close.txt'; f = { param($p) [M5Dispo]::OnClose($p) } },
    @{ n = 'f-deletefilew.txt'; f = { param($p) [IO.File]::Delete($p); 'ok' } },
    @{ n = 'g-ex-delete.txt'; f = { param($p) [M5Dispo]::Ex($p, $false, [uint32[]]@(1)) } },
    @{ n = 'h-dir-ex-delete-posix'; dir = $true; f = { param($p) [M5Dispo]::Ex($p, $true, [uint32[]]@(3)) } },
    @{ n = 'i-dir-removedirectory'; dir = $true; f = { param($p) [IO.Directory]::Delete($p); 'ok' } },
    @{ n = 'j-ex-set-then-clear-posix.txt'; f = { param($p) [M5Dispo]::Ex($p, $false, [uint32[]]@(3, 2)) } },
    # Never created: does a failed open of a missing name log NameCreate (or anything)?
    @{ n = 'm1-missing-open-read.txt'; missing = $true; f = { param($p) [M5Dispo]::TryOpen($p, [uint32]2147483648) } },
    @{ n = 'm2-missing-open-delete.txt'; missing = $true; f = { param($p) [M5Dispo]::TryOpen($p, [uint32]2147549184) } },
    @{ n = 'm3-missing-deletefilew.txt'; missing = $true; f = { param($p) [IO.File]::Delete($p); 'ok' } },
    @{ n = 'm4-missing-dir\x.txt'; missing = $true; f = { param($p) [M5Dispo]::TryOpen($p, [uint32]2147483648) } },
    @{ n = 'm5-missing-exists.txt'; missing = $true; f = { param($p) "$([IO.File]::Exists($p))" } }
)
$rows = @()
foreach ($c in $cases) {
    $p = Join-Path $root $c.n
    if ($c.missing) { } elseif ($c.dir) { New-Item -ItemType Directory -Force $p | Out-Null } else { [IO.File]::WriteAllText($p, 'x') }
    Start-Sleep -Milliseconds 200
    $r = try { & $c.f $p } catch { "throw: $($_.Exception.Message)" }
    Start-Sleep -Milliseconds 200
    $rows += [ordered]@{ case = $c.n; result = "$r".Trim(); exists_after = (Test-Path -LiteralPath $p) }
}
Remove-Item $root -Recurse -Force -ErrorAction SilentlyContinue
[IO.File]::WriteAllText($Out, (ConvertTo-Json @{ cases = $rows } -Depth 4))
'@

function Wait-ProcExit([System.Diagnostics.Process]$P, [int]$Sec) {
    if (-not $P) { return $null }
    if (-not $P.WaitForExit($Sec * 1000)) { try { $P.Kill() } catch { }; return 'killed' }
    $P.ExitCode
}

# Waits until the stale name is gone from logman's list (or $Sec passes); returns the seconds it took, or -1.
function Wait-SessionGone([string]$Name, [int]$Sec) {
    $t = Get-Date
    while (((Get-Date) - $t).TotalSeconds -lt $Sec) {
        if ((Get-EtwSessions) -notcontains $Name) { return [math]::Round(((Get-Date) - $t).TotalSeconds, 1) }
        Start-Sleep -Milliseconds 500
    }
    -1
}

function Get-StepRec($Client, [string]$Op) { @($Client.steps | Where-Object { $_.op -eq $Op }) | Select-Object -Last 1 }

# One measurement from a fresh rig-base restore. The process-only session supplies independent
# vendor timestamps in both modes. A second consumer counts the real watch stream when present.
function Invoke-M5Cost([string]$App, [bool]$Watch) {
    $ErrorActionPreference = 'Stop'
    $since = Get-Date
    $dir = Join-Path $Out "cost-$App"
    New-Item -ItemType Directory -Force $dir | Out-Null
    $counter = Join-Path $Tools 'm5-trace-count.exe'
    if (-not (Test-Path -LiteralPath $counter -PathType Leaf)) { throw 'missing m5-trace-count.exe' }
    $ready = Join-Path $dir 'counter-ready'
    $stop = Join-Path $dir 'counter-stop'
    $countJson = Join-Path $dir 'counter.json'
    $marker = Join-Path $DataRoot 'fp\trace-session.txt'
    if (@(Get-PurgeSessions).Count) { throw 'unexpected running Purge watch before cost run' }
    $etl = Join-Path $dir 'process.etl'
    $xml = Join-Path $dir 'process.xml'
    $session = 'M5CostProcess'
    $null = & logman.exe start $session -p '{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}' 0x10 5 -o $etl -ets 2>&1
    if ($LASTEXITCODE -ne 0) { throw "cannot start $session" }
    try {
        $counterProc = Start-Process $counter -ArgumentList @($marker, $ready, $stop) -WindowStyle Hidden -PassThru `
            -RedirectStandardOutput $countJson -RedirectStandardError (Join-Path $dir 'counter.err')
        $null = $counterProc.Handle
        if (-not (Wait-File $ready 15)) { throw 'trace counter did not start' }
        $brokerRoute = $App -eq 'npp'
        $program = if ($brokerRoute) { $NppProgram } else { (Get-Content -LiteralPath (Join-Path $Out 'obsidian-program.txt') -Raw).Trim() }
        $steps = @(@{ op = 'prepare'; program = $program })
        if ($brokerRoute) {
            $runOp = if ($Watch) { 'run' } else { 'run_no_watch' }
            $steps += @{ op = $runOp; quiet = $true }
        } else {
            if ($Watch) { $steps += @{ op = 'watch' } }
            $steps += @(@{ op = 'run_user'; program = $program; quiet = $true }, @{ op = 'observed' })
        }
        $steps += @(@{ op = 'pause'; name = 'metrics'; timeout_ms = 60000 }, @{ op = 'shutdown' })
        $clientDir = Start-M5Client "cost-$App" (New-Spec $steps)
        if ($brokerRoute) {
            $approval = Approve-Consent $clientDir 1 120
            if (-not $approval.press.pressed) { throw 'broker consent was not approved' }
        }
        $paused = Join-Path $clientDir 'paused-metrics.json'
        if (-not (Wait-File $paused 240)) { throw 'client did not reach the resource sample' }
        try {
            $proc = Get-Process -Id (Read-Json $paused).broker_pid -ErrorAction Stop
            $brokerMetrics = [ordered]@{ pid = $proc.Id; peak_ws_bytes = $proc.PeakWorkingSet64; cpu_ms = $proc.TotalProcessorTime.TotalMilliseconds }
        } finally { [IO.File]::WriteAllText((Join-Path $clientDir 'continue-metrics'), (NowIso)) }
        $client = Wait-ClientEnd $clientDir 60
        if (-not $client -or $client.exit_code -ne 0) { throw 'client or broker did not shut down cleanly' }
    } finally {
        [IO.File]::WriteAllText($stop, (NowIso))
        $null = Stop-Logman $session
    }
    $counterExit = Wait-ProcExit $counterProc 30
    $counts = Read-Json $countJson
    $result = Invoke-Tool 'C:\Windows\System32\tracerpt.exe' @($etl, '-o', $xml, '-of', 'XML', '-y') (Join-Path $dir 'process-decode.txt') 90
    if ($result -ne 0) { throw "tracerpt process capture failed: $result" }
    $image = if ($brokerRoute) { 'notepad++\uninstall.exe' } else { 'uninstall obsidian.exe' }
    $processes = Invoke-EtlSum $xml (Join-Path $dir 'process.json') @($image)
    $roots = @($processes.tree | Where-Object { $_.image -like "*$image" })
    if ($roots.Count -ne 1 -or @($processes.tree | Where-Object { -not $_.stop_time }).Count) {
        throw 'uninstaller process timestamps incomplete'
    }
    $root = $roots[0]
    $last = $processes.tree | Sort-Object stop_time | Select-Object -Last 1
    $runUser = $null
    if ($brokerRoute) {
        $ask = @( (Get-StepRec $client $runOp).asks )[-1]
        $before = $approval.press.t_press
        $after = $ask.t_response
        $uninstall = $ask.response.result
        $trace = $uninstall.trace
    } else {
        $runUser = Get-StepRec $client 'run_user'
        $observed = Get-StepRec $client 'observed'
        $watchStep = Get-StepRec $client 'watch'
        $before = if ($Watch) { $watchStep.t_request } else { $runUser.t }
        $after = (Get-StepRec $client 'pause').t
        $uninstall = $runUser.response.result
        $trace = $observed.response.result.trace
    }
    if (-not $before -or -not $after) { throw 'client timing markers incomplete' }
    $start = [DateTimeOffset]::Parse($root.start_time)
    $end = [DateTimeOffset]::Parse($last.stop_time)
    $docs = @(Copy-Fingerprints $since (Join-Path $dir 'fp'))
    $traceBytes = if ($docs.Count) { [Text.Encoding]::UTF8.GetByteCount((ConvertTo-Json $docs[-1].trace -Depth 30 -Compress)) } else { 0 }
    $row = [ordered]@{
        app = $App; watch = $Watch; result = $uninstall; trace = $trace; trace_doc_bytes = $traceBytes
        pre_ms = ($start - [DateTimeOffset]::Parse($before)).TotalMilliseconds
        vendor_ms = ($end - $start).TotalMilliseconds
        root_ms = ([DateTimeOffset]::Parse($root.stop_time) - $start).TotalMilliseconds
        post_ms = ([DateTimeOffset]::Parse($after) - $end).TotalMilliseconds
        broker = $brokerMetrics; engine_peak_ws_bytes = $runUser.engine_peak_ws_bytes; engine_cpu_ms = $runUser.engine_cpu_ms
        medium_watch_rpc_ms = $watchStep.ms; medium_observed_rpc_ms = $observed.ms
        etw = $counts; counter_exit = $counterExit; timing_start = $before; timing_done = $after; vendor_root = $root; vendor_last = $last
    }
    Write-JsonFile $row (Join-Path $dir 'cost.json') 20
    if ($uninstall.outcome -ine 'Success' -or $counterExit -ne 0 -or -not $counts -or $Watch -ne $counts.attached -or
        ($Watch -and ($trace.state -notlike 'watched*' -or $counts.events -eq 0)) -or (-not $Watch -and $trace.state -like 'watched*') -or
        (-not $brokerRoute -and -not $runUser.engine_peak_ws_bytes)) { throw 'cost trial did not produce a valid uninstall and measurement' }
    "M5 COST app=$App watch=$Watch pre_ms=$($row.pre_ms) vendor_ms=$($row.vendor_ms) post_ms=$($row.post_ms) broker_ws=$($brokerMetrics.peak_ws_bytes) broker_cpu_ms=$($brokerMetrics.cpu_ms) engine_ws=$($row.engine_peak_ws_bytes) engine_cpu_ms=$($row.engine_cpu_ms) events=$($counts.events) bytes=$($counts.payload_bytes) loss_notices=$($counts.loss_notices) trace_doc_bytes=$traceBytes"
}

# One medium-route client whose watch pauses at $Pause: returns {dir, session, marker} once the pause is reached.
function Start-MediumWatch([string]$Name, [string]$Program, [string]$Pause, [object[]]$After) {
    $steps = @(@{ op = 'prepare'; program = $Program }, @{ op = 'watch' }, @{ op = 'pause'; name = $Pause; timeout_ms = 1200000 }) + $After
    $dir = Start-M5Client $Name (New-Spec $steps)
    $paused = Wait-File (Join-Path $dir "paused-$Pause.json") 300
    $sessions = Get-PurgeSessions
    $marker = Get-TraceMarker
    [ordered]@{ dir = $dir; paused = $paused; sessions = $sessions; marker = $marker; watch = (Read-Json (Join-Path $dir 'step-watch.json'))
                launched = (Read-Json (Join-Path $dir 'launched.json')) }
}

# ------------------------------------------------------------------------------------------------ phases

switch ($Phase) {
    'setup' {
        $null = & powercfg.exe /change monitor-timeout-ac 0 2>&1
        $rec = [ordered]@{ t = (NowIso); os_before = (Get-OsFacts) }
        try { Set-ItemProperty -LiteralPath $PolKey -Name 'ConsentPromptBehaviorAdmin' -Value 0 -Type DWord -ErrorAction Stop } catch { $rec.uac_error = $_.Exception.Message }
        $fw = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319'
        $wpf = Join-Path $fw 'WPF'
        Remove-Item -LiteralPath $Exe -Force -ErrorAction SilentlyContinue
        $o = & (Join-Path $fw 'csc.exe') /nologo /target:winexe /platform:x64 /optimize "/out:$Exe" "/r:$wpf\UIAutomationClient.dll" "/r:$wpf\UIAutomationTypes.dll" `
            "/r:$wpf\WindowsBase.dll" '/r:System.Web.Extensions.dll' '/r:System.Windows.Forms.dll' '/r:System.Drawing.dll' '/r:System.Xml.dll' `
            'C:\cr\guest\m3sec.cs' 'C:\cr\guest\m5rig.cs' 2>&1
        foreach ($l in @($o)) { Log "  csc: $l" }
        $rec.built = (Test-Path -LiteralPath $Exe)
        New-Item -ItemType Directory -Force $ClientDir | Out-Null
        if ($rec.built) { Copy-Item -LiteralPath $Exe -Destination (Join-Path $ClientDir 'Purge.exe') -Force }
        if (Test-Path -LiteralPath $Payload) { Remove-Item -LiteralPath $Payload -Recurse -Force }
        Expand-Archive -LiteralPath (Join-Path $Bin 'payload.zip') -DestinationPath $Payload -Force
        $sums = @{}
        foreach ($f in Get-ChildItem -LiteralPath $Payload -Recurse -File -Include *.exe) { $sums[$f.FullName.Substring($Payload.Length + 1)] = (Get-FileHash -Algorithm SHA256 -LiteralPath $f.FullName).Hash.ToLowerInvariant() }
        $rec.payload_sha256 = $sums
        $args1 = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', 'C:\cr\install\install.ps1', '-SkipBuild',
                   '-Engine', (Join-Path $Payload 'purge-engine.exe'), '-Broker', (Join-Path $Payload 'purge-broker.exe'), '-Kb', (Join-Path $Payload 'kb'), '-Ui', (Join-Path $ClientDir 'Purge.exe'))
        $io = @(& powershell.exe @args1 2>&1 | ForEach-Object { "$_" }); $ic = $LASTEXITCODE
        foreach ($l in $io) { Log "  install: $l" }
        $co = @(& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File 'C:\cr\install\install.ps1' -Check 2>&1 | ForEach-Object { "$_" }); $cc = $LASTEXITCODE
        $rec.install = [ordered]@{ exit = $ic; tail = @($io | Select-Object -Last 6); check_exit = $cc; check_tail = @($co | Select-Object -Last 6) }
        $rec.installed_sha256 = [ordered]@{}
        foreach ($n in 'purge-broker.exe', 'purge-engine.exe', 'Purge.exe') { $rec.installed_sha256[$n] = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $PF $n) -ErrorAction SilentlyContinue).Hash }
        $rec.os = Get-OsFacts
        $rec.sessions = Get-EtwSessions
        Write-JsonFile $rec (Join-Path $Out 'setup.json') 8
        $ok = $rec.built -and $ic -eq 0 -and $cc -eq 0 -and "$($rec.os.uac_admin)" -eq '0'
        "M5 SETUP $(if ($ok) { 'OK' } else { 'FAIL' }) build=$($rec.os.build_ubr) edition=$($rec.os.edition) display=$($rec.os.display_version) uac_admin=$($rec.os.uac_admin) install=$ic/$cc built=$($rec.built) c_free_gb=$($rec.os.c_free_gb)"
    }

    'live' {
        $log = Join-Path $Out 'live-tests.txt'
        $before = Get-PurgeSessions
        $code = Invoke-Tool (Join-Path $Tools 'purge-win-live.exe') @('--ignored', '--test-threads=1', '--nocapture', 'etw::live::') $log 900
        $text = (Get-Content -LiteralPath $log -Raw -ErrorAction SilentlyContinue) + (Get-Content -LiteralPath "$log.err" -Raw -ErrorAction SilentlyContinue)
        $res = [regex]::Match("$text", 'test result: (\w+)\. (\d+) passed; (\d+) failed')
        $after = Get-PurgeSessions
        $rec = [ordered]@{ exit = $code; result = $res.Value; tests = @([regex]::Matches("$text", '(?m)^test (\S+) \.\.\. (\w+)') | ForEach-Object { [ordered]@{ name = $_.Groups[1].Value; result = $_.Groups[2].Value } })
                           sessions_before = $before; sessions_after = $after }
        Write-JsonFile $rec (Join-Path $Out 'live.json') 6
        "M5 LIVE exit=$code $($res.Value) leftover_sessions=$(@($after).Count)"
    }

    'probe' {
        $lines = @()
        foreach ($c in @(@{ n = 'probe-a'; a = @() }, @{ n = 'probe-b'; a = @('--second') })) {
            $dir = Join-Path $Out $c.n
            $log = Join-Path $Out "$($c.n).txt"
            $code = Invoke-Tool (Join-Path $Tools 'etw_vm.exe') (@('probe', $dir) + $c.a) $log 600
            $l = Get-ToolLine $log 'M5P'
            $lines += "M5 PROBE $($c.n) exit=$code $l"
            Start-Sleep -Seconds 2
        }
        $lines += "M5 PROBE sessions_after=$(@(Get-PurgeSessions).Count)"
        $lines
    }

    'probe-reg' {
        $rec = Join-Path $Out 'probe-reg.rec'
        Remove-Item -LiteralPath $rec -Force -ErrorAction SilentlyContinue
        $p = Start-Process -FilePath (Join-Path $Tools 'etw_record.exe') -ArgumentList @($rec, '45') -PassThru -WindowStyle Hidden -RedirectStandardOutput (Join-Path $Out 'probe-reg-record.txt') -RedirectStandardError (Join-Path $Out 'probe-reg-record.err')
        $null = $p.Handle   # caches the handle: ExitCode is read after the process ended
        Start-Sleep -Seconds 4
        $ops = @(
            'reg add HKCU\Software\M5Probe\k1 /v a /d x /f', 'reg add HKCU\Software\M5Probe\k1\sub /v b /t REG_DWORD /d 7 /f',
            'reg add HKLM\SOFTWARE\M5Probe\k2 /v c /d y /f', 'reg delete HKCU\Software\M5Probe\k1 /v a /f',
            'reg delete HKCU\Software\M5Probe /f', 'reg delete HKLM\SOFTWARE\M5Probe /f',
            'mkdir C:\m5cmd & echo x> C:\m5cmd\f.txt & ren C:\m5cmd\f.txt g.txt & move C:\m5cmd\g.txt C:\m5cmd\h.txt & del C:\m5cmd\h.txt & rmdir C:\m5cmd'
        )
        foreach ($o in $ops) { $null = & cmd.exe /c $o 2>&1; Start-Sleep -Milliseconds 300 }
        # The delete dispositions, each way a program can delete, in a child powershell.exe (so the recording sees its
        # ProcessStart and inspect can pick it as a tree): what DeletePath's InfoClass and ExtraInformation hold for a
        # disposition set, set then cleared, and for a delete-on-close or DeleteFileW that sets none.
        $dispo = Join-Path $Out 'm5-dispo.ps1'
        [IO.File]::WriteAllText($dispo, $DispoScript)
        $dp = Start-Process -FilePath (Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe') -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $dispo, (Join-Path $Out 'dispo.json')) -PassThru -WindowStyle Hidden
        $null = $dp.Handle
        $null = $dp.WaitForExit(60000)
        $code = Wait-ProcExit $p 120
        $log = Join-Path $Out 'probe-reg-inspect.txt'
        $ic = Invoke-Tool (Join-Path $Tools 'etw_vm.exe') @('inspect', $rec, (Join-Path $Out 'probe-reg-inspect.json'), '--tree', '\reg.exe', '--tree', '\cmd.exe', '--tree', '\powershell.exe') $log 600
        "M5 PROBE-REG record_exit=$code inspect_exit=$ic dispo=$(ConvertTo-Json (Read-Json (Join-Path $Out 'dispo.json')).cases -Compress) $(Get-ToolLine $log 'M5I')"
    }

    'install-app' {
        $rec = [ordered]@{ t = (NowIso); app = $Tag }
        switch ($Tag) {
            'npp' {
                $f = 'C:\cr\inst\npp.exe'
                $rec.sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $f).Hash.ToLowerInvariant()
                $p = Start-Process -FilePath $f -ArgumentList '/S' -PassThru -Wait
                $rec.exit = $p.ExitCode
                Start-Sleep -Seconds 3
                $k = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Notepad++' -ErrorAction SilentlyContinue
                $rec.program = [ordered]@{ id = $NppProgram; display = "$($k.DisplayName)"; version = "$($k.DisplayVersion)"; uninstall = "$($k.UninstallString)"; quiet = "$($k.QuietUninstallString)" }
                $ok = [bool]$k
            }
            'obsidian' {
                $rec.sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $ObsInst).Hash.ToLowerInvariant()
                $l = LaunchMedium -Exe $ObsInst -Arguments '/S' -TaskName 'PurgeRigM5Install' -StartTimeoutSec 60
                $d = (Get-Date).AddSeconds(600)
                $prog = $null
                while ((Get-Date) -lt $d) {
                    Start-Sleep -Seconds 3
                    $running = @(Get-ProcList | Where-Object { $_.path -and ($_.path -ieq $ObsInst -or $_.path -like "$env:TEMP*") -and $_.name -notlike 'powershell*' })
                    $prog = Get-PerUserProgram '^Obsidian'
                    if ($prog -and -not @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -ieq $ObsInst }).Count) { break }
                }
                Unregister-ScheduledTask -TaskName 'PurgeRigM5Install' -Confirm:$false -ErrorAction SilentlyContinue
                Start-Sleep -Seconds 5
                # A silent electron-builder install does not start the app; one that did would lock its files.
                $rec.app_running = @(Get-Process -Name 'Obsidian' -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
                Get-Process -Name 'Obsidian' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
                $rec.program = $prog
                $ok = [bool]$prog
                if ($prog) { [IO.File]::WriteAllText((Join-Path $Out 'obsidian-program.txt'), $prog.id) }
            }
            default { throw "install-app needs -Tag npp|obsidian" }
        }
        $rec.ok = $ok
        Write-JsonFile $rec (Join-Path $Out "install-$Tag-$(Get-Date -Format 'HHmmss').json") 6
        "M5 INSTALL $Tag ok=$ok id=$($rec.program.id) version=$($rec.program.version) quiet=$($rec.program.quiet)"
    }

    'snap' {
        $o = Join-Path $Out "$Tag.tsv.gz"
        $t = Get-Date
        $log = Join-Path $Out "snap-$Tag.txt"
        $code = Invoke-Tool (Join-Path $Tools 'rigtool.exe') @('snap', '-o', $o) $log 1800
        "M5 SNAP $Tag exit=$code seconds=$([int]((Get-Date) - $t).TotalSeconds) bytes=$((Get-Item -LiteralPath $o -ErrorAction SilentlyContinue).Length)"
    }

    'diff' {
        $a, $b = $Tag -split '[+]'
        $o = Join-Path $Out "diff-$a-$b.json"
        $code = Invoke-Tool (Join-Path $Tools 'rigtool.exe') @('diff', '--json', (Join-Path $Out "$a.tsv.gz"), (Join-Path $Out "$b.tsv.gz")) $o 1800
        $j = Read-Json $o
        "M5 DIFF $Tag exit=$code summary=$(if ($j) { ConvertTo-Json $j.summary -Compress })"
    }

    'broker-run' {
        $dir0 = Join-Path $Out 'broker'
        New-Item -ItemType Directory -Force $dir0 | Out-Null
        $etl = Join-Path $dir0 'raw.etl'
        Remove-Item -LiteralPath $etl -Force -ErrorAction SilentlyContinue
        $t0 = Get-Date
        $lm = Start-Logman 'M5RawBroker' $etl
        Start-Sleep -Seconds 2
        $steps = @(@{ op = 'prepare'; program = $NppProgram }, @{ op = 'run'; quiet = $true }, @{ op = 'scan_dump' }, @{ op = 'shutdown' })
        $dir = Start-M5Client 'broker' (New-Spec $steps)
        $ap = Approve-Consent $dir 1 300
        $client = Wait-ClientEnd $dir $WaitSec
        Start-Sleep -Seconds 2
        $ls = Stop-Logman 'M5RawBroker'
        $traces = @(Copy-Fingerprints $t0 (Join-Path $dir0 'fp'))
        $run = Get-StepRec $client 'run_watch'; if (-not $run) { $run = Get-StepRec $client 'run' }
        $resp = $(if ($run -and $run.asks) { @($run.asks)[-1].response } else { $null })
        $sumT = $(if ($resp -and $resp.result) { $resp.result.trace } else { $null })
        $xml = Join-Path $dir0 'raw.xml'
        $tc = Invoke-Tool 'C:\Windows\System32\tracerpt.exe' @($etl, '-o', $xml, '-of', 'XML', '-y') (Join-Path $dir0 'tracerpt.txt') 1800
        $es = Invoke-EtlSum $xml (Join-Path $dir0 'etlsum.json') @('notepad++\uninstall.exe')
        Remove-Item -LiteralPath $xml -Force -ErrorAction SilentlyContinue
        $rec = [ordered]@{ approve = $ap; client = $client; logman = @($lm, $ls); tracerpt_exit = $tc; summary = $sumT; traces = $traces }
        Write-JsonFile $rec (Join-Path $dir0 'broker-run.json') 30
        $doc = $(if ($traces.Count) { $traces[-1].trace })
        "M5 BROKER-RUN pressed=$($ap.press.pressed) outcome=$(if ($resp.result) { $resp.result.outcome }) exit_code=$(if ($resp.result) { $resp.result.exit_code }) error=$(if ($resp.error) { $resp.error.message }) summary=$(if ($sumT) { ConvertTo-Json $sumT -Compress }) doc: $(Format-Trace $doc) etl_events=$($es.events) etl_tree=$(@($es.tree).Count) etl_tid=$($es.issuing_tid.equal)/$($es.issuing_tid.other)"
    }

    'medium-run' {
        $dir0 = Join-Path $Out 'medium'
        New-Item -ItemType Directory -Force $dir0 | Out-Null
        $program = (Get-Content -LiteralPath (Join-Path $Out 'obsidian-program.txt') -Raw).Trim()
        $t0 = Get-Date
        $w = Start-MediumWatch 'medium' $program 'rec' @(@{ op = 'run_user'; program = $program; quiet = $true }, @{ op = 'observed' }, @{ op = 'scan_dump' }, @{ op = 'shutdown' })
        $name = @($w.sessions) | Select-Object -First 1
        $raw = Join-Path $dir0 'raw.rec'
        Remove-Item -LiteralPath $raw -Force -ErrorAction SilentlyContinue
        $er = Start-Process -FilePath (Join-Path $Tools 'etw_record.exe') -ArgumentList @($raw, '45') -PassThru -WindowStyle Hidden -RedirectStandardOutput (Join-Path $dir0 'record.txt') -RedirectStandardError (Join-Path $dir0 'record.err')
        $null = $er.Handle   # caches the handle: ExitCode is read after the process ended
        $second = Join-Path $dir0 'second.xml'
        $tr = $null
        if ($name) { $tr = Start-Process -FilePath 'C:\Windows\System32\tracerpt.exe' -ArgumentList @('-rt', $name, '-o', $second, '-of', 'XML', '-y') -PassThru -WindowStyle Hidden -RedirectStandardOutput (Join-Path $dir0 'second.txt') }
        if ($tr) { $null = $tr.Handle }
        Start-Sleep -Seconds 5
        $consumers = @(& logman.exe query $name -ets 2>&1 | ForEach-Object { "$_" })
        [IO.File]::WriteAllText((Join-Path $w.dir 'continue-rec'), (NowIso))
        $client = Wait-ClientEnd $w.dir $WaitSec
        $recExit = Wait-ProcExit $er 240
        $trExit = Wait-ProcExit $tr 120
        $traces = @(Copy-Fingerprints $t0 (Join-Path $dir0 'fp'))
        $ilog = Join-Path $dir0 'inspect.txt'
        $ic = Invoke-Tool (Join-Path $Tools 'etw_vm.exe') @('inspect', $raw, (Join-Path $dir0 'inspect.json'), '--tree', 'uninstall obsidian.exe') $ilog 900
        $es = Invoke-EtlSum $second (Join-Path $dir0 'second-etlsum.json') @('uninstall obsidian.exe')
        $obs = Get-StepRec $client 'observed'
        $ru = Get-StepRec $client 'run_user'
        $rec = [ordered]@{ watch = $w; session = $name; logman_query = $consumers; client = $client; record_exit = $recExit; tracerpt_exit = $trExit; traces = $traces }
        Write-JsonFile $rec (Join-Path $dir0 'medium-run.json') 30
        $doc = $(if ($traces.Count) { $traces[-1].trace })
        "M5 MEDIUM-RUN session=$name marker_ok=$($w.marker.text -eq $name) watch=$(ConvertTo-Json $w.watch.response.result -Compress) run_user=$(ConvertTo-Json $ru.response.result -Compress) observed_ms=$([int]$obs.ms) observed=$(ConvertTo-Json $obs.response.result.trace -Compress) doc: $(Format-Trace $doc) record_exit=$recExit $(Get-ToolLine $ilog 'M5I') second_exit=$trExit second_events=$($es.events) second_tree=$(@($es.tree).Count) second_tree_events=$(@($es.tree_events).Count)"
    }

    'cost' {
        if ($Tag -cnotmatch '^(npp|obsidian)-(on|off)$') { throw 'cost needs -Tag <npp|obsidian>-<on|off>' }
        Invoke-M5Cost $Matches[1] ($Matches[2] -eq 'on')
    }

    'crash-kill' {
        $program = (Get-Content -LiteralPath (Join-Path $Out 'obsidian-program.txt') -Raw).Trim()
        $w = Start-MediumWatch 'crash1' $program 'hold' @(@{ op = 'hello' })
        $name = @($w.sessions) | Select-Object -First 1
        $bp = [int]$w.launched.broker_pid
        $killed = $false
        try { Stop-Process -Id $bp -Force -ErrorAction Stop; $killed = $true } catch { }
        Start-Sleep -Seconds 3
        $after = Get-EtwSessions
        [IO.File]::WriteAllText((Join-Path $w.dir 'continue-hold'), (NowIso))
        $client = Wait-ClientEnd $w.dir 120
        $rec = [ordered]@{ watch = $w; session = $name; broker_pid = $bp; killed = $killed; broker_alive = [bool](Get-Process -Id $bp -ErrorAction SilentlyContinue); sessions_after = $after; marker_after = (Get-TraceMarker); client = $client }
        Write-JsonFile $rec (Join-Path $Out 'crash-kill.json') 20
        [IO.File]::WriteAllText((Join-Path $Out 'crash-stale.txt'), "$name")
        "M5 CRASH-KILL session=$name marker=$($w.marker.text) marker_ok=$($w.marker.text -eq $name) killed=$killed stale_present=$($after -contains $name)"
    }

    'crash-restart' {
        $stale = (Get-Content -LiteralPath (Join-Path $Out 'crash-stale.txt') -Raw).Trim()
        $before = Get-EtwSessions
        $dir = Start-M5Client 'crash2' (New-Spec @(@{ op = 'pause'; name = 'check'; timeout_ms = 300000 }, @{ op = 'shutdown' }))
        $paused = Wait-File (Join-Path $dir 'paused-check.json') 120
        $gone = Wait-SessionGone $stale 15
        $marker = Get-TraceMarker
        [IO.File]::WriteAllText((Join-Path $dir 'continue-check'), (NowIso))
        $client = Wait-ClientEnd $dir 120
        $rec = [ordered]@{ stale = $stale; present_before = ($before -contains $stale); connected = $paused; gone_after_s = $gone; sessions_after = (Get-EtwSessions); marker_after = $marker; client = $client }
        Write-JsonFile $rec (Join-Path $Out 'crash-restart.json') 20
        "M5 CRASH-RESTART stale=$stale present_before=$($before -contains $stale) connected=$paused gone_after_s=$gone purge_sessions_now=$(@(Get-PurgeSessions).Count) exit=$($client.exit_code)"
    }

    'crash-decoys' {
        $hex = -join ((1..32) | ForEach-Object { '{0:x}' -f (Get-Random -Maximum 16) })
        $valid = "PurgeTrace-$hex"; $prefixOnly = 'PurgeTrace-m5decoy'; $other = 'M5OtherRealtime'
        $made = [ordered]@{}
        foreach ($n in $valid, $prefixOnly, $other) {
            $o = @(& logman.exe start $n -p '{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}' 0x10 5 -rt -ets 2>&1 | ForEach-Object { "$_" })
            $made[$n] = [ordered]@{ exit = $LASTEXITCODE; out = $o }
        }
        $before = Get-EtwSessions
        $dir = Start-M5Client 'crash3' (New-Spec @(@{ op = 'pause'; name = 'check'; timeout_ms = 300000 }, @{ op = 'shutdown' }))
        $paused = Wait-File (Join-Path $dir 'paused-check.json') 120
        $gone = Wait-SessionGone $valid 15
        $after = Get-EtwSessions
        [IO.File]::WriteAllText((Join-Path $dir 'continue-check'), (NowIso))
        $client = Wait-ClientEnd $dir 120
        foreach ($n in $prefixOnly, $other, $valid) { & logman.exe stop $n -ets 2>&1 | Out-Null }
        $rec = [ordered]@{ made = $made; before = $before; connected = $paused; valid_gone_after_s = $gone; after = $after; cleaned = (Get-EtwSessions); client = $client }
        Write-JsonFile $rec (Join-Path $Out 'crash-decoys.json') 20
        "M5 CRASH-DECOYS created=$(($made.Values | ForEach-Object { $_.exit }) -join ',') valid_present_before=$($before -contains $valid) valid_gone_after_s=$gone prefix_only_left=$($after -contains $prefixOnly) other_left=$($after -contains $other)"
    }

    'fail-stop' {
        $program = (Get-Content -LiteralPath (Join-Path $Out 'obsidian-program.txt') -Raw).Trim()
        $w = Start-MediumWatch 'failstop' $program 'acl' @(@{ op = 'run_user'; program = $program; quiet = $true }, @{ op = 'observed' }, @{ op = 'hello' }, @{ op = 'shutdown' })
        $name = @($w.sessions) | Select-Object -First 1
        $acl = [ordered]@{}
        if ($name) {
            Add-Type -TypeDefinition $EtwAclSrc -ErrorAction SilentlyContinue
            $g = Get-SessionGuid $name
            $acl.guid = "$g"
            $user = ([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
            foreach ($sid in 'S-1-5-32-544', 'S-1-5-18', $user) { $acl[$sid] = [M5EtwAcl]::Deny($g, $sid, 0xFFF) }
            $acl.reg = @(Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\WMI\Security' -ErrorAction SilentlyContinue | ForEach-Object { $_.PSObject.Properties.Name } | Where-Object { $_ -like "*$g*" })
        }
        $t = Get-Date
        [IO.File]::WriteAllText((Join-Path $w.dir 'continue-acl'), (NowIso))
        $client = Wait-ClientEnd $w.dir $WaitSec
        $obs = Get-StepRec $client 'observed'
        $hello = Get-StepRec $client 'hello'
        $alive = Get-EtwSessions
        # Undo the denial, then see what is left and whether a new broker's start stops it.
        if ($acl.guid) { Remove-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\WMI\Security' -Name $acl.guid -ErrorAction SilentlyContinue }
        $sweep = $null
        if ($name -and ($alive -contains $name)) {
            $d2 = Start-M5Client 'failstop-sweep' (New-Spec @(@{ op = 'pause'; name = 'check'; timeout_ms = 300000 }, @{ op = 'shutdown' }))
            $null = Wait-File (Join-Path $d2 'paused-check.json') 120
            $sweep = Wait-SessionGone $name 15
            [IO.File]::WriteAllText((Join-Path $d2 'continue-check'), (NowIso))
            $null = Wait-ClientEnd $d2 120
            if ((Get-EtwSessions) -contains $name) { & logman.exe stop $name -ets 2>&1 | Out-Null }
        }
        $rec = [ordered]@{ watch = $w; session = $name; acl = $acl; client = $client; session_alive_after_observed = ($alive -contains $name); sweep_gone_after_s = $sweep; sessions_end = (Get-EtwSessions) }
        Write-JsonFile $rec (Join-Path $Out 'fail-stop.json') 30
        "M5 FAIL-STOP session=$name acl=$(($acl.Values | Select-Object -Skip 1) -join ',') observed_ms=$([int]$obs.ms) observed=$(ConvertTo-Json $obs.response.result.trace -Compress) error=$($obs.response.error.message) hello_ms=$([int]$hello.ms) broker_exit=$($client.exit_code) alive_after=$($alive -contains $name) sweep_gone_after_s=$sweep"
    }

    'stop-elsewhere' {
        $program = (Get-Content -LiteralPath (Join-Path $Out 'obsidian-program.txt') -Raw).Trim()
        $w = Start-MediumWatch 'elsewhere' $program 'stop' @(@{ op = 'run_user'; program = $program; quiet = $true }, @{ op = 'observed' }, @{ op = 'hello' }, @{ op = 'shutdown' })
        $name = @($w.sessions) | Select-Object -First 1
        $so = @(& logman.exe stop $name -ets 2>&1 | ForEach-Object { "$_" }); $sc = $LASTEXITCODE
        Start-Sleep -Seconds 2
        [IO.File]::WriteAllText((Join-Path $w.dir 'continue-stop'), (NowIso))
        $client = Wait-ClientEnd $w.dir $WaitSec
        $obs = Get-StepRec $client 'observed'
        $hello = Get-StepRec $client 'hello'
        $rec = [ordered]@{ watch = $w; session = $name; logman_stop = @($sc, $so); client = $client; sessions_end = (Get-EtwSessions) }
        Write-JsonFile $rec (Join-Path $Out 'stop-elsewhere.json') 30
        "M5 STOP-ELSEWHERE session=$name logman_stop=$sc observed_ms=$([int]$obs.ms) observed=$(ConvertTo-Json $obs.response.result.trace -Compress) error=$($obs.response.error.message) hello_ms=$([int]$hello.ms) broker_exit=$($client.exit_code) purge_sessions_now=$(@(Get-PurgeSessions).Count)"
    }

    'pack' {
        $zip = 'C:\cr\out\m5.zip'
        Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue
        Get-ChildItem -LiteralPath $Out -Recurse -File -Filter '*.etl' | Remove-Item -Force -ErrorAction SilentlyContinue
        Compress-Archive -Path (Join-Path $Out '*') -DestinationPath $zip -Force -CompressionLevel Optimal
        "M5 PACK $((Get-Item $zip).Length)"
    }
}
