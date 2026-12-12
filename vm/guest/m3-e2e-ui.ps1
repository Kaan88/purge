# Purge rig, M3 e2e: the UI Automation driver of the real UI (vm\RIG.md section 17; docs\M3_DESIGN.md 11.2, 13 "UI
# Automation of a WinUI AOT app is flaky in the VM"). Windows PowerShell 5.1, functions only: dot-sourced by
# m3-e2e.ps1, which runs elevated through the agent (UI Automation from high integrity reads and drives a medium
# window; the reverse is what m3-consent proves impossible). The host self-test dot-sources it for the pure helpers.
#
# Elements are found by automation id (the x:Name of the XAML, which WinUI exposes as AutomationId when no explicit
# id is set: ProgramList, UninstallButton, MoveButton, ResultTitleText, UndoAllButton, UndoTitleText, NavQueue, ...;
# the Rust UI, bins\purge-ui, gives its AccessKit nodes the same ids, docs\UI_RUST_PLAN.md "AutomationIds") or, for
# dialog buttons, by id plus name: the Rust UI's own ids (ConfirmUninstallButton, ConfirmNotNowButton,
# DialogPrimaryButton, ...), else WinUI's ContentDialog template parts (PrimaryButton, CloseButton). No coordinates:
# rows are reached by ScrollPattern / ScrollItemPattern (the Rust UI has every row in the tree and no ScrollPattern)
# and selected with SelectionItemPattern; buttons are pressed with InvokePattern (the Rust UI's rail tabs have only
# SelectionItem, which Invoke-E2eElement falls back to). Every wait polls with a deadline; each retry is counted and
# lands in the step record (design 13: "retries are counted and reported").

# ----------------------------------------------------------------------------------------------- pure helpers

# Pure: whether the text of a program row (the row's TextBlock: Name, the "new" tag, a line break, the sub line) is the
# row of the program called $Name. The name must be followed by nothing, by the tag "new" and the end or a line break,
# or by a line break: "Microsoft Visual Studio Code (User)" is not the row of "Microsoft Visual Studio Code".
function Test-E2eRowText([string]$Text, [string]$Name) {
    if (-not $Text -or -not $Name) { return $false }
    if (-not $Text.StartsWith($Name, [StringComparison]::OrdinalIgnoreCase)) { return $false }
    $rest = $Text.Substring($Name.Length)
    # The "new" tag: "Gitnew" before 0293f8f, "Git  new" since (the UI run put spaces before the badge).
    $tag = $rest.TrimStart(' ')
    if ($tag.StartsWith('new', [StringComparison]::Ordinal)) { $rest = $tag.Substring(3) }
    return ($rest.Length -eq 0 -or $rest[0] -eq "`r" -or $rest[0] -eq "`n")
}

# Pure: whether the name of a program row of the Rust UI (bins\purge-ui: one ListItem per row, named "Name, Publisher,
# Size" by app.rs build_tree) is the row of $Name: the name, then ", ". A name that itself goes on with ", " ("Foo,
# Bar" for $Name "Foo") also passes here, which is why Select-E2eProgramRow refuses more than one such row and then
# checks the details pane's DName, which carries the whole name.
function Test-E2eRowLabel([string]$Label, [string]$Name) {
    if (-not $Label -or -not $Name) { return $false }
    $Label.StartsWith("$Name, ", [StringComparison]::OrdinalIgnoreCase)
}

# Pure: whether a bar's text is in $Texts: an element named exactly $Want (WinUI's InfoBar: title and message are
# elements of their own), or one that starts with "$Want " or ends with " $Want" (the Rust UI's bar is one Text named
# "Title Message", ui.rs Ui::infobar). Never a looser substring: "Not started." is not in "Nothing was not started.".
function Test-E2eSaid([string[]]$Texts, [string]$Want) {
    if (-not $Want) { return $false }
    foreach ($t in @($Texts)) {
        if (-not $t) { continue }
        if ($t -ceq $Want -or $t.StartsWith("$Want ", [StringComparison]::Ordinal) -or $t.EndsWith(" $Want", [StringComparison]::Ordinal)) { return $true }
    }
    $false
}

# Pure: the AutomationIds of the Rust UI's dialog buttons for a WinUI ContentDialog part (docs\UI_RUST_PLAN.md,
# AutomationIds): the uninstall confirmation has its own, every other dialog the Dialog* ones.
function Get-E2eDialogIds([string]$Part) {
    switch ($Part) {
        'PrimaryButton' { @('ConfirmUninstallButton', 'DialogPrimaryButton') }
        'SecondaryButton' { @('ConfirmCheckAgainButton', 'DialogSecondaryButton') }
        'CloseButton' { @('ConfirmNotNowButton', 'DialogCloseButton') }
        default { @() }
    }
}

# Pure: the first line of a row text without the "new" tag (what the scorer records as the row seen).
function Get-E2eRowName([string]$Text) {
    $first = (("$Text" -split "`r?`n")[0])
    if ($first.EndsWith('new', [StringComparison]::Ordinal)) { $first = $first.Substring(0, $first.Length - 3).TrimEnd(' ') }
    $first
}

# Pure: a comparable key of a plan / report target (type, then the identifying fields; paths and names fold case as
# Windows does; a firewall rule id does not, as the executor matches it exactly). The guest keys the CLI's preselected
# set and the session's executed items with it; the scorer keys the plans it writes with it.
function Get-E2eTargetKey($Target) {
    if (-not $Target) { return $null }
    $t = "$($Target.type)"
    $f = { param($n) $v = $Target.PSObject.Properties[$n]; if ($v -and $null -ne $v.Value) { "$($v.Value)" } else { '' } }
    switch ($t) {
        'FirewallRule' { return "FirewallRule|$(& $f 'id')" }
        'AppxPackage' { return "AppxPackage|$((& $f 'full_name').ToLowerInvariant())" }
        'Service' { return "Service|$((& $f 'name').ToLowerInvariant())" }
        'Task' { return "Task|$((& $f 'path').ToLowerInvariant())" }
        default { return ("$t|" + (& $f 'path').TrimEnd('\').ToLowerInvariant() + '|' + (& $f 'name').ToLowerInvariant() + '|' + (& $f 'segment').ToLowerInvariant()) }
    }
}

# Pure: {equal, cli_n, ui_n, missing (preselected by the CLI, not executed), extra (executed, not preselected)}.
function Compare-E2eSets([string[]]$Cli, [string[]]$Ui) {
    $a = @($Cli | Where-Object { $_ } | Select-Object -Unique); $b = @($Ui | Where-Object { $_ } | Select-Object -Unique)
    $missing = @($a | Where-Object { $b -cnotcontains $_ }); $extra = @($b | Where-Object { $a -cnotcontains $_ })
    [ordered]@{ equal = ($missing.Count -eq 0 -and $extra.Count -eq 0); cli_n = $a.Count; ui_n = $b.Count; missing = $missing; extra = $extra }
}

# Pure: the journal text and the report of an empty execution, for `rigtool execdiff` on the window of an app whose
# plan preselected nothing (vm\RIG.md section 17, "Nothing preselected"): no session exists, Move was never pressed,
# but snap A / snap B must still show no collateral. The rig writes them (session rig-empty-<app>, zero items,
# committed), never Purge; execdiff then authorises nothing by op, so every record of the window is ambient,
# store, broker-exit or collateral. $At: FILETIME (100 ns since 1601) of the record times.
function New-E2eEmptyExecDocs([string]$App, [uint64]$At) {
    if ($App -cnotmatch '^[a-z0-9][a-z0-9-]*$') { throw "bad app '$App'" }
    $session = "rig-empty-$App"
    $zero = ('0' * 64)
    $counts = [ordered]@{ done = 0; vanished = 0; skipped = 0; held_retry = 0; pending_reboot = 0; failed = 0 }
    $header = [ordered]@{ rec = 'header'; schema = 'purge.journal/1'; session = $session; created = $At; engine_version = 'rig'; app = $App
                          plan_hash = $zero; selection_hash = $zero; policy_version = 'rig'; mode = 'post'; items = 0; allow_irreversible = $false; volumes = @() }
    $commit = [ordered]@{ rec = 'commit'; at = $At; counts = $counts; backup_bytes = 0 }
    $journal = (ConvertTo-Json $header -Compress -Depth 5) + "`n" + (ConvertTo-Json $commit -Compress -Depth 5) + "`n"
    $report = [ordered]@{ schema = 'purge.exec/1'; session = $session; app = $App; plan_hash = $zero; selection_hash = $zero; state = 'Committed'
                          started = $At; finished = $At; items = @(); counts = $counts; backup_bytes = 0; pending_reboot = $false
                          restore_point = [ordered]@{ kind = 'NotRequested' }; warnings = @('rig: nothing was preselected; no session exists') }
    [ordered]@{ session = $session; journal = $journal; report = (ConvertTo-Json $report -Depth 5) }
}

# Pure: whether a process name/path/session is an uninstaller we record for G7 / section 20 review.
# Ignores session-0 msiexec.exe (the SYSTEM Windows Installer service, riglib.ps1:438).
function Test-E2eUninstallerMatch([string]$Name, [string]$Path = '', [string]$Loc = '', [int]$SessionId = -1) {
    if ("$Name" -ieq 'msiexec.exe' -and $SessionId -eq 0) { return $false }
    $under = ($Loc -and $Path -and $Path.StartsWith($Loc.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase))
    $named = ("$Name" -match '^(unins\d*|un_a|au_|uninstall|uninst|helper)\.exe$|^msiexec\.exe$|^_iu[0-9a-z]+\.tmp$')
    ($under -or $named)
}

function Test-E2eKnownIl([string]$Il) {
    $Il -in 'untrusted', 'low', 'medium', 'high', 'system'
}

# Pure: the uninstaller records of the background watcher ($Watch, its procs) and of ui-wait-scan's own polling ($List)
# in one list, each pid once (the watcher's record first: it saw the process earlier; if the earlier record lacked a
# resolved integrity level or path and a later one has it, fill in the resolved fields).
function Merge-E2eUninstallers($Watch, $List) {
    $out = New-Object System.Collections.ArrayList
    $byPid = @{}
    foreach ($p in @(@($Watch) + @($List) | Where-Object { $_ })) {
        $k = "$($p.pid)"
        if ($byPid.ContainsKey($k)) {
            $cur = $byPid[$k]
            if (-not (Test-E2eKnownIl "$($cur.il)") -and (Test-E2eKnownIl "$($p.il)")) {
                $cur.il = $p.il
                if (-not "$($cur.user)" -and "$($p.user)") { $cur.user = $p.user }
            }
            if (-not "$($cur.path)" -and "$($p.path)") { $cur.path = $p.path }
            continue
        }
        $byPid[$k] = $p
        [void]$out.Add($p)
    }
    $out.ToArray()
}

# In-process Win32 uninstaller watcher: subscribes to kernel ETW Win32_ProcessStartTrace (zero polling gaps when
# elevated) and pairs it with fast CreateToolhelp32Snapshot (~3 ms) polling + in-process token integrity lookup
# (<0.2 ms, no m3sec.exe spawn latency). Loaded on demand so read-only host scorers pay no compilation cost.
$script:E2eProcWatchLoaded = $false
function Initialize-E2eProcWatch {
    # (-as [type]) answers $null for an unloaded type; a [type] cast would throw first (F1).
    if ($script:E2eProcWatchLoaded -or ('E2eProcWatch.Monitor' -as [type])) {
        $script:E2eProcWatchLoaded = $true
        return
    }
    $code = @'
using System;
using System.Collections.Generic;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;

namespace E2eProcWatch {
    public sealed class ProcRecord {
        public int pid;
        public string name;
        public string path;
        public string start;
        public string il;
        public string user;
        public int session;
        public string source;
    }

    public sealed class Monitor : IDisposable {
        private static readonly Regex NameRx = new Regex(
            @"^(unins\d*|un_a|au_|uninstall|uninst|helper)\.exe$|^msiexec\.exe$|^_iu[0-9a-z]+\.tmp$",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct PROCESSENTRY32W {
            public uint dwSize;
            public uint cntUsage;
            public uint th32ProcessID;
            public IntPtr th32DefaultHeapID;
            public uint th32ModuleID;
            public uint cntThreads;
            public uint th32ParentProcessID;
            public int pcPriClassBase;
            public uint dwFlags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string szExeFile;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FILETIME {
            public uint dwLowDateTime;
            public uint dwHighDateTime;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint pid);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool Process32FirstW(IntPtr snap, ref PROCESSENTRY32W pe);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool Process32NextW(IntPtr snap, ref PROCESSENTRY32W pe);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool QueryFullProcessImageNameW(IntPtr h, uint flags, StringBuilder buf, ref uint size);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetProcessTimes(IntPtr h, out FILETIME c, out FILETIME e, out FILETIME k, out FILETIME u);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool ProcessIdToSessionId(uint pid, out uint sessionId);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr h);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool GetTokenInformation(IntPtr token, int cls, IntPtr buf, int len, out int retLen);
        [DllImport("advapi32.dll")]
        private static extern IntPtr GetSidSubAuthorityCount(IntPtr sid);
        [DllImport("advapi32.dll")]
        private static extern IntPtr GetSidSubAuthority(IntPtr sid, uint index);

        private readonly object _sync = new object();
        private readonly DateTime _since;
        private readonly string _locPrefix;
        private readonly List<ProcRecord> _list = new List<ProcRecord>();
        private readonly Dictionary<int, ProcRecord> _byPid = new Dictionary<int, ProcRecord>();
        private ManagementEventWatcher _watcher;
        public bool TraceActive { get; private set; }
        public string TraceError { get; private set; }
        public int TraceEvents { get; private set; }

        public Monitor(DateTime since, string loc, bool enableTrace) {
            _since = since;
            string trimmed = string.IsNullOrEmpty(loc) ? "" : loc.TrimEnd('\\');
            _locPrefix = trimmed.Length > 0 ? trimmed + "\\" : "";
            TraceActive = false;
            TraceError = "";
            if (enableTrace) {
                StartTrace();
            }
        }

        // WqlEventQuery.ParseQuery rejects column projections on extrinsic events with ManagementStatus.InvalidParameter;
        // Win32_ProcessStartTrace must be subscribed with SELECT *.
        public const string TraceQuery = "SELECT * FROM Win32_ProcessStartTrace";

        private static void AppendException(StringBuilder sb, Exception ex) {
            sb.Append(ex.GetType().Name);
            var mex = ex as ManagementException;
            if (mex != null) { sb.Append("(").Append(mex.ErrorCode).Append(")"); }
            sb.Append(": ").Append((ex.Message ?? "").Trim());
        }

        private void StartTrace() {
            try {
                var scope = new ManagementScope(@"\\.\root\cimv2");
                scope.Connect();
                var query = new WqlEventQuery(TraceQuery);
                _watcher = new ManagementEventWatcher(scope, query);
                _watcher.EventArrived += OnProcessStart;
                _watcher.Start();
                TraceActive = true;
            } catch (Exception ex) {
                TraceActive = false;
                // The full exception text (type + ManagementStatus code + message + inner), so a failed trace is diagnosable from the file.
                var sb = new StringBuilder();
                AppendException(sb, ex);
                var inner = ex.InnerException;
                while (inner != null) {
                    sb.Append(" <- ");
                    AppendException(sb, inner);
                    inner = inner.InnerException;
                }
                TraceError = sb.ToString();
                if (_watcher != null) {
                    try { _watcher.Dispose(); } catch { }
                    _watcher = null;
                }
            }
        }

        public static bool IsKnownIl(string il) {
            return il == "untrusted" || il == "low" || il == "medium" || il == "high" || il == "system";
        }

        private bool Matches(string name, string path, int sessionId) {
            if (string.Equals(name, "msiexec.exe", StringComparison.OrdinalIgnoreCase) && sessionId == 0) {
                return false;
            }
            bool under = _locPrefix.Length > 0 && !string.IsNullOrEmpty(path) &&
                path.StartsWith(_locPrefix, StringComparison.OrdinalIgnoreCase);
            bool named = !string.IsNullOrEmpty(name) && NameRx.IsMatch(name);
            return under || named;
        }

        private static string ReadIntegrity(IntPtr hProcess) {
            IntPtr tok;
            if (!OpenProcessToken(hProcess, 0x8, out tok)) {
                return "unknown(open " + Marshal.GetLastWin32Error() + ")";
            }
            try {
                int len;
                GetTokenInformation(tok, 25, IntPtr.Zero, 0, out len);
                if (len <= 0) { return "unknown(info " + Marshal.GetLastWin32Error() + ")"; }
                IntPtr buf = Marshal.AllocHGlobal(len);
                try {
                    if (!GetTokenInformation(tok, 25, buf, len, out len)) {
                        return "unknown(info " + Marshal.GetLastWin32Error() + ")";
                    }
                    IntPtr sid = Marshal.ReadIntPtr(buf);
                    int n = Marshal.ReadByte(GetSidSubAuthorityCount(sid));
                    int rid = Marshal.ReadInt32(GetSidSubAuthority(sid, (uint)(n - 1)));
                    if (rid >= 0x4000) return "system";
                    if (rid >= 0x3000) return "high";
                    if (rid >= 0x2000) return "medium";
                    if (rid >= 0x1000) return "low";
                    return "untrusted";
                } finally {
                    Marshal.FreeHGlobal(buf);
                }
            } finally {
                CloseHandle(tok);
            }
        }

        private static string ReadUser(IntPtr hProcess) {
            IntPtr tok;
            if (!OpenProcessToken(hProcess, 0x8, out tok)) { return ""; }
            try {
                using (var id = new WindowsIdentity(tok)) {
                    return id.Name ?? "";
                }
            } catch {
                return "";
            } finally {
                CloseHandle(tok);
            }
        }

        private static bool ProbeProcess(uint pid, out string path, out DateTime created, out int sessionId, out string il, out string user) {
            path = "";
            created = DateTime.MinValue;
            sessionId = -1;
            il = "";
            user = "";
            uint sid;
            if (ProcessIdToSessionId(pid, out sid)) { sessionId = (int)sid; }
            IntPtr h = OpenProcess(0x1000, false, pid);
            if (h == IntPtr.Zero) {
                il = "unknown(open process " + Marshal.GetLastWin32Error() + ")";
                return false;
            }
            try {
                var sb = new StringBuilder(1024);
                uint sz = (uint)sb.Capacity;
                if (QueryFullProcessImageNameW(h, 0, sb, ref sz)) {
                    path = sb.ToString();
                }
                FILETIME c, e, k, u;
                if (GetProcessTimes(h, out c, out e, out k, out u)) {
                    long ft = ((long)c.dwHighDateTime << 32) | c.dwLowDateTime;
                    if (ft > 0) { created = DateTime.FromFileTime(ft); }
                }
                il = ReadIntegrity(h);
                user = ReadUser(h);
                return true;
            } finally {
                CloseHandle(h);
            }
        }

        private void AddOrUpgrade(ProcRecord rec) {
            lock (_sync) {
                ProcRecord cur;
                if (_byPid.TryGetValue(rec.pid, out cur)) {
                    if (!IsKnownIl(cur.il) && IsKnownIl(rec.il)) {
                        cur.il = rec.il;
                        if (string.IsNullOrEmpty(cur.user) && !string.IsNullOrEmpty(rec.user)) { cur.user = rec.user; }
                    }
                    if (string.IsNullOrEmpty(cur.path) && !string.IsNullOrEmpty(rec.path)) { cur.path = rec.path; }
                    return;
                }
                _byPid[rec.pid] = rec;
                _list.Add(rec);
            }
        }

        private void OnProcessStart(object sender, EventArrivedEventArgs args) {
            try {
                var ev = args.NewEvent;
                int pid = Convert.ToInt32(ev["ProcessID"]);
                string name = Convert.ToString(ev["ProcessName"]) ?? "";
                int evSession = -1;
                try {
                    object sObj = ev["SessionID"];
                    if (sObj != null) { evSession = Convert.ToInt32(sObj); }
                } catch { }
                DateTime evTime = DateTime.Now;
                try {
                    object tObj = ev["TIME_CREATED"];
                    if (tObj != null) {
                        long ft = Convert.ToInt64(tObj);
                        if (ft > 0) { evTime = DateTime.FromFileTime(ft); }
                    }
                } catch { }

                lock (_sync) { TraceEvents++; }

                // Skip quick non-matches when no install-location prefix is watched.
                bool namedHit = !string.IsNullOrEmpty(name) && NameRx.IsMatch(name);
                if (!namedHit && _locPrefix.Length == 0) { return; }

                string path; DateTime created; int probeSession; string il; string user;
                bool opened = ProbeProcess((uint)pid, out path, out created, out probeSession, out il, out user);
                int sessionId = evSession >= 0 ? evSession : probeSession;
                if (!Matches(name, path, sessionId)) { return; }
                DateTime start = created != DateTime.MinValue ? created : evTime;
                if (start < _since.AddSeconds(-2)) { return; }
                AddOrUpgrade(new ProcRecord {
                    pid = pid,
                    name = name,
                    path = path,
                    start = start.ToString("o"),
                    il = opened ? il : "exited",
                    user = user,
                    session = sessionId,
                    source = "trace"
                });
            } catch { }
        }

        public void Poll() {
            IntPtr snap = CreateToolhelp32Snapshot(0x00000002, 0);
            if (snap == IntPtr.Zero || snap == new IntPtr(-1)) { return; }
            try {
                var pe = new PROCESSENTRY32W();
                pe.dwSize = (uint)Marshal.SizeOf(typeof(PROCESSENTRY32W));
                if (!Process32FirstW(snap, ref pe)) { return; }
                do {
                    int pid = (int)pe.th32ProcessID;
                    if (pid <= 4) { continue; }
                    string name = pe.szExeFile ?? "";
                    bool namedHit = NameRx.IsMatch(name);
                    if (!namedHit && _locPrefix.Length == 0) { continue; }
                    lock (_sync) {
                        ProcRecord cur;
                        if (_byPid.TryGetValue(pid, out cur) && IsKnownIl(cur.il) && !string.IsNullOrEmpty(cur.path)) {
                            continue;
                        }
                    }
                    string path; DateTime created; int sessionId; string il; string user;
                    if (!ProbeProcess((uint)pid, out path, out created, out sessionId, out il, out user)) {
                        // The process ended between the snapshot and the probe (a sub-second uninstaller): OpenProcess
                        // failed, so its creation time and image cannot be read here. Keep it with the name the
                        // snapshot gave, an unresolved integrity ("exited") and the current time as its start, so
                        // the trace event or a later probe can complete it; never drop it silently.
                        lock (_sync) {
                            ProcRecord cur;
                            if (_byPid.TryGetValue(pid, out cur)) { continue; }
                        }
                        if (!Matches(name, "", -1)) { continue; }
                        AddOrUpgrade(new ProcRecord {
                            pid = pid,
                            name = name,
                            path = "",
                            start = DateTime.Now.ToString("o"),
                            il = "exited",
                            user = "",
                            session = -1,
                            source = "poll"
                        });
                        continue;
                    }
                    if (created == DateTime.MinValue || created < _since) { continue; }
                    if (!Matches(name, path, sessionId)) { continue; }
                    AddOrUpgrade(new ProcRecord {
                        pid = pid,
                        name = name,
                        path = path,
                        start = created.ToString("o"),
                        il = il,
                        user = user,
                        session = sessionId,
                        source = "poll"
                    });
                } while (Process32NextW(snap, ref pe));
            } finally {
                CloseHandle(snap);
            }
        }

        public ProcRecord[] Snapshot() {
            lock (_sync) {
                var copy = new ProcRecord[_list.Count];
                for (int i = 0; i < _list.Count; i++) {
                    var r = _list[i];
                    copy[i] = new ProcRecord {
                        pid = r.pid, name = r.name, path = r.path, start = r.start,
                        il = r.il, user = r.user, session = r.session, source = r.source
                    };
                }
                return copy;
            }
        }

        public static ProcRecord[] PollOnce(DateTime since, string loc) {
            using (var m = new Monitor(since, loc, false)) {
                m.Poll();
                return m.Snapshot();
            }
        }

        public void Dispose() {
            if (_watcher != null) {
                try { _watcher.Stop(); } catch { }
                try { _watcher.Dispose(); } catch { }
                _watcher = null;
            }
        }
    }
}
'@
    Add-Type -TypeDefinition $code -ReferencedAssemblies 'System.Management' -ErrorAction Stop
    $script:E2eProcWatchLoaded = $true
}

function New-E2eUninstallerMonitor([datetime]$Since, [string]$Loc = '', [bool]$EnableTrace = $true) {
    Initialize-E2eProcWatch
    New-Object E2eProcWatch.Monitor($Since, $Loc, $EnableTrace)
}

# Runs the detached uninstaller watch loop (real-time Win32_ProcessStartTrace + fast 25 ms Toolhelp32 poll),
# rewriting $OutFile whenever a new process is caught or an integrity level resolves, until $StopFile or $WaitSec.
function Invoke-E2eUninstallerWatch {
    param(
        [Parameter(Mandatory)][string]$App,
        [Parameter(Mandatory)][datetime]$Since,
        [string]$Loc = '',
        [Parameter(Mandatory)][string]$OutFile,
        [Parameter(Mandatory)][string]$StopFile,
        [int]$WaitSec = 3600,
        [int]$PollMs = 25,
        [bool]$EnableTrace = $true
    )
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $writeDoc = {
        param($d)
        $json = ConvertTo-Json -InputObject $d -Depth 6
        [IO.File]::WriteAllText($OutFile, $json, $utf8)
    }
    $doc = [ordered]@{
        schema = 'purge.rig.m3e2e.watch/1'
        app = $App
        pid = $PID
        since = $Since.ToString('o')
        started = (Get-Date).ToString('o')
        ended = $null
        stopped_by = $null
        trace_active = $false
        trace_error = ''
        trace_events = 0
        polls = 0
        procs = @()
        error = $null
    }
    # The first doc is written before anything that can fail, so a failed watcher leaves a diagnosable file (F2).
    & $writeDoc $doc
    $mon = $null
    try {
        try {
            $mon = New-E2eUninstallerMonitor -Since $Since -Loc $Loc -EnableTrace $EnableTrace
        } catch {
            $doc.error = "monitor start failed: $($_.Exception.Message)"
            $doc.ended = (Get-Date).ToString('o')
            & $writeDoc $doc
            throw
        }
        $doc.trace_active = [bool]$mon.TraceActive
        $doc.trace_error = "$($mon.TraceError)"
        $lastSig = ''
        $deadline = (Get-Date).AddSeconds($(if ($WaitSec -gt 0) { $WaitSec } else { 3600 }))
        & $writeDoc $doc
        while ($true) {
            if (Test-Path -LiteralPath $StopFile) { $doc.stopped_by = 'stop-file'; break }
            if ((Get-Date) -ge $deadline) { $doc.stopped_by = 'timeout'; break }
            try { $mon.Poll() } catch { }
            $doc.polls++
            $snap = @($mon.Snapshot() | ForEach-Object {
                [ordered]@{ pid = $_.pid; name = $_.name; path = $_.path; start = $_.start; il = $_.il; user = $_.user; source = $_.source }
            })
            $sig = (@($snap | ForEach-Object { "$($_.pid)|$($_.il)|$($_.path)" }) -join ';')
            if ($sig -cne $lastSig) {
                $lastSig = $sig
                $doc.procs = $snap
                $doc.trace_events = $mon.TraceEvents
                & $writeDoc $doc
            }
            Start-Sleep -Milliseconds $PollMs
        }
        try { $mon.Poll() } catch { }
        $doc.procs = @($mon.Snapshot() | ForEach-Object {
            [ordered]@{ pid = $_.pid; name = $_.name; path = $_.path; start = $_.start; il = $_.il; user = $_.user; source = $_.source }
        })
        $doc.trace_events = $mon.TraceEvents
        $doc.ended = (Get-Date).ToString('o')
        & $writeDoc $doc
    } catch {
        $doc.error = "$($_.Exception.Message)"
        $doc.ended = (Get-Date).ToString('o')
        try { & $writeDoc $doc } catch { }
        throw
    } finally {
        if ($mon) { $mon.Dispose() }
    }
    $doc
}

# Pure: the exit code a step detail or a bar names ("Finished, exit code 3010", "... exit code 1603. ..."), or $null.
function Get-E2eExitCodeFromText([string]$Text) {
    $m = [regex]::Match("$Text", 'exit code (\d+)')
    if ($m.Success) { [int64]$m.Groups[1].Value } else { $null }
}

# ------------------------------------------------------------------------------------------------- UIA access

$script:E2eUiaLoaded = $false
function Initialize-E2eUia {
    if ($script:E2eUiaLoaded) { return }
    Add-Type -AssemblyName UIAutomationClient
    Add-Type -AssemblyName UIAutomationTypes
    $script:E2eUiaLoaded = $true
}

function New-E2eStep([string]$Name) { [ordered]@{ step = $Name; t = (Get-Date).ToString('o'); ok = $false; retries = 0; detail = $null } }

# The top-level window of process $ProcessId (or $null after $TimeoutSec): a child of the desktop of that process
# whose control type is Window. Not just any child: the Rust UI's process also owns Win32 panes at the top level (the
# winit event target, the text input indicator windows "UAC Input Indicator" / "UAC_InputIndicatorOverlayWnd"), and
# FindFirst on the process id alone returned one of those in the host probe (2026-11-28). Several Windows: the one
# with a name first.
function Get-E2eWindow([int]$ProcessId, [int]$TimeoutSec = 60) {
    Initialize-E2eUia
    $ae = [System.Windows.Automation.AutomationElement]
    $cond = New-Object System.Windows.Automation.AndCondition(
        (New-Object System.Windows.Automation.PropertyCondition($ae::ProcessIdProperty, $ProcessId)),
        (New-Object System.Windows.Automation.PropertyCondition($ae::ControlTypeProperty, [System.Windows.Automation.ControlType]::Window)))
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    do {
        $w = $null
        try {
            $all = @($ae::RootElement.FindAll([System.Windows.Automation.TreeScope]::Children, $cond))
            $w = @($all | Where-Object { "$($_.Current.Name)" }) + @($all) | Select-Object -First 1
        } catch { $w = $null }
        if ($w) { return $w }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)
    $null
}

function Find-E2eById($Root, [string]$Id) {
    if (-not $Root) { return $null }
    $c = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::AutomationIdProperty, $Id)
    try { $Root.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $c) } catch { $null }
}

# A Button by name, optionally with a given automation id (ContentDialog parts: PrimaryButton, CloseButton).
function Find-E2eButton($Root, [string]$Name, [string]$Id = '') {
    if (-not $Root) { return $null }
    $ae = [System.Windows.Automation.AutomationElement]
    $conds = @((New-Object System.Windows.Automation.PropertyCondition($ae::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)),
               (New-Object System.Windows.Automation.PropertyCondition($ae::NameProperty, $Name)))
    if ($Id) { $conds += (New-Object System.Windows.Automation.PropertyCondition($ae::AutomationIdProperty, $Id)) }
    try { $Root.FindFirst([System.Windows.Automation.TreeScope]::Descendants, (New-Object System.Windows.Automation.AndCondition([System.Windows.Automation.Condition[]]$conds))) } catch { $null }
}

# A dialog button. The Rust UI: a Button with that name and one of the ids Get-E2eDialogIds gives for $Part
# (ConfirmUninstallButton, DialogPrimaryButton, ...); two such buttons are ambiguous and give $null. WinUI: the
# ContentDialog template part (PrimaryButton, CloseButton) with that name; else any Button with that name that is not
# one of the pages' own buttons (UninstallButton, DUninstallButton carry the name "Uninstall" too).
function Find-E2eDialogButton($Root, [string]$Name, [string]$Part = 'PrimaryButton') {
    if (-not $Root) { return $null }
    $ae = [System.Windows.Automation.AutomationElement]
    $ids = @(Get-E2eDialogIds $Part)
    if ($ids.Count) {
        $hits = @()
        foreach ($id in $ids) {
            try {
                $c = New-Object System.Windows.Automation.AndCondition(
                    (New-Object System.Windows.Automation.PropertyCondition($ae::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)),
                    (New-Object System.Windows.Automation.PropertyCondition($ae::NameProperty, $Name)),
                    (New-Object System.Windows.Automation.PropertyCondition($ae::AutomationIdProperty, $id)))
                $hits += @($Root.FindAll([System.Windows.Automation.TreeScope]::Descendants, $c))
            } catch { }
        }
        if ($hits.Count -eq 1) { return $hits[0] }
        if ($hits.Count -gt 1) { return $null }
    }
    $b = Find-E2eButton $Root $Name $Part
    if ($b) { return $b }
    # The name-only fallback never takes a page's own button, nor a Rust UI dialog button of another part (asked for
    # "Uninstall" as the CloseButton, ConfirmUninstallButton is not the answer).
    $not = @('UninstallButton', 'DUninstallButton') + @('PrimaryButton', 'SecondaryButton', 'CloseButton' | ForEach-Object { Get-E2eDialogIds $_ })
    $c = New-Object System.Windows.Automation.AndCondition(
        (New-Object System.Windows.Automation.PropertyCondition($ae::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)),
        (New-Object System.Windows.Automation.PropertyCondition($ae::NameProperty, $Name)))
    try {
        foreach ($e in $Root.FindAll([System.Windows.Automation.TreeScope]::Descendants, $c)) {
            if ($not -notcontains "$($e.Current.AutomationId)") { return $e }
        }
    } catch { }
    $null
}

# Waits until $Find returns an element (and, with -Enabled, one that is enabled). Returns {el, retries}.
function Wait-E2eElement([scriptblock]$Find, [int]$TimeoutSec = 60, [switch]$Enabled, [int]$PollMs = 500) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    $n = 0
    do {
        $el = $null
        try { $el = & $Find } catch { $el = $null }
        if ($el) {
            $ok = $true
            if ($Enabled) { try { $ok = [bool]$el.Current.IsEnabled } catch { $ok = $false } }
            if ($ok) { return [pscustomobject]@{ el = $el; retries = $n } }
        }
        $n++
        Start-Sleep -Milliseconds $PollMs
    } while ((Get-Date) -lt $deadline)
    [pscustomobject]@{ el = $null; retries = $n }
}

# Presses an element by its pattern: Invoke, else Toggle, else SelectionItem.Select. Returns the pattern used or $null.
function Invoke-E2eElement($El) {
    if (-not $El) { return $null }
    $p = $null
    if ($El.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$p)) { $p.Invoke(); return 'Invoke' }
    if ($El.TryGetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern, [ref]$p)) { $p.Toggle(); return 'Toggle' }
    if ($El.TryGetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern, [ref]$p)) { $p.Select(); return 'SelectionItem' }
    $null
}

function Get-E2eToggle($El) {
    $p = $null
    if ($El -and $El.TryGetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern, [ref]$p)) { return "$($p.Current.ToggleState)" }
    $null
}

# The confirmation's quiet-mode toggle: WinUI's CheckBox by its name; the Rust UI's QuietSwitch inside the dialog
# node (ContentDialog), never the Uninstall page's own QuietSwitch of WinUI.
function Find-E2eQuietToggle($Root) {
    if (-not $Root) { return $null }
    $q = $null
    try {
        $qc = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::NameProperty, 'Use quiet mode when available')
        $q = $Root.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $qc)
    } catch { }
    if ($q) { return $q }
    $dlg = Find-E2eById $Root 'ContentDialog'
    if ($dlg) { Find-E2eById $dlg 'QuietSwitch' } else { $null }
}

function Get-E2eName($El) { if ($El) { try { "$($El.Current.Name)" } catch { $null } } else { $null } }

# Names of every Text element (and every element with a name, capped) under $Root: what the page says now.
function Get-E2eTexts($Root, [int]$Max = 600) {
    $out = New-Object System.Collections.Generic.List[string]
    if (-not $Root) { return @() }
    try {
        $all = $Root.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
        foreach ($e in $all) {
            if ($out.Count -ge $Max) { break }
            $n = $null
            try { $n = "$($e.Current.Name)" } catch { }
            if ($n -and $n.Trim()) { $out.Add($n) }
        }
    } catch { }
    @($out)
}

# The program row of $Name in the list ProgramList, selected (SelectionItemPattern), and then the only row selected.
# The Rust UI: the one ListItem whose name is the row of $Name (Test-E2eRowLabel; two are refused), and the details
# pane's DName must then say $Name. WinUI: scrolls from the top a page at a time until a Text element whose name is
# the row of $Name (Test-E2eRowText) is realized, then selects its ListItem. $Match (a regex on the name part) is the
# fallback when no row has the exact name. Returns {ok, row_text, how, scrolls, by, selected_n, dname}.
function Select-E2eProgramRow($Win, [string]$Name, [string]$Match = '', [int]$TimeoutSec = 120) {
    Initialize-E2eUia
    $rec = [ordered]@{ ok = $false; row_text = $null; how = $null; scrolls = 0; list_found = $false; by = $null }
    $w = Wait-E2eElement { Find-E2eById $Win 'ProgramList' } $TimeoutSec
    $list = $w.el
    if (-not $list) { return $rec }
    $rec.list_found = $true
    $ae = [System.Windows.Automation.AutomationElement]
    $textCond = New-Object System.Windows.Automation.PropertyCondition($ae::ControlTypeProperty, [System.Windows.Automation.ControlType]::Text)
    $itemCond = New-Object System.Windows.Automation.PropertyCondition($ae::ControlTypeProperty, [System.Windows.Automation.ControlType]::ListItem)
    $rowCond = New-Object System.Windows.Automation.OrCondition($textCond, $itemCond)
    $sp = $null
    # The Rust UI's list has no Scroll pattern (AccessKit has none) and needs none: every row is in the tree.
    $hasScroll = $list.TryGetCurrentPattern([System.Windows.Automation.ScrollPattern]::Pattern, [ref]$sp)
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    $hit = $null
    # The list fills asynchronously (programs.batch, then patches): wait for a first row, then search page by page.
    $null = Wait-E2eElement { $list.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $rowCond) } 60
    if ($hasScroll -and $sp.Current.VerticallyScrollable) { try { $sp.SetScrollPercent([System.Windows.Automation.ScrollPattern]::NoScroll, 0) } catch { } }
    while (-not $hit -and (Get-Date) -lt $deadline) {
        # The Rust UI: the rows are the list's ListItems, named "Name, Publisher, Size" (Test-E2eRowLabel). More than
        # one row of the name (or of the match) is ambiguous: refused, never the first of them. WinUI: the row's Text.
        $items = @($list.FindAll([System.Windows.Automation.TreeScope]::Children, $itemCond))
        $texts = @($list.FindAll([System.Windows.Automation.TreeScope]::Descendants, $textCond))
        $tries = @(
            @('name', { param($e) Test-E2eRowLabel (Get-E2eName $e) $Name }, $items, $true),
            @('name', { param($e) Test-E2eRowText (Get-E2eName $e) $Name }, $texts, $false))
        if ($Match) {
            $tries += , @('match', { param($e) $n = Get-E2eName $e; $n -and (($n -split ', ', 2)[0]) -match $Match }, $items, $true)
            $tries += , @('match', { param($e) $n = Get-E2eName $e; $n -and (Get-E2eRowName $n) -match $Match }, $texts, $false)
        }
        foreach ($try in $tries) {
            $found = @($try[2] | Where-Object { & $try[1] $_ })
            if (-not $found.Count) { continue }
            if ($try[3] -and $found.Count -gt 1) {
                $rec.how = "ambiguous: $($found.Count) rows by $($try[0])"; $rec.candidates = @($found | ForEach-Object { Get-E2eName $_ })
                return $rec
            }
            $hit = $found[0]; $rec.by = $try[0]
            break
        }
        if ($hit) { break }
        if ($hasScroll -and $sp.Current.VerticallyScrollable -and $sp.Current.VerticalScrollPercent -lt 99.5) {
            try { $sp.Scroll([System.Windows.Automation.ScrollAmount]::NoAmount, [System.Windows.Automation.ScrollAmount]::LargeIncrement) } catch { }
            $rec.scrolls++
            Start-Sleep -Milliseconds 400
        } else {
            # At the end (or no scroll bar): the list may still be filling; start over from the top.
            Start-Sleep -Seconds 2
            if ($hasScroll -and $sp.Current.VerticallyScrollable) { try { $sp.SetScrollPercent([System.Windows.Automation.ScrollPattern]::NoScroll, 0) } catch { } }
        }
    }
    if (-not $hit) { return $rec }
    $rec.row_text = Get-E2eName $hit
    # Up to the ListItem (the Rust UI's hit is one); ScrollIntoView, then Select.
    $walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
    $item = $hit
    while ($item -and $item.Current.ControlType -ne [System.Windows.Automation.ControlType]::ListItem) { $item = $walker.GetParent($item); if ($item -and $item.Current.AutomationId -eq 'ProgramList') { $item = $null } }
    if (-not $item) { $rec.how = 'no ListItem above the row text'; return $rec }
    $p = $null
    if ($item.TryGetCurrentPattern([System.Windows.Automation.ScrollItemPattern]::Pattern, [ref]$p)) { try { $p.ScrollIntoView() } catch { } }
    if (-not $item.TryGetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern, [ref]$p)) { $rec.how = 'no SelectionItemPattern on the ListItem'; return $rec }
    $p.Select()
    Start-Sleep -Milliseconds 600
    $rec.how = 'SelectionItem.Select'
    $ok = [bool]$p.Current.IsSelected
    # Only this row: the Rust UI's list is multi-select, and Select on a row already selected among others changes
    # nothing (AccessKit sends no request then), so Uninstall would take them all.
    $lp = $null
    if ($ok -and $list.TryGetCurrentPattern([System.Windows.Automation.SelectionPattern]::Pattern, [ref]$lp)) {
        $sel = @($lp.Current.GetSelection())
        $rec.selected_n = $sel.Count
        if ($sel.Count -ne 1) { $ok = $false; $rec.how = "SelectionItem.Select, but $($sel.Count) rows are selected" }
    }
    # The details pane names the selected program in full (DName, in both UIs): by name, it must be $Name exactly
    # (a row label "Foo, Bar, ..." passes Test-E2eRowLabel for $Name "Foo").
    if ($ok -and $rec.by -eq 'name') {
        $dn = Wait-E2eElement { $d = Find-E2eById $Win 'DName'; if ($d -and (Get-E2eName $d) -ceq $Name) { $d } } 5
        $rec.dname = Get-E2eName (Find-E2eById $Win 'DName')
        if (-not $dn.el -and $null -ne $rec.dname) { $ok = $false; $rec.how = "SelectionItem.Select, but the details pane names '$($rec.dname)'" }
    }
    $rec.ok = $ok
    $rec
}

# Collects what the window says while $Until (a scriptblock returning a non-empty state string) is not met; every
# distinct text seen on the way is kept (a bar may be replaced when the page changes). $Each runs every poll (the
# uninstaller watch). Returns {state, seen[], polls, seconds}.
function Watch-E2eWindow($Win, [scriptblock]$Until, [int]$TimeoutSec, [scriptblock]$Each = $null, [int]$PollMs = 700) {
    $seen = New-Object System.Collections.Generic.List[string]
    $set = New-Object 'System.Collections.Generic.HashSet[string]'
    $t0 = Get-Date
    $deadline = $t0.AddSeconds($TimeoutSec)
    $polls = 0
    $state = $null
    while (-not $state -and (Get-Date) -lt $deadline) {
        $polls++
        foreach ($s in Get-E2eTexts $Win) { if ($set.Add($s)) { $seen.Add($s) } }
        if ($Each) { try { & $Each } catch { } }
        try { $state = & $Until } catch { $state = $null }
        if (-not $state) { Start-Sleep -Milliseconds $PollMs }
    }
    foreach ($s in Get-E2eTexts $Win) { if ($set.Add($s)) { $seen.Add($s) } }
    [pscustomobject]@{ state = $state; seen = @($seen); polls = $polls; seconds = [int]((Get-Date) - $t0).TotalSeconds }
}
