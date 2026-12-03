using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

// PID-reuse driver for the close-lockers rig (C# 5: the guest's csc.exe is the .NET Framework one).
//   pidspin.exe <victim pid> <result file> <max tries> <max seconds> <exe> <arguments>
// Terminates the victim process, then creates <exe> suspended in batches of varying size (terminating each batch) until a
// new process gets the victim's PID. The match is resumed and left running; the result file gets one JSON object.
internal static class PidSpin
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFO
    {
        public int cb;
        public string lpReserved, lpDesktop, lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2;
        public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess, hThread;
        public int dwProcessId, dwThreadId;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CreateProcessW(string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags,
        IntPtr env, string cwd, ref STARTUPINFO si, out PROCESS_INFORMATION pi);
    [DllImport("kernel32.dll")] private static extern uint ResumeThread(IntPtr thread);
    [DllImport("kernel32.dll")] private static extern bool TerminateProcess(IntPtr process, uint code);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll")] private static extern uint WaitForSingleObject(IntPtr handle, uint ms);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    private const uint CREATE_SUSPENDED = 0x4;
    private const uint PROCESS_TERMINATE = 0x1;
    private const uint SYNCHRONIZE = 0x100000;

    private static string Json(long tries, long ms, bool matched, int victim, int pid, int distinct, int minPid, int maxPid,
        string note, long killMs, long releaseMs)
    {
        return String.Format("{{\"matched\":{0},\"tries\":{1},\"elapsed_ms\":{2},\"victim_pid\":{3},\"new_pid\":{4}," +
            "\"distinct_pids_seen\":{5},\"min_pid\":{6},\"max_pid\":{7},\"kill_ms\":{8},\"kill_to_first_create_ms\":{9}," +
            "\"note\":\"{10}\"}}", matched ? "true" : "false", tries, ms, victim, pid, distinct, minPid, maxPid, killMs, releaseMs, note);
    }

    private static int Main(string[] args)
    {
        int victim = Int32.Parse(args[0]);
        string result = args[1];
        long maxTries = Int64.Parse(args[2]);
        double maxSeconds = Double.Parse(args[3]);
        string exe = args[4];
        string exeArgs = args[5];
        var clock = Stopwatch.StartNew();
        long killMs = -1;
        if (victim > 0)
        {
            IntPtr h = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, false, victim);
            if (h != IntPtr.Zero)
            {
                TerminateProcess(h, 1);
                WaitForSingleObject(h, 10000);
                CloseHandle(h);
            }
            killMs = clock.ElapsedMilliseconds;
        }
        var seen = new HashSet<int>();
        int minPid = Int32.MaxValue, maxPid = 0;
        long tries = 0;
        long firstCreateMs = -1;
        var random = new Random();
        long lastProgress = 0;
        while (tries < maxTries && clock.Elapsed.TotalSeconds < maxSeconds)
        {
            int batch = random.Next(1, 48);
            var made = new List<PROCESS_INFORMATION>();
            for (int i = 0; i < batch; i++)
            {
                var si = new STARTUPINFO();
                si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
                PROCESS_INFORMATION pi;
                var cmd = new StringBuilder("\"" + exe + "\" " + exeArgs);
                if (!CreateProcessW(exe, cmd, IntPtr.Zero, IntPtr.Zero, false, CREATE_SUSPENDED, IntPtr.Zero, null, ref si, out pi))
                    continue;
                tries++;
                if (firstCreateMs < 0) firstCreateMs = clock.ElapsedMilliseconds - Math.Max(killMs, 0);
                seen.Add(pi.dwProcessId);
                if (pi.dwProcessId < minPid) minPid = pi.dwProcessId;
                if (pi.dwProcessId > maxPid) maxPid = pi.dwProcessId;
                if (pi.dwProcessId == victim)
                {
                    // Keep this one; end the others of the batch first so nothing else is left behind.
                    foreach (var other in made) { TerminateProcess(other.hProcess, 1); CloseHandle(other.hThread); CloseHandle(other.hProcess); }
                    ResumeThread(pi.hThread);
                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                    File.WriteAllText(result, Json(tries, clock.ElapsedMilliseconds, true, victim, pi.dwProcessId, seen.Count,
                        minPid, maxPid, "reused", killMs, firstCreateMs));
                    return 0;
                }
                made.Add(pi);
            }
            foreach (var p in made)
            {
                TerminateProcess(p.hProcess, 1);
                WaitForSingleObject(p.hProcess, 3000);
                CloseHandle(p.hThread);
                CloseHandle(p.hProcess);
            }
            if (clock.ElapsedMilliseconds - lastProgress > 5000)
            {
                lastProgress = clock.ElapsedMilliseconds;
                File.WriteAllText(result + ".progress", Json(tries, clock.ElapsedMilliseconds, false, victim, 0, seen.Count,
                    minPid, maxPid, "running", killMs, firstCreateMs));
            }
        }
        File.WriteAllText(result, Json(tries, clock.ElapsedMilliseconds, false, victim, 0, seen.Count,
            minPid == Int32.MaxValue ? 0 : minPid, maxPid, "cap reached", killMs, firstCreateMs));
        return 1;
    }
}
