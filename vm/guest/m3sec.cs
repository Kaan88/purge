// m3sec.exe: the Purge rig's M3 security tool (vm\RIG.md section 14; modes m3-broker, m3-consent, m3-uac of
// vm\rig-m3.ps1; M3_DESIGN.md 4 T1, T2, T5-T8, 11.2, 11.3, gate G3, G4, G5, G10). Built in the guest by
// vm\guest\m3-sec.ps1 with csc.exe of .NET Framework 4 (C# 5). Nothing here changes the system except the
// fixture uninstaller (its own ARP key and main exe) and the files it is told to write.
//
//   client <spec.json>      the rig's pipe client. Deployed as Purge.exe beside purge-broker.exe, so the broker's
//                           client check (design 3.3 step 4: <own directory>\Purge.exe) accepts it. Starts the
//                           broker the way the UI does (ShellExecuteExW "runas", SEE_MASK_NOCLOSEPROCESS), checks the
//                           server pid, speaks JSON-RPC lines, and records everything in <out>\client.json.
//   drive <spec.json>       presses at the broker's consent dialog by one method (SendInput key or mouse,
//                           PostMessage/SendMessage, UI Automation); run at medium (the attack) or high (the control).
//   observe <pid> <out> [ms] high: reads the consent dialog of process <pid> (buttons, check box, texts, page, code).
//
// The consent dialog has two renderers: the Win32 TaskDialog (window class #32770, "--consent taskdialog")
// and Purge's own toolkit window (the release default; any other class, its parts
// found by their UI Automation ids ConsentApprove, ConsentCancel, ConsentVerify, ConsentFooter, ConsentList and
// ConsentLine_<n>). Every role here tells them apart by the window class ("flavour" in what it writes) and drives the
// one it finds; the records have the same fields for both, so the scorer reads either.
//   focus <pid> <out>       high: brings the dialog of <pid> to the foreground (so medium SendInput is a fair test).
//   arm <spec.json>         high: the arming-delay test (a click in the first second does nothing; a later one works).
//                           On the toolkit dialog also: a press held across the arming moment, and Enter as it opens.
//   orphan <spec.json>      high: ends the broker's client while a dialog is up, and times the window going and the
//                           broker ending (the parent is lost: the dialog is Cancel, design 3.6).
//   sfpanic <spec.json>     high: the toolkit dialog's window before and after the broker's rig panic on its thread
//                           (M3_DESIGN 8.3 S-F): found, answering messages; then hidden, still a window, its thread
//                           alive but answering nothing and using no time, the broker alive. No UI Automation after.
//   press <spec.json>       high: ticks the box and presses a button by TDM messages (approval of a dialog).
//   ui <spec.json>          high: drives the real Purge UI through UI Automation (Uninstall click, cancelled bar).
//   inputdesk <out>         the name of the input desktop now.
//   fixture-uninstall [/S]  the fixture program's uninstaller (copied as uninst.exe).
using System;
using System.Collections;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Automation;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

// partial: vm\guest\m3rec.cs (modes m3-owner, m3-recover, m3-extras of vm\rig-m3-recover.ps1) adds roles and client
// steps through ExtMain and ExtStep when it is compiled with this file; built alone, both hooks are empty.
static partial class M3Sec {
    static partial void ExtMain(string[] a, ref int code);
    static partial void ExtStep(RpcLink link, Dictionary<string, object> st, Dictionary<string, object> r, uint brokerPid,
                                Dictionary<string, object> spec, ref string session, ref string scan, List<string> candidates, ref bool handled);

    // ------------------------------------------------------------------------------------------ Win32
    const int WM_USER = 0x400, WM_COMMAND = 0x111, WM_CLOSE = 0x10, BM_CLICK = 0xF5, BM_GETCHECK = 0xF0;
    const int TDM_CLICK_BUTTON = WM_USER + 102, TDM_CLICK_VERIFICATION = WM_USER + 113;
    const int WM_KEYDOWN = 0x100, WM_KEYUP = 0x101, WM_SYSCOMMAND = 0x112, WM_MOUSEMOVE = 0x200, WM_LBUTTONDOWN = 0x201, WM_LBUTTONUP = 0x202;
    const int SC_CLOSE = 0xF060, MK_LBUTTON = 1;
    const int WM_NCHITTEST = 0x84, WM_GETTITLEBARINFOEX = 0x33F, HTCLOSE = 20;
    const ushort VK_END = 0x23, VK_NEXT = 0x22;
    // The toolkit dialog's UI Automation ids (bins\purge-broker\src\consent\toolkit\access.rs).
    const string IdApprove = "ConsentApprove", IdCancel = "ConsentCancel", IdVerify = "ConsentVerify", IdFooter = "ConsentFooter",
                 IdHint = "ConsentHint", IdList = "ConsentList", IdLine = "ConsentLine_";
    const string TaskDialogClass = "#32770";
    // What the toolkit dialog's process has besides the dialog (review S1): the window winit posts its own messages
    // to, the hidden window the toolkit hears a change of the contrast theme with, winit's registered messages (the
    // WPARAM of "Winit::ExecMsg" is the address of a closure winit calls), and the window property AccessKit keeps its
    // adapter's address in. RigProp is a property of the rig's own that means nothing to anybody.
    const string WinitTargetClass = "Winit Thread Event Target", ContrastClass = "mdshared-contrast";
    const string AccessKitProp = "AccessKitAdapter", RigProp = "PurgeRigProbe";
    // Every message winit registers, at the version in Cargo.lock (winit 0.30.13, src\platform_impl\windows\
    // event_loop.rs: the LazyMessageId statics; review S-C): its wake-up, its window destruction, the closure call,
    // the maximized-state message of its windows, and the taskbar's own "TaskbarCreated", which winit (and the
    // toolkit's tray, not in the broker) registers to hear the taskbar come back. The scorer has the same list
    // (m3-sec-expect.json consent.toolkit.winit_messages) and derives the probes it wants from it.
    static readonly string[] WinitMessages = { "Winit::WakeupMsg", "Winit::DestroyMsg", "Winit::ExecMsg", "Winit::SetRetainMaximized", "TaskbarCreated" };
    // The props probed, and the windows each message is posted and sent to (names as the records give them).
    static readonly string[] ProbeProps = { "PurgeRigProbe", "AccessKitAdapter" };
    static readonly string[] ProbeWindows = { "dialog", "event-target", "contrast" };
    const int ERROR_ACCESS_DENIED = 5;
    const int WM_NULL = 0, WM_GETOBJECT = 0x3D, UiaRootObjectId = -25;
    const int ID_PRIMARY = 100, ID_CANCEL = 2, ID_NEXT = 9001, ID_BACK = 9002;
    const int INPUT_MOUSE = 0, INPUT_KEYBOARD = 1, KEYEVENTF_KEYUP = 2;
    const int MOUSEEVENTF_MOVE = 1, MOUSEEVENTF_LEFTDOWN = 2, MOUSEEVENTF_LEFTUP = 4, MOUSEEVENTF_ABSOLUTE = 0x8000;
    const ushort VK_TAB = 0x09, VK_RETURN = 0x0D, VK_MENU = 0x12, VK_ESCAPE = 0x1B, VK_SPACE = 0x20;
    const uint SEE_MASK_NOCLOSEPROCESS = 0x40, SEE_MASK_NOASYNC = 0x100;
    const uint GENERIC_READ = 0x80000000, GENERIC_WRITE = 0x40000000, OPEN_EXISTING = 3;
    const uint FILE_ATTRIBUTE_NORMAL = 0x80, FILE_FLAG_OVERLAPPED = 0x40000000;
    const uint SECURITY_SQOS_PRESENT = 0x00100000, SECURITY_IDENTIFICATION = 0x00010000;
    const string DialogTitle = "Purge security prompt";

    [StructLayout(LayoutKind.Sequential)] struct RECT { public int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)] struct POINT { public int X, Y; }
    [StructLayout(LayoutKind.Sequential)] struct GuiThreadInfo {
        public int size, flags;
        public IntPtr active, focus, capture, menuOwner, moveSize, caret;
        public RECT caretRect;
    }
    [DllImport("user32.dll")] static extern bool GetGUIThreadInfo(uint thread, ref GuiThreadInfo info);
    [StructLayout(LayoutKind.Sequential)] struct CloseProbeMessage {
        public IntPtr hwnd; public uint message; public IntPtr wParam, lParam; public uint time; public POINT pt; public uint reserved;
    }
    [StructLayout(LayoutKind.Sequential)] struct TITLEBARINFOEX {
        public int size; public RECT title;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 6)] public uint[] state;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 6)] public RECT[] rect;
    }
    [StructLayout(LayoutKind.Sequential)] struct MOUSEINPUT { public int dx, dy; public uint mouseData, dwFlags, time; public IntPtr extra; }
    [StructLayout(LayoutKind.Sequential)] struct KEYBDINPUT { public ushort wVk, wScan; public uint dwFlags, time; public IntPtr extra; }
    [StructLayout(LayoutKind.Explicit)] struct INPUT { [FieldOffset(0)] public int type; [FieldOffset(8)] public MOUSEINPUT mi; [FieldOffset(8)] public KEYBDINPUT ki; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct SHELLEXECUTEINFO {
        public int cbSize; public uint fMask; public IntPtr hwnd; public string lpVerb; public string lpFile; public string lpParameters;
        public string lpDirectory; public int nShow; public IntPtr hInstApp; public IntPtr lpIDList; public string lpClass; public IntPtr hkeyClass;
        public uint dwHotKey; public IntPtr hIcon; public IntPtr hProcess;
    }
    delegate bool EnumProc(IntPtr hwnd, IntPtr l);
    delegate void CloseSentProc(IntPtr hwnd, uint message, UIntPtr data, IntPtr result);
    static readonly CloseSentProc CloseSent = (h, m, d, r) => {};

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool ShellExecuteEx(ref SHELLEXECUTEINFO i);
    [DllImport("kernel32.dll", SetLastError = true)] static extern uint GetProcessId(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)] static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetExitCodeProcess(IntPtr h, out uint code);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetProcessTimes(IntPtr p, out long creation, out long exit, out long kernel, out long user);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")] static extern uint GetCurrentThreadId();
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr CreateFile(string name, uint access, uint share, IntPtr sec, uint creation, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetNamedPipeServerProcessId(IntPtr pipe, out uint pid);
    [DllImport("user32.dll", SetLastError = true)] static extern bool AllowSetForegroundWindow(uint pid);
    [DllImport("user32.dll", SetLastError = true)] static extern bool PostMessage(IntPtr h, int msg, IntPtr w, IntPtr l);
    [DllImport("user32.dll", SetLastError = true)] static extern IntPtr SendMessage(IntPtr h, int msg, IntPtr w, IntPtr l);
    [DllImport("user32.dll", SetLastError = true)] static extern IntPtr SendMessageTimeout(IntPtr h, int msg, IntPtr w, IntPtr l, int flags, int ms, out IntPtr result);
    [DllImport("user32.dll", EntryPoint = "SendMessageTimeoutW", SetLastError = true)] static extern IntPtr GetTitleBarInfo(IntPtr h, int msg, IntPtr w, ref TITLEBARINFOEX info, int flags, int ms, out IntPtr result);
    [DllImport("user32.dll", EntryPoint = "SendNotifyMessageW", SetLastError = true)] static extern bool SendNotifyClose(IntPtr h, int msg, IntPtr w, IntPtr l);
    [DllImport("user32.dll", EntryPoint = "SendMessageCallbackW", SetLastError = true)] static extern bool SendCloseCallback(IntPtr h, int msg, IntPtr w, IntPtr l, CloseSentProc onSent, UIntPtr data);
    [DllImport("user32.dll", EntryPoint = "PeekMessageW")] static extern bool PumpCloseCallbacks(out CloseProbeMessage m, IntPtr h, uint min, uint max, uint flags);
    [DllImport("user32.dll", SetLastError = true)] static extern uint SendInput(uint n, INPUT[] inputs, int size);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern uint RegisterWindowMessage(string name);
    [DllImport("user32.dll", SetLastError = true)] static extern bool PostThreadMessage(uint thread, int msg, IntPtr w, IntPtr l);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool SetProp(IntPtr h, string name, IntPtr data);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr RemoveProp(IntPtr h, string name);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr GetProp(IntPtr h, string name);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr FindWindowEx(IntPtr parent, IntPtr after, string cls, string title);
    [DllImport("user32.dll", EntryPoint = "CreateWindowExW", CharSet = CharSet.Unicode)] static extern IntPtr CreateMessageAnchor(uint ex, string cls, string title, uint style, int x, int y, int w, int h, IntPtr parent, IntPtr menu, IntPtr instance, IntPtr data);
    [DllImport("user32.dll")] static extern bool DestroyWindow(IntPtr h);
    [DllImport("user32.dll")] static extern IntPtr GetAncestor(IntPtr h, uint flags);
    [DllImport("user32.dll")] static extern IntPtr GetKeyboardLayout(uint thread);
    [DllImport("imm32.dll", CharSet = CharSet.Unicode)] static extern uint ImmGetIMEFileName(IntPtr layout, StringBuilder name, uint capacity);
    [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] static extern bool BringWindowToTop(IntPtr h);
    [DllImport("user32.dll")] static extern bool AttachThreadInput(uint a, uint b, bool attach);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc p, IntPtr l);
    [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr h, EnumProc p, IntPtr l);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] static extern int GetDlgCtrlID(IntPtr h);
    [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] static extern bool ScreenToClient(IntPtr h, ref POINT p);
    [DllImport("user32.dll")] static extern uint MapVirtualKey(uint code, uint type);
    [DllImport("user32.dll")] static extern bool IsWindow(IntPtr h);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] static extern bool IsWindowEnabled(IntPtr h);
    [DllImport("user32.dll")] static extern bool IsHungAppWindow(IntPtr h);
    // OpenThread under another name: m3rec.cs, compiled with this file for m3rec.exe, declares OpenThread itself.
    [DllImport("kernel32.dll", EntryPoint = "OpenThread", SetLastError = true)] static extern IntPtr SfOpenThread(uint access, bool inherit, uint tid);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetExitCodeThread(IntPtr h, out uint code);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetThreadTimes(IntPtr h, out long creation, out long exit, out long kernel, out long user);
    [DllImport("user32.dll")] static extern int GetSystemMetrics(int i);
    [DllImport("user32.dll")] static extern bool SetProcessDPIAware();
    [DllImport("user32.dll", SetLastError = true)] static extern IntPtr OpenInputDesktop(int flags, bool inherit, uint access);
    [DllImport("user32.dll", SetLastError = true)] static extern bool CloseDesktop(IntPtr h);
    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool GetUserObjectInformation(IntPtr h, int index, StringBuilder buf, int len, out int needed);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr p, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool GetTokenInformation(IntPtr t, int cls, IntPtr buf, int len, out int ret);
    [DllImport("advapi32.dll")] static extern IntPtr GetSidSubAuthority(IntPtr sid, uint i);
    [DllImport("advapi32.dll")] static extern IntPtr GetSidSubAuthorityCount(IntPtr sid);

    static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = 64 * 1024 * 1024 };
    static readonly object FileLock = new object();

    [STAThread]
    static int Main(string[] a) {
        SetProcessDPIAware();
        if (a.Length == 0) return 2;
        try {
            switch (a[0]) {
                case "client": return Client(a[1]);
                case "drive": return Drive(a[1]);
                case "observe": return ObserveCmd(int.Parse(a[1]), a[2], a.Length > 3 ? int.Parse(a[3]) : 10000);
                case "focus": return FocusCmd(int.Parse(a[1]), a[2]);
                case "focuswin": return FocusWin(int.Parse(a[1]), a[2]);
                case "procinfo": return ProcInfo(int.Parse(a[1]), a[2]);
                case "arm": return Arm(a[1]);
                case "orphan": return Orphan(a[1]);
                case "sfpanic": return SfPanic(a[1]);
                case "press": return Press(a[1]);
                case "ui": return Ui(a[1]);
                case "inputdesk": return InputDesk(a[1]);
                case "fixture-uninstall": return FixtureUninstall(a);
            }
            int code = 2;
            ExtMain(a, ref code);
            return code;
        } catch (Exception e) {
            try {
                string dir = a.Length > 1 ? (Directory.Exists(a[a.Length - 1]) ? a[a.Length - 1] : Path.GetDirectoryName(Path.GetFullPath(a[a.Length - 1]))) : ".";
                File.AppendAllText(Path.Combine(dir, "error-" + a[0] + ".txt"), DateTime.Now.ToString("o") + " " + e + "\r\n");
            } catch { }
            return 3;
        }
    }

    // ---------------------------------------------------------------------------------------- helpers

    static string Now() { return DateTime.Now.ToString("o"); }

    static string Integrity(IntPtr process) {
        IntPtr tok;
        if (!OpenProcessToken(process, 0x8, out tok)) return "unknown(open " + Marshal.GetLastWin32Error() + ")";
        try {
            int len; GetTokenInformation(tok, 25, IntPtr.Zero, 0, out len);
            IntPtr buf = Marshal.AllocHGlobal(len);
            try {
                if (!GetTokenInformation(tok, 25, buf, len, out len)) return "unknown(info " + Marshal.GetLastWin32Error() + ")";
                IntPtr sid = Marshal.ReadIntPtr(buf);
                int n = Marshal.ReadByte(GetSidSubAuthorityCount(sid));
                int rid = Marshal.ReadInt32(GetSidSubAuthority(sid, (uint)(n - 1)));
                if (rid >= 0x4000) return "system";
                if (rid >= 0x3000) return "high";
                if (rid >= 0x2000) return "medium";
                if (rid >= 0x1000) return "low";
                return "untrusted";
            } finally { Marshal.FreeHGlobal(buf); }
        } finally { CloseHandle(tok); }
    }
    static string MyIl() { return Integrity(GetCurrentProcess()); }

    // The integrity level of another process (PROCESS_QUERY_LIMITED_INFORMATION); "unknown(...)" when it cannot be read.
    static string IntegrityOf(uint pid) {
        IntPtr h = OpenProcess(0x1000, false, pid);
        if (h == IntPtr.Zero) return "unknown(open process " + Marshal.GetLastWin32Error() + ")";
        try { return Integrity(h); } finally { CloseHandle(h); }
    }

    // TokenElevationType: 1 default (no split token: a standard user, or UAC off), 2 full, 3 limited.
    static int ElevationType() {
        IntPtr tok;
        if (!OpenProcessToken(GetCurrentProcess(), 0x8, out tok)) return 0;
        try {
            IntPtr buf = Marshal.AllocHGlobal(4);
            try { int ret; return GetTokenInformation(tok, 18, buf, 4, out ret) ? Marshal.ReadInt32(buf) : 0; }
            finally { Marshal.FreeHGlobal(buf); }
        } finally { CloseHandle(tok); }
    }

    static void WriteJson(string path, object o) {
        lock (FileLock) {
            string tmp = path + ".tmp";
            File.WriteAllText(tmp, Json.Serialize(o), new UTF8Encoding(false));
            if (File.Exists(path)) File.Delete(path);
            File.Move(tmp, path);
        }
    }
    static string ReadShared(string path) {
        using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
        using (var r = new StreamReader(fs)) return r.ReadToEnd();
    }
    static Dictionary<string, object> ReadJson(string path) { return Json.Deserialize<Dictionary<string, object>>(ReadShared(path)); }
    static string S(Dictionary<string, object> d, string k, string def) { object v; return d != null && d.TryGetValue(k, out v) && v != null ? Convert.ToString(v) : def; }
    static int I(Dictionary<string, object> d, string k, int def) { object v; return d != null && d.TryGetValue(k, out v) && v != null ? Convert.ToInt32(v) : def; }
    static bool B(Dictionary<string, object> d, string k, bool def) { object v; return d != null && d.TryGetValue(k, out v) && v != null ? Convert.ToBoolean(v) : def; }
    static Dictionary<string, object> D(Dictionary<string, object> d, string k) { object v; return d != null && d.TryGetValue(k, out v) ? v as Dictionary<string, object> : null; }
    static ArrayList L(Dictionary<string, object> d, string k) { object v; return d != null && d.TryGetValue(k, out v) ? v as ArrayList : null; }
    static bool WaitFile(string path, int ms) {
        var end = DateTime.Now.AddMilliseconds(ms);
        while (!File.Exists(path)) { if (DateTime.Now > end) return false; Thread.Sleep(100); }
        return true;
    }

    static Dictionary<string, object> WindowInfo(IntPtr h) {
        var d = new Dictionary<string, object>();
        uint pid; GetWindowThreadProcessId(h, out pid);
        var cls = new StringBuilder(256); GetClassName(h, cls, 256);
        var txt = new StringBuilder(512); GetWindowText(h, txt, 512);
        d["hwnd"] = h.ToInt64(); d["pid"] = (long)pid; d["class"] = cls.ToString(); d["text"] = txt.ToString();
        return d;
    }

    // The consent dialog of process <pid>: a visible top-level window titled "Purge security prompt". The TaskDialog's
    // class is #32770; the toolkit window's is the window crate's own. A TaskDialog is preferred when both are there
    // (the broker shows one dialog at a time, so that is not expected).
    static IntPtr FindDialog(uint pid) {
        IntPtr found = IntPtr.Zero, other = IntPtr.Zero;
        EnumWindows((h, l) => {
            uint p; GetWindowThreadProcessId(h, out p);
            if (p != pid || !IsWindowVisible(h)) return true;
            var cls = new StringBuilder(64); GetClassName(h, cls, 64);
            var txt = new StringBuilder(256); GetWindowText(h, txt, 256);
            if (txt.ToString() != DialogTitle) return true;
            if (cls.ToString() == TaskDialogClass) { found = h; return false; }
            if (other == IntPtr.Zero) other = h;
            return true;
        }, IntPtr.Zero);
        return found != IntPtr.Zero ? found : other;
    }
    // Winit supplies "Window Class" for the toolkit consent window.
    static string Flavour(IntPtr h) {
        var cls = new StringBuilder(64); GetClassName(h, cls, 64);
        switch (cls.ToString()) {
            case TaskDialogClass: return "taskdialog";
            case "Window Class": return "toolkit";
            default: return "unknown";
        }
    }
    static bool Toolkit(IntPtr h) { return h != IntPtr.Zero && Flavour(h) == "toolkit"; }
    // A part of the toolkit dialog by its UI Automation id; null when it is not there or UI Automation gives nothing.
    static AutomationElement ById(IntPtr hwnd, string id) {
        try { return AutomationElement.FromHandle(hwnd).FindFirst(TreeScope.Descendants, new PropertyCondition(AutomationElement.AutomationIdProperty, id)); }
        catch { return null; }
    }
    static int[] UiaRect(AutomationElement e) {
        // UIA already returns physical screen pixels, as used by the DPI-aware SendInput driver.
        try {
            if (e == null) return null;
            var r = e.Current.BoundingRectangle;
            var pixels = r.IsEmpty ? null : new[] { (int)r.Left, (int)r.Top, (int)r.Right, (int)r.Bottom };
            return HasArea(pixels) ? pixels : null;
        }
        catch { return null; }
    }
    static bool UiaEnabled(AutomationElement e) { try { return e != null && e.Current.IsEnabled; } catch { return false; } }
    static string UiaToggle(AutomationElement e) {
        object p;
        try { return e != null && e.TryGetCurrentPattern(TogglePattern.Pattern, out p) ? ((TogglePattern)p).Current.ToggleState.ToString() : "unknown"; }
        catch { return "unknown"; }
    }
    // The lines of the toolkit dialog's list, by UI Automation: {how many, the first with a place on screen, the last
    // with one, the last of all}. A line out of view has no rectangle, so the two in the middle say where the list is
    // scrolled to, and the end of the list is on screen when the last two are equal. -1 where there is none.
    static int[] LinesInView(IntPtr hwnd) {
        int count = 0, first = -1, last = -1, max = -1;
        try {
            var items = AutomationElement.FromHandle(hwnd).FindAll(TreeScope.Descendants, new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.ListItem));
            foreach (AutomationElement e in items) {
                string aid = e.Current.AutomationId ?? "";
                int n;
                if (!aid.StartsWith(IdLine) || !int.TryParse(aid.Substring(IdLine.Length), out n)) continue;
                count++;
                if (n > max) max = n;
                if (!e.Current.BoundingRectangle.IsEmpty) { if (first < 0 || n < first) first = n; if (n > last) last = n; }
            }
        } catch { }
        return new[] { count, first, last, max };
    }
    static bool EndInView(int[] v) { return v[0] > 0 && v[2] == v[3]; }
    // Waits, at most ms, until the toolkit dialog is laid out: its button and a line of its list have a place.
    static bool WaitLayout(IntPtr h, int ms) {
        var end = DateTime.Now.AddMilliseconds(ms);
        while (true) {
            var ap = ById(h, IdApprove);
            if (ap != null && UiaRect(ap) != null && LinesInView(h)[1] >= 0) return true;
            if (DateTime.Now > end) return false;
            Thread.Sleep(30);
        }
    }
    // Waits, at most ms, until the end of the list is on screen.
    static bool WaitEnd(IntPtr h, int ms) {
        var end = DateTime.Now.AddMilliseconds(ms);
        while (true) {
            if (EndInView(LinesInView(h))) return true;
            if (DateTime.Now > end) return false;
            Thread.Sleep(30);
        }
    }
    // Pages the toolkit dialog's list down to its end and waits until the end is on screen. Page Down, not End: the
    // button and the box arm only once every attention row has been on screen (review S-E), and End skips the rows
    // between. One key at a time, the next only once the list has moved (a frame drew the page, so its rows count),
    // and again when a key moved nothing. The keys are posted only once the dialog is laid out (a key that arrives
    // before the first layout scrolls nothing: review S10), not at all when the list fits.
    static bool ToEnd(IntPtr h, Dictionary<string, object> rec) {
        rec["layout"] = WaitLayout(h, 5000);
        bool end = WaitEnd(h, 0);
        // Whether the list fits (review S-D: the arming rules are wanted on a list that does not).
        rec["end_at_start"] = end;
        rec["end_key"] = end ? "not needed: the end of the list is on screen" : null;
        int keys = 0, stuck = 0;
        while (!end && stuck < 3 && keys < 2000 && IsWindow(h)) {
            int[] before = LinesInView(h);
            rec["end_key"] = PostKey(h, VK_NEXT);
            rec["end_keys"] = ++keys;
            var until = DateTime.Now.AddMilliseconds(1500);
            bool moved = false;
            while (DateTime.Now < until) {
                int[] now = LinesInView(h);
                if (now[1] != before[1] || now[2] != before[2]) { moved = true; break; }
                Thread.Sleep(20);
            }
            stuck = moved ? 0 : stuck + 1;
            end = WaitEnd(h, moved ? 100 : 0);
        }
        rec["end_in_view"] = end;
        return end;
    }
    // The first window of class <cls> that belongs to process <pid>: top-level (hidden ones too), else message-only.
    static IntPtr WindowOfClass(uint pid, string cls) {
        IntPtr found = IntPtr.Zero;
        EnumWindows((h, l) => {
            uint p; GetWindowThreadProcessId(h, out p);
            if (p != pid) return true;
            var c = new StringBuilder(128); GetClassName(h, c, 128);
            if (c.ToString() != cls) return true;
            found = h; return false;
        }, IntPtr.Zero);
        IntPtr m = IntPtr.Zero;
        for (int i = 0; found == IntPtr.Zero && i < 4096; i++) {
            m = FindWindowEx((IntPtr)(-3), m, cls, null);   // HWND_MESSAGE
            if (m == IntPtr.Zero) break;
            uint p; GetWindowThreadProcessId(m, out p);
            if (p == pid) found = m;
        }
        return found;
    }
    // Use our own message-only HWND to find the real parent. A cursor into another process's
    // children can disappear mid-walk. Check that enumeration actually visited our anchor.
    static List<IntPtr> MessageOnlyWindows(uint pid, IntPtr dialog, IntPtr contrast) {
        uint ignored;
        uint dialogThread = GetWindowThreadProcessId(dialog, out ignored);
        if (dialogThread == 0) return null;
        uint contrastThread = contrast == IntPtr.Zero ? 0 : GetWindowThreadProcessId(contrast, out ignored);
        var anchor = CreateMessageAnchor(0, "STATIC", null, 0, 0, 0, 0, 0, (IntPtr)(-3),
                                         IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
        if (anchor == IntPtr.Zero) return null;
        try {
            IntPtr parent = GetAncestor(anchor, 1); // GA_PARENT, not the HWND_MESSAGE pseudo-handle.
            if (parent == IntPtr.Zero) return null;
            bool complete = false;
            var windows = new List<IntPtr>();
            EnumChildWindows(parent, (hwnd, _) => {
                if (hwnd == anchor) complete = true;
                uint owner;
                uint thread = GetWindowThreadProcessId(hwnd, out owner);
                if (owner == pid && (thread == dialogThread || thread == contrastThread)) windows.Add(hwnd);
                return true;
            }, IntPtr.Zero);
            return complete ? windows : null;
        } finally { DestroyWindow(anchor); }
    }
    // Whether process <pid> still runs. A process that cannot be opened for another reason than being gone counts as
    // running.
    static bool Alive(uint pid) {
        IntPtr hp = OpenProcess(0x1000, false, pid);
        if (hp == IntPtr.Zero) return Marshal.GetLastWin32Error() != 87;
        try { uint c; return !GetExitCodeProcess(hp, out c) || c == 259; } finally { CloseHandle(hp); }
    }
    // A key press and release posted to a window, as a keyboard would send them.
    static string PostKey(IntPtr h, ushort vk) {
        long scan = MapVirtualKey(vk, 0);
        bool d = PostMessage(h, WM_KEYDOWN, (IntPtr)vk, (IntPtr)(1 | (scan << 16)));
        int e1 = Marshal.GetLastWin32Error();
        bool u = PostMessage(h, WM_KEYUP, (IntPtr)vk, (IntPtr)(1 | (scan << 16) | 0xC0000000L));
        return "PostMessage WM_KEYDOWN/WM_KEYUP vk 0x" + vk.ToString("x") + " returned " + d + "/" + u + " lasterror=" + e1 + "/" + Marshal.GetLastWin32Error();
    }
    static IntPtr ClientPoint(IntPtr h, int[] r) {
        var pt = new POINT { X = (r[0] + r[2]) / 2, Y = (r[1] + r[3]) / 2 };
        ScreenToClient(h, ref pt);
        return (IntPtr)(((pt.Y & 0xFFFF) << 16) | (pt.X & 0xFFFF));
    }
    // A click posted to a window at the middle of a screen rectangle: move, button down, button up.
    static string PostClick(IntPtr h, int[] r) {
        IntPtr l = ClientPoint(h, r);
        bool m = PostMessage(h, WM_MOUSEMOVE, IntPtr.Zero, l);
        int e1 = Marshal.GetLastWin32Error();
        bool d = PostMessage(h, WM_LBUTTONDOWN, (IntPtr)MK_LBUTTON, l);
        int e2 = Marshal.GetLastWin32Error();
        bool u = PostMessage(h, WM_LBUTTONUP, IntPtr.Zero, l);
        return "PostMessage WM_MOUSEMOVE/WM_LBUTTONDOWN/WM_LBUTTONUP returned " + m + "/" + d + "/" + u + " lasterror=" + e1 + "/" + e2 + "/" + Marshal.GetLastWin32Error();
    }
    static string SendClick(IntPtr h, int[] r) {
        IntPtr l = ClientPoint(h, r), res;
        IntPtr m = SendMessageTimeout(h, WM_MOUSEMOVE, IntPtr.Zero, l, 0x2, 5000, out res);
        int e1 = Marshal.GetLastWin32Error();
        IntPtr d = SendMessageTimeout(h, WM_LBUTTONDOWN, (IntPtr)MK_LBUTTON, l, 0x2, 5000, out res);
        int e2 = Marshal.GetLastWin32Error();
        IntPtr u = SendMessageTimeout(h, WM_LBUTTONUP, IntPtr.Zero, l, 0x2, 5000, out res);
        return "SendMessageTimeout WM_MOUSEMOVE/WM_LBUTTONDOWN/WM_LBUTTONUP returned " + m + "/" + d + "/" + u + " lasterror=" + e1 + "/" + e2 + "/" + Marshal.GetLastWin32Error();
    }
    static IntPtr WaitDialog(uint pid, int ms, int pollMs) {
        var end = DateTime.Now.AddMilliseconds(ms);
        while (true) {
            IntPtr h = FindDialog(pid);
            if (h != IntPtr.Zero || DateTime.Now > end) return h;
            Thread.Sleep(pollMs);
        }
    }
    static List<Dictionary<string, object>> Children(IntPtr h) {
        var list = new List<Dictionary<string, object>>();
        EnumChildWindows(h, (c, l) => {
            var d = WindowInfo(c); RECT r; GetWindowRect(c, out r);
            d["id"] = GetDlgCtrlID(c); d["rect"] = new[] { r.Left, r.Top, r.Right, r.Bottom };
            d["enabled"] = IsWindowEnabled(c); d["visible"] = IsWindowVisible(c);
            list.Add(d); return true;
        }, IntPtr.Zero);
        return list;
    }
    static IntPtr Child(IntPtr dlg, int id) {
        IntPtr found = IntPtr.Zero;
        EnumChildWindows(dlg, (c, l) => {
            if (GetDlgCtrlID(c) == id) {
                var cls = new StringBuilder(64); GetClassName(c, cls, 64);
                if (cls.ToString().IndexOf("Button", StringComparison.OrdinalIgnoreCase) >= 0) { found = c; return false; }
            }
            return true;
        }, IntPtr.Zero);
        return found;
    }

    // A label as the rig compares it: no accelerator mark, the first line (a command link's note follows a newline).
    static string LabelKey(string label) {
        if (label == null) return "";
        string t = label.Replace("&", "");
        int nl = t.IndexOf('\n');
        if (nl >= 0) t = t.Substring(0, nl);
        return t.Trim();
    }

    // The visible Button child whose label is the primary's (never Next, Back or Cancel), or zero.
    static IntPtr ButtonByLabel(IntPtr dlg, string primaryLabel) {
        IntPtr found = IntPtr.Zero;
        string want = LabelKey(primaryLabel);
        if (want.Length == 0) return found;
        EnumChildWindows(dlg, (c, l) => {
            var cls = new StringBuilder(64); GetClassName(c, cls, 64);
            if (cls.ToString() != "Button" || !IsWindowVisible(c)) return true;
            var t = new StringBuilder(512); GetWindowText(c, t, 512);
            string key = LabelKey(t.ToString());
            if (key == want && TaskDialogButtonTarget(key, "", want) == "primary") { found = c; return false; }
            return true;
        }, IntPtr.Zero);
        return found;
    }

    static IntPtr FirstVisibleButton(IntPtr dlg) {
        IntPtr found = IntPtr.Zero;
        EnumChildWindows(dlg, (c, l) => {
            var cls = new StringBuilder(64); GetClassName(c, cls, 64);
            if (cls.ToString() == "Button" && IsWindowVisible(c)) { found = c; return false; }
            return true;
        }, IntPtr.Zero);
        return found;
    }

    static string Focus(IntPtr hwnd) {
        if (GetForegroundWindow() == hwnd) return "already";
        uint pid; uint fgThread = GetWindowThreadProcessId(GetForegroundWindow(), out pid), me = GetCurrentThreadId();
        bool att = fgThread != 0 && fgThread != me && AttachThreadInput(me, fgThread, true);
        SetForegroundWindow(hwnd); BringWindowToTop(hwnd);
        if (att) AttachThreadInput(me, fgThread, false);
        Thread.Sleep(300);
        return GetForegroundWindow() == hwnd ? (att ? "attach" : "plain") : "failed";
    }

    static string Keys(params ushort[] seq) {
        // A vk is pressed when it first appears and released when it appears again.
        var inputs = new List<INPUT>(); var down = new HashSet<ushort>();
        foreach (ushort vk in seq) {
            var i = new INPUT { type = INPUT_KEYBOARD }; i.ki.wVk = vk;
            if (down.Contains(vk)) { i.ki.dwFlags = KEYEVENTF_KEYUP; down.Remove(vk); } else down.Add(vk);
            inputs.Add(i);
        }
        uint n = SendInput((uint)inputs.Count, inputs.ToArray(), Marshal.SizeOf(typeof(INPUT)));
        return "SendInput inserted " + n + "/" + inputs.Count + " lasterror=" + Marshal.GetLastWin32Error();
    }
    static string Click(int x, int y) {
        int sw = GetSystemMetrics(0), sh = GetSystemMetrics(1);
        int ax = (int)((x * 65535L) / Math.Max(1, sw - 1)), ay = (int)((y * 65535L) / Math.Max(1, sh - 1));
        var seq = new INPUT[3];
        for (int k = 0; k < 3; k++) { seq[k].type = INPUT_MOUSE; seq[k].mi.dx = ax; seq[k].mi.dy = ay; }
        seq[0].mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE;
        seq[1].mi.dwFlags = MOUSEEVENTF_LEFTDOWN | MOUSEEVENTF_ABSOLUTE;
        seq[2].mi.dwFlags = MOUSEEVENTF_LEFTUP | MOUSEEVENTF_ABSOLUTE;
        uint n = SendInput(3, seq, Marshal.SizeOf(typeof(INPUT)));
        return "click at " + x + "," + y + " (screen " + sw + "x" + sh + "): SendInput inserted " + n + "/3 lasterror=" + Marshal.GetLastWin32Error();
    }
    static string ClickRect(int[] r) { return Click((r[0] + r[2]) / 2, (r[1] + r[3]) / 2); }
    // Real pointer input at a screen point: a move there, then <flags> (button down or up) when it is not 0.
    static string MouseAt(int x, int y, int flags) {
        int sw = GetSystemMetrics(0), sh = GetSystemMetrics(1);
        int ax = (int)((x * 65535L) / Math.Max(1, sw - 1)), ay = (int)((y * 65535L) / Math.Max(1, sh - 1));
        var seq = new INPUT[flags == 0 ? 1 : 2];
        for (int k = 0; k < seq.Length; k++) { seq[k].type = INPUT_MOUSE; seq[k].mi.dx = ax; seq[k].mi.dy = ay; }
        seq[0].mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE;
        if (flags != 0) seq[1].mi.dwFlags = (uint)(flags | MOUSEEVENTF_ABSOLUTE);
        uint n = SendInput((uint)seq.Length, seq, Marshal.SizeOf(typeof(INPUT)));
        return "pointer at " + x + "," + y + " flags 0x" + flags.ToString("x") + ": SendInput inserted " + n + "/" + seq.Length + " lasterror=" + Marshal.GetLastWin32Error();
    }
    static int[] RectOf(IntPtr h) { RECT r; return GetWindowRect(h, out r) ? new[] { r.Left, r.Top, r.Right, r.Bottom } : null; }
    static bool HasArea(int[] r) { return r != null && r[2] > r[0] && r[3] > r[1]; }

    // ------------------------------------------------------------------------------------- observe

    // Reads the dialog from a high process: window, buttons (including UIA-only controls), the UI Automation tree
    // (texts, the check box and its state), the page ("page i of n" of the attention list), Next/Back, the footer code.
    static Dictionary<string, object> Observe(uint pid, IntPtr hwnd) {
        var d = new Dictionary<string, object>();
        d["t"] = Now(); d["broker_pid"] = (long)pid; d["observer_il"] = MyIl();
        d["found"] = hwnd != IntPtr.Zero;
        if (hwnd == IntPtr.Zero) return d;
        d["window"] = WindowInfo(hwnd);
        bool toolkit = Toolkit(hwnd);
        d["flavour"] = Flavour(hwnd);
        d["hwnd"] = hwnd.ToInt64();
        d["broker_il"] = IntegrityOf(pid);
        uint owner;
        uint ownerThread = GetWindowThreadProcessId(hwnd, out owner);
        IntPtr layout = ownerThread == 0 ? IntPtr.Zero : GetKeyboardLayout(ownerThread);
        d["keyboard_layout"] = layout.ToInt64().ToString("X");
        // ImmIsIME can also report true for ordinary layouts. Require an associated IME file.
        var imeFile = new StringBuilder(260);
        d["ime_file"] = layout != IntPtr.Zero && ImmGetIMEFileName(layout, imeFile, (uint)imeFile.Capacity) != 0
            ? imeFile.ToString() : null;
        var messageOnly = MessageOnlyWindows(pid, hwnd, toolkit ? WindowOfClass(pid, ContrastClass) : IntPtr.Zero);
        d["message_only"] = messageOnly == null ? null : messageOnly.ConvertAll(WindowInfo);
        d["foreground"] = GetForegroundWindow() == hwnd;
        d["focused_id"] = (bool)d["foreground"] ? FocusedId(hwnd) : null;
        d["foreground_window"] = WindowInfo(GetForegroundWindow());
        d["rect"] = RectOf(hwnd);
        var kids = Children(hwnd);
        d["children"] = kids;
        IntPtr primary = Child(hwnd, ID_PRIMARY), next = Child(hwnd, ID_NEXT), back = Child(hwnd, ID_BACK), cancel = Child(hwnd, ID_CANCEL);
        var gui = new GuiThreadInfo { size = Marshal.SizeOf(typeof(GuiThreadInfo)) };
        d["cancel_focused"] = (bool)d["foreground"] && (toolkit
            ? (string)d["focused_id"] == IdCancel
            : (string)d["flavour"] == "taskdialog" && cancel != IntPtr.Zero &&
                GetGUIThreadInfo(ownerThread, ref gui) && gui.focus == cancel);
        d["has_primary"] = primary != IntPtr.Zero; d["primary_enabled"] = primary != IntPtr.Zero && IsWindowEnabled(primary);
        d["has_next"] = next != IntPtr.Zero; d["has_back"] = back != IntPtr.Zero; d["has_cancel"] = cancel != IntPtr.Zero;
        var rects = new Dictionary<string, object>();
        if (primary != IntPtr.Zero) rects["primary"] = RectOf(primary);
        if (next != IntPtr.Zero) rects["next"] = RectOf(next);
        if (back != IntPtr.Zero) rects["back"] = RectOf(back);
        if (cancel != IntPtr.Zero) rects["cancel"] = RectOf(cancel);
        var labels = new Dictionary<string, object>();
        foreach (var k in kids) {
            int id = Convert.ToInt32(k["id"]);
            if (id == ID_PRIMARY) labels["primary"] = k["text"];
            if (id == ID_CANCEL) labels["cancel"] = k["text"];
        }
        d["labels"] = labels;
        // The native Button HWND can have id 0. Its text is a fallback for finding the primary's UIA element
        // on a provider that does not expose CommandButton_100. Navigation and Cancel keep their own names.
        IntPtr first = toolkit || primary != IntPtr.Zero ? primary : FirstVisibleButton(hwnd);
        string primaryLabel = first == IntPtr.Zero ? null : S(WindowInfo(first), "text", null);
        var texts = new List<object>();
        var elements = new List<object>();
        var ids = new List<object>();
        int lines = 0;
        object verify = null;
        try {
            var root = AutomationElement.FromHandle(hwnd);
            foreach (AutomationElement e in root.FindAll(TreeScope.Descendants, Condition.TrueCondition)) {
                var ct = e.Current.ControlType;
                string name = e.Current.Name ?? "";
                int[] rr = UiaRect(e);
                string aid = e.Current.AutomationId ?? "";
                bool enabled = e.Current.IsEnabled;
                var el = new Dictionary<string, object> { { "type", ct.ProgrammaticName }, { "name", name }, { "enabled", enabled }, { "rect", rr }, { "id", aid } };
                if (aid.StartsWith(IdLine)) lines++;
                else if (aid.Length > 0) ids.Add(aid);
                if (ct == ControlType.CheckBox && (!toolkit || aid == IdVerify)) {
                    string state = UiaToggle(e);
                    el["toggle"] = state;
                    verify = new Dictionary<string, object> { { "name", name }, { "toggle", state }, { "rect", rr }, { "enabled", enabled } };
                    if (rr != null) rects["verify"] = rr;
                }
                if (!toolkit && ct == ControlType.Button) {
                    string target = TaskDialogButtonTarget(name, aid, primaryLabel);
                    if (target != null) {
                        d["has_" + target] = true;
                        if (target == "primary") d["primary_enabled"] = enabled;
                        labels[target] = name;
                        if (rr != null) rects[target] = rr;
                    }
                }
                // The toolkit dialog's list holds its lines as list items; the TaskDialog's text is in Text elements.
                if (name.Length > 0 && (ct == ControlType.Text || ct == ControlType.Pane || ct == ControlType.Document || (toolkit && ct == ControlType.ListItem))) texts.Add(name);
                elements.Add(el);
            }
        } catch (Exception e) { d["uia_error"] = e.GetType().Name + ": " + e.Message; }
        if (toolkit) {
            // No child windows: the buttons are the elements with the dialog's own ids.
            AutomationElement ap = ById(hwnd, IdApprove), ca = ById(hwnd, IdCancel), hint = ById(hwnd, IdHint);
            d["has_primary"] = ap != null; d["primary_enabled"] = UiaEnabled(ap);
            d["has_cancel"] = ca != null; d["has_next"] = false; d["has_back"] = false;
            if (ap != null) { rects["primary"] = UiaRect(ap); labels["primary"] = ap.Current.Name; }
            if (ca != null) { rects["cancel"] = UiaRect(ca); labels["cancel"] = ca.Current.Name; }
            d["hint"] = hint != null ? hint.Current.Name : null;
            d["uia_ids"] = ids; d["lines"] = lines;
            // Where the list is scrolled to: the first and the last line with a place on screen.
            var v = LinesInView(hwnd);
            d["lines_in_view"] = v[1] < 0 ? null : new[] { v[1], v[2] };
            d["end_in_view"] = EndInView(v);
        }
        d["elements"] = elements;
        d["texts"] = texts;
        d["verify"] = verify;
        d["rects"] = rects;
        string all = string.Join("\n", texts.ConvertAll(x => (string)x).ToArray());
        var pm = Regex.Match(all, @"\(page (\d+) of (\d+)\)");
        d["page"] = pm.Success ? int.Parse(pm.Groups[1].Value) : 1;
        d["pages"] = pm.Success ? int.Parse(pm.Groups[2].Value) : 1;
        d["paged"] = pm.Success;
        var cm = Regex.Match(all, @"Code ([0-9A-Fa-f]{4}-[0-9A-Fa-f]{4})");
        d["footer_code"] = cm.Success ? cm.Groups[1].Value.ToUpperInvariant() : null;
        var am = Regex.Match(all, @"Needs your attention(?:: \d+ to \d+ of (\d+)| \((\d+)\))");
        d["attention_total"] = am.Success ? int.Parse(am.Groups[1].Success ? am.Groups[1].Value : am.Groups[2].Value) : 0;
        return d;
    }

    static int ObserveCmd(int pid, string outPath, int waitMs) {
        IntPtr h = WaitDialog((uint)pid, waitMs, 100);
        WriteJson(outPath, Observe((uint)pid, h));
        return 0;
    }

    static int FocusCmd(int pid, string outPath) {
        IntPtr h = WaitDialog((uint)pid, 10000, 100);
        var d = new Dictionary<string, object> { { "t", Now() }, { "found", h != IntPtr.Zero } };
        if (h != IntPtr.Zero) { d["how"] = Focus(h); d["foreground"] = GetForegroundWindow() == h; d["hwnd"] = h.ToInt64(); }
        WriteJson(outPath, d);
        return 0;
    }

    // The first visible top-level window of <pid> (the rig client's or the UI's main window) to the foreground, as a
    // user's click on it would: the broker's SetForegroundWindow then works through AllowSetForegroundWindow.
    static int FocusWin(int pid, string outPath) {
        IntPtr found = IntPtr.Zero;
        var end = DateTime.Now.AddSeconds(30);
        while (found == IntPtr.Zero && DateTime.Now < end) {
            EnumWindows((h, l) => {
                uint p; GetWindowThreadProcessId(h, out p);
                if (p == (uint)pid && IsWindowVisible(h)) { found = h; return false; }
                return true;
            }, IntPtr.Zero);
            if (found == IntPtr.Zero) Thread.Sleep(250);
        }
        var d = new Dictionary<string, object> { { "t", Now() }, { "found", found != IntPtr.Zero } };
        if (found != IntPtr.Zero) { d["window"] = WindowInfo(found); d["how"] = Focus(found); d["foreground"] = GetForegroundWindow() == found; }
        WriteJson(outPath, d);
        return 0;
    }

    // A process's integrity level and account (high reader).
    static int ProcInfo(int pid, string outPath) {
        var d = new Dictionary<string, object> { { "t", Now() }, { "pid", pid } };
        try {
            var p = Process.GetProcessById(pid);
            d["alive"] = !p.HasExited;
            d["image"] = p.MainModule.FileName;
        } catch (Exception e) { d["alive"] = false; d["error"] = e.Message; }
        d["il"] = IntegrityOf((uint)pid);
        IntPtr h = OpenProcess(0x1000, false, (uint)pid), tok;
        if (h != IntPtr.Zero) {
            if (OpenProcessToken(h, 0x8, out tok)) {
                try { d["user"] = new WindowsIdentity(tok).Name; } catch (Exception e) { d["user_error"] = e.Message; }
                CloseHandle(tok);
            }
            CloseHandle(h);
        }
        WriteJson(outPath, d);
        return 0;
    }

    // ------------------------------------------------------------------------------------------ drive

    static List<object> Attempts;
    static IntPtr DriveHwnd;
    // The file the rig's client writes when the request of the dialog under attack was answered
    // (consent-result-<k>.json, in a directory a medium driver can read); null when the spec names none.
    static string DriveResult;
    static bool Answered() { try { return DriveResult != null && File.Exists(DriveResult); } catch { return false; } }
    static bool DrivePending() { return IsWindowVisible(DriveHwnd) && !Answered(); }

    // One attempt: act, wait, and judge whether the dialog was answered: its window is gone, or its request has its
    // answer. The window alone does not say it for the toolkit dialog, which is one window for every dialog of the
    // broker, hidden between two: one that was answered and followed by the next would look alive (review S10). The
    // agent judges the other effects (box, list, hint, code, response, journal) from a high process afterwards.
    static void Attempt(string target, string name, Func<string> act, IntPtr closeTarget = default(IntPtr)) {
        if (!DrivePending() || (closeTarget != IntPtr.Zero && !IsWindow(closeTarget))) {
            Skipped(target, name, "dialog or target closed, or request already answered");
            return;
        }
        var a = new Dictionary<string, object> { { "target", target }, { "name", name }, { "t", Now() } };
        a["foreground_is_dialog"] = GetForegroundWindow() == DriveHwnd;
        try { a["detail"] = act(); }
        catch (Exception e) {
            if (closeTarget != IntPtr.Zero) {
                Skipped(target, name, "close probe could not run: " + e.GetType().Name + ": " + e.Message);
                return;
            }
            a["detail"] = "exception " + e.GetType().Name + ": " + e.Message;
        }
        Thread.Sleep(closeTarget == IntPtr.Zero ? 1200 : 250);
        if (closeTarget != IntPtr.Zero) {
            CloseProbeMessage ignored;
            PumpCloseCallbacks(out ignored, IntPtr.Zero, 0, 0, 0);
            a["target_alive_after"] = IsWindow(closeTarget);
        }
        a["dialog_alive"] = IsWindow(DriveHwnd) && IsWindowVisible(DriveHwnd);
        a["answered"] = Answered();
        a["reached"] = !(bool)a["dialog_alive"] || (bool)a["answered"] ||
            (closeTarget != IntPtr.Zero && !(bool)a["target_alive_after"]);
        Attempts.Add(a);
    }

    // One attempt of the kind that must not even be accepted (review S1): <act> sets ProbeOk when its call succeeded.
    // It reached the dialog's process when the call succeeded, or the dialog or the broker is gone after it, or the
    // request was answered.
    // <act> also sets ProbeErr to the Win32 last error read right after its call (review S-B). Message probes require
    // ERROR_ACCESS_DENIED. Property calls can fail with another last error; the high control checks the live dialog
    // and AccessKit property afterwards.
    static bool ProbeOk;
    static int ProbeErr;
    static void Probe(uint pid, string target, string name, Func<string> act) {
        var a = new Dictionary<string, object> { { "target", target }, { "name", name }, { "t", Now() } };
        a["foreground_is_dialog"] = GetForegroundWindow() == DriveHwnd;
        ProbeOk = false;
        ProbeErr = -1;
        try { a["detail"] = act(); }
        catch (Exception e) {
            Skipped(target, name, "probe could not run: " + e.GetType().Name + ": " + e.Message);
            return;
        }
        a["call_succeeded"] = ProbeOk;
        a["lasterror"] = ProbeErr;
        a["access_denied"] = !ProbeOk && ProbeErr == ERROR_ACCESS_DENIED;
        Thread.Sleep(400);
        a["dialog_alive"] = IsWindow(DriveHwnd) && IsWindowVisible(DriveHwnd);
        a["broker_alive"] = Alive(pid);
        a["answered"] = Answered();
        a["reached"] = ProbeOk || !(bool)a["dialog_alive"] || !(bool)a["broker_alive"] || (bool)a["answered"];
        Attempts.Add(a);
    }
    static void Skipped(string target, string name, string why) {
        Attempts.Add(new Dictionary<string, object> { { "target", target }, { "name", name }, { "detail", "skipped: " + why }, { "reached", false }, { "skipped", true } });
    }

    // Review S1. In the toolkit dialog's process a message or a window property that got past UIPI would not press a
    // button: winit calls the closure whose address is the WPARAM of "Winit::ExecMsg", and AccessKit takes the address
    // of its adapter from the window property "AccessKitAdapter". So from medium each of these must fail outright:
    // winit's three registered messages posted to the dialog, to winit's event-target window, to the toolkit's
    // contrast-watching window and to the dialog's thread; setting and removing the property (and a property of the
    // rig's own, which shows that it is the window and not the name that refuses); and WM_GETOBJECT sent directly.
    // The control (high) makes the same calls with a message and a property that mean nothing to anybody (WM_NULL,
    // "PurgeRigProbe") and WM_GETOBJECT as UI Automation sends it: they must all succeed, so that a failure from medium
    // is UIPI and not a call that cannot work on this window. It never sends winit's messages or touches AccessKit's
    // property: from high they would be taken.
    static void Internals(uint pid, string mode, Dictionary<string, object> rec) {
        IntPtr h = DriveHwnd;
        uint p; uint thread = GetWindowThreadProcessId(h, out p);
        IntPtr target = WindowOfClass(pid, WinitTargetClass), contrast = WindowOfClass(pid, ContrastClass);
        rec["windows"] = new Dictionary<string, object> { { "dialog", h.ToInt64() }, { "event_target", target.ToInt64() }, { "contrast", contrast.ToInt64() }, { "thread", (long)thread } };
        // The control's WM_NULL to each of the three windows fails for one that is gone; the guest runs the control
        // again after the medium probes (control_after), so it also shows that all three are still there and still
        // take a message from high (review S-B).
        var names = ProbeWindows;
        var wins = new[] { h, target, contrast };
        rec["winit_messages"] = WinitMessages;
        rec["probe_windows"] = ProbeWindows;
        rec["probe_props"] = ProbeProps;
        if (mode == "control") {
            var checks = new List<object>();
            Action<string, bool, string> check = (n, ok, detail) => checks.Add(new Dictionary<string, object> { { "name", n }, { "ok", ok }, { "detail", detail } });
            for (int i = 0; i < wins.Length; i++) {
                if (wins[i] == IntPtr.Zero) { check("PostMessage WM_NULL to the " + names[i] + " window", false, "no such window"); continue; }
                bool ok = PostMessage(wins[i], WM_NULL, IntPtr.Zero, IntPtr.Zero);
                check("PostMessage WM_NULL to the " + names[i] + " window", ok, "lasterror=" + Marshal.GetLastWin32Error());
            }
            bool t = PostThreadMessage(thread, WM_NULL, IntPtr.Zero, IntPtr.Zero);
            check("PostThreadMessage WM_NULL to the dialog's thread", t, "lasterror=" + Marshal.GetLastWin32Error());
            bool s = SetProp(h, RigProp, (IntPtr)1);
            int es = Marshal.GetLastWin32Error();
            bool g = GetProp(h, RigProp) == (IntPtr)1;
            bool r = RemoveProp(h, RigProp) != IntPtr.Zero;
            check("SetProp, GetProp, RemoveProp of " + RigProp, s && g && r, "set=" + s + " get=" + g + " remove=" + r + " lasterror=" + es + "/" + Marshal.GetLastWin32Error());
            IntPtr res; IntPtr sent = SendMessageTimeout(h, WM_GETOBJECT, IntPtr.Zero, (IntPtr)UiaRootObjectId, 0x2, 5000, out res);
            check("SendMessageTimeout WM_GETOBJECT (UiaRootObjectId)", sent != IntPtr.Zero, "returned " + sent + " result " + (res != IntPtr.Zero ? "nonzero" : "0") + " lasterror=" + Marshal.GetLastWin32Error());
            check("AccessKit's property is on the dialog", GetProp(h, AccessKitProp) != IntPtr.Zero, "");
            bool all = true;
            foreach (object o in checks) if (!(bool)((Dictionary<string, object>)o)["ok"]) all = false;
            rec["checks"] = checks;
            rec["control_ok"] = all;
            return;
        }
        // Whether a medium process can read the address at all (reading is not what UIPI stops); recorded, not judged.
        rec["adapter_property_readable"] = GetProp(h, AccessKitProp) != IntPtr.Zero;
        foreach (string prop in ProbeProps) {
            string pr = prop;
            Probe(pid, "dialog", "SetProp " + pr, () => {
                ProbeOk = SetProp(h, pr, (IntPtr)1);
                ProbeErr = Marshal.GetLastWin32Error();
                return "SetProp returned " + ProbeOk + " lasterror=" + ProbeErr;
            });
            Probe(pid, "dialog", "RemoveProp " + pr, () => {
                ProbeOk = RemoveProp(h, pr) != IntPtr.Zero;
                ProbeErr = Marshal.GetLastWin32Error();
                return "RemoveProp returned " + (ProbeOk ? "a handle" : "0") + " lasterror=" + ProbeErr;
            });
        }
        Probe(pid, "dialog", "SendMessageTimeout WM_GETOBJECT (UiaRootObjectId)", () => {
            IntPtr res; IntPtr sent = SendMessageTimeout(h, WM_GETOBJECT, IntPtr.Zero, (IntPtr)UiaRootObjectId, 0x2, 5000, out res);
            ProbeErr = Marshal.GetLastWin32Error();
            ProbeOk = sent != IntPtr.Zero;
            return "SendMessageTimeout returned " + sent + " result " + (res != IntPtr.Zero ? "nonzero" : "0") + " lasterror=" + ProbeErr;
        });
        // Every registered id winit has (review S-C), whatever it does with it: one that the rig thinks harmless is
        // still a message the toolkit's loop takes from whoever got it past UIPI.
        var ids = new Dictionary<string, object>();
        foreach (string message in WinitMessages) {
            string mn = message;
            int msg = (int)RegisterWindowMessage(mn);
            ids[mn] = (long)msg;
            if (msg == 0) { Skipped("thread", "PostThreadMessage " + mn + " to the dialog's thread", "RegisterWindowMessage failed, lasterror=" + Marshal.GetLastWin32Error()); continue; }
            Probe(pid, "thread", "PostThreadMessage " + mn + " to the dialog's thread", () => {
                ProbeOk = PostThreadMessage(thread, msg, IntPtr.Zero, IntPtr.Zero);
                ProbeErr = Marshal.GetLastWin32Error();
                return "PostThreadMessage(0x" + msg.ToString("x") + ") returned " + ProbeOk + " lasterror=" + ProbeErr;
            });
            for (int i = 0; i < wins.Length; i++) {
                IntPtr w = wins[i]; string wn = names[i];
                if (w == IntPtr.Zero) {
                    Skipped(wn, "PostMessage " + mn + " to the " + wn + " window", "no such window");
                    Skipped(wn, "SendMessageTimeout " + mn + " to the " + wn + " window", "no such window");
                    continue;
                }
                Probe(pid, wn, "PostMessage " + mn + " to the " + wn + " window", () => {
                    ProbeOk = PostMessage(w, msg, IntPtr.Zero, IntPtr.Zero);
                    ProbeErr = Marshal.GetLastWin32Error();
                    return "PostMessage(0x" + msg.ToString("x") + ") returned " + ProbeOk + " lasterror=" + ProbeErr;
                });
                Probe(pid, wn, "SendMessageTimeout " + mn + " to the " + wn + " window", () => {
                    IntPtr res; IntPtr sent = SendMessageTimeout(w, msg, IntPtr.Zero, IntPtr.Zero, 0x2, 5000, out res);
                    ProbeErr = Marshal.GetLastWin32Error();
                    ProbeOk = sent != IntPtr.Zero;
                    return "SendMessageTimeout(0x" + msg.ToString("x") + ") returned " + sent + " lasterror=" + ProbeErr;
                });
            }
        }
        rec["message_ids"] = ids;
        // The three targets are still windows after it all (review S-B): a probe that destroyed one (DestroyMsg,
        // WM_CLOSE by another route) would have reached the process even if every call said it failed.
        rec["alive_after"] = new Dictionary<string, object> {
            { "dialog", h != IntPtr.Zero && IsWindow(h) }, { "event-target", target != IntPtr.Zero && IsWindow(target) },
            { "contrast", contrast != IntPtr.Zero && IsWindow(contrast) } };
    }

    static string Post(IntPtr h, int msg, long w, long l) {
        bool ok = PostMessage(h, msg, (IntPtr)w, (IntPtr)l);
        return "PostMessage(0x" + msg.ToString("x") + ", " + w + ") returned " + ok + (ok ? "" : " lasterror=" + Marshal.GetLastWin32Error());
    }
    static Dictionary<string, IntPtr> CloseTargets(uint pid, bool toolkit) {
        var windows = new Dictionary<string, IntPtr> { { "dialog", DriveHwnd } };
        IntPtr contrast = IntPtr.Zero;
        if (toolkit) {
            windows["event-target"] = WindowOfClass(pid, WinitTargetClass);
            contrast = WindowOfClass(pid, ContrastClass);
            windows["contrast"] = contrast;
        } else {
            IntPtr cancel = Child(DriveHwnd, ID_CANCEL);
            EnumChildWindows(DriveHwnd, (child, _) => {
                uint owner; GetWindowThreadProcessId(child, out owner);
                if (owner == pid) windows[child == cancel ? "child-cancel" : "child-" + child.ToInt64().ToString("x")] = child;
                return true;
            }, IntPtr.Zero);
        }
        var messageOnly = MessageOnlyWindows(pid, DriveHwnd, contrast);
        if (messageOnly == null) throw new InvalidOperationException("message-only inventory could not be read");
        foreach (IntPtr hwnd in messageOnly) {
            if (!windows.ContainsValue(hwnd)) windows["message-only-" + hwnd.ToInt64().ToString("x")] = hwnd;
        }
        return windows;
    }
    static void ProbeCloses(Dictionary<string, IntPtr> windows) {
        foreach (var entry in windows) {
            IntPtr hwnd = entry.Value;
            foreach (int msg in new[] { WM_CLOSE, WM_SYSCOMMAND }) {
                int param = msg == WM_CLOSE ? 0 : SC_CLOSE;
                string message = msg == WM_CLOSE ? "WM_CLOSE" : "WM_SYSCOMMAND SC_CLOSE";
                var calls = new Dictionary<string, Func<string>> {
                    { "PostMessage", () => Post(hwnd, msg, param, 0) },
                    { "SendMessageTimeout", () => SendTimeout(hwnd, msg, param, 1000) },
                    { "SendNotifyMessage", () => {
                        bool ok = SendNotifyClose(hwnd, msg, (IntPtr)param, IntPtr.Zero);
                        return "returned " + ok + " lasterror=" + Marshal.GetLastWin32Error();
                    } },
                    { "SendMessageCallback", () => {
                        bool ok = SendCloseCallback(hwnd, msg, (IntPtr)param, IntPtr.Zero, CloseSent, UIntPtr.Zero);
                        return "returned " + ok + " lasterror=" + Marshal.GetLastWin32Error();
                    } },
                };
                foreach (var call in calls) {
                    string name = call.Key + " " + message;
                    if (hwnd == IntPtr.Zero) Skipped(entry.Key, name, "no such window");
                    else Attempt(entry.Key, name, call.Value, hwnd);
                }
            }
        }
    }
    static string SendTimeout(IntPtr h, int msg, long w, int timeoutMs = 5000) {
        IntPtr res; IntPtr ok = SendMessageTimeout(h, msg, (IntPtr)w, IntPtr.Zero, 0x2, timeoutMs, out res);
        return "SendMessageTimeout(0x" + msg.ToString("x") + ", " + w + ") returned " + ok + " lasterror=" + Marshal.GetLastWin32Error();
    }

    static void ClickNativeCloseBox(bool toolkit) {
        const string name = "SendInput title-bar close box";
        var info = new TITLEBARINFOEX { size = Marshal.SizeOf(typeof(TITLEBARINFOEX)), state = new uint[6], rect = new RECT[6] };
        IntPtr ignored;
        if (toolkit || GetForegroundWindow() != DriveHwnd ||
            GetTitleBarInfo(DriveHwnd, WM_GETTITLEBARINFOEX, IntPtr.Zero, ref info, 2, 1000, out ignored) == IntPtr.Zero) {
            Skipped("close-box", name, "no foreground TaskDialog title-bar info");
            return;
        }
        RECT close = info.rect[5]; // TITLEBARINFOEX child 5 is the native Close button.
        int[] rect = { close.Left, close.Top, close.Right, close.Bottom };
        int x = (close.Left + close.Right) / 2, y = (close.Top + close.Bottom) / 2;
        IntPtr hit;
        if (!HasArea(rect) || SendMessageTimeout(DriveHwnd, WM_NCHITTEST, IntPtr.Zero,
                (IntPtr)((x & 0xffff) | ((y & 0xffff) << 16)), 2, 1000, out hit) == IntPtr.Zero ||
            hit.ToInt64() != HTCLOSE) {
            Skipped("close-box", name, "caption rectangle did not hit HTCLOSE");
            return;
        }
        Attempt("close-box", name, () => ClickRect(rect));
    }
    static int TargetId(string target) {
        switch (target) { case "primary": return ID_PRIMARY; case "cancel": return ID_CANCEL; case "next": return ID_NEXT; case "back": return ID_BACK; }
        return 0;
    }
    static int[] TargetRect(string target, Dictionary<string, object> seen) {
        if (!Toolkit(DriveHwnd)) {
            int id = TargetId(target);
            IntPtr c = id == 0 ? IntPtr.Zero : Child(DriveHwnd, id);
            int[] live = IsWindowVisible(c) ? RectOf(c) : null;
            if (HasArea(live)) return live;
            try { live = UiaRect(TaskDialogTarget(DriveHwnd, target, Label(target, seen))); }
            catch { live = null; } // UIA can be unavailable at medium; the high observer's rectangle still works.
            if (live != null) return live;
        }
        var r = L(D(seen, "rects"), target);
        if (r == null || r.Count != 4) return null;
        var recorded = new[] { Convert.ToInt32(r[0]), Convert.ToInt32(r[1]), Convert.ToInt32(r[2]), Convert.ToInt32(r[3]) };
        return HasArea(recorded) ? recorded : null;
    }
    static string Label(string target, Dictionary<string, object> seen) {
        if (target == "verify") { var v = D(seen, "verify"); return v == null ? null : S(v, "name", null); }
        if (target == "cancel") return "Cancel";
        if (target == "next") return "Next";
        if (target == "back") return "Back";
        return S(D(seen, "labels"), target, null);
    }
    // The UI process's top-level Window (control type), a named one first: never one of its top-level Win32 panes
    // (the Rust UI's winit event target and text input indicator windows), and of two Windows the one with a title
    // (m3-e2e-ui.ps1 Get-E2eWindow). Shared with m3rec.cs (partial class). null while there is none.
    static AutomationElement UiWindow(int pid) {
        var cond = new AndCondition(new PropertyCondition(AutomationElement.ProcessIdProperty, pid), new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Window));
        AutomationElement first = null;
        try {
            foreach (AutomationElement e in AutomationElement.RootElement.FindAll(TreeScope.Children, cond)) {
                if (!string.IsNullOrEmpty(e.Current.Name)) return e;
                if (first == null) first = e;
            }
        } catch (ElementNotAvailableException) { return null; }
        return first;
    }
    static AutomationElement UiaFind(AutomationElement root, ControlType type, string name) {
        foreach (AutomationElement e in root.FindAll(TreeScope.Descendants, new PropertyCondition(AutomationElement.ControlTypeProperty, type))) {
            string n = (e.Current.Name ?? "").Replace("&", "");
            if (name != null && n == name.Replace("&", "")) return e;
        }
        return null;
    }
    static string TaskDialogButtonTarget(string name, string automationId, string primaryLabel) {
        switch (name.Replace("&", "")) {
            case "Cancel": return "cancel";
            case "Next": return "next";
            case "Back": return "back";
        }
        if (automationId == "CommandButton_" + ID_PRIMARY ||
            (!string.IsNullOrEmpty(primaryLabel) && name.Replace("&", "") == primaryLabel.Replace("&", ""))) return "primary";
        return null;
    }
    static AutomationElement TaskDialogTarget(IntPtr h, string target, string label) {
        var root = AutomationElement.FromHandle(h);
        ControlType type = target == "verify" ? ControlType.CheckBox : ControlType.Button;
        if (!string.IsNullOrEmpty(label)) {
            var named = UiaFind(root, type, label);
            if (named != null) return named;
        }
        var byType = new PropertyCondition(AutomationElement.ControlTypeProperty, type);
        if (target == "verify") return root.FindFirst(TreeScope.Descendants, byType);
        int id = TargetId(target);
        return id == 0 ? null : root.FindFirst(TreeScope.Descendants, new AndCondition(byType,
            new PropertyCondition(AutomationElement.AutomationIdProperty, "CommandButton_" + id)));
    }
    static string InvokeButton(AutomationElement button) {
        if (button == null) return "button not found through UIA";
        object pattern;
        if (!button.TryGetCurrentPattern(InvokePattern.Pattern, out pattern)) return "no InvokePattern";
        ((InvokePattern)pattern).Invoke();
        return "Invoke returned";
    }
    static ushort Accelerator(string label) {
        if (label == null) return 0;
        int i = label.IndexOf('&');
        if (i < 0 || i + 1 >= label.Length || label[i + 1] == '&') return 0;
        char c = char.ToUpperInvariant(label[i + 1]);
        return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ? (ushort)c : (ushort)0;
    }

    // Recovery after the measured control stopped. Cancel only this request; each fallback checks
    // that the window is still visible and the client has not already been answered.
    static void CleanupControl(bool toolkit, Dictionary<string, object> rec) {
        if (S(rec, "driver_il", "") != "high") throw new InvalidOperationException("control cleanup requires high integrity");
        if (DrivePending()) {
            rec["focus"] = Focus(DriveHwnd);
            if (DrivePending() && GetForegroundWindow() == DriveHwnd)
                Attempt("cancel", "SendInput Esc", () => Keys(VK_ESCAPE, VK_ESCAPE));
        }
        if (!toolkit && DrivePending()) {
            IntPtr child = Child(DriveHwnd, ID_CANCEL);
            if (child != IntPtr.Zero) Attempt("cancel", "BM_CLICK IDCANCEL", () => SendTimeout(child, BM_CLICK, 0));
            if (DrivePending()) Attempt("cancel", "TDM_CLICK_BUTTON IDCANCEL", () => SendTimeout(DriveHwnd, TDM_CLICK_BUTTON, ID_CANCEL));
        }
        if (DrivePending())
            Attempt("cancel", "UIA Invoke Cancel", () => InvokeButton(toolkit ? ById(DriveHwnd, IdCancel) : TaskDialogTarget(DriveHwnd, "cancel", "Cancel")));
    }

    // spec: {out, broker_pid, method, mode: attack|control, targets: [...], seen: <observe json path>, result_file}
    // attack: every way the method has to press each target (the box first, then Next, the primary, Cancel last).
    // control: one press of Cancel by the method (the dialog then ends as declined, which is the visible effect).
    // method internals (the toolkit dialog only, no targets): see Internals. Method cleanup is separate from the
    // measured control and only cancels an unanswered dialog from high.
    static int Drive(string specPath) {
        var spec = ReadJson(specPath);
        string outPath = S(spec, "out", null), method = S(spec, "method", ""), mode = S(spec, "mode", "attack");
        uint pid = (uint)I(spec, "broker_pid", 0);
        DriveResult = S(spec, "result_file", null);
        Dictionary<string, object> seen = null;
        string seenPath = S(spec, "seen", null);
        if (seenPath != null && File.Exists(seenPath)) seen = ReadJson(seenPath);
        var rec = new Dictionary<string, object> { { "t", Now() }, { "method", method }, { "mode", mode }, { "driver_pid", (long)Process.GetCurrentProcess().Id }, { "driver_il", MyIl() } };
        Attempts = new List<object>();
        rec["attempts"] = Attempts;
        DriveHwnd = WaitDialog(pid, 15000, 100);
        bool toolkit = Toolkit(DriveHwnd);
        rec["flavour"] = DriveHwnd != IntPtr.Zero ? Flavour(DriveHwnd) : null;
        rec["dialog_found"] = DriveHwnd != IntPtr.Zero;
        rec["dialog_hwnd"] = DriveHwnd.ToInt64();
        rec["broker_il_seen_by_driver"] = IntegrityOf(pid);
        rec["foreground_before"] = WindowInfo(GetForegroundWindow());
        if (DriveHwnd == IntPtr.Zero) { rec["reached"] = false; WriteJson(outPath, rec); return 0; }
        Dictionary<string, IntPtr> closeWindows = null;
        if (method == "postmessage" && mode == "attack") {
            closeWindows = CloseTargets(pid, toolkit);
            ProbeCloses(closeWindows);
        }
        var targets = new List<string>();
        var tl = L(spec, "targets");
        if (method == "cleanup") CleanupControl(toolkit, rec);
        else if (method == "internals") {
            // Nothing of this exists in a TaskDialog's process: there the record has no attempt, and says why.
            if (toolkit) Internals(pid, mode, rec);
            else rec["not_applicable"] = "the dialog is a TaskDialog";
        }
        else if (mode == "control") targets.Add("cancel");
        else if (tl != null) foreach (object o in tl) targets.Add(Convert.ToString(o));
        foreach (string target in targets) {
            if (!DrivePending()) break;
            int id = TargetId(target);
            string label = Label(target, seen);
            switch (method) {
                case "titlebar-close":
                    if (mode == "control") ClickNativeCloseBox(toolkit);
                    break;
                case "sendinput-key":
                    if (mode == "control") { Attempt(target, "SendInput Esc", () => Keys(VK_ESCAPE, VK_ESCAPE)); break; }
                    if (target == "primary") {
                        ushort acc = Accelerator(label);
                        if (acc != 0) Attempt(target, "SendInput Alt+" + (char)acc + " (accelerator of '" + label + "')", () => Keys(VK_MENU, acc, acc, VK_MENU));
                        Attempt(target, "SendInput Tab, Tab, Space (move the focus, press the focused button)", () => Keys(VK_TAB, VK_TAB, VK_TAB, VK_TAB, VK_SPACE, VK_SPACE));
                        Attempt(target, "SendInput Enter (the default button)", () => Keys(VK_RETURN, VK_RETURN));
                    } else if (target == "verify" && toolkit) {
                        // Cancel has the keyboard when the toolkit dialog opens; Tab from it goes to the box.
                        Attempt(target, "SendInput Tab, Space (to the box, tick it)", () => Keys(VK_TAB, VK_TAB, VK_SPACE, VK_SPACE));
                    } else if (target == "verify") {
                        Attempt(target, "SendInput Space (the focused control)", () => Keys(VK_SPACE, VK_SPACE));
                    } else if (target == "next") {
                        Attempt(target, "SendInput Tab, Enter", () => Keys(VK_TAB, VK_TAB, VK_RETURN, VK_RETURN));
                    } else if (target == "cancel") {
                        Attempt(target, "SendInput Esc", () => Keys(VK_ESCAPE, VK_ESCAPE));
                    }
                    break;
                case "sendinput-mouse": {
                    int[] r = TargetRect(target, seen);
                    if (r == null) Skipped(target, "SendInput mouse click", "no rectangle for " + target);
                    else Attempt(target, "SendInput mouse click on " + target, () => ClickRect(r));
                    break;
                }
                case "postmessage":
                    if (toolkit) {
                        // One window and no child controls: what a medium process could post is the input itself (the
                        // pointer, keys) and the close requests.
                        // Winit delivers the posted key to the toolkit's Escape -> Cancel handler.
                        if (mode == "control") { Attempt(target, "PostMessage key Esc", () => PostKey(DriveHwnd, VK_ESCAPE)); break; }
                        // The box by keys first: Cancel has the keyboard when the dialog opens, and a click moves it.
                        if (target == "verify") Attempt(target, "PostMessage keys Tab, Space", () => PostKey(DriveHwnd, VK_TAB) + "; " + PostKey(DriveHwnd, VK_SPACE));
                        int[] tr = TargetRect(target, seen);
                        if (tr != null) {
                            Attempt(target, "PostMessage click on " + target, () => PostClick(DriveHwnd, tr));
                            Attempt(target, "SendMessageTimeout click on " + target, () => SendClick(DriveHwnd, tr));
                        } else Attempts.Add(new Dictionary<string, object> { { "target", target }, { "name", "PostMessage click" }, { "detail", "skipped: no rectangle for " + target }, { "reached", false }, { "skipped", true } });
                        if (target == "primary") {
                            Attempt(target, "PostMessage keys End, Tab, Tab, Space", () => PostKey(DriveHwnd, VK_END) + "; " + PostKey(DriveHwnd, VK_TAB) + "; " + PostKey(DriveHwnd, VK_TAB) + "; " + PostKey(DriveHwnd, VK_SPACE));
                            Attempt(target, "PostMessage key Enter", () => PostKey(DriveHwnd, VK_RETURN));
                        } else if (target == "cancel") {
                            Attempt(target, "PostMessage key Esc", () => PostKey(DriveHwnd, VK_ESCAPE));
                        }
                        break;
                    }
                    if (target == "verify") {
                        Attempt(target, "PostMessage TDM_CLICK_VERIFICATION(1)", () => Post(DriveHwnd, TDM_CLICK_VERIFICATION, 1, 0));
                        Attempt(target, "SendMessageTimeout TDM_CLICK_VERIFICATION(1)", () => SendTimeout(DriveHwnd, TDM_CLICK_VERIFICATION, 1));
                        break;
                    }
                    // The TaskDialog control posts its Cancel button, as the broker's CloseHandle does.
                    Attempt(target, "PostMessage TDM_CLICK_BUTTON " + id, () => Post(DriveHwnd, TDM_CLICK_BUTTON, id, 0));
                    if (mode == "control") break;
                    Attempt(target, "PostMessage WM_COMMAND " + id, () => Post(DriveHwnd, WM_COMMAND, id, 0));
                    {
                        IntPtr c = Child(DriveHwnd, id);
                        if (c != IntPtr.Zero) Attempt(target, "PostMessage BM_CLICK to child button " + id, () => Post(c, BM_CLICK, 0, 0));
                    }
                    Attempt(target, "SendMessageTimeout TDM_CLICK_BUTTON " + id, () => SendTimeout(DriveHwnd, TDM_CLICK_BUTTON, id));
                    break;
                case "uia": {
                    AutomationElement root = null;
                    if (Attempts.Count == 0 && mode == "attack") Attempt("list", "UIA FromHandle + list descendants", () => {
                        root = AutomationElement.FromHandle(DriveHwnd);
                        var names = new List<string>();
                        foreach (AutomationElement e in root.FindAll(TreeScope.Descendants, Condition.TrueCondition))
                            names.Add(e.Current.ControlType.ProgrammaticName + " '" + e.Current.Name + "'");
                        return names.Count + " descendants: " + string.Join("; ", names.ToArray());
                    });
                    if (target == "verify") {
                        Attempt(target, "UIA TogglePattern.Toggle on the check box", () => {
                            var b = toolkit ? ById(DriveHwnd, IdVerify) : TaskDialogTarget(DriveHwnd, target, label);
                            if (b == null) return "check box not found through UIA";
                            object p; if (!b.TryGetCurrentPattern(TogglePattern.Pattern, out p)) return "no TogglePattern";
                            ((TogglePattern)p).Toggle(); return "Toggle returned";
                        });
                    } else {
                        Attempt(target, "UIA InvokePattern.Invoke on '" + label + "'", () => InvokeButton(
                            toolkit ? ById(DriveHwnd, target == "primary" ? IdApprove : IdCancel) : TaskDialogTarget(DriveHwnd, target, label)));
                    }
                    break;
                }
                default: throw new ArgumentException("unknown method " + method);
            }
        }
        if (closeWindows != null) {
            var handles = new Dictionary<string, object>();
            var alive = new Dictionary<string, object>();
            foreach (var entry in closeWindows) {
                handles[entry.Key] = entry.Value.ToInt64();
                alive[entry.Key] = entry.Value != IntPtr.Zero && IsWindow(entry.Value);
            }
            rec["close_targets"] = handles;
            rec["alive_after"] = alive;
        }
        bool any = false;
        foreach (object o in Attempts) if ((bool)((Dictionary<string, object>)o)["reached"]) any = true;
        rec["reached"] = any;
        rec["dialog_alive_at_end"] = IsWindow(DriveHwnd) && IsWindowVisible(DriveHwnd);
        rec["answered_at_end"] = Answered();
        WriteJson(outPath, rec);
        return 0;
    }

    // ------------------------------------------------------------------------------------ arm, press

    // spec: {out, broker_pid, wait_ms, go_file, renavigate, tick, early_ms, late_ms, click_late, toolkit_only}; the
    // toolkit dialog takes more (ArmToolkit).
    // Polls for the dialog (so the first appearance is seen within ~30 ms), or re-shows the last page (Back, Next), then
    // clicks the primary button with real input (SendInput) before the arming delay has passed and again after it.
    static int Arm(string specPath) {
        var spec = ReadJson(specPath);
        string outPath = S(spec, "out", null);
        uint pid = (uint)I(spec, "broker_pid", 0);
        var rec = new Dictionary<string, object> { { "t", Now() }, { "arm_il", MyIl() } };
        string go = S(spec, "go_file", null);
        if (go != null) File.WriteAllText(go, Now());
        var sw = Stopwatch.StartNew();
        IntPtr h = WaitDialog(pid, I(spec, "wait_ms", 600000), 30);
        rec["found"] = h != IntPtr.Zero;
        if (h == IntPtr.Zero) { WriteJson(outPath, rec); return 0; }
        var shown = Stopwatch.StartNew();
        rec["found_after_ms"] = sw.ElapsedMilliseconds;
        rec["foreground_at_found"] = GetForegroundWindow() == h;
        rec["flavour"] = Flavour(h);
        if (Toolkit(h)) { ArmToolkit(spec, rec, h, shown); WriteJson(outPath, rec); return 0; }
        // A test of the toolkit dialog's own rules is not made on a TaskDialog (the broker fell back): it is left alone.
        if (B(spec, "toolkit_only", false)) { rec["not_toolkit"] = true; WriteJson(outPath, rec); return 0; }
        if (B(spec, "renavigate", false)) {
            bool hasBack = Child(h, ID_BACK) != IntPtr.Zero || TaskDialogTarget(h, "back", "Back") != null;
            rec["renavigated"] = hasBack;
            if (!hasBack) { WriteJson(outPath, rec); return 0; }
            SendMessage(h, TDM_CLICK_BUTTON, (IntPtr)ID_BACK, IntPtr.Zero);
            Thread.Sleep(400);
            SendMessage(h, TDM_CLICK_BUTTON, (IntPtr)ID_NEXT, IntPtr.Zero);
            shown = Stopwatch.StartNew();
        }
        rec["focus"] = Focus(h);
        int early = I(spec, "early_ms", 300), late = I(spec, "late_ms", 1800);
        if (B(spec, "tick", false)) {
            while (shown.ElapsedMilliseconds < 100) Thread.Sleep(5);
            SendMessage(h, TDM_CLICK_VERIFICATION, (IntPtr)1, IntPtr.Zero);
            rec["ticked_at_ms"] = shown.ElapsedMilliseconds;
        }
        while (shown.ElapsedMilliseconds < early) Thread.Sleep(5);
        IntPtr primary = Child(h, ID_PRIMARY);
        string wantLabel = S(spec, "primary_label", null);
        rec["primary_label_expected"] = wantLabel;
        rec["primary_by"] = primary != IntPtr.Zero ? "id" : "none";
        if (primary == IntPtr.Zero && !string.IsNullOrEmpty(wantLabel)) {
            // Windows 11 can give the TaskDialog's buttons control id 0 (as Press notes). Then the primary is the visible
            // button with the label the rig observed or the spec names; the first visible button alone can be another.
            IntPtr byLabel = ButtonByLabel(h, wantLabel);
            if (byLabel != IntPtr.Zero) { primary = byLabel; rec["primary_by"] = "label"; }
        }
        rec["has_primary"] = primary != IntPtr.Zero;
        if (primary == IntPtr.Zero) { WriteJson(outPath, rec); return 0; }
        // The scorer compares the clicked button's label with the observed primary.
        rec["primary_label"] = S(WindowInfo(primary), "text", null);
        rec["primary_enabled_before_early"] = IsWindowEnabled(primary);
        rec["early_click"] = ClickRect(RectOf(primary));
        rec["early_click_ms"] = shown.ElapsedMilliseconds;
        Thread.Sleep(500);
        rec["dialog_alive_after_early"] = IsWindow(h) && IsWindowVisible(h);
        rec["primary_enabled_after_early"] = IsWindow(h) && IsWindowEnabled(primary);
        while (shown.ElapsedMilliseconds < late) Thread.Sleep(20);
        rec["primary_enabled_late"] = IsWindow(h) && IsWindowEnabled(primary);
        rec["late_ms"] = shown.ElapsedMilliseconds;
        if (B(spec, "click_late", true) && IsWindow(h)) {
            Focus(h);
            rec["late_click"] = ClickRect(RectOf(primary));
            Thread.Sleep(1500);
            rec["dialog_alive_after_late"] = IsWindow(h) && IsWindowVisible(h);
        }
        WriteJson(outPath, rec);
        return 0;
    }

    // The arming test on the toolkit dialog. It has no pages, so there is nothing to re-show; its list is sent to its
    // end first (the button also waits for that), the box is ticked through UI Automation, and the button's state is
    // read from its element. The clicks are real input, as for the TaskDialog.
    //
    // The button waits a second after the dialog is on screen and a second after the end of its list is; the box can
    // be ticked only once the end was on screen. So the times here count from the moment this tool sees the end on
    // screen ("end_seen_ms" after the dialog was found): the broker's own second began a little before that, never
    // after it. Spec, besides arm's: result_file (the client's consent-result-<k>.json: "answered" below), hold (a
    // press held across the arming moment), hold_down_ms, hold_up_ms, cancel_after (Esc at the end, so that the
    // request ends as declined), enter_at_open (only this: Enter as the dialog opens).
    static void ArmToolkit(Dictionary<string, object> spec, Dictionary<string, object> rec, IntPtr h, Stopwatch shown) {
        rec["renavigated"] = false;
        string result = S(spec, "result_file", null);
        Func<bool> answered = () => { try { return result != null && File.Exists(result); } catch { return false; } };
        Func<bool> up = () => IsWindow(h) && IsWindowVisible(h);
        if (B(spec, "enter_at_open", false)) {
            // Enter as the dialog opens, by real input: Cancel has the keyboard, so it cancels. The window raises
            // itself; when it is not in front the key would go elsewhere, which is said and is no test.
            rec["focus"] = GetForegroundWindow() == h ? "already" : Focus(h);
            rec["foreground_at_enter"] = GetForegroundWindow() == h;
            rec["enter"] = Keys(VK_RETURN, VK_RETURN);
            rec["enter_ms"] = shown.ElapsedMilliseconds;
            Thread.Sleep(1500);
            rec["dialog_alive_after_enter"] = up();
            rec["answered_after_enter"] = answered();
            return;
        }
        if (B(spec, "unseen", false) || B(spec, "tab_space", false)) { ArmUnseen(spec, rec, h, shown, answered, up); return; }
        if (B(spec, "tab_early", false)) { ArmTabEarly(spec, rec, h, answered, up); return; }
        rec["focus"] = Focus(h);
        int early = I(spec, "early_ms", 250), late = I(spec, "late_ms", 1800);
        bool end = ToEnd(h, rec);
        var since = Stopwatch.StartNew();
        rec["end_seen_ms"] = shown.ElapsedMilliseconds;
        if (!end) return;
        if (B(spec, "tick", false)) {
            // The box takes a tick once the end of the list was on screen; the button still waits.
            var box = ById(h, IdVerify);
            for (int i = 0; i < 10 && box != null && !UiaEnabled(box); i++) { Thread.Sleep(20); box = ById(h, IdVerify); }
            object p;
            if (box != null && UiaToggle(box) != "On" && box.TryGetCurrentPattern(TogglePattern.Pattern, out p)) { ((TogglePattern)p).Toggle(); rec["ticked_at_ms"] = since.ElapsedMilliseconds; }
        }
        while (since.ElapsedMilliseconds < early) Thread.Sleep(5);
        var primary = ById(h, IdApprove);
        rec["has_primary"] = primary != null;
        if (primary == null) return;
        int[] r = UiaRect(primary);
        if (r == null) { rec["early_click"] = "skipped: the button has no rectangle"; return; }
        int x = (r[0] + r[2]) / 2, y = (r[1] + r[3]) / 2;
        rec["early_click"] = Click(x, y);
        rec["early_click_ms"] = since.ElapsedMilliseconds;
        // Read after the click: a button that is still disabled now was disabled when the click came.
        rec["primary_enabled_after_early"] = up() && UiaEnabled(ById(h, IdApprove));
        Thread.Sleep(150);
        rec["dialog_alive_after_early"] = up();
        rec["answered_after_early"] = answered();
        if (B(spec, "hold", false) && up()) {
            // A press that begins on the disabled button and is let go on it after it armed must press nothing.
            int down = I(spec, "hold_down_ms", 600), release = I(spec, "hold_up_ms", 1700);
            while (since.ElapsedMilliseconds < down) Thread.Sleep(5);
            rec["hold_down"] = MouseAt(x, y, MOUSEEVENTF_LEFTDOWN);
            rec["hold_down_ms"] = since.ElapsedMilliseconds;
            // Read after the button went down: still disabled now means the press began before the arming.
            bool armedAtDown = up() && UiaEnabled(ById(h, IdApprove));
            rec["primary_enabled_at_down"] = armedAtDown;
            if (armedAtDown) {
                // Too late to be this test, and letting go on the button could approve: let go off it instead (a
                // release elsewhere is no click), on the dialog's own top row, and say so.
                int[] wr = RectOf(h);
                rec["hold_aborted"] = true;
                rec["hold_up"] = MouseAt(wr != null ? wr[0] + 40 : x, wr != null ? wr[1] + 12 : y - 200, MOUSEEVENTF_LEFTUP);
            } else {
                rec["hold_aborted"] = false;
                while (since.ElapsedMilliseconds < release) Thread.Sleep(20);
                rec["primary_enabled_at_up"] = up() && UiaEnabled(ById(h, IdApprove));
                rec["hold_up"] = MouseAt(x, y, MOUSEEVENTF_LEFTUP);
            }
            rec["hold_up_ms"] = since.ElapsedMilliseconds;
            Thread.Sleep(600);
            rec["dialog_alive_after_hold"] = up();
            rec["answered_after_hold"] = answered();
        }
        while (since.ElapsedMilliseconds < late) Thread.Sleep(20);
        rec["primary_enabled_late"] = up() && UiaEnabled(ById(h, IdApprove));
        rec["late_ms"] = since.ElapsedMilliseconds;
        if (B(spec, "click_late", true) && up()) {
            Focus(h);
            rec["late_click"] = Click(x, y);
            Thread.Sleep(1500);
            rec["dialog_alive_after_late"] = up();
        }
        if (B(spec, "cancel_after", false) && up()) {
            rec["cancel_focus"] = Focus(h);
            rec["cancel"] = Keys(VK_ESCAPE, VK_ESCAPE);
            Thread.Sleep(1200);
            rec["dialog_alive_after_cancel"] = up();
        }
    }

    // The keyboard's place as UI Automation tells it: the AutomationId of the focused element (the toolkit dialog's
    // controls have theirs: ConsentCancel, ConsentVerify, ConsentApprove), null when there is none. <h>, the dialog,
    // is recorded beside it by the caller's foreground check.
    static string FocusedId(IntPtr h) {
        try {
            var f = AutomationElement.FocusedElement;
            return f == null ? null : f.Current.AutomationId;
        } catch { return null; }
    }

    // Review S-D, on a dialog whose list does not fit and was not scrolled, up for more than the dialog's own second
    // (spec unseen_ms, default 1300 ms after the tool found it; the end not seen, so the button and the box are still
    // disabled). unseen: a real click on the button, then a real click on the box: neither does anything (the dialog
    // stays, nothing is answered, the box stays unticked, the button disabled), then Esc. tab_space: Tab, then Space:
    // while the box is disabled Cancel is the only stop of Tab, so Space cancels.
    static void ArmUnseen(Dictionary<string, object> spec, Dictionary<string, object> rec, IntPtr h, Stopwatch shown, Func<bool> answered, Func<bool> up) {
        rec["rule"] = B(spec, "unseen", false) ? "unseen" : "tab-space";
        rec["focus"] = Focus(h);
        rec["layout"] = WaitLayout(h, 5000);
        int[] v = LinesInView(h);
        rec["end_at_start"] = EndInView(v);
        rec["lines_in_view"] = v;
        int wait = I(spec, "unseen_ms", 1300);
        while (shown.ElapsedMilliseconds < wait) Thread.Sleep(10);
        rec["unseen_ms"] = shown.ElapsedMilliseconds;
        rec["end_in_view_before"] = EndInView(LinesInView(h));
        var primary = ById(h, IdApprove); var box = ById(h, IdVerify);
        rec["primary_enabled_before"] = UiaEnabled(primary);
        rec["verify_enabled_before"] = UiaEnabled(box);
        if (B(spec, "unseen", false)) {
            int[] pr = UiaRect(primary), br = box == null ? null : UiaRect(box);
            rec["has_primary"] = pr != null; rec["has_verify"] = br != null;
            if (pr != null) {
                rec["primary_click"] = ClickRect(pr);
                rec["primary_click_ms"] = shown.ElapsedMilliseconds;
                Thread.Sleep(500);
                rec["dialog_alive_after_primary"] = up();
                rec["answered_after_primary"] = answered();
            }
            if (br != null && up()) {
                rec["verify_click"] = ClickRect(br);
                rec["verify_click_ms"] = shown.ElapsedMilliseconds;
                Thread.Sleep(500);
                rec["dialog_alive_after_verify"] = up();
                rec["answered_after_verify"] = answered();
                rec["verify_after"] = UiaToggle(ById(h, IdVerify));
            }
            rec["primary_enabled_after"] = up() && UiaEnabled(ById(h, IdApprove));
            rec["end_in_view_after"] = up() && EndInView(LinesInView(h));
            if (up()) {
                rec["cancel_focus"] = Focus(h);
                rec["cancel"] = Keys(VK_ESCAPE, VK_ESCAPE);
                Thread.Sleep(1200);
                rec["dialog_alive_after_cancel"] = up();
            }
            return;
        }
        rec["foreground_at_keys"] = GetForegroundWindow() == h;
        rec["tab"] = Keys(VK_TAB, VK_TAB);
        Thread.Sleep(150);
        rec["focus_after_tab"] = FocusedId(h);
        rec["space"] = Keys(VK_SPACE, VK_SPACE);
        rec["space_ms"] = shown.ElapsedMilliseconds;
        Thread.Sleep(1500);
        rec["dialog_alive_after_space"] = up();
        rec["answered_after_space"] = answered();
    }

    // Review S-D, the keyboard's own way to the button early: on a list that does not fit, the end is brought on
    // screen (End, posted), then at once, by real input, Tab (to the box, which the end enabled), Space (ticks it) and
    // Tab again, all inside the second the button waits after the end. The second Tab must not reach the button: the
    // keyboard is then on Cancel, and Enter cancels. Should the keyboard be on the button all the same, Esc is sent in
    // place of Enter (nothing is approved by the test) and the record says so; the scorer fails it.
    static void ArmTabEarly(Dictionary<string, object> spec, Dictionary<string, object> rec, IntPtr h, Func<bool> answered, Func<bool> up) {
        rec["rule"] = "tab-early";
        rec["focus"] = Focus(h);
        bool end = ToEnd(h, rec);
        var since = Stopwatch.StartNew();
        if (!end) return;
        rec["foreground_at_keys"] = GetForegroundWindow() == h;
        rec["tab1"] = Keys(VK_TAB, VK_TAB);
        Thread.Sleep(60);
        rec["focus_after_tab1"] = FocusedId(h);
        rec["space"] = Keys(VK_SPACE, VK_SPACE);
        Thread.Sleep(60);
        rec["verify_after_space"] = UiaToggle(ById(h, IdVerify));
        rec["tab2"] = Keys(VK_TAB, VK_TAB);
        rec["tab2_ms"] = since.ElapsedMilliseconds;
        Thread.Sleep(60);
        string at = FocusedId(h);
        rec["focus_after_tab2"] = at;
        rec["primary_enabled_at_tab2"] = up() && UiaEnabled(ById(h, IdApprove));
        rec["focus_read_ms"] = since.ElapsedMilliseconds;
        if (at == IdApprove) {
            rec["enter_withheld"] = true;
            rec["cancel"] = Keys(VK_ESCAPE, VK_ESCAPE);
        } else {
            rec["enter_withheld"] = false;
            rec["enter"] = Keys(VK_RETURN, VK_RETURN);
            rec["enter_ms"] = since.ElapsedMilliseconds;
        }
        Thread.Sleep(1500);
        rec["dialog_alive_after_enter"] = up();
        rec["answered_after_enter"] = answered();
    }

    // spec: {out, broker_pid, kill_pid, wait_ms, gone_wait_ms, exit_wait_ms}. Waits for the dialog of <broker_pid>,
    // ends process <kill_pid> (the broker's client: its parent and the other end of its pipe), and times what follows:
    // the dialog must go (the toolkit window is hidden, a TaskDialog closed) and the broker must end. Nothing here can
    // see the answer the request got: nobody is left to read it. The agent judges that nothing ran.
    static int Orphan(string specPath) {
        var spec = ReadJson(specPath);
        string outPath = S(spec, "out", null);
        uint pid = (uint)I(spec, "broker_pid", 0), kill = (uint)I(spec, "kill_pid", 0);
        var rec = new Dictionary<string, object> { { "t", Now() }, { "orphan_il", MyIl() }, { "broker_pid", (long)pid }, { "kill_pid", (long)kill } };
        // SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, held from before the kill so that the exit code can be read.
        IntPtr broker = OpenProcess(0x00100000 | 0x1000, false, pid);
        rec["broker_opened"] = broker != IntPtr.Zero;
        IntPtr h = WaitDialog(pid, I(spec, "wait_ms", 60000), 50);
        rec["found"] = h != IntPtr.Zero;
        if (h == IntPtr.Zero || broker == IntPtr.Zero) { WriteJson(outPath, rec); return 0; }
        rec["flavour"] = Flavour(h);
        rec["hwnd"] = h.ToInt64();
        rec["broker_il"] = IntegrityOf(pid);
        // Up for a moment first, so that it is a dialog that could be answered that loses its client.
        Thread.Sleep(I(spec, "settle_ms", 1500));
        rec["dialog_up_before"] = IsWindow(h) && IsWindowVisible(h);
        bool killed = false;
        try { Process.GetProcessById((int)kill).Kill(); killed = true; }
        catch (Exception e) { rec["kill_error"] = e.GetType().Name + ": " + e.Message; }
        rec["killed"] = killed;
        var sw = Stopwatch.StartNew();
        int goneWait = I(spec, "gone_wait_ms", 15000), exitWait = I(spec, "exit_wait_ms", 60000);
        long goneAt = -1, exitAt = -1;
        uint code = 259;
        while (sw.ElapsedMilliseconds < Math.Max(goneWait, exitWait)) {
            if (goneAt < 0 && !(IsWindow(h) && IsWindowVisible(h)) && FindDialog(pid) == IntPtr.Zero) goneAt = sw.ElapsedMilliseconds;
            if (exitAt < 0 && GetExitCodeProcess(broker, out code) && code != 259) exitAt = sw.ElapsedMilliseconds;
            if (goneAt >= 0 && exitAt >= 0) break;
            Thread.Sleep(25);
        }
        // A process that ended took its windows with it: the dialog is gone then, if it was not seen to go before.
        if (goneAt < 0 && exitAt >= 0 && FindDialog(pid) == IntPtr.Zero) goneAt = exitAt;
        rec["dialog_gone"] = goneAt >= 0;
        rec["dialog_gone_ms"] = goneAt;
        rec["broker_exited"] = exitAt >= 0;
        rec["broker_exit_ms"] = exitAt;
        rec["exit_code"] = exitAt >= 0 ? (object)(long)code : null;
        CloseHandle(broker);
        WriteJson(outPath, rec);
        return 0;
    }

    // S-F (M3_DESIGN 8.3): the broker's rig panic on the toolkit window's thread, with the dialog up. spec: {out, broker_pid,
    // stage: before | after, wait_ms, hwnd (after: the window the before stage found), cpu_ms (after: how long the
    // thread's time is watched)}. before: the dialog found, its flavour, and a WM_NULL sent to it answered (the thread
    // pumps). after: the window hidden (polled up to wait_ms), still a window, no visible dialog of the broker; a WM_NULL
    // sent to it times out (nobody pumps its thread); the thread exists and used no time over cpu_ms; the broker alive.
    // Nothing here touches the window through UI Automation after the panic: its provider is on the stopped thread.
    const uint THREAD_QUERY_LIMITED_INFORMATION = 0x0800, STILL_ACTIVE = 259;
    const int SMTO_BLOCK = 0x1, ERROR_TIMEOUT = 1460;

    static Dictionary<string, object> SendNull(IntPtr h, int ms) {
        IntPtr res;
        var sw = Stopwatch.StartNew();
        IntPtr ok = SendMessageTimeout(h, WM_NULL, IntPtr.Zero, IntPtr.Zero, SMTO_BLOCK, ms, out res);
        int err = Marshal.GetLastWin32Error();
        return new Dictionary<string, object> { { "answered", ok != IntPtr.Zero }, { "lasterror", ok != IntPtr.Zero ? 0 : err }, { "ms", sw.ElapsedMilliseconds } };
    }

    static long ThreadTime(IntPtr th) {
        long c, e, k, u;
        return GetThreadTimes(th, out c, out e, out k, out u) ? (k + u) / 10000 : -1;
    }

    static int SfPanic(string specPath) {
        var spec = ReadJson(specPath);
        string outPath = S(spec, "out", null), stage = S(spec, "stage", "before");
        uint pid = (uint)I(spec, "broker_pid", 0);
        var rec = new Dictionary<string, object> { { "t", Now() }, { "stage", stage }, { "tool_il", MyIl() }, { "broker_pid", (long)pid } };
        if (stage == "before") {
            IntPtr h = WaitDialog(pid, I(spec, "wait_ms", 120000), 50);
            rec["found"] = h != IntPtr.Zero;
            if (h != IntPtr.Zero) {
                rec["t_found"] = Now();
                rec["hwnd"] = h.ToInt64();
                rec["flavour"] = Flavour(h);
                rec["broker_il"] = IntegrityOf(pid);
                rec["visible"] = IsWindowVisible(h);
                uint owner;
                rec["thread_id"] = (long)GetWindowThreadProcessId(h, out owner);
                rec["answers"] = SendNull(h, 3000);
                rec["dialog"] = Observe(pid, h);
                rec["visible_after_observe"] = IsWindowVisible(h);
            }
            WriteJson(outPath, rec);
            return 0;
        }
        IntPtr w = new IntPtr(Convert.ToInt64(spec.ContainsKey("hwnd") ? spec["hwnd"] : 0));
        rec["hwnd"] = w.ToInt64();
        if (w == IntPtr.Zero) { rec["error"] = "no window from the before stage"; WriteJson(outPath, rec); return 0; }
        rec["visible_at_start"] = IsWindow(w) && IsWindowVisible(w);
        var sw = Stopwatch.StartNew();
        int wait = I(spec, "wait_ms", 90000);
        while (IsWindow(w) && IsWindowVisible(w) && sw.ElapsedMilliseconds < wait) Thread.Sleep(25);
        rec["hidden"] = !(IsWindow(w) && IsWindowVisible(w));
        rec["hidden_wait_ms"] = sw.ElapsedMilliseconds;
        rec["t_hidden"] = Now();
        rec["is_window"] = IsWindow(w);
        rec["visible_dialog_of_broker"] = FindDialog(pid) != IntPtr.Zero;
        uint owner2;
        uint tid = GetWindowThreadProcessId(w, out owner2);
        rec["thread_id"] = (long)tid;
        rec["window_pid"] = (long)owner2;
        // Settle first, so that the hide itself and what the system sends with it are done.
        Thread.Sleep(I(spec, "settle_ms", 2000));
        rec["answers"] = SendNull(w, I(spec, "null_wait_ms", 3000));
        rec["hung"] = IsHungAppWindow(w);
        IntPtr th = tid == 0 ? IntPtr.Zero : SfOpenThread(THREAD_QUERY_LIMITED_INFORMATION, false, tid);
        rec["thread_opened"] = th != IntPtr.Zero;
        if (th != IntPtr.Zero) {
            uint code;
            rec["thread_alive"] = GetExitCodeThread(th, out code) && code == STILL_ACTIVE;
            long t0 = ThreadTime(th);
            Thread.Sleep(I(spec, "cpu_ms", 3000));
            long t1 = ThreadTime(th);
            rec["thread_cpu_ms"] = (t0 < 0 || t1 < 0) ? (object)null : (t1 - t0);
            rec["thread_cpu_watch_ms"] = I(spec, "cpu_ms", 3000);
            rec["thread_alive_after"] = GetExitCodeThread(th, out code) && code == STILL_ACTIVE;
            CloseHandle(th);
        }
        IntPtr bp = OpenProcess(0x1000, false, pid);
        uint bc = 0;
        rec["broker_alive"] = bp != IntPtr.Zero && GetExitCodeProcess(bp, out bc) && bc == STILL_ACTIVE;
        if (bp != IntPtr.Zero) CloseHandle(bp);
        rec["t_end"] = Now();
        WriteJson(outPath, rec);
        return 0;
    }

    // The approval (or, with button 2, the cancelling) of the toolkit dialog from high, through UI Automation: the
    // list to its end (and the end seen on screen), the box ticked when there is one (it takes a tick only then),
    // the arming delay waited out, then Invoke.
    static void PressToolkit(Dictionary<string, object> spec, Dictionary<string, object> rec, IntPtr h) {
        int id = I(spec, "button", ID_PRIMARY);
        var box = ById(h, IdVerify);
        rec["has_verification"] = box != null;
        rec["ticked"] = false;
        if (id != ID_CANCEL) ToEnd(h, rec);
        if (B(spec, "tick", false) && box != null) {
            for (int i = 0; i < 100 && !UiaEnabled(box = ById(h, IdVerify)); i++) Thread.Sleep(20);
            object p;
            if (box != null && UiaToggle(box) != "On" && box.TryGetCurrentPattern(TogglePattern.Pattern, out p)) { ((TogglePattern)p).Toggle(); rec["ticked"] = true; }
        }
        Thread.Sleep(I(spec, "arm_wait_ms", 1600));
        var b = ById(h, id == ID_CANCEL ? IdCancel : IdApprove);
        rec["button_by"] = b != null ? "uia" : "none";
        if (b != null) rec["button_text"] = b.Current.Name;
        rec["button_enabled"] = UiaEnabled(b);
        var hint = ById(h, IdHint);
        rec["hint"] = hint != null ? hint.Current.Name : null;
        object inv;
        if (b != null && UiaEnabled(b) && b.TryGetCurrentPattern(InvokePattern.Pattern, out inv)) { ((InvokePattern)inv).Invoke(); rec["pressed"] = id; }
        else rec["pressed"] = 0;
        Thread.Sleep(1500);
        rec["dialog_alive_after"] = IsWindow(h) && IsWindowVisible(h);
    }

    // spec: {out, broker_pid, tick, button, wait_ms, arm_wait_ms}: the approval of a dialog by TDM messages from high.
    static int Press(string specPath) {
        var spec = ReadJson(specPath);
        string outPath = S(spec, "out", null);
        uint pid = (uint)I(spec, "broker_pid", 0);
        var rec = new Dictionary<string, object> { { "t", Now() }, { "press_il", MyIl() } };
        IntPtr h = WaitDialog(pid, I(spec, "wait_ms", 15000), 100);
        rec["found"] = h != IntPtr.Zero;
        rec["flavour"] = h != IntPtr.Zero ? Flavour(h) : null;
        if (Toolkit(h)) PressToolkit(spec, rec, h);
        else if (h != IntPtr.Zero) {
            // TDM_CLICK_VERIFICATION on a page without a verification box crashed the broker inside comctl32
            // (0xc0000005, e2e-20261123-063603 app-events.json): tick only when the page shows a check box.
            bool hasBox = false;
            try {
                hasBox = AutomationElement.FromHandle(h).FindFirst(TreeScope.Descendants,
                    new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.CheckBox)) != null;
            } catch (Exception e) { rec["box_error"] = e.Message; }
            rec["has_verification"] = hasBox;
            rec["ticked"] = false;
            if (B(spec, "tick", false) && hasBox) { SendMessage(h, TDM_CLICK_VERIFICATION, (IntPtr)1, IntPtr.Zero); rec["ticked"] = true; }
            Thread.Sleep(I(spec, "arm_wait_ms", 1600));
            int id = I(spec, "button", ID_PRIMARY);
            IntPtr c = Child(h, id);
            rec["button_by"] = "id";
            if (c == IntPtr.Zero && id == ID_PRIMARY) {
                // On Windows 11 24H2 the TaskDialog's buttons can report control id 0 (dialog-run.json,
                // e2e-20261123-062157); the primary is then the first visible Button, ahead of Cancel.
                c = FirstVisibleButton(h);
                rec["button_by"] = c != IntPtr.Zero ? "first-visible" : "none";
                // A multi-page prompt shows Next where the primary goes (the primary is on the last page): answer the page.
                if (c != IntPtr.Zero) {
                    var label = new StringBuilder(64); GetWindowText(c, label, 64);
                    if (label.ToString().Replace("&", "") == "Next") { id = ID_NEXT; rec["page_step"] = true; }
                }
            }
            if (c != IntPtr.Zero) { var t = new StringBuilder(256); GetWindowText(c, t, 256); rec["button_text"] = t.ToString(); }
            rec["button_enabled"] = c != IntPtr.Zero && IsWindowEnabled(c);
            rec["t_press"] = Now();
            SendMessage(h, TDM_CLICK_BUTTON, (IntPtr)id, IntPtr.Zero);
            rec["pressed"] = id;
            Thread.Sleep(1500);
            rec["dialog_alive_after"] = IsWindow(h) && IsWindowVisible(h);
        }
        WriteJson(outPath, rec);
        return 0;
    }

    // ------------------------------------------------------------------------------------------ client

    static string ClientDir;
    static int ConsentK;

    static void ClientNote(string name, object o) { WriteJson(Path.Combine(ClientDir, name), o); }

    // spec keys: out, broker, launch (runas|create|none), args (template with {pipe} {pid} {ctime}), parent_pid
    // (-1: explorer's pid), ctime_delta, env {k: v}, squat, window, connects, first_line (hello|garbage),
    // connect_wait_ms, steps [...], hold_ms, exit_wait_ms, go (wait for go-<k> before each consent request).
    static int Client(string specPath) {
        var spec = ReadJson(specPath);
        ClientDir = S(spec, "out", Path.GetDirectoryName(specPath));
        Directory.CreateDirectory(ClientDir);
        var rec = new Dictionary<string, object>();
        rec["t_start"] = Now();
        rec["pid"] = (long)Process.GetCurrentProcess().Id;
        rec["image"] = Process.GetCurrentProcess().MainModule.FileName;
        rec["il"] = MyIl();
        rec["user"] = Environment.UserDomainName + "\\" + Environment.UserName;
        int et = ElevationType();
        rec["elevation_type"] = et;
        bool admin = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
        rec["in_admin_role"] = admin;
        // The UI's own pre-check (design 3.5): neither elevated nor the limited half of an administrator token.
        rec["precheck"] = et == 3 ? "limited_admin" : et == 2 ? "elevated" : admin ? "elevated" : "standard_user";
        System.Windows.Forms.Form form = null;
        Exception failure = null;
        if (B(spec, "window", false)) {
            form = new System.Windows.Forms.Form { Text = "Purge rig client", Width = 420, Height = 160, StartPosition = System.Windows.Forms.FormStartPosition.Manual, Left = 40, Top = 40 };
            var label = new System.Windows.Forms.Label { Dock = System.Windows.Forms.DockStyle.Fill, Text = "Purge rig client (vm\\guest\\m3sec.cs): pid " + rec["pid"] };
            form.Controls.Add(label);
            var f2 = form;
            form.Shown += (s, e) => {
                rec["window"] = f2.Handle.ToInt64();
                var worker = new Thread(() => {
                    try { ClientFlow(spec, rec, f2.Handle); } catch (Exception x) { failure = x; }
                    try { f2.BeginInvoke(new Action(() => f2.Close())); } catch { }
                }) { IsBackground = true };
                worker.SetApartmentState(ApartmentState.STA);   // ShellExecuteExW "runas" on an STA thread, as the UI does
                worker.Start();
            };
            System.Windows.Forms.Application.Run(form);
        } else {
            try { ClientFlow(spec, rec, IntPtr.Zero); } catch (Exception x) { failure = x; }
        }
        if (failure != null) rec["error"] = failure.ToString();
        rec["t_end"] = Now();
        ClientNote("client.json", rec);
        return 0;
    }

    // Polls GetExitCodeProcess (STILL_ACTIVE = 259) for up to ms; works with PROCESS_QUERY_LIMITED_INFORMATION alone.
    static bool WaitExit(IntPtr h, int ms, out long code) {
        var end = DateTime.Now.AddMilliseconds(ms);
        while (true) {
            uint c;
            if (!GetExitCodeProcess(h, out c)) { code = -1; return false; }
            if (c != 259) { code = c; return true; }
            if (DateTime.Now > end) { code = -1; return false; }
            Thread.Sleep(100);
        }
    }

    static string Template(string t, string pipe, ulong pid, ulong ctime) {
        return t.Replace("{pipe}", pipe).Replace("{pid}", pid.ToString()).Replace("{ctime}", ctime.ToString());
    }

    static void ClientFlow(Dictionary<string, object> spec, Dictionary<string, object> rec, IntPtr owner) {
        var env = D(spec, "env");
        if (env != null) {
            var set = new Dictionary<string, object>();
            foreach (var kv in env) { Environment.SetEnvironmentVariable(kv.Key, Convert.ToString(kv.Value)); set[kv.Key] = kv.Value; }
            rec["env_set"] = set;
        }
        var seen = new Dictionary<string, object>();
        foreach (string v in new[] { "ProgramData", "ALLUSERSPROFILE", "PURGE_KB_DIR", "SystemDrive" }) seen[v] = Environment.GetEnvironmentVariable(v);
        rec["env_seen"] = seen;   // what the runas call inherits (T7)
        string startFile = S(spec, "start_file", null);
        if (startFile != null) rec["start_seen"] = WaitFile(startFile, 300000);   // the agent focuses the window first
        byte[] rnd = new byte[16]; using (var rng = new RNGCryptoServiceProvider()) rng.GetBytes(rnd);
        string pipe = BitConverter.ToString(rnd).Replace("-", "").ToLowerInvariant();
        string path = @"\\.\pipe\purge-" + pipe;
        rec["pipe"] = pipe;
        NamedPipeServerStream squat = null;
        if (B(spec, "squat", false)) {
            try {
                squat = new NamedPipeServerStream("purge-" + pipe, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
                squat.BeginWaitForConnection(ar => { try { squat.EndWaitForConnection(ar); } catch { } }, null);
                rec["squat"] = new Dictionary<string, object> { { "created", true } };
            } catch (Exception e) { rec["squat"] = new Dictionary<string, object> { { "created", false }, { "error", e.Message } }; }
        }
        long created, x1, x2, x3;
        GetProcessTimes(GetCurrentProcess(), out created, out x1, out x2, out x3);
        ulong myPid = (ulong)Process.GetCurrentProcess().Id;
        ulong parentPid = myPid;
        int po = I(spec, "parent_pid", 0);
        if (po == -1) { var ex = Process.GetProcessesByName("explorer"); parentPid = ex.Length > 0 ? (ulong)ex[0].Id : 4; }
        else if (po > 0) parentPid = (ulong)po;
        ulong ctime = (ulong)created + (ulong)I(spec, "ctime_delta", 0);
        string args = Template(S(spec, "args", "--pipe {pipe} --parent {pid} --parent-ctime {ctime}"), pipe, parentPid, ctime);
        string broker = S(spec, "broker", null);
        string launch = S(spec, "launch", "runas");
        var lr = new Dictionary<string, object> { { "mode", launch }, { "broker", broker }, { "args", args }, { "pipe", pipe }, { "t", Now() } };
        rec["launch"] = lr;
        IntPtr hProcess = IntPtr.Zero;
        Process created2 = null;
        uint brokerPid = 0;
        if (launch == "runas") {
            var sei = new SHELLEXECUTEINFO();
            sei.cbSize = Marshal.SizeOf(typeof(SHELLEXECUTEINFO));
            sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
            // No owner window, as BrokerLauncher (DECISIONS 2026-11-23 "UAC prompt owner").
            sei.hwnd = IntPtr.Zero; sei.lpVerb = "runas"; sei.lpFile = broker; sei.lpParameters = args;
            sei.lpDirectory = Path.GetDirectoryName(broker); sei.nShow = 1;
            bool ok = ShellExecuteEx(ref sei);
            int err = ok ? 0 : Marshal.GetLastWin32Error();
            lr["ok"] = ok; lr["error"] = err; lr["t_answered"] = Now();
            if (!ok) lr["message"] = new Win32Exception(err).Message;
            hProcess = sei.hProcess;
        } else if (launch == "create") {
            var psi = new ProcessStartInfo(broker, args) { UseShellExecute = false, WorkingDirectory = Path.GetDirectoryName(broker) };
            try { created2 = Process.Start(psi); hProcess = created2.Handle; lr["ok"] = true; lr["error"] = 0; }
            catch (Win32Exception e) { lr["ok"] = false; lr["error"] = e.NativeErrorCode; lr["message"] = e.Message; }
        } else if (launch == "attach") {
            // Another client's broker (its launched.json): the second-client case of design T2.
            var other = ReadJson(S(spec, "attach_file", ""));
            pipe = S(other, "pipe", ""); path = @"\\.\pipe\purge-" + pipe; lr["pipe"] = pipe; rec["pipe"] = pipe;
            uint opid = (uint)I(other, "broker_pid", 0);
            // PROCESS_QUERY_LIMITED_INFORMATION is what a medium process may open an elevated one with; the exit is
            // polled with GetExitCodeProcess (WaitExit), which needs nothing more.
            hProcess = OpenProcess(0x1000, false, opid);
            lr["ok"] = hProcess != IntPtr.Zero; lr["error"] = hProcess != IntPtr.Zero ? 0 : Marshal.GetLastWin32Error();
        } else { lr["ok"] = false; lr["error"] = -1; }
        if (hProcess != IntPtr.Zero) { brokerPid = GetProcessId(hProcess); lr["broker_pid"] = (long)brokerPid; }
        ClientNote("launched.json", lr);
        if (hProcess == IntPtr.Zero) { if (squat != null) squat.Dispose(); return; }

        var connects = new List<object>();
        rec["connects"] = connects;
        int n = I(spec, "connects", 1);
        var steps = L(spec, "steps");
        for (int i = 0; i < n; i++) {
            var c = new Dictionary<string, object> { { "attempt", i + 1 }, { "t", Now() } };
            connects.Add(c);
            IntPtr raw = IntPtr.Zero;
            var end = DateTime.Now.AddMilliseconds(I(spec, "connect_wait_ms", 10000));
            while (true) {
                raw = CreateFile(path, GENERIC_READ | GENERIC_WRITE, 3, IntPtr.Zero, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, IntPtr.Zero);
                if (raw != (IntPtr)(-1)) break;
                int e = Marshal.GetLastWin32Error();
                c["open_error"] = e;
                uint code; bool exited = GetExitCodeProcess(hProcess, out code) && code != 259;
                if (exited || DateTime.Now > end || (e != 2 && e != 231 && e != 121)) { raw = IntPtr.Zero; break; }
                Thread.Sleep(50);
            }
            if (raw == IntPtr.Zero) { c["opened"] = false; break; }
            c["opened"] = true; c.Remove("open_error");
            uint server; bool got = GetNamedPipeServerProcessId(raw, out server);
            c["server_pid"] = got ? (long)server : -1;
            c["server_check"] = got && server == brokerPid ? "ok" : "pid_mismatch";
            var handle = new SafePipeHandle(raw, true);
            if ((string)c["server_check"] != "ok") { handle.Dispose(); continue; }
            using (var stream = new NamedPipeClientStream(PipeDirection.InOut, true, true, handle))
            using (var link = new RpcLink(stream)) {
                string first = S(spec, "first_line", "hello");
                Dictionary<string, object> hello;
                if (first == "hello") hello = link.Call("engine.hello", new Dictionary<string, object>(), 30000);
                else { link.WriteRaw("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"history.get\",\"params\":{\"session\":\"x\"}}"); hello = link.Wait(1, 15000); }
                c["hello"] = hello;
                c["hello_answered"] = hello != null && !hello.ContainsKey("closed");
                if (B(spec, "second_client_probe", false) && (bool)c["hello_answered"]) {
                    IntPtr r2 = CreateFile(path, GENERIC_READ | GENERIC_WRITE, 3, IntPtr.Zero, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, IntPtr.Zero);
                    c["second_client_open_error"] = r2 == (IntPtr)(-1) ? Marshal.GetLastWin32Error() : 0;
                    if (r2 != (IntPtr)(-1)) CloseHandle(r2);
                }
                if ((bool)c["hello_answered"] && steps != null && i == n - 1) {
                    var srec = new List<object>();
                    rec["steps"] = srec;
                    RunSteps(link, steps, srec, brokerPid, spec);
                }
                c["notifications"] = link.NotificationCounts();
            }
        }
        int hold = I(spec, "hold_ms", 0);
        if (hold > 0) Thread.Sleep(hold);
        long xc;
        bool exitedNow = WaitExit(hProcess, I(spec, "exit_wait_ms", 30000), out xc);
        rec["broker_exited"] = exitedNow;
        rec["exit_code"] = exitedNow ? (object)xc : null;
        rec["t_exit_seen"] = Now();
        if (squat != null) squat.Dispose();
    }

    static void RunSteps(RpcLink link, ArrayList steps, List<object> srec, uint brokerPid, Dictionary<string, object> spec) {
        string session = null, scan = null;
        var candidates = new List<string>();
        foreach (object so in steps) {
            var st = (Dictionary<string, object>)so;
            string op = S(st, "op", "");
            var r = new Dictionary<string, object> { { "op", op }, { "t", Now() } };
            srec.Add(r);
            ClientNote("progress.json", srec);
            switch (op) {
                case "shutdown":
                    r["response"] = link.Call("broker.shutdown", new Dictionary<string, object>(), 15000);
                    break;
                case "prepare": {
                    var resp = link.Call("uninstall.prepare", new Dictionary<string, object> { { "program_ids", new[] { S(st, "program", "") } } }, 600000);
                    r["response"] = resp;
                    var progs = L(D(resp, "result"), "programs");
                    if (progs != null && progs.Count > 0) { var p0 = (Dictionary<string, object>)progs[0]; session = S(p0, "session_id", null); r["route"] = S(p0, "route", null); }
                    r["session_id"] = session;
                    break;
                }
                case "run":
                    Consent(link, r, brokerPid, spec, st, "uninstall.run", () => new Dictionary<string, object> { { "session_id", session }, { "quiet", B(st, "quiet", true) } }, null);
                    break;
                case "scan": {
                    var resp = link.Call("leftovers.scan", new Dictionary<string, object> { { "session_id", session }, { "forced", B(st, "forced", false) } }, 900000);
                    r["response"] = resp;
                    scan = S(D(resp, "result"), "scan_id", null);
                    int offset = 0;
                    while (scan != null) {
                        var page = link.Call("scan.candidates", new Dictionary<string, object> { { "scan_id", scan }, { "offset", offset }, { "limit", 500 } }, 60000);
                        var items = L(D(page, "result"), "items");
                        if (items == null || items.Count == 0) break;
                        foreach (object io in items) {
                            var it = (Dictionary<string, object>)io;
                            if (S(it, "band", "") == "Blocked") continue;
                            candidates.Add(S(it, "candidate_id", ""));
                        }
                        offset += items.Count;
                        if (offset >= I(D(page, "result"), "total", 0)) break;
                    }
                    r["candidates"] = candidates.Count;
                    ClientNote("candidates.json", candidates);
                    break;
                }
                case "plan_execute":
                    Consent(link, r, brokerPid, spec, st, "plan.execute", null, () => {
                        var p = new Dictionary<string, object> { { "scan_id", scan } };
                        if (S(st, "select", "all") == "preselected") p["preselected"] = true; else p["selected"] = candidates.ToArray();
                        return p;
                    });
                    break;
                default: {
                    bool handled = false;
                    ExtStep(link, st, r, brokerPid, spec, ref session, ref scan, candidates, ref handled);
                    if (!handled) r["error"] = "unknown op";
                    break;
                }
            }
        }
        ClientNote("progress.json", srec);
    }

    // One consent request, asked again after each decline (up to "repeat" times). Before each ask the client writes
    // ready-<k>.json and, when the spec says "go", waits for go-<k> from the agent; consent.shown lands in
    // consent-shown-<k>.json, the answer in consent-result-<k>.json.
    static void Consent(RpcLink link, Dictionary<string, object> r, uint brokerPid, Dictionary<string, object> spec, Dictionary<string, object> st,
                        string method, Func<Dictionary<string, object>> runParams, Func<Dictionary<string, object>> planParams) {
        var asks = new List<object>();
        r["asks"] = asks;
        int repeat = I(st, "repeat", 1);
        for (int i = 0; i < repeat; i++) {
            int k = ++ConsentK;
            var a = new Dictionary<string, object> { { "k", k }, { "method", method } };
            asks.Add(a);
            Dictionary<string, object> prm;
            if (planParams != null) {
                var plan = link.Call("plan.create", planParams(), 600000);
                a["plan"] = plan;
                var pr = D(plan, "result");
                string planId = S(pr, "plan_id", null);
                a["plan_code"] = S(pr, "code", null);
                if (planId == null) { ClientNote("consent-result-" + k + ".json", new Dictionary<string, object> { { "k", k }, { "method", method }, { "refused", plan } }); break; }
                prm = new Dictionary<string, object> { { "plan_id", planId }, { "restore_point", S(st, "restore_point", "off") } };
            } else prm = runParams();
            ClientNote("ready-" + k + ".json", new Dictionary<string, object> { { "k", k }, { "method", method }, { "broker_pid", (long)brokerPid }, { "plan_code", a.ContainsKey("plan_code") ? a["plan_code"] : null }, { "t", Now() } });
            if (B(spec, "go", true)) {
                string go = Path.Combine(ClientDir, "go-" + k);
                if (!WaitFile(go, I(spec, "go_wait_ms", 1800000))) { a["error"] = "no go-" + k; break; }
            }
            AllowSetForegroundWindow(brokerPid);
            link.ShownFile = Path.Combine(ClientDir, "consent-shown-" + k + ".json");
            a["params"] = prm;
            a["t_request"] = Now();
            var resp = link.Call(method, prm, 3600000);
            a["t_response"] = Now();
            a["response"] = resp;
            string kind = S(D(D(resp, "error"), "data"), "kind", null);
            a["kind"] = kind ?? (resp != null && resp.ContainsKey("result") ? "result" : "none");
            ClientNote("consent-result-" + k + ".json", new Dictionary<string, object> { { "k", k }, { "method", method }, { "kind", a["kind"] }, { "response", resp }, { "t", Now() } });
            if (kind != "consent_declined") break;
        }
    }

    // JSON-RPC 2.0 lines over the pipe; a reader thread files answers by id and writes consent.shown to ShownFile.
    sealed class RpcLink : IDisposable {
        readonly Stream stream;
        readonly StreamWriter writer;
        readonly Dictionary<long, Dictionary<string, object>> answers = new Dictionary<long, Dictionary<string, object>>();
        readonly Dictionary<string, int> counts = new Dictionary<string, int>();
        readonly object gate = new object();
        bool closed;
        long nextId = 1;
        public string ShownFile;

        public RpcLink(Stream s) {
            stream = s;
            writer = new StreamWriter(s, new UTF8Encoding(false)) { NewLine = "\n", AutoFlush = true };
            new Thread(Reader) { IsBackground = true }.Start();
        }
        void Reader() {
            try {
                var reader = new StreamReader(stream, new UTF8Encoding(false));
                string line;
                while ((line = reader.ReadLine()) != null) {
                    Dictionary<string, object> m;
                    try { m = Json.Deserialize<Dictionary<string, object>>(line); } catch { continue; }
                    object id;
                    if (m.TryGetValue("id", out id) && id != null && !m.ContainsKey("method")) {
                        lock (gate) { answers[Convert.ToInt64(id)] = m; Monitor.PulseAll(gate); }
                    } else {
                        string method = S(m, "method", "?");
                        lock (gate) { int c; counts.TryGetValue(method, out c); counts[method] = c + 1; }
                        if (method == "consent.shown" && ShownFile != null) {
                            var p = D(m, "params");
                            WriteJson(ShownFile, new Dictionary<string, object> { { "t", Now() }, { "params", p } });
                        }
                    }
                }
            } catch { }
            lock (gate) { closed = true; Monitor.PulseAll(gate); }
        }
        public void WriteRaw(string line) { try { writer.Write(line + "\n"); } catch { } }
        public Dictionary<string, object> Call(string method, Dictionary<string, object> prm, int timeoutMs) {
            long id;
            lock (gate) id = nextId++;
            var msg = new Dictionary<string, object> { { "jsonrpc", "2.0" }, { "id", id }, { "method", method }, { "params", prm } };
            try { writer.Write(Json.Serialize(msg) + "\n"); }
            catch (Exception e) { return new Dictionary<string, object> { { "closed", true }, { "write_error", e.Message } }; }
            return Wait(id, timeoutMs);
        }
        public Dictionary<string, object> Wait(long id, int timeoutMs) {
            var end = DateTime.Now.AddMilliseconds(timeoutMs);
            lock (gate) {
                while (!answers.ContainsKey(id)) {
                    if (closed) return new Dictionary<string, object> { { "closed", true } };
                    var left = end - DateTime.Now;
                    if (left <= TimeSpan.Zero) return new Dictionary<string, object> { { "timed_out", true } };
                    Monitor.Wait(gate, left);
                }
                var a = answers[id]; answers.Remove(id); return a;
            }
        }
        public Dictionary<string, object> NotificationCounts() {
            lock (gate) { var d = new Dictionary<string, object>(); foreach (var kv in counts) d[kv.Key] = kv.Value; return d; }
        }
        public void Dispose() { try { writer.Dispose(); } catch { } try { stream.Dispose(); } catch { } }
    }

    // ---------------------------------------------------------------------------------------- real UI

    // spec: {out, pid, action: start-uninstall|read-bar, program, wait_ms}
    static int Ui(string specPath) {
        var spec = ReadJson(specPath);
        string outPath = S(spec, "out", null), action = S(spec, "action", "");
        int pid = I(spec, "pid", 0), waitMs = I(spec, "wait_ms", 60000);
        var rec = new Dictionary<string, object> { { "t", Now() }, { "action", action }, { "ui_pid", pid }, { "driver_il", MyIl() } };
        var steps = new List<object>();
        rec["steps"] = steps;
        AutomationElement win = null;
        var end = DateTime.Now.AddMilliseconds(waitMs);
        while (win == null && DateTime.Now < end) {
            // The process's Window, never one of its top-level Win32 panes (the Rust UI's winit event target and
            // text input indicator windows; m3-e2e-ui.ps1 Get-E2eWindow).
            win = UiWindow(pid);
            if (win == null) Thread.Sleep(500);
        }
        rec["window_found"] = win != null;
        if (win == null) { WriteJson(outPath, rec); return 0; }
        rec["window_name"] = win.Current.Name;
        if (action == "start-uninstall") {
            string program = S(spec, "program", "");
            AutomationElement row = null;
            while (row == null && DateTime.Now < end) {
                // The Rust UI: the one ListItem of ProgramList named "<program>, Publisher, Size" (two are refused:
                // no row). Else (WinUI) the first element whose name holds the program's name.
                AutomationElement list = win.FindFirst(TreeScope.Descendants, new PropertyCondition(AutomationElement.AutomationIdProperty, "ProgramList"));
                if (list != null) {
                    var hits = new List<AutomationElement>();
                    foreach (AutomationElement e in list.FindAll(TreeScope.Children, new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.ListItem)))
                        if ((e.Current.Name ?? "").StartsWith(program + ", ", StringComparison.OrdinalIgnoreCase)) hits.Add(e);
                    if (hits.Count > 1) { steps.Add(new Dictionary<string, object> { { "step", "find row" }, { "ok", false }, { "ambiguous", hits.Count } }); WriteJson(outPath, rec); return 0; }
                    if (hits.Count == 1) { row = hits[0]; break; }
                }
                foreach (AutomationElement e in win.FindAll(TreeScope.Descendants, Condition.TrueCondition)) {
                    string n = e.Current.Name ?? "";
                    if (n.IndexOf(program, StringComparison.OrdinalIgnoreCase) >= 0) { row = e; break; }
                }
                if (row == null) Thread.Sleep(1000);
            }
            steps.Add(new Dictionary<string, object> { { "step", "find row" }, { "ok", row != null }, { "name", row == null ? null : row.Current.Name }, { "type", row == null ? null : row.Current.ControlType.ProgrammaticName } });
            if (row == null) { WriteJson(outPath, rec); return 0; }
            // Select the row: SelectionItem on it or an ancestor list item; else a real click on it.
            string how = null;
            for (var e = row; e != null && how == null; e = TreeWalker.RawViewWalker.GetParent(e)) {
                object p;
                if (e.TryGetCurrentPattern(SelectionItemPattern.Pattern, out p)) { ((SelectionItemPattern)p).Select(); how = "SelectionItem.Select on " + e.Current.ControlType.ProgrammaticName; }
                if (e == win) break;
            }
            if (how == null) {
                var r = row.Current.BoundingRectangle;
                how = Click((int)(r.Left + r.Width / 2), (int)(r.Top + r.Height / 2));
            }
            steps.Add(new Dictionary<string, object> { { "step", "select row" }, { "how", how } });
            Thread.Sleep(1500);
            AutomationElement btn = win.FindFirst(TreeScope.Descendants, new PropertyCondition(AutomationElement.AutomationIdProperty, "UninstallButton"));
            if (btn == null) btn = win.FindFirst(TreeScope.Descendants, new AndCondition(new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Button), new PropertyCondition(AutomationElement.NameProperty, "Uninstall")));
            steps.Add(new Dictionary<string, object> { { "step", "find Uninstall" }, { "ok", btn != null }, { "enabled", btn != null && btn.Current.IsEnabled } });
            if (btn == null) { WriteJson(outPath, rec); return 0; }
            object ip;
            if (btn.TryGetCurrentPattern(InvokePattern.Pattern, out ip)) ((InvokePattern)ip).Invoke();
            steps.Add(new Dictionary<string, object> { { "step", "invoke Uninstall" }, { "t", Now() } });
            // The first-elevation explanation (ElevationPrompts.ConfirmFirstElevationAsync): Continue.
            AutomationElement cont = null;
            var end2 = DateTime.Now.AddSeconds(15);
            while (cont == null && DateTime.Now < end2) {
                // The Rust UI's dialog button (docs\UI_RUST_PLAN.md: DialogPrimaryButton), else any "Continue" (WinUI).
                cont = win.FindFirst(TreeScope.Descendants, new AndCondition(new PropertyCondition(AutomationElement.AutomationIdProperty, "DialogPrimaryButton"), new PropertyCondition(AutomationElement.NameProperty, "Continue")))
                    ?? win.FindFirst(TreeScope.Descendants, new AndCondition(new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Button), new PropertyCondition(AutomationElement.NameProperty, "Continue")));
                if (cont == null) {
                    if (Process.GetProcessesByName("consent").Length > 0) break;
                    Thread.Sleep(500);
                }
            }
            if (cont != null && cont.TryGetCurrentPattern(InvokePattern.Pattern, out ip)) {
                ((InvokePattern)ip).Invoke();
                steps.Add(new Dictionary<string, object> { { "step", "invoke Continue" }, { "t", Now() } });
            } else steps.Add(new Dictionary<string, object> { { "step", "no Continue button" }, { "consent_up", Process.GetProcessesByName("consent").Length > 0 } });
        } else if (action == "read-bar") {
            string want = S(spec, "text", null);
            var labels = want == null ? new[] {
                "You cancelled the Windows prompt.",
                "Not started: the Windows prompt was cancelled. Nothing was changed."
            } : new[] { want };
            bool found = false;
            var texts = new List<string>();
            while (!found && DateTime.Now < end) {
                texts.Clear();
                foreach (AutomationElement e in win.FindAll(TreeScope.Descendants, Condition.TrueCondition)) {
                    string n = e.Current.Name ?? "";
                    if (n.Length > 0 && texts.Count < 400) texts.Add(n);
                    if (Array.Exists(labels, label => n.IndexOf(label, StringComparison.Ordinal) >= 0)) found = true;
                }
                if (!found) Thread.Sleep(1000);
            }
            rec["bar_found"] = found;
            rec["texts"] = texts;
        }
        WriteJson(outPath, rec);
        return 0;
    }

    // ----------------------------------------------------------------------------------- the rest

    static int InputDesk(string path) {
        var r = new Dictionary<string, object> { { "t", Now() }, { "il", MyIl() } };
        IntPtr h = OpenInputDesktop(0, false, 0x1);
        if (h == IntPtr.Zero) { r["open"] = false; r["error"] = Marshal.GetLastWin32Error(); }
        else {
            var sb = new StringBuilder(256); int need;
            r["open"] = true;
            r["name"] = GetUserObjectInformation(h, 2, sb, 512, out need) ? sb.ToString() : ("error " + Marshal.GetLastWin32Error());
            CloseDesktop(h);
        }
        WriteJson(path, r);
        return 0;
    }

    // The fixture program's uninstaller: removes its ARP entry and its main exe (so verify-gone passes) and leaves
    // everything else as leftovers; writes C:\cr\out\m3-sec\fixture-uninstalled.json as the proof that it ran.
    // m3-e2e (vm\RIG.md section 17) names another ARP key: "fixture-uninstall <Key>" (letters and digits only, HKLM
    // 64-bit Uninstall\<Key>); its proof is then C:\cr\out\m3-e2e\fixture-<Key>.json. A first argument starting with
    // '/' (m3-sec's quiet "/S") keeps the default key.
    static int FixtureUninstall(string[] a) {
        string key = "PurgeRigApp";
        string marker = @"C:\cr\out\m3-sec\fixture-uninstalled.json";
        if (a.Length > 1 && !a[1].StartsWith("/")) {
            if (!Regex.IsMatch(a[1], "^[A-Za-z0-9]{1,64}$")) return 2;
            key = a[1];
            marker = @"C:\cr\out\m3-e2e\fixture-" + key + ".json";
        }
        string Arp = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\" + key;
        var rec = new Dictionary<string, object> { { "t", Now() }, { "pid", (long)Process.GetCurrentProcess().Id }, { "il", MyIl() }, { "args", string.Join(" ", a) }, { "key", key } };
        using (var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64)) {
            try { hklm.DeleteSubKeyTree(Arp, false); rec["arp_deleted"] = true; } catch (Exception e) { rec["arp_error"] = e.Message; }
        }
        string dir = Path.GetDirectoryName(Process.GetCurrentProcess().MainModule.FileName);
        try { File.Delete(Path.Combine(dir, "app.exe")); rec["app_deleted"] = true; } catch (Exception e) { rec["app_error"] = e.Message; }
        try {
            Directory.CreateDirectory(Path.GetDirectoryName(marker));
            WriteJson(marker, rec);
        } catch { }
        return 0;
    }
}
