// Purge rig, consent checks 1 (docs\VM_CONSENT_CHECKS.md): the guest tool for the IME and mixed-DPI checks.
// C# 5, ASCII only, built in the guest with the .NET Framework 4 csc.exe by phase build of m3-sec.ps1:
//   csc /target:exe /platform:x64 /out:ccprobe.exe ccprobe.cs /r:System.Web.Extensions.dll /r:System.Windows.Forms.dll /r:System.Drawing.dll
//
//   ccprobe monitors <out.json>                    every monitor: rectangle, work area, effective DPI, the GDI device name
//   ccprobe displays <out.json>                    the active display paths and the Windows scale of each source (DisplayConfig)
//   ccprobe setscale <out.json> <gdi-name> <pct>   set the Windows scale of one display (the "Scale" of Settings > Display)
//   ccprobe windows <pid> <out.json>               the top-level windows of a process: class, title, rectangle, DPI, monitor
//   ccprobe arrange <out.json> <pid> <park> <cursor> [w h]   put the largest visible window of the process on monitor
//                                                  <park> (centred in its work area) and the cursor on monitor <cursor>
//   ccprobe ime <broker-pid> <out.json> <shot-prefix> <scenario>   real input from this process (high) against the
//                                                  consent dialog of the broker, with an IME layout active
//
// The process is PerMonitorV2 aware, so every rectangle it reads or writes is in physical pixels.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

static class CcProbe
{
    delegate bool EnumWindowsProc(IntPtr h, IntPtr l);
    delegate bool MonitorEnumProc(IntPtr mon, IntPtr hdc, IntPtr rect, IntPtr data);
    [StructLayout(LayoutKind.Sequential)] struct RECT { public int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)] struct POINT { public int X, Y; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct MONITORINFOEX { public int cbSize; public RECT rcMonitor, rcWork; public uint dwFlags; [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string szDevice; }
    [StructLayout(LayoutKind.Sequential)] struct LUID { public uint Low; public int High; }
    [StructLayout(LayoutKind.Sequential)] struct DC_SOURCE { public LUID adapterId; public uint id; public uint modeInfoIdx; public uint statusFlags; }
    [StructLayout(LayoutKind.Sequential)] struct DC_RATIONAL { public uint Num, Den; }
    [StructLayout(LayoutKind.Sequential)]
    struct DC_TARGET { public LUID adapterId; public uint id; public uint modeInfoIdx; public uint outputTechnology; public uint rotation; public uint scaling; public DC_RATIONAL refresh; public uint scanLine; public int targetAvailable; public uint statusFlags; }
    [StructLayout(LayoutKind.Sequential)] struct DC_PATH { public DC_SOURCE source; public DC_TARGET target; public uint flags; }
    [StructLayout(LayoutKind.Explicit, Size = 64)] struct DC_MODE { [FieldOffset(0)] public uint infoType; [FieldOffset(4)] public uint id; [FieldOffset(8)] public LUID adapterId; }
    [StructLayout(LayoutKind.Sequential)] struct DC_HEADER { public int type; public uint size; public LUID adapterId; public uint id; }
    [StructLayout(LayoutKind.Sequential)] struct DC_GET_DPI { public DC_HEADER header; public int minRel, curRel, maxRel; }
    [StructLayout(LayoutKind.Sequential)] struct DC_SET_DPI { public DC_HEADER header; public int scaleRel; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct DC_SOURCE_NAME { public DC_HEADER header; [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string name; }
    [StructLayout(LayoutKind.Sequential)] struct KEYBDINPUT { public ushort wVk, wScan; public uint dwFlags, time; public IntPtr extra; }
    [StructLayout(LayoutKind.Sequential)] struct MOUSEINPUT { public int dx, dy; public uint mouseData, dwFlags, time; public IntPtr extra; }
    [StructLayout(LayoutKind.Explicit)] struct INPUT { [FieldOffset(0)] public int type; [FieldOffset(8)] public MOUSEINPUT mi; [FieldOffset(8)] public KEYBDINPUT ki; }

    [DllImport("user32.dll")] static extern bool EnumWindows(EnumWindowsProc p, IntPtr l);
    [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr parent, EnumWindowsProc p, IntPtr l);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr h, StringBuilder sb, int n);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr h, StringBuilder sb, int n);
    [DllImport("user32.dll")] static extern IntPtr GetWindow(IntPtr h, uint cmd);
    [DllImport("user32.dll")] static extern int GetWindowLong(IntPtr h, int idx);
    [DllImport("user32.dll")] static extern IntPtr MonitorFromWindow(IntPtr h, uint flags);
    [DllImport("user32.dll")] static extern bool EnumDisplayMonitors(IntPtr hdc, IntPtr clip, MonitorEnumProc p, IntPtr data);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern bool GetMonitorInfo(IntPtr mon, ref MONITORINFOEX mi);
    [DllImport("user32.dll")] static extern uint GetDpiForWindow(IntPtr h);
    [DllImport("user32.dll")] static extern IntPtr GetWindowDpiAwarenessContext(IntPtr h);
    [DllImport("user32.dll")] static extern int GetAwarenessFromDpiAwarenessContext(IntPtr ctx);
    [DllImport("user32.dll")] static extern bool SetProcessDpiAwarenessContext(IntPtr ctx);
    [DllImport("shcore.dll")] static extern int GetDpiForMonitor(IntPtr mon, int type, out uint x, out uint y);
    [DllImport("user32.dll")] static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int cx, int cy, uint flags);
    [DllImport("user32.dll")] static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] static extern bool GetCursorPos(out POINT p);
    [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] static extern IntPtr GetKeyboardLayout(uint thread);
    [DllImport("user32.dll")] static extern uint SendInput(uint n, INPUT[] inputs, int size);
    [DllImport("user32.dll")] static extern uint MapVirtualKey(uint code, uint type);
    [DllImport("user32.dll")] static extern IntPtr SendMessageTimeout(IntPtr h, uint msg, IntPtr w, IntPtr l, uint flags, uint timeout, out IntPtr result);
    [DllImport("imm32.dll")] static extern IntPtr ImmGetDefaultIMEWnd(IntPtr h);
    [DllImport("imm32.dll", CharSet = CharSet.Unicode)] static extern uint ImmGetIMEFileName(IntPtr layout, StringBuilder name, uint cap);
    [DllImport("user32.dll")] static extern int QueryDisplayConfig(uint flags, ref uint nPaths, [In, Out] DC_PATH[] paths, ref uint nModes, [In, Out] DC_MODE[] modes, IntPtr topology);
    [DllImport("user32.dll")] static extern int GetDisplayConfigBufferSizes(uint flags, out uint nPaths, out uint nModes);
    [DllImport("user32.dll")] static extern int DisplayConfigGetDeviceInfo(ref DC_GET_DPI p);
    [DllImport("user32.dll")] static extern int DisplayConfigGetDeviceInfo(ref DC_SOURCE_NAME p);
    [DllImport("user32.dll")] static extern int DisplayConfigSetDeviceInfo(ref DC_SET_DPI p);

    static readonly IntPtr PMV2 = new IntPtr(-4);
    static readonly int[] Scales = new int[] { 100, 125, 150, 175, 200, 225, 250, 300, 350, 400, 450, 500 };
    static readonly JavaScriptSerializer Js = new JavaScriptSerializer();

    static void Save(string path, object o) { File.WriteAllText(path, Js.Serialize(o), new UTF8Encoding(false)); }
    static string Cls(IntPtr h) { var sb = new StringBuilder(256); GetClassName(h, sb, 256); return sb.ToString(); }
    static string Txt(IntPtr h) { var sb = new StringBuilder(256); GetWindowText(h, sb, 256); return sb.ToString(); }
    static Dictionary<string, object> Rc(RECT r) {
        var d = new Dictionary<string, object>();
        d["left"] = r.Left; d["top"] = r.Top; d["right"] = r.Right; d["bottom"] = r.Bottom; d["w"] = r.Right - r.Left; d["h"] = r.Bottom - r.Top;
        d["cx"] = (r.Left + r.Right) / 2; d["cy"] = (r.Top + r.Bottom) / 2;
        return d;
    }

    struct Mon { public IntPtr h; public RECT rc, work; public string dev; public uint dpi; public bool primary; }
    static List<Mon> Monitors() {
        var l = new List<Mon>();
        EnumDisplayMonitors(IntPtr.Zero, IntPtr.Zero, delegate (IntPtr m, IntPtr dc, IntPtr r, IntPtr d) {
            var mi = new MONITORINFOEX(); mi.cbSize = Marshal.SizeOf(typeof(MONITORINFOEX));
            GetMonitorInfo(m, ref mi);
            uint x = 0, y = 0; GetDpiForMonitor(m, 0, out x, out y);
            var mm = new Mon(); mm.h = m; mm.rc = mi.rcMonitor; mm.work = mi.rcWork; mm.dev = mi.szDevice; mm.dpi = x; mm.primary = (mi.dwFlags & 1) != 0;
            l.Add(mm); return true;
        }, IntPtr.Zero);
        l.Sort(delegate (Mon a, Mon b) { return a.rc.Left != b.rc.Left ? a.rc.Left.CompareTo(b.rc.Left) : a.rc.Top.CompareTo(b.rc.Top); });
        return l;
    }
    static int MonIndex(List<Mon> ms, IntPtr h) { for (int i = 0; i < ms.Count; i++) if (ms[i].h == h) return i; return -1; }

    static List<object> MonitorRecords() {
        var o = new List<object>(); var ms = Monitors();
        for (int i = 0; i < ms.Count; i++) {
            var d = new Dictionary<string, object>();
            d["index"] = i; d["device"] = ms[i].dev; d["primary"] = ms[i].primary; d["rect"] = Rc(ms[i].rc); d["work"] = Rc(ms[i].work);
            d["effective_dpi"] = ms[i].dpi; d["scale_pct"] = (int)Math.Round(ms[i].dpi * 100.0 / 96.0);
            o.Add(d);
        }
        return o;
    }

    static List<Dictionary<string, object>> WindowsOf(int pid, bool all) {
        var res = new List<Dictionary<string, object>>(); var ms = Monitors();
        EnumWindows(delegate (IntPtr h, IntPtr l) {
            uint p; uint tid = GetWindowThreadProcessId(h, out p);
            if (!all && (int)p != pid) return true;
            var d = new Dictionary<string, object>();
            RECT r; GetWindowRect(h, out r);
            d["hwnd"] = h.ToInt64().ToString("X"); d["pid"] = (int)p; d["tid"] = (int)tid; d["class"] = Cls(h); d["title"] = Txt(h);
            d["visible"] = IsWindowVisible(h); d["owner"] = GetWindow(h, 4).ToInt64().ToString("X"); d["exstyle"] = GetWindowLong(h, -20).ToString("X");
            d["rect"] = Rc(r);
            try { d["dpi"] = GetDpiForWindow(h); IntPtr ctx = GetWindowDpiAwarenessContext(h); d["awareness"] = GetAwarenessFromDpiAwarenessContext(ctx); } catch (Exception e) { d["dpi_error"] = e.Message; }
            IntPtr mon = MonitorFromWindow(h, 2); d["monitor"] = MonIndex(ms, mon);
            res.Add(d); return true;
        }, IntPtr.Zero);
        return res;
    }

    static int CmdMonitors(string[] a) { Save(a[1], new Dictionary<string, object> { { "monitors", MonitorRecords() } }); return 0; }

    // DisplayConfig paths: the GDI source name and the Windows scale of each active display.
    static List<Dictionary<string, object>> Displays(out List<DC_PATH> paths) {
        uint np, nm; GetDisplayConfigBufferSizes(2, out np, out nm);
        var pa = new DC_PATH[np]; var mo = new DC_MODE[nm];
        paths = new List<DC_PATH>();
        var res = new List<Dictionary<string, object>>();
        if (QueryDisplayConfig(2, ref np, pa, ref nm, mo, IntPtr.Zero) != 0) return res;
        for (int i = 0; i < np; i++) {
            var d = new Dictionary<string, object>();
            var sn = new DC_SOURCE_NAME(); sn.header.type = 1; sn.header.size = (uint)Marshal.SizeOf(typeof(DC_SOURCE_NAME)); sn.header.adapterId = pa[i].source.adapterId; sn.header.id = pa[i].source.id;
            int rn = DisplayConfigGetDeviceInfo(ref sn);
            d["path"] = i; d["source_id"] = pa[i].source.id; d["target_id"] = pa[i].target.id; d["gdi"] = rn == 0 ? sn.name : "";
            var g = new DC_GET_DPI(); g.header.type = -3; g.header.size = (uint)Marshal.SizeOf(typeof(DC_GET_DPI)); g.header.adapterId = pa[i].source.adapterId; g.header.id = pa[i].source.id;
            int rg = DisplayConfigGetDeviceInfo(ref g);
            d["get_dpi_result"] = rg;
            if (rg == 0) {
                int rec = -g.minRel; int cur = rec + g.curRel; int max = rec + g.maxRel;
                d["min_rel"] = g.minRel; d["cur_rel"] = g.curRel; d["max_rel"] = g.maxRel;
                d["recommended_pct"] = (rec >= 0 && rec < Scales.Length) ? Scales[rec] : -1;
                d["current_pct"] = (cur >= 0 && cur < Scales.Length) ? Scales[cur] : -1;
                d["max_pct"] = (max >= 0 && max < Scales.Length) ? Scales[max] : -1;
            }
            res.Add(d); paths.Add(pa[i]);
        }
        return res;
    }
    static int CmdDisplays(string[] a) {
        List<DC_PATH> p; var l = Displays(out p);
        Save(a[1], new Dictionary<string, object> { { "displays", l }, { "monitors", MonitorRecords() } }); return 0;
    }
    static int CmdSetScale(string[] a) {
        string gdi = a[2]; int pct = int.Parse(a[3]);
        List<DC_PATH> p; var l = Displays(out p);
        var rec = new Dictionary<string, object>(); rec["before"] = l; rec["target_gdi"] = gdi; rec["target_pct"] = pct;
        int idx = -1;
        for (int i = 0; i < l.Count; i++) if (string.Equals((string)l[i]["gdi"], gdi, StringComparison.OrdinalIgnoreCase)) idx = i;
        if (idx < 0) { rec["error"] = "no such display"; Save(a[1], rec); return 3; }
        if (!l[idx].ContainsKey("min_rel")) { rec["error"] = "GET_DPI_SCALE failed " + l[idx]["get_dpi_result"]; Save(a[1], rec); return 4; }
        int recIdx = -(int)l[idx]["min_rel"]; int want = Array.IndexOf(Scales, pct);
        if (want < 0) { rec["error"] = "unknown scale"; Save(a[1], rec); return 5; }
        var s = new DC_SET_DPI(); s.header.type = -4; s.header.size = (uint)Marshal.SizeOf(typeof(DC_SET_DPI));
        s.header.adapterId = p[idx].source.adapterId; s.header.id = p[idx].source.id; s.scaleRel = want - recIdx;
        rec["set_rel"] = s.scaleRel; rec["set_result"] = DisplayConfigSetDeviceInfo(ref s);
        Thread.Sleep(2500);
        List<DC_PATH> p2; rec["after"] = Displays(out p2); rec["monitors"] = MonitorRecords();
        Save(a[1], rec); return 0;
    }

    static int CmdWindows(string[] a) {
        Save(a[2], new Dictionary<string, object> { { "pid", int.Parse(a[1]) }, { "monitors", MonitorRecords() }, { "windows", WindowsOf(int.Parse(a[1]), false) } }); return 0;
    }

    static int CmdArrange(string[] a) {
        int pid = int.Parse(a[2]); int park = int.Parse(a[3]); int cur = int.Parse(a[4]);
        var ms = Monitors(); var rec = new Dictionary<string, object>();
        rec["monitors"] = MonitorRecords();
        IntPtr best = IntPtr.Zero; long bestArea = -1;
        EnumWindows(delegate (IntPtr h, IntPtr l) {
            uint p; GetWindowThreadProcessId(h, out p);
            if ((int)p != pid || !IsWindowVisible(h) || GetWindow(h, 4) != IntPtr.Zero) return true;
            RECT r; GetWindowRect(h, out r); long area = (long)(r.Right - r.Left) * (r.Bottom - r.Top);
            if (area > bestArea) { bestArea = area; best = h; }
            return true;
        }, IntPtr.Zero);
        if (best == IntPtr.Zero || park >= ms.Count || cur >= ms.Count) { rec["error"] = "no window, or no such monitor"; Save(a[1], rec); return 3; }
        RECT b; GetWindowRect(best, out b); rec["hwnd"] = best.ToInt64().ToString("X"); rec["before"] = Rc(b);
        int w = a.Length > 5 ? int.Parse(a[5]) : b.Right - b.Left; int h2 = a.Length > 6 ? int.Parse(a[6]) : b.Bottom - b.Top;
        var wk = ms[park].work;
        // Not centred on the work area: left of the middle, so a centred dialog is told apart from a window left where it was.
        int x = wk.Left + (wk.Right - wk.Left) / 3 - w / 2; int y = wk.Top + (wk.Bottom - wk.Top) / 3 - h2 / 2;
        SetWindowPos(best, IntPtr.Zero, x, y, w, h2, 0x0004 | 0x0010 | 0x0040);   // NOZORDER | NOACTIVATE | SHOWWINDOW
        Thread.Sleep(800);
        RECT n; GetWindowRect(best, out n); rec["after"] = Rc(n);
        var cm = ms[cur].work; int cx = (cm.Left + cm.Right) / 2, cy = (cm.Top + cm.Bottom) / 2;
        SetCursorPos(cx, cy); Thread.Sleep(200);
        POINT cp; GetCursorPos(out cp); rec["cursor"] = new Dictionary<string, object> { { "x", cp.X }, { "y", cp.Y } };
        rec["park_monitor"] = park; rec["cursor_monitor"] = cur;
        rec["window_monitor_after"] = MonIndex(ms, MonitorFromWindow(best, 2));
        Save(a[1], rec); return 0;
    }

    // ------------------------------------------------------------------------------------------------------ IME
    static void Key(ushort vk, bool up, bool ext) {
        var i = new INPUT[1]; i[0].type = 1; i[0].ki.wVk = vk; i[0].ki.wScan = (ushort)MapVirtualKey(vk, 0);
        i[0].ki.dwFlags = (up ? 2u : 0u) | (ext ? 1u : 0u); i[0].ki.extra = IntPtr.Zero;
        SendInput(1, i, Marshal.SizeOf(typeof(INPUT)));
    }
    static void Tap(ushort vk, int ms) { Key(vk, false, false); Thread.Sleep(30); Key(vk, true, false); Thread.Sleep(ms); }
    static void Type(string letters) { foreach (char c in letters) Tap((ushort)char.ToUpperInvariant(c), 70); }

    static IntPtr FindDialog(int brokerPid, out string cls) {
        IntPtr found = IntPtr.Zero; string c = "";
        EnumWindows(delegate (IntPtr h, IntPtr l) {
            uint p; GetWindowThreadProcessId(h, out p);
            if ((int)p != brokerPid || !IsWindowVisible(h)) return true;
            string cn = Cls(h); if (cn == "CicMarshalWndClass" || cn == "OleMainThreadWndClass") return true;
            found = h; c = cn; return false;
        }, IntPtr.Zero);
        cls = c; return found;
    }
    static long Imc(IntPtr imeWnd, int cmd, int val) {
        if (imeWnd == IntPtr.Zero) return -1; IntPtr r;
        IntPtr ok = SendMessageTimeout(imeWnd, 0x283, new IntPtr(cmd), new IntPtr(val), 2, 1500, out r);
        return ok == IntPtr.Zero ? -2 : r.ToInt64();
    }
    static Dictionary<string, object> State(int brokerPid, string label, string shot) {
        var d = new Dictionary<string, object>(); d["step"] = label; d["t"] = DateTime.UtcNow.ToString("o");
        string cls; IntPtr dlg = FindDialog(brokerPid, out cls);
        d["dialog_found"] = dlg != IntPtr.Zero; d["dialog_class"] = cls; d["dialog_hwnd"] = dlg.ToInt64().ToString("X");
        IntPtr fg = GetForegroundWindow(); uint fp; uint ft = GetWindowThreadProcessId(fg, out fp);
        d["foreground_class"] = Cls(fg); d["foreground_pid"] = (int)fp; d["foreground_is_dialog"] = (fg == dlg && dlg != IntPtr.Zero);
        IntPtr lay = GetKeyboardLayout(ft); d["foreground_layout"] = lay.ToInt64().ToString("X");
        var sb = new StringBuilder(260); d["foreground_ime_file"] = ImmGetIMEFileName(lay, sb, 260) != 0 ? sb.ToString() : "";
        IntPtr iw = dlg != IntPtr.Zero ? ImmGetDefaultIMEWnd(dlg) : IntPtr.Zero;
        d["ime_default_window"] = iw.ToInt64().ToString("X");
        d["ime_open_status"] = Imc(iw, 5, 0); d["ime_conversion_mode"] = Imc(iw, 1, 0);
        // Windows of other processes that look like an IME composition or candidate window, and the broker's own.
        var ime = new List<object>();
        foreach (var w in WindowsOf(0, true)) {
            string cn = (string)w["class"]; int wp = (int)w["pid"];
            bool imeish = cn.IndexOf("IME", StringComparison.OrdinalIgnoreCase) >= 0 || cn.IndexOf("Candidate", StringComparison.OrdinalIgnoreCase) >= 0 || cn.IndexOf("Composition", StringComparison.OrdinalIgnoreCase) >= 0 || cn.IndexOf("TSF", StringComparison.OrdinalIgnoreCase) >= 0 || cn.IndexOf("Ctf", StringComparison.OrdinalIgnoreCase) >= 0;
            if (imeish && ((bool)w["visible"] || wp == brokerPid)) ime.Add(w);
        }
        d["ime_windows"] = ime; d["broker_windows"] = WindowsOf(brokerPid, false);
        if (!string.IsNullOrEmpty(shot)) {
            try {
                var b = System.Windows.Forms.Screen.PrimaryScreen.Bounds;
                using (var bmp = new Bitmap(b.Width, b.Height)) { using (var g = Graphics.FromImage(bmp)) g.CopyFromScreen(b.Left, b.Top, 0, 0, b.Size); bmp.Save(shot, ImageFormat.Png); }
                d["shot"] = Path.GetFileName(shot);
            } catch (Exception e) { d["shot_error"] = e.Message; }
        }
        return d;
    }

    static int CmdIme(string[] a) {
        int bp = int.Parse(a[1]); string outp = a[2]; string pre = a[3]; string sc = a[4];
        var steps = new List<object>(); var rec = new Dictionary<string, object>();
        rec["scenario"] = sc; rec["broker_pid"] = bp; rec["steps"] = steps;
        Action<string> snap = delegate (string n) { steps.Add(State(bp, n, pre + "-" + sc + "-" + n + ".png")); };
        string cls; IntPtr dlg = FindDialog(bp, out cls);
        rec["found_at_start"] = dlg != IntPtr.Zero;
        if (dlg == IntPtr.Zero) { Save(outp, rec); return 3; }
        SetForegroundWindow(dlg); Thread.Sleep(500);
        snap("start");
        // IME on: ask the dialog's default IME window, then the Kanji key if it is still off (the Japanese on/off key).
        IntPtr iw = ImmGetDefaultIMEWnd(dlg);
        rec["imc_open_result"] = Imc(iw, 6, 1); Thread.Sleep(300);
        rec["imc_mode_result"] = Imc(iw, 2, 0x09); Thread.Sleep(300);
        if (Imc(iw, 5, 0) != 1) { Tap(0x19, 300); }
        snap("ime-on");
        switch (sc) {
            case "compose-candidates":
                Type("nihon"); Thread.Sleep(400); snap("composing");
                Tap(0x20, 500); snap("candidates");       // Space: candidate window
                Tap(0x20, 500); snap("candidates-next");
                Tap(0x0D, 500); snap("after-enter-commit");
                break;
            case "compose-escape":
                Type("nihon"); Thread.Sleep(400); snap("composing");
                Tap(0x1B, 600); snap("after-escape-1");   // Escape while composing: cancels the composition
                break;
            case "compose-altf4":
                Type("nihon"); Thread.Sleep(400); snap("composing");
                Key(0x12, false, false); Thread.Sleep(30); Tap(0x73, 30); Key(0x12, true, false); Thread.Sleep(900); snap("after-alt-f4");
                break;
            case "ime-keys": {
                ushort[] keys = new ushort[] { 0x1C, 0x1D, 0x15, 0x19, 0x1E, 0x1F, 0xE5, 0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5 };
                string[] names = new string[] { "convert", "nonconvert", "kana", "kanji", "accept", "modechange", "processkey", "eisuu", "katakana", "hiragana", "hankaku", "zenkaku", "roman" };
                for (int i = 0; i < keys.Length; i++) { Tap(keys[i], 350); snap("key-" + names[i]); }
                break; }
            case "compose-tab-space":
                Type("nihon"); Thread.Sleep(400); snap("composing");
                Tap(0x09, 300); Tap(0x09, 300); snap("after-tab-tab"); Tap(0x20, 500); snap("after-space");
                break;
            default: rec["error"] = "unknown scenario"; break;
        }
        Save(outp, rec); return 0;
    }

    static int Main(string[] a) {
        try { SetProcessDpiAwarenessContext(PMV2); } catch { }
        try {
            switch (a[0]) {
                case "monitors": return CmdMonitors(a);
                case "displays": return CmdDisplays(a);
                case "setscale": return CmdSetScale(a);
                case "windows": return CmdWindows(a);
                case "arrange": return CmdArrange(a);
                case "ime": return CmdIme(a);
            }
        } catch (Exception e) { Console.Error.WriteLine(e.ToString()); return 9; }
        return 2;
    }
}
