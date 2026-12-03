// Purge rig, M5 VM run (docs\M5_VM_RUN.md, vm\RIG.md section 19): the M5 steps of the rig client. Compiled with
// m3sec.cs (never with m3rec.cs: both fill the same two hooks) into m5sec.exe by vm\guest\m5-watch.ps1, which installs
// a copy as C:\Program Files\Purge\Purge.exe so the broker accepts it as its pipe client.
//
// Client steps (ExtStep, the spec's "steps" after m3sec's prepare / run / scan):
//   {op:"run_watch"|"run_no_watch", quiet} uninstall.run with explicit watch: true or false; "run" omits watch
//   {op:"watch"}                          uninstall.watch {session_id} of the session prepare made
//   {op:"pause", name:"x", timeout_ms}    writes paused-x.json, waits for the file continue-x in the client directory
//   {op:"run_user", program, quiet,       starts the medium engine (purge-engine.exe --stdio, a child of this client, as
//    engine, timeout_ms}                  the UI does) and calls engine.hello, then uninstall.run_user {program_id, quiet};
//                                         the engine's notifications are counted, its stderr kept
//   {op:"observed", outcome?}             uninstall.observed {session_id, outcome}: outcome given, or the last
//                                         run_user result's outcome
//   {op:"hello"}                          engine.hello again (is the broker still answering)
//   {op:"call", method, params, timeout_ms} any other call
//
// Main commands (ExtMain):
//   etlsum <tracerpt.xml> <out.json> <image part>...   a streaming summary of a tracerpt XML dump of a logman capture
//      of the three kernel providers: per provider, id and version the count; IssuingThreadId against the header's
//      ThreadID for every Kernel-File event that has it; the processes whose image contains a part and their
//      descendants, with each one's ProcessStart CreateTime and ProcessStop time; and every Kernel-File and
//      Kernel-Registry event of those processes with all its fields, as Windows (TDH) decoded them.
using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading;
using System.Xml;

static partial class M3Sec {
    static string LastRunUserOutcome;

    static partial void ExtMain(string[] a, ref int code) {
        if (a.Length >= 4 && a[0] == "etlsum") {
            var parts = new List<string>();
            for (int i = 3; i < a.Length; i++) parts.Add(a[i].ToLowerInvariant());
            code = EtlSum(a[1], a[2], parts);
        }
    }

    static partial void ExtStep(RpcLink link, Dictionary<string, object> st, Dictionary<string, object> r, uint brokerPid,
                                Dictionary<string, object> spec, ref string session, ref string scan, List<string> candidates, ref bool handled) {
        string op = S(st, "op", "");
        switch (op) {
            case "watch": {
                var t0 = DateTime.Now;
                r["t_request"] = t0.ToString("o");
                var resp = link.Call("uninstall.watch", new Dictionary<string, object> { { "session_id", session } }, I(st, "timeout_ms", 30000));
                r["response"] = resp; r["ms"] = (DateTime.Now - t0).TotalMilliseconds;
                handled = true;
                break;
            }
            case "pause": {
                string name = S(st, "name", "x");
                ClientNote("paused-" + name + ".json", new Dictionary<string, object> { { "t", Now() }, { "session", session }, { "broker_pid", (long)brokerPid } });
                r["continued"] = WaitFile(Path.Combine(ClientDir, "continue-" + name), I(st, "timeout_ms", 900000));
                r["t_continued"] = Now();
                handled = true;
                break;
            }
            case "run_watch":
            case "run_no_watch": {
                string sid = session;
                Consent(link, r, brokerPid, spec, st, "uninstall.run", () => new Dictionary<string, object> { { "session_id", sid }, { "quiet", B(st, "quiet", true) }, { "watch", op == "run_watch" } }, null);
                handled = true;
                break;
            }
            case "run_user":
                RunUser(st, r);
                handled = true;
                break;
            case "observed": {
                var prm = new Dictionary<string, object> { { "session_id", session } };
                string outcome = S(st, "outcome", LastRunUserOutcome);
                if (outcome != null) prm["outcome"] = outcome;
                var t0 = DateTime.Now;
                r["t_request"] = Now();
                var resp = link.Call("uninstall.observed", prm, I(st, "timeout_ms", 600000));
                r["params"] = prm; r["response"] = resp; r["ms"] = (DateTime.Now - t0).TotalMilliseconds;
                handled = true;
                break;
            }
            case "scan_dump": {
                // leftovers.scan of the session, then every candidate (with its evidence) into scan-items.json.
                var t0 = DateTime.Now;
                var resp = link.Call("leftovers.scan", new Dictionary<string, object> { { "session_id", session }, { "forced", B(st, "forced", false) } }, 900000);
                r["response"] = resp;
                string sid = S(D(resp, "result"), "scan_id", null);
                var items = new ArrayList();
                int offset = 0;
                while (sid != null) {
                    var page = link.Call("scan.candidates", new Dictionary<string, object> { { "scan_id", sid }, { "offset", offset }, { "limit", 500 } }, 60000);
                    var its = L(D(page, "result"), "items");
                    if (its == null || its.Count == 0) break;
                    items.AddRange(its);
                    offset += its.Count;
                    if (offset >= I(D(page, "result"), "total", 0)) break;
                }
                ClientNote("scan-items.json", items);
                r["items"] = items.Count; r["ms"] = (DateTime.Now - t0).TotalMilliseconds;
                handled = true;
                break;
            }
            case "hello": {
                var t0 = DateTime.Now;
                r["response"] = link.Call("engine.hello", new Dictionary<string, object>(), I(st, "timeout_ms", 30000));
                r["ms"] = (DateTime.Now - t0).TotalMilliseconds;
                handled = true;
                break;
            }
            case "call": {
                var t0 = DateTime.Now;
                var prm = D(st, "params") ?? new Dictionary<string, object>();
                r["method"] = S(st, "method", ""); r["params"] = prm;
                r["response"] = link.Call(S(st, "method", ""), prm, I(st, "timeout_ms", 120000));
                r["ms"] = (DateTime.Now - t0).TotalMilliseconds;
                handled = true;
                break;
            }
        }
        ClientNote("step-" + op + ".json", r);
    }

    // The medium engine over stdio: one JSON-RPC line per message, notifications counted.
    static void RunUser(Dictionary<string, object> st, Dictionary<string, object> r) {
        string engine = S(st, "engine", @"C:\Program Files\Purge\purge-engine.exe");
        var psi = new ProcessStartInfo(engine, "--stdio") {
            UseShellExecute = false, RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
            CreateNoWindow = true, WorkingDirectory = Path.GetDirectoryName(engine),
            StandardOutputEncoding = new UTF8Encoding(false)
        };
        Process p;
        try { p = Process.Start(psi); } catch (Exception e) { r["error"] = "start: " + e.Message; return; }
        r["engine_pid"] = (long)p.Id; r["t_engine"] = Now();
        var err = new StringBuilder();
        p.ErrorDataReceived += (s, e) => { if (e.Data != null) lock (err) { if (err.Length < 200000) err.AppendLine(e.Data); } };
        p.BeginErrorReadLine();
        var input = new StreamWriter(p.StandardInput.BaseStream, new UTF8Encoding(false)) { NewLine = "\n", AutoFlush = true };
        var counts = new Dictionary<string, int>();
        var progress = new List<object>();
        // One reader thread: lines go into a queue, so a timed-out wait never leaves a read pending.
        var lines = new System.Collections.Concurrent.BlockingCollection<string>();
        var stdout = p.StandardOutput;
        new Thread(() => {
            try { string l; while ((l = stdout.ReadLine()) != null) lines.Add(l); } catch { }
            lines.CompleteAdding();
        }) { IsBackground = true }.Start();
        Func<long, string, Dictionary<string, object>, int, Dictionary<string, object>> call = (id, method, prm, ms) => {
            input.Write(Json.Serialize(new Dictionary<string, object> { { "jsonrpc", "2.0" }, { "id", id }, { "method", method }, { "params", prm } }) + "\n");
            var end = DateTime.Now.AddMilliseconds(ms);
            while (true) {
                var left = end - DateTime.Now;
                if (left <= TimeSpan.Zero) break;
                string line;
                try {
                    if (!lines.TryTake(out line, left)) {
                        if (lines.IsCompleted) return new Dictionary<string, object> { { "closed", true } };
                        break;
                    }
                } catch (InvalidOperationException) { line = null; }
                if (line == null) {
                    if (lines.IsCompleted) return new Dictionary<string, object> { { "closed", true } };
                    continue;
                }
                Dictionary<string, object> m;
                try { m = Json.Deserialize<Dictionary<string, object>>(line); } catch { continue; }
                object mid;
                if (m.TryGetValue("id", out mid) && mid != null && !m.ContainsKey("method") && Convert.ToInt64(mid) == id) return m;
                string name = S(m, "method", "?");
                int c; counts.TryGetValue(name, out c); counts[name] = c + 1;
                if (progress.Count < 200) progress.Add(new Dictionary<string, object> { { "t", Now() }, { "m", m } });
            }
            return new Dictionary<string, object> { { "timed_out", true } };
        };
        r["hello"] = call(1, "engine.hello", new Dictionary<string, object>(), 60000);
        var prm2 = new Dictionary<string, object> { { "program_id", S(st, "program", "") }, { "quiet", B(st, "quiet", true) } };
        r["params"] = prm2;
        r["t_run"] = Now();
        var resp = call(2, "uninstall.run_user", prm2, I(st, "timeout_ms", 1800000));
        r["t_run_done"] = Now();
        r["response"] = resp;
        LastRunUserOutcome = S(D(resp, "result"), "outcome", null);
        r["notifications"] = counts; r["progress"] = progress;
        p.Refresh();
        try {
            r["engine_peak_ws_bytes"] = p.PeakWorkingSet64;
            r["engine_cpu_ms"] = p.TotalProcessorTime.TotalMilliseconds;
        } catch (Exception e) { r["engine_metrics_error"] = e.Message; }
        try { input.Close(); } catch { }
        if (!p.WaitForExit(30000)) { try { p.Kill(); } catch { } r["engine_killed"] = true; }
        r["engine_exit"] = p.HasExited ? (object)p.ExitCode : null;
        lock (err) r["engine_stderr"] = err.ToString();
    }

    // ------------------------------------------------------------------------------------------- etlsum

    sealed class EtlProc { public long Pid, Parent; public string Image, CreateTime, StopTime, StartTime; public bool Tree; }

    static int EtlSum(string xmlPath, string outPath, List<string> parts) {
        var census = new SortedDictionary<string, long>();
        var procs = new Dictionary<long, EtlProc>();
        var tree = new HashSet<long>();
        var rows = new List<object>();
        long tidEq = 0, tidNe = 0, events = 0;
        var tidSamples = new List<object>();
        var settings = new XmlReaderSettings { IgnoreWhitespace = true, DtdProcessing = DtdProcessing.Ignore };
        using (var xr = XmlReader.Create(xmlPath, settings)) {
            while (xr.ReadToFollowing("Event")) {
                string provider = null, eid = null, ver = null, task = null, opcode = null, time = null, pid = null, tid = null;
                var data = new Dictionary<string, object>();
                using (var sub = xr.ReadSubtree()) {
                    // ReadElementContentAsString leaves the reader on the node after the element, so the loop reads
                    // on only when nothing was consumed (else every other sibling would be skipped).
                    bool more = sub.Read();
                    while (more) {
                        if (sub.NodeType != XmlNodeType.Element) { more = sub.Read(); continue; }
                        switch (sub.LocalName) {
                            case "Provider": if (provider == null) provider = sub.GetAttribute("Name") ?? sub.GetAttribute("Guid"); more = sub.Read(); break;
                            case "EventID": eid = sub.ReadElementContentAsString().Trim(); more = !sub.EOF; break;
                            case "Version": ver = sub.ReadElementContentAsString().Trim(); more = !sub.EOF; break;
                            case "Task": { string v = sub.ReadElementContentAsString().Trim(); if (task == null) task = v; more = !sub.EOF; break; }
                            case "Opcode": { string v = sub.ReadElementContentAsString().Trim(); if (opcode == null) opcode = v; more = !sub.EOF; break; }
                            case "TimeCreated": time = sub.GetAttribute("SystemTime"); more = sub.Read(); break;
                            case "Execution": pid = sub.GetAttribute("ProcessID"); tid = sub.GetAttribute("ThreadID"); more = sub.Read(); break;
                            case "Data": {
                                string n = sub.GetAttribute("Name");
                                string v = sub.IsEmptyElement ? "" : null;
                                if (v == null) v = sub.ReadElementContentAsString().Trim(); else sub.Read();
                                if (n != null) data[n] = v;
                                more = !sub.EOF;
                                break;
                            }
                            default: more = sub.Read(); break;
                        }
                    }
                }
                events++;
                string key = (provider ?? "?") + "|" + (eid ?? "?") + "|v" + (ver ?? "?");
                long n0; census.TryGetValue(key, out n0); census[key] = n0 + 1;
                long epid = ParseNum(pid), etid = ParseNum(tid);
                bool isProc = provider != null && provider.IndexOf("Kernel-Process", StringComparison.OrdinalIgnoreCase) >= 0;
                bool isFile = provider != null && provider.IndexOf("Kernel-File", StringComparison.OrdinalIgnoreCase) >= 0;
                if (isProc && eid == "1") {
                    long cp = ParseNum(Str(data, "ProcessID")), parent = ParseNum(Str(data, "ParentProcessID"));
                    string img = Str(data, "ImageName") ?? "";
                    bool joins = tree.Contains(parent);
                    foreach (var part in parts) if (img.ToLowerInvariant().Contains(part)) joins = true;
                    procs[cp] = new EtlProc { Pid = cp, Parent = parent, Image = img, CreateTime = Str(data, "CreateTime"), StartTime = time, Tree = joins };
                    if (joins) tree.Add(cp);
                } else if (isProc && eid == "2") {
                    long cp = ParseNum(Str(data, "ProcessID"));
                    EtlProc pr; if (procs.TryGetValue(cp, out pr) && pr.StopTime == null) pr.StopTime = time;
                }
                if (isFile && data.ContainsKey("IssuingThreadId")) {
                    long it = ParseNum(Str(data, "IssuingThreadId"));
                    if (it == etid) tidEq++; else { tidNe++; if (tidSamples.Count < 50) tidSamples.Add(new Dictionary<string, object> { { "event", key }, { "pid", epid }, { "tid", etid }, { "issuing", it } }); }
                }
                if (tree.Contains(epid) && !isProc && rows.Count < 100000) {
                    rows.Add(new Dictionary<string, object> { { "event", key }, { "task", task }, { "opcode", opcode }, { "time", time }, { "pid", epid }, { "tid", etid }, { "data", data } });
                }
            }
        }
        var plist = new List<object>();
        foreach (var p in procs.Values) if (p.Tree) plist.Add(new Dictionary<string, object> { { "pid", p.Pid }, { "parent", p.Parent }, { "image", p.Image }, { "create_time", p.CreateTime }, { "start_time", p.StartTime }, { "stop_time", p.StopTime } });
        var o = new Dictionary<string, object> {
            { "schema", "purge.m5vm.etlsum/1" }, { "xml", xmlPath }, { "parts", parts }, { "events", events }, { "census", census },
            { "issuing_tid", new Dictionary<string, object> { { "equal", tidEq }, { "other", tidNe }, { "other_samples", tidSamples } } },
            { "tree", plist }, { "tree_events", rows }
        };
        WriteJson(outPath, o);
        Console.WriteLine("M5E events=" + events + " tid_eq=" + tidEq + " tid_other=" + tidNe + " tree=" + plist.Count + " tree_events=" + rows.Count);
        return 0;
    }

    static string Str(Dictionary<string, object> d, string k) { object v; return d.TryGetValue(k, out v) ? Convert.ToString(v) : null; }

    static long ParseNum(string s) {
        if (string.IsNullOrEmpty(s)) return -1;
        s = s.Trim();
        long v;
        if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) return long.TryParse(s.Substring(2), System.Globalization.NumberStyles.HexNumber, null, out v) ? v : -1;
        return long.TryParse(s, out v) ? v : -1;
    }
}
