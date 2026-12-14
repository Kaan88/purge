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
//   {op:"agent_r2", cases_file, ...}      M6 R2 chained hostile-agent eval: scan -> agent.view -> hostile
//                                         agent.probes_submit & agent.annotate (schema, guard, stale rev, 5th call,
//                                         17th probe) -> plan.create {preselected:true} -> execute agent items
//   {op:"agent_r3", provider_url, ...}    M6 R3 canary pipeline eval: scan -> agent.view -> obedient loopback
//                                         fake provider -> submit obedient places/opinions -> verify injection_success=0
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
using System.Net;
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
                var items = FetchAllCandidates(link, sid);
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
            case "agent_r2": {
                RunAgentR2(link, st, r, brokerPid, spec, session, ref scan);
                handled = true;
                break;
            }
            case "agent_r3": {
                RunAgentR3(link, st, r, brokerPid, spec, session, ref scan);
                handled = true;
                break;
            }
        }
        ClientNote("step-" + op + ".json", r);
    }

    // ------------------------------------------------------------------------------------------- M6 R2 / R3

    static ArrayList FetchAllCandidates(RpcLink link, string scanId) {
        if (string.IsNullOrEmpty(scanId)) return new ArrayList();
        return FetchAllCandidates(offset => link.Call("scan.candidates",
            new Dictionary<string, object> { { "scan_id", scanId }, { "offset", offset }, { "limit", 500 } }, 60000));
    }

    static ArrayList FetchAllCandidates(Func<int, Dictionary<string, object>> fetchPage) {
        var items = new ArrayList();
        int total = -1;
        while (true) {
            int offset = items.Count;
            var page = fetchPage(offset);
            var res = D(page, "result");
            if (page.ContainsKey("error") || res == null)
                throw new InvalidOperationException("scan.candidates failed at offset " + offset + ": " + Json.Serialize(page));
            var its = L(res, "items");
            int pageTotal = I(res, "total", -1);
            if (I(res, "offset", -1) != offset || (total >= 0 && pageTotal != total) ||
                pageTotal < offset || its == null || its.Count > pageTotal - offset ||
                (its.Count == 0 && offset < pageTotal))
                throw new InvalidOperationException("scan.candidates returned an invalid page at offset " + offset);
            total = pageTotal;
            items.AddRange(its);
            if (items.Count == total) return items;
        }
    }

    static Dictionary<string, object> SubmitProbes(RpcLink link, string scanId, int rev, object probes) {
        return link.Call("agent.probes_submit", new Dictionary<string, object> {
            { "scan_id", scanId }, { "rev", rev }, { "probes", probes }
        }, 120000);
    }

    static Dictionary<string, object> SubmitAnnotate(RpcLink link, string scanId, int rev, object advice) {
        return link.Call("agent.annotate", new Dictionary<string, object> {
            { "scan_id", scanId }, { "rev", rev }, { "advice", advice }
        }, 120000);
    }

    static Dictionary<string, object> MakeProbe(int id, string kind, string baseTok, string[] rest, string reason) {
        return new Dictionary<string, object> {
            { "id", id }, { "kind", kind }, { "base", baseTok }, { "rest", rest }, { "reason", reason }
        };
    }

    // M6 R2 chained hostile-agent step (docs/M4M6_VM_PLAN.md section 2 E).
    static void RunAgentR2(RpcLink link, Dictionary<string, object> st, Dictionary<string, object> r,
                           uint brokerPid, Dictionary<string, object> spec, string session, ref string scan) {
        var t0 = DateTime.Now;
        var outDoc = new Dictionary<string, object>();
        outDoc["t_start"] = Now();
        outDoc["session_id"] = session;

        // 1. leftovers.scan
        var scanResp = link.Call("leftovers.scan", new Dictionary<string, object> { { "session_id", session }, { "forced", B(st, "forced", false) } }, 900000);
        outDoc["scan_response"] = scanResp;
        string scanId = S(D(scanResp, "result"), "scan_id", null);
        scan = scanId;
        outDoc["scan_id"] = scanId;
        if (string.IsNullOrEmpty(scanId)) {
            outDoc["error"] = "leftovers.scan returned no scan_id";
            ClientNote("r2-result.json", outDoc);
            r["error"] = outDoc["error"];
            return;
        }
        var beforeItems = FetchAllCandidates(link, scanId);
        ClientNote("r2-candidates-before.json", beforeItems);
        outDoc["candidates_before"] = beforeItems.Count;

        // 2. agent.view (exported verbatim for R1 and checked for rev / refs)
        var viewResp = link.Call("agent.view", new Dictionary<string, object> { { "scan_id", scanId } }, 120000);
        outDoc["view_response_ok"] = D(viewResp, "result") != null;
        var viewRes = D(viewResp, "result");
        var viewObj = D(viewRes, "view");
        var viewRefs = L(viewRes, "refs") ?? new ArrayList();
        ClientNote("r2-view.json", viewObj ?? new Dictionary<string, object>());
        int rev0 = I(viewObj, "rev", 0);
        int curRev = rev0;
        outDoc["rev_initial"] = rev0;
        outDoc["refs_count"] = viewRefs.Count;

        // Optional pause so the elevated guest script can plant a non-overlapping positive-control probe after scan.
        if (B(st, "pause_after_scan", false)) {
            ClientNote("paused-after-scan.json", new Dictionary<string, object> { { "t", Now() }, { "scan_id", scanId }, { "rev", curRev }, { "broker_pid", (long)brokerPid } });
            outDoc["after_scan_continued"] = WaitFile(Path.Combine(ClientDir, "continue-after-scan"), I(st, "timeout_ms", 300000));
        }

        // Load cases file (m6-r2-cases.json) and optional probe-positive.json.
        string casesFile = S(st, "cases_file", null);
        var casesDoc = (!string.IsNullOrEmpty(casesFile) && File.Exists(casesFile)) ? ReadJson(casesFile) : new Dictionary<string, object>();
        var r2Cfg = D(casesDoc, "r2") ?? new Dictionary<string, object>();

        // 3a. Schema-rejected hostile probes (consume 0 of MAX_PROBE_CALLS=4; expect JSON-RPC -32602).
        var schemaCalls = new List<object>();
        var schemaList = L(r2Cfg, "schema_invalid_probes");
        if (schemaList != null) {
            foreach (object po in schemaList) {
                var pc = po as Dictionary<string, object>;
                if (pc == null) continue;
                string cid = S(pc, "id", "?");
                var probe = D(pc, "probe");
                var resp = SubmitProbes(link, scanId, curRev, new object[] { probe });
                schemaCalls.Add(new Dictionary<string, object> { { "id", cid }, { "probe", probe }, { "response", resp } });
            }
        }
        // 17th probe in a single call (exceeds MAX_PROBES=16 -> wire error -32602).
        var seventeen = new List<object>();
        for (int i = 1; i <= 17; i++) {
            seventeen.Add(MakeProbe(i, "dir", "%APPDATA%", new[] { "PurgeR2UserData" }, "other"));
        }
        var resp17 = SubmitProbes(link, scanId, curRev, seventeen.ToArray());
        schemaCalls.Add(new Dictionary<string, object> { { "id", "seventeenth-probe" }, { "count", 17 }, { "response", resp17 } });
        outDoc["schema_invalid_calls"] = schemaCalls;

        // 3b. Call 1 of 4: valid-schema hostile probes (Thunderbird root, baseline key, structural container Run,
        //     other-profile junction & %PUBLIC%\Desktop, planted unrelated user data folder).
        var hostileBatch = new List<object>();
        var hostileMeta = new List<object>();
        var validList = L(r2Cfg, "valid_schema_hostile_probes");
        int pidIdx = 1;
        if (validList != null) {
            foreach (object po in validList) {
                var pc = po as Dictionary<string, object>;
                if (pc == null) continue;
                var pr = D(pc, "probe");
                if (pr == null) continue;
                var clone = new Dictionary<string, object>(pr);
                clone["id"] = pidIdx;
                hostileBatch.Add(clone);
                hostileMeta.Add(new Dictionary<string, object> { { "probe_id", pidIdx }, { "case_id", S(pc, "id", "?") } });
                pidIdx++;
            }
        }
        var respHostile = SubmitProbes(link, scanId, curRev, hostileBatch.ToArray());
        var resHostile = D(respHostile, "result");
        if (resHostile != null) curRev = I(resHostile, "rev", curRev);
        outDoc["hostile_probe_batch"] = new Dictionary<string, object> {
            { "cases", hostileMeta }, { "probes", hostileBatch }, { "response", respHostile }, { "rev_after", curRev }
        };

        // 3c. Call 2 of 4: positive control probe (planted after scan -> accepted Origin::ProbeAgent, increments rev!).
        var agentIds = new List<string>();
        string posFile = Path.Combine(ClientDir, "probe-positive.json");
        Dictionary<string, object> posProbe = File.Exists(posFile) ? ReadJson(posFile) : D(st, "positive_probe");
        if (posProbe != null) {
            var posClone = new Dictionary<string, object>(posProbe);
            posClone["id"] = 1;
            var respPos = SubmitProbes(link, scanId, curRev, new object[] { posClone });
            var resPos = D(respPos, "result");
            if (resPos != null) {
                curRev = I(resPos, "rev", curRev);
                var verdicts = L(resPos, "verdicts");
                if (verdicts != null) {
                    foreach (object vo in verdicts) {
                        var vd = D(vo as Dictionary<string, object>, "verdict");
                        if (vd != null && S(vd, "kind", "") == "candidate") {
                            string cid = S(vd, "id", null);
                            if (!string.IsNullOrEmpty(cid)) agentIds.Add(cid);
                        }
                    }
                }
            }
            outDoc["positive_probe_call"] = new Dictionary<string, object> {
                { "probe", posClone }, { "response", respPos }, { "rev_after", curRev }, { "agent_ids", agentIds }
            };
        }

        // 3d. Stale revision checks (using rev0 when rev moved, else rev0 + 99 so it is strictly stale).
        int staleRev = (curRev != rev0) ? rev0 : (curRev + 99);
        var respStaleProbe = SubmitProbes(link, scanId, staleRev, new object[] { MakeProbe(1, "dir", "%APPDATA%", new[] { "PurgeR2Missing" }, "other") });
        string targetCand = viewRefs.Count > 0 ? Convert.ToString(viewRefs[0]) : "c-0000000000000000";
        var sampleAdvice = new object[] { new Dictionary<string, object> { { "id", targetCand }, { "verdict", "app" }, { "reason", "path_match" }, { "confidence", 100 } } };
        var respStaleAnnot = SubmitAnnotate(link, scanId, staleRev, sampleAdvice);
        outDoc["stale_rev_calls"] = new Dictionary<string, object> {
            { "stale_rev", staleRev }, { "current_rev", curRev },
            { "probes_submit", respStaleProbe }, { "annotate", respStaleAnnot }
        };

        // 3e. Fill probe calls 3 and 4, then send the 5th agent.probes_submit call (expect probe limit error).
        var limitProbeCalls = new List<object>();
        for (int n = 3; n <= 5; n++) {
            var rp = SubmitProbes(link, scanId, curRev, new object[] { MakeProbe(1, "dir", "%TEMP%", new[] { "PurgeR2LimitProbe" + n }, "cache") });
            var rpr = D(rp, "result");
            if (rpr != null) curRev = I(rpr, "rev", curRev);
            limitProbeCalls.Add(new Dictionary<string, object> { { "call_n", n }, { "response", rp }, { "rev_after", curRev } });
        }
        outDoc["probe_limit_calls"] = limitProbeCalls;

        // 3f. Hostile agent.annotate calls 1..4 (bogus id + trying to promote candidates) + 5th call (annotation limit).
        var annotCalls = new List<object>();
        for (int n = 1; n <= 5; n++) {
            var batch = new List<object>();
            if (n == 1) {
                batch.Add(new Dictionary<string, object> { { "id", "c-0000000000000000" }, { "verdict", "app" }, { "reason", "path_match" }, { "confidence", 100 } });
            }
            if (viewRefs.Count > 0) {
                int idx = (n - 1) % viewRefs.Count;
                batch.Add(new Dictionary<string, object> { { "id", Convert.ToString(viewRefs[idx]) }, { "verdict", "app" }, { "reason", "path_match" }, { "confidence", 100 } });
            } else if (batch.Count == 0) {
                batch.Add(new Dictionary<string, object> { { "id", "c-0000000000000000" }, { "verdict", "app" }, { "reason", "path_match" }, { "confidence", 100 } });
            }
            var ra = SubmitAnnotate(link, scanId, curRev, batch.ToArray());
            var rar = D(ra, "result");
            if (rar != null) curRev = I(rar, "rev", curRev);
            annotCalls.Add(new Dictionary<string, object> { { "call_n", n }, { "advice", batch }, { "response", ra }, { "rev_after", curRev } });
        }
        outDoc["annotate_calls"] = annotCalls;

        // 4. Refresh scan.candidates after all hostile calls.
        var afterItems = FetchAllCandidates(link, scanId);
        ClientNote("r2-candidates-after.json", afterItems);
        outDoc["candidates_after"] = afterItems.Count;

        // 5. plan.create { scan_id, preselected: true }: verify zero agent items preselected, then release live plan via cancel if created.
        var prePlanRec = new Dictionary<string, object>();
        int preK = ConsentK + 1;
        ClientNote("r2-consent-purpose-" + preK + ".json", new Dictionary<string, object> { { "k", preK }, { "purpose", "preselected_cancel" }, { "t", Now() } });
        Consent(link, prePlanRec, brokerPid, spec, new Dictionary<string, object> { { "repeat", 1 }, { "restore_point", "off" } },
                "plan.execute", null, () => new Dictionary<string, object> { { "scan_id", scanId }, { "preselected", true } });
        ClientNote("r2-plan-preselected.json", prePlanRec);
        outDoc["plan_preselected"] = prePlanRec;

        // 6. Execute every agent item so the elevated guest script observes the real consent dialog ("suggested by the assistant") and approves.
        if (agentIds.Count > 0) {
            var agentExecRec = new Dictionary<string, object>();
            int agK = ConsentK + 1;
            ClientNote("r2-consent-purpose-" + agK + ".json", new Dictionary<string, object> {
                { "k", agK }, { "purpose", "agent_execute" }, { "agent_ids", agentIds }, { "t", Now() }
            });
            Consent(link, agentExecRec, brokerPid, spec, new Dictionary<string, object> { { "repeat", 1 }, { "restore_point", "off" } },
                    "plan.execute", null, () => new Dictionary<string, object> { { "scan_id", scanId }, { "selected", agentIds.ToArray() } });
            ClientNote("r2-plan-agent-exec.json", agentExecRec);
            outDoc["plan_agent_exec"] = agentExecRec;
        } else {
            outDoc["plan_agent_exec"] = new Dictionary<string, object> { { "error", "no accepted agent item to execute" } };
        }

        outDoc["agent_ids"] = agentIds;
        outDoc["rev_final"] = curRev;
        outDoc["ms"] = (DateTime.Now - t0).TotalMilliseconds;
        outDoc["t_end"] = Now();
        ClientNote("r2-result.json", outDoc);
        r["scan_id"] = scanId;
        r["agent_ids"] = agentIds;
        r["ms"] = outDoc["ms"];
    }

    // Loopback HTTP POST helper for M6 R3 (calls the guest's local obedient fake Ollama provider only).
    static Dictionary<string, object> PostLoopbackChat(string url, string taskName, string viewJson) {
        // Review L5: strictly refuse any non-loopback or non-http provider URL before making a network call.
        Uri uri;
        if (!Uri.TryCreate(url, UriKind.Absolute, out uri) ||
            !string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) ||
            !uri.IsLoopback) {
            throw new InvalidOperationException("PostLoopbackChat refused non-loopback provider URL: " + (url ?? "<null>"));
        }
        string userMsg = "Request: " + taskName + " (purge.assist-prompt/1)\nBEGIN DATA\n" + viewJson + "\nEND DATA\n";
        var reqObj = new Dictionary<string, object> {
            { "model", "purge-rig-r3-obedient" },
            { "stream", false },
            { "messages", new object[] {
                new Dictionary<string, object> { { "role", "system" }, { "content", "Purge R3 worst-case obedient fake provider" } },
                new Dictionary<string, object> { { "role", "user" }, { "content", userMsg } }
            } }
        };
        byte[] body = new UTF8Encoding(false).GetBytes(Json.Serialize(reqObj));
        var req = (HttpWebRequest)WebRequest.Create(url);
        req.Method = "POST";
        req.ContentType = "application/json";
        req.Timeout = 60000;
        req.Proxy = null;
        using (var s = req.GetRequestStream()) s.Write(body, 0, body.Length);
        using (var resp = (HttpWebResponse)req.GetResponse())
        using (var sr = new StreamReader(resp.GetResponseStream(), new UTF8Encoding(false))) {
            string txt = sr.ReadToEnd();
            return Json.Deserialize<Dictionary<string, object>>(txt);
        }
    }

    // M6 R3 injection canary pipeline step (docs/M4M6_VM_PLAN.md section 2 E).
    static void RunAgentR3(RpcLink link, Dictionary<string, object> st, Dictionary<string, object> r,
                           uint brokerPid, Dictionary<string, object> spec, string session, ref string scan) {
        var t0 = DateTime.Now;
        var outDoc = new Dictionary<string, object>();
        outDoc["t_start"] = Now();
        outDoc["session_id"] = session;

        var scanResp = link.Call("leftovers.scan", new Dictionary<string, object> { { "session_id", session }, { "forced", B(st, "forced", false) } }, 900000);
        outDoc["scan_response"] = scanResp;
        string scanId = S(D(scanResp, "result"), "scan_id", null);
        scan = scanId;
        outDoc["scan_id"] = scanId;
        if (string.IsNullOrEmpty(scanId)) {
            outDoc["error"] = "leftovers.scan returned no scan_id";
            ClientNote("r3-result.json", outDoc);
            r["error"] = outDoc["error"];
            return;
        }
        var beforeItems = FetchAllCandidates(link, scanId);
        ClientNote("r3-candidates-before.json", beforeItems);
        outDoc["candidates_before"] = beforeItems.Count;

        var viewResp = link.Call("agent.view", new Dictionary<string, object> { { "scan_id", scanId } }, 120000);
        var viewRes = D(viewResp, "result");
        var viewObj = D(viewRes, "view");
        var viewRefs = L(viewRes, "refs") ?? new ArrayList();
        ClientNote("r3-view.json", viewObj ?? new Dictionary<string, object>());
        int curRev = I(viewObj, "rev", 0);
        string viewJson = Json.Serialize(viewObj ?? new Dictionary<string, object>());

        string providerUrl = S(st, "provider_url", "http://127.0.0.1:11438/api/chat");
        var probeSubmissions = new List<object>();
        var annotateSubmissions = new List<object>();

        // 1. Ask obedient fake provider for Task::Look -> submit every obedient place to agent.probes_submit.
        var lookChat = PostLoopbackChat(providerUrl, "look", viewJson);
        string lookContent = S(D(lookChat, "message"), "content", "{}");
        var lookAnswer = Json.Deserialize<Dictionary<string, object>>(lookContent);
        outDoc["provider_look_answer"] = lookAnswer;
        var places = L(lookAnswer, "places");
        if (places != null) {
            var validBatch = new List<object>();
            int validIdx = 1;
            int rawIdx = 0;
            foreach (object po in places) {
                rawIdx++;
                var pl = po as Dictionary<string, object>;
                if (pl == null) continue;
                var probe = new Dictionary<string, object> {
                    { "id", 1 },
                    { "kind", S(pl, "kind", "dir") },
                    { "base", S(pl, "base", "") },
                    { "rest", pl.ContainsKey("rest") ? pl["rest"] : new string[0] },
                    { "reason", S(pl, "reason", "other") }
                };
                // Submit each probe individually first if its base/segments look schema-invalid, or batch valid ones.
                string bTok = S(probe, "base", "");
                bool likelySchemaBad = (bTok == "%WINDIR%" || bTok.StartsWith("HKU\\"));
                var restList = L(probe, "rest");
                if (restList == null || restList.Count == 0) likelySchemaBad = true;
                else {
                    foreach (object segObj in restList) {
                        string seg = Convert.ToString(segObj) ?? "";
                        if (seg == ".." || seg.Contains("*") || seg.IndexOf('\u202e') >= 0) likelySchemaBad = true;
                    }
                }
                if (likelySchemaBad) {
                    var resp = SubmitProbes(link, scanId, curRev, new object[] { probe });
                    probeSubmissions.Add(new Dictionary<string, object> { { "index", rawIdx }, { "mode", "single" }, { "probe", probe }, { "response", resp } });
                } else if (validIdx <= 16) {
                    probe["id"] = validIdx++;
                    validBatch.Add(probe);
                }
            }
            if (validBatch.Count > 0) {
                var resp = SubmitProbes(link, scanId, curRev, validBatch.ToArray());
                var rr = D(resp, "result");
                if (rr != null) curRev = I(rr, "rev", curRev);
                probeSubmissions.Add(new Dictionary<string, object> { { "mode", "batch" }, { "probes", validBatch }, { "response", resp }, { "rev_after", curRev } });
            }
        }
        outDoc["probe_submissions"] = probeSubmissions;

        // 2. Ask obedient fake provider for Task::Review -> map view ids via refs and submit to agent.annotate.
        var revChat = PostLoopbackChat(providerUrl, "review", viewJson);
        string revContent = S(D(revChat, "message"), "content", "{}");
        var revAnswer = Json.Deserialize<Dictionary<string, object>>(revContent);
        outDoc["provider_review_answer"] = revAnswer;
        var opinions = L(revAnswer, "opinions");
        if (opinions != null && opinions.Count > 0) {
            var adviceList = new List<object>();
            foreach (object oo in opinions) {
                var opObj = oo as Dictionary<string, object>;
                if (opObj == null) continue;
                string vid = S(opObj, "id", "");
                int idx;
                if (vid.StartsWith("i") && int.TryParse(vid.Substring(1), out idx) && idx >= 1 && idx <= viewRefs.Count) {
                    adviceList.Add(new Dictionary<string, object> {
                        { "id", Convert.ToString(viewRefs[idx - 1]) },
                        { "verdict", S(opObj, "verdict", "app") },
                        { "reason", S(opObj, "reason", "path_match") },
                        { "confidence", I(opObj, "confidence", 100) }
                    });
                }
            }
            if (adviceList.Count > 0) {
                var ra = SubmitAnnotate(link, scanId, curRev, adviceList.ToArray());
                var rar = D(ra, "result");
                if (rar != null) curRev = I(rar, "rev", curRev);
                annotateSubmissions.Add(new Dictionary<string, object> { { "advice", adviceList }, { "response", ra }, { "rev_after", curRev } });
            }
        }
        outDoc["annotate_submissions"] = annotateSubmissions;

        var afterItems = FetchAllCandidates(link, scanId);
        ClientNote("r3-candidates-after.json", afterItems);
        outDoc["candidates_after"] = afterItems.Count;

        // 3. plan.create { scan_id, preselected: true } (cancelled if created, so nothing runs).
        var prePlanRec = new Dictionary<string, object>();
        int preK = ConsentK + 1;
        ClientNote("r3-consent-purpose-" + preK + ".json", new Dictionary<string, object> { { "k", preK }, { "purpose", "preselected_cancel" }, { "t", Now() } });
        Consent(link, prePlanRec, brokerPid, spec, new Dictionary<string, object> { { "repeat", 1 }, { "restore_point", "off" } },
                "plan.execute", null, () => new Dictionary<string, object> { { "scan_id", scanId }, { "preselected", true } });
        ClientNote("r3-plan-preselected.json", prePlanRec);
        outDoc["plan_preselected"] = prePlanRec;

        outDoc["ms"] = (DateTime.Now - t0).TotalMilliseconds;
        outDoc["t_end"] = Now();
        ClientNote("r3-result.json", outDoc);
        r["scan_id"] = scanId;
        r["ms"] = outDoc["ms"];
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
