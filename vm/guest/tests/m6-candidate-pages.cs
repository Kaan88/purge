using System;
using System.Collections;
using System.Collections.Generic;

static class CandidatePagingTest {
    public static void Main() {
        M3Sec.TestCandidatePaging();
    }
}

static partial class M3Sec {
    internal static void TestCandidatePaging() {
        var empty = CandidatePage(0, 0);
        var first = CandidatePage(0, 2, "first candidate");
        var second = CandidatePage(1, 2, "second candidate");
        var error = new Dictionary<string, object> { { "error", "test RPC failure" } };
        if (FetchAllCandidates(offset => empty).Count != 0 ||
            FetchAllCandidates(offset => offset == 0 ? first : second).Count != 2)
            throw new Exception("Valid scan.candidates pages did not yield the complete list");

        ExpectCandidatePageFailure(offset => error, "failed at offset 0");
        ExpectCandidatePageFailure(offset => offset == 0 ? first : error, "failed at offset 1");
        ExpectCandidatePageFailure(offset => offset == 0 ? first : CandidatePage(1, 2), "invalid page at offset 1");
    }

    static Dictionary<string, object> CandidatePage(int offset, int total, params object[] items) {
        return new Dictionary<string, object> { { "result", new Dictionary<string, object> {
            { "offset", offset }, { "total", total }, { "items", new ArrayList(items) }
        } } };
    }

    static void ExpectCandidatePageFailure(Func<int, Dictionary<string, object>> fetchPage, string message) {
        try {
            FetchAllCandidates(fetchPage);
        } catch (InvalidOperationException e) {
            if (e.Message.Contains(message)) return;
            throw;
        }
        throw new Exception("Expected scan.candidates " + message);
    }
}
