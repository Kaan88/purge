// Counts payload bytes and events from the broker's live ETW session. The count
// begins when a second consumer can attach, and retains no raw paths or events.
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>

#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

namespace {
const GUID process_provider = {0x22fb2cd6, 0x0e7b, 0x422b, {0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16}};
const GUID file_provider = {0xedd08927, 0x9cc4, 0x4e65, {0xb9, 0x70, 0xc2, 0x56, 0x0f, 0xb5, 0xc2, 0x89}};
const GUID registry_provider = {0x70eb4f03, 0xc1de, 0x4f73, {0xa0, 0x51, 0x33, 0xd1, 0x3d, 0x54, 0x13, 0xbd}};
const GUID loss_provider = {0x6a399ae0, 0x4bc6, 0x4de9, {0x87, 0x0b, 0x36, 0x57, 0xf8, 0x94, 0x7e, 0x7e}};

struct Counts {
    unsigned long long events = 0;
    unsigned long long payload_bytes = 0;
    unsigned long long loss_notices = 0;
    long long first_filetime = 0;
    long long last_filetime = 0;
};

void WINAPI count_event(EVENT_RECORD* record) {
    auto& counts = *static_cast<Counts*>(record->UserContext);
    const auto& header = record->EventHeader;
    if (header.ProviderId == loss_provider) {
        ++counts.loss_notices;
        return;
    }
    if (header.ProviderId != process_provider && header.ProviderId != file_provider &&
        header.ProviderId != registry_provider) {
        return;
    }
    ++counts.events;
    counts.payload_bytes += record->UserDataLength;
    const auto time = header.TimeStamp.QuadPart;
    if (counts.first_filetime == 0 || time < counts.first_filetime) counts.first_filetime = time;
    if (time > counts.last_filetime) counts.last_filetime = time;
}

unsigned long long filetime_now() {
    FILETIME time;
    GetSystemTimePreciseAsFileTime(&time);
    return (static_cast<unsigned long long>(time.dwHighDateTime) << 32) | time.dwLowDateTime;
}

std::wstring session_name(const std::filesystem::path& marker) {
    std::wifstream input(marker);
    std::wstring name;
    if (std::getline(input, name) && name.size() == 43 && name.compare(0, 11, L"PurgeTrace-") == 0) {
        return name;
    }
    return {};
}
}

int wmain(int argc, wchar_t** argv) {
    if (argc != 4) return 2;
    const std::filesystem::path marker(argv[1]), ready(argv[2]), stop(argv[3]);
    const auto deadline = GetTickCount64() + 120000;
    TRACEHANDLE handle = INVALID_PROCESSTRACE_HANDLE;
    Counts counts;
    // The broker retains the previous name for its startup sweep even after a normal stop.
    const auto previous = session_name(marker);
    std::ofstream{ready}.close();
    while (!std::filesystem::exists(stop) && GetTickCount64() < deadline) {
        auto name = session_name(marker);
        if (!name.empty() && name != previous) {
            EVENT_TRACE_LOGFILEW log{};
            log.LoggerName = &name[0];
            log.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
            log.EventRecordCallback = count_event;
            log.Context = &counts;
            handle = OpenTraceW(&log);
            if (handle != INVALID_PROCESSTRACE_HANDLE) break;
        }
        Sleep(15);
    }
    const bool attached = handle != INVALID_PROCESSTRACE_HANDLE;
    const auto attach_time = attached ? filetime_now() : 0;
    ULONG result = ERROR_SUCCESS;
    if (attached) {
        result = ProcessTrace(&handle, 1, nullptr, nullptr);
        CloseTrace(handle);
    }
    std::cout << "{\"attached\":" << (attached ? "true" : "false")
              << ",\"attach_filetime\":" << attach_time << ",\"process_trace\":" << result
              << ",\"events\":" << counts.events << ",\"payload_bytes\":" << counts.payload_bytes
              << ",\"loss_notices\":" << counts.loss_notices << ",\"first_filetime\":" << counts.first_filetime
              << ",\"last_filetime\":" << counts.last_filetime << "}\n";
    return result == ERROR_SUCCESS ? 0 : 1;
}
