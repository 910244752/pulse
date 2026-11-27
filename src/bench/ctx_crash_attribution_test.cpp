// ctx_crash_attribution_test.cpp - event XML parsing and the "never disable a
// Windows component / never trust an unload race" matching rules.
#include "../app/ctx_crash_attribution.h"

#include <cstdio>
#include <cwchar>
#include <string>
#include <vector>

namespace {
const std::wstring kSep(1, static_cast<wchar_t>(0x5C));
std::wstring Path(const wchar_t* a, const wchar_t* b, const wchar_t* c) {
    return std::wstring(a) + kSep + b + kSep + c;
}
} // namespace

namespace app = pulse::app;

int wmain(int argc, wchar_t** argv) {
    if (argc >= 3 && wcscmp(argv[1], L"--live") == 0) {
        // Real-machine check: take the newest Application Error event in the
        // last 24 h and map it against the given handler CLSIDs. Not part of
        // the unit checks; a matching module proves the end-to-end path.
        FILETIME since{};
        GetSystemTimeAsFileTime(&since);
        ULARGE_INTEGER value{};
        value.LowPart = since.dwLowDateTime;
        value.HighPart = since.dwHighDateTime;
        value.QuadPart -= 24ULL * 60 * 60 * 10000000ULL;
        since.dwLowDateTime = value.LowPart;
        since.dwHighDateTime = value.HighPart;
        std::vector<std::wstring> clsids;
        for (int i = 2; i < argc; ++i) clsids.emplace_back(argv[i]);
        const app::CtxHandlerCrashInfo hit = app::FindCrashedCtxHandler(clsids, since);
        std::wprintf(L"matched_clsid=%ls module=%ls\n", hit.clsid.c_str(), hit.module.c_str());
        return hit.clsid.empty() ? 1 : 0;
    }
    int failures = 0;
    const auto check = [&](bool ok, const char* label) {
        std::printf("[%s] %s\n", ok ? "PASS" : "FAIL", label);
        if (!ok) ++failures;
    };

    // The shape Windows writes for "Application Error" (1000).
    const std::wstring xml =
        LR"(<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Application Error"/><EventID>1000</EventID><TimeCreated SystemTime="2026-11-27T11:14:05.1234567Z"/></System><EventData><Data Name="param1">pulse_shell.exe</Data><Data Name="param2">1.0.62.0</Data><Data Name="param3">6b08d9a5</Data><Data Name="param4">C:\ProgramData\PicViewer\PicViewer.dll</Data></EventData></Event>)";
    std::wstring name, module;
    FILETIME when{};
    check(app::ParseApplicationErrorXml(xml, &name, &module, &when),
          "parses an Application Error record");
    check(name == L"pulse_shell.exe", "takes the process name");
    check(module == Path(L"C:", L"ProgramData", L"PicViewer") + kSep + L"PicViewer.dll",
          "takes the faulting module");
    check(when.dwLowDateTime != 0 || when.dwHighDateTime != 0, "takes the event time");

    // Single-quoted attributes and escaped text must survive too.
    const std::wstring xml2 =
        LR"(<Event><System><TimeCreated SystemTime='2026-01-02T03:04:05.5Z'/></System><EventData><Data Name='param1'>pulse_shell.exe</Data><Data Name='param4'>C:\A &amp; B\x.dll</Data></EventData></Event>)";
    name.clear();
    module.clear();
    when = FILETIME{};
    check(app::ParseApplicationErrorXml(xml2, &name, &module, &when) &&
              module == L"C:" + kSep + L"A & B" + kSep + L"x.dll",
          "handles single quotes and XML entities");

    // The provider writes unnamed <Data> elements (positional): the fourth
    // one is the faulting module, which is what the real event log contains.
    const std::wstring xml3 =
        LR"(<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Application Error'/><EventID Qualifiers='0'>1000</EventID><TimeCreated SystemTime='2026-11-27T11:50:46.0578801Z'/></System><EventData><Data>pulse_shell.exe</Data><Data>1.0.62.0</Data><Data>6b08d9a5</Data><Data>PicViewer.dll</Data><Data>10.0.0.4</Data><Data>544e0778</Data><Data>c0000409</Data><Data>000000000001d2e0</Data><Data>88f4</Data><Data>01dd7e658939fa51</Data><Data>D:\Program Files\Pulse\DialogBridge\x\pulse_shell.exe</Data><Data>C:\ProgramData\PicViewer\PicViewer.dll</Data><Data>d52581e5</Data></EventData></Event>)";
    name.clear();
    module.clear();
    when = FILETIME{};
    check(app::ParseApplicationErrorXml(xml3, &name, &module, &when) &&
              name == L"pulse_shell.exe" && module == L"PicViewer.dll",
          "parses the unnamed positional Data shape");


    check(app::BaseNameOf(L"C:" + kSep + L"dir" + kSep + L"PicViewer.dll") == L"PicViewer.dll",
          "base name");
    check(app::IsIgnoredCrashModule(L"TortoiseSVN.dll_unloaded"),
          "unload-race modules are not auto-disabled");
    check(!app::IsIgnoredCrashModule(L"PicViewer.dll"), "normal modules are considered");
    check(app::MatchHandlerModule({}, L"PicViewer.dll").empty(), "no suspects -> no match");
    check(app::MatchHandlerModule({ L"{00000000-0000-0000-0000-000000000000}" },
                                  L"PicViewer.dll")
              .empty(),
          "an unknown CLSID never matches");

    std::printf("Failures=%d\n", failures);
    return failures ? 1 : 0;
}
