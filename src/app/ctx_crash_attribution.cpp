#include "ctx_crash_attribution.h"

#include <winreg.h>
#include <winevt.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cwchar>
#include <cwctype>
#include <memory>
#include <thread>

#pragma comment(lib, "wevtapi.lib")
#pragma comment(lib, "advapi32.lib")

namespace pulse::app {
namespace {

constexpr wchar_t kHostProcess[] = L"pulse_shell.exe";
constexpr wchar_t kEventQuery[] = L"*[System[(EventID=1000)]]";
constexpr int kPollAttempts = 12;
constexpr DWORD kPollIntervalMs = 250;
constexpr ULONGLONG kEventSlackMs = 30000;  // the pipe failure can lag the crash
constexpr ULONGLONG kGenericToastGapMs = 60000;
constexpr wchar_t kBackslash = static_cast<wchar_t>(0x5C);

ULONGLONG FileTimeValue(FILETIME value) {
    return (static_cast<ULONGLONG>(value.dwHighDateTime) << 32) | value.dwLowDateTime;
}

void SetFileTimeValue(ULARGE_INTEGER value, FILETIME* out) {
    out->dwLowDateTime = value.LowPart;
    out->dwHighDateTime = value.HighPart;
}

bool EqualsNoCase(std::wstring_view a, std::wstring_view b) {
    return a.size() == b.size() &&
           CompareStringOrdinal(a.data(), static_cast<int>(a.size()),
                                b.data(), static_cast<int>(b.size()), TRUE) == CSTR_EQUAL;
}

bool StartsWithNoCase(std::wstring_view text, std::wstring_view prefix) {
    if (text.size() < prefix.size()) return false;
    return EqualsNoCase(text.substr(0, prefix.size()), prefix);
}

std::wstring WindowsRoot() {
    wchar_t windows[MAX_PATH]{};
    const UINT length = GetWindowsDirectoryW(windows, ARRAYSIZE(windows));
    if (length == 0 || length >= ARRAYSIZE(windows)) return {};
    return std::wstring(windows) + L"\\";
}

bool UnderWindows(std::wstring_view path) {
    const std::wstring root = WindowsRoot();
    return !root.empty() && StartsWithNoCase(path, root);
}

std::wstring HandlerServerPath(const std::wstring& clsid) {
    if (clsid.empty()) return {};
    const std::wstring key = L"CLSID" + std::wstring(1, kBackslash) + clsid +
        std::wstring(1, kBackslash) + L"InprocServer32";
    wchar_t buffer[32768]{};
    DWORD bytes = sizeof(buffer);
    DWORD type = 0;
    const LSTATUS status = RegGetValueW(HKEY_CLASSES_ROOT, key.c_str(), nullptr,
                                        RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, &type,
                                        buffer, &bytes);
    if (status != ERROR_SUCCESS) return {};
    std::wstring path(buffer);
    if (!path.empty() && path.front() == L'"') {
        const size_t end = path.find(L'"', 1);
        path = end == std::wstring::npos ? path.substr(1) : path.substr(1, end - 1);
    }
    if (path.find(L'%') != std::wstring::npos) {
        wchar_t expanded[32768]{};
        if (ExpandEnvironmentStringsW(path.c_str(), expanded, ARRAYSIZE(expanded)) > 0)
            path = expanded;
    }
    return path;
}

std::wstring DecodeXml(std::wstring text) {
    struct Entity { const wchar_t* from; const wchar_t* to; };
    static constexpr Entity kEntities[] = {
        { L"&amp;", L"&" }, { L"&lt;", L"<" }, { L"&gt;", L">" },
        { L"&quot;", L"\"" }, { L"&apos;", L"'" },
    };
    for (const auto& entity : kEntities) {
        size_t at = 0;
        while ((at = text.find(entity.from, at)) != std::wstring::npos) {
            text.replace(at, wcslen(entity.from), entity.to);
            at += wcslen(entity.to);
        }
    }
    return text;
}

bool FindEventData(std::wstring_view xml, std::wstring_view name, std::wstring* out) {
    size_t at = xml.find(name);
    if (at == std::wstring_view::npos) return false;
    const size_t open = xml.find(L'>', at);
    if (open == std::wstring_view::npos) return false;
    const size_t close = xml.find(L'<', open + 1);
    if (close == std::wstring_view::npos) return false;
    std::wstring value(xml.substr(open + 1, close - open - 1));
    const size_t first = value.find_first_not_of(L" \t\r\n");
    const size_t last = value.find_last_not_of(L" \t\r\n");
    if (first == std::wstring::npos) value.clear();
    else value = value.substr(first, last - first + 1);
    *out = DecodeXml(std::move(value));
    return true;
}

bool FindAttribute(std::wstring_view xml, std::wstring_view element,
                   std::wstring_view attribute, std::wstring* out) {
    const size_t element_at = xml.find(element);
    if (element_at == std::wstring_view::npos) return false;
    const size_t attr_at = xml.find(attribute, element_at);
    if (attr_at == std::wstring_view::npos) return false;
    const size_t eq = xml.find(L'=', attr_at);
    if (eq == std::wstring_view::npos) return false;
    size_t start = eq + 1;
    while (start < xml.size() && (xml[start] == L' ' || xml[start] == L'\t')) ++start;
    if (start >= xml.size()) return false;
    const wchar_t quote = xml[start];
    if (quote != L'"' && quote != L'\'') return false;
    const size_t end = xml.find(quote, start + 1);
    if (end == std::wstring_view::npos) return false;
    *out = std::wstring(xml.substr(start + 1, end - start - 1));
    return true;
}

bool ParseUtcTime(std::wstring_view text, FILETIME* out) {
    unsigned year = 0, month = 0, day = 0, hour = 0, minute = 0, second = 0;
    const std::wstring copy(text);
    if (swscanf_s(copy.c_str(), L"%4u-%2u-%2uT%2u:%2u:%2u", &year, &month, &day,
                  &hour, &minute, &second) < 6)
        return false;
    SYSTEMTIME utc{};
    utc.wYear = static_cast<WORD>(year);
    utc.wMonth = static_cast<WORD>(month);
    utc.wDay = static_cast<WORD>(day);
    utc.wHour = static_cast<WORD>(hour);
    utc.wMinute = static_cast<WORD>(minute);
    utc.wSecond = static_cast<WORD>(second);
    FILETIME value{};
    if (!SystemTimeToFileTime(&utc, &value)) return false;
    uint64_t fraction = 0;  // 100 ns units, the event time has 7 digits
    int digits = 0;
    const size_t dot = text.find(L'.');
    if (dot != std::wstring_view::npos) {
        for (size_t i = dot + 1; i < text.size() && digits < 7 && iswdigit(text[i]); ++i) {
            fraction = fraction * 10 + static_cast<uint64_t>(text[i] - L'0');
            ++digits;
        }
    }
    while (digits > 0 && digits < 7) {
        fraction *= 10;
        ++digits;
    }
    ULARGE_INTEGER ticks{};
    ticks.LowPart = value.dwLowDateTime;
    ticks.HighPart = value.dwHighDateTime;
    ticks.QuadPart += fraction;
    SetFileTimeValue(ticks, out);
    return true;
}

bool RenderXml(EVT_HANDLE event, std::wstring* out) {
    DWORD used = 0;
    DWORD properties = 0;
    if (EvtRender(nullptr, event, EvtRenderEventXml, 0, nullptr, &used, &properties))
        return false;
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || used == 0) return false;
    std::vector<wchar_t> buffer(used / sizeof(wchar_t) + 1, L'\0');
    if (!EvtRender(nullptr, event, EvtRenderEventXml,
                   static_cast<DWORD>(buffer.size() * sizeof(wchar_t)),
                   buffer.data(), &used, &properties))
        return false;
    out->assign(buffer.data(), used / sizeof(wchar_t));
    while (!out->empty() && out->back() == L'\0') out->pop_back();
    return true;
}

bool IsPulseShellEvent(const std::wstring& xml, std::wstring* module, FILETIME* when) {
    std::wstring app, module_path, when_text;
    if (!ParseApplicationErrorXml(xml, &app, &module_path, when)) return false;
    if (!EqualsNoCase(BaseNameOf(app), kHostProcess)) return false;
    *module = BaseNameOf(module_path);
    return true;
}

std::wstring QueryOnce(const std::vector<std::wstring>& clsids, ULONGLONG min_ticks,
                       std::wstring* best_module) {
    EVT_HANDLE query = EvtQuery(nullptr, L"Application", kEventQuery,
                                EvtQueryChannelPath | EvtQueryReverseDirection);
    if (!query) return {};
    std::wstring found;
    size_t inspected = 0;
    bool stop = false;
    while (!stop && inspected < 64) {
        EVT_HANDLE events[16]{};
        DWORD count = 0;
        // A bounded wait: a channel query answers ERROR_NO_MORE_ITEMS once it
        // is exhausted, and this must never wedge the attribution thread.
        if (!EvtNext(query, ARRAYSIZE(events), events, 1000, 0, &count) || count == 0) break;
        for (DWORD i = 0; i < count; ++i) {
            if (!events[i]) continue;
            if (!stop && found.empty()) {
                std::wstring xml;
                std::wstring module;
                FILETIME when{};
                if (RenderXml(events[i], &xml) && IsPulseShellEvent(xml, &module, &when)) {
                    if (FileTimeValue(when) < min_ticks) {
                        stop = true;
                    } else {
                        if (best_module->empty()) *best_module = module;
                        if (!IsIgnoredCrashModule(module)) {
                            found = MatchHandlerModule(clsids, module);
                            // Report the module of the event that matched, not
                            // the newest unrelated host crash in the window.
                            if (!found.empty()) *best_module = module;
                        }
                    }
                }
                ++inspected;
            }
            EvtClose(events[i]);
        }
        if (!found.empty() || stop) break;
    }
    EvtClose(query);
    return found;
}

} // namespace

std::wstring BaseNameOf(std::wstring_view path) {
    size_t slash = path.find_last_of(L'/');
    const size_t back = path.find_last_of(kBackslash);
    if (back != std::wstring_view::npos && (slash == std::wstring_view::npos || back > slash))
        slash = back;
    return std::wstring(slash == std::wstring_view::npos ? path : path.substr(slash + 1));
}

bool IsIgnoredCrashModule(std::wstring_view module_path) {
    const std::wstring base = BaseNameOf(module_path);
    if (base.size() < 9) return false;
    std::wstring lower(base);
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
    return lower.compare(lower.size() - 9, 9, L"_unloaded") == 0;
}

bool ParseApplicationErrorXml(std::wstring_view xml, std::wstring* app_name,
                              std::wstring* module_path, FILETIME* when) {
    std::wstring when_text;
    if (!FindAttribute(xml, L"TimeCreated", L"SystemTime", &when_text) ||
        !ParseUtcTime(when_text, when))
        return false;
    // Event Viewer's XML has unnamed <Data> elements for this provider; the
    // message template is positional: app name, version, timestamp, faulting
    // module, ... Some writers keep param names, so accept those as a fallback.
    std::vector<std::wstring> values;
    size_t at = 0;
    while (values.size() < 16) {
        const size_t start = xml.find(L"<Data", at);
        if (start == std::wstring_view::npos) break;
        const size_t open = xml.find(L'>', start);
        if (open == std::wstring_view::npos) break;
        const size_t close = xml.find(L"</Data>", open + 1);
        if (close == std::wstring_view::npos) break;
        std::wstring value(xml.substr(open + 1, close - open - 1));
        size_t first = 0;
        while (first < value.size() &&
               (value[first] == L' ' || value[first] == static_cast<wchar_t>(0x09) ||
                value[first] == static_cast<wchar_t>(0x0A) ||
                value[first] == static_cast<wchar_t>(0x0D)))
            ++first;
        size_t last = value.size();
        while (last > first &&
               (value[last - 1] == L' ' || value[last - 1] == static_cast<wchar_t>(0x09) ||
                value[last - 1] == static_cast<wchar_t>(0x0A) ||
                value[last - 1] == static_cast<wchar_t>(0x0D)))
            --last;
        value = first < last ? value.substr(first, last - first) : std::wstring();
        values.push_back(DecodeXml(std::move(value)));
        at = close + 7;
    }
    if (values.size() >= 4) {
        *app_name = values[0];
        *module_path = values[3];
        return true;
    }
    return FindEventData(xml, L"param1", app_name) &&
           FindEventData(xml, L"param4", module_path);
}

std::wstring MatchHandlerModule(const std::vector<std::wstring>& clsids,
                                const std::wstring& module_path) {
    if (clsids.empty() || module_path.empty() || IsIgnoredCrashModule(module_path)) return {};
    const std::wstring module = BaseNameOf(module_path);
    if (module.empty()) return {};
    for (const auto& clsid : clsids) {
        const std::wstring server = HandlerServerPath(clsid);
        if (server.empty() || UnderWindows(server)) continue;  // never a Windows component
        if (EqualsNoCase(BaseNameOf(server), module)) return clsid;
    }
    return {};
}

CtxHandlerCrashInfo FindCrashedCtxHandler(const std::vector<std::wstring>& clsids,
                                          FILETIME since) {
    CtxHandlerCrashInfo info;
    const ULONGLONG since_ticks = FileTimeValue(since);
    const ULONGLONG min_ticks = since_ticks > kEventSlackMs * 10000ULL
        ? since_ticks - kEventSlackMs * 10000ULL : 0;
    for (int attempt = 0; attempt < kPollAttempts; ++attempt) {
        const std::wstring clsid = QueryOnce(clsids, min_ticks, &info.module);
        if (!clsid.empty()) {
            info.clsid = clsid;
            return info;
        }
        if (attempt + 1 < kPollAttempts) Sleep(kPollIntervalMs);
    }
    return info;
}

void StartCtxCrashAttribution(HWND window, UINT message,
                              std::vector<std::wstring> clsids, FILETIME since) {
    if (!window) return;
    static std::atomic<bool> running{false};
    if (running.exchange(true, std::memory_order_acq_rel)) return;
    std::thread([window, message, clsids = std::move(clsids), since]() mutable {
        // Let WER finish writing the event before the first read.
        Sleep(kPollIntervalMs);
        CtxHandlerCrashInfo info = FindCrashedCtxHandler(clsids, since);
        if (!info.clsid.empty()) {
            auto* payload = new CtxHandlerCrashInfo(std::move(info));
            if (!PostMessageW(window, message, 0, reinterpret_cast<LPARAM>(payload)))
                delete payload;
        } else {
            // The host died but no handler could be named (WER disabled, or
            // the event has not landed yet): still tell the user why the
            // action did nothing, at most once a minute.
            static std::atomic<ULONGLONG> last_generic{0};
            const ULONGLONG now = GetTickCount64();
            ULONGLONG previous = last_generic.load(std::memory_order_relaxed);
            if (now - previous >= kGenericToastGapMs &&
                last_generic.compare_exchange_strong(previous, now)) {
                auto* payload = new CtxHandlerCrashInfo(std::move(info));
                if (!PostMessageW(window, message, 0, reinterpret_cast<LPARAM>(payload)))
                    delete payload;
            }
        }
        running.store(false, std::memory_order_release);
    }).detach();
}

} // namespace pulse::app
// TESTMARK_ABC
