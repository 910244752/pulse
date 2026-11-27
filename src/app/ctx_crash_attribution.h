// ctx_crash_attribution.h - Map a pulse_shell.exe crash to the third-party
// shell extension that caused it.
//
// The context-menu host loads extensions out of process, so a crashing
// extension kills a process Windows writes an "Application Error" (1000)
// event for. That event names the faulting module but not the CLSID; this
// module reads it and matches the module against the InprocServer32 of the
// handlers the dead session had enumerated. The UI then disables just that
// extension in Pulse's own menu instead of losing the whole menu action.
#pragma once

#include <windows.h>
#include <string>
#include <string_view>
#include <vector>

namespace pulse::app {

struct CtxHandlerCrashInfo {
    std::wstring clsid;   // empty: the host died but nothing matched
    std::wstring module;  // faulting module base name (message text)
};

// The newest "Application Error" event for pulse_shell.exe at or after `since`
// (UTC), mapped to one of `clsids`. Polls for a few seconds because WER writes
// the event asynchronously. Blocking: call off the UI thread.
CtxHandlerCrashInfo FindCrashedCtxHandler(const std::vector<std::wstring>& clsids,
                                          FILETIME since);

// Runs FindCrashedCtxHandler on a detached thread and posts `message` to
// `window` with a heap CtxHandlerCrashInfo* (the receiver frees it). Only one
// attribution runs at a time.
void StartCtxCrashAttribution(HWND window, UINT message,
                              std::vector<std::wstring> clsids, FILETIME since);

// Pure helpers, unit-tested without the event log.
bool ParseApplicationErrorXml(std::wstring_view xml, std::wstring* app_name,
                              std::wstring* module_path, FILETIME* when);
std::wstring BaseNameOf(std::wstring_view path);
bool IsIgnoredCrashModule(std::wstring_view module_path);
// Registry-backed: first CLSID whose InprocServer32 names `module_path`.
std::wstring MatchHandlerModule(const std::vector<std::wstring>& clsids,
                                const std::wstring& module_path);

} // namespace pulse::app
