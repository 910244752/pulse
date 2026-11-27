// ctx_slow_probe.cpp - drive one real context-menu query through pulse_shell
// and report when each handler finishes. PULSE_CTX_STUCK_MS (host env) raises
// the stuck limit so the real completion time of a slow network extension can
// be measured without changing the shipped 5 s menu policy. Options after the
// path: --background, --early, --invoke=<verb>.
#include "../ipc/shell_client.h"

#include <windows.h>
#include <atomic>
#include <cstdio>
#include <vector>

using namespace pulse::ipc;

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) {
        std::fwprintf(stderr, L"usage: %ls <path> [--background] [--early] [--invoke=verb] [disabled-clsid...]\n", argv[0]);
        return 2;
    }
    bool background = false;
    bool early = false;
    std::wstring invoke_verb;
    int delay_ms = 0;
    std::vector<std::wstring> disabled;
    for (int i = 2; i < argc; ++i) {
        if (wcscmp(argv[i], L"--background") == 0) background = true;
        else if (wcscmp(argv[i], L"--early") == 0) early = true;
        else if (wcsncmp(argv[i], L"--invoke=", 9) == 0) invoke_verb = argv[i] + 9;
        else if (wcsncmp(argv[i], L"--delay-ms=", 11) == 0) delay_ms = _wtoi(argv[i] + 11);
        else disabled.emplace_back(argv[i]);
    }
    std::atomic<bool> done{false};
    std::atomic<bool> invoke_done{false};
    std::atomic<bool> invoked{false};
    uint32_t session = 0;
    const ULONGLONG started = GetTickCount64();

    ShellClient::Callbacks callbacks;
    callbacks.ctx_items = [&](uint32_t id, std::vector<CtxMenuItem> items, bool partial,
                              CtxItemsExtra extra) {
        (void)id;
        const ULONGLONG ms = GetTickCount64() - started;
        std::wprintf(L"[%llums] partial=%d items=%zu handlers=%zu\n",
                     ms, partial ? 1 : 0, items.size(), extra.handlers.size());
        for (const auto& handler : extra.handlers) {
            if (handler.clsid.find(L"30351349") != std::wstring::npos)
                std::wprintf(L"   TOPSVN done=%d elapsed=%ums rows=%u\n",
                             (handler.flags & CTX_HANDLER_DONE) ? 1 : 0,
                             handler.elapsed_ms, handler.rows);
        }
        for (const auto& item : items) {
            if (item.clsid.find(L"30351349") != std::wstring::npos)
                std::wprintf(L"   SVN id=%u child=%d verb=[%ls]\n",
                             item.id, item.child ? 1 : 0, item.verb.c_str());
        }
        if (!invoke_verb.empty() && !early && !invoked.load()) {
            for (const auto& item : items) {
                if (!item.has_children && item.verb == invoke_verb) {
                    invoked = true;
                    std::wprintf(L"invoking id=%u verb=[%ls]\n", item.id, item.verb.c_str());
                    ShellClient::Instance().InvokeContextMenu(session, item.id, item.verb, item.text);
                    break;
                }
            }
        }
        if (!partial) done = true;
    };
    callbacks.done = [&](uint32_t id, uint32_t hr, bool cancelled, std::wstring error) {
        std::wprintf(L"[done] id=%u hr=%08X cancelled=%d %ls\n", id, hr,
                     cancelled ? 1 : 0, error.c_str());
        invoke_done = true;
    };
    ShellClient::Instance().Start(callbacks);
    const uint32_t id = ShellClient::Instance().QueryContextMenu(
        { argv[1] }, 0, background, false, disabled);
    session = id;
    std::wprintf(L"query id=%u background=%d\n", id, background ? 1 : 0);
    if (!invoke_verb.empty() && early) {
        invoked = true;
        std::wprintf(L"early invoking verb=[%ls] without a live id\n", invoke_verb.c_str());
        ShellClient::Instance().InvokeContextMenu(id, 0, invoke_verb, L"");
    }
    for (int i = 0; i < 240 && !(done.load() && (invoke_verb.empty() || invoke_done.load())); ++i)
        Sleep(500);
    ShellClient::Instance().Stop();
    const bool ok = done.load() && (invoke_verb.empty() || invoke_done.load());
    std::wprintf(ok ? L"FINAL_RECEIVED\n" : L"TIMEOUT\n");
    return ok ? 0 : 1;
}
