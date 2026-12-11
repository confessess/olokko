// ============================================================
//  RaycastSilent.cpp
//  Purpose : Workspace:Raycast descriptor hook. Redirects the
//            engine cast origin/direction through a stub in
//            system-DLL padding so silent aim lands server-side.
//  Status  : Raycast returns a RaycastResult by value, so the ABI
//            is rcx=sret, rdx=this, r8=origin*, r9=direction*,
//            [rsp+0x28]=params. The stub therefore captures and
//            swaps r8/r9, not rdx/r8. CFG is confirmed off, so
//            marking is skipped. Checkpoints log to
//            %TEMP%\raycast_log.txt.
// ============================================================
#define NOMINMAX
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "RaycastSilent.h"
#include "SilentAimSpread.h"
#include "Globals.hxx"
#include "Engine/Engine.h"
#include "Engine/Offsets/Offsets.h"
#include "Driver/Driver.h"
#include "Core/WebAuth/skStr.h"
#include <Miscellaneous/Output/Output.h>

#include <Windows.h>
#include <TlHelp32.h>
#include <vector>
#include <string>
#include <cstring>
#include <cstdio>
#include <cstdarg>
#include <mutex>
#include <chrono>
#include <cmath>
#include <thread>
#include <atomic>
#include <algorithm>
#include <utility>
#include <initializer_list>

#pragma comment(lib, "kernel32.lib")

extern "C" __declspec(dllimport) BOOL WINAPI SetProcessValidCallTargets(
    HANDLE hProcess, PVOID VirtualAddress, SIZE_T RegionSize,
    ULONG NumberOfOffsets, PCFG_CALL_TARGET_INFO OffsetInformation);

extern "C" __declspec(dllimport) BOOL WINAPI GetProcessMitigationPolicy(
    HANDLE hProcess, PROCESS_MITIGATION_POLICY MitigationPolicy,
    PVOID lpBuffer, SIZE_T dwLength);

#pragma optimize("", off)

namespace RaycastSilent {
    namespace {

        const auto& k_ws_classdesc = Offsets::Instance::ClassDescriptor;
        const auto& k_ws_funclist = Offsets::ClassDescriptor::FunctionDescriptors;
        constexpr uintptr_t k_desc_name = 0x8;
        constexpr ULONG k_cfg_policy_id = 7;

        inline uintptr_t k_desc_native() {
            return Offsets::WorldRoot::RaycastBoundFn
                ? Offsets::WorldRoot::RaycastBoundFn : 0xB0;
        }

        constexpr uintptr_t k_off_ovr_origin = 0x10;
        constexpr uintptr_t k_off_ovr_direction = 0x1C;
        constexpr uintptr_t k_off_override_active = 0x28;
        constexpr uintptr_t k_off_cap_r8 = 0x30;
        constexpr uintptr_t k_off_cap_r9 = 0x38;
        constexpr size_t k_data_block_bytes = 0x40;
        constexpr size_t k_stub_slot = 0x40;
        constexpr size_t k_max_hooks = 4;
        constexpr size_t k_max_caves = 8;
        constexpr size_t k_scan_steps = 6144;
        constexpr size_t k_probe_bail = 12;
        constexpr long long k_install_retry_ms = 2000;
        constexpr float k_world_limit = 500000.f;

        constexpr bool k_hookExtraCasts = false;

        enum class CfgMark { Ok, Unavailable, Failed };

        struct hooked_api_t {
            std::string name;
            uintptr_t stub_addr = 0;
            uintptr_t desc_native_addr = 0;
            uintptr_t real_native = 0;
            uintptr_t slot = 0;
            std::vector<uint8_t> stub_bytes;
        };

        struct pending_t {
            std::string name;
            uintptr_t desc = 0;
            uintptr_t native = 0;
            uintptr_t slot = 0;
        };

        uintptr_t g_cave = 0;
        uintptr_t g_data = 0;
        std::vector<hooked_api_t> g_hooks;
        int g_refcount = 0;
        bool g_armed = false;
        bool g_redirecting = false;
        std::uint64_t g_redir_count = 0;
        std::mutex g_mtx;
        HANDLE g_cfg_proc = nullptr;
        std::atomic<int> g_cfg_state{ -1 };
        char g_status[96] = "idle: hook not requested";

        std::atomic<uintptr_t> g_live_prim{ 0 };
        std::atomic<float> g_live_aim_x{ 0.f };
        std::atomic<float> g_live_aim_y{ 0.f };
        std::atomic<float> g_live_aim_z{ 0.f };
        std::atomic<bool> g_have_aim{ false };
        std::atomic<long long> g_last_arm_ms{ 0 };
        std::atomic<long long> g_last_fail_ms{ 0 };

        std::atomic<bool> g_writer_run{ false };
        std::thread g_writer;
        std::atomic<long long> g_last_attack_ms{ 0 };

        std::atomic<uintptr_t> s_spoof_hrp_prim{ 0 };
        std::atomic<bool> s_spoof_active{ false };
        float s_spoof_x = 0.f, s_spoof_y = 0.f, s_spoof_z = 0.f;
        std::mutex s_spoof_mtx;
        std::atomic<bool> s_spoof_thread_started{ false };

        void log_file(const char* text, bool reset)
        {
            char dir[MAX_PATH]{};
            if (!GetTempPathA(MAX_PATH, dir))
                return;
            char path[MAX_PATH]{};
            strncpy_s(path, dir, _TRUNCATE);
            strncat_s(path, "raycast_log.txt", _TRUNCATE);
            FILE* f = nullptr;
            if (fopen_s(&f, path, reset ? "w" : "a") != 0 || !f)
                return;
            fprintf(f, "%s\n", text);
            fclose(f);
        }

        void log_add(const char* fmt, ...)
        {
            char buf[256]{};
            va_list ap;
            va_start(ap, fmt);
            vsnprintf(buf, sizeof(buf), fmt, ap);
            va_end(ap);
            log_file(buf, false);
            Output::Info(XS("[raycast] %s").c_str(), buf);
        }

        void log_reset(const char* fmt, ...)
        {
            char buf[256]{};
            va_list ap;
            va_start(ap, fmt);
            vsnprintf(buf, sizeof(buf), fmt, ap);
            va_end(ap);
            log_file(buf, true);
            Output::Info(XS("[raycast] %s").c_str(), buf);
        }

        void set_status(const char* s)
        {
            if (!s || !s[0]) return;
            size_t n = strlen(s);
            if (n >= sizeof(g_status)) n = sizeof(g_status) - 1;
            memcpy(g_status, s, n);
            g_status[n] = '\0';

            static unsigned long long last_print = 0;
            const unsigned long long now = GetTickCount64();
            if (now - last_print < 250)
                return;
            last_print = now;
            Output::Info(XS("[raycast] %s").c_str(), g_status);
        }

        bool connected()
        {
            return Driver && Driver->Get_Handle() != nullptr;
        }

        bool ok_addr(uintptr_t a)
        {
            return a >= 0x10000ull && a < 0x00007FFFFFFFFFFFull;
        }

        HANDLE cfg_proc_handle()
        {
            if (g_cfg_proc && WaitForSingleObject(g_cfg_proc, 0) == WAIT_TIMEOUT)
                return g_cfg_proc;
            if (g_cfg_proc)
            {
                CloseHandle(g_cfg_proc);
                g_cfg_proc = nullptr;
            }
            g_cfg_proc = OpenProcess(
                PROCESS_SET_INFORMATION | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION,
                FALSE, Driver->Get_Process());
            return g_cfg_proc;
        }

        int cfg_state()
        {
            const int cached = g_cfg_state.load(std::memory_order_relaxed);
            if (cached >= 0)
                return cached;

            int state = -1;
            HANDLE hp = cfg_proc_handle();
            if (!hp)
                hp = Driver->Get_Handle();
            if (hp)
            {
                DWORD flags = 0;
                if (::GetProcessMitigationPolicy(hp,
                    static_cast<PROCESS_MITIGATION_POLICY>(k_cfg_policy_id),
                    &flags, sizeof(flags)))
                {
                    state = (flags & 1u) ? 1 : 0;
                }
            }
            g_cfg_state.store(state, std::memory_order_relaxed);
            return state;
        }

        std::string read_sso(uintptr_t sso)
        {
            if (!sso || !connected()) return {};
            int sz = Driver->Read<int>(sso + 0x10);
            if (sz <= 0 || sz > 512) return {};
            uintptr_t ptr = (sz >= 16) ? Driver->Read<uintptr_t>(sso) : sso;
            if (!ptr) return {};
            std::string s(static_cast<size_t>(sz), '\0');
            if (Driver->ReadRaw(ptr, s.data(), static_cast<size_t>(sz)) != static_cast<size_t>(sz))
                return {};
            return s;
        }

        uintptr_t find_module(const wchar_t* name, size_t* out_size = nullptr)
        {
            if (!connected() || !name) return 0;
            HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, Driver->Get_Process());
            if (snap == INVALID_HANDLE_VALUE) return 0;
            MODULEENTRY32W me{};
            me.dwSize = sizeof(me);
            uintptr_t out = 0;
            if (Module32FirstW(snap, &me))
            {
                do
                {
                    if (_wcsicmp(me.szModule, name) == 0)
                    {
                        out = reinterpret_cast<uintptr_t>(me.modBaseAddr);
                        if (out_size) *out_size = static_cast<size_t>(me.modBaseSize);
                        break;
                    }
                } while (Module32NextW(snap, &me));
            }
            CloseHandle(snap);
            return out;
        }

        bool region_is_padding(uintptr_t a, size_t n)
        {
            std::vector<uint8_t> buf(n);
            if (Driver->ReadRaw(a, buf.data(), n) != n)
                return false;
            for (auto b : buf)
            {
                if (b != 0xCC && b != 0x00 && b != 0x90)
                    return false;
            }
            return true;
        }

        bool page_executable(uintptr_t a)
        {
            if (!connected() || !ok_addr(a))
                return false;
            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQueryEx(Driver->Get_Handle(), reinterpret_cast<void*>(a), &mbi, sizeof(mbi)) != sizeof(mbi))
                return false;
            if (mbi.State != MEM_COMMIT)
                return false;
            const DWORD p = mbi.Protect & 0xFF;
            return p == PAGE_EXECUTE || p == PAGE_EXECUTE_READ
                || p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
        }

        CfgMark mark_cfg(uintptr_t target, bool log)
        {
            if (!ok_addr(target) || !connected())
                return CfgMark::Failed;

            const int cs = cfg_state();
            if (cs == 0)
            {
                if (log)
                    log_add("mk skip cfg=off");
                return CfgMark::Ok;
            }

            HANDLE hp = cfg_proc_handle();
            if (!hp)
                hp = Driver->Get_Handle();

            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQueryEx(hp, reinterpret_cast<void*>(target), &mbi, sizeof(mbi)) != sizeof(mbi))
                return CfgMark::Failed;
            if (mbi.State != MEM_COMMIT)
                return CfgMark::Failed;

            const uintptr_t rbase = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
            const size_t rsize = static_cast<size_t>(mbi.RegionSize);
            if (target < rbase || target >= rbase + rsize)
                return CfgMark::Failed;

            CFG_CALL_TARGET_INFO info{};
            info.Offset = target - rbase;
            info.Flags = 0x00000003u;

            if (log)
            {
                log_add("mk call t=%llX base=%llX sz=%llX h=%d",
                    static_cast<unsigned long long>(target),
                    static_cast<unsigned long long>(rbase),
                    static_cast<unsigned long long>(rsize),
                    hp == Driver->Get_Handle() ? 0 : 1);
            }

            SetLastError(0);
            BOOL ok = FALSE;
            bool faulted = false;
            __try
            {
                ok = ::SetProcessValidCallTargets(
                    hp, reinterpret_cast<void*>(rbase), rsize, 1, &info);
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                faulted = true;
            }
            const DWORD err = ok ? 0u : GetLastError();

            if (log)
                log_add("mk ret ok=%d err=%lu fault=%d",
                    static_cast<int>(ok), err, faulted ? 1 : 0);

            if (faulted)
                return CfgMark::Unavailable;
            if (ok)
                return CfgMark::Ok;
            if (err == ERROR_ACCESS_DENIED || err == ERROR_NOT_SUPPORTED)
                return CfgMark::Unavailable;
            return CfgMark::Failed;
        }

        bool dig_module(const wchar_t* mod_name, size_t need,
            std::vector<uintptr_t>& out, size_t want, size_t per_module, bool markable)
        {
            if (out.size() >= want) return true;
            size_t mod_size = 0;
            uintptr_t base = find_module(mod_name, &mod_size);
            if (!base || !mod_size) return false;

            IMAGE_DOS_HEADER dos{};
            if (Driver->ReadRaw(base, &dos, sizeof(dos)) != sizeof(dos) || dos.e_magic != IMAGE_DOS_SIGNATURE)
                return false;
            IMAGE_NT_HEADERS64 nt{};
            if (Driver->ReadRaw(base + static_cast<uintptr_t>(dos.e_lfanew), &nt, sizeof(nt)) != sizeof(nt)
                || nt.Signature != IMAGE_NT_SIGNATURE)
                return false;

            size_t taken = 0;
            size_t fails = 0;
            bool probing = markable;
            const uintptr_t sec_addr = base + static_cast<uintptr_t>(dos.e_lfanew)
                + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader;

            for (unsigned i = 0; i < nt.FileHeader.NumberOfSections && out.size() < want; ++i)
            {
                IMAGE_SECTION_HEADER sh{};
                if (Driver->ReadRaw(sec_addr + i * sizeof(sh), &sh, sizeof(sh)) != sizeof(sh))
                    continue;
                if (!(sh.Characteristics & IMAGE_SCN_MEM_EXECUTE))
                    continue;
                const uintptr_t sec_base = base + sh.VirtualAddress;
                const size_t sec_size = sh.Misc.VirtualSize ? sh.Misc.VirtualSize : sh.SizeOfRawData;
                if (sec_size < need + 64) continue;

                size_t steps = 0;
                for (size_t off = sec_size - need; off > 0x100 && steps < k_scan_steps; off -= 16, ++steps)
                {
                    if (out.size() >= want || taken >= per_module) break;
                    if (probing && fails >= k_probe_bail) break;

                    const uintptr_t cand = (sec_base + off + 0x0F) & ~static_cast<uintptr_t>(0x0F);
                    if (cand + need > sec_base + sec_size) continue;
                    if (!page_executable(cand) || !page_executable(cand + need - 1)) continue;
                    if (!region_is_padding(cand, need)) continue;

                    if (probing)
                    {
                        const CfgMark m = mark_cfg(cand, false);
                        if (m == CfgMark::Unavailable)
                        {
                            probing = false;
                        }
                        else if (m != CfgMark::Ok)
                        {
                            ++fails;
                            continue;
                        }
                    }
                    fails = 0;

                    bool dup = false;
                    for (uintptr_t e : out) { if (e == cand) { dup = true; break; } }
                    if (dup) continue;
                    out.push_back(cand);
                    ++taken;
                }
            }

            log_add("mod %ls n=%zu", mod_name, taken);
            return out.size() >= want;
        }

        void collect_caves(std::vector<uintptr_t>& out, size_t need, size_t want)
        {
            const bool markable = cfg_state() != 0;
            static const wchar_t* k_prefs[] = {
                L"dxgi.dll", L"d3d11.dll", L"dcomp.dll", L"dwmapi.dll",
                L"CoreMessaging.dll", L"msctf.dll", L"TextInputFramework.dll",
                L"win32u.dll", L"uxtheme.dll", L"winsta.dll",
                L"RobloxPlayerBeta.exe",
            };
            for (const wchar_t* name : k_prefs)
            {
                if (out.size() >= want) return;
                dig_module(name, need, out, want, 2, markable);
            }
        }

        void push_bytes(std::vector<uint8_t>& code, std::initializer_list<uint8_t> bytes)
        {
            for (auto b : bytes)
                code.push_back(b);
        }

        void push_u64(std::vector<uint8_t>& code, uint64_t value)
        {
            for (int i = 0; i < 8; ++i)
                code.push_back(static_cast<uint8_t>(value >> (i * 8)));
        }

        // rcx=sret, rdx=this, r8=origin*, r9=direction*, [rsp+0x28]=params.
        // r8/r9 are captured to +0x30/+0x38 before the flag test.
        std::vector<uint8_t> build_stub(uintptr_t data_block, uintptr_t original)
        {
            std::vector<uint8_t> code;
            code.reserve(48);

            push_bytes(code, { 0x49, 0xBB });
            push_u64(code, data_block);

            push_bytes(code, { 0x4D, 0x89, 0x43, static_cast<uint8_t>(k_off_cap_r8) });
            push_bytes(code, { 0x4D, 0x89, 0x4B, static_cast<uint8_t>(k_off_cap_r9) });

            push_bytes(code, { 0x41, 0x80, 0x7B, static_cast<uint8_t>(k_off_override_active), 0x00 });
            push_bytes(code, { 0x74, 0x08 });
            push_bytes(code, { 0x4D, 0x8D, 0x43, static_cast<uint8_t>(k_off_ovr_origin) });
            push_bytes(code, { 0x4D, 0x8D, 0x4B, static_cast<uint8_t>(k_off_ovr_direction) });

            push_bytes(code, { 0x48, 0xB8 });
            push_u64(code, original);
            push_bytes(code, { 0xFF, 0xE0 });
            return code;
        }

        bool looks_like_module_addr(uintptr_t address)
        {
            return address >= 0x7FF000000000ULL && address <= 0x7FFFFFFF0000ULL && (address & 0xF) == 0;
        }

        bool looks_like_our_stub(const uint8_t* probe)
        {
            return (probe[0] == 0x49 && probe[1] == 0xBB) || (probe[0] == 0x48 && probe[1] == 0xB8);
        }

        bool looks_like_code(uintptr_t address)
        {
            if (!looks_like_module_addr(address) || !connected())
                return false;
            if (!page_executable(address))
                return false;

            uint8_t p[16]{};
            if (Driver->ReadRaw(address, p, sizeof(p)) != sizeof(p))
                return false;

            uintptr_t as_ptr = 0;
            std::memcpy(&as_ptr, p, sizeof(as_ptr));
            if (looks_like_module_addr(as_ptr))
                return false;

            bool any = false;
            for (int i = 0; i < 16; ++i) { if (p[i]) { any = true; break; } }
            if (!any)
                return false;

            if (p[0] == 0x48)
            {
                if (p[1] == 0x89 || p[1] == 0x8B || p[1] == 0x83 || p[1] == 0x81
                    || p[1] == 0x8D || p[1] == 0xFF || p[1] == 0x2B)
                    return true;
                return false;
            }
            if (p[0] == 0x4C)
                return p[1] == 0x89 || p[1] == 0x8B || p[1] == 0x8D;
            if (p[0] == 0x40)
                return p[1] == 0x53 || p[1] == 0x55 || p[1] == 0x56 || p[1] == 0x57;
            if (p[0] == 0x41)
                return p[1] >= 0x54 && p[1] <= 0x57;
            if (p[0] == 0x53 || p[0] == 0x55 || p[0] == 0x56 || p[0] == 0x57)
                return true;
            if (p[0] == 0xE9)
                return true;
            if (p[0] == 0x44 || p[0] == 0x45)
                return p[1] == 0x89 || p[1] == 0x8B;
            return false;
        }

        uintptr_t resolve_native(uintptr_t candidate)
        {
            if (!candidate)
                return 0;

            uint8_t probe[48]{};
            const bool got = Driver->ReadRaw(candidate, probe, sizeof(probe)) == sizeof(probe);
            if (got && looks_like_our_stub(probe))
            {
                if (probe[0] == 0x49 && probe[1] == 0xBB)
                {
                    uintptr_t original = 0;
                    for (size_t i = 0; i + 10 <= sizeof(probe); ++i)
                    {
                        if (probe[i] != 0x48 || probe[i + 1] != 0xB8)
                            continue;
                        uintptr_t cand = 0;
                        std::memcpy(&cand, probe + i + 2, sizeof(cand));
                        if (looks_like_code(cand))
                            original = cand;
                    }
                    return original;
                }

                uintptr_t old_block = 0;
                std::memcpy(&old_block, probe + 2, sizeof(old_block));
                if (!old_block)
                    return 0;
                uint8_t scrub[0x19]{};
                Driver->WriteRaw(old_block + k_off_ovr_origin, scrub, sizeof(scrub));
                std::uint8_t zero = 0;
                Driver->WriteRaw(old_block + k_off_override_active, &zero, sizeof(zero));
                uintptr_t real = Driver->Read<uintptr_t>(old_block);
                return looks_like_code(real) ? real : 0;
            }

            if (looks_like_code(candidate))
                return candidate;
            return 0;
        }

        size_t resolve_slots(uintptr_t desc, uintptr_t* out_native, uintptr_t* out_slot, size_t max)
        {
            if (!desc || !max)
                return 0;
            size_t n = 0;

            auto try_off = [&](uintptr_t noff) {
                if (n >= max) return;
                const uintptr_t raw = Driver->Read<uintptr_t>(desc + noff);
                const uintptr_t r = resolve_native(raw);
                if (!r || !looks_like_code(r)) return;
                for (size_t i = 0; i < n; ++i)
                {
                    if (out_native[i] == r) return;
                }
                out_native[n] = r;
                out_slot[n] = noff;
                ++n;
                };

            try_off(0x0);
            const uintptr_t known = k_desc_native();
            if (known)
                try_off(known);

            if (!n)
            {
                for (uintptr_t noff = 0x50; noff <= 0xC0; noff += 8)
                {
                    if (noff == known)
                        continue;
                    try_off(noff);
                    if (n)
                        break;
                }
            }

            log_add("slots n=%zu s0=0x%llX s1=0x%llX",
                n,
                n > 0 ? static_cast<unsigned long long>(out_slot[0]) : 0ull,
                n > 1 ? static_cast<unsigned long long>(out_slot[1]) : 0ull);
            return n;
        }

        bool already(const std::vector<pending_t>& list, uintptr_t native)
        {
            for (const auto& p : list) { if (p.native == native) return true; }
            return false;
        }

        bool resolve_into(uintptr_t flist, const std::string& name, std::vector<pending_t>& out)
        {
            if (!flist || out.size() >= k_max_hooks)
                return false;
            int seen = 0;
            uintptr_t first_desc = 0;
            for (int i = 0; i < 256; ++i)
            {
                const uintptr_t desc = Driver->Read<uintptr_t>(flist + static_cast<uintptr_t>(i) * 8);
                if (!desc)
                    continue;
                ++seen;
                if (!first_desc)
                    first_desc = desc;
                bool named = false;
                uintptr_t hit_off = 0;
                for (uintptr_t noff = 0; noff <= 0x40; noff += 8)
                {
                    const uintptr_t sso = Driver->Read<uintptr_t>(desc + noff);
                    if (!sso)
                        continue;
                    if (read_sso(sso) == name)
                    {
                        named = true;
                        hit_off = noff;
                        break;
                    }
                }
                if (!named)
                    continue;

                log_add("name hit off=0x%llX i=%d",
                    static_cast<unsigned long long>(hit_off), i);

                uintptr_t natives[k_max_hooks]{};
                uintptr_t slots[k_max_hooks]{};
                const size_t n = resolve_slots(desc, natives, slots, k_max_hooks);
                if (!n)
                    continue;

                for (size_t k = 0; k < n && out.size() < k_max_hooks; ++k)
                {
                    if (already(out, natives[k]))
                        continue;
                    pending_t p{};
                    p.name = name;
                    p.desc = desc;
                    p.native = natives[k];
                    p.slot = slots[k];
                    out.push_back(std::move(p));
                }
                return true;
            }

            log_add("resolve '%s' seen=%d miss", name.c_str(), seen);
            if (first_desc)
            {
                int dumped = 0;
                for (int i = 0; i < 256 && dumped < 10; ++i)
                {
                    const uintptr_t desc = Driver->Read<uintptr_t>(flist + static_cast<uintptr_t>(i) * 8);
                    if (!desc)
                        continue;
                    ++dumped;
                    const std::string n8 = read_sso(Driver->Read<uintptr_t>(desc + 0x8));
                    const std::string n10 = read_sso(Driver->Read<uintptr_t>(desc + 0x10));
                    log_add("d%d %llX s8='%.14s' s10='%.14s'",
                        i, static_cast<unsigned long long>(desc),
                        n8.c_str(), n10.c_str());
                }
            }
            return false;
        }

        bool resolve_rva_into(uintptr_t image, uintptr_t desc_rva, const std::string& name,
            std::vector<pending_t>& out)
        {
            if (!image || !desc_rva || out.size() >= k_max_hooks)
                return false;
            const uintptr_t desc = image + desc_rva;

            uintptr_t natives[k_max_hooks]{};
            uintptr_t slots[k_max_hooks]{};
            const size_t n = resolve_slots(desc, natives, slots, k_max_hooks);
            if (!n)
                return false;

            size_t pushed = 0;
            for (size_t k = 0; k < n && out.size() < k_max_hooks; ++k)
            {
                if (already(out, natives[k]))
                    continue;
                pending_t p{};
                p.name = name;
                p.desc = desc;
                p.native = natives[k];
                p.slot = slots[k];
                out.push_back(std::move(p));
                ++pushed;
            }
            return pushed != 0;
        }

        void clear_state()
        {
            g_armed = false;
            g_cave = 0;
            g_data = 0;
            g_hooks.clear();
            g_redirecting = false;
        }

        void reassert_locked()
        {
            if (!g_armed)
                return;
            for (const auto& h : g_hooks)
            {
                if (!h.desc_native_addr || !h.stub_addr)
                    continue;
                const uintptr_t cur = Driver->Read<uintptr_t>(h.desc_native_addr);
                if (cur != 0 && cur != h.stub_addr)
                    Driver->WriteRaw(h.desc_native_addr, &h.stub_addr, sizeof(h.stub_addr));
            }
        }

        void uninstall_locked()
        {
            if (!g_armed)
            {
                g_refcount = 0;
                clear_state();
                return;
            }

            if (g_data && connected())
            {
                uint8_t scrub[0x19]{};
                Driver->WriteRaw(g_data + k_off_ovr_origin, scrub, sizeof(scrub));
            }

            if (connected())
            {
                for (const auto& h : g_hooks)
                {
                    if (!h.desc_native_addr || !h.real_native)
                        continue;
                    if (Driver->Read<uintptr_t>(h.desc_native_addr) != h.stub_addr)
                        continue;
                    Driver->WriteRaw(h.desc_native_addr, &h.real_native, sizeof(h.real_native));
                }
            }

            g_refcount = 0;
            clear_state();
            set_status(XS("idle: hook removed").c_str());
        }

        uintptr_t roblox_image_base()
        {
            static const wchar_t* k_mods[] = {
                L"RobloxPlayerBeta.exe",
                L"Windows10Universal.exe",
                L"RobloxPlayerBeta.dll",
            };
            for (const wchar_t* mod : k_mods) {
                if (uintptr_t base = find_module(mod))
                    return base;
            }
            return 0;
        }

        bool install_locked()
        {
            if (g_armed)
                return true;
            if (!connected() || !Globals::Workspace.Address) {
                set_status(XS("install: no workspace").c_str());
                return false;
            }

            log_reset("st0 enter ws=%llX",
                static_cast<unsigned long long>(Globals::Workspace.Address));
            log_add("st0b cfg=%d", cfg_state());

            static const std::string k_raycast = XS("Raycast");
            static const std::string k_blockcast = XS("Blockcast");
            static const std::string k_shapecast = XS("Shapecast");
            static const std::string k_spherecast = XS("Spherecast");

            const uintptr_t workspace = Globals::Workspace.Address;
            const uintptr_t class_desc = Driver->Read<uintptr_t>(workspace + k_ws_classdesc);
            const uintptr_t flist = class_desc
                ? Driver->Read<uintptr_t>(class_desc + k_ws_funclist) : 0;

            log_add("st1 classdesc=%llX flist=%llX",
                static_cast<unsigned long long>(class_desc),
                static_cast<unsigned long long>(flist));

            std::vector<pending_t> pending;
            if (flist) {
                resolve_into(flist, k_raycast, pending);
                if (k_hookExtraCasts) {
                    resolve_into(flist, k_blockcast, pending);
                    resolve_into(flist, k_shapecast, pending);
                    resolve_into(flist, k_spherecast, pending);
                }
            }

            if (pending.empty()) {
                const uintptr_t image = roblox_image_base();
                log_add("st1b image=%llX", static_cast<unsigned long long>(image));
                if (image) {
                    resolve_rva_into(image, Offsets::WorldRoot::RaycastBoundDesc, k_raycast, pending);
                    if (k_hookExtraCasts) {
                        resolve_rva_into(image, Offsets::Blockcast::BlockcastBoundDesc, k_blockcast, pending);
                        resolve_rva_into(image, Offsets::WorldRoot::ShapecastDescriptorRva, k_shapecast, pending);
                        resolve_rva_into(image, Offsets::Spherecast::SpherecastBoundDesc, k_spherecast, pending);
                    }
                }
            }

            if (pending.empty()) {
                set_status(flist ? XS("install: no Raycast api").c_str()
                    : XS("install: no classdesc").c_str());
                log_add("st2 EMPTY");
                return false;
            }
            if (pending.size() > k_max_hooks)
                pending.resize(k_max_hooks);

            log_add("st2 hooks=%zu slot=0x%llX nat=%llX",
                pending.size(),
                static_cast<unsigned long long>(pending.front().slot),
                static_cast<unsigned long long>(pending.front().native));

            const size_t need = 0x40 + pending.size() * k_stub_slot;
            std::vector<uintptr_t> caves;
            collect_caves(caves, need, k_max_caves);
            if (caves.empty()) {
                set_status(XS("install: no safe cave").c_str());
                log_add("st3 EMPTY caves");
                return false;
            }

            log_add("st3 caves=%zu", caves.size());

            for (uintptr_t cave : caves)
            {
                DWORD old = 0;
                if (!VirtualProtectEx(Driver->Get_Handle(), reinterpret_cast<void*>(cave), need,
                    PAGE_EXECUTE_READWRITE, &old))
                    continue;

                log_add("st4 prot cave=%llX", static_cast<unsigned long long>(cave));

                uint8_t zero_block[k_data_block_bytes]{};
                if (Driver->WriteRaw(cave, zero_block, sizeof(zero_block)) != sizeof(zero_block))
                    continue;

                std::vector<hooked_api_t> hooks;
                bool ok = true;
                bool cfg_unavailable = false;

                for (size_t i = 0; i < pending.size() && ok; ++i)
                {
                    hooked_api_t h{};
                    h.name = pending[i].name;
                    h.real_native = pending[i].native;
                    h.slot = pending[i].slot;
                    h.desc_native_addr = pending[i].desc + pending[i].slot;
                    h.stub_addr = cave + 0x40 + i * k_stub_slot;
                    h.stub_bytes = build_stub(cave, h.real_native);
                    if (h.stub_bytes.size() > k_stub_slot) { ok = false; break; }
                    if (Driver->WriteRaw(h.stub_addr, h.stub_bytes.data(), h.stub_bytes.size())
                        != h.stub_bytes.size())
                    {
                        ok = false;
                        break;
                    }
                    FlushInstructionCache(Driver->Get_Handle(),
                        reinterpret_cast<void*>(h.stub_addr), h.stub_bytes.size());

                    log_add("st5 stub=%llX len=%zu slot=0x%llX",
                        static_cast<unsigned long long>(h.stub_addr),
                        h.stub_bytes.size(),
                        static_cast<unsigned long long>(h.slot));

                    const CfgMark m = mark_cfg(h.stub_addr, true);
                    if (m == CfgMark::Failed) { ok = false; break; }
                    if (m == CfgMark::Unavailable) cfg_unavailable = true;

                    log_add("st6 cfg=%d", static_cast<int>(m));

                    hooks.push_back(std::move(h));
                }

                if (!ok || hooks.empty())
                    continue;

                bool committed = true;
                size_t written = 0;
                for (const auto& h : hooks)
                {
                    const uintptr_t prev = Driver->Read<uintptr_t>(h.desc_native_addr);
                    log_add("st7 desc=%llX prev=%llX",
                        static_cast<unsigned long long>(h.desc_native_addr),
                        static_cast<unsigned long long>(prev));
                    if (Driver->WriteRaw(h.desc_native_addr, &h.stub_addr, sizeof(h.stub_addr))
                        != sizeof(h.stub_addr)
                        || Driver->Read<uintptr_t>(h.desc_native_addr) != h.stub_addr)
                    {
                        if (prev)
                            Driver->WriteRaw(h.desc_native_addr, &prev, sizeof(prev));
                        committed = false;
                        break;
                    }
                    ++written;
                }

                if (!committed)
                {
                    log_add("st8 commit FAILED");
                    size_t n = 0;
                    for (const auto& h : hooks)
                    {
                        if (n++ >= written) break;
                        if (Driver->Read<uintptr_t>(h.desc_native_addr) == h.stub_addr)
                            Driver->WriteRaw(h.desc_native_addr, &h.real_native, sizeof(h.real_native));
                    }
                    continue;
                }

                g_cave = cave;
                g_data = cave;
                g_hooks = std::move(hooks);
                g_armed = true;
                g_redirecting = false;
                g_last_fail_ms.store(0, std::memory_order_relaxed);

                char msg[96];
                snprintf(msg, sizeof(msg), "armed %zu hook(s) slot +0x%llX nat %llX%s",
                    g_hooks.size(),
                    static_cast<unsigned long long>(g_hooks.front().slot),
                    static_cast<unsigned long long>(g_hooks.front().real_native),
                    cfg_unavailable ? " nocfg" : "");
                set_status(msg);
                log_add("st9 ARMED");
                return true;
            }

            set_status(XS("install: cave/cfg rejected").c_str());
            log_add("st9 rejected");
            return false;
        }

        bool hook()
        {
            std::lock_guard<std::mutex> lock(g_mtx);
            g_refcount++;
            if (g_refcount == 1) {
                if (!install_locked()) {
                    g_refcount--;
                    return false;
                }
            }
            reassert_locked();
            return true;
        }

        void unhook()
        {
            std::lock_guard<std::mutex> lock(g_mtx);
            if (g_refcount <= 0) {
                if (g_armed)
                    uninstall_locked();
                return;
            }
            --g_refcount;
            if (g_refcount == 0)
                uninstall_locked();
        }

        void redirect(const SDK::Vector3& origin, const SDK::Vector3& direction)
        {
            std::lock_guard<std::mutex> lock(g_mtx);
            if (!g_armed || !g_data) return;

            uint8_t blob[0x19]{};
            std::memcpy(blob + 0x00, &origin.x, sizeof(float) * 3);
            std::memcpy(blob + 0x0C, &direction.x, sizeof(float) * 3);
            blob[0x18] = 1;
            Driver->WriteRaw(g_data + k_off_ovr_origin, blob, sizeof(blob));

            g_redirecting = true;
            g_redir_count++;
        }

        void clear_hook_flag()
        {
            std::lock_guard<std::mutex> lock(g_mtx);
            if (!g_armed || !g_data) return;
            const uint8_t zero = 0;
            Driver->WriteRaw(g_data + k_off_override_active, &zero, sizeof(zero));
            g_redirecting = false;
        }

        void restore_position_spoof()
        {
            s_spoof_active.store(false, std::memory_order_relaxed);
            s_spoof_hrp_prim.store(0, std::memory_order_relaxed);
        }

        void position_spoof_worker()
        {
            SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);

            LARGE_INTEGER freq{};
            QueryPerformanceFrequency(&freq);
            const long long pulse_ticks = freq.QuadPart * 3 / 10000;

            while (true)
            {
                if (!s_spoof_active.load(std::memory_order_relaxed)
                    || s_spoof_hrp_prim.load(std::memory_order_relaxed) == 0
                    || !Globals::Settings::Silent_Aim_Wallbang
                    || Globals::Settings::Silent_Aim_Wallbang_Method != 1)
                {
                    std::this_thread::sleep_for(std::chrono::milliseconds(5));
                    continue;
                }

                uintptr_t prim = 0;
                float sx = 0.f, sy = 0.f, sz = 0.f;
                {
                    std::lock_guard<std::mutex> lk(s_spoof_mtx);
                    prim = s_spoof_hrp_prim.load(std::memory_order_relaxed);
                    sx = s_spoof_x; sy = s_spoof_y; sz = s_spoof_z;
                }
                if (!prim || !connected())
                {
                    std::this_thread::sleep_for(std::chrono::milliseconds(5));
                    continue;
                }

                SDK::Vector3 real_pos = Driver->Read<SDK::Vector3>(prim + Offsets::Primitive::Position);
                SDK::Vector3 spoof_pos{ sx, sy, sz };
                Driver->Write<SDK::Vector3>(prim + Offsets::Primitive::Position, spoof_pos);

                LARGE_INTEGER start{}, now{};
                QueryPerformanceCounter(&start);
                do { QueryPerformanceCounter(&now); } while ((now.QuadPart - start.QuadPart) < pulse_ticks);

                Driver->Write<SDK::Vector3>(prim + Offsets::Primitive::Position, real_pos);
                std::this_thread::sleep_for(std::chrono::milliseconds(30));
            }
        }

        void ensure_spoof_thread()
        {
            if (s_spoof_thread_started.exchange(true, std::memory_order_acq_rel))
                return;
            try
            {
                std::thread(position_spoof_worker).detach();
            }
            catch (...)
            {
                s_spoof_thread_started.store(false, std::memory_order_release);
            }
        }

        void force_stop()
        {
            g_live_prim.store(0, std::memory_order_relaxed);
            g_have_aim.store(false, std::memory_order_relaxed);
            g_last_attack_ms.store(0, std::memory_order_relaxed);
            clear_hook_flag();
            restore_position_spoof();
        }

        long long now_ms()
        {
            return std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now().time_since_epoch()).count();
        }

        bool attack_held()
        {
            return (GetAsyncKeyState(VK_LBUTTON) & 0x8000) != 0;
        }

        bool in_shot_window()
        {
            const long long now = now_ms();
            if (attack_held())
                g_last_attack_ms.store(now, std::memory_order_relaxed);
            if (attack_held())
                return true;
            const long long last = g_last_attack_ms.load(std::memory_order_relaxed);
            return g_have_aim.load(std::memory_order_relaxed) && last != 0
                && (now - last) >= 0 && (now - last) < 160;
        }

        bool should_redirect(uintptr_t prim)
        {
            return Globals::Settings::Silent_Aim
                && Globals::Settings::Silent_Aim_Key_Active
                && prim != 0
                && g_have_aim.load(std::memory_order_relaxed)
                && in_shot_window();
        }

        SDK::Vector3 resolve_aim(uintptr_t prim)
        {
            SDK::Vector3 live = Driver->Read<SDK::Vector3>(prim + Offsets::Primitive::Position);
            SDK::Vector3 aim = live;

            if (g_have_aim.load(std::memory_order_relaxed))
            {
                aim.x = g_live_aim_x.load(std::memory_order_relaxed);
                aim.y = g_live_aim_y.load(std::memory_order_relaxed);
                aim.z = g_live_aim_z.load(std::memory_order_relaxed);
            }

            if (!std::isfinite(aim.x) || !std::isfinite(aim.y) || !std::isfinite(aim.z)
                || (aim.x == 0.f && aim.y == 0.f && aim.z == 0.f))
            {
                aim = live;
            }

            if (Globals::Settings::Silent_Aim_Prediction)
            {
                SDK::Vector3 vel = Driver->Read<SDK::Vector3>(
                    prim + Offsets::Primitive::AssemblyLinearVelocity);
                if (std::isfinite(vel.x) && std::isfinite(vel.y) && std::isfinite(vel.z))
                {
                    float mx = Globals::Settings::Silent_Aim_Prediction_X;
                    float my = Globals::Settings::Silent_Aim_Prediction_Y;
                    float mz = Globals::Settings::Silent_Aim_Prediction_Z;
                    if (!(mx > 0.f)) mx = 0.12f;
                    if (!(my > 0.f)) my = 0.12f;
                    if (!(mz > 0.f)) mz = 0.12f;
                    const float tick = 0.08f;
                    SDK::Vector3 lead{ vel.x * tick * mx, vel.y * tick * my, vel.z * tick * mz };
                    const float lead_len = lead.magnitude();
                    if (std::isfinite(lead_len) && lead_len > 0.f)
                    {
                        if (lead_len > 12.f)
                            lead = lead * (12.f / lead_len);
                        aim = aim + lead;
                    }
                }
            }
            return aim;
        }

        bool sane_world(const SDK::Vector3& v)
        {
            return std::isfinite(v.x) && std::isfinite(v.y) && std::isfinite(v.z)
                && std::fabs(v.x) < k_world_limit
                && std::fabs(v.y) < k_world_limit
                && std::fabs(v.z) < k_world_limit;
        }

        void writer_loop()
        {
            bool was_on = false;
            while (g_writer_run.load(std::memory_order_acquire))
            {
                const uintptr_t prim = g_live_prim.load(std::memory_order_relaxed);
                if (should_redirect(prim) && connected() && Globals::Camera.Address)
                {
                    SDK::Vector3 origin = Driver->Read<SDK::Vector3>(
                        Globals::Camera.Address + Offsets::Camera::Position);
                    SDK::Vector3 aim = resolve_aim(prim);
                    if (sane_world(origin) && sane_world(aim)
                        && !(aim.x == 0.f && aim.y == 0.f && aim.z == 0.f)
                        && !(origin.x == 0.f && origin.y == 0.f && origin.z == 0.f))
                    {
                        SDK::Vector3 dir{
                            aim.x - origin.x,
                            aim.y - origin.y,
                            aim.z - origin.z
                        };
                        float len = dir.magnitude();
                        if (std::isfinite(len) && len > 0.01f)
                        {
                            if (Globals::Settings::Silent_Aim_Wallbang)
                            {
                                const float scale = 1.15f;
                                const float inv = 1.f / len;
                                SDK::Vector3 ndir{ dir.x * inv, dir.y * inv, dir.z * inv };
                                origin = {
                                    aim.x - ndir.x * scale,
                                    aim.y - ndir.y * scale,
                                    aim.z - ndir.z * scale
                                };
                                dir = { aim.x - origin.x, aim.y - origin.y, aim.z - origin.z };
                                len = dir.magnitude();
                                if (!(std::isfinite(len) && len > 0.01f))
                                {
                                    std::this_thread::sleep_for(std::chrono::milliseconds(0));
                                    continue;
                                }
                            }
                            if (SilentAimSpread::EquippedToolIsShotgun())
                            {
                                const SDK::Vector3 spread = SilentAimSpread::GenerateSpread(1.f);
                                dir.x += spread.x;
                                dir.y += spread.y;
                                dir.z += spread.z;
                                len = dir.magnitude();
                                if (!(std::isfinite(len) && len > 0.01f))
                                {
                                    std::this_thread::sleep_for(std::chrono::milliseconds(0));
                                    continue;
                                }
                            }
                            const float dist_to_target = (aim - origin).magnitude();
                            float ray_len = (std::max)(len, dist_to_target + 8.f);
                            ray_len = (std::min)(ray_len, 1024.f);
                            ray_len = (std::max)(ray_len, 32.f);
                            const float inv = 1.f / len;
                            dir = { dir.x * inv * ray_len, dir.y * inv * ray_len, dir.z * inv * ray_len };
                            if (!std::isfinite(dir.x) || !std::isfinite(dir.y) || !std::isfinite(dir.z))
                            {
                                std::this_thread::sleep_for(std::chrono::milliseconds(0));
                                continue;
                            }
                            redirect(origin, dir);
                            was_on = true;
                            std::this_thread::sleep_for(std::chrono::milliseconds(0));
                            continue;
                        }
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds(0));
                }
                else
                {
                    if (was_on)
                    {
                        clear_hook_flag();
                        was_on = false;
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                }
            }
        }

        void ensure_writer()
        {
            if (g_writer_run.load(std::memory_order_acquire))
                return;
            g_writer_run.store(true, std::memory_order_release);
            try
            {
                g_writer = std::thread(writer_loop);
                g_writer.detach();
            }
            catch (...)
            {
                g_writer_run.store(false, std::memory_order_release);
            }
        }

    } // anon

    bool Install()
    {
        const bool ok = hook();
        if (ok)
            ensure_writer();
        return ok;
    }

    void Remove()
    {
        force_stop();
        std::lock_guard<std::mutex> lock(g_mtx);
        g_refcount = 0;
        uninstall_locked();
    }

    void Ensure(bool want)
    {
        if (want)
        {
            bool armed = false;
            {
                std::lock_guard<std::mutex> lock(g_mtx);
                armed = g_armed;
            }
            if (!armed)
            {
                const long long now = now_ms();
                if (now - g_last_fail_ms.load(std::memory_order_relaxed) < k_install_retry_ms)
                {
                    ensure_writer();
                    return;
                }
                if (!hook())
                {
                    g_last_fail_ms.store(now, std::memory_order_relaxed);
                    return;
                }
            }
            else
            {
                std::lock_guard<std::mutex> lock(g_mtx);
                reassert_locked();
            }
            ensure_writer();
        }
        else
        {
            bool armed = false;
            {
                std::lock_guard<std::mutex> lock(g_mtx);
                armed = g_armed;
            }
            if (armed)
                Remove();
            else
                force_stop();
        }
    }

    void SetPositionSpoof(bool on, std::uintptr_t local_hrp_prim, float x, float y, float z)
    {
        if (!on || !ok_addr(local_hrp_prim))
        {
            restore_position_spoof();
            return;
        }
        ensure_spoof_thread();
        std::lock_guard<std::mutex> lk(s_spoof_mtx);
        s_spoof_hrp_prim.store(local_hrp_prim, std::memory_order_relaxed);
        s_spoof_x = x;
        s_spoof_y = y;
        s_spoof_z = z;
        s_spoof_active.store(true, std::memory_order_relaxed);
    }

    void Arm(std::uintptr_t prim, float aim_x, float aim_y, float aim_z)
    {
        if (!ok_addr(prim)
            || !std::isfinite(aim_x) || !std::isfinite(aim_y) || !std::isfinite(aim_z))
        {
            if (!in_shot_window())
                force_stop();
            return;
        }
        ensure_writer();
        g_live_prim.store(prim, std::memory_order_relaxed);
        g_live_aim_x.store(aim_x, std::memory_order_relaxed);
        g_live_aim_y.store(aim_y, std::memory_order_relaxed);
        g_live_aim_z.store(aim_z, std::memory_order_relaxed);
        g_have_aim.store(true, std::memory_order_relaxed);
        g_last_arm_ms.store(now_ms(), std::memory_order_relaxed);

        restore_position_spoof();

        char msg[96];
        uintptr_t cap_e = 0, cap_f = 0;
        if (g_data && connected())
        {
            cap_e = Driver->Read<uintptr_t>(g_data + k_off_cap_r8);
            cap_f = Driver->Read<uintptr_t>(g_data + k_off_cap_r9);
        }
        snprintf(msg, sizeof(msg), "aim r8=%llX r9=%llX",
            static_cast<unsigned long long>(cap_e), static_cast<unsigned long long>(cap_f));
        set_status(msg);
    }

    void Passthrough()
    {
        if (should_redirect(g_live_prim.load(std::memory_order_relaxed)))
            return;
        clear_hook_flag();
        g_have_aim.store(false, std::memory_order_relaxed);
        g_live_prim.store(0, std::memory_order_relaxed);
        restore_position_spoof();
    }

}

#pragma optimize("", on)