// ============================================================
//  Dusk Launcher
//  Stage 3: key gate, glass card, update flow.
// ============================================================
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <windowsx.h>
#include <dwmapi.h>
#include <d3d11.h>
#include <shellapi.h>
#include <string>
#include <cstdio>
#include <cstring>
#include <cmath>
#include <thread>
#include <mutex>
#include <atomic>

#include "imgui.h"
#include "imgui_impl_win32.h"
#include "imgui_impl_dx11.h"
#include "update.h"
#include "auth.h"

#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "dxgi.lib")
#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "shell32.lib")

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND, UINT, WPARAM, LPARAM);

namespace {

    constexpr int   kW = 520;
    constexpr int   kH = 300;
    constexpr char  kWordmark[] = "dusk";
    constexpr float kAssetBytes = 11163035.f;
    constexpr float kKeyWidth = 320.f;
    constexpr float kKeyHeight = 44.f;

    const ImU32 c_tint = IM_COL32(13, 14, 18, 205);
    const ImU32 c_border = IM_COL32(255, 255, 255, 38);
    const ImU32 c_hi = IM_COL32(255, 255, 255, 26);
    const ImU32 c_accent = IM_COL32(78, 220, 199, 255);
    const ImU32 c_text = IM_COL32(246, 248, 251, 255);
    const ImU32 c_muted = IM_COL32(166, 173, 184, 255);
    const ImU32 c_track = IM_COL32(255, 255, 255, 26);
    const ImU32 c_error = IM_COL32(238, 110, 110, 255);

    enum State { StKey, StChecking, StDownloading, StVerifying, StLaunching, StError };

    std::mutex         g_mu;
    State              g_state = StKey;
    char               g_status[128] = "Enter your key";
    std::atomic<float> g_progress{ 0.f };
    std::atomic<bool>  g_done{ false };
    bool               g_started = false;

    char   g_keybuf[64] = "";
    bool   g_keyActive = false;
    bool   g_selAll = false;
    ImVec2 g_boxMin{};
    ImVec2 g_boxMax{};
    std::string g_key;

    ImVec2 g_resetMin{};
    ImVec2 g_resetMax{};
    std::atomic<bool> g_resetting{ false };

    ID3D11Device* g_dev = nullptr;
    ID3D11DeviceContext* g_ctx = nullptr;
    IDXGISwapChain* g_swap = nullptr;
    ID3D11RenderTargetView* g_rtv = nullptr;
    HWND                    g_hwnd = nullptr;
    UINT                    g_swapFlags = 0;
    bool                    g_occluded = false;

    ImFont* g_font = nullptr;
    ImFont* g_fontBig = nullptr;

    struct ACCENTPOLICY { int state; int flags; int color; int anim; };
    struct WINCOMPATTRDATA { int attr; PVOID data; ULONG size; };

    void EnableGlass(HWND h)
    {
        const BOOL dark = TRUE;
        DwmSetWindowAttribute(h, 20, &dark, sizeof(dark));

        const int corner = 2;
        DwmSetWindowAttribute(h, 33, &corner, sizeof(corner));

        MARGINS m{ -1, -1, -1, -1 };
        DwmExtendFrameIntoClientArea(h, &m);

        using Fn = BOOL(WINAPI*)(HWND, WINCOMPATTRDATA*);
        auto fn = (Fn)GetProcAddress(GetModuleHandleW(L"user32.dll"), "SetWindowCompositionAttribute");
        if (!fn) return;

        ACCENTPOLICY policy{};
        policy.state = 4;
        policy.color = 0x8C0D0E12;
        WINCOMPATTRDATA data{ 19, &policy, sizeof(policy) };
        fn(h, &data);
    }

    void SetState(State s, const char* text)
    {
        std::lock_guard<std::mutex> lock(g_mu);
        g_state = s;
        if (text) std::snprintf(g_status, sizeof(g_status), "%s", text);
    }

    State GetState(char* out, size_t outLen)
    {
        std::lock_guard<std::mutex> lock(g_mu);
        if (out && outLen) std::snprintf(out, outLen, "%s", g_status);
        return g_state;
    }

    void CreateRT()
    {
        ID3D11Texture2D* back = nullptr;
        if (SUCCEEDED(g_swap->GetBuffer(0, IID_PPV_ARGS(&back))) && back)
        {
            g_dev->CreateRenderTargetView(back, nullptr, &g_rtv);
            back->Release();
        }
    }

    bool InitD3D()
    {
        if (!g_hwnd) return false;

        const D3D_FEATURE_LEVEL lvls[] = {
            D3D_FEATURE_LEVEL_11_0,
            D3D_FEATURE_LEVEL_10_1,
            D3D_FEATURE_LEVEL_10_0,
        };
        const D3D_DRIVER_TYPE drivers[] = {
            D3D_DRIVER_TYPE_HARDWARE,
            D3D_DRIVER_TYPE_WARP,
        };

        HRESULT last = E_FAIL;

        for (int pass = 0; pass < 2 && FAILED(last); ++pass)
        {
            const UINT flags = (pass == 0) ? DXGI_SWAP_CHAIN_FLAG_FRAME_LATENCY_WAITABLE_OBJECT : 0;

            for (D3D_DRIVER_TYPE dt : drivers)
            {
                DXGI_SWAP_CHAIN_DESC sd{};
                sd.BufferCount = 2;
                sd.BufferDesc.Width = 0;
                sd.BufferDesc.Height = 0;
                sd.BufferDesc.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
                sd.BufferDesc.RefreshRate.Numerator = 60;
                sd.BufferDesc.RefreshRate.Denominator = 1;
                sd.Flags = flags;
                sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
                sd.OutputWindow = g_hwnd;
                sd.SampleDesc.Count = 1;
                sd.Windowed = TRUE;
                sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

                D3D_FEATURE_LEVEL got{};
                last = D3D11CreateDeviceAndSwapChain(nullptr, dt, nullptr, 0,
                    lvls, _countof(lvls), D3D11_SDK_VERSION, &sd,
                    &g_swap, &g_dev, &got, &g_ctx);

                if (SUCCEEDED(last))
                {
                    g_swapFlags = flags;
                    CreateRT();
                    return g_rtv != nullptr;
                }
            }
        }

        wchar_t msg[160];
        std::swprintf(msg, 160, L"Failed to create D3D11 device.\n\nHRESULT 0x%08lX", (unsigned long)last);
        MessageBoxW(nullptr, msg, L"dusk", MB_ICONERROR);
        return false;
    }

    void CleanupD3D()
    {
        if (g_rtv) { g_rtv->Release(); g_rtv = nullptr; }
        if (g_swap) { g_swap->Release(); g_swap = nullptr; }
        if (g_ctx) { g_ctx->Release(); g_ctx = nullptr; }
        if (g_dev) { g_dev->Release(); g_dev = nullptr; }
    }

    void RunUpdate()
    {
        SetState(StChecking, "Checking key");

        std::string token;
        auth::Profile prof;
        const std::wstring keyErr = auth::Validate(g_key, token, prof);
        if (!keyErr.empty())
        {
            SetState(StError, upd::NarrowUtf8(keyErr).c_str());
            return;
        }

        if (auth::SaveProfile(prof))
            auth::FetchAvatar(prof.avatar_path, upd::RootDir() + L"\\avatar.png");

        SetState(StChecking, "Checking for updates");

        upd::Release rel;
        const upd::LatestResult lr = upd::LatestVersion(rel);

        if (lr != upd::LatestResult::Ok)
        {
            if (!upd::IsInstalled(upd::kLocalVersion))
            {
                SetState(StError, lr == upd::LatestResult::BadTag
                    ? "Malformed release tag" : "Update check failed");
                return;
            }
            SetState(StChecking, "Update check failed - launching installed build");
            rel.version = upd::kLocalVersion;
            rel.sha256.clear();
        }
        else if (!upd::IsNewer(rel.version, upd::kLocalVersion))
        {
            // Current or ahead: install what is compiled in. The served hash
            // only describes rel.version, so drop it unless they match.
            if (rel.version != upd::kLocalVersion) rel.sha256.clear();
            rel.version = upd::kLocalVersion;
        }

        upd::Progress p;
        p.onState = [](const wchar_t* s)
            {
                if (!s) return;
                if (wcscmp(s, L"Downloading") == 0) SetState(StDownloading, "Downloading update");
                else if (wcscmp(s, L"Verifying") == 0) SetState(StVerifying, "Verifying package");
                else if (wcscmp(s, L"Extracting") == 0) SetState(StVerifying, "Extracting");
                else if (wcscmp(s, L"Launching") == 0) SetState(StLaunching, "Launching");
            };
        p.onPercent = [](int kb)
            {
                float v = ((float)kb * 1024.f) / kAssetBytes;
                if (v > 1.f) v = 1.f;
                g_progress.store(v);
            };

        const std::wstring err = upd::InstallAndLaunch(rel, g_key, token, p);
        if (!err.empty())
        {
            SetState(StError, upd::NarrowUtf8(err).c_str());
            return;
        }

        SetState(StLaunching, "Launched");
        Sleep(900);
        g_done.store(true);
    }

    // Self-service rebind for a key that is locked to an older machine.
    void DoReset()
    {
        if (g_resetting.exchange(true)) return;

        std::thread([]()
            {
                std::string hwid;
                int left = 0;
                const std::wstring err = auth::ResetHwid(g_key, hwid, left);
                g_resetting.store(false);

                if (!err.empty())
                {
                    SetState(StError, upd::NarrowUtf8(err).c_str());
                    return;
                }

                char msg[64];
                std::snprintf(msg, sizeof(msg), "HWID reset - %d left", left);
                SetState(StChecking, msg);
                RunUpdate();
            }).detach();
    }

    void SubmitKey()
    {
        g_key.assign(g_keybuf);
        while (!g_key.empty() && g_key.back() == ' ') g_key.pop_back();
        if (g_key.empty()) return;
        auth::SaveKey(g_key);
        g_keyActive = false;
        g_selAll = false;
        SetState(StChecking, "Checking key");
        std::thread(RunUpdate).detach();
    }

    void PasteClipboard()
    {
        if (!OpenClipboard(g_hwnd)) return;
        HANDLE h = GetClipboardData(CF_TEXT);
        if (h)
        {
            const char* p = (const char*)GlobalLock(h);
            if (p)
            {
                if (g_selAll) { g_keybuf[0] = '\0'; g_selAll = false; }
                size_t n = std::strlen(g_keybuf);
                for (const char* c = p; *c && n < sizeof(g_keybuf) - 1; ++c)
                {
                    if (*c >= 32 && *c < 127) g_keybuf[n++] = *c;
                }
                g_keybuf[n] = '\0';
                GlobalUnlock(h);
            }
        }
        CloseClipboard();
    }

    LRESULT WINAPI WndProc(HWND h, UINT m, WPARAM w, LPARAM l)
    {
        if (m == WM_CHAR && g_keyActive)
        {
            if (w == 13) { SubmitKey(); return 0; }
            if (w == 8)
            {
                if (g_selAll) { g_keybuf[0] = '\0'; g_selAll = false; return 0; }
                const size_t n = std::strlen(g_keybuf);
                if (n) g_keybuf[n - 1] = '\0';
                return 0;
            }
            if (w >= 32 && w < 127)
            {
                if (g_selAll) { g_keybuf[0] = '\0'; g_selAll = false; }
                const size_t n = std::strlen(g_keybuf);
                if (n < sizeof(g_keybuf) - 1)
                {
                    g_keybuf[n] = (char)w;
                    g_keybuf[n + 1] = '\0';
                }
            }
            return 0;
        }

        if (m == WM_KEYDOWN && g_keyActive)
        {
            if (GetKeyState(VK_CONTROL) & 0x8000)
            {
                if (w == 'V') { PasteClipboard(); return 0; }
                if (w == 'A')
                {
                    g_selAll = g_keybuf[0] != '\0';
                    return 0;
                }
            }
            if (w == VK_DELETE)
            {
                if (g_selAll) { g_keybuf[0] = '\0'; g_selAll = false; }
                return 0;
            }
        }

        if (m == WM_LBUTTONDOWN)
        {
            const float mx = (float)GET_X_LPARAM(l);
            const float my = (float)GET_Y_LPARAM(l);
            if (mx >= g_boxMin.x && mx <= g_boxMax.x && my >= g_boxMin.y && my <= g_boxMax.y)
            {
                g_keyActive = true;
                return 0;
            }
            if (g_resetMax.x > g_resetMin.x &&
                mx >= g_resetMin.x && mx <= g_resetMax.x &&
                my >= g_resetMin.y && my <= g_resetMax.y)
            {
                DoReset();
                return 0;
            }
            g_keyActive = false;
            g_selAll = false;
            ReleaseCapture();
            SendMessageW(h, WM_NCLBUTTONDOWN, HTCAPTION, 0);
            return 0;
        }

        if (ImGui_ImplWin32_WndProcHandler(h, m, w, l))
            return true;

        switch (m)
        {
        case WM_SIZE:
            if (w != SIZE_MINIMIZED && g_dev && g_swap)
            {
                if (g_rtv) { g_rtv->Release(); g_rtv = nullptr; }
                g_swap->ResizeBuffers(0, (UINT)LOWORD(l), (UINT)HIWORD(l), DXGI_FORMAT_UNKNOWN, g_swapFlags);
                CreateRT();
            }
            return 0;
        case WM_SYSCOMMAND:
            if ((w & 0xfff0) == SC_KEYMENU) return 0;
            break;
        case WM_KEYDOWN:
            if (w == VK_ESCAPE) { PostQuitMessage(0); return 0; }
            break;
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
        }
        return DefWindowProcW(h, m, w, l);
    }

    void LoadFonts()
    {
        ImGuiIO& io = ImGui::GetIO();
        char dir[MAX_PATH]{};
        GetModuleFileNameA(nullptr, dir, MAX_PATH);
        std::string base(dir);
        const size_t cut = base.find_last_of("\\/");
        if (cut != std::string::npos)
            base.resize(cut + 1);

        char win[MAX_PATH]{};
        GetWindowsDirectoryA(win, MAX_PATH);

        const std::string regBundled = base + "assets\\fonts\\Inter-Regular.ttf";
        const std::string boldBundled = base + "assets\\fonts\\Inter-SemiBold.ttf";
        const std::string regSystem = std::string(win) + "\\Fonts\\segoeui.ttf";
        const std::string boldSystem = std::string(win) + "\\Fonts\\seguisb.ttf";

        auto load = [&](const std::string& path, float size) -> ImFont*
            {
                if (GetFileAttributesA(path.c_str()) == INVALID_FILE_ATTRIBUTES)
                    return nullptr;
                return io.Fonts->AddFontFromFileTTF(path.c_str(), size);
            };

        g_font = load(regBundled, 16.f);
        if (!g_font) g_font = load(regSystem, 16.f);

        g_fontBig = load(boldBundled, 36.f);
        if (!g_fontBig) g_fontBig = load(boldSystem, 36.f);

        if (!g_font) g_font = io.Fonts->AddFontDefault();
        if (!g_fontBig) g_fontBig = g_font;
    }

    void CenterText(ImDrawList* dl, float width, ImFont* f, float size, float y, ImU32 col, const char* txt)
    {
        const ImVec2 sz = f->CalcTextSizeA(size, FLT_MAX, 0.f, txt);
        dl->AddText(f, size, ImVec2((width - sz.x) * 0.5f, y), col, txt);
    }

    void GlowWordmark(ImDrawList* dl, float cx, float y)
    {
        const ImVec2 sz = g_fontBig->CalcTextSizeA(36.f, FLT_MAX, 0.f, kWordmark);
        const float x = cx - sz.x * 0.5f;
        for (int r = 7; r >= 1; --r)
        {
            const ImU32 c = (c_accent & 0x00FFFFFFu) | ((ImU32)(7 * (8 - r)) << 24);
            const float d = (float)r * 0.7f;
            dl->AddText(g_fontBig, 36.f, ImVec2(x + d, y + d), c, kWordmark);
            dl->AddText(g_fontBig, 36.f, ImVec2(x - d, y - d), c, kWordmark);
        }
        dl->AddText(g_fontBig, 36.f, ImVec2(x, y), c_accent, kWordmark);
    }

    void Draw()
    {
        char status[128]{};
        const State st = GetState(status, sizeof(status));
        const float prog = g_progress.load();

        const float ww = ImGui::GetWindowWidth();
        const float wh = ImGui::GetWindowHeight();
        const ImVec2 o(0.f, 0.f);
        const ImVec2 b(ww, wh);

        g_resetMin = ImVec2(0.f, 0.f);
        g_resetMax = ImVec2(0.f, 0.f);

        ImDrawList* dl = ImGui::GetWindowDrawList();

        dl->AddRectFilled(o, b, c_tint, 16.f);
        dl->AddRectFilledMultiColor(ImVec2(1.f, 1.f), ImVec2(ww - 1.f, wh * 0.55f),
            IM_COL32(255, 255, 255, 12), IM_COL32(255, 255, 255, 12),
            IM_COL32(255, 255, 255, 0), IM_COL32(255, 255, 255, 0));
        dl->AddRectFilled(o, ImVec2(ww, 1.f), c_hi, 16.f, ImDrawFlags_RoundCornersTop);
        dl->AddRect(o, b, c_border, 16.f, 0, 1.f);

        if (st == StKey)
        {
            GlowWordmark(dl, ww * 0.5f, 44.f);

            dl->AddRectFilled(ImVec2(ww * 0.5f - 30.f, 96.f), ImVec2(ww * 0.5f + 30.f, 98.f),
                IM_COL32(78, 220, 199, 110), 1.f);

            CenterText(dl, ww, g_font, 13.f, 112.f, c_muted, "paste your key to continue");

            const float bx = (ww - kKeyWidth) * 0.5f;
            const float by = 148.f;
            g_boxMin = ImVec2(bx, by);
            g_boxMax = ImVec2(bx + kKeyWidth, by + kKeyHeight);

            dl->AddRectFilled(g_boxMin, g_boxMax,
                g_keyActive ? IM_COL32(255, 255, 255, 30) : IM_COL32(255, 255, 255, 16), 9.f);
            dl->AddRect(g_boxMin, g_boxMax,
                g_keyActive ? c_accent : c_border, 9.f, 0, 1.f);

            const float tx = bx + 14.f;
            const float ty = by + 13.f;

            if (g_selAll && g_keybuf[0])
            {
                const ImVec2 ts = g_font->CalcTextSizeA(16.f, FLT_MAX, 0.f, g_keybuf);
                dl->AddRectFilled(ImVec2(tx - 2.f, ty - 2.f), ImVec2(tx + ts.x + 2.f, ty + 19.f),
                    IM_COL32(78, 220, 199, 70), 3.f);
            }

            if (g_keybuf[0])
                dl->AddText(g_font, 16.f, ImVec2(tx, ty), c_text, g_keybuf);
            else
                dl->AddText(g_font, 16.f, ImVec2(tx, ty), IM_COL32(120, 127, 138, 210), "dusk-xxxx-xxxx-xxxx");

            if (g_keyActive && !g_selAll && std::fmod(ImGui::GetTime(), 1.0) < 0.5)
            {
                const ImVec2 ts = g_font->CalcTextSizeA(16.f, FLT_MAX, 0.f, g_keybuf);
                const float cx = tx + ts.x + 1.f;
                dl->AddLine(ImVec2(cx, ty), ImVec2(cx, ty + 18.f), c_text, 1.f);
            }

            CenterText(dl, ww, g_font, 12.f, 208.f, c_muted,
                "ctrl+a select   ·   ctrl+v paste   ·   enter continue   ·   esc close");
            return;
        }

        CenterText(dl, ww, g_fontBig, 30.f, 42.f, c_accent, kWordmark);

        const ImU32 col = (st == StError) ? c_error : c_text;
        CenterText(dl, ww, g_font, 16.f, 132.f, col, status);

        if (st == StError)
        {
            CenterText(dl, ww, g_font, 12.f, 158.f, c_muted, "press esc to close");

            if (std::strcmp(status, "hwid mismatch") == 0)
            {
                const char* label = g_resetting.load()
                    ? "resetting..." : "this is a new machine - reset HWID";

                const ImVec2 sz = g_font->CalcTextSizeA(13.f, FLT_MAX, 0.f, label);
                const float lx = (ww - sz.x) * 0.5f;
                const float ly = 180.f;

                g_resetMin = ImVec2(lx, ly - 2.f);
                g_resetMax = ImVec2(lx + sz.x, ly + 17.f);

                dl->AddText(g_font, 13.f, ImVec2(lx, ly), c_accent, label);
                dl->AddLine(ImVec2(lx, ly + 16.f), ImVec2(lx + sz.x, ly + 16.f), c_accent, 1.f);
            }
        }

        const float bw = 280.f;
        const float bx = (ww - bw) * 0.5f;
        dl->AddRectFilled(ImVec2(bx, 214.f), ImVec2(bx + bw, 218.f), c_track, 2.f);
        if (prog > 0.f)
            dl->AddRectFilled(ImVec2(bx, 214.f), ImVec2(bx + bw * prog, 218.f), c_accent, 2.f);
    }

}

int WINAPI WinMain(HINSTANCE inst, HINSTANCE, LPSTR, int)
{
    ImGui_ImplWin32_EnableDpiAwareness();

    WNDCLASSEXW wc{ sizeof(wc) };
    wc.style = CS_CLASSDC;
    wc.lpfnWndProc = WndProc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.lpszClassName = L"dusk_launcher";
    RegisterClassExW(&wc);

    const int sw = GetSystemMetrics(SM_CXSCREEN);
    const int sh = GetSystemMetrics(SM_CYSCREEN);
    g_hwnd = CreateWindowExW(WS_EX_LAYERED, wc.lpszClassName, L"dusk",
        WS_POPUP, (sw - kW) / 2, (sh - kH) / 2, kW, kH, nullptr, nullptr, inst, nullptr);

    if (g_hwnd)
    {
        EnableGlass(g_hwnd);
        SetLayeredWindowAttributes(g_hwnd, 0, 255, LWA_ALPHA);
    }

    if (!InitD3D())
        return 1;

    ShowWindow(g_hwnd, SW_SHOW);
    UpdateWindow(g_hwnd);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGui::GetIO().IniFilename = nullptr;
    ImGui::StyleColorsDark();
    ImGui::GetStyle().WindowRounding = 0.f;
    ImGui_ImplWin32_Init(g_hwnd);
    ImGui_ImplDX11_Init(g_dev, g_ctx);
    LoadFonts();

    g_key = auth::LoadKey();
    if (!g_key.empty())
    {
        std::snprintf(g_keybuf, sizeof(g_keybuf), "%s", g_key.c_str());
        g_started = true;
        std::thread(RunUpdate).detach();
    }

    MSG msg{};
    while (msg.message != WM_QUIT)
    {
        if (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE))
        {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
            continue;
        }

        if (g_occluded && g_swap->Present(0, DXGI_PRESENT_TEST) == DXGI_STATUS_OCCLUDED)
        {
            Sleep(10);
            continue;
        }
        g_occluded = false;

        if (g_done.load())
        {
            PostQuitMessage(0);
            break;
        }

        ImGui_ImplDX11_NewFrame();
        ImGui_ImplWin32_NewFrame();
        ImGui::NewFrame();

        ImGui::SetNextWindowPos(ImVec2(0, 0));
        ImGui::SetNextWindowSize(ImVec2((float)kW, (float)kH));
        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0, 0));
        ImGui::Begin("##root", nullptr,
            ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove |
            ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoBringToFrontOnFocus |
            ImGuiWindowFlags_NoBackground);
        Draw();
        ImGui::End();
        ImGui::PopStyleVar();

        ImGui::Render();
        const float clear[4] = { 0.f, 0.f, 0.f, 0.f };
        g_ctx->OMSetRenderTargets(1, &g_rtv, nullptr);
        g_ctx->ClearRenderTargetView(g_rtv, clear);
        ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());

        if (g_swap->Present(1, 0) == DXGI_STATUS_OCCLUDED)
            g_occluded = true;
    }

    ImGui_ImplDX11_Shutdown();
    ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();
    CleanupD3D();
    if (g_hwnd) DestroyWindow(g_hwnd);
    UnregisterClassW(wc.lpszClassName, inst);
    return 0;
}