#include "update.h"
#include <windows.h>
#include <winhttp.h>
#include <bcrypt.h>
#include <shlobj.h>
#include <vector>
#include <string>

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")

namespace {

    constexpr wchar_t kHost[] = L"dusk-api.duskdev.workers.dev";
    constexpr wchar_t kExeName[] = L"Dusk.exe";

    // Response ceilings. The version blob is a few hundred bytes; the package
    // is ~11 MB today, so 96 MB is generous without being unbounded.
    constexpr size_t kVersionCap = 64u * 1024u;
    constexpr size_t kPackageCap = 96u * 1024u * 1024u;

    std::wstring Widen(const std::string& s)
    {
        if (s.empty()) return {};
        int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
        std::wstring w((size_t)n, L'\0');
        MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), n);
        return w;
    }

    std::string Narrow(const std::wstring& w)
    {
        if (w.empty()) return {};
        int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
        std::string s((size_t)n, '\0');
        WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), s.data(), n, nullptr, nullptr);
        return s;
    }

    std::string Lower(std::string s)
    {
        for (char& c : s) if (c >= 'A' && c <= 'F') c = (char)(c - 'A' + 'a');
        return s;
    }

    // Directory the running module lives in, without trailing slash.
    std::wstring OwnDir()
    {
        wchar_t buf[MAX_PATH]{};
        if (!GetModuleFileNameW(nullptr, buf, MAX_PATH)) return {};
        std::wstring p = buf;
        const size_t cut = p.find_last_of(L"\\/");
        if (cut == std::wstring::npos) return {};
        p.resize(cut);
        return p;
    }

    // Value of "field":"..." in a small flat JSON body.
    std::string JsonStr(const std::string& body, const char* field)
    {
        const std::string key = std::string("\"") + field + "\":\"";
        size_t p = body.find(key);
        if (p == std::string::npos) return {};
        p += key.size();
        const size_t e = body.find('"', p);
        if (e == std::string::npos) return {};
        return body.substr(p, e - p);
    }

    struct Http
    {
        HINTERNET session{};
        HINTERNET connect{};

        ~Http()
        {
            if (connect) WinHttpCloseHandle(connect);
            if (session) WinHttpCloseHandle(session);
        }

        bool Open()
        {
            session = WinHttpOpen(L"dusk-launcher/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
            if (!session) return false;
            connect = WinHttpConnect(session, kHost, INTERNET_DEFAULT_HTTPS_PORT, 0);
            return connect != nullptr;
        }

        HINTERNET Send(const std::wstring& path, DWORD& status, std::wstring& finalUrl,
            const std::wstring& bearer = {})
        {
            HINTERNET req = WinHttpOpenRequest(connect, L"GET", path.c_str(), nullptr,
                WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                WINHTTP_FLAG_SECURE);
            if (!req) return nullptr;

            DWORD policy = WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS;
            WinHttpSetOption(req, WINHTTP_OPTION_REDIRECT_POLICY, &policy, sizeof(policy));

            std::wstring headers;
            if (!bearer.empty())
                headers = L"Authorization: Bearer " + bearer + L"\r\n";

            if (!WinHttpSendRequest(req,
                headers.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : headers.c_str(),
                headers.empty() ? 0 : (DWORD)-1L, nullptr, 0, 0, 0) ||
                !WinHttpReceiveResponse(req, nullptr))
            {
                WinHttpCloseHandle(req);
                return nullptr;
            }

            DWORD len = sizeof(status);
            WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                WINHTTP_HEADER_NAME_BY_INDEX, &status, &len, WINHTTP_NO_HEADER_INDEX);

            wchar_t url[2048]{};
            len = sizeof(url);
            if (WinHttpQueryOption(req, WINHTTP_OPTION_URL, url, &len))
                finalUrl = url;

            return req;
        }
    };

    bool ReadAll(HINTERNET req, std::vector<unsigned char>& out,
        const upd::Progress* progress = nullptr, size_t cap = 8u * 1024u * 1024u)
    {
        std::vector<unsigned char> chunk(65536);
        unsigned long long total = 0;
        for (;;)
        {
            DWORD read = 0;
            if (!WinHttpReadData(req, chunk.data(), (DWORD)chunk.size(), &read)) return false;
            if (read == 0) break;
            total += read;
            if (total > cap) return false;
            out.insert(out.end(), chunk.begin(), chunk.begin() + read);
            if (progress && progress->onPercent) progress->onPercent((int)(total / 1024));
        }
        return true;
    }

    // Every central-directory name must stay inside the extraction folder.
    // tar.exe follows whatever the zip says; "../" or "C:\" would escape.
    bool ZipEntriesSafe(const std::vector<unsigned char>& zip)
    {
        if (zip.size() < 22) return false;

        const size_t floor = zip.size() > 65557 ? zip.size() - 65557 : 0;
        size_t eocd = std::string::npos;
        for (size_t i = zip.size() - 22;; --i)
        {
            if (zip[i] == 0x50 && zip[i + 1] == 0x4b && zip[i + 2] == 0x05 && zip[i + 3] == 0x06)
            {
                eocd = i;
                break;
            }
            if (i == floor) break;
        }
        if (eocd == std::string::npos) return false;

        auto u16 = [&](size_t p) -> unsigned {
            return (unsigned)zip[p] | ((unsigned)zip[p + 1] << 8);
            };
        auto u32 = [&](size_t p) -> size_t {
            return (size_t)zip[p] | ((size_t)zip[p + 1] << 8) |
                ((size_t)zip[p + 2] << 16) | ((size_t)zip[p + 3] << 24);
            };

        const unsigned count = u16(eocd + 10);
        size_t p = u32(eocd + 16);
        if (p >= zip.size()) return false;

        for (unsigned i = 0; i < count; ++i)
        {
            if (p + 46 > zip.size()) return false;
            if (!(zip[p] == 0x50 && zip[p + 1] == 0x4b && zip[p + 2] == 0x01 && zip[p + 3] == 0x02))
                return false;

            const unsigned nameLen = u16(p + 28);
            const unsigned extraLen = u16(p + 30);
            const unsigned cmtLen = u16(p + 32);
            const size_t nameOff = p + 46;
            if (nameOff + nameLen > zip.size()) return false;

            if (nameLen)
            {
                const char* n = (const char*)zip.data() + nameOff;
                if (n[0] == '/' || n[0] == '\\') return false;
                if (nameLen > 1 && n[1] == ':') return false;
                for (unsigned k = 0; k + 1 < nameLen; ++k)
                    if (n[k] == '.' && n[k + 1] == '.') return false;
            }

            p = nameOff + nameLen + extraLen + cmtLen;
        }
        return true;
    }

    std::string Sha256Hex(const std::vector<unsigned char>& data)
    {
        BCRYPT_ALG_HANDLE alg{};
        BCRYPT_HASH_HANDLE hash{};
        std::string hex;
        DWORD objLen = 0, hashLen = 0, done = 0;
        std::vector<unsigned char> obj, digest(32);

        if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) return hex;
        BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&objLen, sizeof(objLen), &done, 0);
        BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, (PUCHAR)&hashLen, sizeof(hashLen), &done, 0);
        obj.resize(objLen);
        digest.resize(hashLen);

        if (BCryptCreateHash(alg, &hash, obj.data(), objLen, nullptr, 0, 0) >= 0)
        {
            BCryptHashData(hash, (PUCHAR)data.data(), (ULONG)data.size(), 0);
            BCryptFinishHash(hash, digest.data(), hashLen, 0);
            BCryptDestroyHash(hash);

            static const char* kHex = "0123456789abcdef";
            for (unsigned char b : digest)
            {
                hex.push_back(kHex[b >> 4]);
                hex.push_back(kHex[b & 0xF]);
            }
        }
        BCryptCloseAlgorithmProvider(alg, 0);
        return hex;
    }

    bool CreateDirs(const std::wstring& path)
    {
        return CreateDirectoryW(path.c_str(), nullptr) || GetLastError() == ERROR_ALREADY_EXISTS;
    }

    bool RunHidden(const std::wstring& cmd)
    {
        STARTUPINFOW si{ sizeof(si) };
        PROCESS_INFORMATION pi{};
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;
        std::wstring mutableCmd = cmd;
        if (!CreateProcessW(nullptr, mutableCmd.data(), nullptr, nullptr, FALSE,
            CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi))
            return false;
        WaitForSingleObject(pi.hProcess, 120000);
        DWORD code = 1;
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return code == 0;
    }

} // namespace

std::string upd::NarrowUtf8(const std::wstring& w) { return Narrow(w); }

std::wstring upd::RootDir()
{
    PWSTR base = nullptr;
    std::wstring root;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &base)))
    {
        root = base;
        root += L"\\dusk";
    }
    CoTaskMemFree(base);
    return root;
}

bool upd::IsNewer(const std::string& remote, const std::string& local)
{
    size_t ri = 0, li = 0;
    for (;;)
    {
        if (ri >= remote.size() && li >= local.size()) return false;

        const size_t rd = remote.find('.', ri);
        const size_t ld = local.find('.', li);

        const int r = ri < remote.size()
            ? atoi(remote.substr(ri, rd == std::string::npos ? std::string::npos : rd - ri).c_str())
            : 0;
        const int l = li < local.size()
            ? atoi(local.substr(li, ld == std::string::npos ? std::string::npos : ld - li).c_str())
            : 0;

        if (r != l) return r > l;

        if (rd == std::string::npos && ld == std::string::npos) return false;
        ri = rd == std::string::npos ? remote.size() : rd + 1;
        li = ld == std::string::npos ? local.size() : ld + 1;
    }
}

bool upd::IsSafeVersion(const std::string& v)
{
    if (v.empty() || v.size() > 32) return false;
    size_t parts = 0, digits = 0;
    for (char c : v)
    {
        if (c == '.')
        {
            if (digits == 0) return false;
            if (++parts > 3) return false;
            digits = 0;
            continue;
        }
        if (c < '0' || c > '9') return false;
        if (++digits > 3) return false;
    }
    return digits > 0;
}

bool upd::IsHash(const std::string& h)
{
    if (h.size() != 64) return false;
    for (char c : h)
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    return true;
}

upd::LatestResult upd::LatestVersion(Release& out)
{
    out.version.clear();
    out.sha256.clear();

    Http http;
    if (!http.Open()) return LatestResult::Failed;

    DWORD status = 0;
    std::wstring finalUrl;
    HINTERNET req = http.Send(L"/v1/version", status, finalUrl);
    if (!req) return LatestResult::Failed;

    std::vector<unsigned char> body;
    const bool read = ReadAll(req, body, nullptr, kVersionCap);
    WinHttpCloseHandle(req);

    if (!read || status != 200) return LatestResult::Failed;

    const std::string s(body.begin(), body.end());
    if (s.find("\"ok\":true") == std::string::npos) return LatestResult::Failed;

    out.version = JsonStr(s, "v");
    out.sha256 = Lower(JsonStr(s, "sha256"));

    if (!IsSafeVersion(out.version)) return LatestResult::BadTag;
    if (!IsHash(out.sha256)) return LatestResult::BadTag;
    return LatestResult::Ok;
}

bool upd::IsInstalled(const std::string& version)
{
    const std::wstring dir = RootDir() + L"\\versions\\" + Widen(version);
    return GetFileAttributesW((dir + L"\\" + kExeName).c_str()) != INVALID_FILE_ATTRIBUTES &&
        GetFileAttributesW((dir + L"\\.ok").c_str()) != INVALID_FILE_ATTRIBUTES;
}

bool upd::NewestInstalled(std::string& out)
{
    const std::wstring root = RootDir() + L"\\versions";
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((root + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return false;

    bool any = false;
    std::string best;
    do
    {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        const std::string v = NarrowUtf8(fd.cFileName);
        if (!IsSafeVersion(v) || !IsInstalled(v)) continue;
        if (!any || IsNewer(v, best))
        {
            best = v;
            any = true;
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);

    if (any) out = best;
    return any;
}
std::wstring upd::InstallAndLaunch(const Release& rel, const Progress& progress)
{
    const std::wstring dir = RootDir() + L"\\versions\\" + Widen(rel.version);
    const std::wstring exe = dir + L"\\" + kExeName;
    const std::wstring okPath = dir + L"\\.ok";

    if (IsInstalled(rel.version))
    {
        if (progress.onState) progress.onState(L"Launching");
        goto launch;
    }

    {
        const std::wstring versionsRoot = RootDir() + L"\\versions";
        CreateDirs(RootDir());
        CreateDirs(versionsRoot);
        if (!CreateDirs(dir)) return L"Cannot create install folder";

        if (progress.onState) progress.onState(L"Downloading");
        Http http;
        if (!http.Open()) return L"Network unavailable";

        std::vector<unsigned char> zip;
        {
            DWORD status = 0;
            std::wstring finalUrl;
            HINTERNET req = http.Send(L"/v1/package", status, finalUrl);
            if (!req) return L"Download failed";
            if (status != 200) { WinHttpCloseHandle(req); return L"Download failed"; }
            bool ok = ReadAll(req, zip, &progress, kPackageCap);
            WinHttpCloseHandle(req);
            if (!ok || zip.empty()) return L"Download failed";
        }

        if (!rel.sha256.empty())
        {
            if (progress.onState) progress.onState(L"Verifying");
            if (Sha256Hex(zip) != rel.sha256) return L"Hash mismatch";
        }

        if (!ZipEntriesSafe(zip)) return L"Package layout rejected";

        if (progress.onState) progress.onState(L"Extracting");
        const std::wstring zipPath = RootDir() + L"\\staging.zip";
        {
            HANDLE h = CreateFileW(zipPath.c_str(), GENERIC_WRITE, 0, nullptr,
                CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (h == INVALID_HANDLE_VALUE) return L"Cannot write staging file";
            DWORD written = 0;
            WriteFile(h, zip.data(), (DWORD)zip.size(), &written, nullptr);
            CloseHandle(h);
        }

        // Any existing sentinel is stale from here on: a failed extract must not
        // leave the fast path believing this folder is good.
        DeleteFileW(okPath.c_str());

        wchar_t sys[MAX_PATH]{};
        GetSystemDirectoryW(sys, MAX_PATH);
        const std::wstring tar = std::wstring(sys) + L"\\tar.exe";
        if (!RunHidden(L"\"" + tar + L"\" -xf \"" + zipPath + L"\" -C \"" + dir + L"\""))
        {
            DeleteFileW(zipPath.c_str());
            return L"Extraction failed";
        }
        DeleteFileW(zipPath.c_str());

        if (GetFileAttributesW(exe.c_str()) == INVALID_FILE_ATTRIBUTES)
            return L"Dusk.exe missing from package";

        {
            HANDLE ok = CreateFileW(okPath.c_str(), GENERIC_WRITE, 0, nullptr,
                CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (ok != INVALID_HANDLE_VALUE) CloseHandle(ok);
        }
    }

launch:
    {
        STARTUPINFOW si{ sizeof(si) };
        PROCESS_INFORMATION pi{};
        if (!CreateProcessW(exe.c_str(), nullptr, nullptr, nullptr, FALSE, 0, nullptr, dir.c_str(), &si, &pi))
            return L"Launch failed";
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    CleanOldVersions(rel.version);
    return {};
}

void upd::CleanOldVersions(const std::string& keep)
{
    const std::wstring root = RootDir() + L"\\versions";
    const std::wstring self = OwnDir();
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((root + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;

    do
    {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        if (_stricmp(Narrow(fd.cFileName).c_str(), keep.c_str()) == 0) continue;

        // Never try to remove the folder we are executing from; the running
        // image cannot be deleted and would leave a stranded directory.
        const std::wstring candidate = root + L"\\" + fd.cFileName;
        if (!self.empty() && _wcsicmp(candidate.c_str(), self.c_str()) == 0) continue;

        RunHidden(L"cmd.exe /c rmdir /s /q \"" + candidate + L"\"");
    } while (FindNextFileW(h, &fd));

    FindClose(h);
}
