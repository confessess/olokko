#include "auth.h"
#include "update.h"
#include <windows.h>
#include <winhttp.h>
#include <bcrypt.h>
#include <vector>
#include <string>

#include "../Source/Shared/pubkey.h"

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")

namespace {

    constexpr wchar_t kHost[] = L"dusk-api.duskdev.workers.dev";
    constexpr wchar_t kPath[] = L"/v1/validate";
    constexpr wchar_t kResetPath[] = L"/v1/reset";

    const char* kHex = "0123456789abcdef";

    std::string Hex(const unsigned char* p, size_t n)
    {
        std::string s;
        for (size_t i = 0; i < n; ++i)
        {
            s.push_back(kHex[p[i] >> 4]);
            s.push_back(kHex[p[i] & 0xF]);
        }
        return s;
    }

    bool Sha256(const unsigned char* data, size_t len, unsigned char out[32])
    {
        BCRYPT_ALG_HANDLE alg{};
        BCRYPT_HASH_HANDLE h{};
        DWORD objLen = 0, done = 0;
        std::vector<unsigned char> obj;

        if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) return false;
        BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&objLen, sizeof(objLen), &done, 0);
        obj.resize(objLen);

        bool ok = BCryptCreateHash(alg, &h, obj.data(), objLen, nullptr, 0, 0) >= 0;
        if (ok)
        {
            BCryptHashData(h, (PUCHAR)data, (ULONG)len, 0);
            ok = BCryptFinishHash(h, out, 32, 0) >= 0;
            BCryptDestroyHash(h);
        }
        BCryptCloseAlgorithmProvider(alg, 0);
        return ok;
    }

    std::string Base64Decode(const std::string& in)
    {
        static int map[256];
        static bool init = false;
        if (!init)
        {
            for (int i = 0; i < 256; ++i) map[i] = -1;
            const char* a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            for (int i = 0; i < 64; ++i) map[(unsigned char)a[i]] = i;
            init = true;
        }

        std::string out;
        int val = 0, bits = -8;
        for (unsigned char c : in)
        {
            if (map[c] < 0) continue;
            val = (val << 6) + map[c];
            bits += 6;
            if (bits >= 0)
            {
                out.push_back((char)((val >> bits) & 0xFF));
                bits -= 8;
            }
        }
        return out;
    }

    std::string JsonStr(const std::string& body, const char* field)
    {
        const std::string needle = std::string("\"") + field + "\":\"";
        size_t p = body.find(needle);
        if (p == std::string::npos) return {};
        p += needle.size();
        size_t e = body.find('"', p);
        if (e == std::string::npos) return {};
        return body.substr(p, e - p);
    }

    long long JsonNum(const std::string& body, const char* field)
    {
        const std::string needle = std::string("\"") + field + "\":";
        size_t p = body.find(needle);
        if (p == std::string::npos) return 0;
        p += needle.size();
        while (p < body.size() && (body[p] == ' ' || body[p] == '"')) ++p;
        long long v = 0;
        while (p < body.size() && body[p] >= '0' && body[p] <= '9')
            v = v * 10 + (body[p++] - '0');
        return v;
    }

    std::wstring Widen(const std::string& s)
    {
        if (s.empty()) return {};
        int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
        std::wstring w((size_t)n, L'\0');
        MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), n);
        return w;
    }

    std::wstring KeyPath()
    {
        return upd::RootDir() + L"\\key.txt";
    }

    // SMBIOS string #idx (1-based) from the table that follows the structure at off.
    std::string SmbString(const std::vector<unsigned char>& buf, size_t off, size_t len,
        unsigned char idx)
    {
        if (idx == 0) return {};
        size_t p = off + len;
        for (unsigned char i = 1; i < idx; ++i)
        {
            while (p < buf.size() && buf[p] != 0) ++p;
            if (p >= buf.size()) return {};
            ++p;
        }
        std::string s;
        while (p < buf.size() && buf[p] != 0) s.push_back((char)buf[p++]);
        return s;
    }

    // Shared POST. Returns false only when the request never completed.
    bool Post(const wchar_t* path, const std::string& body, DWORD& status, std::string& response)
    {
        status = 0;

        HINTERNET session = WinHttpOpen(L"dusk-launcher/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (!session) return false;

        DWORD prot = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
        WinHttpSetOption(session, WINHTTP_OPTION_SECURE_PROTOCOLS, &prot, sizeof(prot));
        WinHttpSetTimeouts(session, 5000, 5000, 10000, 10000);

        HINTERNET conn = WinHttpConnect(session, kHost, INTERNET_DEFAULT_HTTPS_PORT, 0);
        if (!conn) { WinHttpCloseHandle(session); return false; }

        HINTERNET req = WinHttpOpenRequest(conn, L"POST", path, nullptr,
            WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
        if (!req)
        {
            WinHttpCloseHandle(conn);
            WinHttpCloseHandle(session);
            return false;
        }

        const wchar_t* hdr = L"content-type: application/json\r\n";
        bool sent = WinHttpSendRequest(req, hdr, (DWORD)-1L, (LPVOID)body.data(),
            (DWORD)body.size(), (DWORD)body.size(), 0) && WinHttpReceiveResponse(req, nullptr);

        if (sent)
        {
            DWORD len = sizeof(status);
            WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                WINHTTP_HEADER_NAME_BY_INDEX, &status, &len, WINHTTP_NO_HEADER_INDEX);

            std::vector<char> chunk(4096);
            for (;;)
            {
                DWORD read = 0;
                if (!WinHttpReadData(req, chunk.data(), (DWORD)chunk.size(), &read) || read == 0)
                    break;
                response.append(chunk.data(), read);
                if (response.size() > 8192) break;
            }
        }

        WinHttpCloseHandle(req);
        WinHttpCloseHandle(conn);
        WinHttpCloseHandle(session);
        return sent;
    }

} // namespace

std::string auth::LoadKey()
{
    std::string key;
    HANDLE h = CreateFileW(KeyPath().c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return key;

    char buf[128]{};
    DWORD read = 0;
    if (ReadFile(h, buf, sizeof(buf) - 1, &read, nullptr))
    {
        key.assign(buf, read);
        while (!key.empty() && (key.back() == '\r' || key.back() == '\n' || key.back() == ' '))
            key.pop_back();
        while (!key.empty() && key.front() == ' ')
            key.erase(key.begin());
    }
    CloseHandle(h);
    return key;
}

bool auth::SaveKey(const std::string& key)
{
    CreateDirectoryW(upd::RootDir().c_str(), nullptr);
    HANDLE h = CreateFileW(KeyPath().c_str(), GENERIC_WRITE, 0, nullptr,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    WriteFile(h, key.data(), (DWORD)key.size(), &written, nullptr);
    CloseHandle(h);
    return written == key.size();
}

std::string auth::Hwid()
{
    std::vector<unsigned char> seed;

    DWORD serial = 0;
    if (GetVolumeInformationW(L"C:\\", nullptr, 0, &serial, nullptr, nullptr, nullptr, 0))
        seed.insert(seed.end(), (unsigned char*)&serial, (unsigned char*)&serial + 4);

    DWORD sz = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
    if (sz)
    {
        std::vector<unsigned char> buf(sz);
        if (GetSystemFirmwareTable('RSMB', 0, buf.data(), sz))
        {
            bool have_uuid = false;
            size_t off = 8;
            while (off + 4 <= buf.size())
            {
                const unsigned char type = buf[off];
                const unsigned char len = buf[off + 1];
                if (len < 4) break;

                if (type == 1 && len >= 25 && off + 24 <= buf.size() && !have_uuid)
                {
                    seed.insert(seed.end(), buf.begin() + off + 8, buf.begin() + off + 24);
                    have_uuid = true;
                }
                else if (type == 2 && len >= 8)
                {
                    const std::string bs = SmbString(buf, off, len, buf[off + 7]);
                    seed.insert(seed.end(), bs.begin(), bs.end());
                }

                size_t next = off + len;
                while (next + 1 < buf.size() && !(buf[next] == 0 && buf[next + 1] == 0)) ++next;
                off = next + 2;
            }
        }
    }

    if (seed.empty())
        seed.push_back('x');

    unsigned char digest[32]{};
    if (!Sha256(seed.data(), seed.size(), digest)) return "unknown";
    return Hex(digest, 32);
}

std::wstring auth::Validate(const std::string& key, std::string& outToken, auth::Profile& outProfile)
{
    outToken.clear();
    if (key.empty()) return L"No key";

    const std::string hwid = Hwid();

    unsigned char raw[16]{};
    BCryptGenRandom(nullptr, raw, sizeof(raw), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    const std::string nonce = Hex(raw, sizeof(raw));

    const std::string body =
        "{\"key\":\"" + key + "\",\"hwid\":\"" + hwid + "\",\"nonce\":\"" + nonce + "\"}";

    std::string response;
    DWORD status = 0;
    if (!Post(kPath, body, status, response)) return L"Network unavailable";
    if (status != 200) return L"Server error " + std::to_wstring(status);

    if (response.find("\"ok\":true") == std::string::npos)
    {
        std::string err = JsonStr(response, "err");
        if (err.empty()) err = "Rejected";
        return Widen(err);
    }

    const long long exp = JsonNum(response, "exp");
    const std::string sig = Base64Decode(JsonStr(response, "sig"));
    if (exp <= 0 || sig.size() != 64) return L"Bad response";

    const std::string payload = key + "|" + hwid + "|" + nonce + "|" + std::to_string(exp);

    unsigned char digest[32]{};
    if (!Sha256((const unsigned char*)payload.data(), payload.size(), digest))
        return L"Hash failed";

    if (!dusk::key::verify(digest, (const unsigned char*)sig.data(), sig.size()))
        return L"Signature invalid";

    outToken = key + "|" + hwid + "|" + nonce + "|" + std::to_string(exp) + "|" +
        JsonStr(response, "sig");

    outProfile.name = JsonStr(response, "name");
    outProfile.expires_at = JsonNum(response, "expires_at");
    const long long uid = JsonNum(response, "id");
    const std::string av = JsonStr(response, "avatar");
    outProfile.avatar_path = (!av.empty() && uid > 0)
        ? "/avatars/" + std::to_string(uid) + "/" + av + ".png?size=128"
        : "/embed/avatars/0.png";
    return {};
}

std::wstring auth::ResetHwid(const std::string& key, std::string& outHwid, int& left)
{
    outHwid.clear();
    left = 0;
    if (key.empty()) return L"No key";

    const std::string hwid = Hwid();
    const std::string body = "{\"key\":\"" + key + "\",\"hwid\":\"" + hwid + "\"}";

    std::string response;
    DWORD status = 0;
    if (!Post(kResetPath, body, status, response)) return L"Network unavailable";
    if (status != 200) return L"Server error " + std::to_wstring(status);

    if (response.find("\"ok\":true") == std::string::npos)
    {
        std::string err = JsonStr(response, "err");
        if (err.empty()) err = "Rejected";
        return Widen(err);
    }

    left = (int)JsonNum(response, "left");
    outHwid = hwid;
    return {};
}
namespace {
    constexpr wchar_t kCdnHost[] = L"cdn.discordapp.com";
}

bool auth::SaveProfile(const Profile& p)
{
    CreateDirectoryW(upd::RootDir().c_str(), nullptr);
    const std::wstring path = upd::RootDir() + L"\\profile.txt";
    const std::string body = p.name + "|" + std::to_string(p.expires_at) + "|" + p.avatar_path;

    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    DWORD written = 0;
    const bool ok = WriteFile(h, body.data(), (DWORD)body.size(), &written, nullptr) &&
        written == body.size();
    CloseHandle(h);
    return ok;
}

bool auth::FetchAvatar(const std::string& path, const std::wstring& dest)
{
    if (path.empty()) return false;

    HINTERNET s = WinHttpOpen(L"dusk-launcher/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
        WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!s) return false;

    DWORD prot = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
    WinHttpSetOption(s, WINHTTP_OPTION_SECURE_PROTOCOLS, &prot, sizeof(prot));
    WinHttpSetTimeouts(s, 5000, 5000, 10000, 10000);

    HINTERNET c = WinHttpConnect(s, kCdnHost, INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (!c) { WinHttpCloseHandle(s); return false; }

    const std::wstring wp = Widen(path);
    HINTERNET r = WinHttpOpenRequest(c, L"GET", wp.c_str(), nullptr, WINHTTP_NO_REFERER,
        WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    if (!r) { WinHttpCloseHandle(c); WinHttpCloseHandle(s); return false; }

    bool ok = WinHttpSendRequest(r, WINHTTP_NO_ADDITIONAL_HEADERS, 0, nullptr, 0, 0, 0) &&
        WinHttpReceiveResponse(r, nullptr);

    DWORD status = 0;
    if (ok)
    {
        DWORD len = sizeof(status);
        WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX, &status, &len, WINHTTP_NO_HEADER_INDEX);
        ok = status == 200;
    }

    std::string bytes;
    if (ok)
    {
        std::vector<char> buf(8192);
        for (;;)
        {
            DWORD rd = 0;
            if (!WinHttpReadData(r, buf.data(), (DWORD)buf.size(), &rd) || rd == 0) break;
            bytes.append(buf.data(), rd);
            if (bytes.size() > (2u << 20)) break;
        }
        ok = !bytes.empty();
    }

    WinHttpCloseHandle(r);
    WinHttpCloseHandle(c);
    WinHttpCloseHandle(s);
    if (!ok) return false;

    HANDLE f = CreateFileW(dest.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;

    DWORD written = 0;
    const bool w = WriteFile(f, bytes.data(), (DWORD)bytes.size(), &written, nullptr) &&
        written == bytes.size();
    CloseHandle(f);
    return w;
}
