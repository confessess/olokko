#include "auth.h"
#include "update.h"
#include <windows.h>
#include <winhttp.h>
#include <bcrypt.h>
#include <vector>

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")

namespace {

    constexpr wchar_t kHost[] = L"dusk-api.duskdev.workers.dev";
    constexpr wchar_t kPath[] = L"/v1/validate";

    // P-256 public key, 0x04 || X || Y.
    const unsigned char kPub[] = {
        0x04,0x3a,0xfa,0x21,0xb7,0x88,0xd0,0xf5,0x72,0x17,0xd6,0x0f,0xb0,0xdb,0x1f,0xca,
        0xbc,0x58,0x6c,0xc0,0xb7,0x29,0x10,0x3d,0x6e,0xde,0x94,0xe8,0xf8,0xbe,0xbc,0x33,
        0xd6,0x5b,0x84,0x95,0xd7,0xdd,0x28,0x2e,0x63,0x8f,0x68,0xfe,0xec,0x10,0xe8,0xbe,
        0xa5,0x74,0x63,0xd5,0x8a,0xed,0x5e,0x8f,0xd0,0xec,0xfb,0x50,0x82,0xbd,0x01,0x37,
        0x0b
    };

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
            size_t off = 8;
            while (off + 4 <= buf.size())
            {
                const unsigned char type = buf[off];
                const unsigned char len = buf[off + 1];
                if (len < 4) break;
                if (type == 1 && len >= 25 && off + 24 <= buf.size())
                {
                    seed.insert(seed.end(), buf.begin() + off + 8, buf.begin() + off + 24);
                    break;
                }
                size_t next = off + len;
                while (next + 1 < buf.size() && !(buf[next] == 0 && buf[next + 1] == 0)) ++next;
                off = next + 2;
            }
        }
    }

    wchar_t cpu[256]{};
    DWORD cb = sizeof(cpu);
    if (RegGetValueW(HKEY_LOCAL_MACHINE,
        L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
        L"ProcessorNameString", RRF_RT_REG_SZ, nullptr, cpu, &cb) == ERROR_SUCCESS)
        seed.insert(seed.end(), (unsigned char*)cpu, (unsigned char*)cpu + cb);

    if (seed.empty())
        seed.push_back('x');

    unsigned char digest[32]{};
    if (!Sha256(seed.data(), seed.size(), digest)) return "unknown";
    return Hex(digest, 32);
}

std::wstring auth::Validate(const std::string& key, std::string& outToken)
{
    outToken.clear();
    if (key.empty()) return L"No key";

    const std::string hwid = Hwid();

    unsigned char raw[16]{};
    BCryptGenRandom(nullptr, raw, sizeof(raw), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    const std::string nonce = Hex(raw, sizeof(raw));

    const std::string body =
        "{\"key\":\"" + key + "\",\"hwid\":\"" + hwid + "\",\"nonce\":\"" + nonce + "\"}";

    HINTERNET session = WinHttpOpen(L"dusk-launcher/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
        WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) return L"Network unavailable";

    std::string response;
    DWORD status = 0;

    HINTERNET conn = WinHttpConnect(session, kHost, INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (conn)
    {
        HINTERNET req = WinHttpOpenRequest(conn, L"POST", kPath, nullptr,
            WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
            WINHTTP_FLAG_SECURE);
        if (req)
        {
            const wchar_t* hdr = L"content-type: application/json\r\n";
            if (WinHttpSendRequest(req, hdr, (DWORD)-1L, (LPVOID)body.data(),
                (DWORD)body.size(), (DWORD)body.size(), 0) &&
                WinHttpReceiveResponse(req, nullptr))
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
                }
            }
            WinHttpCloseHandle(req);
        }
        WinHttpCloseHandle(conn);
    }
    WinHttpCloseHandle(session);

    if (status == 0) return L"Network unavailable";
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

    BCRYPT_ALG_HANDLE alg{};
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) < 0)
        return L"Crypto unavailable";

    BCRYPT_ECCKEY_BLOB hdr{ BCRYPT_ECDSA_PUBLIC_P256_MAGIC, 32 };
    std::vector<unsigned char> blob(sizeof(hdr) + 64);
    memcpy(blob.data(), &hdr, sizeof(hdr));
    memcpy(blob.data() + sizeof(hdr), kPub + 1, 64);

    BCRYPT_KEY_HANDLE vk{};
    bool valid = false;
    if (BCryptImportKeyPair(alg, nullptr, BCRYPT_ECCPUBLIC_BLOB, &vk, blob.data(),
        (ULONG)blob.size(), 0) >= 0)
    {
        valid = BCryptVerifySignature(vk, nullptr, digest, 32,
            (PUCHAR)sig.data(), (ULONG)sig.size(), 0) >= 0;
        BCryptDestroyKey(vk);
    }
    BCryptCloseAlgorithmProvider(alg, 0);

    if (!valid) return L"Signature invalid";

    outToken = key + "|" + hwid + "|" + nonce + "|" + std::to_string(exp) + "|" +
        JsonStr(response, "sig");
    return {};
}