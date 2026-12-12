#pragma once
// Single HWID implementation, shared by the loader and the module so the two
// can never drift. Volume serial + SMBIOS system UUID + baseboard serial.
// No CPU name: a processor swap should not cost a customer a key.

#include <windows.h>
#include <bcrypt.h>
#include <vector>
#include <string>

#pragma comment(lib, "bcrypt.lib")

namespace dusk::hwid {

    inline std::string SmbString(const std::vector<unsigned char>& buf, size_t off, size_t len,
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

    inline std::string Hex(const unsigned char* p, size_t n)
    {
        static const char* hx = "0123456789abcdef";
        std::string s;
        for (size_t i = 0; i < n; ++i)
        {
            s.push_back(hx[p[i] >> 4]);
            s.push_back(hx[p[i] & 0xF]);
        }
        return s;
    }

    inline bool Sha256(const unsigned char* data, size_t len, unsigned char out[32])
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

    inline std::string Compute()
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

} // namespace dusk::hwid
