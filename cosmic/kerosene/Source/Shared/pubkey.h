#pragma once
// ---------------------------------------------------------------
//  Single source of truth for the token signing key.
//
//  Slot 0 is live. Slot 1 is the pre-published next key and stays
//  all-zero until you rotate. Verification walks every populated
//  slot, so a token signed with either one is accepted.
//
//  Rotation, in order:
//    1. generate a new P-256 key pair
//    2. paste the uncompressed public point into kSlot1
//    3. ship launcher + module (clients now accept both)
//    4. wrangler secret put SIGNING_KEY   <- new PKCS8
//    5. once the old builds are gone, copy kSlot1 into kSlot0,
//       zero kSlot1, ship again
//
//  Both auth.cpp and kerosene.cxx include this. Never keep a copy.
// ---------------------------------------------------------------

#include <windows.h>
#include <bcrypt.h>
#include <cstring>

#pragma comment(lib, "bcrypt.lib")

namespace dusk::key {

    constexpr int kSlots = 2;

    // 0x04 || X || Y, P-256.
    inline const unsigned char kSlot0[65] = {
        0x04,0x3a,0xfa,0x21,0xb7,0x88,0xd0,0xf5,0x72,0x17,0xd6,0x0f,0xb0,0xdb,0x1f,0xca,
        0xbc,0x58,0x6c,0xc0,0xb7,0x29,0x10,0x3d,0x6e,0xde,0x94,0xe8,0xf8,0xbe,0xbc,0x33,
        0xd6,0x5b,0x84,0x95,0xd7,0xdd,0x28,0x2e,0x63,0x8f,0x68,0xfe,0xec,0x10,0xe8,0xbe,
        0xa5,0x74,0x63,0xd5,0x8a,0xed,0x5e,0x8f,0xd0,0xec,0xfb,0x50,0x82,0xbd,0x01,0x37,
        0x0b
    };

    // Next key. All-zero means "not set yet".
    inline const unsigned char kSlot1[65] = { 0 };

    inline const unsigned char* slot(int i)
    {
        if (i == 0 && kSlot0[0] == 0x04) return kSlot0;
        if (i == 1 && kSlot1[0] == 0x04) return kSlot1;
        return nullptr;
    }

    // True if sig verifies against any populated slot.
    inline bool verify(const unsigned char digest[32], const unsigned char* sig, size_t sigLen)
    {
        if (!sig || sigLen != 64) return false;

        BCRYPT_ALG_HANDLE alg{};
        if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) < 0)
            return false;

        bool ok = false;
        for (int i = 0; i < kSlots && !ok; ++i)
        {
            const unsigned char* point = slot(i);
            if (!point) continue;

            BCRYPT_ECCKEY_BLOB hdr{ BCRYPT_ECDSA_PUBLIC_P256_MAGIC, 32 };
            unsigned char blob[sizeof(hdr) + 64]{};
            memcpy(blob, &hdr, sizeof(hdr));
            memcpy(blob + sizeof(hdr), point + 1, 64);

            BCRYPT_KEY_HANDLE vk{};
            if (BCryptImportKeyPair(alg, nullptr, BCRYPT_ECCPUBLIC_BLOB, &vk, blob,
                (ULONG)sizeof(blob), 0) >= 0)
            {
                ok = BCryptVerifySignature(vk, nullptr, (PUCHAR)digest, 32,
                    (PUCHAR)sig, (ULONG)sigLen, 0) >= 0;
                BCryptDestroyKey(vk);
            }
        }

        BCryptCloseAlgorithmProvider(alg, 0);
        return ok;
    }

} // namespace dusk::key
