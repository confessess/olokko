#pragma once
#include <string>

namespace auth
{
    struct Profile
    {
        std::string name;
        std::string avatar_path;
        long long   expires_at = 0;
    };

    std::string LoadKey();
    bool SaveKey(const std::string& key);
    std::string Hwid();

    // Empty on success, otherwise a message for the card.
    // On success outToken holds "key|hwid|nonce|exp|sig" and outProfile the
    // display data the module reads back.
    std::wstring Validate(const std::string& key, std::string& outToken, Profile& outProfile);

    bool SaveProfile(const Profile& p);
    bool FetchAvatar(const std::string& path, const std::wstring& dest);

    // Rebinds the key to this machine. outHwid receives the new value and
    // left the remaining resets in the current 30 day window. Empty on success.
    std::wstring ResetHwid(const std::string& key, std::string& outHwid, int& left);
}
