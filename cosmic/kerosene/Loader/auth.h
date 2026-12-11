#pragma once
#include <string>

namespace auth
{
    std::string LoadKey();
    bool SaveKey(const std::string& key);
    std::string Hwid();

    // Empty on success, otherwise a message for the card.
    // On success outToken holds "key|hwid|nonce|exp|sig" for the external to verify.
    std::wstring Validate(const std::string& key, std::string& outToken);

    // Rebinds the key to this machine. outHwid receives the new value and
    // left the remaining resets in the current 30 day window. Empty on success.
    std::wstring ResetHwid(const std::string& key, std::string& outHwid, int& left);
}