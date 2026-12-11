#pragma once
#include <string>
#include <functional>

namespace upd
{
    // Version compiled into the launcher.
    inline constexpr const char* kLocalVersion = "1.0.2";

    using StateFn = std::function<void(const wchar_t*)>;
    using PercentFn = std::function<void(int)>;

    struct Progress
    {
        StateFn   onState;
        PercentFn onPercent;
    };

    struct Release
    {
        std::string version;
        std::string sha256;
    };

    enum class LatestResult { Ok, Failed, BadTag };

    // True if remote is a higher dotted version than local.
    bool IsNewer(const std::string& remote, const std::string& local);

    // Reads the latest release pointer. Failed on transport, BadTag on malformed fields.
    LatestResult LatestVersion(Release& out);

    // True if v is dotted-numeric only (1-4 components, 1-3 digits each).
    bool IsSafeVersion(const std::string& v);

    // True if h is 64 lowercase hex characters.
    bool IsHash(const std::string& h);

    // True if version is fully installed (exe + completion sentinel).
    bool IsInstalled(const std::string& version);

    // Downloads, verifies against rel.sha256, writes .token, extracts, launches.
    // Returns an empty string on success, otherwise a message for the card.
    std::wstring InstallAndLaunch(const Release& rel, const std::string& key,
        const std::string& token, const Progress& progress);

    // Deletes every installed version except keep.
    void CleanOldVersions(const std::string& keep);

    std::wstring RootDir();

    // Wide -> UTF-8, for showing errors on the card.
    std::string NarrowUtf8(const std::wstring& w);
}