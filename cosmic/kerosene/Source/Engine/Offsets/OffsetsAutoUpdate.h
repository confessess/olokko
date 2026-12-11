#pragma once
#include <string>

// Runtime offset auto-updater.
//
// On startup this GETs https://goreblox-offsets.xcxcxcxcxcxcx.workers.dev/api/offsets
// (JSON: sections.Offsets.<Class>.<Field> = "0x..." strings). The payload and its
// version are cached next to the executable, and every non-zero known value is
// applied to the mutable Offsets::* table after the cheat attaches but before any
// feature reads offsets.
//
// It never throws and never blocks feature startup: network/parse failures fall
// back to the cached copy (or the compiled-in defaults), and a fetched table that
// fails to resolve to a real DataModel is rolled back via RestoreDefaults().
namespace Offsets {
namespace AutoUpdate {

struct Result {
    bool version_checked = false;   // live request succeeded
    bool downloaded = false;        // a fresh payload was fetched and cached
    bool loaded_from_cache = false; // applied from an existing cached payload
    bool applied = false;           // at least one value was changed

    int applied_count = 0;          // values that actually changed
    int skipped_zero = 0;           // JSON value was 0 (unknown) -> kept default
    int skipped_guard = 0;          // known semantic mismatch -> kept default
    int unknown_keys = 0;           // JSON key not present in Offsets.h

    std::string live_version;
    std::string cached_version;
    std::string error;              // non-empty if something failed
};

// Fetch/refresh offsets.json and apply it to the Offsets::* variables.
// Safe to call before attaching to Roblox. Never throws.
Result Refresh();

// Restore every offset to its compiled-in default (the values captured before
// the first Refresh). Use this if the fetched table fails to validate against
// the running Roblox client.
void RestoreDefaults();

} // namespace AutoUpdate
} // namespace Offsets
