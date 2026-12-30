#pragma once

#include <cstdint>
#include <sys/types.h>

#include <span>
#include <string>
#include <vector>

namespace js {

// Decide whether a failed setgroups() during a privilege drop must abort
// startup. Fail closed in every case except one: the process already runs
// without privileges (euid != 0) and getgroups() shows no supplementary
// groups beyond the effective gid. `getgroups_ok` is false when getgroups()
// itself failed.
bool setgroups_failure_is_fatal(uid_t euid, gid_t egid, bool getgroups_ok,
                                std::span<const gid_t> groups);

// False under ASan/TSan/MSan: those runtimes map large shadow regions and
// starve if RLIMIT_AS is capped to a few GiB at startup.
bool allow_address_space_limit();

// Landlock filesystem sandbox
enum class LandlockStatus : std::uint8_t {
    APPLIED,       // Ruleset enforced
    UNSUPPORTED,   // Kernel has no Landlock (or it is disabled)
    FAILED,        // Supported but could not be enforced
};

struct LandlockRules {
    std::vector<std::string> read_paths;    // Read-only files or directories
    std::vector<std::string> write_paths;   // Read/write directories (or files)
};

// Landlock ABI version supported by the kernel, or <= 0 if unavailable
int landlock_abi_version();

// Restrict the calling process (all threads created afterwards, and the
// calling thread) to the given paths. Paths that do not exist are skipped.
// Sets PR_SET_NO_NEW_PRIVS. Uses raw syscalls (no liblandlock).
LandlockStatus apply_landlock(const LandlockRules& rules);

} // namespace js
