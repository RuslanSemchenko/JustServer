#include "core/sandbox.hpp"
#include "core/logger.hpp"

#include <fcntl.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <linux/landlock.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>

// Older kernel headers (e.g. CI runners) lack rights from newer ABIs; the
// values are fixed by the kernel UAPI and only used when the ABI reports them.
#ifndef LANDLOCK_ACCESS_FS_REFER
#define LANDLOCK_ACCESS_FS_REFER (1ULL << 13)
#endif
#ifndef LANDLOCK_ACCESS_FS_TRUNCATE
#define LANDLOCK_ACCESS_FS_TRUNCATE (1ULL << 14)
#endif
#ifndef LANDLOCK_ACCESS_FS_IOCTL_DEV
#define LANDLOCK_ACCESS_FS_IOCTL_DEV (1ULL << 15)
#endif

namespace js {

bool setgroups_failure_is_fatal(uid_t euid, gid_t egid, bool getgroups_ok,
                                std::span<const gid_t> groups) {
    if (euid == 0) return true;          // Privileged: must be able to clear
    if (!getgroups_ok) return true;      // Cannot prove there is nothing to clear
    // Unprivileged: tolerable only when no supplementary group is held
    return std::any_of(groups.begin(), groups.end(),
                       [egid](gid_t g) { return g != egid; });
}

bool allow_address_space_limit() {
#ifndef __has_feature
#define __has_feature(x) 0
#endif
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer) || \
    __has_feature(memory_sanitizer) || defined(__SANITIZE_ADDRESS__) || \
    defined(__SANITIZE_THREAD__) || defined(__SANITIZE_MEMORY__)
    return false;
#else
    return true;
#endif
}

namespace {

int sys_landlock_create_ruleset(const landlock_ruleset_attr* attr, size_t size, uint32_t flags) {
    return static_cast<int>(::syscall(__NR_landlock_create_ruleset, attr, size, flags));
}

int sys_landlock_add_rule(int ruleset_fd, landlock_rule_type type, const void* attr,
                          uint32_t flags) {
    return static_cast<int>(::syscall(__NR_landlock_add_rule, ruleset_fd, type, attr, flags));
}

int sys_landlock_restrict_self(int ruleset_fd, uint32_t flags) {
    return static_cast<int>(::syscall(__NR_landlock_restrict_self, ruleset_fd, flags));
}

// Filesystem rights known for a given ABI version
uint64_t handled_fs_rights(int abi) {
    uint64_t rights = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE |
                      LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR |
                      LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE |
                      LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_DIR |
                      LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_SOCK |
                      LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_BLOCK |
                      LANDLOCK_ACCESS_FS_MAKE_SYM;
    if (abi >= 2) rights |= LANDLOCK_ACCESS_FS_REFER;
    if (abi >= 3) rights |= LANDLOCK_ACCESS_FS_TRUNCATE;
    if (abi >= 5) rights |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
    return rights;
}

// Rights that are meaningful on a regular file (others make add_rule fail)
constexpr uint64_t FILE_RIGHTS = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE |
                                 LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_TRUNCATE |
                                 LANDLOCK_ACCESS_FS_IOCTL_DEV;

constexpr uint64_t READ_RIGHTS = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;

constexpr uint64_t WRITE_RIGHTS = READ_RIGHTS | LANDLOCK_ACCESS_FS_WRITE_FILE |
                                  LANDLOCK_ACCESS_FS_REMOVE_FILE | LANDLOCK_ACCESS_FS_REMOVE_DIR |
                                  LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_DIR |
                                  LANDLOCK_ACCESS_FS_REFER | LANDLOCK_ACCESS_FS_TRUNCATE;

// Returns false only on a hard error; missing paths are skipped
bool add_path_rule(int ruleset_fd, const std::string& path, uint64_t rights, uint64_t handled) {
    if (path.empty()) return true;
    const int fd = ::open(path.c_str(), O_PATH | O_CLOEXEC);
    if (fd < 0) {
        LOG_WARN("Landlock: skipping inaccessible path " + path + ": " + js::safe_strerror(errno));
        return true;
    }
    struct stat st{};
    if (::fstat(fd, &st) != 0) {
        ::close(fd);
        return false;
    }
    uint64_t allowed = rights & handled;
    if (!S_ISDIR(st.st_mode)) allowed &= FILE_RIGHTS;

    landlock_path_beneath_attr attr{};
    attr.allowed_access = allowed;
    attr.parent_fd = fd;
    const int rc = sys_landlock_add_rule(ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &attr, 0);
    const int saved = errno;
    ::close(fd);
    if (rc != 0) {
        LOG_ERROR("Landlock: cannot add rule for " + path + ": " + js::safe_strerror(saved));
        return false;
    }
    return true;
}

} // namespace

int landlock_abi_version() {
    const int abi = sys_landlock_create_ruleset(nullptr, 0, LANDLOCK_CREATE_RULESET_VERSION);
    return abi < 0 ? 0 : abi;
}

LandlockStatus apply_landlock(const LandlockRules& rules) {
    const int abi = landlock_abi_version();
    if (abi <= 0) return LandlockStatus::UNSUPPORTED;

    const uint64_t handled = handled_fs_rights(abi);
    landlock_ruleset_attr ruleset{};
    ruleset.handled_access_fs = handled;
    // Only the size of handled_access_fs is needed: filesystem rules only,
    // network access is left to seccomp and the existing configuration.
    const int ruleset_fd = sys_landlock_create_ruleset(
        &ruleset, sizeof(ruleset.handled_access_fs), 0);
    if (ruleset_fd < 0) {
        LOG_ERROR("Landlock: create_ruleset failed: " + js::safe_strerror(errno));
        return LandlockStatus::FAILED;
    }

    bool ok = true;
    for (const auto& p : rules.read_paths) ok = ok && add_path_rule(ruleset_fd, p, READ_RIGHTS, handled);
    for (const auto& p : rules.write_paths) ok = ok && add_path_rule(ruleset_fd, p, WRITE_RIGHTS, handled);
    if (!ok) {
        ::close(ruleset_fd);
        return LandlockStatus::FAILED;
    }

    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        LOG_ERROR("Landlock: PR_SET_NO_NEW_PRIVS failed: " + js::safe_strerror(errno));
        ::close(ruleset_fd);
        return LandlockStatus::FAILED;
    }
    if (sys_landlock_restrict_self(ruleset_fd, 0) != 0) {
        LOG_ERROR("Landlock: restrict_self failed: " + js::safe_strerror(errno));
        ::close(ruleset_fd);
        return LandlockStatus::FAILED;
    }
    ::close(ruleset_fd);
    return LandlockStatus::APPLIED;
}

} // namespace js
