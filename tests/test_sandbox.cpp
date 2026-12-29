// Sandbox tests (setgroups policy edge cases, Landlock). Every restriction is
// applied only inside a forked child so the test process stays unconfined.
#include "core/sandbox.hpp"

#include <sys/prctl.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <unistd.h>

#include <array>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <string>
#include <vector>

bool register_test(const char* name, std::function<bool()> func);

#define SB_CHECK(expr) \
    do { if (!(expr)) { std::cerr << "  FAIL: " << #expr << " at " << __FILE__ << ":" << __LINE__ << "\n"; return false; } } while(0)

namespace {

// Run `body` in a forked child; returns its exit code (or -1 if killed)
int run_in_child(const std::function<int()>& body) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) _exit(body());
    int status = 0;
    if (waitpid(pid, &status, 0) != pid) return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

bool test_setgroups_policy_edges() {
    const gid_t egid = 1234;
    // Duplicated primary group only: nothing to clear
    std::array<gid_t, 3> dup{egid, egid, egid};
    SB_CHECK(!js::setgroups_failure_is_fatal(1000, egid, true, dup));
    // A supplementary group anywhere in the list is fatal
    std::array<gid_t, 3> tail{egid, egid, 0};
    SB_CHECK(js::setgroups_failure_is_fatal(1000, egid, true, tail));
    // root (gid 0) is a supplementary group for a non-zero egid
    std::array<gid_t, 1> root_group{0};
    SB_CHECK(js::setgroups_failure_is_fatal(1000, egid, true, root_group));
    // euid 0 is always fatal, whatever the group list says
    SB_CHECK(js::setgroups_failure_is_fatal(0, 0, false, {}));
    std::array<gid_t, 1> only_zero{0};
    SB_CHECK(js::setgroups_failure_is_fatal(0, 0, true, only_zero));
    return true;
}

bool test_address_space_limit_policy() {
#ifndef __has_feature
#define __has_feature(x) 0
#endif
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer) || \
    __has_feature(memory_sanitizer) || defined(__SANITIZE_ADDRESS__) || \
    defined(__SANITIZE_THREAD__) || defined(__SANITIZE_MEMORY__)
    SB_CHECK(!js::allow_address_space_limit());
#else
    SB_CHECK(js::allow_address_space_limit());
#endif
    return true;
}

bool test_landlock_abi_consistent() {
    const int abi = js::landlock_abi_version();
    // Stable across calls
    SB_CHECK(js::landlock_abi_version() == abi);
    if (abi <= 0) {
        int rc = run_in_child([] {
            return js::apply_landlock({}) == js::LandlockStatus::UNSUPPORTED ? 0 : 1;
        });
        SB_CHECK(rc == 0);
    }
    return true;
}

// Nonexistent paths are skipped, the ruleset still applies (deny everything
// else), and NO_NEW_PRIVS is set in the restricted process only.
bool test_landlock_missing_paths_and_no_new_privs() {
    if (js::landlock_abi_version() <= 0) {
        std::cout << "  (Landlock unavailable, skipped)\n";
        return true;
    }
    const bool parent_nnp_before = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1;

    namespace fs = std::filesystem;
    std::error_code ec;
    const fs::path base = fs::temp_directory_path(ec) /
                          ("js-sandbox-" + std::to_string(getpid()));
    fs::remove_all(base, ec);
    fs::create_directories(base / "ro", ec);
    SB_CHECK(!ec);
    { std::ofstream(base / "ro" / "file.txt") << "data"; }
    { std::ofstream(base / "other.txt") << "other"; }

    int rc = run_in_child([&base] {
        js::LandlockRules rules;
        rules.read_paths = {(base / "ro").string(), (base / "does-not-exist").string()};
        rules.write_paths = {(base / "missing-dir").string()};
        if (js::apply_landlock(rules) != js::LandlockStatus::APPLIED) return 10;
        if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) return 11;
        int fd = open((base / "ro" / "file.txt").c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) return 12;
        close(fd);
        // Read-only rule: writing must fail
        fd = open((base / "ro" / "new.txt").c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
        if (fd >= 0) { close(fd); return 13; }
        // Outside every rule: denied
        fd = open((base / "other.txt").c_str(), O_RDONLY | O_CLOEXEC);
        if (fd >= 0) { close(fd); return 14; }
        return 0;
    });
    fs::remove_all(base, ec);
    if (rc != 0) std::cerr << "  landlock child exit " << rc << "\n";
    SB_CHECK(rc == 0);
    // The parent was never restricted
    SB_CHECK((prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1) == parent_nnp_before);
    return true;
}

// Restrictions stack: a second, narrower ruleset cannot widen access
bool test_landlock_stacking_narrows() {
    if (js::landlock_abi_version() <= 0) {
        std::cout << "  (Landlock unavailable, skipped)\n";
        return true;
    }
    namespace fs = std::filesystem;
    std::error_code ec;
    const fs::path base = fs::temp_directory_path(ec) /
                          ("js-sandbox-stack-" + std::to_string(getpid()));
    fs::remove_all(base, ec);
    fs::create_directories(base / "a", ec);
    fs::create_directories(base / "b", ec);
    SB_CHECK(!ec);
    { std::ofstream(base / "a" / "f") << "a"; }
    { std::ofstream(base / "b" / "f") << "b"; }

    int rc = run_in_child([&base] {
        js::LandlockRules both;
        both.read_paths = {(base / "a").string(), (base / "b").string()};
        if (js::apply_landlock(both) != js::LandlockStatus::APPLIED) return 10;
        js::LandlockRules only_a;
        only_a.read_paths = {(base / "a").string()};
        if (js::apply_landlock(only_a) != js::LandlockStatus::APPLIED) return 11;
        int fd = open((base / "a" / "f").c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) return 12;
        close(fd);
        fd = open((base / "b" / "f").c_str(), O_RDONLY | O_CLOEXEC);
        if (fd >= 0) { close(fd); return 13; }
        return 0;
    });
    fs::remove_all(base, ec);
    if (rc != 0) std::cerr << "  landlock child exit " << rc << "\n";
    SB_CHECK(rc == 0);
    return true;
}

[[maybe_unused]] bool r1 = register_test("sandbox_setgroups_policy_edges", test_setgroups_policy_edges);
[[maybe_unused]] bool r1b = register_test("sandbox_address_space_limit_policy",
                                          test_address_space_limit_policy);
[[maybe_unused]] bool r2 = register_test("sandbox_landlock_abi_consistent", test_landlock_abi_consistent);
[[maybe_unused]] bool r3 = register_test("sandbox_landlock_missing_paths_and_no_new_privs",
                                         test_landlock_missing_paths_and_no_new_privs);
[[maybe_unused]] bool r4 = register_test("sandbox_landlock_stacking_narrows", test_landlock_stacking_narrows);

} // namespace
