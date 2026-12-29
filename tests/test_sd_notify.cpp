// sd_notify, socket activation, setgroups policy and Landlock sandbox tests
#include "core/sd_notify.hpp"
#include "core/sandbox.hpp"

#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <string>

bool register_test(const char* name, std::function<bool()> func);

#define SD_CHECK(expr) \
    do { if (!(expr)) { std::cerr << "  FAIL: " << #expr << " at " << __FILE__ << ":" << __LINE__ << "\n"; return false; } } while(0)

namespace {

// Bind a datagram socket; `name` starting with '@' is abstract
int bind_dgram(const std::string& name) {
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, name.data(), name.size());
    socklen_t len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + name.size());
    if (name[0] == '@') {
        addr.sun_path[0] = '\0';
    } else {
        len = static_cast<socklen_t>(len + 1);
    }
    if (bind(fd, reinterpret_cast<sockaddr*>(&addr), len) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

std::string recv_msg(int fd) {
    pollfd p{fd, POLLIN, 0};
    if (poll(&p, 1, 1000) <= 0) return {};
    std::array<char, 256> buf{};
    auto n = recv(fd, buf.data(), buf.size(), 0);
    return n > 0 ? std::string(buf.data(), static_cast<size_t>(n)) : std::string{};
}

bool test_sd_notify_path_socket() {
    const auto path = (std::filesystem::temp_directory_path() /
                       ("js-notify-" + std::to_string(getpid()))).string();
    std::filesystem::remove(path);
    int server = bind_dgram(path);
    SD_CHECK(server >= 0);

    js::SdNotifier notifier;
    SD_CHECK(notifier.init(path));
    SD_CHECK(notifier.enabled());
    SD_CHECK(notifier.notify("READY=1"));
    SD_CHECK(recv_msg(server) == "READY=1");
    SD_CHECK(notifier.notify("RELOADING=1"));
    SD_CHECK(recv_msg(server) == "RELOADING=1");
    SD_CHECK(notifier.notify("STOPPING=1"));
    SD_CHECK(recv_msg(server) == "STOPPING=1");
    SD_CHECK(notifier.notify("WATCHDOG=1"));
    SD_CHECK(recv_msg(server) == "WATCHDOG=1");

    close(server);
    std::filesystem::remove(path);
    return true;
}

bool test_sd_notify_abstract_socket() {
    const std::string name = "@js-notify-abstract-" + std::to_string(getpid());
    int server = bind_dgram(name);
    SD_CHECK(server >= 0);
    js::SdNotifier notifier;
    SD_CHECK(notifier.init(name));
    SD_CHECK(notifier.notify("READY=1"));
    SD_CHECK(recv_msg(server) == "READY=1");
    close(server);
    return true;
}

bool test_sd_notify_invalid_addresses() {
    js::SdNotifier notifier;
    SD_CHECK(!notifier.init(""));
    SD_CHECK(!notifier.init("relative/path"));
    SD_CHECK(!notifier.init("@"));
    SD_CHECK(!notifier.init("/" + std::string(200, 'a')));
    SD_CHECK(!notifier.enabled());
    SD_CHECK(!notifier.notify("READY=1"));
    return true;
}

bool test_watchdog_parsing() {
    const pid_t self = getpid();
    const auto self_str = std::to_string(self);
    auto w = js::SdNotifier::parse_watchdog("30000000", nullptr, self);
    SD_CHECK(w && w->count() == 15000000);
    w = js::SdNotifier::parse_watchdog("30000000", self_str.c_str(), self);
    SD_CHECK(w && w->count() == 15000000);
    SD_CHECK(!js::SdNotifier::parse_watchdog("30000000", "1", self == 1 ? 2 : self));
    SD_CHECK(!js::SdNotifier::parse_watchdog(nullptr, nullptr, self));
    SD_CHECK(!js::SdNotifier::parse_watchdog("0", nullptr, self));
    SD_CHECK(!js::SdNotifier::parse_watchdog("-5", nullptr, self));
    SD_CHECK(!js::SdNotifier::parse_watchdog("12abc", nullptr, self));
    SD_CHECK(!js::SdNotifier::parse_watchdog("99999999999999999999999", nullptr, self));
    return true;
}

bool test_listen_fds_parsing() {
    const pid_t self = getpid();
    const auto self_str = std::to_string(self);
    SD_CHECK(js::parse_listen_fds(self_str.c_str(), "2", self) == 2);
    SD_CHECK(js::parse_listen_fds(self_str.c_str(), "0", self) == 0);
    SD_CHECK(js::parse_listen_fds("1", "2", self == 1 ? 2 : self) == 0);  // other pid
    SD_CHECK(js::parse_listen_fds(nullptr, "2", self) == 0);
    SD_CHECK(js::parse_listen_fds(self_str.c_str(), nullptr, self) == 0);
    SD_CHECK(js::parse_listen_fds(self_str.c_str(), "-1", self) == 0);
    SD_CHECK(js::parse_listen_fds(self_str.c_str(), "100000", self) == 0);
    SD_CHECK(js::parse_listen_fds(self_str.c_str(), "3x", self) == 0);
    return true;
}

bool test_setgroups_policy() {
    const gid_t egid = 1000;
    const gid_t only_primary[] = {1000};
    const gid_t with_extra[] = {1000, 27};
    // Root: always fatal
    SD_CHECK(js::setgroups_failure_is_fatal(0, egid, true, {}));
    SD_CHECK(js::setgroups_failure_is_fatal(0, egid, true, only_primary));
    // Unprivileged but getgroups failed: fatal
    SD_CHECK(js::setgroups_failure_is_fatal(1000, egid, false, {}));
    // Unprivileged with supplementary groups: fatal
    SD_CHECK(js::setgroups_failure_is_fatal(1000, egid, true, with_extra));
    // Unprivileged, no supplementary groups: tolerated
    SD_CHECK(!js::setgroups_failure_is_fatal(1000, egid, true, {}));
    SD_CHECK(!js::setgroups_failure_is_fatal(1000, egid, true, only_primary));
    return true;
}

bool test_landlock_enforcement() {
    if (js::landlock_abi_version() <= 0) {
        std::cout << "  (Landlock unsupported by kernel, checking graceful result)\n";
        return js::apply_landlock({}) == js::LandlockStatus::UNSUPPORTED;
    }
    const auto base = std::filesystem::temp_directory_path() /
                      ("js-landlock-" + std::to_string(getpid()));
    std::filesystem::remove_all(base);
    std::filesystem::create_directories(base / "ro");
    std::filesystem::create_directories(base / "rw");
    std::filesystem::create_directories(base / "denied");
    { std::ofstream(base / "ro" / "f.txt") << "ok"; }
    { std::ofstream(base / "denied" / "f.txt") << "no"; }

    const pid_t child = fork();
    if (child == 0) {
        js::LandlockRules rules;
        rules.read_paths.push_back((base / "ro").string());
        rules.write_paths.push_back((base / "rw").string());
        rules.read_paths.push_back((base / "missing").string());  // skipped
        if (js::apply_landlock(rules) != js::LandlockStatus::APPLIED) _exit(10);
        int fd = open((base / "ro" / "f.txt").c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) _exit(11);
        close(fd);
        fd = open((base / "ro" / "new.txt").c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
        if (fd >= 0 || errno != EACCES) _exit(12);
        fd = open((base / "rw" / "new.txt").c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
        if (fd < 0) _exit(13);
        close(fd);
        fd = open((base / "denied" / "f.txt").c_str(), O_RDONLY | O_CLOEXEC);
        if (fd >= 0 || errno != EACCES) _exit(14);
        _exit(0);
    }
    SD_CHECK(child > 0);
    int status = 0;
    SD_CHECK(waitpid(child, &status, 0) == child);
    std::filesystem::remove_all(base);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        std::cerr << "  landlock child status " << (WIFEXITED(status) ? WEXITSTATUS(status) : -1) << "\n";
        return false;
    }
    return true;
}

[[maybe_unused]] bool r1 = register_test("sd_notify_path_socket", test_sd_notify_path_socket);
[[maybe_unused]] bool r2 = register_test("sd_notify_abstract_socket", test_sd_notify_abstract_socket);
[[maybe_unused]] bool r3 = register_test("sd_notify_invalid_addresses", test_sd_notify_invalid_addresses);
[[maybe_unused]] bool r4 = register_test("sd_watchdog_parsing", test_watchdog_parsing);
[[maybe_unused]] bool r5 = register_test("sd_listen_fds_parsing", test_listen_fds_parsing);
[[maybe_unused]] bool r6 = register_test("setgroups_failure_policy", test_setgroups_policy);
[[maybe_unused]] bool r7 = register_test("landlock_enforcement", test_landlock_enforcement);

} // namespace
