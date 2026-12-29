// Fuzz target for configuration file parsing (Config::load_from_file)
// The input is exposed as an in-memory file (memfd), so no disk I/O is done.
// Run: ./fuzz_config -max_len=16384

#include "core/config.hpp"
#include "core/logger.hpp"
#include <cstddef>
#include <cstdint>
#include <string>
#include <sys/mman.h>
#include <unistd.h>

extern "C" int LLVMFuzzerInitialize(int*, char***) {
    js::Logger::instance().set_level(js::LogLevel::ERROR);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    int fd = memfd_create("fuzz_config", MFD_CLOEXEC);
    if (fd < 0) return 0;
    size_t written = 0;
    while (written < size) {
        ssize_t n = ::write(fd, data + written, size - written);
        if (n <= 0) {
            ::close(fd);
            return 0;
        }
        written += static_cast<size_t>(n);
    }

    std::string path = "/proc/self/fd/" + std::to_string(fd);
    // Invalid values must be rejected without throwing (see config.cpp).
    auto config = js::Config::load_from_file(path);
    (void)config;
    ::close(fd);
    return 0;
}
