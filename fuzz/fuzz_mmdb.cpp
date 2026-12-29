// Fuzz target for the MaxMind DB reader (MaxMindDbReader::open + lookup_country)
// The input is exposed as an in-memory file (memfd), so no disk I/O is done.
// Run: ./fuzz_mmdb -max_len=16384

#include "security/mmdb_reader.hpp"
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
    int fd = memfd_create("fuzz_mmdb", MFD_CLOEXEC);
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

    {
        js::MaxMindDbReader reader;
        if (reader.open("/proc/self/fd/" + std::to_string(fd))) {
            static constexpr const char* ips[] = {
                "1.2.3.4", "8.8.8.8", "0.0.0.0", "255.255.255.255",
                "::1", "2001:db8::1", "::ffff:10.0.0.1", "not-an-ip", ""};
            for (const char* ip : ips) {
                (void)reader.lookup_country(ip);
            }
        }
    }
    ::close(fd);
    return 0;
}
