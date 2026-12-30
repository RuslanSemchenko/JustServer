#pragma once

#include <cstdint>
#include <atomic>
#include <cstring>
#include <string>
#include <string_view>
#include <type_traits>
#include <cstdio>
#include <chrono>
#include <ctime>
#include <mutex>

namespace js {

enum class LogLevel : std::uint8_t {
    DEBUG = 0,
    INFO = 1,
    WARN = 2,
    ERROR = 3,
};

class Logger {
public:
    static Logger& instance();

    void set_level(LogLevel level);
    void set_level(std::string_view level_str);

    void debug(std::string_view msg);
    void info(std::string_view msg);
    void warn(std::string_view msg);
    void error(std::string_view msg);

private:
    Logger() = default;
    void log(LogLevel level, std::string_view prefix, std::string_view msg);

    std::atomic<LogLevel> level_{LogLevel::INFO};
    std::mutex mutex_;
};

inline std::string safe_strerror(int err) {
    char buf[256]{};
    auto *res = ::strerror_r(err, buf, sizeof(buf));
    if constexpr (std::is_same_v<decltype(res), int>) {
        return (res == nullptr) ? std::string(buf) : ("errno " + std::to_string(err));
    } else {
        return (res != nullptr) ? std::string(res) : ("errno " + std::to_string(err));
    }
}

// Convenience macros
#define LOG_DEBUG(msg) js::Logger::instance().debug(msg)
#define LOG_INFO(msg)  js::Logger::instance().info(msg)
#define LOG_WARN(msg)  js::Logger::instance().warn(msg)
#define LOG_ERROR(msg) js::Logger::instance().error(msg)

} // namespace js
