#pragma once

#include "core/config.hpp"

#include <cstdint>
#include <chrono>
#include <cstddef>
#include <ctime>
#include <mutex>
#include <string>
#include <string_view>

namespace js {

enum class AccessLogFormat : std::uint8_t {
    COMBINED,
    JSON,
};

// Parse a configuration value into a format. Returns false for unknown values.
bool parse_access_log_format(std::string_view value, AccessLogFormat& out);

// One finished request. All views must stay alive for the duration of the
// write() call only; nothing is retained afterwards.
struct AccessLogRecord {
    std::string_view client_ip;
    std::string_view method;
    std::string_view uri;
    std::string_view protocol;      // e.g. "HTTP/1.1"
    int status_code = 0;
    size_t bytes_sent = 0;
    double duration_ms = 0.0;
    std::string_view referer;
    std::string_view user_agent;
    std::string_view request_id;    // X-Request-ID / trace id, may be empty
};

// Buffered, thread-safe access log writer with size-based rotation.
//
// Every value taken from the request is untrusted, so it is escaped and
// truncated before it reaches the file: a crafted User-Agent can neither
// terminate the line nor forge a second entry (log injection).
class AccessLog {
public:
    // Hard cap on a single escaped field. Longer values are truncated so that
    // one request cannot produce an unbounded log line.
    static constexpr size_t MAX_FIELD_LENGTH = 1024;

    AccessLog() = default;
    ~AccessLog();

    AccessLog(const AccessLog&) = delete;
    AccessLog& operator=(const AccessLog&) = delete;

    // Open the sink described by the configuration. An empty access_log_path
    // means stdout (never rotated). Returns false if the file cannot be opened.
    bool open(const Config& config);

    bool is_open() const { return fd_ >= 0; }

    void write(const AccessLogRecord& record);

    // Flush the pending buffer to the file descriptor.
    void flush();

    // Close and open the log file again, for an external logrotate.
    void reopen();

    void close();

    // Pure formatting helpers; exposed for unit tests.
    static std::string format_combined(const AccessLogRecord& record,
                                       std::string_view time_text);
    static std::string format_json(const AccessLogRecord& record,
                                   std::string_view time_text);

    // Replace every query-parameter value in a URI/URL with "[REDACTED]",
    // keeping parameter names. Input without '?' is returned unchanged.
    static std::string redact_query(std::string_view uri);

    static void append_escaped_combined(std::string& out, std::string_view value);
    static void append_escaped_json(std::string& out, std::string_view value);

    // "10/Oct/2000:13:55:36 +0200" (NCSA) and "2000-10-10T13:55:36+0200" (JSON).
    static std::string format_time_combined(std::time_t stamp);
    static std::string format_time_iso8601(std::time_t stamp);

private:
    // Flush once the buffer reaches this size or the interval below elapses.
    static constexpr size_t FLUSH_THRESHOLD = 32 * 1024;
    static constexpr std::chrono::milliseconds FLUSH_INTERVAL{1000};

    bool open_file_locked();
    void flush_locked();
    void rotate_locked();
    void write_all_locked(std::string_view data);

    std::mutex mutex_;
    std::string buffer_;
    std::string path_;              // Empty = stdout
    AccessLogFormat format_ = AccessLogFormat::COMBINED;
    size_t max_size_bytes_ = 0;     // 0 = no rotation
    int keep_ = 0;
    int fd_ = -1;
    bool owns_fd_ = false;
    size_t file_size_ = 0;
    std::chrono::steady_clock::time_point last_flush_;
};

} // namespace js
