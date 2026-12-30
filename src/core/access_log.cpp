#include "core/access_log.hpp"
#include "core/logger.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <algorithm>
#include <cerrno>
#include <cstdio>

namespace js {

namespace {

constexpr char HEX_DIGITS[] = "0123456789abcdef";

void append_hex_byte(std::string& out, unsigned char c) {
    out.push_back(HEX_DIGITS[(c >> 4) & 0x0F]);
    out.push_back(HEX_DIGITS[c & 0x0F]);
}

// Values that may be absent are rendered as "-" in the combined format, which
// is what log parsers expect.
std::string_view or_dash(std::string_view value) {
    return value.empty() ? std::string_view("-") : value;
}

std::string format_double_ms(double value) {
    if (!(value >= 0.0)) value = 0.0;   // Also catches NaN
    value = std::min(value, 1e12);
    char buf[32]{};
    int written = std::snprintf(buf, sizeof(buf), "%.3f", value);
    if (written <= 0) return "0.000";
    return std::string(buf, static_cast<size_t>(written));
}

} // namespace

bool parse_access_log_format(std::string_view value, AccessLogFormat& out) {
    if (value == "combined") {
        out = AccessLogFormat::COMBINED;
        return true;
    }
    if (value == "json") {
        out = AccessLogFormat::JSON;
        return true;
    }
    return false;
}

AccessLog::~AccessLog() {
    close();
}

void AccessLog::append_escaped_combined(std::string& out, std::string_view value) {
    const size_t limit = value.size() < MAX_FIELD_LENGTH ? value.size() : MAX_FIELD_LENGTH;
    for (size_t i = 0; i < limit; ++i) {
        const auto c = static_cast<unsigned char>(value[i]);
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                // Everything outside printable ASCII becomes \xHH so that no
                // control byte or raw newline can ever reach the file.
                if (c < 0x20 || c >= 0x7F) {
                    out += "\\x";
                    append_hex_byte(out, c);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
}

void AccessLog::append_escaped_json(std::string& out, std::string_view value) {
    const size_t limit = value.size() < MAX_FIELD_LENGTH ? value.size() : MAX_FIELD_LENGTH;
    for (size_t i = 0; i < limit; ++i) {
        const auto c = static_cast<unsigned char>(value[i]);
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b";  break;
            case '\f': out += "\\f";  break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                // Control bytes and anything non-ASCII are emitted as \u00XX.
                // The input is untrusted and may not be valid UTF-8, and a
                // strict JSON consumer must never choke on a log line.
                if (c < 0x20 || c >= 0x7F) {
                    out += "\\u00";
                    append_hex_byte(out, c);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
}

std::string AccessLog::redact_query(std::string_view uri) {
    const auto q = uri.find('?');
    if (q == std::string_view::npos) return std::string(uri);

    std::string out(uri.substr(0, q + 1));
    auto rest = uri.substr(q + 1);
    std::string_view fragment;
    if (const auto hash = rest.find('#'); hash != std::string_view::npos) {
        fragment = rest.substr(hash);
        rest = rest.substr(0, hash);
    }

    bool first = true;
    while (true) {
        const auto amp = rest.find('&');
        const auto param = rest.substr(0, amp);
        if (!first) out.push_back('&');
        first = false;
        const auto eq = param.find('=');
        if (eq != std::string_view::npos) {
            out.append(param.substr(0, eq));
            out += "=[REDACTED]";
        } else {
            out.append(param);
        }
        if (amp == std::string_view::npos) break;
        rest.remove_prefix(amp + 1);
    }
    out.append(fragment);
    return out;
}

std::string AccessLog::format_time_combined(std::time_t stamp) {
    struct tm tm_buf{};
    if (localtime_r(&stamp, &tm_buf) == nullptr) return "-";
    char buf[64]{};
    const size_t n = std::strftime(buf, sizeof(buf), "%d/%b/%Y:%H:%M:%S %z", &tm_buf);
    return std::string(buf, n);
}

std::string AccessLog::format_time_iso8601(std::time_t stamp) {
    struct tm tm_buf{};
    if (localtime_r(&stamp, &tm_buf) == nullptr) return "-";
    char buf[64]{};
    const size_t n = std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%S%z", &tm_buf);
    return std::string(buf, n);
}

std::string AccessLog::format_combined(const AccessLogRecord& record,
                                       std::string_view time_text) {
    std::string line;
    line.reserve(256);

    append_escaped_combined(line, or_dash(record.client_ip));
    line += " - - [";
    append_escaped_combined(line, time_text);
    line += "] \"";
    append_escaped_combined(line, or_dash(record.method));
    line.push_back(' ');
    append_escaped_combined(line, or_dash(redact_query(record.uri)));
    line.push_back(' ');
    append_escaped_combined(line, or_dash(record.protocol));
    line += "\" ";
    line += std::to_string(record.status_code);
    line.push_back(' ');
    line += std::to_string(record.bytes_sent);
    line += " \"";
    append_escaped_combined(line, or_dash(redact_query(record.referer)));
    line += "\" \"";
    append_escaped_combined(line, or_dash(record.user_agent));
    line += "\" ";
    line += format_double_ms(record.duration_ms);
    line += " \"";
    append_escaped_combined(line, or_dash(record.request_id));
    line += "\"\n";

    return line;
}

std::string AccessLog::format_json(const AccessLogRecord& record,
                                   std::string_view time_text) {
    std::string line;
    line.reserve(320);

    line += "{\"time\":\"";
    append_escaped_json(line, time_text);
    line += "\",\"client_ip\":\"";
    append_escaped_json(line, record.client_ip);
    line += "\",\"method\":\"";
    append_escaped_json(line, record.method);
    line += "\",\"uri\":\"";
    append_escaped_json(line, redact_query(record.uri));
    line += "\",\"protocol\":\"";
    append_escaped_json(line, record.protocol);
    line += "\",\"status\":";
    line += std::to_string(record.status_code);
    line += ",\"bytes_sent\":";
    line += std::to_string(record.bytes_sent);
    line += ",\"duration_ms\":";
    line += format_double_ms(record.duration_ms);
    line += ",\"referer\":\"";
    append_escaped_json(line, redact_query(record.referer));
    line += "\",\"user_agent\":\"";
    append_escaped_json(line, record.user_agent);
    line += "\",\"request_id\":\"";
    append_escaped_json(line, record.request_id);
    line += "\"}\n";

    return line;
}

bool AccessLog::open(const Config& config) {
    std::lock_guard lock(mutex_);

    path_ = config.access_log_path;
    if (!parse_access_log_format(config.access_log_format, format_)) {
        format_ = AccessLogFormat::COMBINED;
    }
    max_size_bytes_ = static_cast<size_t>(config.access_log_max_size_mb) * 1024 * 1024;
    keep_ = config.access_log_keep;
    last_flush_ = std::chrono::steady_clock::now();

    return open_file_locked();
}

bool AccessLog::open_file_locked() {
    if (owns_fd_ && fd_ >= 0) {
        ::close(fd_);
    }
    fd_ = -1;
    owns_fd_ = false;
    file_size_ = 0;

    if (path_.empty()) {
        fd_ = STDOUT_FILENO;
        return true;
    }

    const int fd = ::open(path_.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0640);
    if (fd < 0) {
        LOG_ERROR("Failed to open access log " + path_ + ": " + js::safe_strerror(errno));
        return false;
    }

    struct stat st{};
    if (::fstat(fd, &st) == 0 && st.st_size > 0) {
        file_size_ = static_cast<size_t>(st.st_size);
    }

    fd_ = fd;
    owns_fd_ = true;
    return true;
}

void AccessLog::write(const AccessLogRecord& record) {
    const std::time_t now = std::time(nullptr);

    std::lock_guard lock(mutex_);
    if (fd_ < 0) return;

    if (format_ == AccessLogFormat::JSON) {
        buffer_ += format_json(record, format_time_iso8601(now));
    } else {
        buffer_ += format_combined(record, format_time_combined(now));
    }

    const auto steady_now = std::chrono::steady_clock::now();
    if (buffer_.size() >= FLUSH_THRESHOLD || steady_now - last_flush_ >= FLUSH_INTERVAL) {
        flush_locked();
    }
}

void AccessLog::flush() {
    std::lock_guard lock(mutex_);
    flush_locked();
}

void AccessLog::flush_locked() {
    last_flush_ = std::chrono::steady_clock::now();
    if (buffer_.empty() || fd_ < 0) {
        buffer_.clear();
        return;
    }

    // Rotate before the write so that the configured size stays an upper bound.
    if (owns_fd_ && max_size_bytes_ > 0 && keep_ > 0 &&
        file_size_ + buffer_.size() > max_size_bytes_ && file_size_ > 0) {
        rotate_locked();
    }

    write_all_locked(buffer_);
    buffer_.clear();
}

void AccessLog::write_all_locked(std::string_view data) {
    size_t written = 0;
    while (written < data.size()) {
        const auto n = ::write(fd_, data.data() + written, data.size() - written);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return; // Give up on this batch; never block or spin the worker
        }
        written += static_cast<size_t>(n);
    }
    file_size_ += written;
}

void AccessLog::rotate_locked() {
    // justserver.log.<keep> is dropped, every older generation shifts up by one
    // and the live file becomes justserver.log.1.
    ::unlink((path_ + "." + std::to_string(keep_)).c_str());
    for (int i = keep_ - 1; i >= 1; --i) {
        const std::string from = path_ + "." + std::to_string(i);
        const std::string to = path_ + "." + std::to_string(i + 1);
        ::rename(from.c_str(), to.c_str());
    }
    if (::rename(path_.c_str(), (path_ + ".1").c_str()) != 0) {
        LOG_WARN("Access log rotation failed: " + js::safe_strerror(errno));
        return;
    }
    if (!open_file_locked()) {
        LOG_ERROR("Access log could not be reopened after rotation");
    }
}

void AccessLog::reopen() {
    std::lock_guard lock(mutex_);
    flush_locked();
    if (path_.empty()) return;
    open_file_locked();
}

void AccessLog::close() {
    std::lock_guard lock(mutex_);
    flush_locked();
    if (owns_fd_ && fd_ >= 0) {
        ::close(fd_);
    }
    fd_ = -1;
    owns_fd_ = false;
}

} // namespace js
