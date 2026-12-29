// Fuzz target for access log formatting with hostile request fields
// (log injection, unbounded lines, query redaction).
// Run: ./fuzz_access_log -max_len=16384

#include "core/access_log.hpp"
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>

namespace {

// Field count includes all eight string fields of AccessLogRecord.
constexpr size_t FIELD_COUNT = 8;

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    std::string_view input(reinterpret_cast<const char*>(data), size);

    // Split the input on 0xff bytes into the record's fields.
    std::string_view fields[FIELD_COUNT];
    size_t field = 0;
    size_t start = 0;
    for (size_t i = 0; i <= input.size() && field < FIELD_COUNT; ++i) {
        if (i == input.size() || static_cast<unsigned char>(input[i]) == 0xff) {
            fields[field++] = input.substr(start, i - start);
            start = i + 1;
        }
    }

    std::string redacted = js::AccessLog::redact_query(fields[2]);

    js::AccessLogRecord record;
    record.client_ip = fields[0];
    record.method = fields[1];
    record.uri = redacted;
    record.protocol = fields[3];
    record.referer = fields[4];
    record.user_agent = fields[5];
    record.request_id = fields[6];
    record.status_code = size > 0 ? static_cast<int>(data[0]) * 4 : 0;
    record.bytes_sent = size;
    record.duration_ms = static_cast<double>(size) / 3.0;

    // Every field is truncated to MAX_FIELD_LENGTH before escaping, and an
    // escape expands a byte to at most 6 output bytes ("\u00XX").
    const size_t bound = FIELD_COUNT * (js::AccessLog::MAX_FIELD_LENGTH * 6 + 64) + 512;

    for (int json = 0; json < 2; ++json) {
        std::string line = json ? js::AccessLog::format_json(record, fields[7])
                                : js::AccessLog::format_combined(record, fields[7]);
        if (line.size() > bound) std::abort();
        // Exactly one entry per record: no raw CR/LF except a final newline.
        auto body = std::string_view(line);
        if (!body.empty() && body.back() == '\n') body.remove_suffix(1);
        if (body.find('\n') != std::string_view::npos ||
            body.find('\r') != std::string_view::npos) {
            std::abort();
        }
    }

    std::string escaped;
    js::AccessLog::append_escaped_combined(escaped, input);
    if (escaped.find('\n') != std::string::npos) std::abort();
    escaped.clear();
    js::AccessLog::append_escaped_json(escaped, input);
    if (escaped.find('\n') != std::string::npos) std::abort();
    return 0;
}
