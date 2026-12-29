#include "core/access_log.hpp"

#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

namespace {

js::AccessLogRecord sample_record() {
    js::AccessLogRecord record;
    record.client_ip = "203.0.113.7";
    record.method = "GET";
    record.uri = "/index.html?a=1";
    record.protocol = "HTTP/1.1";
    record.status_code = 200;
    record.bytes_sent = 1234;
    record.duration_ms = 12.5;
    record.referer = "https://example.test/";
    record.user_agent = "curl/8.0";
    record.request_id = "abc-123";
    return record;
}

std::string read_file(const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary);
    std::ostringstream out;
    out << file.rdbuf();
    return out.str();
}

} // namespace

void run_access_log_tests() {
    // Combined format
    const auto line = js::AccessLog::format_combined(sample_record(),
                                                     "10/Oct/2000:13:55:36 +0000");
    assert(line ==
           "203.0.113.7 - - [10/Oct/2000:13:55:36 +0000] \"GET /index.html?a=[REDACTED] HTTP/1.1\" "
           "200 1234 \"https://example.test/\" \"curl/8.0\" 12.500 \"abc-123\"\n");
    std::cout << "  [PASS] Access log combined formatting\n";

    // JSON format
    const auto json = js::AccessLog::format_json(sample_record(),
                                                 "2000-10-10T13:55:36+0000");
    assert(json ==
           "{\"time\":\"2000-10-10T13:55:36+0000\",\"client_ip\":\"203.0.113.7\","
           "\"method\":\"GET\",\"uri\":\"/index.html?a=[REDACTED]\",\"protocol\":\"HTTP/1.1\","
           "\"status\":200,\"bytes_sent\":1234,\"duration_ms\":12.500,"
           "\"referer\":\"https://example.test/\",\"user_agent\":\"curl/8.0\","
           "\"request_id\":\"abc-123\"}\n");
    std::cout << "  [PASS] Access log JSON formatting\n";

    // Query values are redacted in URI and Referer, names are preserved
    assert(js::AccessLog::redact_query("/p") == "/p");
    assert(js::AccessLog::redact_query("/p?") == "/p?");
    assert(js::AccessLog::redact_query("/p?token=abc&user=bob&flag&x=") ==
           "/p?token=[REDACTED]&user=[REDACTED]&flag&x=[REDACTED]");
    assert(js::AccessLog::redact_query("/p?a=1=2#frag") == "/p?a=[REDACTED]#frag");
    auto secret = sample_record();
    secret.uri = "/login?session=SECRET1&next=/home";
    secret.referer = "https://ref.test/cb?code=SECRET2";
    for (const auto& out : {js::AccessLog::format_combined(secret, "x"),
                            js::AccessLog::format_json(secret, "x")}) {
        assert(out.find("SECRET1") == std::string::npos);
        assert(out.find("SECRET2") == std::string::npos);
        assert(out.find("/login?session=[REDACTED]&next=[REDACTED]") != std::string::npos);
        assert(out.find("https://ref.test/cb?code=[REDACTED]") != std::string::npos);
    }
    std::cout << "  [PASS] Access log query redaction\n";

    // Empty optional fields render as "-" in the combined format
    js::AccessLogRecord bare;
    bare.client_ip = "127.0.0.1";
    bare.method = "GET";
    bare.uri = "/";
    bare.protocol = "HTTP/1.1";
    bare.status_code = 404;
    const auto bare_line = js::AccessLog::format_combined(bare, "-");
    assert(bare_line.find("\"-\" \"-\"") != std::string::npos);

    // Log injection: a crafted User-Agent must not terminate the line or
    // forge a second entry.
    auto evil = sample_record();
    const std::string evil_ua =
        "Mozilla\" 200 0 \"-\" \"x\n127.0.0.1 - - [x] \"GET /forged HTTP/1.1\"\r\n\tbad\x01";
    evil.user_agent = evil_ua;

    const auto evil_combined = js::AccessLog::format_combined(evil, "x");
    // Exactly one line.
    assert(evil_combined.find('\n') == evil_combined.size() - 1);
    assert(evil_combined.find('\r') == std::string::npos);
    assert(evil_combined.find("Mozilla\\\" 200") != std::string::npos);
    assert(evil_combined.find("\\n127.0.0.1") != std::string::npos);
    assert(evil_combined.find("\\r\\n\\tbad\\x01") != std::string::npos);
    // The forged request line survives only as escaped text inside the
    // user-agent field, it can never become a log entry of its own.
    assert(evil_combined.find("\\\"GET /forged HTTP/1.1\\\"") != std::string::npos);
    std::cout << "  [PASS] Access log combined escaping of a hostile user agent\n";

    const auto evil_json = js::AccessLog::format_json(evil, "x");
    assert(evil_json.find('\n') == evil_json.size() - 1);
    assert(evil_json.find('\r') == std::string::npos);
    assert(evil_json.find("Mozilla\\\" 200") != std::string::npos);
    assert(evil_json.find("\\r\\n\\tbad\\u0001") != std::string::npos);
    std::cout << "  [PASS] Access log JSON escaping of a hostile user agent\n";

    // Oversized fields are truncated so one request cannot blow up a line
    auto huge = sample_record();
    const std::string huge_ua(js::AccessLog::MAX_FIELD_LENGTH * 4, 'A');
    huge.user_agent = huge_ua;
    const auto huge_line = js::AccessLog::format_combined(huge, "x");
    assert(huge_line.size() < js::AccessLog::MAX_FIELD_LENGTH * 2);
    std::cout << "  [PASS] Access log field truncation\n";

    // File sink: write, flush and reopen
    const auto dir = std::filesystem::temp_directory_path() / "justserver-access-log-test";
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    const auto log_path = dir / "access.log";

    js::Config config = js::Config::defaults();
    config.access_log_enabled = true;
    config.access_log_path = log_path.string();
    config.access_log_format = "json";
    config.access_log_max_size_mb = 0;
    config.access_log_keep = 2;

    {
        js::AccessLog log;
        assert(log.open(config));
        assert(log.is_open());
        log.write(sample_record());
        log.flush();

        const auto written = read_file(log_path);
        assert(written.find("\"status\":200") != std::string::npos);

        // reopen() must keep appending to the configured path
        std::filesystem::rename(log_path, dir / "access.log.rotated");
        log.reopen();
        log.write(sample_record());
        log.flush();
        assert(std::filesystem::exists(log_path));
        assert(!read_file(log_path).empty());
    }

    std::cout << "  [PASS] Access log file sink and reopen\n";

    // Size-based rotation: the live file is renamed to .1 and a new one opened
    const auto rotate_path = dir / "rotate.log";
    js::Config rotate_config = js::Config::defaults();
    rotate_config.access_log_enabled = true;
    rotate_config.access_log_path = rotate_path.string();
    rotate_config.access_log_max_size_mb = 1;
    rotate_config.access_log_keep = 2;
    {
        js::AccessLog log;
        assert(log.open(rotate_config));
        for (int i = 0; i < 20000; ++i) {
            log.write(sample_record());
        }
        log.flush();
    }
    assert(std::filesystem::exists(rotate_path));
    assert(std::filesystem::exists(dir / "rotate.log.1"));
    assert(std::filesystem::file_size(dir / "rotate.log.1") <= 1024 * 1024);
    std::cout << "  [PASS] Access log size rotation\n";

    std::filesystem::remove_all(dir);
}
