#include "core/config.hpp"
#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>

void run_config_tests() {
    const auto path = std::filesystem::temp_directory_path() / "justserver-test-config.conf";
    {
        std::ofstream file(path);
        file << "antibot_geoip_enabled = true\n"
             << "antibot_geoip_database = /tmp/country.mmdb\n"
        << "antibot_blocked_countries = ru, CN, ,us\n"
        << "wasm_enabled = true\n"
        << "wasm_plugin_dir = /tmp/plugins\n"
        << "wasm_max_memory_mb = 32\n"
        << "wasm_timeout_ms = 50\n"
        << "acme_enabled = true\n"
        << "acme_email = admin@example.test\n"
        << "acme_domains = example.test, www.example.test\n"
        << "acme_storage = /tmp/acme\n"
        << "acme_use_staging = true\n"
        << "http3_enabled = true\n"
        << "http3_port = 9443\n";
    }

    auto config = js::Config::load_from_file(path.string());
    std::filesystem::remove(path);
    assert(config.geoip_enabled);
    assert(config.geoip_database_path == "/tmp/country.mmdb");
    assert(config.geoip_blocked_countries.size() == 3);
    assert(config.geoip_blocked_countries[0] == "ru");
    assert(config.geoip_blocked_countries[1] == "CN");
    assert(config.geoip_blocked_countries[2] == "us");
    assert(config.wasm_enabled);
    assert(config.wasm_plugin_dir == "/tmp/plugins");
    assert(config.wasm_max_memory_bytes == 32 * 1024 * 1024);
    assert(config.wasm_execution_timeout_ms == 50);
    assert(config.acme_enabled);
    assert(config.acme_email == "admin@example.test");
    assert(config.acme_domains.size() == 2);
    assert(config.acme_storage_path == "/tmp/acme");
    assert(config.acme_use_staging);
    assert(config.http3_enabled);
    assert(config.http3_port == 9443);
    std::cout << "  [PASS] GeoIP, WASM, ACME, and HTTP/3 configuration parsing\n";

    // Access log, graceful shutdown and health endpoint defaults
    const auto defaults = js::Config::defaults();
    assert(!defaults.access_log_enabled);
    assert(defaults.access_log_path.empty());
    assert(defaults.access_log_format == "combined");
    assert(defaults.access_log_max_size_mb == 100);
    assert(defaults.access_log_keep == 5);
    assert(defaults.shutdown_grace_period_ms == 10000);
    assert(defaults.health_endpoints_enabled);
    std::cout << "  [PASS] Access log, shutdown and health endpoint defaults\n";

    // Valid values are accepted
    const auto ops_path = std::filesystem::temp_directory_path() / "justserver-test-ops.conf";
    {
        std::ofstream file(ops_path);
        file << "access_log_enabled = true\n"
             << "access_log_path = /tmp/justserver-access.log\n"
             << "access_log_format = json\n"
             << "access_log_max_size_mb = 0\n"
             << "access_log_keep = 3\n"
             << "shutdown_grace_period_ms = 2500\n"
             << "health_endpoints_enabled = false\n";
    }
    auto ops = js::Config::load_from_file(ops_path.string());
    std::filesystem::remove(ops_path);
    assert(ops.access_log_enabled);
    assert(ops.access_log_path == "/tmp/justserver-access.log");
    assert(ops.access_log_format == "json");
    assert(ops.access_log_max_size_mb == 0);
    assert(ops.access_log_keep == 3);
    assert(ops.shutdown_grace_period_ms == 2500);
    assert(!ops.health_endpoints_enabled);
    std::cout << "  [PASS] Access log, shutdown and health endpoint parsing\n";

    // Out-of-range and malformed values must fall back to the safe defaults
    // instead of wrapping, throwing or disabling the limit.
    const auto bad_path = std::filesystem::temp_directory_path() / "justserver-test-bad.conf";
    {
        std::ofstream file(bad_path);
        file << "access_log_format = xml\n"
             << "access_log_max_size_mb = -5\n"
             << "access_log_keep = 99999\n"
             << "shutdown_grace_period_ms = not-a-number\n";
    }
    auto bad = js::Config::load_from_file(bad_path.string());
    std::filesystem::remove(bad_path);
    assert(bad.access_log_format == "combined");
    assert(bad.access_log_max_size_mb == 100);
    assert(bad.access_log_keep == 5);
    assert(bad.shutdown_grace_period_ms == 10000);
    std::cout << "  [PASS] Invalid access log and shutdown values fall back to defaults\n";

    // Legacy numeric keys used to be parsed with std::stoi plus a narrowing
    // cast: "port = 99999999" silently wrapped to an unrelated port and a
    // malformed value threw. Every numeric key is range checked now.
    const auto numeric_path =
        std::filesystem::temp_directory_path() / "justserver-test-numeric.conf";
    {
        std::ofstream file(numeric_path);
        file << "port = 99999999\n"
             << "backlog = 0\n"
             << "worker_threads = oops\n"
             << "max_request_size = -1\n"
             << "waf_body_inspection_limit = 99999999999999\n"
             << "wasm_max_memory_mb = 1000000\n"
             << "max_total_connections = 0\n"
             << "max_memory_bytes = not-a-number\n"
             << "drop_uid = -7\n"
             << "rate_limit_rps = NaNsense\n";
    }
    auto numeric = js::Config::load_from_file(numeric_path.string());
    std::filesystem::remove(numeric_path);
    assert(numeric.port == defaults.port);
    assert(numeric.backlog == defaults.backlog);
    assert(numeric.worker_threads == defaults.worker_threads);
    assert(numeric.max_request_size == defaults.max_request_size);
    assert(numeric.waf_body_inspection_limit == defaults.waf_body_inspection_limit);
    assert(numeric.wasm_max_memory_bytes == defaults.wasm_max_memory_bytes);
    assert(numeric.max_total_connections == defaults.max_total_connections);
    assert(numeric.max_memory_bytes == defaults.max_memory_bytes);
    assert(numeric.drop_uid == defaults.drop_uid);
    assert(numeric.rate_limit_rps == defaults.rate_limit_rps);

    // Valid values in range are still accepted.
    const auto good_path =
        std::filesystem::temp_directory_path() / "justserver-test-numeric-ok.conf";
    {
        std::ofstream file(good_path);
        file << "port = 8080\n"
             << "worker_threads = 3\n"
             << "max_request_size = 1048576\n"
             << "rate_limit_rps = 12.5\n"
             << "drop_uid = 65534\n";
    }
    auto good = js::Config::load_from_file(good_path.string());
    std::filesystem::remove(good_path);
    assert(good.port == 8080);
    assert(good.worker_threads == 3);
    assert(good.max_request_size == 1048576);
    assert(good.rate_limit_rps > 12.4 && good.rate_limit_rps < 12.6);
    assert(good.drop_uid == 65534);
    std::cout << "  [PASS] Numeric configuration keys are range checked\n";
}
