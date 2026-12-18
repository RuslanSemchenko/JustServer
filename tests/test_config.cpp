#include "core/config.hpp"
#include "core/router.hpp"
#include "http/file_handler.hpp"
#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

namespace {

// SHA-256 of "s3cr3t", the only password used by the basic-auth tests.
constexpr const char* kSecretHashB64 = "{SHA256}TnOMpVY8Bs/QAYKZkz1Y2x3Yv5f2lz3Jm/bNxktVUL0=";
constexpr const char* kSecretHashHex =
    "{SHA256-HEX}4e738ca5563c06cfd0018299933d58db1dd8bf97f6973dc99bf6cdc64b5550bd";
constexpr const char* kValidCredentials = "Basic YWxpY2U6czNjcjN0";   // alice:s3cr3t
constexpr const char* kInvalidCredentials = "Basic YWxpY2U6d3Jvbmc="; // alice:wrong

js::HttpRequest make_request(const std::string& path, const std::string& host) {
    js::HttpRequest req;
    req.method = js::HttpMethod::GET;
    req.method_str = "GET";
    req.uri = path;
    req.path = path;
    req.version = "HTTP/1.1";
    if (!host.empty()) req.headers["Host"] = host;
    return req;
}

void write_file(const std::filesystem::path& path, std::string_view content) {
    std::filesystem::create_directories(path.parent_path());
    std::ofstream file(path);
    file << content;
}

// Build a small tree of document roots plus a main config file that exercises
// the block syntax, and return the path of the main config file.
std::filesystem::path build_vhost_fixture(const std::filesystem::path& base) {
    std::filesystem::remove_all(base);

    write_file(base / "default-root" / "index.html", "default root");
    write_file(base / "example-root" / "index.html", "example root");
    write_file(base / "example-root" / "404.html", "custom not found");
    write_file(base / "example-root" / "api" / "data.txt", "api data");
    write_file(base / "example-root" / "spa.html", "single page app");
    write_file(base / "wild-root" / "index.html", "wildcard root");

    write_file(base / "conf.d" / "blog.conf",
               "host blog.example.com {\n"
               "    document_root = " + (base / "wild-root").string() + "\n"
               "}\n");

    const auto config_path = base / "justserver.conf";
    std::ofstream file(config_path);
    file << "document_root = " << (base / "default-root").string() << "\n"
         << "index_file = index.html\n"
         << "port = 9443\n"
         << "\n"
         << "host default.test {\n"
         << "    default = true\n"
         << "}\n"
         << "\n"
         << "host example.com, www.example.com {\n"
         << "    document_root = " << (base / "example-root").string() << "\n"
         << "    server_name = alias.example.com\n"
         << "\n"
         << "    location = /exact {\n"
         << "        redirect 301 /elsewhere\n"
         << "    }\n"
         << "    location /exact {\n"
         << "        deny\n"
         << "    }\n"
         << "    location /admin {\n"
         << "        allow 127.0.0.1\n"
         << "        allow 2001:db8::/32\n"
         << "        deny all\n"
         << "    }\n"
         << "    location /api {\n"
         << "        error_page 404 /404.html\n"
         << "    }\n"
         << "    location /api/v2 {\n"
         << "        root " << (base / "wild-root").string() << "\n"
         << "    }\n"
         << "    location /private {\n"
         << "        basic_auth \"Restricted Area\" alice:" << kSecretHashB64
         << " bob:" << kSecretHashHex << "\n"
         << "    }\n"
         << "    location /limited {\n"
         << "        rate_limit 1 2\n"
         << "    }\n"
         << "    location /app {\n"
         << "        try_files $uri /spa.html\n"
         << "    }\n"
         << "    location ~ \\.png$ {\n"
         << "        deny\n"
         << "    }\n"
         << "}\n"
         << "\n"
         << "host *.example.net {\n"
         << "    document_root = " << (base / "wild-root").string() << "\n"
         << "}\n"
         << "\n"
         << "include " << (base / "conf.d" / "*.conf").string() << "\n";
    return config_path;
}

void run_host_matching_tests(const js::Router& router) {
    // Exact name, case-insensitive, with the port stripped
    const auto* host = router.select_host("EXAMPLE.CoM:8443");
    assert(host != nullptr);
    assert(host->name == "example.com");

    // Alias declared in the host header line and via server_name
    assert(router.select_host("www.example.com")->name == "example.com");
    assert(router.select_host("alias.example.com")->name == "example.com");

    // A trailing root dot is not significant
    assert(router.select_host("example.com.")->name == "example.com");

    // Wildcard host, longest suffix wins over the default
    assert(router.select_host("shop.example.net")->name == "*.example.net");
    assert(router.select_host("a.b.example.net")->name == "*.example.net");

    // "*.example.net" must not swallow the bare apex name
    assert(router.select_host("example.net")->name == "default.test");

    // Included file contributed another host
    assert(router.select_host("blog.example.com")->name == "blog.example.com");

    // Unknown, empty and malformed authorities fall back to the default host
    assert(router.select_host("unknown.test")->name == "default.test");
    assert(router.select_host("")->name == "default.test");
    assert(router.select_host("bad host!")->name == "default.test");
    assert(router.select_host("example.com:notaport")->name == "default.test");
    assert(router.select_host(std::string(400, 'a'))->name == "default.test");

    // Normalization rejects everything that cannot be a host name
    assert(!js::Router::normalize_request_host("").has_value());
    assert(!js::Router::normalize_request_host("ex ample.com").has_value());
    assert(!js::Router::normalize_request_host("example.com:99999999").has_value());
    assert(js::Router::normalize_request_host("Example.COM:443").value() == "example.com");
    std::cout << "  [PASS] Virtual host matching (exact, alias, wildcard, default, invalid)\n";
}

void run_location_tests(const js::Router& router) {
    // Exact match wins over the equally named prefix match
    auto exact = router.route(make_request("/exact", "example.com"), "203.0.113.7");
    assert(exact.handled);
    assert(exact.response.status_code == 301);
    assert(exact.response.headers.at("Location") == "/elsewhere");

    // The prefix rule still covers everything below it
    auto prefix = router.route(make_request("/exactly/here", "example.com"), "203.0.113.7");
    assert(prefix.handled);
    assert(prefix.response.status_code == 403);

    // Longest prefix wins: /api/v2 overrides the /api root
    auto longest = router.route(make_request("/api/v2/items", "example.com"), "203.0.113.7");
    assert(!longest.handled);
    assert(longest.location != nullptr);
    assert(longest.location->pattern == "/api/v2");
    assert(longest.document_root.filename() == "wild-root");

    // Regex is only consulted when no prefix matched
    auto regex = router.route(make_request("/images/logo.png", "example.com"), "203.0.113.7");
    assert(regex.handled);
    assert(regex.response.status_code == 403);

    // No location at all: the host document root is used unchanged
    auto plain = router.route(make_request("/index.html", "example.com"), "203.0.113.7");
    assert(!plain.handled);
    assert(plain.location == nullptr);
    assert(plain.document_root.filename() == "example-root");
    std::cout << "  [PASS] Location priority (exact, longest prefix, regex) and redirect\n";
}

void run_ip_rule_tests(const js::Router& router) {
    auto allowed = router.route(make_request("/admin/panel", "example.com"), "127.0.0.1");
    assert(!allowed.handled);

    auto allowed_v6 = router.route(make_request("/admin/panel", "example.com"), "2001:db8::1");
    assert(!allowed_v6.handled);

    auto blocked = router.route(make_request("/admin/panel", "example.com"), "10.0.0.5");
    assert(blocked.handled);
    assert(blocked.response.status_code == 403);

    auto blocked_v6 = router.route(make_request("/admin/panel", "example.com"), "2001:dead::1");
    assert(blocked_v6.handled);
    assert(blocked_v6.response.status_code == 403);

    // An unparsable peer address fails closed when rules are configured
    auto garbage = router.route(make_request("/admin/panel", "example.com"), "not-an-ip");
    assert(garbage.handled);
    assert(garbage.response.status_code == 403);
    std::cout << "  [PASS] Location allow/deny by IP and CIDR (IPv4 and IPv6)\n";
}

void run_basic_auth_tests(const js::Router& router) {
    auto missing = router.route(make_request("/private/notes", "example.com"), "127.0.0.1");
    assert(missing.handled);
    assert(missing.response.status_code == 401);
    assert(missing.response.headers.at("WWW-Authenticate").find("Restricted Area") !=
           std::string::npos);

    auto wrong = make_request("/private/notes", "example.com");
    wrong.headers["Authorization"] = kInvalidCredentials;
    auto wrong_result = router.route(wrong, "127.0.0.1");
    assert(wrong_result.handled);
    assert(wrong_result.response.status_code == 401);

    auto good = make_request("/private/notes", "example.com");
    good.headers["Authorization"] = kValidCredentials;
    auto good_result = router.route(good, "127.0.0.1");
    assert(!good_result.handled);

    // A malformed scheme or payload must never authenticate
    auto malformed = make_request("/private/notes", "example.com");
    malformed.headers["Authorization"] = "Basic not-base64!!";
    assert(router.route(malformed, "127.0.0.1").response.status_code == 401);
    std::cout << "  [PASS] Location basic auth (missing, wrong, correct, malformed header)\n";
}

void run_rate_limit_tests(const js::Router& router) {
    // burst = 2, so the third immediate request from the same IP is rejected
    assert(!router.route(make_request("/limited/a", "example.com"), "198.51.100.9").handled);
    assert(!router.route(make_request("/limited/b", "example.com"), "198.51.100.9").handled);
    auto limited = router.route(make_request("/limited/c", "example.com"), "198.51.100.9");
    assert(limited.handled);
    assert(limited.response.status_code == 429);

    // The bucket is per IP: another client is unaffected
    assert(!router.route(make_request("/limited/a", "example.com"), "198.51.100.10").handled);
    std::cout << "  [PASS] Location rate limiting is per IP and per location\n";
}

void run_try_files_and_error_page_tests(const js::Router& router,
                                        const js::Config& config,
                                        const std::filesystem::path& base) {
    // try_files falls back to the configured page when $uri does not exist
    auto fallback = router.route(make_request("/app/route", "example.com"), "127.0.0.1");
    assert(!fallback.handled);
    assert(fallback.path_override == "/spa.html");

    // error_page is recorded for the matching location
    auto api = router.route(make_request("/api/missing.txt", "example.com"), "127.0.0.1");
    assert(!api.handled);
    const auto* page = js::Router::find_error_page(api.location, 404);
    assert(page != nullptr);
    assert(page->path == "/404.html");
    assert(js::Router::find_error_page(api.location, 500) == nullptr);

    // The file handler honours the routed document root and the path override
    js::FileHandler handler(config);
    js::FileRequestContext ctx;
    ctx.document_root = api.document_root;
    ctx.index_file = api.index_file;

    auto existing = handler.serve(make_request("/api/data.txt", "example.com"), ctx);
    assert(existing.status_code == 200);
    assert(existing.body == "api data");

    auto missing = handler.serve(make_request("/api/missing.txt", "example.com"), ctx);
    assert(missing.status_code == 404);

    auto error_body = handler.serve_uri_path(page->path, ctx);
    assert(error_body.has_value());
    assert(error_body->body == "custom not found");

    // Path traversal stays blocked for a per-host document root
    auto traversal = handler.serve(make_request("/../default-root/index.html", "example.com"), ctx);
    assert(traversal.status_code == 403);
    assert(!handler.serve_uri_path("/../default-root/index.html", ctx).has_value());

    // The default host still serves the top-level document_root
    js::FileRequestContext default_ctx;
    default_ctx.document_root = base / "default-root";
    default_ctx.index_file = "index.html";
    auto default_index = handler.serve(make_request("/", "unknown.test"), default_ctx);
    assert(default_index.status_code == 200);
    assert(default_index.body == "default root");
    std::cout << "  [PASS] try_files, error_page lookup and per-host document roots\n";
}

void run_virtual_host_tests() {
    const auto base = std::filesystem::temp_directory_path() / "justserver-test-vhosts";
    const auto config_path = build_vhost_fixture(base);

    const auto config = js::Config::load_from_file(config_path.string());

    // The flat keys outside the blocks are still applied
    assert(config.port == 9443);
    assert(config.document_root == base / "default-root");

    // Four hosts from the main file plus one from the included file
    assert(config.virtual_hosts.size() == 4);
    assert(config.virtual_hosts[0].name == "default.test");
    assert(config.virtual_hosts[0].is_default);
    // A host without its own document_root inherits the top-level one
    assert(config.virtual_hosts[0].document_root == base / "default-root");
    assert(config.virtual_hosts[1].name == "example.com");
    assert(config.virtual_hosts[1].server_names.size() == 2);
    assert(config.virtual_hosts[1].locations.size() == 9);
    assert(config.virtual_hosts[1].locations[0].match_type == js::LocationMatch::EXACT);
    assert(config.virtual_hosts[1].locations[1].match_type == js::LocationMatch::PREFIX);
    assert(config.virtual_hosts[1].locations.back().match_type == js::LocationMatch::REGEX);
    assert(config.virtual_hosts[3].name == "blog.example.com");
    std::cout << "  [PASS] Block configuration and include parsing\n";

    const js::Router router(config);
    assert(router.enabled());

    run_host_matching_tests(router);
    run_location_tests(router);
    run_ip_rule_tests(router);
    run_basic_auth_tests(router);
    run_rate_limit_tests(router);
    run_try_files_and_error_page_tests(router, config, base);

    std::filesystem::remove_all(base);
}

void run_legacy_compatibility_tests() {
    // A configuration without a single block must behave exactly as before:
    // no virtual hosts, a disabled router and the flat document root in use.
    const auto path = std::filesystem::temp_directory_path() / "justserver-test-legacy.conf";
    {
        std::ofstream file(path);
        file << "# plain old configuration\n"
             << "document_root = /var/www/legacy\n"
             << "index_file = home.html\n"
             << "worker_threads = 7\n"
             << "csp_value = default-src 'self'; img-src 'self' data:\n"
             << "server_header = web\n";
    }
    const auto config = js::Config::load_from_file(path.string());
    std::filesystem::remove(path);

    assert(config.virtual_hosts.empty());
    assert(config.document_root == "/var/www/legacy");
    assert(config.index_file == "home.html");
    assert(config.worker_threads == 7);
    assert(config.security_headers.csp_value == "default-src 'self'; img-src 'self' data:");
    assert(config.server_header == "web");

    const js::Router router(config);
    assert(!router.enabled());
    assert(router.select_host("anything.test") == nullptr);
    assert(!router.route(make_request("/", "anything.test"), "127.0.0.1").handled);
    std::cout << "  [PASS] Legacy flat configuration stays fully supported\n";
}

void run_malformed_block_tests() {
    // Broken blocks must be skipped without disturbing the rest of the file
    // and without ever producing a host that cannot be reached.
    const auto path = std::filesystem::temp_directory_path() / "justserver-test-blocks.conf";
    {
        std::ofstream file(path);
        file << "host bad!name {\n"
             << "    document_root = /tmp/nope\n"
             << "}\n"
             << "unknown_block something {\n"
             << "    nested {\n"
             << "    }\n"
             << "}\n"
             << "port = 8081\n"
             << "host good.test {\n"
             << "    location /ok {\n"
             << "        redirect 999 /bad\n"
             << "        deny 999.1.1.1\n"
             << "        rate_limit -1 0\n"
             << "        error_page 42 /nope\n"
             << "    }\n"
             << "    location {\n"
             << "    }\n"
             << "}\n"
             << "include /nonexistent/directory/*.conf\n";
    }
    const auto config = js::Config::load_from_file(path.string());
    std::filesystem::remove(path);

    assert(config.port == 8081);
    assert(config.virtual_hosts.size() == 1);
    const auto& host = config.virtual_hosts[0];
    assert(host.name == "good.test");
    assert(host.is_default); // Promoted so that no request is left unrouted
    assert(host.locations.size() == 1);
    assert(host.locations[0].redirect_code == 0);
    assert(host.locations[0].ip_rules.empty());
    assert(host.locations[0].rate_limit_rps == 0.0);
    assert(host.locations[0].error_pages.empty());
    std::cout << "  [PASS] Malformed hosts, locations and directives are rejected safely\n";
}

} // namespace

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

    // Virtual hosts, location blocks and the block/include syntax
    run_legacy_compatibility_tests();
    run_malformed_block_tests();
    run_virtual_host_tests();
}
