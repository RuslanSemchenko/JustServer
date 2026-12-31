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

void run_tls_config_tests() {
    const auto defaults = js::Config::defaults();
    assert(defaults.ocsp_staple_file.empty());
    assert(defaults.tls_session_tickets);
    assert(defaults.tls_session_timeout == 300);
    assert(!defaults.mtls_enabled);
    assert(defaults.mtls_ca_cert.empty());
    assert(defaults.mtls_verify_depth == 3);

    const auto path = std::filesystem::temp_directory_path() / "justserver-test-tls.conf";
    {
        std::ofstream file(path);
        file << "ocsp_staple_file = /etc/justserver/ocsp.der\n"
             << "tls_session_tickets = false\n"
             << "tls_session_timeout = 86400\n"
             << "mtls_enabled = true\n"
             << "mtls_ca_cert = /etc/justserver/ca.pem\n"
             << "mtls_verify_depth = 5\n"
             << "host sni.test {\n"
             << "    ssl_certificate = /etc/justserver/sni.crt\n"
             << "    ssl_certificate_key = /etc/justserver/sni.key\n"
             << "}\n";
    }
    auto config = js::Config::load_from_file(path.string());
    assert(config.ocsp_staple_file == "/etc/justserver/ocsp.der");
    assert(!config.tls_session_tickets);
    assert(config.tls_session_timeout == 86400);
    assert(config.mtls_enabled);
    assert(config.mtls_ca_cert == "/etc/justserver/ca.pem");
    assert(config.mtls_verify_depth == 5);
    assert(config.config_errors.empty());
    assert(config.virtual_hosts.size() == 1);
    assert(config.virtual_hosts[0].ssl_certificate == "/etc/justserver/sni.crt");
    assert(config.virtual_hosts[0].ssl_certificate_key == "/etc/justserver/sni.key");

    // Out-of-range or malformed timeouts keep the default.
    for (const char* bad : {"86401", "-1", "abc", "99999999999"}) {
        {
            std::ofstream file(path);
            file << "tls_session_timeout = " << bad << "\n";
        }
        config = js::Config::load_from_file(path.string());
        assert(config.tls_session_timeout == 300);
    }

    // mTLS: depth is range-checked; enabled without CA fails closed.
    for (const char* bad : {"0", "11", "x"}) {
        {
            std::ofstream file(path);
            file << "mtls_verify_depth = " << bad << "\n";
        }
        config = js::Config::load_from_file(path.string());
        assert(config.mtls_verify_depth == 3);
    }
    {
        std::ofstream file(path);
        file << "mtls_enabled = true\n";
    }
    config = js::Config::load_from_file(path.string());
    assert(!config.config_errors.empty());
    std::filesystem::remove(path);
    std::cout << "  [PASS] TLS OCSP / session / SNI certificate keys\n";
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

namespace {

void test_proxy_protocol_and_cache_keys() {
    const auto path = std::filesystem::temp_directory_path() / "justserver-test-proxyproto.conf";
    write_file(path,
               "proxy_protocol = true\n"
               "proxy_protocol_trusted = 10.0.0.0/8, 2001:db8::/32\n"
               "proxy_cache_max_bytes = 1048576\n"
               "proxy_cache_max_entries = 99999999999\n"
               "host example.com {\n"
               "    location /php {\n"
               "        proxy_cache on\n"
               "    }\n"
               "    location /nocache {\n"
               "        proxy_cache off\n"
               "    }\n"
               "}\n");
    auto config = js::Config::load_from_file(path.string());
    assert(config.config_errors.empty());
    assert(config.proxy_protocol);
    assert(config.proxy_protocol_trusted.size() == 2);
    assert(config.proxy_protocol_trusted[0].prefix_bits == 8);
    assert(config.proxy_protocol_trusted[1].ipv6);
    assert(config.proxy_cache_max_bytes == 1048576);
    assert(config.proxy_cache_max_entries == 10000);  // out of range -> default
    assert(config.virtual_hosts.size() == 1);
    assert(config.virtual_hosts[0].locations.size() == 2);
    assert(config.virtual_hosts[0].locations[0].proxy_cache);
    assert(!config.virtual_hosts[0].locations[1].proxy_cache);

    // Defaults are off, invalid CIDRs and proxy_cache values fail closed.
    js::Config defaults;
    assert(!defaults.proxy_protocol);
    assert(defaults.proxy_protocol_trusted.empty());
    write_file(path,
               "proxy_protocol_trusted = 10.0.0.0/33, all\n"
               "host example.com {\n"
               "    location / {\n"
               "        proxy_cache maybe\n"
               "    }\n"
               "}\n");
    auto bad = js::Config::load_from_file(path.string());
    assert(bad.proxy_protocol_trusted.empty());
    assert(bad.config_errors.size() >= 3);
    std::filesystem::remove(path);
    std::cout << "  [PASS] proxy_protocol and proxy_cache keys\n";
}

void test_proxy_ssl_keys() {
    const auto path = std::filesystem::temp_directory_path() / "justserver-test-proxyssl.conf";
    write_file(path,
               "host example.com {\n"
               "    location /tls {\n"
               "        proxy_pass https://127.0.0.1:8443/v1\n"
               "        proxy_ssl_ca " + path.string() + "\n"
               "        proxy_ssl_server_name backend.internal\n"
               "    }\n"
               "    location /insecure {\n"
               "        proxy_pass https://localhost:8443\n"
               "        proxy_ssl_verify off\n"
               "    }\n"
               "    location /plain {\n"
               "        proxy_pass http://127.0.0.1:9000\n"
               "    }\n"
               "}\n");
    auto config = js::Config::load_from_file(path.string());
    assert(config.config_errors.empty());
    const auto& locs = config.virtual_hosts[0].locations;
    assert(locs.size() == 3);
    assert(locs[0].proxy_pass_tls && locs[0].proxy_pass_port == 8443);
    assert(locs[0].proxy_pass_prefix == "/v1");
    assert(locs[0].proxy_ssl_verify);
    assert(locs[0].proxy_ssl_ca == path.string());
    assert(locs[0].proxy_ssl_server_name == "backend.internal");
    assert(locs[1].proxy_pass_tls && !locs[1].proxy_ssl_verify);
    assert(locs[1].proxy_pass_host == "127.0.0.1");
    assert(!locs[2].proxy_pass_tls);
    assert(js::LocationConfig{}.proxy_ssl_verify);  // verification on by default

    // Invalid values fail closed: the location denies every request.
    write_file(path,
               "host example.com {\n"
               "    location /a {\n"
               "        proxy_pass https://127.0.0.1:8443\n"
               "        proxy_ssl_verify maybe\n"
               "    }\n"
               "    location /b {\n"
               "        proxy_pass https://127.0.0.1:8443\n"
               "        proxy_ssl_ca /nonexistent/ca.pem\n"
               "    }\n"
               "    location /c {\n"
               "        proxy_pass https://127.0.0.1:8443\n"
               "        proxy_ssl_server_name bad_name!\n"
               "    }\n"
               "    location /d {\n"
               "        proxy_ssl_server_name " + std::string(254, 'a') + "\n"
               "    }\n"
               "    location /e {\n"
               "        proxy_pass ftp://127.0.0.1:21\n"
               "    }\n"
               "}\n");
    auto bad = js::Config::load_from_file(path.string());
    assert(bad.config_errors.size() >= 5);
    for (const auto& loc : bad.virtual_hosts[0].locations) assert(loc.deny_all);
    std::filesystem::remove(path);
    std::cout << "  [PASS] proxy_pass https:// and proxy_ssl_* keys\n";
}

} // namespace

void run_config_tests() {
    test_proxy_protocol_and_cache_keys();
    test_proxy_ssl_keys();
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
        << "acme_account_key_secret = test-secret\n"
        << "acme_ca_file = /tmp/ca.pem\n"
        << "acme_http_port = 5002\n"
        << "http2_cleartext = true\n"
        << "http2_websockets = true\n"
        << "http3_enabled = true\n"
        << "http3_port = 9443\n"
        << "http3_require_retry = false\n";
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
    assert(config.acme_account_key_secret == "test-secret");
    assert(config.acme_ca_file == "/tmp/ca.pem");
    assert(config.acme_http_port == 5002);
    assert(config.http2_cleartext);
    assert(config.http2_websockets);
    assert(js::Config{}.http2_cleartext == false);   // off by default
    assert(js::Config{}.http2_websockets == false);
    assert(config.http3_enabled);
    assert(config.http3_port == 9443);
    assert(!config.http3_require_retry);
    assert(js::Config{}.http3_require_retry);
    std::cout << "  [PASS] GeoIP, WASM, ACME, and HTTP/3 configuration parsing\n";

    // Alt-Svc: advertised only with TLS + HTTP/3, port and max-age configurable
    {
        js::Config c;
        assert(c.http3_alt_svc);
        assert(c.http3_alt_svc_max_age == 86400);
        assert(js::build_alt_svc_value(c).empty());  // HTTP/3 off by default
        c.http3_enabled = true;
        assert(js::build_alt_svc_value(c) == "h3=\":8443\"; ma=86400");
        c.http3_port = 9443;
        c.http3_alt_svc_max_age = 60;
        assert(js::build_alt_svc_value(c) == "h3=\":9443\"; ma=60");
        c.tls_enabled = false;
        assert(js::build_alt_svc_value(c).empty());
        c.tls_enabled = true;
        c.http3_alt_svc = false;
        assert(js::build_alt_svc_value(c).empty());

        const auto alt_path =
            std::filesystem::temp_directory_path() / "justserver-test-altsvc.conf";
        {
            std::ofstream file(alt_path);
            file << "http3_alt_svc = false\nhttp3_alt_svc_max_age = 3600\n";
        }
        auto alt = js::Config::load_from_file(alt_path.string());
        {
            std::ofstream file(alt_path);
            file << "http3_alt_svc_max_age = 0\n";
        }
        auto alt_bad = js::Config::load_from_file(alt_path.string());
        {
            std::ofstream file(alt_path);
            file << "http3_alt_svc_max_age = 99999999999\n";
        }
        auto alt_big = js::Config::load_from_file(alt_path.string());
        std::filesystem::remove(alt_path);
        assert(!alt.http3_alt_svc);
        assert(alt.http3_alt_svc_max_age == 3600);
        assert(alt_bad.http3_alt_svc_max_age == 86400);
        assert(alt_big.http3_alt_svc_max_age == 86400);
    }
    std::cout << "  [PASS] Alt-Svc defaults, parsing and header value\n";

    // Upstream keep-alive pool and WebSocket tunnel limits
    {
        js::Config c;
        assert(c.proxy_keepalive == 32);
        assert(c.proxy_keepalive_timeout == 60);
        assert(c.proxy_websocket_max_tunnels == 1024);
        assert(c.proxy_websocket_idle_timeout == 3600);
        const auto up_path =
            std::filesystem::temp_directory_path() / "justserver-test-upstream.conf";
        {
            std::ofstream file(up_path);
            file << "proxy_keepalive = 0\nproxy_keepalive_timeout = 5\n"
                 << "proxy_websocket_max_tunnels = 10\nproxy_websocket_idle_timeout = 30\n";
        }
        auto up = js::Config::load_from_file(up_path.string());
        {
            std::ofstream file(up_path);
            file << "proxy_keepalive = 1025\nproxy_keepalive_timeout = 0\n"
                 << "proxy_websocket_max_tunnels = -1\nproxy_websocket_idle_timeout = 86401\n";
        }
        auto bad = js::Config::load_from_file(up_path.string());
        std::filesystem::remove(up_path);
        assert(up.proxy_keepalive == 0);
        assert(up.proxy_keepalive_timeout == 5);
        assert(up.proxy_websocket_max_tunnels == 10);
        assert(up.proxy_websocket_idle_timeout == 30);
        assert(bad.proxy_keepalive == 32);
        assert(bad.proxy_keepalive_timeout == 60);
        assert(bad.proxy_websocket_max_tunnels == 1024);
        assert(bad.proxy_websocket_idle_timeout == 3600);
    }
    std::cout << "  [PASS] proxy keep-alive and WebSocket tunnel keys\n";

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

    // precompressed_static: off by default, parsed as a boolean
    assert(!defaults.precompressed_static);
    const auto pre_path = std::filesystem::temp_directory_path() / "justserver-test-precompressed.conf";
    {
        std::ofstream file(pre_path);
        file << "precompressed_static = true\n";
    }
    auto pre = js::Config::load_from_file(pre_path.string());
    {
        std::ofstream file(pre_path);
        file << "precompressed_static = yes-please\n";
    }
    auto pre_bad = js::Config::load_from_file(pre_path.string());
    std::filesystem::remove(pre_path);
    assert(pre.precompressed_static);
    assert(!pre_bad.precompressed_static);
    std::cout << "  [PASS] precompressed_static default and parsing\n";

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

    // Landlock sandbox key: off by default, opt-in via config
    assert(!js::Config::defaults().landlock);
    const auto landlock_path =
        std::filesystem::temp_directory_path() / "justserver-test-landlock.conf";
    {
        std::ofstream file(landlock_path);
        file << "landlock = true\n";
    }
    assert(js::Config::load_from_file(landlock_path.string()).landlock);
    {
        std::ofstream file(landlock_path);
        file << "landlock = false\n";
    }
    assert(!js::Config::load_from_file(landlock_path.string()).landlock);
    std::filesystem::remove(landlock_path);
    std::cout << "  [PASS] landlock key parsed, default off\n";

    // HTTP/1.1 keep-alive keys: defaults, valid values, range errors
    {
        js::Config defaults;
        assert(defaults.keepalive_timeout == 15 && defaults.keepalive_requests == 1000);
        const auto ka_path =
            std::filesystem::temp_directory_path() / "justserver-test-keepalive.conf";
        {
            std::ofstream file(ka_path);
            file << "keepalive_timeout = 0\nkeepalive_requests = 5\n";
        }
        auto ka = js::Config::load_from_file(ka_path.string());
        assert(ka.config_errors.empty());
        assert(ka.keepalive_timeout == 0 && ka.keepalive_requests == 5);
        {
            std::ofstream file(ka_path);
            file << "keepalive_timeout = 3601\nkeepalive_requests = 0\n";
        }
        // Out-of-range values are rejected with a warning: the safe default stays.
        auto bad = js::Config::load_from_file(ka_path.string());
        assert(bad.keepalive_timeout == 15 && bad.keepalive_requests == 1000);
        std::filesystem::remove(ka_path);
        std::cout << "  [PASS] keepalive_timeout / keepalive_requests\n";
    }

    // Virtual hosts, location blocks and the block/include syntax
    run_legacy_compatibility_tests();
    run_tls_config_tests();
    run_malformed_block_tests();
    run_virtual_host_tests();

    const auto jwt_path =
        std::filesystem::temp_directory_path() / "justserver-test-jwt-config.conf";
    write_file(jwt_path,
               "host example.test {\n"
               "    location /private {\n"
               "        auth_jwt on\n"
               "    }\n"
               "}\n");
    const auto jwt_config = js::Config::load_from_file(jwt_path.string());
    std::filesystem::remove(jwt_path);
    assert(!jwt_config.config_errors.empty());
    assert(jwt_config.virtual_hosts[0].locations[0].deny_all);

    const auto unreadable_jwt_path =
        std::filesystem::temp_directory_path() / "justserver-missing-jwt-public.pem";
    std::filesystem::remove(unreadable_jwt_path);
    const auto unreadable_config_path =
        std::filesystem::temp_directory_path() / "justserver-test-unreadable-jwt.conf";
    write_file(unreadable_config_path,
               "jwt_public_key = " + unreadable_jwt_path.string() + "\n"
               "host example.test {\n"
               "    location /private {\n"
               "        auth_jwt on\n"
               "    }\n"
               "}\n");
    const auto unreadable_config =
        js::Config::load_from_file(unreadable_config_path.string());
    std::filesystem::remove(unreadable_config_path);
    assert(!unreadable_config.config_errors.empty());
    assert(unreadable_config.virtual_hosts[0].locations[0].deny_all);

    const auto feature_path =
        std::filesystem::temp_directory_path() / "justserver-test-edge-features.conf";
    write_file(feature_path,
               "compression_enabled = true\n"
               "compression_min_size = 512\n"
               "compression_algorithms = gzip, zstd\n"
               "jwt_secret = 0123456789abcdef0123456789abcdef\n"
               "jwt_issuer = issuer.test\n"
               "jwt_audience = api.test\n"
               "jwt_algorithms = HS256\n"
               "jwt_clock_skew_seconds = 30\n"
               "tracing_enabled = true\n"
               "antibot_enabled = true\n"
               "antibot_ja3_enabled = true\n"
               "antibot_rate_limit_enabled = true\n"
               "antibot_rate_limit_rps = 5.5\n"
               "antibot_rate_limit_burst = 12\n"
               "antibot_js_challenge_enabled = true\n"
               "antibot_pow_enabled = true\n"
               "antibot_pow_difficulty = 24\n"
               "microcache_ttl_seconds = 3\n"
               "microcache_max_entries = 128\n"
               "microcache_max_bytes = 1048576\n"
               "upstream app algorithm=round_robin server=127.0.0.1:8080 "
               "server=127.0.0.1:8081\n"
               "host app.test {\n"
               "    location /api {\n"
               "        auth_jwt on\n"
               "        microcache on\n"
               "        proxy_pass http://app/v1\n"
               "    }\n"
               "}\n");
    const auto feature = js::Config::load_from_file(feature_path.string());
    std::filesystem::remove(feature_path);
    assert(feature.config_errors.empty());
    assert(feature.compression_enabled && feature.compression_min_size == 512);
    assert(feature.compression_algorithms.size() == 2);
    assert(feature.jwt_secret == "0123456789abcdef0123456789abcdef");
    assert(feature.jwt_issuer == "issuer.test" && feature.jwt_audience == "api.test");
    assert(feature.jwt_algorithms == std::vector<std::string>{"HS256"});
    assert(feature.jwt_clock_skew_seconds == 30);
    assert(feature.tracing_enabled && feature.antibot_enabled && feature.antibot_ja3_enabled);
    assert(feature.antibot_rate_limit_enabled && feature.antibot_rate_limit_rps == 5.5);
    assert(feature.antibot_rate_limit_burst == 12.0);
    assert(feature.antibot_js_challenge_enabled && feature.antibot_pow_enabled);
    assert(feature.antibot_pow_difficulty == 24);
    assert(feature.microcache_ttl_seconds == 3 && feature.microcache_max_entries == 128);
    assert(feature.microcache_max_bytes == 1048576);
    assert(feature.upstreams.size() == 1 && feature.upstreams[0].servers.size() == 2);
    assert(feature.virtual_hosts[0].locations[0].auth_jwt);
    assert(feature.virtual_hosts[0].locations[0].microcache);
    assert(feature.virtual_hosts[0].locations[0].proxy_upstream == "app");

    const auto unknown_upstream_path =
        std::filesystem::temp_directory_path() / "justserver-test-unknown-upstream.conf";
    write_file(unknown_upstream_path,
               "host app.test {\n"
               "    location /api {\n"
               "        proxy_pass http://missing/v1\n"
               "    }\n"
               "}\n");
    const auto unknown_upstream = js::Config::load_from_file(unknown_upstream_path.string());
    std::filesystem::remove(unknown_upstream_path);
    assert(!unknown_upstream.config_errors.empty());
    assert(unknown_upstream.virtual_hosts[0].locations[0].deny_all);

    const auto duplicate_upstream_path =
        std::filesystem::temp_directory_path() / "justserver-test-duplicate-upstream.conf";
    write_file(duplicate_upstream_path,
               "upstream app server=127.0.0.1:8080\n"
               "upstream app server=127.0.0.1:8081\n");
    const auto duplicate_upstream =
        js::Config::load_from_file(duplicate_upstream_path.string());
    std::filesystem::remove(duplicate_upstream_path);
    assert(!duplicate_upstream.config_errors.empty());

    const auto invalid_upstream_path =
        std::filesystem::temp_directory_path() / "justserver-test-invalid-upstream.conf";
    write_file(invalid_upstream_path, "upstream app server=127.0.0.1:70000\n");
    const auto invalid_upstream = js::Config::load_from_file(invalid_upstream_path.string());
    std::filesystem::remove(invalid_upstream_path);
    assert(!invalid_upstream.config_errors.empty());

    const auto bounded_features_path =
        std::filesystem::temp_directory_path() / "justserver-test-feature-ranges.conf";
    write_file(bounded_features_path,
               "compression_min_size = 99999999999\n"
               "antibot_pow_difficulty = 99\n"
               "microcache_ttl_seconds = -1\n");
    const auto bounded_features =
        js::Config::load_from_file(bounded_features_path.string());
    std::filesystem::remove(bounded_features_path);
    assert(bounded_features.compression_min_size == 256);
    assert(bounded_features.antibot_pow_difficulty == 20);
    assert(bounded_features.microcache_ttl_seconds == 1);

    const auto invalid_boolean_path =
        std::filesystem::temp_directory_path() / "justserver-test-feature-bool.conf";
    write_file(invalid_boolean_path, "antibot_enabled = enabled\n");
    const auto invalid_boolean = js::Config::load_from_file(invalid_boolean_path.string());
    std::filesystem::remove(invalid_boolean_path);
    assert(!invalid_boolean.config_errors.empty());

    const auto empty_compression_path =
        std::filesystem::temp_directory_path() / "justserver-test-empty-compression.conf";
    write_file(empty_compression_path,
               "compression_enabled = true\n"
               "compression_algorithms =\n");
    const auto empty_compression =
        js::Config::load_from_file(empty_compression_path.string());
    std::filesystem::remove(empty_compression_path);
    assert(!empty_compression.config_errors.empty());
    assert(!empty_compression.compression_enabled);

    assert(!js::Config::defaults().compression_enabled);
    assert(!js::Config::defaults().tracing_enabled);
    assert(!js::Config::defaults().antibot_enabled);
    assert(!js::Config::defaults().virtual_hosts.size());
}
