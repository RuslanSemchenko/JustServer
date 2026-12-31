#include "core/config.hpp"
#include "core/router.hpp"
#include "core/worker.hpp"
#include "http/file_handler.hpp"
#include "net/fastcgi_client.hpp"
#include "net/load_balancer.hpp"

#include <re2/re2.h>

#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <cassert>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <unistd.h>

namespace {

js::HttpRequest make_request(const std::string& path, const std::string& host = "example.com",
                             js::HttpMethod method = js::HttpMethod::GET) {
    js::HttpRequest req;
    req.method = method;
    req.method_str = method == js::HttpMethod::OPTIONS ? "OPTIONS" : "GET";
    req.uri = path;
    req.path = path;
    req.version = "HTTP/1.1";
    req.headers["Host"] = host;
    return req;
}

js::Config load_config(const std::string& body) {
    const auto path = std::filesystem::temp_directory_path() /
                      ("js_router_test_" + std::to_string(getpid()) + ".conf");
    {
        std::ofstream file(path);
        file << body;
    }
    auto config = js::Config::load_from_file(path.string());
    std::filesystem::remove(path);
    return config;
}

std::string header(const js::HttpResponse& resp, const std::string& name) {
    auto it = resp.headers.find(name);
    return it == resp.headers.end() ? std::string() : it->second;
}

std::string b64url(std::string_view input) {
    std::string output(4 * ((input.size() + 2) / 3), '\0');
    const int size = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(output.data()),
                                     reinterpret_cast<const unsigned char*>(input.data()),
                                     static_cast<int>(input.size()));
    output.resize(static_cast<size_t>(size));
    for (char& c : output) {
        if (c == '+') c = '-';
        else if (c == '/') c = '_';
    }
    while (!output.empty() && output.back() == '=') output.pop_back();
    return output;
}

std::string make_hs256_jwt(std::string_view secret) {
    const std::string signing_input =
        b64url(R"({"alg":"HS256","typ":"JWT"})") + "." +
        b64url(R"({"sub":"router-test","exp":9999999999})");
    unsigned char mac[EVP_MAX_MD_SIZE];
    unsigned int mac_len = 0;
    HMAC(EVP_sha256(), secret.data(), static_cast<int>(secret.size()),
         reinterpret_cast<const unsigned char*>(signing_input.data()), signing_input.size(),
         mac, &mac_len);
    return signing_input + "." + b64url(std::string_view(
        reinterpret_cast<const char*>(mac), static_cast<size_t>(mac_len)));
}

void test_config_parsing() {
    auto config = load_config(
        "host example.com {\n"
        "  cors_allow_origins https://app.example.com\n"
        "  location /api {\n"
        "    cors_allow_origins https://a.example.com, http://b.example.com:8080\n"
        "    cors_allow_methods GET, POST, PUT\n"
        "    cors_allow_headers Content-Type X-Token\n"
        "    cors_allow_credentials true\n"
        "    cors_max_age 600\n"
        "    limit_rate 1048576\n"
        "    limit_rate_after 4096\n"
        "  }\n"
        "  location /old {\n"
        "    return 308 https://example.com/new\n"
        "  }\n"
        "  location /r {\n"
        "    rewrite ^/r/(\\w+)/(\\d+)$ /items/$1?id=$2 last\n"
        "    rewrite ^/r/go/(.*)$ https://other.example/$1 permanent\n"
        "  }\n"
        "}\n");
    assert(config.config_errors.empty());
    assert(config.virtual_hosts.size() == 1);
    const auto& host = config.virtual_hosts[0];
    assert(host.cors.enabled && host.cors.allow_origins.size() == 1);
    const auto& api = host.locations[0];
    assert(api.cors.enabled && !api.cors.allow_any);
    assert(api.cors.allow_origins.size() == 2);
    assert(api.cors.allow_methods == "GET, POST, PUT");
    assert(api.cors.allow_headers == "Content-Type, X-Token");
    assert(api.cors.allow_credentials && api.cors.max_age == 600);
    assert(api.limit_rate == 1048576 && api.limit_rate_after == 4096);
    assert(!api.deny_all);
    assert(host.locations[1].redirect_code == 308);
    assert(host.locations[2].rewrites.size() == 2);
    assert(host.locations[2].rewrites[0].flag == js::RewriteFlag::LAST);
    assert(host.locations[2].rewrites[1].flag == js::RewriteFlag::PERMANENT);
    std::cout << "  PASS router config parsing\n";
}

void test_config_errors() {
    const char* bad_locations[] = {
        "cors_allow_origins *\n    cors_allow_credentials true\n",
        "cors_allow_credentials true\n    cors_allow_origins *\n",  // order independent
        "cors_max_age 86401\n",
        "cors_max_age -1\n",
        "cors_allow_origins ftp://x.example\n",
        "cors_allow_headers Bad\\r\n",
        "return 200 /x\n",
        "return 301\n",
        "return 302 /a\rb\n",
        "redirect 301 /a\x01b\n",
        "rewrite ^/(a $1\n",
        "rewrite ^/a$ /b/$1\n",
        "rewrite ^/(a)$ relative\n",
        "rewrite ^/(a)$ /b bogus\n",
        "rewrite ^/(a)$ /b\rX\n",
        "limit_rate 10737418241\n",
        "limit_rate -5\n",
        "limit_rate 1k\n",
        "limit_rate_after x\n",
    };
    for (const char* directive : bad_locations) {
        auto config = load_config(std::string("host example.com {\n  location /x {\n    ") +
                                  directive + "  }\n}\n");
        if (config.config_errors.empty()) {
            std::cerr << "  expected config error for: " << directive;
        }
        assert(!config.config_errors.empty());
        // Fail closed: the location is turned into "deny".
        assert(config.virtual_hosts.size() == 1);
        assert(config.virtual_hosts[0].locations.size() == 1);
        assert(config.virtual_hosts[0].locations[0].deny_all);
    }

    // Upper bounds are accepted.
    auto ok = load_config(
        "host example.com {\n  location /x {\n    limit_rate 10737418240\n"
        "    limit_rate 0\n    cors_max_age 0\n    cors_max_age 86400\n"
        "    cors_allow_origins *\n  }\n}\n");
    assert(ok.config_errors.empty());
    assert(ok.virtual_hosts[0].locations[0].limit_rate == 0);

    // Host-level "*" + credentials: error, CORS for the host is dropped.
    auto host_bad = load_config(
        "host example.com {\n  cors_allow_origins *\n  cors_allow_credentials true\n}\n");
    assert(!host_bad.config_errors.empty());
    assert(!host_bad.virtual_hosts[0].cors.enabled);

    // Default: CORS off, no rate limit.
    js::LocationConfig defaults;
    assert(!defaults.cors.enabled && defaults.limit_rate == 0 && defaults.rewrites.empty());
    std::cout << "  PASS router config errors\n";
}

void test_rewrite_expand() {
    re2::RE2 regex("^/u/([^/]+)/(\\d+)$");
    auto out = js::Router::expand_rewrite(regex, "/u/bob/42", "/users/$1?id=$2");
    assert(out && *out == "/users/bob?id=42");
    assert(!js::Router::expand_rewrite(regex, "/u/bob/x", "/users/$1"));
    // Decoded bytes from the canonical path are re-encoded.
    auto enc = js::Router::expand_rewrite(regex, "/u/a b?%\xc3\xa9/1", "/x/$1");
    assert(enc && *enc == "/x/a%20b%3F%25%C3%A9");
    std::cout << "  PASS rewrite expansion\n";
}

void test_rewrite_routing() {
    auto config = load_config(
        "host example.com {\n"
        "  location /r/ {\n"
        "    rewrite ^/r/(\\w+)$ /items/$1 last\n"
        "  }\n"
        "  location /items/ {\n"
        "  }\n"
        "  location /chain {\n"
        "    rewrite ^/chain(.*)$ /step$1\n"
        "    rewrite ^/step(.*)$ /final$1\n"
        "  }\n"
        "  location /loop {\n"
        "    rewrite ^/loop$ /loop last\n"
        "  }\n"
        "  location /go/ {\n"
        "    rewrite ^/go/(.*)$ https://new.example/$1 permanent\n"
        "  }\n"
        "  location /tmp/ {\n"
        "    rewrite ^/tmp/(.*)$ /moved/$1 redirect\n"
        "  }\n"
        "  location /dots/ {\n"
        "    rewrite ^/dots/(.*)$ /$1/../x last\n"
        "  }\n"
        "  location /old {\n"
        "    return 303 https://example.com/see\n"
        "  }\n"
        "}\n");
    assert(config.config_errors.empty());
    js::Router router(config);

    auto r = router.route(make_request("/r/abc"), "1.2.3.4");
    assert(!r.handled);
    assert(r.location && r.location->pattern == "/items/");
    assert(r.path_override == "/items/abc");

    r = router.route(make_request("/chain/a"), "1.2.3.4");
    assert(!r.handled && r.path_override == "/final/a");
    assert(r.location && r.location->pattern == "/chain");

    r = router.route(make_request("/loop"), "1.2.3.4");
    assert(r.handled && r.response.status_code == 500);

    auto go = make_request("/go/p%20q");
    go.path = *js::Router::normalize_path(go.path);
    go.query_string = "a=1";
    r = router.route(go, "1.2.3.4");
    assert(r.handled && r.response.status_code == 301);
    assert(header(r.response, "Location") == "https://new.example/p%20q?a=1");

    r = router.route(make_request("/tmp/x"), "1.2.3.4");
    assert(r.handled && r.response.status_code == 302);
    assert(header(r.response, "Location") == "/moved/x");

    // The rewrite result is canonicalized again: dot segments -> 400.
    r = router.route(make_request("/dots/a"), "1.2.3.4");
    assert(r.handled && r.response.status_code == 400);

    r = router.route(make_request("/old"), "1.2.3.4");
    assert(r.handled && r.response.status_code == 303);
    assert(header(r.response, "Location") == "https://example.com/see");
    std::cout << "  PASS rewrite routing\n";
}

void test_cors_preflight() {
    auto config = load_config(
        "host example.com {\n"
        "  cors_allow_origins *\n"
        "  location /api {\n"
        "    cors_allow_origins https://app.example.com\n"
        "    cors_allow_methods GET, PUT\n"
        "    cors_allow_headers Content-Type\n"
        "    cors_allow_credentials true\n"
        "    cors_max_age 600\n"
        "    basic_auth \"api\" alice:{SHA256-HEX}4e738ca5563c06cfd0018299933d58db1dd8bf97f6973dc99bf6cdc64b5550bd\n"
        "  }\n"
        "  location /nocors {\n"
        "  }\n"
        "}\n"
        "host other.example {\n"
        "  location / {\n"
        "  }\n"
        "}\n");
    assert(config.config_errors.empty());
    js::Router router(config);

    auto pre = make_request("/api/x", "example.com", js::HttpMethod::OPTIONS);
    pre.headers["Origin"] = "https://app.example.com";
    pre.headers["Access-Control-Request-Method"] = "PUT";
    auto r = router.route(pre, "1.2.3.4");
    // Answered before basic auth.
    assert(r.handled && r.response.status_code == 204);
    assert(header(r.response, "Access-Control-Allow-Origin") == "https://app.example.com");
    assert(header(r.response, "Access-Control-Allow-Methods") == "GET, PUT");
    assert(header(r.response, "Access-Control-Allow-Headers") == "Content-Type");
    assert(header(r.response, "Access-Control-Allow-Credentials") == "true");
    assert(header(r.response, "Access-Control-Max-Age") == "600");
    assert(header(r.response, "Vary") == "Origin");

    // Foreign origin: 204 without any allow headers.
    pre.headers["Origin"] = "https://evil.example";
    r = router.route(pre, "1.2.3.4");
    assert(r.handled && r.response.status_code == 204);
    assert(header(r.response, "Access-Control-Allow-Origin").empty());
    assert(header(r.response, "Access-Control-Allow-Methods").empty());

    // Host-level "*" applies to locations without their own policy.
    auto wild = make_request("/nocors", "example.com", js::HttpMethod::OPTIONS);
    wild.headers["Origin"] = "https://any.example";
    wild.headers["Access-Control-Request-Method"] = "GET";
    r = router.route(wild, "1.2.3.4");
    assert(r.handled && r.response.status_code == 204);
    assert(header(r.response, "Access-Control-Allow-Origin") == "*");
    assert(header(r.response, "Access-Control-Allow-Credentials").empty());

    // Host without CORS: OPTIONS passes through untouched.
    auto none = make_request("/", "other.example", js::HttpMethod::OPTIONS);
    none.headers["Origin"] = "https://app.example.com";
    none.headers["Access-Control-Request-Method"] = "GET";
    r = router.route(none, "1.2.3.4");
    assert(!r.handled && r.cors == nullptr);

    // Ordinary request: ACAO + Vary on the response.
    auto get = make_request("/nocors");
    get.headers["Origin"] = "https://any.example";
    r = router.route(get, "1.2.3.4");
    assert(!r.handled && r.cors);
    js::HttpResponse resp;
    js::Router::apply_cors_headers(*r.cors, get, resp);
    assert(header(resp, "Access-Control-Allow-Origin") == "*");
    assert(header(resp, "Vary") == "Origin");

    // Origin matching is exact (no suffix / prefix tricks).
    const auto& api_cors = config.virtual_hosts[0].locations[0].cors;
    assert(js::Router::cors_origin_allowed(api_cors, "https://app.example.com"));
    assert(!js::Router::cors_origin_allowed(api_cors, "https://app.example.com.evil"));
    assert(!js::Router::cors_origin_allowed(api_cors, "http://app.example.com"));
    assert(!js::Router::cors_origin_allowed(api_cors, ""));
    std::cout << "  PASS CORS preflight\n";
}

void test_rate_limiter() {
    using namespace std::chrono_literals;
    const auto t0 = js::SendRateLimiter::Clock::now();

    js::SendRateLimiter unlimited(0, 0, t0);
    assert(unlimited.unlimited());
    assert(unlimited.allowance(t0, 1000) == 1000);

    // 1000 B/s, first 100 bytes free, burst 250 bytes.
    js::SendRateLimiter limiter(1000, 100, t0);
    assert(limiter.allowance(t0, 4096) == 100);
    limiter.consume(100);
    assert(limiter.allowance(t0, 4096) == 0);
    assert(limiter.wait_time().count() >= 1);
    assert(limiter.allowance(t0 + 100ms, 4096) == 100);
    limiter.consume(100);
    assert(limiter.allowance(t0 + 100ms, 4096) == 0);
    // Long idle periods are capped at the burst size.
    assert(limiter.allowance(t0 + 10s, 4096) == 250);
    // The chunk cap is honoured.
    assert(limiter.allowance(t0 + 10s, 50) == 50);
    limiter.consume(250);
    assert(limiter.allowance(t0 + 10s, 4096) == 0);

    // Total throughput over a simulated second stays near the rate.
    js::SendRateLimiter paced(10000, 0, t0);
    size_t total = 0;
    for (int ms = 1; ms <= 1000; ++ms) {
        const size_t n = paced.allowance(t0 + std::chrono::milliseconds(ms), 16384);
        paced.consume(n);
        total += n;
    }
    assert(total >= 9900 && total <= 10000);
    std::cout << "  PASS limit_rate token bucket\n";
}

// HTTP/2 and HTTP/3 requests share Worker::process_request with this entry
// point, so CORS must apply there exactly as on HTTP/1.1.
void test_cors_h2_h3_path() {
    auto config = load_config(
        "host example.com {\n"
        "  location /api {\n"
        "    cors_allow_origins https://app.example.com\n"
        "  }\n"
        "}\n");
    assert(config.config_errors.empty());
    config.waf_enabled = false;
    config.fastcgi_enabled = false;
    js::Router router(config);
    js::FileHandler files(config);
    js::Worker worker(config, nullptr, nullptr, nullptr, &files, nullptr,
                      nullptr, nullptr, nullptr, nullptr, nullptr, &router);

    auto pre = make_request("/api/x", "example.com", js::HttpMethod::OPTIONS);
    pre.version = "HTTP/3";
    pre.headers["Origin"] = "https://app.example.com";
    pre.headers["Access-Control-Request-Method"] = "GET";
    auto resp = worker.handle_http3_request(pre, "1.2.3.4");
    assert(resp.status_code == 204);
    assert(header(resp, "Access-Control-Allow-Origin") == "https://app.example.com");

    auto get = make_request("/api/x");
    get.version = "HTTP/3";
    get.headers["Origin"] = "https://app.example.com";
    resp = worker.handle_http3_request(get, "1.2.3.4");
    assert(header(resp, "Access-Control-Allow-Origin") == "https://app.example.com");
    assert(header(resp, "Vary").find("Origin") != std::string::npos);
    std::cout << "  PASS CORS on HTTP/2 / HTTP/3 request path\n";
}

void test_worker_compression_tracing_and_antibot() {
    const auto root = std::filesystem::temp_directory_path() /
                      ("js_worker_features_" + std::to_string(getpid()));
    std::filesystem::create_directories(root);
    const std::string body(4096, 'x');
    std::ofstream(root / "payload.txt") << body;

    js::Config config;
    config.document_root = root;
    config.compression_enabled = true;
    config.compression_min_size = 1;
    config.compression_algorithms = {"gzip"};
    config.tracing_enabled = true;
    config.antibot_enabled = true;
    js::VirtualHost host;
    host.name = "example.com";
    host.server_names = {"example.com"};
    host.document_root = root;
    config.virtual_hosts.push_back(std::move(host));

    js::AntiBotEngine::Config antibot_config;
    antibot_config.enabled = true;
    antibot_config.ja3_enabled = false;
    antibot_config.rate_limit_enabled = true;
    antibot_config.rate_limit.rate = 0.01;
    antibot_config.rate_limit.burst = 1.0;
    antibot_config.tarpit_enabled = false;
    js::AntiBotEngine antibot(antibot_config);
    js::Router router(config);
    js::FileHandler files(config);
    js::Worker worker(config, nullptr, nullptr, nullptr, &files, nullptr,
                      nullptr, nullptr, nullptr, nullptr, nullptr, &router, nullptr, &antibot);

    auto req = make_request("/payload.txt");
    req.version = "HTTP/3";
    req.headers["Accept-Encoding"] = "gzip";
    req.headers["traceparent"] = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    auto response = worker.handle_http3_request(req, "192.0.2.17");
    assert(response.status_code == 200);
    assert(header(response, "Content-Encoding") == "gzip");
    auto decoded = js::Compressor::decompress(response.body, js::CompressionAlgo::GZIP);
    assert(decoded && *decoded == body);
    const auto traceparent = header(response, "traceparent");
    assert(traceparent.size() == 55 && traceparent.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-"));

    response = worker.handle_http3_request(req, "192.0.2.17");
    assert(response.status_code == 429);

    auto health = make_request("/healthz");
    health.version = "HTTP/3";
    response = worker.handle_http3_request(health, "192.0.2.17");
    assert(response.status_code != 429);

    std::filesystem::remove_all(root);
    std::cout << "  PASS worker compression, tracing and anti-bot pipeline\n";
}

void test_rewrite_query_and_php() {
    const auto root = std::filesystem::temp_directory_path() /
                      ("js_router_php_" + std::to_string(getpid()));
    std::filesystem::create_directories(root);
    {
        std::ofstream(root / "index.php") << "<?php echo 'secret';";
    }
    auto config = load_config(
        "host example.com {\n"
        "  document_root = " + root.string() + "\n"
        "  location /keep {\n"
        "    rewrite ^/keep/(.*)$ /index.html\n"
        "  }\n"
        "  location /swap {\n"
        "    rewrite ^/swap/(.*)$ /index.html?id=$1\n"
        "  }\n"
        "  location /app {\n"
        "    rewrite ^/app$ /index.php?from=app last\n"
        "  }\n"
        "}\n");
    assert(config.config_errors.empty());
    js::Router router(config);

    auto req = make_request("/keep/a");
    req.query_string = "q=1";
    auto routed = router.route(req, "1.2.3.4");
    assert(routed.path_override == "/index.html");
    assert(!routed.query_override);  // Original query kept

    req = make_request("/swap/42");
    req.query_string = "q=1";
    routed = router.route(req, "1.2.3.4");
    assert(routed.query_override && *routed.query_override == "id=42");

    // A rewrite to .php must go to FastCGI (unreachable here -> 502), never
    // be served as a static file containing the source.
    config.waf_enabled = false;
    config.fastcgi_enabled = true;
    js::Router php_router(config);
    js::FileHandler files(config);
    js::FastCGIClient fcgi((root / "missing.sock").string());
    js::Worker worker(config, nullptr, nullptr, nullptr, &files, &fcgi,
                      nullptr, nullptr, nullptr, nullptr, nullptr, &php_router);
    auto resp = worker.handle_http3_request(make_request("/app"), "1.2.3.4");
    assert(resp.status_code == 502);
    assert(resp.body.find("secret") == std::string::npos);
    std::filesystem::remove_all(root);
    std::cout << "  PASS rewrite keeps/replaces query, .php rewrite goes to FastCGI\n";
}

void test_sni_host_mismatch() {
    auto config = load_config(
        "host a.example.com, alias.example.com {\n"
        "}\n"
        "host b.example.com {\n"
        "}\n");
    js::Router router(config);
    auto req = make_request("/", "b.example.com");
    req.tls_sni = "a.example.com";
    auto routed = router.route(req, "1.2.3.4");
    assert(routed.handled && routed.response.status_code == 421);

    req = make_request("/", "A.Example.COM:8443");
    req.tls_sni = "a.example.com";
    assert(!router.route(req, "1.2.3.4").handled);

    req = make_request("/", "alias.example.com");  // Same vhost
    req.tls_sni = "a.example.com";
    assert(!router.route(req, "1.2.3.4").handled);

    req = make_request("/", "b.example.com");  // Plain connection
    assert(!router.route(req, "1.2.3.4").handled);

    config.strict_sni_host = false;
    js::Router lax(config);
    req.tls_sni = "a.example.com";
    assert(!lax.route(req, "1.2.3.4").handled);
    std::cout << "  PASS SNI / Host mismatch -> 421\n";
}

void test_limit_req() {
    auto config = load_config(
        "limit_req_zone ipz key=ip rate=1r/s burst=1\n"
        "limit_req_zone hz key=header:X-Api-Key rate=1r/s burst=0\n"
        "limit_req_zone jz key=jwt_sub rate=1r/s\n"
        "limit_req_max_keys = 2\n"
        "host example.com {\n"
        "  location /ip {\n"
        "    limit_req zone=ipz\n"
        "  }\n"
        "  location /h {\n"
        "    limit_req zone=hz\n"
        "  }\n"
        "  location /bad {\n"
        "    limit_req zone=nope\n"
        "  }\n"
        "}\n");
    assert(config.limit_req_zones.size() == 3);
    assert(config.limit_req_max_keys == 2);
    assert(config.limit_req_zones[1].header_name == "x-api-key");
    assert(config.config_errors.size() == 1);  // Unknown zone, fails closed
    js::Router router(config);

    // burst=1: two requests pass, the third is 429
    assert(!router.route(make_request("/ip"), "1.1.1.1").handled);
    assert(!router.route(make_request("/ip"), "1.1.1.1").handled);
    auto r = router.route(make_request("/ip"), "1.1.1.1");
    assert(r.handled && r.response.status_code == 429);
    assert(!router.route(make_request("/ip"), "2.2.2.2").handled);

    auto keyed = make_request("/h");
    keyed.headers["X-Api-Key"] = "k1";
    assert(!router.route(keyed, "1.1.1.1").handled);
    assert(router.route(keyed, "9.9.9.9").response.status_code == 429);  // Same key
    keyed.headers["X-Api-Key"] = "k2";
    assert(!router.route(keyed, "1.1.1.1").handled);
    // Missing header -> IP key
    assert(!router.route(make_request("/h"), "3.3.3.3").handled);
    // Table holds 2 keys: k1 was evicted (LRU) and starts with a full bucket
    keyed.headers["X-Api-Key"] = "k1";
    assert(!router.route(keyed, "1.1.1.1").handled);

    assert(router.route(make_request("/bad"), "1.1.1.1").response.status_code == 403);

    // jwt_sub key: {"sub":"alice"} -> eyJzdWIiOiJhbGljZSJ9
    auto jwt = make_request("/");
    jwt.headers["Authorization"] = "Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJhbGljZSJ9.x";
    assert(js::Router::limit_req_key(config.limit_req_zones[2], jwt, "1.1.1.1") == "sub:alice");
    jwt.headers["Authorization"] = "Bearer garbage";
    assert(js::Router::limit_req_key(config.limit_req_zones[2], jwt, "1.1.1.1") == "ip:1.1.1.1");

    // Invalid zone definitions are config errors
    auto bad = load_config("limit_req_zone z key=cookie rate=1r/s\n"
                           "limit_req_zone z2 key=ip rate=0r/s\n");
    assert(bad.limit_req_zones.empty() && bad.config_errors.size() == 2);
    std::cout << "  PASS limit_req zones (ip / header / jwt_sub, LRU, 429)\n";
}

void test_proxy_pass_config() {
    auto config = load_config(
        "host example.com {\n"
        "  location /api {\n"
        "    proxy_pass http://127.0.0.1:9000/backend/\n"
        "    proxy_connect_timeout 250\n"
        "    proxy_read_timeout 1500\n"
        "  }\n"
        "  location /bad1 {\n"
        "    proxy_pass ftp://127.0.0.1:9000\n"
        "  }\n"
        "  location /bad2 {\n"
        "    proxy_pass http://upstream.internal:80\n"
        "  }\n"
        "  location /bad3 {\n"
        "    proxy_pass http://127.0.0.1:70000\n"
        "  }\n"
        "  location /bad4 {\n"
        "    proxy_read_timeout 0\n"
        "  }\n"
        "}\n");
    const auto& locs = config.virtual_hosts.at(0).locations;
    assert(locs.at(0).proxy_pass_host == "127.0.0.1");
    assert(locs.at(0).proxy_pass_port == 9000);
    assert(locs.at(0).proxy_pass_prefix == "/backend");
    assert(locs.at(0).proxy_connect_timeout_ms == 250);
    assert(locs.at(0).proxy_read_timeout_ms == 1500);
    assert(config.config_errors.size() == 4);
    for (size_t i = 1; i < 5; ++i) assert(locs.at(i).deny_all);
    std::cout << "  PASS proxy_pass configuration and validation\n";
}

void test_jwt_auth_and_upstream_selection() {
    constexpr std::string_view secret = "router-test-secret-0123456789";
    auto config = load_config(
        "jwt_secret = router-test-secret-0123456789\n"
        "jwt_algorithms = HS256\n"
        "upstream app algorithm=round_robin server=127.0.0.1:8080 server=127.0.0.1:8081\n"
        "host example.com {\n"
        "  location /private {\n"
        "    auth_jwt on\n"
        "  }\n"
        "}\n");
    assert(config.config_errors.empty());
    js::Router router(config);

    auto response = router.route(make_request("/private"), "1.2.3.4");
    assert(response.handled && response.response.status_code == 401);
    assert(header(response.response, "WWW-Authenticate") == "Bearer");

    auto request = make_request("/private");
    request.headers["Authorization"] = "Bearer broken.token.signature";
    response = router.route(request, "1.2.3.4");
    assert(response.handled && response.response.status_code == 401);

    request.headers["Authorization"] = "Bearer " + make_hs256_jwt(secret);
    response = router.route(request, "1.2.3.4");
    assert(!response.handled);

    auto* first = router.select_upstream("app", "1.2.3.4");
    assert(first && first->address == "127.0.0.1:8080");
    router.report_upstream_result("app", first, std::chrono::milliseconds(2), true);
    auto* second = router.select_upstream("app", "1.2.3.4");
    assert(second && second->address == "127.0.0.1:8081");
    router.report_upstream_result("app", second, std::chrono::milliseconds(3), false);

    // A member that cannot be reached is skipped from then on
    std::vector<std::string> tried;
    const auto only_second_listens = [&tried](const js::Backend& backend) {
        tried.push_back(backend.address);
        return backend.address == "127.0.0.1:8081";
    };
    auto* used = router.connect_upstream("app", "1.2.3.4", only_second_listens);
    assert(used && used->address == "127.0.0.1:8081");
    assert(tried.size() == 2);
    router.report_upstream_result("app", used, std::chrono::milliseconds(1), true);
    for (int i = 0; i < 4; ++i) {
        used = router.connect_upstream("app", "1.2.3.4", only_second_listens);
        assert(used && used->address == "127.0.0.1:8081");
        router.report_upstream_result("app", used, std::chrono::milliseconds(1), true);
    }
    assert(tried.size() == 6);

    // With nothing reachable each member is tried once
    tried.clear();
    used = router.connect_upstream("app", "1.2.3.4", [&tried](const js::Backend& backend) {
        tried.push_back(backend.address);
        return false;
    });
    assert(used && tried.size() == 2);
    // and the marks do not leave the group without any member
    assert(router.select_upstream("app", "1.2.3.4"));
    assert(!router.connect_upstream("missing", "1.2.3.4", only_second_listens));

    std::cout << "  PASS JWT authorization and upstream round-robin selection\n";
}

// SIGHUP rebuilds the router from the new Config and publishes it; a
// request that pinned the previous snapshot keeps routing (and its Config
// pointers) valid until it releases it.
void test_shared_router_reload() {
    auto first = std::make_shared<const js::Config>(load_config(
        "host a.example {\n  document_root /srv/a\n  location / {\n  }\n}\n"));
    auto second = std::make_shared<const js::Config>(load_config(
        "host a.example {\n  document_root /srv/a2\n  location / {\n  }\n}\n"
        "host b.example {\n  document_root /srv/b\n  location / {\n  }\n}\n"));
    assert(first->config_errors.empty() && second->config_errors.empty());

    js::SharedRouter shared(std::make_shared<const js::Router>(first));
    first.reset();  // The router alone keeps its Config alive.

    auto pinned = shared.load();
    const js::VirtualHost* old_host = pinned->select_host("b.example");
    assert(old_host && old_host->name == "a.example");  // b unknown -> default

    shared.store(std::make_shared<const js::Router>(second));
    second.reset();

    auto current = shared.load();
    assert(current.get() != pinned.get());
    assert(current->select_host("b.example")->document_root == "/srv/b");
    assert(current->select_host("a.example")->document_root == "/srv/a2");

    // The in-flight request still sees the old host set and Config.
    assert(old_host->document_root == "/srv/a");
    assert(pinned->select_host("a.example")->document_root == "/srv/a");

    std::weak_ptr<const js::Router> old_router = pinned;
    pinned.reset();
    assert(old_router.expired());  // Released once the last user is done
    std::cout << "  PASS shared router reload keeps pinned snapshot\n";
}

void test_limit_conn() {
    auto config = load_config(
        "host example.com {\n"
        "  location /dl {\n"
        "    limit_conn 2\n"
        "  }\n"
        "  location /free {\n"
        "  }\n"
        "}\n");
    assert(config.config_errors.empty());
    assert(config.virtual_hosts[0].locations[0].limit_conn == 2);
    assert(config.virtual_hosts[0].locations[1].limit_conn == 0);

    auto router = std::make_unique<js::Router>(config);
    auto first = router->route(make_request("/dl/a"), "1.2.3.4");
    auto second = router->route(make_request("/dl/b"), "1.2.3.4");
    assert(!first.handled && !second.handled && first.conn_slot && second.conn_slot);
    auto third = router->route(make_request("/dl/c"), "1.2.3.4");
    assert(third.handled && third.response.status_code == 503);
    // Other clients and other locations are independent.
    assert(!router->route(make_request("/dl/a"), "5.6.7.8").handled);
    assert(!router->route(make_request("/free"), "1.2.3.4").handled);
    // Finishing a request frees its slot.
    first = js::RouteResult{};
    auto again = router->route(make_request("/dl/d"), "1.2.3.4");
    assert(!again.handled && again.conn_slot);
    // A slot may outlive its router (hot reload).
    router.reset();
    again = js::RouteResult{};
    second = js::RouteResult{};

    auto bad = load_config("host example.com {\n  location / {\n    limit_conn -1\n  }\n}\n");
    assert(!bad.config_errors.empty());
    std::cout << "  PASS limit_conn per client IP and location\n";
}

} // namespace

void run_router_tests() {
    std::cout << "\n--- Router (CORS / rewrite / limit_rate) tests ---\n";
    test_config_parsing();
    test_shared_router_reload();
    test_config_errors();
    test_rewrite_expand();
    test_rewrite_routing();
    test_cors_preflight();
    test_rate_limiter();
    test_cors_h2_h3_path();
    test_rewrite_query_and_php();
    test_sni_host_mismatch();
    test_limit_req();
    test_proxy_pass_config();
    test_jwt_auth_and_upstream_selection();
    test_limit_conn();
    test_worker_compression_tracing_and_antibot();
}
