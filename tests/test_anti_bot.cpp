#include "security/anti_bot.hpp"
#include "security/ddos_guard.hpp"
#include "net/fastcgi_client.hpp"

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <cassert>
#include <chrono>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

namespace {

void test_token_bucket_basic() {
    js::TokenBucketLimiter::Config config;
    config.rate = 5.0;   // 5 tokens/sec
    config.burst = 5.0;  // 5 max burst

    js::TokenBucketLimiter limiter(config);

    // Should allow burst of 5
    for (int i = 0; i < 5; ++i) {
        assert(limiter.allow("test-ip"));
    }

    // 6th should be rejected (no time to refill)
    assert(!limiter.allow("test-ip"));

    std::cout << "  [PASS] token_bucket_basic\n";
}

void test_token_bucket_refill() {
    js::TokenBucketLimiter::Config config;
    config.rate = 100.0;  // Fast refill for testing
    config.burst = 5.0;

    js::TokenBucketLimiter limiter(config);

    // Exhaust tokens
    for (int i = 0; i < 5; ++i) limiter.allow("ip1");
    assert(!limiter.allow("ip1"));

    // Wait for refill
    std::this_thread::sleep_for(std::chrono::milliseconds(100));

    // Should have some tokens again
    assert(limiter.allow("ip1"));

    std::cout << "  [PASS] token_bucket_refill\n";
}

void test_token_bucket_separate_keys() {
    js::TokenBucketLimiter::Config config;
    config.rate = 5.0;
    config.burst = 2.0;

    js::TokenBucketLimiter limiter(config);

    // Different keys have separate buckets
    assert(limiter.allow("ip1"));
    assert(limiter.allow("ip1"));
    assert(!limiter.allow("ip1")); // ip1 exhausted

    assert(limiter.allow("ip2")); // ip2 still has tokens
    assert(limiter.allow("ip2"));
    assert(!limiter.allow("ip2"));

    std::cout << "  [PASS] token_bucket_separate_keys\n";
}

void test_token_bucket_stats() {
    js::TokenBucketLimiter limiter;

    limiter.allow("k1");
    limiter.allow("k2");

    assert(limiter.total_allowed() >= 2);

    std::cout << "  [PASS] token_bucket_stats\n";
}

void test_js_challenge_generation() {
    js::JsChallenge challenge;

    auto response = challenge.generate_challenge("192.168.1.1");
    assert(response.status_code == 503);
    assert(response.body.find("__js_verify") != std::string::npos);
    assert(response.body.find("script") != std::string::npos);
    assert(response.headers.count("Content-Type") > 0);

    std::cout << "  [PASS] js_challenge_generation\n";
}

// Many one-shot IPs must not grow the bucket map without bound
void test_token_bucket_bounded_state() {
    js::TokenBucketLimiter::Config config;
    config.rate = 1.0;
    config.burst = 1.0;
    config.max_buckets = 100;

    js::TokenBucketLimiter limiter(config);

    for (int i = 0; i < 5000; ++i) {
        limiter.allow("10.0." + std::to_string(i / 256) + "." + std::to_string(i % 256));
    }

    assert(limiter.bucket_count() <= config.max_buckets);

    std::cout << "  [PASS] token_bucket_bounded_state\n";
}

void test_pow_challenge_generation() {
    js::PowChallenge::Config config;
    config.difficulty = 8; // Easy difficulty for testing
    js::PowChallenge pow(config);

    auto challenge = pow.generate_challenge("192.168.1.1");
    assert(!challenge.nonce.empty());
    assert(!challenge.challenge_id.empty());
    assert(challenge.difficulty == 8);

    auto page = pow.generate_challenge_page(challenge);
    assert(page.status_code == 503);
    assert(page.body.find("crypto.subtle.digest") != std::string::npos);

    std::cout << "  [PASS] pow_challenge_generation\n";
}

// An expired challenge must be rejected and dropped
void test_pow_challenge_expiry() {
    js::PowChallenge::Config config;
    config.difficulty = 0; // Any solution is valid: only the TTL decides here
    js::PowChallenge fresh(config);

    // Control: a fresh challenge is accepted
    auto ok = fresh.generate_challenge("192.168.1.6");
    assert(fresh.verify_solution(ok.challenge_id, "0", "192.168.1.6"));

    config.challenge_ttl = std::chrono::seconds{0};
    js::PowChallenge pow(config);

    auto challenge = pow.generate_challenge("192.168.1.7");
    assert(!challenge.challenge_id.empty());

    std::this_thread::sleep_for(std::chrono::milliseconds(10));

    assert(!pow.verify_solution(challenge.challenge_id, "0", "192.168.1.7"));
    assert(pow.active_count() == 0);

    std::cout << "  [PASS] pow_challenge_expiry\n";
}

// A challenge is bound to the IP it was issued to and is single-use
void test_pow_challenge_ip_binding() {
    js::PowChallenge::Config config;
    config.difficulty = 0; // Any solution is valid: only the binding decides
    js::PowChallenge pow(config);

    auto ch = pow.generate_challenge("198.51.100.1");
    assert(!ch.challenge_id.empty());
    // IP B is rejected and does not consume A's challenge
    assert(!pow.verify_solution(ch.challenge_id, "0", "198.51.100.2"));
    assert(pow.active_count() == 1);
    // IP A is accepted
    assert(pow.verify_solution(ch.challenge_id, "0", "198.51.100.1"));
    // Replay by A is rejected (one-time)
    assert(!pow.verify_solution(ch.challenge_id, "0", "198.51.100.1"));
    assert(pow.active_count() == 0);

    std::cout << "  [PASS] pow_challenge_ip_binding\n";
}

// The active challenge table is capped and fails closed when full
void test_pow_challenge_capacity() {
    js::PowChallenge::Config config;
    config.difficulty = 4;
    config.max_active_challenges = 2;
    js::PowChallenge pow(config);

    for (int i = 0; i < 10; ++i) {
        auto challenge = pow.generate_challenge("10.1.0." + std::to_string(i));
        if (i >= 2) {
            // Over capacity: unsolvable challenge, nothing stored
            assert(challenge.challenge_id.empty());
        }
    }

    assert(pow.active_count() <= config.max_active_challenges);

    std::cout << "  [PASS] pow_challenge_capacity\n";
}

void test_fingerprinter_known_bots() {
    // Known bot hashes should be detected
    assert(js::TlsFingerprinter::is_known_bot_fingerprint("e7d705a3286e19ea42f587b344ee6865"));

    // Random hash should not be a known bot
    assert(!js::TlsFingerprinter::is_known_bot_fingerprint("0000000000000000000000000000000"));

    std::cout << "  [PASS] fingerprinter_known_bots\n";
}

void test_fingerprinter_blocklist() {
    js::TlsFingerprinter fp;

    assert(!fp.is_blocked("custom_hash_123"));
    fp.block_fingerprint("custom_hash_123");
    assert(fp.is_blocked("custom_hash_123"));

    std::cout << "  [PASS] fingerprinter_blocklist\n";
}

void test_antibot_engine_rate_limit() {
    js::AntiBotEngine::Config config;
    config.enabled = true;
    config.ja3_enabled = false;
    config.rate_limit_enabled = true;
    config.js_challenge_enabled = false;
    config.pow_enabled = false;
    config.rate_limit.rate = 2.0;
    config.rate_limit.burst = 2.0;

    js::AntiBotEngine engine(config);

    js::HttpRequest req;
    req.method = js::HttpMethod::GET;
    req.method_str = "GET";
    req.uri = "/test";

    // First 2 should pass
    auto v1 = engine.inspect(req, "1.2.3.4");
    assert(v1.allowed);

    auto v2 = engine.inspect(req, "1.2.3.4");
    assert(v2.allowed);

    // Third should be rate limited
    auto v3 = engine.inspect(req, "1.2.3.4");
    assert(!v3.allowed);
    assert(v3.response.status_code == 429);

    std::cout << "  [PASS] antibot_engine_rate_limit\n";
}

// === DDoS Guard ===

// The global limit must hold even when many threads race for admission
void test_ddos_global_limit_race() {
    js::DDoSGuard::Config config;
    config.max_connections_per_ip = 1000;
    config.max_total_connections = 1;

    js::DDoSGuard guard(config);

    constexpr int thread_count = 16;
    std::atomic<int> admitted{0};
    std::atomic<bool> start{false};
    std::vector<std::thread> threads;

    for (int i = 0; i < thread_count; ++i) {
        threads.emplace_back([&guard, &admitted, &start, i]() {
            while (!start.load(std::memory_order_acquire)) {
                std::this_thread::yield();
            }
            if (guard.allow_connection("10.2.0." + std::to_string(i))) {
                admitted.fetch_add(1, std::memory_order_relaxed);
            }
        });
    }

    start.store(true, std::memory_order_release);
    for (auto& t : threads) t.join();

    assert(admitted.load() == 1);
    assert(guard.total_connections() == 1);

    std::cout << "  [PASS] ddos_global_limit_race\n";
}

// === FastCGI client ===

// Minimal Unix-socket backend used by the FastCGI regression tests
class FakeFcgiBackend {
public:
    explicit FakeFcgiBackend(std::string path, std::string reply)
        : path_(std::move(path)), reply_(std::move(reply)) {
        ::unlink(path_.c_str());

        listen_fd_ = socket(AF_UNIX, SOCK_STREAM, 0);
        assert(listen_fd_ >= 0);

        struct sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        std::strncpy(addr.sun_path, path_.c_str(), sizeof(addr.sun_path) - 1);
        assert(bind(listen_fd_, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) == 0);
        assert(listen(listen_fd_, 4) == 0);

        thread_ = std::thread([this]() { serve(); });
    }

    ~FakeFcgiBackend() {
        ::shutdown(listen_fd_, SHUT_RDWR);
        ::close(listen_fd_);
        if (thread_.joinable()) thread_.join();
        ::unlink(path_.c_str());
    }

    FakeFcgiBackend(const FakeFcgiBackend&) = delete;
    FakeFcgiBackend& operator=(const FakeFcgiBackend&) = delete;

private:
    void serve() {
        int fd = accept(listen_fd_, nullptr, nullptr);
        if (fd < 0) return;

        // Drain the request and answer once the first chunk arrives. An empty
        // reply means "accept and stay silent": the client must give up on its
        // own deadline.
        char buf[4096];
        bool replied = reply_.empty();
        while (true) {
            auto n = read(fd, buf, sizeof(buf));
            if (n <= 0) break;
            if (!replied) {
                size_t sent = 0;
                while (sent < reply_.size()) {
                    auto written = write(fd, reply_.data() + sent, reply_.size() - sent);
                    if (written <= 0) break;
                    sent += static_cast<size_t>(written);
                }
                replied = true;
            }
        }
        ::close(fd);
    }

    std::string path_;
    std::string reply_;
    int listen_fd_ = -1;
    std::thread thread_;
};

std::string fcgi_record(uint8_t type, const std::string& content) {
    std::string record(8, '\0');
    record[0] = 1;
    record[1] = static_cast<char>(type);
    record[2] = 0;
    record[3] = 1; // request id 1
    record[4] = static_cast<char>((content.size() >> 8) & 0xFF);
    record[5] = static_cast<char>(content.size() & 0xFF);
    return record + content;
}

std::string fcgi_stdout_reply(const std::string& payload) {
    return fcgi_record(6, payload) + fcgi_record(6, "") +
           fcgi_record(3, std::string(8, '\0'));
}

js::HttpRequest make_fcgi_request() {
    js::HttpRequest req;
    req.method = js::HttpMethod::GET;
    req.method_str = "GET";
    req.uri = "/index.php";
    req.path = "/index.php";
    req.version = "HTTP/1.1";
    return req;
}

std::string test_socket_path(const char* suffix) {
    return "/tmp/js_fcgi_test_" + std::to_string(getpid()) + "_" + suffix + ".sock";
}

// A backend that never answers must not pin the worker forever
void test_fastcgi_response_deadline() {
    auto path = test_socket_path("silent");
    FakeFcgiBackend backend(path, "");

    js::FastCGIClient client(path);
    client.set_timeouts(std::chrono::milliseconds(200), std::chrono::milliseconds(300));

    auto started = std::chrono::steady_clock::now();
    auto response = client.send_request(make_fcgi_request(), "/var/www/index.php", "/var/www");
    auto elapsed = std::chrono::steady_clock::now() - started;

    assert(!response.has_value());
    assert(elapsed < std::chrono::seconds(10));

    std::cout << "  [PASS] fastcgi_response_deadline\n";
}

// A malformed CGI Status must become a controlled error, never an exception
void test_fastcgi_invalid_status() {
    const char* bodies[] = {
        "Status: not-a-number Oops\r\nContent-Type: text/html\r\n\r\nbody",
        "Status: \r\nContent-Type: text/html\r\n\r\nbody",
        "Status: 999999999999999999999 Huge\r\nContent-Type: text/html\r\n\r\nbody",
        "Status: 42 Too small\r\nContent-Type: text/html\r\n\r\nbody",
    };

    int index = 0;
    for (const char* body : bodies) {
        auto path = test_socket_path(("status" + std::to_string(index++)).c_str());
        FakeFcgiBackend backend(path, fcgi_stdout_reply(body));

        js::FastCGIClient client(path);
        client.set_timeouts(std::chrono::milliseconds(500), std::chrono::milliseconds(2000));

        auto response = client.send_request(make_fcgi_request(), "/var/www/index.php", "/var/www");
        assert(!response.has_value());
    }

    // A valid Status is still accepted
    auto path = test_socket_path("status_ok");
    FakeFcgiBackend backend(path, fcgi_stdout_reply(
        "Status: 404 Not Found\r\nContent-Type: text/html\r\n\r\nmissing"));

    js::FastCGIClient client(path);
    client.set_timeouts(std::chrono::milliseconds(500), std::chrono::milliseconds(2000));

    auto response = client.send_request(make_fcgi_request(), "/var/www/index.php", "/var/www");
    assert(response.has_value());
    assert(response->status_code == 404);
    assert(response->body == "missing");

    std::cout << "  [PASS] fastcgi_invalid_status\n";
}

} // namespace

void run_anti_bot_tests() {
    std::cout << "=== Anti-Bot Tests ===\n";
    test_token_bucket_basic();
    test_token_bucket_refill();
    test_token_bucket_separate_keys();
    test_token_bucket_stats();
    test_token_bucket_bounded_state();
    test_js_challenge_generation();
    test_pow_challenge_generation();
    test_pow_challenge_expiry();
    test_pow_challenge_capacity();
    test_pow_challenge_ip_binding();
    test_fingerprinter_known_bots();
    test_fingerprinter_blocklist();
    test_antibot_engine_rate_limit();
    test_ddos_global_limit_race();
    test_fastcgi_response_deadline();
    test_fastcgi_invalid_status();
    std::cout << "=== All anti-bot tests passed ===\n\n";
}
