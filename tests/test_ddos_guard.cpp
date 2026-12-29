// DDoSGuard unit tests: per-IP / global connection limits and token bucket
#include "security/ddos_guard.hpp"

#include <functional>
#include <iostream>
#include <string>

bool register_test(const char* name, std::function<bool()> func);

#define DG_CHECK(expr) \
    do { if (!(expr)) { std::cerr << "  FAIL: " << #expr << " at " << __FILE__ << ":" << __LINE__ << "\n"; return false; } } while(0)

namespace {

js::DDoSGuard::Config make_config(int per_ip, int total, double rps, double burst) {
    js::DDoSGuard::Config c;
    c.max_connections_per_ip = per_ip;
    c.max_total_connections = total;
    c.rate_limit_rps = rps;
    c.rate_limit_burst = burst;
    return c;
}

bool test_per_ip_limit() {
    js::DDoSGuard guard(make_config(2, 100, 10.0, 10.0));
    DG_CHECK(guard.allow_connection("1.1.1.1"));
    DG_CHECK(guard.allow_connection("1.1.1.1"));
    DG_CHECK(!guard.allow_connection("1.1.1.1"));
    // Other IPs are independent
    DG_CHECK(guard.allow_connection("2.2.2.2"));
    DG_CHECK(guard.total_connections() == 3);

    guard.release_connection("1.1.1.1");
    DG_CHECK(guard.total_connections() == 2);
    DG_CHECK(guard.allow_connection("1.1.1.1"));
    DG_CHECK(!guard.allow_connection("1.1.1.1"));
    return true;
}

bool test_global_limit() {
    js::DDoSGuard guard(make_config(10, 2, 10.0, 10.0));
    DG_CHECK(guard.allow_connection("10.0.0.1"));
    DG_CHECK(guard.allow_connection("10.0.0.2"));
    DG_CHECK(!guard.allow_connection("10.0.0.3"));
    guard.release_connection("10.0.0.1");
    DG_CHECK(guard.allow_connection("10.0.0.3"));
    return true;
}

// Releasing more often than admitted (or an unknown IP) must never drive the
// counters negative, which would silently raise the effective limits.
bool test_release_is_balanced() {
    js::DDoSGuard guard(make_config(1, 1, 10.0, 10.0));
    guard.release_connection("9.9.9.9");
    DG_CHECK(guard.total_connections() == 0);

    DG_CHECK(guard.allow_connection("3.3.3.3"));
    guard.release_connection("3.3.3.3");
    guard.release_connection("3.3.3.3");
    DG_CHECK(guard.total_connections() == 0);

    DG_CHECK(guard.allow_connection("3.3.3.3"));
    DG_CHECK(!guard.allow_connection("3.3.3.3"));
    DG_CHECK(!guard.allow_connection("4.4.4.4"));
    return true;
}

bool test_set_max_per_ip() {
    js::DDoSGuard guard(make_config(1, 100, 10.0, 10.0));
    DG_CHECK(guard.allow_connection("5.5.5.5"));
    DG_CHECK(!guard.allow_connection("5.5.5.5"));
    guard.set_max_per_ip(3);
    DG_CHECK(guard.allow_connection("5.5.5.5"));
    DG_CHECK(guard.allow_connection("5.5.5.5"));
    DG_CHECK(!guard.allow_connection("5.5.5.5"));
    return true;
}

bool test_token_bucket_burst() {
    // Negligible refill: exactly `burst` requests pass
    js::DDoSGuard guard(make_config(10, 100, 0.001, 3.0));
    DG_CHECK(guard.allow_connection("6.6.6.6"));
    DG_CHECK(guard.allow_request("6.6.6.6"));
    DG_CHECK(guard.allow_request("6.6.6.6"));
    DG_CHECK(guard.allow_request("6.6.6.6"));
    DG_CHECK(!guard.allow_request("6.6.6.6"));
    return true;
}

// Regression: closing and reopening a connection must not refill the bucket,
// otherwise a client bypasses the rate limit by reconnecting.
bool test_reconnect_does_not_reset_bucket() {
    js::DDoSGuard guard(make_config(10, 100, 0.001, 2.0));
    DG_CHECK(guard.allow_connection("7.7.7.7"));
    DG_CHECK(guard.allow_request("7.7.7.7"));
    DG_CHECK(guard.allow_request("7.7.7.7"));
    DG_CHECK(!guard.allow_request("7.7.7.7"));

    guard.release_connection("7.7.7.7");
    DG_CHECK(guard.allow_connection("7.7.7.7"));
    DG_CHECK(!guard.allow_request("7.7.7.7"));

    // A second concurrent connection does not refill either
    DG_CHECK(guard.allow_connection("7.7.7.7"));
    DG_CHECK(!guard.allow_request("7.7.7.7"));
    return true;
}

// rate_limit_rps = 0 is accepted by the config parser: the burst is then a
// hard budget and must not be re-granted on every new connection.
bool test_zero_rate_bucket_not_reinitialised() {
    js::DDoSGuard guard(make_config(10, 100, 0.0, 1.0));
    DG_CHECK(guard.allow_connection("8.8.8.8"));
    DG_CHECK(guard.allow_request("8.8.8.8"));
    DG_CHECK(!guard.allow_request("8.8.8.8"));
    DG_CHECK(guard.allow_connection("8.8.8.8"));
    DG_CHECK(!guard.allow_request("8.8.8.8"));
    return true;
}

bool test_cleanup_keeps_active_entries() {
    js::DDoSGuard guard(make_config(1, 100, 10.0, 10.0));
    DG_CHECK(guard.allow_connection("11.0.0.1"));
    guard.cleanup();
    // Still counted as active after cleanup
    DG_CHECK(!guard.allow_connection("11.0.0.1"));
    DG_CHECK(guard.total_connections() == 1);
    return true;
}

[[maybe_unused]] bool r1 = register_test("ddos_per_ip_limit", test_per_ip_limit);
[[maybe_unused]] bool r2 = register_test("ddos_global_limit", test_global_limit);
[[maybe_unused]] bool r3 = register_test("ddos_release_is_balanced", test_release_is_balanced);
[[maybe_unused]] bool r4 = register_test("ddos_set_max_per_ip", test_set_max_per_ip);
[[maybe_unused]] bool r5 = register_test("ddos_token_bucket_burst", test_token_bucket_burst);
[[maybe_unused]] bool r6 = register_test("ddos_reconnect_does_not_reset_bucket",
                                         test_reconnect_does_not_reset_bucket);
[[maybe_unused]] bool r7 = register_test("ddos_zero_rate_bucket_not_reinitialised",
                                         test_zero_rate_bucket_not_reinitialised);
[[maybe_unused]] bool r8 = register_test("ddos_cleanup_keeps_active_entries",
                                         test_cleanup_keeps_active_entries);

} // namespace
