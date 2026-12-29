// Minimal test framework (no external dependencies)
#include <iostream>
#include <string>
#include <vector>
#include <functional>
#include <cstdlib>

struct TestCase {
    std::string name;
    std::function<bool()> func;
};

static std::vector<TestCase>& test_registry() {
    static std::vector<TestCase> tests;
    return tests;
}

bool register_test(const char* name, std::function<bool()> func) {
    test_registry().push_back({name, std::move(func)});
    return true;
}

#define TEST(name) \
    static bool test_##name(); \
    static bool _reg_##name = register_test(#name, test_##name); \
    static bool test_##name()

#define ASSERT_TRUE(expr) \
    do { if (!(expr)) { std::cerr << "  FAIL: " << #expr << " at " << __FILE__ << ":" << __LINE__ << "\n"; return false; } } while(0)

#define ASSERT_FALSE(expr) ASSERT_TRUE(!(expr))

#define ASSERT_EQ(a, b) \
    do { if ((a) != (b)) { std::cerr << "  FAIL: " << #a << " != " << #b << " at " << __FILE__ << ":" << __LINE__ << "\n"; return false; } } while(0)

// Include test files (they use the macros above)
// These are compiled as separate translation units, so we just run them here.

// Forward declarations of new test suites
extern void run_arena_tests();
extern void run_compression_tests();
extern void run_cache_tests();
extern void run_response_cache_tests();
extern void run_proxy_protocol_tests();
extern void run_load_balancer_tests();
extern void run_jwt_tests();
extern void run_anti_bot_tests();
extern void run_tracing_tests();
extern void run_geoip_tests();
extern void run_config_tests();
extern void run_router_tests();
extern void run_access_log_tests();
extern void run_wasm_tests();
extern void run_http_client_tests();
extern void run_acme_tests();
extern void run_tls_tests();
extern void run_http3_tests();
extern void run_stream_tests();
extern void run_reload_tests();
extern void run_metrics_tests();
extern void run_e2e_tests();

int main() {
    int passed = 0;
    int failed = 0;

    for (auto& tc : test_registry()) {
        std::cout << "  RUN  " << tc.name << "\n";
        try {
            if (tc.func()) {
                std::cout << "  PASS " << tc.name << "\n";
                passed++;
            } else {
                std::cout << "  FAIL " << tc.name << "\n";
                failed++;
            }
        } catch (const std::exception& e) {
            std::cerr << "  EXCEPTION: " << e.what() << "\n";
            std::cout << "  FAIL " << tc.name << "\n";
            failed++;
        }
    }

    std::cout << "\n" << passed << " passed, " << failed << " failed, "
              << (passed + failed) << " total\n";

    // Run new test suites (standalone test functions)
    std::cout << "\n=== Running Extended Test Suites ===\n\n";
    try { run_arena_tests(); } catch (const std::exception& e) { std::cerr << "Arena tests EXCEPTION: " << e.what() << "\n"; failed++; }
    try { run_compression_tests(); } catch (const std::exception& e) { std::cerr << "Compression tests EXCEPTION: " << e.what() << "\n"; failed++; }
    try { run_cache_tests(); } catch (const std::exception& e) { std::cerr << "Cache tests EXCEPTION: " << e.what() << "\n"; failed++; }
    try { run_response_cache_tests(); } catch (const std::exception& e) { std::cerr << "Response cache tests EXCEPTION: " << e.what() << "\n"; failed++; }
    try { run_proxy_protocol_tests(); } catch (const std::exception& e) { std::cerr << "PROXY protocol tests EXCEPTION: " << e.what() << "\n"; failed++; }
    try { run_load_balancer_tests(); } catch (const std::exception& e) { std::cerr << "Load balancer tests EXCEPTION: " << e.what() << "\n"; failed++; }
    try { run_jwt_tests(); } catch (const std::exception& e) { std::cerr << "JWT tests EXCEPTION: " << e.what() << "\n"; failed++; }
    try { run_anti_bot_tests(); } catch (const std::exception& e) { std::cerr << "Anti-bot tests EXCEPTION: " << e.what() << "\n"; failed++; }
    try { run_tracing_tests(); } catch (const std::exception& e) { std::cerr << "Tracing tests EXCEPTION: " << e.what() << "\n"; failed++; }
    try { run_geoip_tests(); } catch (const std::exception& e) { std::cerr << "GeoIP tests EXCEPTION: " << e.what() << "\n"; failed++; }
    try { run_config_tests(); } catch (const std::exception& e) { std::cerr << "Config tests EXCEPTION: " << e.what() << "\n"; failed++; }
    try { run_router_tests(); } catch (const std::exception& e) { std::cerr << "Router tests EXCEPTION: " << e.what() << "\n"; failed++; }
    try { run_access_log_tests(); } catch (const std::exception& e) { std::cerr << "Access log tests EXCEPTION: " << e.what() << "\n"; failed++; }
    try { run_wasm_tests(); } catch (const std::exception& e) { std::cerr << "WASM tests EXCEPTION: " << e.what() << "\n"; failed++; }
    try { run_http_client_tests(); } catch (const std::exception& e) { std::cerr << "HTTP client tests EXCEPTION: " << e.what() << "\n"; failed++; }
    try { run_acme_tests(); } catch (const std::exception& e) { std::cerr << "ACME tests EXCEPTION: " << e.what() << "\n"; failed++; }
    try { run_tls_tests(); } catch (const std::exception& e) { std::cerr << "TLS tests EXCEPTION: " << e.what() << "\n"; failed++; }
    try { run_http3_tests(); } catch (const std::exception& e) { std::cerr << "HTTP/3 tests EXCEPTION: " << e.what() << "\n"; failed++; }
    try { run_stream_tests(); } catch (const std::exception& e) { std::cerr << "Stream tests EXCEPTION: " << e.what() << "\n"; failed++; }
    try { run_reload_tests(); } catch (const std::exception& e) { std::cerr << "Reload tests EXCEPTION: " << e.what() << "\n"; failed++; }
    try { run_metrics_tests(); } catch (const std::exception& e) { std::cerr << "Metrics tests EXCEPTION: " << e.what() << "\n"; failed++; }
    try { run_e2e_tests(); } catch (const std::exception& e) { std::cerr << "End-to-end tests EXCEPTION: " << e.what() << "\n"; failed++; }

    return failed > 0 ? EXIT_FAILURE : EXIT_SUCCESS;
}
