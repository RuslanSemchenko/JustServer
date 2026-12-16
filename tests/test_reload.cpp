// Regression tests for the data races found by ThreadSanitizer during a
// SIGHUP hot reload: the reloadable limits and the log level used to be plain
// fields written by the reactor thread while worker threads were reading them.
#include "core/config.hpp"
#include "core/logger.hpp"

#include <atomic>
#include <cassert>
#include <iostream>
#include <thread>
#include <vector>

namespace {

void test_runtime_config_values() {
    js::Config config = js::Config::defaults();
    config.waf_enabled = false;
    config.header_read_timeout_ms = 1234;
    config.max_request_size = 4096;

    js::RuntimeConfig runtime(config);
    assert(!runtime.waf_enabled());
    assert(runtime.header_read_timeout_ms() == 1234);
    assert(runtime.max_request_size() == 4096);

    config.waf_enabled = true;
    config.header_read_timeout_ms = 777;
    config.max_request_size = 8192;
    runtime.store(config);
    assert(runtime.waf_enabled());
    assert(runtime.header_read_timeout_ms() == 777);
    assert(runtime.max_request_size() == 8192);

    std::cout << "  [PASS] RuntimeConfig publishes reloadable limits\n";
}

// Reproduces the reload race: one thread reloads, several threads read.
// Without atomic fields TSan reports a data race here.
void test_concurrent_reload_and_read() {
    js::Config a = js::Config::defaults();
    a.waf_enabled = true;
    a.header_read_timeout_ms = 5000;
    a.max_request_size = 8 * 1024 * 1024;

    js::Config b = a;
    b.waf_enabled = false;
    b.header_read_timeout_ms = 1000;
    b.max_request_size = 1024;

    js::RuntimeConfig runtime(a);
    std::atomic<bool> stop{false};

    std::vector<std::thread> readers;
    for (int i = 0; i < 4; ++i) {
        readers.emplace_back([&runtime, &stop] {
            while (!stop.load(std::memory_order_relaxed)) {
                const bool waf = runtime.waf_enabled();
                const int timeout = runtime.header_read_timeout_ms();
                const int max_size = runtime.max_request_size();
                assert(timeout == 5000 || timeout == 1000);
                assert(max_size == 8 * 1024 * 1024 || max_size == 1024);
                (void)waf;
            }
        });
    }

    for (int i = 0; i < 2000; ++i) {
        runtime.store((i % 2 == 0) ? b : a);
    }

    stop.store(true, std::memory_order_relaxed);
    for (auto& t : readers) t.join();

    std::cout << "  [PASS] Concurrent reload and worker reads are race-free\n";
}

// Reproduces the Logger race: set_level() during concurrent logging.
void test_concurrent_log_level_change() {
    auto& logger = js::Logger::instance();
    logger.set_level(js::LogLevel::ERROR); // keep the test output quiet

    std::atomic<bool> stop{false};
    std::vector<std::thread> loggers;
    for (int i = 0; i < 4; ++i) {
        loggers.emplace_back([&logger, &stop] {
            while (!stop.load(std::memory_order_relaxed)) {
                logger.debug("reload race probe");
            }
        });
    }

    for (int i = 0; i < 2000; ++i) {
        logger.set_level(js::LogLevel::ERROR);
    }

    stop.store(true, std::memory_order_relaxed);
    for (auto& t : loggers) t.join();

    logger.set_level(js::LogLevel::INFO);
    std::cout << "  [PASS] Logger level change is race-free\n";
}

} // namespace

void run_reload_tests() {
    test_runtime_config_values();
    test_concurrent_reload_and_read();
    test_concurrent_log_level_change();
}
