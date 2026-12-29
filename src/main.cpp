#include "core/server.hpp"
#include "core/logger.hpp"

#include <atomic>
#include <charconv>
#include <optional>
#include <chrono>
#include <csignal>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <string>
#include <thread>

// Only async-signal-safe work happens in the handler: it sets a flag that the
// signal watcher thread below picks up. Logging, allocation and the server
// methods (mutexes, condition variables) must never run in signal context.
static volatile sig_atomic_t g_stop_requested = 0;
static volatile sig_atomic_t g_reload_requested = 0;

static void signal_handler(int sig) {
    if (sig == SIGHUP) {
        g_reload_requested = 1;
    } else {
        g_stop_requested = 1;
    }
}

// Range-checked integer parsing for CLI arguments (whole string must match).
static std::optional<int> parse_cli_int(std::string_view s, int min, int max) {
    int value = 0;
    const char* begin = std::to_address(s.begin());
    const char* end = std::to_address(s.end());
    auto [ptr, ec] = std::from_chars(begin, end, value);
    if (ec != std::errc{} || ptr != end || value < min || value > max) return std::nullopt;
    return value;
}

// Static sanity checks for -t. Returns an empty string when the configuration
// is usable, otherwise a human readable reason.
static std::string validate_config(const js::Config& config) {
    if (!config.config_errors.empty()) {
        return config.config_errors.front();
    }
    if (config.port == 0) {
        return "port must be between 1 and 65535";
    }
    if (config.worker_threads < 1 || config.worker_threads > 4096) {
        return "worker_threads must be between 1 and 4096";
    }
    if (config.backlog < 1) {
        return "backlog must be at least 1";
    }
    if (config.tls_enabled) {
        std::error_code ec;
        if (!config.acme_enabled && !std::filesystem::exists(config.tls_cert_path, ec)) {
            return "TLS certificate not found: " + config.tls_cert_path;
        }
        if (!config.acme_enabled && !std::filesystem::exists(config.tls_key_path, ec)) {
            return "TLS key not found: " + config.tls_key_path;
        }
    }
    if (config.access_log_enabled && config.access_log_format != "combined" &&
        config.access_log_format != "json") {
        return "access_log_format must be 'combined' or 'json'";
    }
    if (config.access_log_enabled && !config.access_log_path.empty()) {
        const auto parent = std::filesystem::path(config.access_log_path).parent_path();
        std::error_code ec;
        if (!parent.empty() && !std::filesystem::is_directory(parent, ec)) {
            return "access_log_path directory does not exist: " + parent.string();
        }
    }
    if (config.shutdown_grace_period_ms < 0) {
        return "shutdown_grace_period_ms must not be negative";
    }
    return {};
}

static void print_usage(const char* prog) {
    std::cerr << "Usage: " << prog << " [options]\n"
              << "Options:\n"
              << "  -c <path>    Config file path (default: /etc/justserver/justserver.conf)\n"
              << "  -t, --test-config  Validate the configuration and exit\n"
              << "  -p <port>    Listen port (default: 8443)\n"
              << "  -d <path>    Document root (default: /var/www/html)\n"
              << "  -w <count>   Worker threads (default: CPU count)\n"
              << "  --no-tls     Disable TLS\n"
              << "  --no-waf     Disable WAF\n"
              << "  --no-fcgi    Disable FastCGI\n"
              << "  -h, --help   Show this help\n"
              << "\nSignals:\n"
              << "  SIGHUP       Hot reload configuration\n"
              << "  SIGINT/TERM  Graceful shutdown\n"
              << "\nEndpoints:\n"
              << "  /metrics     Prometheus metrics\n"
              << "  /healthz     Liveness probe\n"
              << "  /readyz      Readiness probe\n";
}

int main(int argc, char* argv[]) {
    js::Config config = js::Config::defaults();
    std::string config_file;
    bool test_config_only = false;

    // Default worker count to hardware concurrency
    auto hw_threads = std::thread::hardware_concurrency();
    if (hw_threads > 0) {
        config.worker_threads = static_cast<int>(hw_threads);
    }

    // Parse command line arguments
    for (int i = 1; i < argc; ++i) {
        std::string_view arg(argv[i]);

        if (arg == "-c" && i + 1 < argc) {
            config_file = argv[++i];
        } else if (arg == "-p" && i + 1 < argc) {
            auto port = parse_cli_int(argv[++i], 1, 65535);
            if (!port) {
                std::cerr << "Invalid port: " << argv[i] << " (expected 1-65535)\n";
                return 1;
            }
            config.port = static_cast<uint16_t>(*port);
        } else if (arg == "-d" && i + 1 < argc) {
            config.document_root = argv[++i];
        } else if (arg == "-w" && i + 1 < argc) {
            auto workers = parse_cli_int(argv[++i], 1, 4096);
            if (!workers) {
                std::cerr << "Invalid worker count: " << argv[i] << " (expected 1-4096)\n";
                return 1;
            }
            config.worker_threads = *workers;
        } else if (arg == "--no-tls") {
            config.tls_enabled = false;
        } else if (arg == "--no-waf") {
            config.waf_enabled = false;
        } else if (arg == "--no-fcgi") {
            config.fastcgi_enabled = false;
        } else if (arg == "-t" || arg == "--test-config") {
            test_config_only = true;
        } else if (arg == "-h" || arg == "--help") {
            print_usage(argv[0]);
            return 0;
        } else {
            std::cerr << "Unknown option: " << arg << "\n";
            print_usage(argv[0]);
            return 1;
        }
    }

    // Load config file if specified
    if (!config_file.empty()) {
        config = js::Config::load_from_file(config_file);
    }

    // -t: validate only. Nothing is bound and no listener is opened.
    if (test_config_only) {
        const std::string shown_path = config_file.empty() ? "<defaults>" : config_file;
        if (!config_file.empty()) {
            std::error_code ec;
            if (!std::filesystem::is_regular_file(config_file, ec)) {
                std::cerr << "configuration file " << shown_path
                          << " test failed: file not found\n";
                return 1;
            }
        }
        const auto error = validate_config(config);
        if (!error.empty()) {
            std::cerr << "configuration file " << shown_path << " test failed: "
                      << error << "\n";
            return 1;
        }
        std::cout << "configuration file " << shown_path << " test is successful\n";
        return 0;
    }

    // Fail closed on invalid directives instead of serving with a partially
    // applied configuration.
    if (!config.config_errors.empty()) {
        for (const auto& err : config.config_errors) {
            std::cerr << "config error: " << err << "\n";
        }
        return 1;
    }

    // Setup signal handlers
    struct sigaction sa{};
    sa.sa_handler = signal_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);
    sigaction(SIGHUP, &sa, nullptr);  // Hot config reload

    // Create and start server
    js::Server server(std::move(config), config_file);

    // Signal watcher: translates the flags set by the handler into real work
    // in normal (async-signal-unsafe is fine) context.
    std::atomic<bool> watcher_running{true};
    std::thread watcher([&server, &watcher_running] {
        while (watcher_running.load(std::memory_order_relaxed)) {
            if (g_reload_requested) {
                g_reload_requested = 0;
                LOG_INFO("SIGHUP received: requesting hot config reload...");
                server.reload_config();
            }
            if (g_stop_requested) {
                g_stop_requested = 0;
                LOG_INFO("Termination signal received, shutting down...");
                server.stop();
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
    });

    const bool started = server.start();

    watcher_running.store(false, std::memory_order_relaxed);
    watcher.join();

    if (!started) {
        LOG_ERROR("Server failed to start");
        return 1;
    }

    return 0;
}
