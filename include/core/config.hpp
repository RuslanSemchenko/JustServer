#pragma once

#include <array>
#include <atomic>
#include <cstdint>
#include <string>
#include <filesystem>
#include <utility>
#include <vector>

namespace js {

// How a location block is matched against the request path.
enum class LocationMatch {
    EXACT,   // "location = /path"
    PREFIX,  // "location /path" (default)
    REGEX,   // "location ~ <re2>"
};

// A single allow/deny entry of a location block. Addresses are stored in
// network byte order; IPv4 uses the first 4 bytes.
struct IpRule {
    bool allow = false;
    bool match_all = false;             // "allow all" / "deny all"
    bool ipv6 = false;
    uint8_t prefix_bits = 0;
    std::array<uint8_t, 16> address{};
};

// One basic-auth credential. Only the password hash is ever stored; the
// supported formats are "{SHA256}<base64>" and "{SHA256-HEX}<hex>".
struct BasicAuthUser {
    std::string username;
    std::string hash;
};

struct ErrorPage {
    int status_code = 0;
    std::string path;                   // URI path inside the document root
};

// A location block. Every field keeps a neutral default so that an empty
// block behaves exactly like the surrounding virtual host.
struct LocationConfig {
    LocationMatch match_type = LocationMatch::PREFIX;
    std::string pattern;

    std::filesystem::path root;         // Empty = inherit from the host
    std::string index_file;             // Empty = inherit from the host

    int redirect_code = 0;              // 0 = no redirect
    std::string redirect_url;

    bool deny_all = false;              // "deny" with no argument -> 403

    std::string basic_auth_realm;
    std::vector<BasicAuthUser> basic_auth_users;

    std::vector<IpRule> ip_rules;       // Evaluated in declaration order

    double rate_limit_rps = 0.0;        // 0 = no per-location rate limit
    double rate_limit_burst = 0.0;

    std::vector<std::string> try_files; // "$uri" placeholders, last may be "=404"
    std::vector<ErrorPage> error_pages;
};

// A virtual host. `name` and `server_names` are matched case-insensitively
// against the request authority; a leading "*." makes the entry a wildcard.
struct VirtualHost {
    std::string name;
    std::vector<std::string> server_names;
    bool is_default = false;

    std::filesystem::path document_root = "/var/www/html";
    std::string index_file = "index.html";

    std::vector<LocationConfig> locations;
};

struct SecurityHeadersConfig {
    bool enabled = true;

    // Content-Security-Policy
    bool csp_enabled = true;
    std::string csp_value = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'";

    // Strict-Transport-Security (HSTS)
    bool hsts_enabled = true;
    std::string hsts_value = "max-age=31536000; includeSubDomains; preload";

    // X-Content-Type-Options
    bool xcto_enabled = true;
    // Always "nosniff"

    // X-XSS-Protection (legacy, for older browsers)
    bool xxss_enabled = true;
    std::string xxss_value = "1; mode=block";

    // X-Frame-Options
    bool xfo_enabled = true;
    std::string xfo_value = "DENY";

    // Referrer-Policy
    bool referrer_policy_enabled = true;
    std::string referrer_policy_value = "strict-origin-when-cross-origin";
};

struct Config {
    // Network
    std::string bind_address = "0.0.0.0";
    uint16_t port = 8443;
    int backlog = 512;
    int worker_threads = 4;

    // TLS
    std::string tls_cert_path = "/etc/justserver/cert.pem";
    std::string tls_key_path = "/etc/justserver/key.pem";
    bool tls_enabled = true;
    bool http3_enabled = false;
    uint16_t http3_port = 0;

    // Automatic certificate management (HTTP-01 requires inbound TCP port 80)
    bool acme_enabled = false;
    std::string acme_email;
    std::vector<std::string> acme_domains;
    std::string acme_storage_path = "/etc/justserver/acme";
    bool acme_use_staging = false;
    std::string acme_directory_url = "https://acme-v02.api.letsencrypt.org/directory";

    // DDoS protection
    int max_connections_per_ip = 50;
    int header_read_timeout_ms = 5000;
    int request_body_timeout_ms = 10000;
    int max_request_size = 8 * 1024 * 1024; // 8 MB

    // Rate limiting (token bucket per IP)
    double rate_limit_rps = 10.0;      // Requests per second per IP
    double rate_limit_burst = 50.0;    // Burst capacity

    // Global limits
    int max_total_connections = 10000;          // Hard cap on total connections
    size_t max_memory_bytes = 2ULL * 1024 * 1024 * 1024; // 2 GB RLIMIT_AS
    int max_open_files = 65536;                // RLIMIT_NOFILE

    // Privilege dropping
    int drop_uid = -1;   // UID to drop to after bind (-1 = don't drop)
    int drop_gid = -1;   // GID to drop to after bind (-1 = don't drop)

    // Metrics access control
    bool metrics_localhost_only = true; // Only serve /metrics to 127.0.0.1

    // Server identity
    std::string server_header;  // Empty = no Server header; set to e.g. "web"

    // File serving
    std::filesystem::path document_root = "/var/www/html";
    std::string index_file = "index.html";
    bool chroot_enabled = false;

    // Virtual hosts. Empty = no vhost routing: the flat document_root and
    // index_file above are used exactly as before. When at least one "host"
    // block is present the flat values become the implicit default host.
    std::vector<VirtualHost> virtual_hosts;

    // FastCGI
    std::string fastcgi_socket = "/run/php/php-fpm.sock";
    bool fastcgi_enabled = true;

    // WAF
    bool waf_enabled = true;
    size_t waf_body_inspection_limit = 131072; // 128 KB; larger bodies are rejected (413)

    // GeoIP country filtering
    bool geoip_enabled = false;
    std::string geoip_database_path;
    std::vector<std::string> geoip_blocked_countries;

    // WebAssembly plugins
    bool wasm_enabled = false;
    std::string wasm_plugin_dir = "/etc/justserver/plugins";
    size_t wasm_max_memory_bytes = 64 * 1024 * 1024;
    int wasm_execution_timeout_ms = 100;

    // Security headers
    SecurityHeadersConfig security_headers;

    // Logging
    std::string log_level = "info";

    // Access log
    bool access_log_enabled = false;
    std::string access_log_path;                  // Empty = stdout
    std::string access_log_format = "combined";   // "combined" or "json"
    int access_log_max_size_mb = 100;             // 0 = never rotate
    int access_log_keep = 5;                      // Rotated generations to keep

    // Graceful shutdown: time granted to in-flight requests after the
    // listener is closed before the remaining connections are dropped.
    int shutdown_grace_period_ms = 10000;

    // Built-in liveness (/healthz) and readiness (/readyz) endpoints
    bool health_endpoints_enabled = true;

    static Config load_from_file(const std::string& path);
    static Config defaults();
};

// Subset of Config that may be changed at run time by a SIGHUP reload while
// worker threads are serving requests. The fields are atomic so that the
// reload in the reactor thread never races with the readers in the workers.
class RuntimeConfig {
public:
    RuntimeConfig() = default;
    explicit RuntimeConfig(const Config& config) { store(config); }

    RuntimeConfig(const RuntimeConfig&) = delete;
    RuntimeConfig& operator=(const RuntimeConfig&) = delete;

    void store(const Config& config) {
        waf_enabled_.store(config.waf_enabled, std::memory_order_relaxed);
        header_read_timeout_ms_.store(config.header_read_timeout_ms, std::memory_order_relaxed);
        max_request_size_.store(config.max_request_size, std::memory_order_relaxed);
    }

    bool waf_enabled() const {
        return waf_enabled_.load(std::memory_order_relaxed);
    }

    int header_read_timeout_ms() const {
        return header_read_timeout_ms_.load(std::memory_order_relaxed);
    }

    int max_request_size() const {
        return max_request_size_.load(std::memory_order_relaxed);
    }

private:
    std::atomic<bool> waf_enabled_{true};
    std::atomic<int> header_read_timeout_ms_{5000};
    std::atomic<int> max_request_size_{8 * 1024 * 1024};
};

} // namespace js
