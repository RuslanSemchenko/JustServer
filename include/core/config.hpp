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
enum class LocationMatch : std::uint8_t {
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

// CORS policy of a location or virtual host. Disabled unless at least one
// origin is configured. allow_any ("*") can never be combined with
// allow_credentials; such a configuration is rejected at load time.
struct CorsConfig {
    bool enabled = false;
    bool allow_any = false;
    std::vector<std::string> allow_origins;  // Exact "scheme://host[:port]"
    std::string allow_methods = "GET, HEAD, POST";
    std::string allow_headers;               // Empty = echo nothing
    bool allow_credentials = false;
    int max_age = -1;                        // -1 = not sent, else 0-86400
};

enum class RewriteFlag : std::uint8_t {
    NONE,       // Continue with the next rule, stay in the location
    LAST,       // Re-run location matching with the new path
    REDIRECT,   // 302 with the result as Location
    PERMANENT,  // 301 with the result as Location
};

// "rewrite <re2> <replacement> [flag]"; $1..$9 refer to capture groups.
struct RewriteRule {
    std::string pattern;
    std::string replacement;
    RewriteFlag flag = RewriteFlag::NONE;
};

struct UpstreamConfig {
    std::string name;
    std::string algorithm = "round_robin";
    std::vector<std::string> servers;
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

    CorsConfig cors;                    // Disabled = inherit from the host
    std::vector<RewriteRule> rewrites;

    uint64_t limit_rate = 0;            // Bytes/sec for the body, 0 = unlimited
    uint64_t limit_rate_after = 0;      // Bytes sent at full speed first

    bool proxy_cache = false;           // "proxy_cache on|off": cache FastCGI/proxy responses
    bool auth_jwt = false;
    bool microcache = false;

    // "proxy_pass http://host:port[/prefix]"; empty host = no proxying.
    // The host is an IPv4 literal ("localhost" maps to 127.0.0.1).
    std::string proxy_pass_host;
    uint16_t proxy_pass_port = 0;
    std::string proxy_pass_prefix;      // Prepended to the request path
    int proxy_connect_timeout_ms = 5000;   // 1-600000
    int proxy_read_timeout_ms = 30000;     // 1-600000
    // "proxy_pass https://..." -> TLS 1.2+ to the upstream.
    bool proxy_pass_tls = false;
    std::string proxy_upstream;
    // "proxy_ssl_verify on|off": verify the upstream certificate and name.
    // off is INSECURE (any certificate is accepted); default on.
    bool proxy_ssl_verify = true;
    // "proxy_ssl_ca <file>": PEM CA bundle; empty = system default paths.
    std::string proxy_ssl_ca;
    // "proxy_ssl_server_name <name>": SNI and verified name (DNS name or
    // IPv4, max 253 bytes); empty = the proxy_pass host.
    std::string proxy_ssl_server_name;

    std::string limit_req_zone;         // "limit_req zone=<name>", empty = off

    int limit_conn = 0;                 // Concurrent requests per client IP, 0 = off
};

// Key of a limit_req zone.
enum class LimitReqKey : std::uint8_t {
    IP,       // Client address
    HEADER,   // Value of a request header (falls back to the IP)
    JWT_SUB,  // "sub" claim of a Bearer token (falls back to the IP)
};

// "limit_req_zone <name> key=<ip|header:Name|jwt_sub> rate=<N>r/s burst=<M>"
struct LimitReqZone {
    std::string name;
    LimitReqKey key = LimitReqKey::IP;
    std::string header_name;            // Lower-case, only for HEADER
    double rate = 0.0;                  // Requests per second
    double burst = 0.0;
};

// A virtual host. `name` and `server_names` are matched case-insensitively
// against the request authority; a leading "*." makes the entry a wildcard.
struct VirtualHost {
    std::string name;
    std::vector<std::string> server_names;
    bool is_default = false;

    std::filesystem::path document_root = "/var/www/html";
    std::string index_file = "index.html";

    // Optional per-host certificate selected via SNI. Both empty = the
    // global tls_cert/tls_key certificate is used for this host.
    std::string ssl_certificate;
    std::string ssl_certificate_key;

    std::vector<LocationConfig> locations;

    CorsConfig cors;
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
    std::string ocsp_staple_file;        // DER OCSP response, empty = no stapling
    bool tls_session_tickets = true;
    int tls_session_timeout = 300;       // Seconds, 0-86400; 0 = no resumption
    // Mutual TLS: require a client certificate signed by mtls_ca_cert (PEM).
    // Enabled without a loadable CA is a fatal configuration error.
    bool mtls_enabled = false;
    std::string mtls_ca_cert;
    int mtls_verify_depth = 3;           // Max chain depth, 1-10
    // HTTP/2 over cleartext TCP with prior knowledge (client preface on a non-TLS listener)
    bool http2_cleartext = false;
    // RFC 8441 extended CONNECT (:protocol = websocket) on HTTP/2
    bool http2_websockets = false;
    bool http3_enabled = false;
    uint16_t http3_port = 0;
    bool http3_require_retry = true;  // QUIC Retry address validation
    // Advertise HTTP/3 to TCP clients via "Alt-Svc: h3=":<port>"; ma=<s>".
    // Only sent when both tls_enabled and http3_enabled are true.
    bool http3_alt_svc = true;
    int http3_alt_svc_max_age = 86400;  // Seconds, 1-2592000

    // Automatic certificate management (HTTP-01: the CA connects to TCP port 80;
    // acme_http_port only changes where we listen, e.g. behind a port forward)
    bool acme_enabled = false;
    std::string acme_email;
    std::vector<std::string> acme_domains;
    std::string acme_storage_path = "/etc/justserver/acme";
    bool acme_use_staging = false;
    std::string acme_directory_url = "https://acme-v02.api.letsencrypt.org/directory";
    std::string acme_account_key_secret;
    std::string acme_ca_file;          // Extra trusted root for a private ACME CA (PEM)
    uint16_t acme_http_port = 80;

    // PROXY protocol v1/v2 on accepted TCP connections. When enabled every
    // connection must start with a header and must come from a trusted CIDR.
    bool proxy_protocol = false;
    std::vector<IpRule> proxy_protocol_trusted;

    // Shared response cache for FastCGI/proxy locations with "proxy_cache on"
    size_t proxy_cache_max_bytes = 64 * 1024 * 1024;
    size_t proxy_cache_max_entries = 10000;

    // proxy_pass upstream keep-alive: idle connections kept per upstream
    // (0-1024, 0 = "Connection: close" per request) and their idle lifetime
    // in seconds (1-3600).
    int proxy_keepalive = 32;
    int proxy_keepalive_timeout = 60;
    // WebSocket upgrades on proxy_pass locations are tunnelled to the upstream.
    // Concurrent tunnels (0-100000, 0 = refuse with 503) and idle seconds
    // without traffic in either direction (1-86400).
    int proxy_websocket_max_tunnels = 1024;
    int proxy_websocket_idle_timeout = 3600;

    // DDoS protection
    int max_connections_per_ip = 50;
    int header_read_timeout_ms = 5000;
    int request_body_timeout_ms = 10000;
    // HTTP/1.1 keep-alive: idle seconds between requests (0-3600, 0 = off)
    // and the maximum number of requests served on one connection (1-1000000).
    int keepalive_timeout = 15;
    int keepalive_requests = 1000;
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

    // Admin API on a separate listener. Empty = disabled. Only loopback
    // ("127.0.0.1:9091", "[::1]:9091") or "unix:/path" is accepted, and
    // admin_token (16..256 bytes, sent as "Authorization: Bearer ...") is
    // then mandatory.
    std::string admin_listen;
    std::string admin_token;

    // Server identity
    std::string server_header;  // Empty = no Server header; set to e.g. "web"

    // File serving
    std::filesystem::path document_root = "/var/www/html";
    std::string index_file = "index.html";
    bool chroot_enabled = false;
    // Landlock filesystem sandbox: after startup only document roots, config
    // and certificate paths stay readable, and only log/ACME dirs writable.
    bool landlock = false;

    // Virtual hosts. Empty = no vhost routing: the flat document_root and
    // index_file above are used exactly as before. When at least one "host"
    // block is present the flat values become the implicit default host.
    std::vector<VirtualHost> virtual_hosts;

    // Named limit_req zones referenced by "limit_req zone=<name>".
    std::vector<LimitReqZone> limit_req_zones;
    size_t limit_req_max_keys = 100000;  // Per zone, LRU eviction; 1-10000000

    // Optional edge features. Disabled by default to preserve existing behavior.
    bool compression_enabled = false;
    size_t compression_min_size = 256;
    std::vector<std::string> compression_algorithms{"zstd", "br", "gzip"};
    std::string jwt_secret;
    std::string jwt_public_key_path;
    std::string jwt_public_key_pem;
    std::string jwt_issuer;
    std::string jwt_audience;
    std::vector<std::string> jwt_algorithms{"HS256", "RS256", "ES256"};
    int jwt_clock_skew_seconds = 60;
    bool tracing_enabled = false;
    bool antibot_enabled = false;
    bool antibot_ja3_enabled = false;
    bool antibot_rate_limit_enabled = false;
    double antibot_rate_limit_rps = 10.0;
    double antibot_rate_limit_burst = 50.0;
    bool antibot_js_challenge_enabled = false;
    bool antibot_pow_enabled = false;
    int antibot_pow_difficulty = 20;
    int microcache_ttl_seconds = 1;
    size_t microcache_max_entries = 10000;
    size_t microcache_max_bytes = 256 * 1024 * 1024;
    std::vector<UpstreamConfig> upstreams;

    // TLS: answer 421 when Host does not belong to the vhost selected by SNI.
    bool strict_sni_host = true;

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

    // Serve file.br / file.gz next to file when Accept-Encoding allows it
    bool precompressed_static = false;

    // Fatal configuration errors (e.g. CORS "*" with credentials, CRLF in a
    // redirect target, invalid rewrite regex). The affected location is
    // turned into "deny" so that it fails closed; callers should refuse to
    // start or reload when this list is not empty.
    std::vector<std::string> config_errors;

    static Config load_from_file(const std::string& path);
    static Config defaults();
};

// Value of the Alt-Svc header advertising HTTP/3, or empty when it must not
// be sent (TLS or HTTP/3 disabled, or http3_alt_svc = false).
std::string build_alt_svc_value(const Config& config);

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
