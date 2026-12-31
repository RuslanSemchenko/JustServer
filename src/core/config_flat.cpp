// Top-level "key = value" settings.
#include "config_internal.hpp"
#include "core/logger.hpp"
#include "core/admin_api.hpp"
#include <cstdint>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstring>
#include <optional>
#include <set>
#include <arpa/inet.h>
#include <glob.h>
#include <unistd.h>
#include <re2/re2.h>

namespace js {

using namespace config_detail;

namespace config_detail {

// Apply one top-level "key = value" pair. Unknown keys are ignored so that a
// configuration written for a newer build still loads.
void apply_flat_key(Config& config, const std::string& key, const std::string& value) {
    if (key == "bind_address") {
        config.bind_address = value;
    } else if (key == "port") {
        config.port = static_cast<uint16_t>(parse_int_range(key, value, 1, 65535, config.port));
    } else if (key == "backlog") {
        config.backlog = parse_int_range(key, value, 1, 65535, config.backlog);
    } else if (key == "worker_threads") {
        config.worker_threads = parse_int_range(key, value, 1, 4096, config.worker_threads);
    } else if (key == "tls_cert") { config.tls_cert_path = value;
    } else if (key == "tls_key") { config.tls_key_path = value;
    } else if (key == "tls_enabled") { config.tls_enabled = (value == "true" || value == "1");
    } else if (key == "ocsp_staple_file") { config.ocsp_staple_file = value;
    } else if (key == "tls_session_tickets") {
        config.tls_session_tickets = (value == "true" || value == "1");
    } else if (key == "tls_session_timeout") {
        config.tls_session_timeout =
            parse_int_range(key, value, 0, 86400, config.tls_session_timeout);
    } else if (key == "mtls_enabled") { config.mtls_enabled = (value == "true" || value == "1");
    } else if (key == "mtls_ca_cert") { config.mtls_ca_cert = value;
    } else if (key == "mtls_verify_depth") {
        config.mtls_verify_depth =
            parse_int_range(key, value, 1, 10, config.mtls_verify_depth);
    } else if (key == "http2_cleartext") { config.http2_cleartext = (value == "true" || value == "1");
    } else if (key == "http2_websockets") { config.http2_websockets = (value == "true" || value == "1");
    } else if (key == "http3_enabled") { config.http3_enabled = (value == "true" || value == "1");
    } else if (key == "http3_require_retry") {
        config.http3_require_retry = (value == "true" || value == "1");
    } else if (key == "http3_port") {
        config.http3_port = static_cast<uint16_t>(
            parse_int_range(key, value, 0, 65535, config.http3_port));
    } else if (key == "http3_alt_svc") { config.http3_alt_svc = (value == "true" || value == "1");
    } else if (key == "http3_alt_svc_max_age") {
        config.http3_alt_svc_max_age =
            parse_int_range(key, value, 1, 2592000, config.http3_alt_svc_max_age);
    } else if (key == "acme_enabled") { config.acme_enabled = (value == "true" || value == "1");
    } else if (key == "acme_email") { config.acme_email = value;
    } else if (key == "acme_domains") { config.acme_domains = split_list(value);
    } else if (key == "acme_storage") { config.acme_storage_path = value;
    } else if (key == "acme_use_staging") { config.acme_use_staging = (value == "true" || value == "1");
    } else if (key == "acme_directory_url") { config.acme_directory_url = value;
    } else if (key == "acme_account_key_secret") { config.acme_account_key_secret = value;
    } else if (key == "acme_ca_file") { config.acme_ca_file = value;
    } else if (key == "acme_http_port") {
        config.acme_http_port = static_cast<uint16_t>(
            parse_int_range(key, value, 1, 65535, config.acme_http_port));
    } else if (key == "proxy_protocol") { config.proxy_protocol = (value == "true" || value == "1");
    } else if (key == "proxy_protocol_trusted") {
        config.proxy_protocol_trusted.clear();
        for (const auto& item : split_list(value)) {
            auto rule = parse_ip_rule(item, true);
            if (!rule || rule->match_all || config.proxy_protocol_trusted.size() >= 256) {
                // Fail closed: a typo must not silently trust the wrong peers.
                config.config_errors.push_back("Invalid proxy_protocol_trusted entry '" +
                                               item + "'");
                continue;
            }
            config.proxy_protocol_trusted.push_back(*rule);
        }
    }
    else if (key == "proxy_cache_max_bytes") {
        config.proxy_cache_max_bytes = static_cast<size_t>(parse_ll_range(
            key, value, 0, 1LL << 40, static_cast<long long>(config.proxy_cache_max_bytes)));
    } else if (key == "proxy_cache_max_entries") {
        config.proxy_cache_max_entries = static_cast<size_t>(parse_ll_range(
            key, value, 0, 10000000, static_cast<long long>(config.proxy_cache_max_entries)));
    } else if (key == "proxy_keepalive") {
        config.proxy_keepalive = parse_int_range(key, value, 0, 1024, config.proxy_keepalive);
    } else if (key == "proxy_keepalive_timeout") {
        config.proxy_keepalive_timeout =
            parse_int_range(key, value, 1, 3600, config.proxy_keepalive_timeout);
    } else if (key == "proxy_websocket_max_tunnels") {
        config.proxy_websocket_max_tunnels =
            parse_int_range(key, value, 0, 100000, config.proxy_websocket_max_tunnels);
    } else if (key == "proxy_websocket_idle_timeout") {
        config.proxy_websocket_idle_timeout =
            parse_int_range(key, value, 1, 86400, config.proxy_websocket_idle_timeout);
    } else if (key == "max_connections_per_ip") {
        config.max_connections_per_ip =
            parse_int_range(key, value, 1, 1000000, config.max_connections_per_ip);
    } else if (key == "header_read_timeout_ms") {
        config.header_read_timeout_ms =
            parse_int_range(key, value, 1, 3600000, config.header_read_timeout_ms);
    } else if (key == "request_body_timeout_ms") {
        config.request_body_timeout_ms =
            parse_int_range(key, value, 1, 3600000, config.request_body_timeout_ms);
    } else if (key == "keepalive_timeout") {
        config.keepalive_timeout =
            parse_int_range(key, value, 0, 3600, config.keepalive_timeout);
    } else if (key == "keepalive_requests") {
        config.keepalive_requests =
            parse_int_range(key, value, 1, 1000000, config.keepalive_requests);
    } else if (key == "max_request_size") {
        config.max_request_size = static_cast<size_t>(parse_ll_range(
            key, value, 1, 1LL << 32, static_cast<long long>(config.max_request_size)));
    } else if (key == "document_root") { config.document_root = value;
    } else if (key == "index_file") { config.index_file = value;
    } else if (key == "chroot_enabled") { config.chroot_enabled = (value == "true" || value == "1");
    } else if (key == "landlock") { config.landlock = (value == "true" || value == "1");
    } else if (key == "fastcgi_socket") { config.fastcgi_socket = value;
    } else if (key == "fastcgi_enabled") { config.fastcgi_enabled = (value == "true" || value == "1");
    } else if (key == "waf_enabled") { config.waf_enabled = (value == "true" || value == "1");
    } else if (key == "waf_body_inspection_limit") {
        config.waf_body_inspection_limit = static_cast<size_t>(parse_ll_range(
            key, value, 0, 1LL << 32,
            static_cast<long long>(config.waf_body_inspection_limit)));
    } else if (key == "compression_enabled") {
        set_config_bool(config, key, value, config.compression_enabled);
    } else if (key == "compression_min_size") {
        config.compression_min_size = static_cast<size_t>(parse_ll_range(
            key, value, 0, 1LL << 30, static_cast<long long>(config.compression_min_size)));
    } else if (key == "compression_algorithms") {
        config.compression_algorithms = split_list(value);
    } else if (key == "jwt_secret") { config.jwt_secret = value;
    } else if (key == "jwt_public_key") { config.jwt_public_key_path = value;
    } else if (key == "jwt_public_key_pem") {
        config.jwt_public_key_pem = value;
        size_t newline = 0;
        while ((newline = config.jwt_public_key_pem.find("\\n", newline)) != std::string::npos) {
            config.jwt_public_key_pem.replace(newline, 2, "\n");
            ++newline;
        }
    }
    else if (key == "jwt_issuer") { config.jwt_issuer = value;
    } else if (key == "jwt_audience") { config.jwt_audience = value;
    } else if (key == "jwt_algorithms") { config.jwt_algorithms = split_list(value);
    } else if (key == "jwt_clock_skew_seconds") {
        config.jwt_clock_skew_seconds = parse_int_range(key, value, 0, 3600,
                                                        config.jwt_clock_skew_seconds);
    } else if (key == "tracing_enabled") {
        set_config_bool(config, key, value, config.tracing_enabled);
    } else if (key == "antibot_enabled") {
        set_config_bool(config, key, value, config.antibot_enabled);
    } else if (key == "antibot_ja3_enabled") {
        set_config_bool(config, key, value, config.antibot_ja3_enabled);
    } else if (key == "antibot_rate_limit_enabled") {
        set_config_bool(config, key, value, config.antibot_rate_limit_enabled);
    } else if (key == "antibot_rate_limit_rps") {
        config.antibot_rate_limit_rps = parse_double_range(key, value, 0.0, 1e9,
                                                           config.antibot_rate_limit_rps);
    } else if (key == "antibot_rate_limit_burst") {
        config.antibot_rate_limit_burst = parse_double_range(key, value, 0.0, 1e9,
                                                             config.antibot_rate_limit_burst);
    } else if (key == "antibot_js_challenge_enabled") {
        set_config_bool(config, key, value, config.antibot_js_challenge_enabled);
    } else if (key == "antibot_pow_enabled") {
        set_config_bool(config, key, value, config.antibot_pow_enabled);
    } else if (key == "antibot_pow_difficulty") {
        config.antibot_pow_difficulty = parse_int_range(key, value, 1, 32,
                                                        config.antibot_pow_difficulty);
    } else if (key == "microcache_ttl_seconds") {
        config.microcache_ttl_seconds = parse_int_range(key, value, 0, 3600,
                                                        config.microcache_ttl_seconds);
    } else if (key == "microcache_max_entries") {
        config.microcache_max_entries = static_cast<size_t>(parse_ll_range(
            key, value, 0, 10000000, static_cast<long long>(config.microcache_max_entries)));
    } else if (key == "microcache_max_bytes") {
        config.microcache_max_bytes = static_cast<size_t>(parse_ll_range(
            key, value, 0, 1LL << 40, static_cast<long long>(config.microcache_max_bytes)));
    } else if (key == "antibot_geoip_enabled") { config.geoip_enabled = (value == "true" || value == "1");
    } else if (key == "antibot_geoip_database") { config.geoip_database_path = value;
    } else if (key == "antibot_blocked_countries") { config.geoip_blocked_countries = split_list(value);
    } else if (key == "wasm_enabled") { config.wasm_enabled = (value == "true" || value == "1");
    } else if (key == "wasm_plugin_dir") { config.wasm_plugin_dir = value;
    } else if (key == "wasm_max_memory_mb") {
        config.wasm_max_memory_bytes = static_cast<size_t>(
            parse_ll_range(key, value, 1, 4096,
                           static_cast<long long>(config.wasm_max_memory_bytes /
                                                  (1024 * 1024)))) * 1024 * 1024;
    } else if (key == "wasm_timeout_ms") {
        config.wasm_execution_timeout_ms =
            parse_int_range(key, value, 1, 600000, config.wasm_execution_timeout_ms);
    } else if (key == "log_level") { config.log_level = value;
    // Access log
    } else if (key == "access_log_enabled") { config.access_log_enabled = (value == "true" || value == "1");
    } else if (key == "access_log_path") { config.access_log_path = value;
    } else if (key == "access_log_format") {
        if (value == "combined" || value == "json") {
            config.access_log_format = value;
        } else {
            LOG_WARN("Unknown access_log_format '" + value + "', using combined");
            config.access_log_format = "combined";
        }
    }
    else if (key == "access_log_max_size_mb") {
        config.access_log_max_size_mb = parse_int_range(key, value, 0, 1024 * 1024,
                                                        config.access_log_max_size_mb);
    } else if (key == "access_log_keep") {
        config.access_log_keep = parse_int_range(key, value, 0, 1000, config.access_log_keep);
    // Graceful shutdown
    } else if (key == "shutdown_grace_period_ms") {
        config.shutdown_grace_period_ms = parse_int_range(key, value, 0, 600000,
                                                          config.shutdown_grace_period_ms);
    // Health endpoints
    } else if (key == "health_endpoints_enabled") {
        config.health_endpoints_enabled = (value == "true" || value == "1");
    } else if (key == "strict_sni_host") {
        config.strict_sni_host = (value == "true" || value == "1");
    } else if (key == "limit_req_max_keys") {
        config.limit_req_max_keys = static_cast<size_t>(parse_ll_range(
            key, value, 1, 10000000, static_cast<long long>(config.limit_req_max_keys)));
    } else if (key == "precompressed_static") {
        config.precompressed_static = (value == "true" || value == "1");
    // Rate limiting
    } else if (key == "rate_limit_rps") {
        config.rate_limit_rps =
            parse_double_range(key, value, 0.0, 1e9, config.rate_limit_rps);
    } else if (key == "rate_limit_burst") {
        config.rate_limit_burst =
            parse_double_range(key, value, 0.0, 1e9, config.rate_limit_burst);
    // Global limits
    } else if (key == "max_total_connections") {
        config.max_total_connections =
            parse_int_range(key, value, 1, 10000000, config.max_total_connections);
    } else if (key == "max_memory_bytes") {
        config.max_memory_bytes = static_cast<size_t>(parse_ll_range(
            key, value, 0, 1LL << 42, static_cast<long long>(config.max_memory_bytes)));
    } else if (key == "max_open_files") {
        config.max_open_files = parse_int_range(key, value, 0, 10000000, config.max_open_files);
    // Privilege dropping
    } else if (key == "drop_uid") {
        config.drop_uid = parse_int_range(key, value, -1, 0x7ffffffe, config.drop_uid);
    } else if (key == "drop_gid") {
        config.drop_gid = parse_int_range(key, value, -1, 0x7ffffffe, config.drop_gid);
    // Metrics access
    } else if (key == "metrics_localhost_only") { config.metrics_localhost_only = (value == "true" || value == "1");
    } else if (key == "admin_listen") { config.admin_listen = value;
    } else if (key == "admin_token") { config.admin_token = value;
    // Server header
    } else if (key == "server_header") { config.server_header = value;
    // Security headers
    } else if (key == "security_headers_enabled") { config.security_headers.enabled = (value == "true" || value == "1");
    } else if (key == "csp_enabled") { config.security_headers.csp_enabled = (value == "true" || value == "1");
    } else if (key == "csp_value") { config.security_headers.csp_value = value;
    } else if (key == "hsts_enabled") { config.security_headers.hsts_enabled = (value == "true" || value == "1");
    } else if (key == "hsts_value") { config.security_headers.hsts_value = value;
    } else if (key == "xcto_enabled") { config.security_headers.xcto_enabled = (value == "true" || value == "1");
    } else if (key == "xxss_enabled") { config.security_headers.xxss_enabled = (value == "true" || value == "1");
    } else if (key == "xfo_enabled") { config.security_headers.xfo_enabled = (value == "true" || value == "1");
    } else if (key == "xfo_value") { config.security_headers.xfo_value = value;
    } else if (key == "referrer_policy_enabled") { config.security_headers.referrer_policy_enabled = (value == "true" || value == "1");
    } else if (key == "referrer_policy_value") { config.security_headers.referrer_policy_value = value;
}
}

} // namespace config_detail

} // namespace js
