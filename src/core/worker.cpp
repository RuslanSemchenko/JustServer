// Request processing: routing, filters and response post-processing.
#include "worker_internal.hpp"
#include "core/logger.hpp"
#include "core/metrics.hpp"
#include "http/websocket.hpp"
#include "http/grpc_handler.hpp"
#include "http/response_cache.hpp"
#include "net/load_balancer.hpp"
#include "net/proxy_protocol.hpp"
#include "net/proxy.hpp"

#include <sys/socket.h>
#include <sys/sendfile.h>
#include <sys/time.h>
#include <fcntl.h>
#include <unistd.h>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <algorithm>
#include <array>
#include <chrono>
#include <climits>
#include <cstdint>
#include <optional>
#include <poll.h>
#include <thread>
#include <openssl/evp.h>
#include <openssl/rand.h>

namespace js {

using namespace worker_detail;

namespace worker_detail {

uint8_t compression_mask(const Config& config) {
    uint8_t mask = 0;
    for (const auto& algorithm : config.compression_algorithms) {
        if (algorithm == "zstd") mask |= Compressor::ALLOW_ZSTD;
        else if (algorithm == "br") mask |= Compressor::ALLOW_BROTLI;
        else if (algorithm == "gzip") mask |= Compressor::ALLOW_GZIP;
    }
    return mask;
}

bool set_blocking(int fd, bool blocking) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return false;
    flags = blocking ? (flags & ~O_NONBLOCK) : (flags | O_NONBLOCK);
    return fcntl(fd, F_SETFL, flags) >= 0;
}

bool header_has_token(std::string_view value, std::string_view token) {
    size_t pos = 0;
    while (pos <= value.size()) {
        const size_t comma = value.find(',', pos);
        auto part = value.substr(pos, comma == std::string_view::npos ? std::string_view::npos
                                                                       : comma - pos);
        while (!part.empty() && (part.front() == ' ' || part.front() == '\t')) part.remove_prefix(1);
        while (!part.empty() && (part.back() == ' ' || part.back() == '\t')) part.remove_suffix(1);
        if (part.size() == token.size() &&
            std::equal(part.begin(), part.end(), token.begin(), [](char a, char b) {
                return std::tolower(static_cast<unsigned char>(a)) ==
                       std::tolower(static_cast<unsigned char>(b));
            })) {
            return true;
        }
        if (comma == std::string_view::npos) break;
        pos = comma + 1;
    }
    return false;
}

} // namespace worker_detail

namespace {

HttpCache::Config make_microcache_config(const Config& config) {
    HttpCache::Config cache_config;
    cache_config.max_entries = config.microcache_max_entries;
    cache_config.max_memory_bytes = config.microcache_max_bytes;
    cache_config.default_ttl = std::chrono::seconds(config.microcache_ttl_seconds);
    cache_config.max_ttl = std::chrono::seconds(config.microcache_ttl_seconds);
    cache_config.stale_while_revalidate = std::chrono::seconds(0);
    cache_config.enabled = config.microcache_ttl_seconds > 0 &&
                           config.microcache_max_entries > 0 && config.microcache_max_bytes > 0;
    return cache_config;
}

bool microcache_response_allowed(const HttpResponse& response) {
    std::string_view cache_control;
    for (const auto& [name, value] : response.headers) {
        std::string lower(name);
        std::ranges::transform(lower, lower.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (lower == "set-cookie" || lower == "vary") return false;
        if (lower == "cache-control") cache_control = value;
    }
    if (cache_control.empty()) return true;
    const auto directives = HttpCache::parse_cache_control(cache_control);
    return !directives.no_cache && !directives.no_store && !directives.private_ &&
           directives.max_age != 0 && directives.s_maxage != 0;
}

} // namespace

Worker::Worker(const Config& config, TLSContext* tls, WAF* waf,
               DDoSGuard* ddos, FileHandler* file_handler, FastCGIClient* fcgi,
               GeoIPFilter* geoip_filter, PluginManager* plugin_manager,
               const RuntimeConfig* runtime, AccessLog* access_log,
               const std::atomic<bool>* draining, const Router* router,
               const SharedRouter* shared_router, AntiBotEngine* anti_bot,
               HttpCache* microcache)
    : config_(config), tls_(tls), waf_(waf), ddos_(ddos),
      file_handler_(file_handler), fcgi_(fcgi), geoip_filter_(geoip_filter),
      plugin_manager_(plugin_manager), runtime_(runtime), access_log_(access_log),
      draining_(draining), router_(router), shared_router_(shared_router), anti_bot_(anti_bot),
      owned_microcache_(make_microcache_config(config)),
      microcache_(microcache ? microcache : &owned_microcache_) {}

const Router& Worker::router() const {
    if (shared_router_) {
        // Outside a pinned request the latest snapshot is kept until the
        // next request on this thread.
        if (!t_router_pin) t_router_pin = shared_router_->load();
        if (t_router_pin) return *t_router_pin;
    }
    if (router_) return *router_;

    // The server creates one Worker per thread (and one per HTTP/3 request),
    // so the fallback router -- which owns the compiled location patterns --
    // is built once for the whole process from the startup configuration.
    // A reloaded virtual host set requires an explicitly injected router.
    static const Router fallback(config_);
    return fallback;
}

HttpResponse Worker::apply_error_page(HttpResponse resp, const LocationConfig* location,
                                      const FileRequestContext& ctx) const {
    if (resp.status_code < 400 || !file_handler_) return resp;

    const auto* page = Router::find_error_page(location, resp.status_code);
    if (!page) return resp;

    // The error page is a plain path inside the same document root; the
    // path_override of the original request must not leak into it.
    FileRequestContext page_ctx = ctx;
    page_ctx.path_override.clear();

    auto custom = file_handler_->serve_uri_path(page->path, page_ctx);
    if (!custom) return resp;

    custom->status_code = resp.status_code;
    custom->status_text = resp.status_text;
    for (const auto& [name, value] : resp.headers) {
        if (name == "Content-Type" || name == "Content-Length") continue;
        custom->headers.emplace(name, value);
    }
    return std::move(*custom);
}

void Worker::log_access(const HttpRequest* req, const std::string& client_ip,
                        int status_code, size_t bytes_sent, double duration_ms) const {
    // ON_LOG observes the finished request: it works on copies, so it cannot
    // change what is sent, and its return value is ignored.
    if (req && plugin_manager_ && plugin_manager_->has_plugins_for(PluginHook::ON_LOG)) {
        HttpRequest observed = *req;
        HttpResponse outcome;
        outcome.status_code = status_code;
        // Failures are logged by the plugin manager itself.
        (void)plugin_manager_->execute_hook(PluginHook::ON_LOG, observed, outcome, client_ip);
    }
    if (!access_log_ || !access_log_->is_open()) return;

    AccessLogRecord record;
    record.client_ip = client_ip;
    if (req) {
        record.method = req->method_str;
        record.uri = req->uri;
        record.protocol = req->version;
        record.referer = req->get_header("Referer");
        record.user_agent = req->get_header("User-Agent");
        record.request_id = req->get_header("X-Request-ID");
        if (record.request_id.empty()) {
            record.request_id = req->get_header("traceparent");
        }
    }
    record.status_code = status_code;
    record.bytes_sent = bytes_sent;
    record.duration_ms = duration_ms;

    access_log_->write(record);
}

void Worker::apply_security_headers(HttpResponse& resp) const {
    if (auto alt_svc = build_alt_svc_value(config_); !alt_svc.empty()) {
        resp.headers["Alt-Svc"] = std::move(alt_svc);
    }
    const auto& sh = config_.security_headers;
    if (!sh.enabled) return;

    if (sh.csp_enabled) {
        resp.headers["Content-Security-Policy"] = sh.csp_value;
    }
    if (sh.hsts_enabled && config_.tls_enabled) {
        resp.headers["Strict-Transport-Security"] = sh.hsts_value;
    }
    if (sh.xcto_enabled) {
        resp.headers["X-Content-Type-Options"] = "nosniff";
    }
    if (sh.xxss_enabled) {
        resp.headers["X-XSS-Protection"] = sh.xxss_value;
    }
    if (sh.xfo_enabled) {
        resp.headers["X-Frame-Options"] = sh.xfo_value;
    }
    if (sh.referrer_policy_enabled) {
        resp.headers["Referrer-Policy"] = sh.referrer_policy_value;
    }

    // Server header: configurable or omitted entirely to prevent fingerprinting
    if (!config_.server_header.empty()) {
        resp.headers["Server"] = config_.server_header;
    } else {
        // Remove any Server header that may have been set by sub-handlers
        resp.headers.erase("Server");
    }
}

void Worker::apply_compression(const HttpRequest& req, HttpResponse& response) const {
    if (!config_.compression_enabled || req.method == HttpMethod::HEAD ||
        response.status_code == 204 || response.status_code == 206 ||
        response.status_code == 304 || response.body.size() < config_.compression_min_size) {
        return;
    }

    auto find_header = [&](std::string_view wanted) -> std::string* {
        for (auto& [name, value] : response.headers) {
            if (name.size() != wanted.size()) continue;
            bool equal = true;
            for (size_t i = 0; i < name.size(); ++i) {
                if (std::tolower(static_cast<unsigned char>(name[i])) !=
                    std::tolower(static_cast<unsigned char>(wanted[i]))) {
                    equal = false;
                    break;
                }
            }
            if (equal) return &value;
        }
        return nullptr;
    };

    if (find_header("content-encoding")) return;
    auto* content_type = find_header("content-type");
    if (!content_type || !Compressor::should_compress(*content_type)) return;

    auto* vary = find_header("vary");
    if (!vary) {
        response.headers["Vary"] = "Accept-Encoding";
    } else if (!header_has_token(*vary, "Accept-Encoding") && *vary != "*") {
        *vary += ", Accept-Encoding";
    }

    const CompressionAlgo algorithm = Compressor::negotiate(
        req.get_header("Accept-Encoding"), compression_mask(config_));
    if (algorithm == CompressionAlgo::NONE) return;

    auto compressed = Compressor::compress(response.body, algorithm);
    if (compressed.empty() || compressed.size() >= response.body.size()) return;
    response.body = std::move(compressed);
    response.headers["Content-Encoding"] = std::string(Compressor::encoding_name(algorithm));
    response.headers.erase("Content-Length");
    if (auto* etag = find_header("etag"); etag && !etag->starts_with("W/")) {
        etag->insert(0, "W/");
    }
}

HttpResponse Worker::microcache_fetch(const HttpRequest& req, const LocationConfig* location,
                                     const std::function<HttpResponse()>& fetch) {
    if (!location || !location->microcache || config_.microcache_ttl_seconds <= 0) {
        return fetch();
    }
    auto key = ResponseCache::make_key(req);
    if (!key) return fetch();
    if (auto cached = microcache_->get(*key)) return std::move(*cached);

    auto response = fetch();
    if (HttpCache::is_cacheable(req, response) && microcache_response_allowed(response)) {
        microcache_->put(*key, response, std::chrono::seconds(config_.microcache_ttl_seconds));
    }
    return response;
}

HttpResponse Worker::handle_http3_request(const HttpRequest& req,
                                          const std::string& client_ip) {
    GrpcHandler grpc;
    return process_request(req, client_ip, grpc);
}

HttpResponse Worker::process_request(const HttpRequest& input_req,
                                     const std::string& client_ip,
                                     GrpcHandler& grpc, SSL* client_ssl) {
    const RouterPinScope router_pin(shared_router_);
    const auto start_time = std::chrono::steady_clock::now();
    HttpRequest req = input_req;

    std::optional<TraceContext> trace_context;

    // Every return path below goes through finish() so that HTTP/2 and HTTP/3
    // requests end up in the access log as well.
    auto finish = [&](HttpResponse response) {
        if (trace_context) js::Tracer::inject(*trace_context, response);
        apply_compression(req, response);
        apply_security_headers(response);
        const auto elapsed = std::chrono::duration<double, std::milli>(
            std::chrono::steady_clock::now() - start_time).count();
        log_access(&req, client_ip, response.status_code, response.body.size(), elapsed);
        return response;
    };

    // Single strict path canonicalization; req.path is never decoded again.
    if (auto canonical = Router::normalize_path(req.path)) {
        req.path = std::move(*canonical);
    } else {
        auto resp = HttpResponse::make_error(400, "Invalid request path");
        apply_security_headers(resp);
        return finish(std::move(resp));
    }

    if (config_.geoip_enabled && geoip_filter_ &&
        geoip_filter_->is_blocked(client_ip)) {
        Metrics::instance().record_blocked_ip();
        return finish(HttpResponse::make_error(403, "Access denied"));
    }

    const bool bypass_antibot = req.path == "/healthz" || req.path == "/readyz" ||
                                req.path == "/metrics";
    if (!bypass_antibot && anti_bot_) {
        auto verdict = anti_bot_->inspect(req, client_ip, client_ssl);
        if (!verdict.allowed) return finish(std::move(verdict.response));
    }

    if (waf_enabled() && waf_) {
        auto verdict = waf_->inspect(req, config_.waf_body_inspection_limit);
        if (verdict.blocked) {
            Metrics::instance().record_waf_block();
            return finish(HttpResponse::make_error(verdict.status_code, verdict.reason));
        }
    }

    if (ddos_ && !ddos_->allow_request(client_ip)) {
        return finish(HttpResponse::make_error(429, "Too Many Requests"));
    }

    if (config_.tracing_enabled) {
        const auto parent = js::Tracer::extract_or_create(req);
        trace_context = parent.create_child();
        js::Tracer::inject(*trace_context, req);
    }

    HttpResponse resp;
    if (plugin_manager_) {
        auto plugin_result = plugin_manager_->execute_request_hooks(req, resp, client_ip);
        if (!plugin_result.continue_processing) {
            if (!plugin_result.error.empty()) {
                resp = HttpResponse::make_error(500, "Plugin execution failed");
            }
            auto response_hook = plugin_manager_->execute_hook(
                PluginHook::ON_RESPONSE, req, resp, client_ip);
            if (!response_hook.error.empty()) {
                LOG_ERROR("WASM response hook failed: " + response_hook.error);
            }
            apply_security_headers(resp);
            return finish(std::move(resp));
        }
    }

    if (GrpcHandler::is_grpc_request(req)) {
        resp = grpc.handle(req);
    } else {
        resp = route_request(req, client_ip);
    }

    if (plugin_manager_) {
        auto plugin_result = plugin_manager_->execute_hook(
            PluginHook::ON_RESPONSE, req, resp, client_ip);
        if (!plugin_result.error.empty()) {
            LOG_ERROR("WASM response hook failed: " + plugin_result.error);
        }
    }
    return finish(std::move(resp));
}

HttpResponse Worker::route_request(const HttpRequest& req, const std::string& client_ip,
                                   SendLimits* limits) {
    // Built-in liveness/readiness probes. Checked before every other route so
    // that they keep answering regardless of the document root or FastCGI.
    if (config_.health_endpoints_enabled) {
        if (req.path == "/healthz") {
            HttpResponse resp;
            resp.headers["Content-Type"] = "text/plain; charset=utf-8";
            resp.headers["Cache-Control"] = "no-store";
            resp.body = "ok\n";
            return resp;
        }
        if (req.path == "/readyz") {
            const bool ready = is_ready();
            HttpResponse resp;
            resp.status_code = ready ? 200 : 503;
            resp.status_text = ready ? "OK" : "Service Unavailable";
            resp.headers["Content-Type"] = "text/plain; charset=utf-8";
            resp.headers["Cache-Control"] = "no-store";
            resp.body = ready ? "ready\n" : "draining\n";
            return resp;
        }
    }

    // Prometheus metrics endpoint -- restricted to localhost if configured
    if (req.path == "/metrics") {
        if (config_.metrics_localhost_only &&
            client_ip != "127.0.0.1" && client_ip != "::1" && !client_ip.empty()) {
            return HttpResponse::make_error(403, "Metrics access denied");
        }
        return Metrics::instance().serve_metrics();
    }

    // Virtual host and location routing. When no host block is configured the
    // context stays empty and every handler keeps its previous behaviour.
    FileRequestContext file_ctx;
    const LocationConfig* location = nullptr;
    if (router().enabled()) {
        auto routed = router().route(req, client_ip);
        location = routed.location;
        file_ctx.document_root = routed.document_root;
        file_ctx.index_file = routed.index_file;
        file_ctx.path_override = routed.path_override;
        if (limits) {
            limits->rate = routed.limit_rate;
            limits->after = routed.limit_rate_after;
        }
        if (routed.handled) {
            auto resp = apply_error_page(std::move(routed.response), location, file_ctx);
            if (routed.cors && !Router::is_cors_preflight(req)) {
                Router::apply_cors_headers(*routed.cors, req, resp);
            }
            return resp;
        }
        // Internal rewrites change the path (and possibly the query); the
        // effective request decides between proxy, FastCGI and static files.
        HttpRequest effective;
        const bool rewritten = !routed.path_override.empty() || routed.query_override;
        if (rewritten) {
            effective = req;
            if (!routed.path_override.empty()) effective.path = routed.path_override;
            if (routed.query_override) effective.query_string = *routed.query_override;
            effective.uri = effective.path;
            if (!effective.query_string.empty()) effective.uri += "?" + effective.query_string;
        }
        const HttpRequest& target_req = rewritten ? effective : req;

        HttpResponse resp;
        if (location && (!location->proxy_pass_host.empty() || !location->proxy_upstream.empty())) {
            resp = microcache_fetch(target_req, location, [&] {
                ProxyPassTarget target;
                target.host = location->proxy_pass_host;
                target.port = location->proxy_pass_port;
                target.prefix = location->proxy_pass_prefix;
                target.connect_timeout = std::chrono::milliseconds(location->proxy_connect_timeout_ms);
                target.read_timeout = std::chrono::milliseconds(location->proxy_read_timeout_ms);
                ReverseProxy::apply_location_tls(target, *location);
                target.keepalive = static_cast<size_t>(config_.proxy_keepalive);
                target.keepalive_timeout = std::chrono::seconds(config_.proxy_keepalive_timeout);
                if (location->proxy_upstream.empty()) {
                    return ReverseProxy::proxy_pass(target_req, target, client_ip,
                                                    config_.tls_enabled);
                }

                HttpResponse result;
                std::chrono::steady_clock::time_point started;
                Backend* backend = router().connect_upstream(
                    location->proxy_upstream, client_ip, [&](const Backend& member) {
                        target.host = member.host;
                        target.port = member.port;
                        bool unreachable = false;
                        started = std::chrono::steady_clock::now();
                        result = ReverseProxy::proxy_pass(target_req, target, client_ip,
                                                          config_.tls_enabled, &unreachable);
                        return !unreachable;
                    });
                if (!backend) return HttpResponse::make_error(502, "No upstream available");
                router().report_upstream_result(
                    location->proxy_upstream, backend,
                    std::chrono::duration_cast<std::chrono::nanoseconds>(
                        std::chrono::steady_clock::now() - started),
                    result.status_code != 502 && result.status_code != 504);
                return result;
            });
        } else {
            resp = serve_routed(target_req, location, file_ctx);
        }
        if (routed.cors) Router::apply_cors_headers(*routed.cors, req, resp);
        return resp;
    }

    return serve_routed(req, location, file_ctx);
}

HttpResponse Worker::serve_routed(const HttpRequest& req, const LocationConfig* location,
                                  const FileRequestContext& file_ctx) {

    // PHP files go through FastCGI
    if (is_php_request(req.path) && config_.fastcgi_enabled && fcgi_) {
        const auto& script_root =
            file_ctx.document_root.empty() ? config_.document_root : file_ctx.document_root;
        auto script_path = FileHandler::resolve_script(script_root, req.path);
        if (!script_path.ok) {
            return apply_error_page(
                HttpResponse::make_error(script_path.status,
                                         script_path.status == 400 ? "Invalid script path"
                                                                   : "File not found"),
                location, file_ctx);
        }

        auto send = [&] {
            return fcgi_->send_request(req, script_path.path, script_root.string());
        };
        return microcache_fetch(req, location, [&] {
            auto result = location && location->proxy_cache
                ? ResponseCache::shared(config_.proxy_cache_max_bytes,
                                        config_.proxy_cache_max_entries).fetch(req, send)
                : send();
            if (result) return apply_error_page(std::move(*result), location, file_ctx);
            return HttpResponse::make_error(502, "FastCGI backend unavailable");
        });
    }

    // Static files
    return apply_error_page(file_handler_->serve(req, file_ctx), location, file_ctx);
}

bool Worker::is_php_request(std::string_view path) {
    if (path.size() >= 4) {
        auto ext = path.substr(path.size() - 4);
        return ext == ".php";
    }
    return false;
}

} // namespace js
