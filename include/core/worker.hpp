#pragma once

#include "core/access_log.hpp"
#include "core/config.hpp"
#include "net/tls_context.hpp"
#include "http/http_parser.hpp"
#include "http/http2.hpp"
#include "http/websocket.hpp"
#include "http/grpc_handler.hpp"
#include "security/waf.hpp"
#include "security/ddos_guard.hpp"
#include "http/file_handler.hpp"
#include "net/fastcgi_client.hpp"
#include "core/metrics.hpp"
#include "core/router.hpp"
#include "security/anti_bot.hpp"
#include "plugins/wasm_plugin.hpp"

#include <atomic>
#include <functional>
#include <string>
#include <openssl/ssl.h>

namespace js {

class Worker {
public:
    // runtime may be null; in that case the (immutable) values from config are
    // used. When it is set, the reloadable limits are read from it so that a
    // SIGHUP reload never races with request handling.
    // access_log may be null (logging disabled). draining points at the
    // server-owned graceful-shutdown flag and drives /readyz.
    // router may be null; a process-wide router built from `config` is used in
    // that case so that virtual hosts work without extra server wiring.
    Worker(const Config& config, TLSContext* tls, WAF* waf,
           DDoSGuard* ddos, FileHandler* file_handler, FastCGIClient* fcgi,
           GeoIPFilter* geoip_filter = nullptr, PluginManager* plugin_manager = nullptr,
           const RuntimeConfig* runtime = nullptr, AccessLog* access_log = nullptr,
           const std::atomic<bool>* draining = nullptr, const Router* router = nullptr);

    // Handle an accepted connection
    void handle_connection(int client_fd, const std::string& client_ip);
    HttpResponse handle_http3_request(const HttpRequest& req, const std::string& client_ip);

private:
    // Read full request with timeout
    bool read_request(SSL* ssl, int fd, HttpParser& parser);
    bool read_request_plain(int fd, HttpParser& parser);

    // Send response
    void send_response(SSL* ssl, int fd, const HttpResponse& resp);
    void send_response_plain(int fd, const HttpResponse& resp);

    // Zero-copy static file response. Reports the number of body bytes handed
    // to sendfile(2) through `bytes_sent` so the access log can record them.
    bool try_sendfile(int client_fd, const HttpRequest& req, size_t* bytes_sent = nullptr);

    // Route request to appropriate handler
    HttpResponse route_request(const HttpRequest& req, const std::string& client_ip = "");
    HttpResponse process_request(const HttpRequest& req, const std::string& client_ip,
                                 GrpcHandler& grpc);

    // Apply security headers to response
    void apply_security_headers(HttpResponse& resp) const;

    // Handle HTTP/2 connection
    void handle_h2_connection(SSL* ssl, int client_fd, const std::string& client_ip);

    // Handle WebSocket upgrade
    void handle_websocket(SSL* ssl, int client_fd, const std::string& client_ip,
                          const HttpRequest& req);

    // Check if request is for a PHP file
    bool is_php_request(std::string_view path) const;

    // Virtual host / location routing shared by every worker thread.
    const Router& router() const;

    // Replace an error response body with the location's custom error page
    // when one is configured and readable. The status code is preserved.
    HttpResponse apply_error_page(HttpResponse resp, const LocationConfig* location,
                                  const FileRequestContext& ctx) const;

    // Emit one access log entry. req may be null when the request could not
    // be parsed at all.
    void log_access(const HttpRequest* req, const std::string& client_ip,
                    int status_code, size_t bytes_sent, double duration_ms) const;

    // False while the server is draining for a graceful shutdown.
    bool is_ready() const {
        return !(draining_ && draining_->load(std::memory_order_relaxed));
    }

    // Reloadable limits (read through the atomic RuntimeConfig when available)
    bool waf_enabled() const {
        return runtime_ ? runtime_->waf_enabled() : config_.waf_enabled;
    }
    int header_read_timeout_ms() const {
        return runtime_ ? runtime_->header_read_timeout_ms() : config_.header_read_timeout_ms;
    }
    int max_request_size() const {
        return runtime_ ? runtime_->max_request_size() : config_.max_request_size;
    }

    const Config& config_;
    TLSContext* tls_;
    WAF* waf_;
    DDoSGuard* ddos_;
    FileHandler* file_handler_;
    FastCGIClient* fcgi_;
    GeoIPFilter* geoip_filter_;
    PluginManager* plugin_manager_;
    const RuntimeConfig* runtime_;
    AccessLog* access_log_;
    const std::atomic<bool>* draining_;
    const Router* router_;
};

} // namespace js
