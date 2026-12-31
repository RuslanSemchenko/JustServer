#include "core/server.hpp"
#include "core/logger.hpp"
#include "core/metrics.hpp"

#include <algorithm>
#include <sys/socket.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/resource.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <csignal>
#include <cstring>
#include <poll.h>
#include <chrono>
#include <array>
#include <filesystem>
#include <sstream>
#include <grp.h>
#include <pwd.h>

#ifdef __linux__
#include <sys/prctl.h>
#include <linux/seccomp.h>
#include <linux/filter.h>
#include <linux/audit.h>
// syscall numbers
#include <sys/syscall.h>
#endif

namespace js {

// TLS options derived from the configuration (OCSP, resumption, SNI certs).
static TlsOptions make_tls_options(const Config& config) {
    TlsOptions options;
    options.ocsp_staple_file = config.ocsp_staple_file;
    options.session_tickets = config.tls_session_tickets;
    options.session_timeout = config.tls_session_timeout;
    options.mtls_enabled = config.mtls_enabled;
    options.mtls_ca_cert = config.mtls_ca_cert;
    options.mtls_verify_depth = config.mtls_verify_depth;
    for (const auto& host : config.virtual_hosts) {
        if (host.ssl_certificate.empty() || host.ssl_certificate_key.empty()) continue;
        SniCertificate sni;
        sni.server_names = host.server_names;
        if (sni.server_names.empty() && !host.name.empty()) sni.server_names.push_back(host.name);
        sni.cert_path = host.ssl_certificate;
        sni.key_path = host.ssl_certificate_key;
        options.sni_certificates.push_back(std::move(sni));
    }
    return options;
}

// The same SNI certificates for QUIC (GnuTLS).
static std::vector<QuicSniCertificate> make_quic_sni_certificates(const TlsOptions& options) {
    std::vector<QuicSniCertificate> certificates;
    certificates.reserve(options.sni_certificates.size());
    for (const auto& sni : options.sni_certificates) {
        certificates.push_back({sni.server_names, sni.cert_path, sni.key_path});
    }
    return certificates;
}

static bool set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return false;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK) >= 0;
}

static AntiBotEngine::Config make_antibot_config(const Config& config) {
    AntiBotEngine::Config antibot;
    antibot.enabled = config.antibot_enabled;
    antibot.ja3_enabled = config.antibot_ja3_enabled;
    antibot.rate_limit_enabled = config.antibot_rate_limit_enabled;
    antibot.rate_limit.rate = config.antibot_rate_limit_rps;
    antibot.rate_limit.burst = config.antibot_rate_limit_burst;
    antibot.js_challenge_enabled = config.antibot_js_challenge_enabled;
    antibot.pow_enabled = config.antibot_pow_enabled;
    antibot.pow.difficulty = config.antibot_pow_difficulty;
    antibot.tarpit_enabled = false;
    antibot.geoip_enabled = false;
    return antibot;
}

static HttpCache::Config make_microcache_config(const Config& config) {
    HttpCache::Config cache;
    cache.max_entries = config.microcache_max_entries;
    cache.max_memory_bytes = config.microcache_max_bytes;
    cache.default_ttl = std::chrono::seconds(config.microcache_ttl_seconds);
    cache.max_ttl = std::chrono::seconds(config.microcache_ttl_seconds);
    cache.stale_while_revalidate = std::chrono::seconds(0);
    cache.enabled = config.microcache_ttl_seconds > 0 &&
                    config.microcache_max_entries > 0 && config.microcache_max_bytes > 0;
    return cache;
}

Server::Server(Config config, std::string config_path)
    : config_(std::move(config))
    , runtime_(config_)
    , config_path_(std::move(config_path))
    , ddos_(DDoSGuard::Config{
        config_.max_connections_per_ip,
        config_.max_total_connections,
        config_.rate_limit_rps,
        config_.rate_limit_burst,
      })
    , geoip_filter_(GeoIPFilter::Config{
        config_.geoip_database_path,
        config_.geoip_blocked_countries,
        false,
        false,
        false,
      })
    , anti_bot_(make_antibot_config(config_))
    , microcache_(make_microcache_config(config_))
    , plugin_manager_(PluginManager::Config{
        config_.wasm_plugin_dir,
        config_.wasm_max_memory_bytes,
        std::chrono::milliseconds{config_.wasm_execution_timeout_ms},
        config_.wasm_enabled,
      })
    , file_handler_(config_) {

    // One router per server: the process-wide fallback in Worker would keep
    // the host set of whichever server instance started first.
    router_.store(std::make_shared<const Router>(config_));

    if (config_.fastcgi_enabled) {
        fcgi_ = std::make_unique<FastCGIClient>(config_.fastcgi_socket);
    }
}

Server::~Server() {
    running_ = false;
    stop();
    admin_api_.reset();
    for (int fd : extra_listen_fds_) close(fd);
    if (acme_challenge_thread_.joinable()) acme_challenge_thread_.join();
    if (acme_renewal_thread_.joinable()) acme_renewal_thread_.join();
    if (listen_fd_ >= 0) close(listen_fd_);
    if (epoll_fd_ >= 0) close(epoll_fd_);
    if (wake_fd_ >= 0) close(wake_fd_);
    if (acme_listener_fd_ >= 0) close(acme_listener_fd_);
}

bool Server::start() {
    // Setup logging
    Logger::instance().set_level(config_.log_level);

    LOG_INFO("JustServer v" JS_VERSION_STRING " starting...");
    LOG_INFO("Document root: " + config_.document_root.string());
    LOG_INFO("Bind: " + config_.bind_address + ":" + std::to_string(config_.port));
    LOG_INFO("Workers: " + std::to_string(config_.worker_threads));
    LOG_INFO("TLS: " + std::string(config_.tls_enabled ? "enabled (TLS 1.3)" : "disabled"));
    LOG_INFO("WAF: " + std::string(config_.waf_enabled ? "enabled (RE2 engine, anomaly scoring)" : "disabled"));
    LOG_INFO("FastCGI: " + std::string(config_.fastcgi_enabled ? config_.fastcgi_socket : "disabled"));
    LOG_INFO("Sendfile: enabled (zero-copy for static files)");
    LOG_INFO("HTTP/2: enabled (HPACK with Huffman, ALPN negotiation)");
    LOG_INFO("HTTP/3: " + std::string(config_.http3_enabled ? "enabled" : "disabled"));
    LOG_INFO("Security headers: " + std::string(config_.security_headers.enabled ? "enabled (CSP, HSTS, X-Content-Type-Options)" : "disabled"));
    LOG_INFO("Metrics: enabled at /metrics (Prometheus format)");
    LOG_INFO("Hot reload: SIGHUP supported");
    if (config_.wasm_enabled) {
        LOG_WARN("WASM plugins are experimental; enable only with trusted plugins and review "
                 "the current sandbox limitations");
    }
    if (config_.tls_enabled && !config_.acme_enabled) {
        std::error_code cert_error;
        std::error_code key_error;
        if (!std::filesystem::is_regular_file(config_.tls_cert_path, cert_error) ||
            !std::filesystem::is_regular_file(config_.tls_key_path, key_error)) {
            LOG_WARN("TLS certificate/key are missing; use config/quickstart.conf and "
                     "scripts/quickstart.sh, or pass --no-tls for local testing");
        }
    }
    {
        std::error_code root_error;
        if (!std::filesystem::is_directory(config_.document_root, root_error)) {
            LOG_WARN("Document root is unavailable: " + config_.document_root.string() +
                     "; use config/quickstart.conf or set document_root to an existing directory");
        }
    }
    // Read NOTIFY_SOCKET/WATCHDOG_USEC now: the socket must exist before the
    // sandbox is installed.
    if (notifier_.init_from_env()) {
        LOG_INFO("systemd notification socket detected");
    }
    if (!plugin_manager_.load_plugins()) {
        LOG_ERROR("Failed to load WASM plugins");
        return false;
    }

    if (config_.geoip_enabled && !geoip_filter_.load_database()) {
        LOG_ERROR("GeoIP is enabled but its database could not be loaded");
        return false;
    }

    if (config_.acme_enabled) {
        if (!config_.tls_enabled || config_.acme_domains.empty() || config_.chroot_enabled ||
            config_.port == config_.acme_http_port) {
            LOG_ERROR("ACME requires TLS, an application port other than acme_http_port, at "
                      "least one domain, and chroot to be disabled");
            return false;
        }
        AcmeClient::Config acme_config;
        acme_config.directory_url = config_.acme_directory_url;
        acme_config.email = config_.acme_email;
        acme_config.domains = config_.acme_domains;
        acme_config.storage_path = config_.acme_storage_path;
        acme_config.use_staging = config_.acme_use_staging;
        acme_config.account_key_secret = config_.acme_account_key_secret;
        acme_config.http.ca_bundle_path = config_.acme_ca_file;
        acme_client_ = std::make_unique<AcmeClient>(std::move(acme_config));
        if (!acme_client_->initialize()) {
            LOG_ERROR("Failed to initialize ACME client");
            return false;
        }
        if (!setup_acme_challenge_listener()) {
            LOG_ERROR("Failed to bind the HTTP-01 challenge listener");
            return false;
        }
        acme_listener_running_ = true;
        acme_challenge_thread_ = std::thread(&Server::acme_challenge_loop, this);
        if (!acme_client_->obtain_certificates()) {
            LOG_ERROR("Failed to obtain configured ACME certificates");
            acme_listener_running_ = false;
            shutdown(acme_listener_fd_, SHUT_RDWR);
            if (acme_challenge_thread_.joinable()) acme_challenge_thread_.join();
            return false;
        }
        auto cert = acme_client_->get_certificate(config_.acme_domains.front());
        if (!cert || !cert->valid) {
            LOG_ERROR("ACME did not provide a valid certificate for the primary domain");
            return false;
        }
        auto domain_dir = std::filesystem::path(config_.acme_storage_path) /
                          config_.acme_domains.front();
        config_.tls_cert_path = (domain_dir / "cert.pem").string();
        config_.tls_key_path = (domain_dir / "key.pem").string();
        acme_client_->set_cert_updated_callback([this, primary = config_.acme_domains.front()](
                const std::string& domain, const AcmeClient::CertInfo&) {
            if (domain != primary || !tls_ready_) return;
            if (!tls_.init(config_.tls_cert_path, config_.tls_key_path)) {
                LOG_ERROR("Failed to reload TLS certificate after ACME renewal");
            }
            if (http3_dispatcher_ && !http3_dispatcher_->reload_tls_credentials()) {
                LOG_ERROR("Failed to reload HTTP/3 TLS credentials after ACME renewal");
            }
        });
    }

    // Initialize TLS if enabled
    if (config_.tls_enabled) {
        if (!tls_.init(config_.tls_cert_path, config_.tls_key_path,
                       make_tls_options(config_))) {
            if (config_.acme_enabled) {
                LOG_ERROR("Failed to initialize TLS with the ACME certificate");
                return false;
            }
            LOG_ERROR("Failed to initialize TLS. Continuing without TLS.");
            config_.tls_enabled = false;
        } else {
            tls_ready_ = true;
        }
    }

    if (config_.http3_enabled) {
        if (!config_.tls_enabled) {
            LOG_ERROR("HTTP/3 requires TLS to be enabled");
            return false;
        }

        QuicDispatcher::Config http3_config;
        http3_config.require_retry = config_.http3_require_retry;
        http3_config.bind_address = config_.bind_address;
        http3_config.port = config_.http3_port == 0 ? config_.port : config_.http3_port;
        http3_config.tls_cert_path = config_.tls_cert_path;
        http3_config.tls_key_path = config_.tls_key_path;
        http3_config.ocsp_staple_file = config_.ocsp_staple_file;
        http3_config.sni_certificates = make_quic_sni_certificates(make_tls_options(config_));
        http3_config.max_connections = static_cast<size_t>(config_.max_total_connections);
        {
            const auto& inherited = inherited_sockets();
            const int quic = select_quic_socket(inherited, http3_config.port);
            if (quic >= 0) {
                inherited_quic_fd_ = inherited[static_cast<size_t>(quic)].fd;
                http3_config.inherited_fd = inherited_quic_fd_;
            }
        }
        http3_config.transport_params.max_request_size_bytes =
            static_cast<size_t>(config_.max_request_size);
        http3_dispatcher_ = std::make_unique<QuicDispatcher>(
            std::move(http3_config),
            [this](const HttpRequest& req, const std::string& client_ip) {
                Worker worker(config_, &tls_, &waf_, &ddos_, &file_handler_, fcgi_.get(),
                              &geoip_filter_, &plugin_manager_, &runtime_, &access_log_,
                              &draining_, nullptr, &router_, &anti_bot_, &microcache_);
                return worker.handle_http3_request(req, client_ip);
            });
        if (!http3_dispatcher_->init()) {
            LOG_ERROR("Failed to initialize HTTP/3 dispatcher");
            return false;
        }
    }

    // Setup listener first: socket(), bind() to a privileged port and
    // epoll_create1() all need the privileges and the syscalls that the next
    // step takes away. The HTTP/3 UDP socket is created by the dispatcher
    // above, which is also before the drop.
    if (!setup_listener()) {
        LOG_ERROR("Failed to setup listener");
        return false;
    }
    Metrics::instance().configure_labels(config_);
    if (!start_admin_api()) {
        LOG_ERROR("Failed to start admin API");
        return false;
    }

    // Apply security restrictions once every privileged resource is in place
    if (!apply_security()) {
        LOG_ERROR("Failed to apply security restrictions");
        return false;
    }

    // Access log: opened after the privilege drop so that the file is created
    // with the final uid, but before the first connection is accepted.
    if (config_.access_log_enabled && !access_log_.open(config_)) {
        LOG_ERROR("Failed to open access log");
        return false;
    }

    // Start worker threads
    running_ = true;
    for (int i = 0; i < config_.worker_threads; ++i) {
        workers_.emplace_back(&Server::worker_thread_func, this);
    }
    if (acme_client_) {
        acme_renewal_thread_ = std::thread(&Server::acme_renewal_loop, this);
    }

    LOG_INFO("Server ready. Listening on port " + std::to_string(config_.port));
    notifier_.notify("READY=1");

    // Run event loop on main thread
    event_loop();

    // Wait for workers to finish
    for (auto& w : workers_) {
        if (w.joinable()) w.join();
    }
    // Anything still queued after the grace period never got a worker
    drop_pending_connections();
    Worker::shutdown_ws_tunnels();
    acme_renewal_cv_.notify_all();
    if (acme_renewal_thread_.joinable()) acme_renewal_thread_.join();
    acme_listener_running_ = false;
    if (acme_listener_fd_ >= 0) shutdown(acme_listener_fd_, SHUT_RDWR);
    if (acme_challenge_thread_.joinable()) acme_challenge_thread_.join();
    access_log_.close();

    LOG_INFO("Server stopped.");
    return true;
}

void Server::stop() {
    // The first signal starts the graceful drain, which the reactor thread
    // carries out; a second one means the operator is in a hurry, so the
    // remaining connections are dropped immediately.
    if (draining_.exchange(true)) {
        running_ = false;
    }
    acme_listener_running_ = false;
    if (acme_listener_fd_ >= 0) shutdown(acme_listener_fd_, SHUT_RDWR);
    acme_renewal_cv_.notify_all();
    queue_cv_.notify_all();
}

void Server::close_listener() {
    for (int fd : extra_listen_fds_) {
        if (epoll_fd_ >= 0) epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, fd, nullptr);
        close(fd);  // Always inherited: never shutdown()
    }
    extra_listen_fds_.clear();
    if (listen_fd_ < 0) return;
    if (epoll_fd_ >= 0) {
        epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, listen_fd_, nullptr);
    }
    // An inherited socket is shared with systemd (and the next instance):
    // shutdown() would break it for everyone, closing our copy is enough.
    if (!listen_fd_inherited_) shutdown(listen_fd_, SHUT_RDWR);
    close(listen_fd_);
    listen_fd_ = -1;
}

void Server::drop_pending_connections() {
    // Runs after the workers were joined: nothing else touches the slots.
    std::unordered_map<uint64_t, std::unique_ptr<ConnSlot>> leftover;
    {
        std::lock_guard lock(queue_mutex_);
        leftover.swap(conns_);
        pending_ = {};
    }
    if (leftover.empty()) return;
    Worker worker(config_, &tls_, &waf_, &ddos_, &file_handler_, fcgi_.get(),
                  &geoip_filter_, &plugin_manager_, &runtime_, &access_log_,
                  &draining_, nullptr, &router_, &anti_bot_, &microcache_);
    for (auto& [id, slot] : leftover) {
        if (slot->in_epoll && epoll_fd_ >= 0 && slot->conn.fd >= 0) {
            epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, slot->conn.fd, nullptr);
        }
        worker.close_connection(slot->conn);
    }
}

void Server::enqueue_locked(ConnSlot* slot, bool expired) {
    if (slot->in_epoll) {
        epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, slot->conn.fd, nullptr);
        slot->in_epoll = false;
    }
    slot->queued = true;
    slot->expired = expired;
    pending_.push(slot);
    queue_cv_.notify_one();
}

void Server::park_connection(ConnSlot* slot, const ConnStep& step) {
    std::lock_guard lock(queue_mutex_);
    slot->queued = false;
    slot->wait = step.wait;
    slot->deadline = step.deadline;
    if (step.wait == ConnWait::TIMER) {
        // The reactor may be sleeping past this (short) limit_rate timer:
        // wake it so the timeout is recomputed.
        const uint64_t one = 1;
        if (wake_fd_ >= 0) {
            [[maybe_unused]] const auto n = write(wake_fd_, &one, sizeof(one));
        }
    } else if (step.wait == ConnWait::READ || step.wait == ConnWait::WRITE) {
        struct epoll_event ev{};
        ev.events = step.wait == ConnWait::READ ? EPOLLIN : EPOLLOUT;
        ev.data.u64 = slot->id;
        if (epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, slot->conn.fd, &ev) == 0) {
            slot->in_epoll = true;
        } else {
            // Cannot watch the socket: let the worker fail it right away.
            enqueue_locked(slot, true);
        }
    }
}

int Server::expire_connections(bool draining, int cap_ms) {
    const auto now = std::chrono::steady_clock::now();
    int next_ms = cap_ms;
    std::lock_guard lock(queue_mutex_);
    for (auto& [id, slot] : conns_) {
        if (slot->queued) continue;
        // Idle keep-alive connections are closed as soon as a drain starts.
        const bool idle_drain = draining && slot->conn.requests_served > 0 &&
                                Worker::is_idle(slot->conn);
        if (idle_drain || slot->deadline <= now) {
            enqueue_locked(slot.get(), true);
            continue;
        }
        const auto left = std::chrono::ceil<std::chrono::milliseconds>(slot->deadline - now);
        next_ms = static_cast<int>(std::min<int64_t>(next_ms, left.count()));
    }
    return next_ms;
}

void Server::reload_config() {
    reload_requested_ = true;
}

const std::vector<ListenSocket>& Server::inherited_sockets() {
    if (!inherited_collected_) {
        inherited_sockets_ = take_listen_sockets();
        inherited_collected_ = true;
    }
    return inherited_sockets_;
}

bool Server::is_listener(int fd) const {
    if (fd < 0) return false;
    if (fd == listen_fd_) return true;
    return std::ranges::contains(extra_listen_fds_, fd);
}

std::string Server::admin_status_json() const {
    const auto uptime = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now() - started_at_).count();
    return "{\"version\":\"" JS_VERSION_STRING "\",\"uptime_seconds\":" +
           std::to_string(uptime) + ",\"connections_active\":" +
           std::to_string(Metrics::instance().active_connections()) +
           ",\"requests_active\":" + std::to_string(active_requests_.load()) +
           ",\"draining\":" + (draining_.load() ? "true" : "false") + "}";
}

bool Server::start_admin_api() {
    if (config_.admin_listen.empty()) return true;
    auto address = parse_admin_listen(config_.admin_listen);
    if (!address || config_.admin_token.size() < ADMIN_TOKEN_MIN_LENGTH) return false;
    AdminApi::Hooks hooks;
    hooks.status_json = [this] { return admin_status_json(); };
    // There is no in-process response or static file cache yet; the hook
    // reports what was purged so new caches can register here.
    hooks.purge = [] { return std::vector<std::string>{}; };
    // Same flag as SIGHUP: the reactor performs the reload.
    hooks.reload = [this] { reload_requested_ = true; };
    admin_api_ = std::make_unique<AdminApi>(std::move(*address), config_.admin_token,
                                            std::move(hooks));
    return admin_api_->start();
}

bool Server::adopt_inherited_listener(int fd) {
    int type = 0;
    int accepting = 0;
    socklen_t len = sizeof(type);
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) != 0 || type != SOCK_STREAM) {
        return false;
    }
    len = sizeof(accepting);
    if (getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &accepting, &len) != 0 || !accepting) {
        return false;
    }
    // The reactor decodes IPv4 and IPv6 peers
    struct sockaddr_storage local{};
    len = sizeof(local);
    if (getsockname(fd, reinterpret_cast<struct sockaddr*>(&local), &len) != 0 ||
        (local.ss_family != AF_INET && local.ss_family != AF_INET6)) {
        return false;
    }
    if (!set_nonblocking(fd)) return false;
    if (listen_fd_ < 0) {
        listen_fd_ = fd;
        listen_fd_inherited_ = true;
    } else {
        extra_listen_fds_.push_back(fd);
    }
    LOG_INFO("Using listener from systemd socket activation (fd " + std::to_string(fd) + ")");
    return true;
}

bool Server::setup_listener() {
    // systemd socket activation (LISTEN_FDS/LISTEN_PID): the socket stays open
    // in systemd while the service restarts, so no connection is refused.
    // Every IPv4/IPv6 TCP listener is used (LISTEN_FDNAMES is informational
    // for TCP); the UDP socket for HTTP/3 was already handed to the dispatcher.
    for (const auto& sock : inherited_sockets()) {
        if (sock.fd == inherited_quic_fd_) continue;
        if (!is_tcp_listener(sock) || !adopt_inherited_listener(sock.fd)) {
            LOG_WARN("Ignoring unusable inherited fd " + std::to_string(sock.fd) +
                     (sock.name.empty() ? std::string() : " (" + sock.name + ")"));
            close(sock.fd);
        }
    }

    if (listen_fd_ < 0) {
        listen_fd_ = socket(AF_INET, SOCK_STREAM, 0);
        if (listen_fd_ < 0) {
            LOG_ERROR("Failed to create socket: " + js::safe_strerror(errno));
            return false;
        }

        // Socket options
        int opt = 1;
        setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
        setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEPORT, &opt, sizeof(opt));
        setsockopt(listen_fd_, IPPROTO_TCP, TCP_NODELAY, &opt, sizeof(opt));

        // Bind
        struct sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(config_.port);
        if (inet_pton(AF_INET, config_.bind_address.c_str(), &addr.sin_addr) <= 0) {
            LOG_ERROR("Invalid bind address: " + config_.bind_address);
            return false;
        }

        if (bind(listen_fd_, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0) {
            LOG_ERROR("Failed to bind: " + js::safe_strerror(errno));
            return false;
        }

        if (listen(listen_fd_, config_.backlog) < 0) {
            LOG_ERROR("Failed to listen: " + js::safe_strerror(errno));
            return false;
        }

        // Set non-blocking
        set_nonblocking(listen_fd_);
    }

    // Setup epoll
    epoll_fd_ = epoll_create1(0);
    if (epoll_fd_ < 0) {
        LOG_ERROR("Failed to create epoll: " + js::safe_strerror(errno));
        return false;
    }

    // Add listener to epoll (edge-triggered)
    struct epoll_event ev{};
    ev.events = EPOLLIN | EPOLLET;
    ev.data.fd = listen_fd_;
    if (epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, listen_fd_, &ev) < 0) {
        LOG_ERROR("Failed to add listener to epoll: " + js::safe_strerror(errno));
        return false;
    }
    for (int fd : extra_listen_fds_) {
        ev = {};
        ev.events = EPOLLIN | EPOLLET;
        ev.data.fd = fd;
        if (epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, fd, &ev) < 0) {
            LOG_ERROR("Failed to add inherited listener to epoll: " + js::safe_strerror(errno));
            return false;
        }
    }

    // Wakes the reactor when a worker parks a connection on a short timer.
    wake_fd_ = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (wake_fd_ < 0) {
        LOG_ERROR("Failed to create eventfd: " + js::safe_strerror(errno));
        return false;
    }
    ev = {};
    ev.events = EPOLLIN;
    ev.data.fd = wake_fd_;
    if (epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, wake_fd_, &ev) < 0) {
        LOG_ERROR("Failed to add eventfd to epoll: " + js::safe_strerror(errno));
        return false;
    }

    if (http3_dispatcher_) {
        ev = {};
        ev.events = EPOLLIN;
        ev.data.fd = http3_dispatcher_->socket_fd();
        if (epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, http3_dispatcher_->socket_fd(), &ev) < 0) {
            LOG_ERROR("Failed to add HTTP/3 UDP socket to epoll: " +
                      js::safe_strerror(errno));
            return false;
        }
    }

    return true;
}

bool Server::setup_acme_challenge_listener() {
    acme_listener_fd_ = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (acme_listener_fd_ < 0) {
        LOG_ERROR("ACME: failed to create challenge listener: " + js::safe_strerror(errno));
        return false;
    }
    int reuse = 1;
    setsockopt(acme_listener_fd_, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(config_.acme_http_port);
    if (inet_pton(AF_INET, config_.bind_address.c_str(), &address.sin_addr) != 1) {
        LOG_ERROR("ACME: HTTP-01 listener requires an IPv4 bind_address");
        return false;
    }
    if (bind(acme_listener_fd_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) < 0) {
        LOG_ERROR("ACME: failed to bind TCP port " + std::to_string(config_.acme_http_port) +
                  ": " + js::safe_strerror(errno));
        return false;
    }
    if (listen(acme_listener_fd_, config_.backlog) < 0) {
        LOG_ERROR("ACME: failed to listen on TCP port " + std::to_string(config_.acme_http_port) +
                  ": " + js::safe_strerror(errno));
        return false;
    }
    LOG_INFO("ACME: HTTP-01 challenge listener is active on TCP port " +
             std::to_string(config_.acme_http_port));
    return true;
}

void Server::acme_challenge_loop() {
    while (acme_listener_running_) {
        pollfd event{acme_listener_fd_, POLLIN, 0};
        int ready = poll(&event, 1, 500);
        if (ready <= 0) continue;
        int client = accept4(acme_listener_fd_, nullptr, nullptr, SOCK_CLOEXEC);
        if (client < 0) continue;
        timeval timeout{2, 0};
        setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        std::string request;
        std::array<char, 1024> buffer{};
        while (request.size() < 8192 && !request.contains("\r\n\r\n")) {
            ssize_t count = recv(client, buffer.data(), buffer.size(), 0);
            if (count <= 0) break;
            request.append(buffer.data(), static_cast<size_t>(count));
        }

        int status = 404;
        std::string body = "Not Found\n";
        auto line_end = request.find("\r\n");
        if (line_end != std::string::npos) {
            std::istringstream first_line(request.substr(0, line_end));
            std::string method;
            std::string target;
            first_line >> method >> target;
            constexpr std::string_view challenge_prefix = "/.well-known/acme-challenge/";
            if (method == "GET" && target.starts_with(challenge_prefix) &&
                target.find_first_of("?#", challenge_prefix.size()) == std::string::npos) {
                auto token = target.substr(challenge_prefix.size());
                if (!token.empty() && !token.contains('/')) {
                    auto key_authorization = acme_client_->handle_challenge(token);
                    if (key_authorization) {
                        status = 200;
                        body = *key_authorization;
                    }
                }
            }
        }
        const auto *reason = status == 200 ? "OK" : "Not Found";
        auto response = "HTTP/1.1 " + std::to_string(status) + " " + reason +
            "\r\nContent-Type: text/plain\r\nContent-Length: " +
            std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
        size_t sent = 0;
        while (sent < response.size()) {
            ssize_t count = send(client, response.data() + sent, response.size() - sent,
                                 MSG_NOSIGNAL);
            if (count <= 0) break;
            sent += static_cast<size_t>(count);
        }
        close(client);
    }
}

void Server::acme_renewal_loop() {
    std::unique_lock lock(acme_renewal_mutex_);
    while (running_) {
        if (acme_renewal_cv_.wait_for(lock, std::chrono::hours(12),
                                      [this] { return !running_.load(); })) {
            break;
        }
        lock.unlock();
        if (running_ && acme_client_ && !acme_client_->check_and_renew()) {
            LOG_ERROR("ACME: automatic certificate renewal check failed");
        }
        lock.lock();
    }
}

bool Server::apply_security() {
    // --- RLIMIT: cap memory and file descriptors ---
    {
        struct rlimit rl{};

        // RLIMIT_AS: virtual address space limit. Skipped under ASan/TSan/MSan
        // because their shadow mappings need far more than a few GiB of VA.
        if (config_.max_memory_bytes > 0 && allow_address_space_limit()) {
            rl.rlim_cur = config_.max_memory_bytes;
            rl.rlim_max = config_.max_memory_bytes;
            if (setrlimit(RLIMIT_AS, &rl) == 0) {
                LOG_INFO("RLIMIT_AS set to " + std::to_string(config_.max_memory_bytes / (1024*1024)) + " MB");
            } else {
                LOG_WARN("Failed to set RLIMIT_AS: " + js::safe_strerror(errno));
            }
        } else if (config_.max_memory_bytes > 0) {
            LOG_INFO("RLIMIT_AS skipped (sanitizer build needs unrestricted address space)");
        }

        // RLIMIT_NOFILE: max open file descriptors
        if (config_.max_open_files > 0) {
            rl.rlim_cur = static_cast<rlim_t>(config_.max_open_files);
            rl.rlim_max = static_cast<rlim_t>(config_.max_open_files);
            if (setrlimit(RLIMIT_NOFILE, &rl) == 0) {
                LOG_INFO("RLIMIT_NOFILE set to " + std::to_string(config_.max_open_files));
            } else {
                LOG_WARN("Failed to set RLIMIT_NOFILE: " + js::safe_strerror(errno));
            }
        }
    }

    if (acme_client_ && (config_.drop_uid >= 0 || config_.drop_gid >= 0)) {
        uid_t owner = config_.drop_uid >= 0 ? static_cast<uid_t>(config_.drop_uid) : geteuid();
        gid_t group = config_.drop_gid >= 0 ? static_cast<gid_t>(config_.drop_gid) : getegid();
        std::error_code ec;
        auto storage = std::filesystem::path(config_.acme_storage_path);
        auto change_owner = [&](const std::filesystem::path& path) {
            auto status = std::filesystem::symlink_status(path, ec);
            if (ec || std::filesystem::is_symlink(status) ||
                chown(path.c_str(), owner, group) != 0) {
                LOG_ERROR("ACME: cannot prepare storage ownership for privilege drop: " +
                          path.string() + (ec ? ": " + ec.message()
                                              : ": " + js::safe_strerror(errno)));
                return false;
            }
            return true;
        };
        if (!change_owner(storage)) return false;
        std::filesystem::recursive_directory_iterator it(storage, ec);
        std::filesystem::recursive_directory_iterator end;
        if (ec) {
            LOG_ERROR("ACME: cannot inspect storage before privilege drop: " + ec.message());
            return false;
        }
        for (; it != end; it.increment(ec)) {
            if (ec) {
                LOG_ERROR("ACME: cannot inspect storage before privilege drop: " + ec.message());
                return false;
            }
            if (!change_owner(it->path())) return false;
        }
    }

    // --- Chroot if enabled (must be root, must happen before privilege drop) ---
    // Fail closed: if the operator asked for a chroot we must not keep running
    // unjailed. chdir("/") is mandatory right after chroot(), otherwise the
    // working directory stays outside the jail (classic chroot escape).
    if (config_.chroot_enabled) {
        if (chroot(config_.document_root.c_str()) != 0) {
            LOG_ERROR("Failed to chroot (requires root): " + js::safe_strerror(errno));
            return false;
        }
        if (chdir("/") != 0) {
            LOG_ERROR("chdir(\"/\") after chroot failed: " + js::safe_strerror(errno));
            return false;
        }
        LOG_INFO("Chroot to: " + config_.document_root.string());
        config_.document_root = "/";
    }

    // --- Drop privileges: setgroups, setgid, then setuid (order matters!) ---
    // This must happen AFTER bind(), TLS cert loading, and chroot().
    // Fail closed: a failed drop must never leave the server running as root.
    // Supplementary groups survive setuid(), so they must be dropped whenever
    // either identity changes -- not only when a GID was configured.
    if ((config_.drop_gid >= 0 || config_.drop_uid >= 0) && setgroups(0, nullptr) != 0) {
        const int setgroups_errno = errno;
        // Tolerated only when already unprivileged and no supplementary
        // group is held; everything else fails closed.
        std::vector<gid_t> groups;
        bool getgroups_ok = false;
        const int count = getgroups(0, nullptr);
        if (count >= 0 && count <= 65536) {
            groups.resize(static_cast<size_t>(count));
            const int got = getgroups(count, groups.data());
            if (got >= 0 && got <= count) {
                groups.resize(static_cast<size_t>(got));
                getgroups_ok = true;
            }
        }
        if (setgroups_failure_is_fatal(geteuid(), getegid(), getgroups_ok, groups)) {
            LOG_ERROR("Failed to clear supplementary groups: " +
                      js::safe_strerror(setgroups_errno));
            return false;
        }
        LOG_WARN("Cannot clear supplementary groups (unprivileged, none held): " +
                 js::safe_strerror(setgroups_errno));
    }
    if (config_.drop_gid >= 0) {
        gid_t gid = static_cast<gid_t>(config_.drop_gid);
        if (setgid(gid) != 0) {
            LOG_ERROR("Failed to setgid(" + std::to_string(gid) + "): " + js::safe_strerror(errno));
            return false;
        }
        LOG_INFO("Dropped group privileges to GID " + std::to_string(gid));
    }
    if (config_.drop_uid >= 0) {
        uid_t uid = static_cast<uid_t>(config_.drop_uid);
        if (setuid(uid) != 0) {
            LOG_ERROR("Failed to setuid(" + std::to_string(uid) + "): " + js::safe_strerror(errno));
            return false;
        }
        LOG_INFO("Dropped user privileges to UID " + std::to_string(uid));
        // Verify we cannot re-escalate
        if (setuid(0) == 0) {
            LOG_ERROR("CRITICAL: was able to regain root after setuid -- aborting");
            return false;
        }
    }

    // Ignore SIGPIPE (broken pipe from client disconnect)
    signal(SIGPIPE, SIG_IGN);

    // --- Landlock: filesystem allowlist (before seccomp, which would block
    // the landlock syscalls). Threads started earlier (ACME HTTP-01 listener)
    // are not covered: Landlock applies to the caller and its future threads.
    if (config_.landlock) {
        switch (apply_landlock(landlock_rules())) {
            case LandlockStatus::APPLIED:
                LOG_INFO("Landlock filesystem sandbox enforced");
                break;
            case LandlockStatus::UNSUPPORTED:
                LOG_WARN("landlock = true but the kernel does not support Landlock; "
                         "continuing without filesystem sandbox");
                break;
            case LandlockStatus::FAILED:
                LOG_ERROR("Failed to enforce Landlock sandbox");
                return false;
        }
    }

#ifdef __linux__
    // --- seccomp: restrict syscalls to a safe allowlist ---
    // Only enable if we successfully dropped privileges (running as non-root)
    if (config_.drop_uid >= 0 && getuid() != 0) {
        // Use seccomp strict mode with BPF filter
        // Allow essential syscalls for a network server
        struct sock_filter filter[] = {
            // Load syscall number
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),

            // Allow networking
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_read, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_write, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_close, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_sendto, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_recvfrom, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_sendmsg, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_recvmsg, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_accept4, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_socket, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_bind, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_listen, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getsockname, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getpeername, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_connect, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_setsockopt, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getsockopt, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_shutdown, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),

            // Allow epoll
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_epoll_create1, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_epoll_wait, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_epoll_ctl, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_epoll_pwait, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_poll, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),

            // Allow file operations (for static file serving & logging)
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_openat, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_fstat, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_newfstatat, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_lseek, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_sendfile, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getdents64, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_fchmod, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_fchmodat, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_fsync, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_rename, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_unlink, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),

            // Allow memory management
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_mmap, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_munmap, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_mprotect, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_brk, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_mremap, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),

            // Allow threading / futex
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_futex, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone3, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_set_robust_list, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_rseq, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),

            // Allow time / clock
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clock_gettime, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_gettimeofday, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_nanosleep, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clock_nanosleep, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),

            // Allow signal handling
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_rt_sigaction, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_rt_sigprocmask, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_rt_sigreturn, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),

            // Allow io_uring
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_io_uring_setup, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_io_uring_enter, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_io_uring_register, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),

            // Allow misc needed syscalls
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_exit, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_exit_group, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_fcntl, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_ioctl, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getrandom, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getpid, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_gettid, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_tgkill, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_writev, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_readv, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_pread64, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_pwrite64, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_madvise, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getuid, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getgid, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),

            // Default: log and deny (SECCOMP_RET_LOG requires kernel 4.14+,
            // falls back to ERRNO on older kernels)
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
        };

        struct sock_fprog prog = {
            .len = static_cast<unsigned short>(sizeof(filter) / sizeof(filter[0])),
            .filter = filter,
        };

        // Allow ourselves to install the filter. The sandbox was requested by
        // the configuration, so a failure here is fatal: continuing would run
        // the server with the operator believing it is confined.
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
            LOG_ERROR("Failed to set PR_SET_NO_NEW_PRIVS: " + js::safe_strerror(errno));
            return false;
        }
        if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) {
            LOG_ERROR("Failed to install seccomp filter: " + js::safe_strerror(errno));
            return false;
        }
        LOG_INFO("seccomp BPF filter installed: syscall allowlist active");
    }
#endif

    return true;
}

LandlockRules Server::landlock_rules() const {
    LandlockRules rules;
    auto add_read = [&](const std::string& p) { if (!p.empty()) rules.read_paths.push_back(p); };
    auto add_write = [&](const std::string& p) { if (!p.empty()) rules.write_paths.push_back(p); };

    add_read(config_.document_root.string());
    for (const auto& host : config_.virtual_hosts) {
        add_read(host.document_root.string());
        add_read(host.ssl_certificate);
        add_read(host.ssl_certificate_key);
        for (const auto& loc : host.locations) add_read(loc.root.string());
    }
    add_read(config_path_);
    add_read(config_.tls_cert_path);
    add_read(config_.tls_key_path);
    add_read(config_.ocsp_staple_file);
    add_read(config_.geoip_database_path);
    add_read("/etc/localtime");

    if (!config_.access_log_path.empty()) {
        auto dir = std::filesystem::path(config_.access_log_path).parent_path();
        add_write(dir.empty() ? std::string(".") : dir.string());
    }
    if (acme_client_) {
        add_write(config_.acme_storage_path);
        // Outbound HTTPS to the ACME directory: resolver and CA bundle
        for (const char* p : {"/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf",
                              "/etc/gai.conf", "/etc/ssl",}) {
            add_read(p);
        }
    }
    return rules;
}

void Server::event_loop() {
    constexpr int MAX_EVENTS = 256;
    struct epoll_event events[MAX_EVENTS];

    bool drain_started = false;
    std::chrono::steady_clock::time_point drain_deadline{};

    // systemd watchdog: ping every WATCHDOG_USEC/2 from the reactor thread
    const auto watchdog_interval = notifier_.watchdog_interval();
    auto next_watchdog = std::chrono::steady_clock::now();

    while (running_) {
        if (watchdog_interval && notifier_.enabled() &&
            std::chrono::steady_clock::now() >= next_watchdog) {
            notifier_.notify("WATCHDOG=1");
            next_watchdog = std::chrono::steady_clock::now() + *watchdog_interval;
        }
        // Graceful shutdown: stop accepting first, then let the requests that
        // are already in flight finish within the configured grace period.
        if (draining_.load(std::memory_order_relaxed) && !drain_started) {
            drain_started = true;
            drain_deadline = std::chrono::steady_clock::now() +
                std::chrono::milliseconds(config_.shutdown_grace_period_ms);
            notifier_.notify("STOPPING=1");
            close_listener();
            LOG_INFO("Graceful shutdown: listener closed, draining for up to " +
                     std::to_string(config_.shutdown_grace_period_ms) + " ms");
        }
        if (drain_started) {
            bool queue_empty;
            {
                std::lock_guard lock(queue_mutex_);
                queue_empty = pending_.empty() && conns_.empty();
            }
            const bool idle = queue_empty &&
                active_requests_.load(std::memory_order_relaxed) == 0;
            if (idle || std::chrono::steady_clock::now() >= drain_deadline) {
                if (!idle) {
                    LOG_WARN("Grace period expired, dropping remaining connections");
                }
                running_ = false;
                queue_cv_.notify_all();
                break;
            }
        }

        // Check for hot reload request (SIGHUP)
        if (reload_requested_.exchange(false)) {
            LOG_INFO("SIGHUP received: reloading configuration...");
            notifier_.notify("RELOADING=1");

            std::optional<Config> loaded;
            if (!config_path_.empty()) loaded = Config::load_from_file(config_path_);
            if (loaded && !loaded->config_errors.empty()) {
                LOG_ERROR("Config reload rejected: " + loaded->config_errors.front() +
                          "; keeping the previous configuration");
            } else if (loaded) {
                auto& new_config = *loaded;

                // Update DDoS guard limits
                ddos_.set_max_per_ip(new_config.max_connections_per_ip);

                // Publish the reloadable limits atomically: config_ itself is
                // read concurrently by the worker threads and must not be
                // mutated here.
                runtime_.store(new_config);
                Metrics::instance().configure_labels(new_config);
                // New virtual hosts/locations and limit_req zones: requests
                // in flight keep the router snapshot they pinned.
                router_.store(std::make_shared<const Router>(
                    std::make_shared<const Config>(new_config)));

                // Re-read OCSP staple, SNI certificates and session settings;
                // on failure the previous TLS context stays active.
                if (tls_ready_ && !tls_.init(config_.tls_cert_path, config_.tls_key_path,
                                             make_tls_options(new_config))) {
                    LOG_ERROR("TLS reload failed, keeping the previous TLS context");
                }
                // New QUIC connections get the new credentials; active ones keep theirs.
                if (http3_dispatcher_ &&
                    !http3_dispatcher_->reload_tls_credentials(
                        new_config.ocsp_staple_file,
                        make_quic_sni_certificates(make_tls_options(new_config)))) {
                    LOG_ERROR("HTTP/3 TLS reload failed, keeping the previous credentials");
                }

                Logger::instance().set_level(new_config.log_level);
                // Reopen the access log so an external logrotate can move the
                // file out from under us and signal SIGHUP afterwards.
                access_log_.reopen();
                LOG_INFO("Configuration reloaded successfully");
            } else {
                LOG_WARN("No config file path set, cannot reload");
            }
            notifier_.notify("READY=1");
        }

        const int wait_ms = expire_connections(
            drain_started, (http3_dispatcher_ || drain_started) ? 50 : 1000);
        int nfds = epoll_wait(epoll_fd_, events, MAX_EVENTS, wait_ms);

        if (nfds < 0) {
            if (errno == EINTR) continue;
            LOG_ERROR("epoll_wait error: " + js::safe_strerror(errno));
            break;
        }

        for (int i = 0; i < nfds; ++i) {
            // epoll_event is packed on x86-64: copy the 64-bit field out
            // instead of binding a misaligned reference to it.
            uint64_t ev_id = 0;
            std::memcpy(&ev_id, reinterpret_cast<const char*>(&events[i]) +
                                    offsetof(epoll_event, data), sizeof(ev_id));
            if (ev_id >= CONN_ID_BASE) {
                // A parked HTTP/1.1 connection became readable/writable.
                std::lock_guard lock(queue_mutex_);
                auto it = conns_.find(ev_id);
                if (it != conns_.end() && !it->second->queued) {
                    enqueue_locked(it->second.get(), false);
                }
                continue;
            }
            if (wake_fd_ >= 0 && events[i].data.fd == wake_fd_) {
                uint64_t counter = 0;
                [[maybe_unused]] const auto n = read(wake_fd_, &counter, sizeof(counter));
                continue;
            }
            if (is_listener(events[i].data.fd)) {
                const int accept_fd = events[i].data.fd;
                // Accept all pending connections (edge-triggered)
                while (true) {
                    struct sockaddr_storage client_addr{};
                    socklen_t client_len = sizeof(client_addr);

                    int client_fd = accept4(accept_fd,
                        reinterpret_cast<struct sockaddr*>(&client_addr),
                        &client_len, SOCK_CLOEXEC);

                    if (client_fd < 0) {
                        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                        LOG_WARN("accept failed: " + js::safe_strerror(errno));
                        break;
                    }

                    // Get client IP
                    // IPv4-mapped IPv6 peers are reported as plain IPv4 so
                    // per-IP limits see one address per client.
                    char ip_buf[INET6_ADDRSTRLEN] = "unknown";
                    if (client_addr.ss_family == AF_INET6) {
                        sockaddr_in6 peer6{};
                        std::memcpy(&peer6, &client_addr, sizeof(peer6));
                        if (IN6_IS_ADDR_V4MAPPED(&peer6.sin6_addr)) {
                            inet_ntop(AF_INET, &peer6.sin6_addr.s6_addr[12], ip_buf,
                                      sizeof(ip_buf));
                        } else {
                            inet_ntop(AF_INET6, &peer6.sin6_addr, ip_buf, sizeof(ip_buf));
                        }
                    } else {
                        sockaddr_in peer4{};
                        std::memcpy(&peer4, &client_addr, sizeof(peer4));
                        inet_ntop(AF_INET, &peer4.sin_addr, ip_buf, sizeof(ip_buf));
                    }
                    std::string client_ip(ip_buf);

                    // DDoS check
                    if (!ddos_.allow_connection(client_ip)) {
                        Metrics::instance().record_blocked_ip();
                        close(client_fd);
                        continue;
                    }

                    // Enqueue for worker: the connection is a non-blocking
                    // state machine from now on.
                    if (!set_nonblocking(client_fd)) {
                        close(client_fd);
                        ddos_.release_connection(client_ip);
                        continue;
                    }
                    auto slot = std::make_unique<ConnSlot>();
                    slot->conn.fd = client_fd;
                    slot->conn.peer_ip = client_ip;
                    slot->conn.client_ip = std::move(client_ip);
                    {
                        std::lock_guard lock(queue_mutex_);
                        slot->id = next_conn_id_++;
                        ConnSlot* raw = slot.get();
                        conns_.emplace(raw->id, std::move(slot));
                        enqueue_locked(raw, false);
                    }
                }
            } else if (http3_dispatcher_ &&
                       events[i].data.fd == http3_dispatcher_->socket_fd()) {
                http3_dispatcher_->process_packets();
            }
        }
        if (http3_dispatcher_) {
            http3_dispatcher_->flush_output();
            http3_dispatcher_->tick();
        }
        // Periodic access log flush: the workers only flush when their buffer
        // fills up, so the reactor makes sure a quiet server still writes out
        // the last entries.
        access_log_.flush();
    }
}

void Server::worker_thread_func() {
    Worker worker(config_, &tls_, &waf_, &ddos_, &file_handler_, fcgi_.get(),
                  &geoip_filter_, &plugin_manager_, &runtime_, &access_log_,
                  &draining_, nullptr, &router_, &anti_bot_, &microcache_);

    while (running_) {
        ConnSlot* slot = nullptr;
        bool expired = false;

        {
            std::unique_lock lock(queue_mutex_);
            queue_cv_.wait(lock, [this] {
                return !pending_.empty() || !running_;
            });

            if (!running_) return;

            slot = pending_.front();
            pending_.pop();
            expired = slot->expired;
            slot->expired = false;
            active_requests_.fetch_add(1, std::memory_order_relaxed);
        }

        // Runs until the socket would block; the thread is free afterwards.
        const auto step = worker.drive(slot->conn, expired);
        if (step.wait == ConnWait::CLOSE || step.wait == ConnWait::DETACHED) {
            std::unique_ptr<ConnSlot> owned;
            {
                std::lock_guard lock(queue_mutex_);
                auto it = conns_.find(slot->id);
                if (it != conns_.end()) {
                    owned = std::move(it->second);
                    conns_.erase(it);
                }
            }
            if (owned && step.wait == ConnWait::CLOSE) worker.close_connection(owned->conn);
        } else {
            park_connection(slot, step);
        }
        active_requests_.fetch_sub(1, std::memory_order_relaxed);
    }
}

} // namespace js
