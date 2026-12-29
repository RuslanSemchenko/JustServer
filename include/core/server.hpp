#pragma once

#include "core/access_log.hpp"
#include "core/config.hpp"
#include "net/tls_context.hpp"
#include "security/waf.hpp"
#include "security/ddos_guard.hpp"
#include "http/file_handler.hpp"
#include "net/fastcgi_client.hpp"
#include "core/worker.hpp"
#include "security/anti_bot.hpp"
#include "plugins/wasm_plugin.hpp"
#include "security/acme_client.hpp"
#include "http/http3.hpp"
#include "core/sd_notify.hpp"
#include "core/sandbox.hpp"
#include "core/admin_api.hpp"

#include <atomic>
#include <thread>
#include <vector>
#include <queue>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <condition_variable>

namespace js {

class Server {
public:
    explicit Server(Config config, std::string config_path = "");
    ~Server();

    // Non-copyable
    Server(const Server&) = delete;
    Server& operator=(const Server&) = delete;

    // Start serving (blocks)
    bool start();

    // Signal stop
    void stop();

    // Hot reload configuration (SIGHUP handler)
    void reload_config();

    // True once a graceful shutdown has begun (used by /readyz)
    bool is_draining() const { return draining_.load(std::memory_order_relaxed); }

private:
    // Setup listener socket
    bool setup_listener();
    bool setup_acme_challenge_listener();
    void acme_challenge_loop();
    void acme_renewal_loop();

    // Apply security restrictions (chroot, drop privileges)
    bool apply_security();

    // Paths the Landlock sandbox keeps accessible (read-only / writable)
    LandlockRules landlock_rules() const;

    // Adopt a socket passed by systemd socket activation; false if unusable
    bool adopt_inherited_listener(int fd);

    // systemd sockets, collected once (the HTTP/3 dispatcher runs first)
    const std::vector<ListenSocket>& inherited_sockets();
    bool is_listener(int fd) const;

    // Admin API (admin_listen); started before the sandbox is installed
    bool start_admin_api();
    std::string admin_status_json() const;

    // Main event loop (epoll reactor)
    void event_loop();

    // Graceful shutdown helpers, both run on the reactor thread
    void close_listener();
    void drop_pending_connections();

    // Worker thread pool
    void worker_thread_func();

    // One HTTP/1.1 connection owned by the reactor. While `queued` is set a
    // worker owns `conn`; otherwise it is parked in epoll and/or on its
    // deadline. All other fields are guarded by queue_mutex_.
    struct ConnSlot {
        Http1Connection conn;
        uint64_t id = 0;
        bool queued = false;
        bool in_epoll = false;
        bool expired = false;
        ConnWait wait = ConnWait::READ;
        std::chrono::steady_clock::time_point deadline{};
    };
    // epoll data.u64 values at or above this are connection ids; smaller
    // values are plain fds (listeners, HTTP/3 socket).
    static constexpr uint64_t CONN_ID_BASE = uint64_t{1} << 32;

    // Hand a connection to the worker queue (caller holds queue_mutex_).
    void enqueue_locked(ConnSlot* slot, bool expired);
    // Park a connection after a worker step.
    void park_connection(ConnSlot* slot, const ConnStep& step);
    // Wake parked connections whose deadline passed (and idle keep-alive
    // ones while draining); returns ms until the next deadline (<= cap).
    int expire_connections(bool draining, int cap_ms);

    Config config_;
    // Reloadable limits shared with the workers (atomic, written only by the
    // reactor thread during a SIGHUP reload).
    RuntimeConfig runtime_;
    std::string config_path_;

    // Components
    TLSContext tls_;
    WAF waf_;
    DDoSGuard ddos_;
    GeoIPFilter geoip_filter_;
    AntiBotEngine anti_bot_;
    HttpCache microcache_;
    PluginManager plugin_manager_;
    std::unique_ptr<AcmeClient> acme_client_;
    std::unique_ptr<QuicDispatcher> http3_dispatcher_;
    FileHandler file_handler_;
    std::unique_ptr<FastCGIClient> fcgi_;
    SharedRouter router_;  // Rebuilt and republished on SIGHUP
    AccessLog access_log_;

    // Server state
    int listen_fd_ = -1;
    // The listener came from systemd socket activation: systemd keeps its own
    // copy open, so shutdown() must never be called on it.
    bool listen_fd_inherited_ = false;
    // Additional inherited TCP listeners (e.g. IPv6 next to IPv4)
    std::vector<int> extra_listen_fds_;
    std::vector<ListenSocket> inherited_sockets_;
    bool inherited_collected_ = false;
    int inherited_quic_fd_ = -1;
    std::unique_ptr<AdminApi> admin_api_;
    std::chrono::steady_clock::time_point started_at_ = std::chrono::steady_clock::now();
    int epoll_fd_ = -1;
    int wake_fd_ = -1;
    SdNotifier notifier_;
    int acme_listener_fd_ = -1;
    std::atomic<bool> running_{false};
    std::atomic<bool> acme_listener_running_{false};
    std::atomic<bool> tls_ready_{false};
    std::atomic<bool> reload_requested_{false};
    // Set by stop(): the listener is closed and in-flight requests are given
    // shutdown_grace_period_ms to finish before the rest is dropped.
    std::atomic<bool> draining_{false};
    std::atomic<int> active_requests_{0};
    std::thread acme_challenge_thread_;
    std::thread acme_renewal_thread_;
    std::mutex acme_renewal_mutex_;
    std::condition_variable acme_renewal_cv_;

    // Thread pool
    std::vector<std::thread> workers_;
    std::queue<ConnSlot*> pending_;
    std::unordered_map<uint64_t, std::unique_ptr<ConnSlot>> conns_;
    uint64_t next_conn_id_ = CONN_ID_BASE;
    std::mutex queue_mutex_;
    std::condition_variable queue_cv_;
};

} // namespace js
