#pragma once

#include "http/http_parser.hpp"
#include "net/stream.hpp"

#include <atomic>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>
#include <unordered_map>
#include <functional>
#include <optional>
#include <memory>
#include <chrono>
#include <mutex>
#include <array>
#include <span>
#include <sys/socket.h>

// Forward declarations for ngtcp2/nghttp3 types
struct ngtcp2_conn;
struct nghttp3_conn;
struct nghttp3_rcbuf;
struct ngtcp2_crypto_conn_ref;
using gnutls_certificate_credentials_t = struct gnutls_certificate_credentials_st*;
using gnutls_session_t = struct gnutls_session_int*;

namespace js {

// Immutable GnuTLS credential set (default + per-SNI certificates); defined in
// http3_tls.cpp. Connections keep the set they were created with.
struct QuicTlsCredentials;

// Additional QUIC certificate served when the ClientHello SNI matches one of
// `server_names` (exact, or "*.example.com" for one extra label).
struct QuicSniCertificate {
    std::vector<std::string> server_names;
    std::string cert_path;
    std::string key_path;
};

// Connection ID for QUIC routing
struct QuicConnectionId {
    std::array<uint8_t, 20> data{};
    size_t len = 0;

    bool operator==(const QuicConnectionId& other) const;
    std::string to_hex() const;
    static QuicConnectionId generate(size_t length = 16);
};

// Hash for QuicConnectionId (used in unordered_map)
struct QuicConnectionIdHash {
    size_t operator()(const QuicConnectionId& cid) const;
};

// QUIC transport parameters
struct QuicTransportParams {
    uint64_t max_idle_timeout_ms = 30000;
    uint64_t initial_max_data = 1048576;            // 1 MB
    uint64_t initial_max_stream_data_bidi_local = 262144;  // 256 KB
    uint64_t initial_max_stream_data_bidi_remote = 262144;
    uint64_t initial_max_stream_data_uni = 262144;
    uint64_t initial_max_streams_bidi = 100;
    uint64_t initial_max_streams_uni = 3;
    uint64_t max_udp_payload_size = 1350;
    size_t max_request_size_bytes = 8 * 1024 * 1024;
    bool disable_active_migration = true;
};

// Aggregate budget for request bodies buffered in memory by HTTP/3.
// The per-stream limit (max_request_size_bytes) alone does not bound memory
// because a peer may open many concurrent bidirectional streams, so the
// buffered bytes are also accounted per connection and process-wide.
struct Http3BodyBudget {
    static constexpr size_t max_connection_bytes = 16 * 1024 * 1024;   // 16 MiB
    static constexpr size_t max_global_bytes = 256 * 1024 * 1024;      // 256 MiB

    enum class Result : std::uint8_t { ok, connection_limit, global_limit };

    // Account for `length` additional buffered bytes. On success both counters
    // are increased; on failure neither counter is modified.
    static Result reserve(size_t& connection_bytes, std::atomic<size_t>& global_bytes,
                          size_t length);

    // Give back up to `length` previously reserved bytes.
    static void release(size_t& connection_bytes, std::atomic<size_t>& global_bytes,
                        size_t length);
};

// A single QUIC connection handling HTTP/3
class Http3Connection {
public:
    using RequestHandler =
        std::function<HttpResponse(const HttpRequest&, const std::string&)>;

    Http3Connection(RequestHandler handler, const QuicTransportParams& params,
                    std::string client_ip);
    ~Http3Connection();

    // Non-copyable
    Http3Connection(const Http3Connection&) = delete;
    Http3Connection& operator=(const Http3Connection&) = delete;

    // Process incoming UDP data, returns UDP packets to send back
    struct OutgoingPacket {
        std::vector<uint8_t> data;
        sockaddr_storage destination{};
        socklen_t address_length = 0;
    };
    std::vector<OutgoingPacket> process_input(std::span<const uint8_t> data,
                                               const sockaddr* local_addr,
                                               socklen_t local_addr_len,
                                               const sockaddr* remote_addr,
                                               socklen_t remote_addr_len);

    // Periodic timer: call to handle retransmission, idle timeout, etc.
    std::vector<OutgoingPacket> on_timer();

    // Get the next timeout (when on_timer should be called)
    std::chrono::milliseconds next_timeout() const;

    // Connection state
    bool is_alive() const;
    bool is_handshake_complete() const;

    // Get connection IDs
    QuicConnectionId source_cid() const { return scid_; }
    QuicConnectionId dest_cid() const { return dcid_; }
    std::vector<QuicConnectionId> source_connection_ids() const;

    // Stats
    uint64_t bytes_sent() const { return bytes_sent_; }
    uint64_t bytes_received() const { return bytes_received_; }
    uint64_t streams_opened() const { return streams_opened_; }
    size_t buffered_body_bytes() const { return buffered_body_bytes_; }
    std::chrono::steady_clock::time_point created_at() const { return created_at_; }

    // Process-wide counter of request body bytes buffered by all connections.
    static std::atomic<size_t>& global_buffered_body_bytes();

    // Semantic seam for fuzzing/tests: run the HTTP/3 layer (nghttp3 with the
    // production callbacks and request handler) without QUIC or encryption.
    // Only valid on a connection that was never initialize()d.
    int enable_h3_without_quic();
    // Feed raw stream bytes for a client-initiated stream (bidi request stream
    // or uni control/QPACK stream). Returns 0 or a negative nghttp3 error.
    int feed_h3_stream(int64_t stream_id, std::span<const uint8_t> data, bool fin);

private:
    friend class QuicDispatcher;

    // ngtcp2 callbacks
    static int on_recv_stream_data(ngtcp2_conn* conn, uint32_t flags,
                                    int64_t stream_id, uint64_t offset,
                                    const uint8_t* data, size_t datalen,
                                    void* user_data, void* stream_user_data);
    static int on_stream_open(ngtcp2_conn* conn, int64_t stream_id, void* user_data);
    static int on_stream_close(ngtcp2_conn* conn, uint32_t flags,
                                int64_t stream_id, uint64_t app_error_code,
                                void* user_data, void* stream_user_data);
    static int on_acked_stream_data_offset(ngtcp2_conn* conn, int64_t stream_id,
                                            uint64_t offset, uint64_t datalen,
                                            void* user_data, void* stream_user_data);

    // nghttp3 callbacks
    static int on_h3_recv_header(nghttp3_conn* conn, int64_t stream_id,
                                  int32_t token, nghttp3_rcbuf* name,
                                  nghttp3_rcbuf* value, uint8_t flags,
                                  void* user_data, void* stream_user_data);
    static int on_h3_end_headers(nghttp3_conn* conn, int64_t stream_id,
                                  int token, void* user_data, void* stream_user_data);
    static int on_h3_recv_data(nghttp3_conn* conn, int64_t stream_id,
                                const uint8_t* data, size_t datalen,
                                void* user_data, void* stream_user_data);
    static int on_h3_end_stream(nghttp3_conn* conn, int64_t stream_id,
                                 void* user_data, void* stream_user_data);

    // Internal helpers
    std::vector<OutgoingPacket> write_packets();
    // Terminate the connection after a failed ngtcp2_conn_read_pkt(); returns
    // the CONNECTION_CLOSE packet when RFC 9000 requires one.
    std::vector<OutgoingPacket> handle_read_error(int rv);
    void send_response(int64_t stream_id, const HttpResponse& resp);
    int initialize(const QuicConnectionId& original_dcid,
                   const QuicConnectionId& client_scid, uint32_t version,
                   const sockaddr* local_addr, socklen_t local_addr_len,
                   const sockaddr* remote_addr, socklen_t remote_addr_len,
                   std::shared_ptr<const QuicTlsCredentials> credentials,
                   const QuicConnectionId* retry_scid = nullptr,
                   std::span<const uint8_t> retry_token = {});
    int create_h3_conn();
    static int on_handshake_completed(ngtcp2_conn* conn, void* user_data);
    static ngtcp2_conn* get_conn(ngtcp2_crypto_conn_ref* conn_ref);
    static int on_client_hello(gnutls_session_t session);

    // Per-stream request accumulation
    struct StreamContext {
        HttpRequest request;
        bool headers_complete = false;
        bool data_complete = false;
        bool response_submitted = false;
        size_t accounted_body_bytes = 0;
    };

    struct ResponseBody {
        std::string data;
        size_t offset = 0;
    };

    RequestHandler handler_;
    QuicTransportParams params_;
    std::string client_ip_;

    ngtcp2_conn* quic_conn_ = nullptr;
    nghttp3_conn* h3_conn_ = nullptr;
    gnutls_session_t tls_session_ = nullptr;
    std::shared_ptr<const QuicTlsCredentials> tls_credentials_;
    std::unique_ptr<ngtcp2_crypto_conn_ref> conn_ref_;

    QuicConnectionId scid_;
    QuicConnectionId dcid_;
    sockaddr_storage local_address_{};
    sockaddr_storage remote_address_{};
    socklen_t local_address_len_ = 0;
    socklen_t remote_address_len_ = 0;

    std::unordered_map<int64_t, StreamContext> streams_;
    std::unordered_map<int64_t, std::unique_ptr<ResponseBody>> response_bodies_;
    bool alive_ = true;
    bool handshake_complete_ = false;

    // Aggregate request body buffering accounting
    void release_stream_body_budget(StreamContext& stream);
    size_t buffered_body_bytes_ = 0;

    std::chrono::steady_clock::time_point created_at_ = std::chrono::steady_clock::now();

    // Stats
    uint64_t bytes_sent_ = 0;
    uint64_t bytes_received_ = 0;
    uint64_t streams_opened_ = 0;
};

// UDP dispatcher: routes incoming QUIC packets to the correct connection
// by Connection ID. This is the main entry point for HTTP/3.
class QuicDispatcher {
public:
    struct DecodedPacket {
        QuicConnectionId dcid;
        QuicConnectionId scid;
        uint32_t version = 0;
        bool initial = false;
    };

    struct Config {
        uint16_t port = 443;
        std::string bind_address = "0.0.0.0";
        QuicTransportParams transport_params;
        std::string tls_cert_path;
        std::string tls_key_path;
        std::string ocsp_staple_file;       // DER OCSP response for the default cert
        std::vector<QuicSniCertificate> sni_certificates;
        size_t max_connections = 10000;
        // Bound UDP socket from systemd socket activation (-1 = bind ourselves)
        int inherited_fd = -1;
        // RFC 9000 8.1 address validation: answer Initial packets without a
        // valid Retry token with a stateless Retry packet.
        bool require_retry = true;
    };

    // Lifetime of a Retry token issued by this process.
    static constexpr std::chrono::seconds retry_token_ttl{10};
    static constexpr size_t retry_secret_length = 32;
    using RetrySecret = std::array<uint8_t, retry_secret_length>;

    // Random secret generated once per process; keys all Retry tokens.
    static const RetrySecret& process_retry_secret();

    // Mint a Retry token bound to the client address, the Retry SCID, the
    // original DCID and `ts` (ngtcp2 nanoseconds). Empty on failure.
    static std::vector<uint8_t> generate_retry_token(
        const RetrySecret& secret, uint32_t version, const sockaddr* remote_addr,
        socklen_t remote_addr_len, const QuicConnectionId& retry_scid,
        const QuicConnectionId& original_dcid, uint64_t ts);

    // Verify a Retry token carried by an Initial addressed to `dcid` (the
    // Retry SCID). Returns the original DCID, or nullopt for forged, foreign,
    // malformed or expired tokens.
    static std::optional<QuicConnectionId> verify_retry_token(
        const RetrySecret& secret, std::span<const uint8_t> token, uint32_t version,
        const sockaddr* remote_addr, socklen_t remote_addr_len,
        const QuicConnectionId& dcid, uint64_t ts,
        std::chrono::nanoseconds ttl = retry_token_ttl);

    QuicDispatcher(Config config, Http3Connection::RequestHandler handler);
    ~QuicDispatcher();

    // Non-copyable
    QuicDispatcher(const QuicDispatcher&) = delete;
    QuicDispatcher& operator=(const QuicDispatcher&) = delete;

    // Initialize the UDP socket
    bool init();
    static std::optional<DecodedPacket> decode_packet(
        std::span<const uint8_t> data, size_t short_dcid_length = 16);
    // Builds a new credential set for new connections; active connections keep
    // theirs. On failure the previous set stays in use.
    bool reload_tls_credentials();
    bool reload_tls_credentials(std::string ocsp_staple_file,
                                std::vector<QuicSniCertificate> sni_certificates);
    // Credential set handed to new connections (null before init()).
    std::shared_ptr<const QuicTlsCredentials> tls_credentials() const;

    // Process one batch of incoming UDP packets
    // Returns number of packets processed
    int process_packets();

    // Send any pending outgoing packets
    int flush_output();

    // Periodic maintenance (retransmissions, idle timeout cleanup)
    void tick();

    // Cheap mitigation against Initial-packet floods with unknown DCIDs: cap
    // how many new handshakes a single source address may start per second.
    static constexpr size_t max_handshakes_per_ip_per_second = 32;
    // Connections that never complete the handshake are reclaimed quickly.
    static constexpr std::chrono::seconds handshake_timeout{5};

    struct HandshakeRate {
        std::chrono::steady_clock::time_point window_start;
        size_t count = 0;
    };

    // Token-bucket style check over a one second window; returns false when the
    // source address exceeded its handshake rate.
    static bool allow_handshake(HandshakeRate& rate,
                                std::chrono::steady_clock::time_point now,
                                size_t max_per_second = max_handshakes_per_ip_per_second);

    // Stats
    int socket_fd() const { return udp_fd_; }
    size_t active_connections() const;
    uint64_t total_packets_received() const { return total_packets_rx_; }
    uint64_t total_packets_sent() const { return total_packets_tx_; }

private:
    // Route a packet to the appropriate connection by CID
    Http3Connection* find_connection(const QuicConnectionId& dcid);

    // Handle an Initial with an unknown DCID: send Retry, drop or create.
    Http3Connection* accept_initial(std::span<const uint8_t> packet,
                                    const DecodedPacket& decoded,
                                    const sockaddr* local_addr, socklen_t local_addr_len,
                                    const sockaddr* remote_addr, socklen_t remote_addr_len,
                                    const std::string& peer_addr);
    void send_retry(const DecodedPacket& decoded, const sockaddr* remote_addr,
                    socklen_t remote_addr_len);

    // Create a new connection for an Initial packet
    Http3Connection* create_connection(const QuicConnectionId& scid,
                                         const QuicConnectionId& dcid,
                                         uint32_t version,
                                         const sockaddr* local_addr,
                                         socklen_t local_addr_len,
                                         const sockaddr* remote_addr,
                                         socklen_t remote_addr_len,
                                         const std::string& peer_addr,
                                         const QuicConnectionId* original_dcid = nullptr,
                                         std::span<const uint8_t> retry_token = {});

    // Remove a dead connection
    void remove_connection(const QuicConnectionId& cid);
    void register_connection_ids(Http3Connection* conn);

    // Clean up idle connections
    void cleanup_idle();

    Config config_;
    Http3Connection::RequestHandler handler_;

    int udp_fd_ = -1;
    std::shared_ptr<const QuicTlsCredentials> tls_credentials_;
    mutable std::mutex tls_mutex_;

    // Connection map: CID -> connection
    std::unordered_map<QuicConnectionId, std::unique_ptr<Http3Connection>,
                       QuicConnectionIdHash> connections_;
    std::unordered_map<QuicConnectionId, Http3Connection*,
                       QuicConnectionIdHash> cid_routes_;
    std::unordered_map<std::string, HandshakeRate> handshake_rates_;
    mutable std::mutex connections_mutex_;

    // Stats
    uint64_t total_packets_rx_ = 0;
    uint64_t total_packets_tx_ = 0;
};

} // namespace js
