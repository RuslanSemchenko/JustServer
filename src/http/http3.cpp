#include "http/http3.hpp"
#include "http3_internal.hpp"
#include "core/logger.hpp"

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <nghttp3/nghttp3.h>
#include <gnutls/gnutls.h>

#include <openssl/rand.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>
#include <unordered_set>

namespace js {

// === QuicConnectionId ===

bool QuicConnectionId::operator==(const QuicConnectionId& other) const {
    return len <= data.size() && other.len <= other.data.size() &&
           len == other.len && std::memcmp(data.data(), other.data.data(), len) == 0;
}

std::string QuicConnectionId::to_hex() const {
    if (len > data.size()) return {};
    std::string result;
    result.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        char buf[3];
        snprintf(buf, sizeof(buf), "%02x", data[i]);
        result += buf;
    }
    return result;
}

QuicConnectionId QuicConnectionId::generate(size_t length) {
    QuicConnectionId cid;
    cid.len = (length > cid.data.size()) ? cid.data.size() : length;
    if (cid.len > 0 && RAND_bytes(cid.data.data(), static_cast<int>(cid.len)) != 1) {
        cid.len = 0;
    }
    return cid;
}

size_t QuicConnectionIdHash::operator()(const QuicConnectionId& cid) const {
    // FNV-1a hash over the CID bytes
    size_t h = 14695981039346656037ULL;
    if (cid.len > cid.data.size()) return h;
    for (size_t i = 0; i < cid.len; ++i) {
        h ^= cid.data[i];
        h *= 1099511628211ULL;
    }
    return h;
}

// === Http3BodyBudget ===

Http3BodyBudget::Result Http3BodyBudget::reserve(size_t& connection_bytes,
                                                 std::atomic<size_t>& global_bytes,
                                                 size_t length) {
    if (length > max_connection_bytes ||
        connection_bytes > max_connection_bytes - length) {
        return Result::connection_limit;
    }
    size_t current = global_bytes.load(std::memory_order_relaxed);
    for (;;) {
        if (length > max_global_bytes || current > max_global_bytes - length) {
            return Result::global_limit;
        }
        if (global_bytes.compare_exchange_weak(current, current + length,
                                               std::memory_order_relaxed)) {
            break;
        }
    }
    connection_bytes += length;
    return Result::ok;
}

void Http3BodyBudget::release(size_t& connection_bytes,
                              std::atomic<size_t>& global_bytes, size_t length) {
    size_t amount = length < connection_bytes ? length : connection_bytes;
    if (amount == 0) return;
    connection_bytes -= amount;
    size_t current = global_bytes.load(std::memory_order_relaxed);
    for (;;) {
        size_t next = current > amount ? current - amount : 0;
        if (global_bytes.compare_exchange_weak(current, next,
                                               std::memory_order_relaxed)) {
            break;
        }
    }
}

// === Http3Connection ===

std::atomic<size_t>& Http3Connection::global_buffered_body_bytes() {
    static std::atomic<size_t> counter{0};
    return counter;
}

void Http3Connection::release_stream_body_budget(StreamContext& stream) {
    if (stream.accounted_body_bytes == 0) return;
    Http3BodyBudget::release(buffered_body_bytes_, global_buffered_body_bytes(),
                             stream.accounted_body_bytes);
    stream.accounted_body_bytes = 0;
}

Http3Connection::Http3Connection(RequestHandler handler, const QuicTransportParams& params,
                                 std::string client_ip)
    : handler_(std::move(handler)), params_(params), client_ip_(std::move(client_ip)) {

    conn_ref_ = std::make_unique<ngtcp2_crypto_conn_ref>();
    conn_ref_->get_conn = &Http3Connection::get_conn;
    conn_ref_->user_data = this;
}

Http3Connection::~Http3Connection() {
    for (auto& [stream_id, stream] : streams_) {
        (void)stream_id;
        release_stream_body_budget(stream);
    }
    streams_.clear();
    if (h3_conn_) {
        nghttp3_conn_del(h3_conn_);
        h3_conn_ = nullptr;
    }
    if (quic_conn_) {
        ngtcp2_conn_del(quic_conn_);
        quic_conn_ = nullptr;
    }
    if (tls_session_) {
        gnutls_deinit(tls_session_);
        tls_session_ = nullptr;
    }
}

ngtcp2_conn* Http3Connection::get_conn(ngtcp2_crypto_conn_ref* conn_ref) {
    auto* self = static_cast<Http3Connection*>(conn_ref->user_data);
    return self->quic_conn_;
}

bool Http3Connection::is_alive() const {
    return alive_;
}

bool Http3Connection::is_handshake_complete() const {
    return handshake_complete_;
}

// === Packet I/O ===

std::vector<Http3Connection::OutgoingPacket>
Http3Connection::process_input(std::span<const uint8_t> data,
                               const sockaddr* local_addr, socklen_t local_addr_len,
                               const sockaddr* remote_addr, socklen_t remote_addr_len) {
    if (!quic_conn_) return {};

    sockaddr_storage local_storage{};
    sockaddr_storage remote_storage{};
    socklen_t local_length = 0;
    socklen_t remote_length = 0;
    if (!copy_socket_address(local_storage, local_length, local_addr, local_addr_len) ||
        !copy_socket_address(remote_storage, remote_length, remote_addr, remote_addr_len)) {
        LOG_WARN("HTTP/3: received packet with invalid socket address");
        return {};
    }

    bytes_received_ += data.size();

    ngtcp2_path_storage path;
    ngtcp2_path_storage_init(
        &path, reinterpret_cast<ngtcp2_sockaddr*>(&local_storage), local_length,
        reinterpret_cast<ngtcp2_sockaddr*>(&remote_storage), remote_length, this);

    ngtcp2_pkt_info pi{};
    auto ts = get_timestamp_ns();

    int rv = ngtcp2_conn_read_pkt(quic_conn_, &path.path, &pi,
                                   data.data(), data.size(), ts);
    if (rv != 0) {
        // Writing packets after a failed read is unsafe: ngtcp2 may not have
        // installed any transmission keys yet (malformed Initial), so the only
        // allowed output is a terminal CONNECTION_CLOSE packet.
        return handle_read_error(rv);
    }

    return write_packets();
}

std::vector<Http3Connection::OutgoingPacket> Http3Connection::handle_read_error(int rv) {
    alive_ = false;

    // RFC 9000: these states must not emit any further packet. DROP_CONN and
    // RETRY additionally require silent discard of the connection state.
    if (rv == NGTCP2_ERR_DRAINING || rv == NGTCP2_ERR_CLOSING ||
        rv == NGTCP2_ERR_DROP_CONN || rv == NGTCP2_ERR_RETRY ||
        rv == NGTCP2_ERR_IDLE_CLOSE) {
        return {};
    }

    LOG_WARN("HTTP/3: ngtcp2_conn_read_pkt error: " +
             std::string(ngtcp2_strerror(rv)));

    if (ngtcp2_conn_in_closing_period(quic_conn_) ||
        ngtcp2_conn_in_draining_period(quic_conn_)) {
        return {};
    }

    ngtcp2_ccerr ccerr;
    ngtcp2_ccerr_default(&ccerr);
    ngtcp2_ccerr_set_liberr(&ccerr, rv, nullptr, 0);

    ngtcp2_path_storage ps;
    ngtcp2_path_storage_init(
        &ps, reinterpret_cast<ngtcp2_sockaddr*>(&local_address_), local_address_len_,
        reinterpret_cast<ngtcp2_sockaddr*>(&remote_address_), remote_address_len_, this);
    ngtcp2_pkt_info pi{};
    std::array<uint8_t, 1350> buf{};

    auto n = ngtcp2_conn_write_connection_close(quic_conn_, &ps.path, &pi, buf.data(),
                                                buf.size(), &ccerr, get_timestamp_ns());
    if (n <= 0) return {};

    OutgoingPacket pkt;
    pkt.data.assign(buf.begin(), buf.begin() + n);
    pkt.destination = remote_address_;
    pkt.address_length = remote_address_len_;
    bytes_sent_ += static_cast<uint64_t>(n);

    std::vector<OutgoingPacket> packets;
    packets.push_back(std::move(pkt));
    return packets;
}

std::vector<Http3Connection::OutgoingPacket> Http3Connection::write_packets() {
    std::vector<OutgoingPacket> packets;
    if (!quic_conn_) return packets;

    auto ts = get_timestamp_ns();
    std::array<uint8_t, 1350> buf{};

    for (;;) {
        ngtcp2_path_storage ps;
        ngtcp2_path_storage_init(
            &ps, reinterpret_cast<ngtcp2_sockaddr*>(&local_address_), local_address_len_,
            reinterpret_cast<ngtcp2_sockaddr*>(&remote_address_), remote_address_len_, this);
        ngtcp2_pkt_info pi{};

        // Write QUIC packets
        ngtcp2_ssize n;

        // Check if nghttp3 has data to send
        int64_t stream_id = -1;
        nghttp3_vec vec[16]{};
        nghttp3_ssize sveccnt = 0;
        int fin = 0;

        if (h3_conn_) {
            sveccnt = nghttp3_conn_writev_stream(h3_conn_, &stream_id,
                                                  &fin, vec, 16);
            if (sveccnt < 0) {
                sveccnt = 0;
                stream_id = -1;
            }
        }

        if (stream_id >= 0 && sveccnt > 0) {
            // Write stream data
            ngtcp2_vec nv[16];
            for (nghttp3_ssize i = 0; i < sveccnt; ++i) {
                nv[i].base = vec[i].base;
                nv[i].len = vec[i].len;
            }

            ngtcp2_ssize ndatalen;
            uint32_t flags = NGTCP2_WRITE_STREAM_FLAG_MORE;
            if (fin) flags |= NGTCP2_WRITE_STREAM_FLAG_FIN;

            n = ngtcp2_conn_writev_stream(quic_conn_, &ps.path, &pi,
                                           buf.data(), buf.size(),
                                           &ndatalen, flags,
                                           stream_id, nv,
                                           static_cast<size_t>(sveccnt), ts);

            if (n > 0 && ndatalen >= 0 && h3_conn_) {
                nghttp3_conn_add_write_offset(h3_conn_, stream_id,
                                               static_cast<uint64_t>(ndatalen));
            }
        } else {
            // Write QUIC control frames only
            n = ngtcp2_conn_write_pkt(quic_conn_, &ps.path, &pi,
                                       buf.data(), buf.size(), ts);
        }

        if (n < 0) {
            if (n == NGTCP2_ERR_WRITE_MORE) continue;
            break;
        }
        if (n == 0) break;

        OutgoingPacket pkt;
        pkt.data.assign(buf.begin(), buf.begin() + n);
        pkt.destination = remote_address_;
        pkt.address_length = remote_address_len_;
        bytes_sent_ += static_cast<uint64_t>(n);
        packets.push_back(std::move(pkt));
    }

    return packets;
}

std::vector<QuicConnectionId> Http3Connection::source_connection_ids() const {
    std::vector<QuicConnectionId> result;
    if (!quic_conn_) return result;

    size_t count = ngtcp2_conn_get_scid(quic_conn_, nullptr);
    std::vector<ngtcp2_cid> cids(count);
    if (count != 0) {
        count = ngtcp2_conn_get_scid(quic_conn_, cids.data());
        result.reserve(count);
        for (size_t i = 0; i < count; ++i) {
            QuicConnectionId cid;
            cid.len = cids[i].datalen;
            if (cid.len > 0 && cid.len <= cid.data.size()) {
                std::memcpy(cid.data.data(), cids[i].data, cid.len);
                result.push_back(cid);
            }
        }
    }
    return result;
}

std::vector<Http3Connection::OutgoingPacket> Http3Connection::on_timer() {
    if (!quic_conn_) return {};

    auto ts = get_timestamp_ns();
    if (ngtcp2_conn_get_expiry(quic_conn_) > ts) return {};
    int rv = ngtcp2_conn_handle_expiry(quic_conn_, ts);
    if (rv != 0) {
        LOG_WARN("HTTP/3: handle_expiry error: " + std::string(ngtcp2_strerror(rv)));
        alive_ = false;
        return {};
    }

    return write_packets();
}

std::chrono::milliseconds Http3Connection::next_timeout() const {
    if (!quic_conn_) return std::chrono::milliseconds(100);

    auto expiry = ngtcp2_conn_get_expiry(quic_conn_);
    auto now = get_timestamp_ns();

    if (expiry <= now) return std::chrono::milliseconds(0);

    auto diff = expiry - now;
    // ngtcp2 timestamps are in nanoseconds
    return std::chrono::milliseconds(static_cast<int64_t>(diff / 1000000));
}

// === QuicDispatcher ===

std::optional<QuicDispatcher::DecodedPacket> QuicDispatcher::decode_packet(
    std::span<const uint8_t> data, size_t short_dcid_length) {
    if (data.empty()) return std::nullopt;
    ngtcp2_version_cid version_cid{};
    int rv = ngtcp2_pkt_decode_version_cid(
        &version_cid, data.data(), data.size(), short_dcid_length);
    if (rv != 0 && rv != NGTCP2_ERR_VERSION_NEGOTIATION) return std::nullopt;
    if (version_cid.dcidlen > QuicConnectionId{}.data.size() ||
        version_cid.scidlen > QuicConnectionId{}.data.size()) {
        return std::nullopt;
    }

    DecodedPacket result;
    result.version = version_cid.version;
    result.dcid.len = version_cid.dcidlen;
    if (result.dcid.len > 0) {
        std::memcpy(result.dcid.data.data(), version_cid.dcid, result.dcid.len);
    }
    result.scid.len = version_cid.scidlen;
    if (result.scid.len > 0) {
        std::memcpy(result.scid.data.data(), version_cid.scid, result.scid.len);
    }

    // On the wire the long header is identified by the most significant bit of
    // the first byte; NGTCP2_PKT_FLAG_LONG_FORM only applies to a parsed header.
    if ((data[0] & 0x80) != 0) {
        ngtcp2_pkt_hd header{};
        auto header_length = ngtcp2_pkt_decode_hd_long(
            &header, data.data(), data.size());
        if (header_length < 0) return std::nullopt;
        result.initial = header.type == NGTCP2_PKT_INITIAL;
    }
    return result;
}

const QuicDispatcher::RetrySecret& QuicDispatcher::process_retry_secret() {
    static const RetrySecret secret = [] {
        RetrySecret value{};
        if (RAND_bytes(value.data(), static_cast<int>(value.size())) != 1) {
            std::abort();
        }
        return value;
    }();
    return secret;
}

std::vector<uint8_t> QuicDispatcher::generate_retry_token(
    const RetrySecret& secret, uint32_t version, const sockaddr* remote_addr,
    socklen_t remote_addr_len, const QuicConnectionId& retry_scid,
    const QuicConnectionId& original_dcid, uint64_t ts) {
    if (!remote_addr || remote_addr_len == 0 ||
        remote_addr_len > sizeof(sockaddr_storage) ||
        retry_scid.len == 0 || retry_scid.len > NGTCP2_MAX_CIDLEN ||
        original_dcid.len == 0 || original_dcid.len > NGTCP2_MAX_CIDLEN) {
        return {};
    }
    std::vector<uint8_t> token(NGTCP2_CRYPTO_MAX_RETRY_TOKENLEN);
    auto rscid = to_ngtcp2_cid(retry_scid);
    auto odcid = to_ngtcp2_cid(original_dcid);
    auto n = ngtcp2_crypto_generate_retry_token(
        token.data(), secret.data(), secret.size(), version,
        reinterpret_cast<const ngtcp2_sockaddr*>(remote_addr), remote_addr_len,
        &rscid, &odcid, ts);
    if (n <= 0 || static_cast<size_t>(n) > token.size()) return {};
    token.resize(static_cast<size_t>(n));
    return token;
}

std::optional<QuicConnectionId> QuicDispatcher::verify_retry_token(
    const RetrySecret& secret, std::span<const uint8_t> token, uint32_t version,
    const sockaddr* remote_addr, socklen_t remote_addr_len,
    const QuicConnectionId& dcid, uint64_t ts, std::chrono::nanoseconds ttl) {
    if (token.empty() || token.size() > NGTCP2_CRYPTO_MAX_RETRY_TOKENLEN ||
        token[0] != NGTCP2_CRYPTO_TOKEN_MAGIC_RETRY || !remote_addr ||
        remote_addr_len == 0 || remote_addr_len > sizeof(sockaddr_storage) ||
        dcid.len == 0 || dcid.len > NGTCP2_MAX_CIDLEN || ttl.count() <= 0) {
        return std::nullopt;
    }
    ngtcp2_cid odcid{};
    auto packet_dcid = to_ngtcp2_cid(dcid);
    if (ngtcp2_crypto_verify_retry_token(
            &odcid, token.data(), token.size(), secret.data(), secret.size(), version,
            reinterpret_cast<const ngtcp2_sockaddr*>(remote_addr), remote_addr_len,
            &packet_dcid, static_cast<ngtcp2_duration>(ttl.count()), ts) != 0) {
        return std::nullopt;
    }
    if (odcid.datalen == 0 || odcid.datalen > NGTCP2_MAX_CIDLEN) return std::nullopt;
    return from_ngtcp2_cid(&odcid);
}

QuicDispatcher::QuicDispatcher(Config config, Http3Connection::RequestHandler handler)
    : config_(std::move(config)), handler_(std::move(handler)) {
    (void)process_retry_secret();
}

QuicDispatcher::~QuicDispatcher() {
    if (udp_fd_ >= 0) {
        close(udp_fd_);
    }
    connections_.clear();
    cid_routes_.clear();
    tls_credentials_.reset();
}

bool QuicDispatcher::init() {
    if (udp_fd_ >= 0) return true;

    if (config_.tls_cert_path.empty() || config_.tls_key_path.empty()) {
        LOG_ERROR("HTTP/3: TLS certificate and key paths are required");
        return false;
    }
    if (!reload_tls_credentials()) {
        LOG_ERROR("HTTP/3: failed to load TLS credentials");
        return false;
    }

    if (config_.inherited_fd >= 0) {
        // UDP socket from systemd socket activation: already bound
        udp_fd_ = config_.inherited_fd;
        const int flags = fcntl(udp_fd_, F_GETFL);
        if (flags < 0 || fcntl(udp_fd_, F_SETFL, flags | O_NONBLOCK) < 0) {
            LOG_ERROR("HTTP/3: inherited UDP socket unusable: " + js::safe_strerror(errno));
            udp_fd_ = -1;
            tls_credentials_.reset();
            return false;
        }
        LOG_INFO("HTTP/3: using UDP socket from systemd (fd " + std::to_string(udp_fd_) + ")");
        return true;
    }

    udp_fd_ = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    if (udp_fd_ < 0) {
        LOG_ERROR("HTTP/3: Failed to create UDP socket: " + js::safe_strerror(errno));
        tls_credentials_.reset();
        return false;
    }

    // Allow address reuse
    int opt = 1;
    setsockopt(udp_fd_, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    setsockopt(udp_fd_, SOL_SOCKET, SO_REUSEPORT, &opt, sizeof(opt));

    // Set receive buffer size (larger for QUIC)
    int rcvbuf = 2 * 1024 * 1024; // 2 MB
    setsockopt(udp_fd_, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    // Bind
    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(config_.port);
    if (inet_pton(AF_INET, config_.bind_address.c_str(), &addr.sin_addr) <= 0) {
        LOG_ERROR("HTTP/3: Invalid bind address: " + config_.bind_address);
        close(udp_fd_);
        udp_fd_ = -1;
        tls_credentials_.reset();
        return false;
    }

    if (bind(udp_fd_, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0) {
        LOG_ERROR("HTTP/3: Failed to bind UDP: " + js::safe_strerror(errno));
        close(udp_fd_);
        udp_fd_ = -1;
        tls_credentials_.reset();
        return false;
    }

    LOG_INFO("HTTP/3: UDP listener on " + config_.bind_address + ":" +
             std::to_string(config_.port));
    return true;
}

int QuicDispatcher::process_packets() {
    if (udp_fd_ < 0) return 0;

    int count = 0;
    std::array<uint8_t, 65536> buf{};
    sockaddr_storage peer_addr{};
    sockaddr_storage local_addr{};
    socklen_t local_len = sizeof(local_addr);
    if (getsockname(udp_fd_, reinterpret_cast<sockaddr*>(&local_addr), &local_len) < 0) {
        LOG_ERROR("HTTP/3: getsockname failed: " + js::safe_strerror(errno));
        return 0;
    }

    for (int i = 0; i < 64; ++i) { // Process up to 64 packets per call
        socklen_t peer_len = sizeof(peer_addr);
        auto n = recvfrom(udp_fd_, buf.data(), buf.size(), 0,
                           reinterpret_cast<sockaddr*>(&peer_addr), &peer_len);

        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            LOG_WARN("HTTP/3: recvfrom error: " + js::safe_strerror(errno));
            break;
        }

        ++total_packets_rx_;
        ++count;

        // Get peer address string
        char ip_buf[INET6_ADDRSTRLEN]{};
        std::string peer_ip = "unknown";
        if (peer_addr.ss_family == AF_INET) {
            sockaddr_in address{};
            std::memcpy(&address, &peer_addr, sizeof(address));
            if (inet_ntop(AF_INET, &address.sin_addr, ip_buf, sizeof(ip_buf))) {
                peer_ip = ip_buf;
            }
        } else if (peer_addr.ss_family == AF_INET6) {
            sockaddr_in6 address{};
            std::memcpy(&address, &peer_addr, sizeof(address));
            if (inet_ntop(AF_INET6, &address.sin6_addr, ip_buf, sizeof(ip_buf))) {
                peer_ip = ip_buf;
            }
        }

        auto packet_cids = decode_packet(
            std::span<const uint8_t>(buf.data(), static_cast<size_t>(n)));
        if (!packet_cids) continue;

        // Find or create connection
        std::lock_guard lock(connections_mutex_);
        auto* conn = find_connection(packet_cids->dcid);

        if (!conn) {
            // New connection (must be an Initial packet)
            if (packet_cids->initial) {
                conn = accept_initial(
                    std::span<const uint8_t>(buf.data(), static_cast<size_t>(n)),
                    *packet_cids, reinterpret_cast<const sockaddr*>(&local_addr),
                    local_len, reinterpret_cast<const sockaddr*>(&peer_addr), peer_len,
                    peer_ip);
            }

            if (!conn) continue;
        }

        // Feed packet to connection
        auto replies = conn->process_input(
            std::span<const uint8_t>(buf.data(), static_cast<size_t>(n)),
            reinterpret_cast<const sockaddr*>(&local_addr), local_len,
            reinterpret_cast<const sockaddr*>(&peer_addr), peer_len);
        register_connection_ids(conn);

        // Send replies
        for (const auto& reply : replies) {
            auto sent = sendto(udp_fd_, reply.data.data(), reply.data.size(), 0,
                               reinterpret_cast<const sockaddr*>(&reply.destination),
                               reply.address_length);
            if (sent < 0 || static_cast<size_t>(sent) != reply.data.size()) {
                LOG_WARN("HTTP/3: failed to send QUIC reply: " +
                         js::safe_strerror(errno));
            } else {
                ++total_packets_tx_;
            }
        }
    }

    return count;
}

int QuicDispatcher::flush_output() {
    if (udp_fd_ < 0) return 0;

    // Iterate all connections and flush any pending output
    std::lock_guard lock(connections_mutex_);
    int count = 0;

    for (auto& [cid, conn] : connections_) {
        (void)cid;
        auto packets = conn->on_timer();
        for (const auto& packet : packets) {
            auto sent = sendto(udp_fd_, packet.data.data(), packet.data.size(), 0,
                               reinterpret_cast<const sockaddr*>(&packet.destination),
                               packet.address_length);
            if (sent < 0 || static_cast<size_t>(sent) != packet.data.size()) {
                LOG_WARN("HTTP/3: failed to send timer packet: " +
                         js::safe_strerror(errno));
            } else {
                ++total_packets_tx_;
                ++count;
            }
        }
    }

    return count;
}

void QuicDispatcher::tick() {
    cleanup_idle();
}

size_t QuicDispatcher::active_connections() const {
    std::lock_guard lock(connections_mutex_);
    return connections_.size();
}

Http3Connection* QuicDispatcher::find_connection(const QuicConnectionId& dcid) {
    auto it = cid_routes_.find(dcid);
    return it == cid_routes_.end() ? nullptr : it->second;
}

Http3Connection* QuicDispatcher::accept_initial(std::span<const uint8_t> packet,
                                                const DecodedPacket& decoded,
                                                const sockaddr* local_addr,
                                                socklen_t local_addr_len,
                                                const sockaddr* remote_addr,
                                                socklen_t remote_addr_len,
                                                const std::string& peer_addr) {
    ngtcp2_pkt_hd header{};
    // ngtcp2_accept() rejects non-Initial and undersized (< 1200 byte) packets.
    if (ngtcp2_accept(&header, packet.data(), packet.size()) != 0) return nullptr;
    std::span<const uint8_t> token;
    if (header.token && header.tokenlen > 0) {
        token = std::span<const uint8_t>(header.token, header.tokenlen);
    }

    if (!config_.require_retry) {
        return create_connection(decoded.scid, decoded.dcid, decoded.version, local_addr,
                                 local_addr_len, remote_addr, remote_addr_len, peer_addr);
    }

    if (token.empty()) {
        // Stateless: no connection object and no slot until the address is proven.
        send_retry(decoded, remote_addr, remote_addr_len);
        return nullptr;
    }

    auto original_dcid = verify_retry_token(process_retry_secret(), token, decoded.version,
                                            remote_addr, remote_addr_len, decoded.dcid,
                                            get_timestamp_ns());
    if (!original_dcid) {
        // Forged, foreign, expired or NEW_TOKEN-style token: drop silently.
        LOG_DEBUG("HTTP/3: dropping Initial with invalid token from " + peer_addr);
        return nullptr;
    }
    return create_connection(decoded.scid, decoded.dcid, decoded.version, local_addr,
                             local_addr_len, remote_addr, remote_addr_len, peer_addr,
                             &*original_dcid, token);
}

void QuicDispatcher::send_retry(const DecodedPacket& decoded, const sockaddr* remote_addr,
                                socklen_t remote_addr_len) {
    auto retry_scid = QuicConnectionId::generate(16);
    if (retry_scid.len != 16) return;
    auto token = generate_retry_token(process_retry_secret(), decoded.version, remote_addr,
                                      remote_addr_len, retry_scid, decoded.dcid,
                                      get_timestamp_ns());
    if (token.empty()) return;

    auto client_scid = to_ngtcp2_cid(decoded.scid);
    auto server_scid = to_ngtcp2_cid(retry_scid);
    auto odcid = to_ngtcp2_cid(decoded.dcid);
    std::array<uint8_t, 1200> buf{};
    auto n = ngtcp2_crypto_write_retry(buf.data(), buf.size(), decoded.version, &client_scid,
                                       &server_scid, &odcid, token.data(), token.size());
    if (n <= 0) return;
    auto sent = sendto(udp_fd_, buf.data(), static_cast<size_t>(n), 0, remote_addr,
                       remote_addr_len);
    if (sent < 0 || sent != n) {
        LOG_WARN("HTTP/3: failed to send Retry: " + js::safe_strerror(errno));
    } else {
        ++total_packets_tx_;
    }
}

Http3Connection* QuicDispatcher::create_connection(const QuicConnectionId& scid,
                                                      const QuicConnectionId& dcid,
                                                      uint32_t version,
                                                      const sockaddr* local_addr,
                                                      socklen_t local_addr_len,
                                                      const sockaddr* remote_addr,
                                                      socklen_t remote_addr_len,
                                                      const std::string& peer_addr,
                                                      const QuicConnectionId* original_dcid,
                                                      std::span<const uint8_t> retry_token) {
    if (connections_.size() >= config_.max_connections) {
        LOG_WARN("HTTP/3: Max connections reached, rejecting " + peer_addr);
        return nullptr;
    }

    // Bound the handshake rate per source address (also with Retry enabled).
    if (!allow_handshake(handshake_rates_[peer_addr],
                         std::chrono::steady_clock::now())) {
        LOG_WARN("HTTP/3: handshake rate limit reached for " + peer_addr);
        return nullptr;
    }

    auto conn = std::make_unique<Http3Connection>(handler_, config_.transport_params,
                                                  peer_addr);
    auto* ptr = conn.get();
    auto credentials = tls_credentials();
    int init_rv = original_dcid
        ? ptr->initialize(*original_dcid, scid, version, local_addr, local_addr_len,
                          remote_addr, remote_addr_len, std::move(credentials), &dcid,
                          retry_token)
        : ptr->initialize(dcid, scid, version, local_addr, local_addr_len,
                          remote_addr, remote_addr_len, std::move(credentials));
    if (init_rv != 0) {
        LOG_WARN("HTTP/3: failed to initialize connection from " + peer_addr);
        return nullptr;
    }

    // Keep ownership keyed by the original destination CID from the Initial.
    connections_[dcid] = std::move(conn);
    cid_routes_[dcid] = ptr;
    register_connection_ids(ptr);

    LOG_INFO("HTTP/3: New connection from " + peer_addr +
             " scid=" + scid.to_hex() + " dcid=" + dcid.to_hex());

    return ptr;
}

void QuicDispatcher::remove_connection(const QuicConnectionId& cid) {
    auto connection = connections_.find(cid);
    if (connection == connections_.end()) return;
    auto* ptr = connection->second.get();
    for (auto route = cid_routes_.begin(); route != cid_routes_.end();) {
        if (route->second == ptr) {
            route = cid_routes_.erase(route);
        } else {
            ++route;
        }
    }
    connections_.erase(connection);
}

void QuicDispatcher::register_connection_ids(Http3Connection* conn) {
    auto source_cids = conn->source_connection_ids();
    std::unordered_set<QuicConnectionId, QuicConnectionIdHash> active_cids(
        source_cids.begin(), source_cids.end());
    for (const auto& [owner_cid, owned_conn] : connections_) {
        if (owned_conn.get() == conn) {
            active_cids.insert(owner_cid);
            break;
        }
    }

    for (auto route = cid_routes_.begin(); route != cid_routes_.end();) {
        if (route->second == conn && !active_cids.contains(route->first)) {
            route = cid_routes_.erase(route);
        } else {
            ++route;
        }
    }
    for (const auto& cid : source_cids) {
        cid_routes_[cid] = conn;
    }
}

bool QuicDispatcher::allow_handshake(HandshakeRate& rate,
                                     std::chrono::steady_clock::time_point now,
                                     size_t max_per_second) {
    if (rate.count == 0 || now - rate.window_start >= std::chrono::seconds(1)) {
        rate.window_start = now;
        rate.count = 0;
    }
    if (rate.count >= max_per_second) return false;
    ++rate.count;
    return true;
}

void QuicDispatcher::cleanup_idle() {
    std::lock_guard lock(connections_mutex_);

    auto now = std::chrono::steady_clock::now();
    for (auto it = connections_.begin(); it != connections_.end(); ) {
        // Connections stuck in the handshake are released aggressively so that
        // unvalidated Initial packets cannot pin state for the idle timeout.
        bool handshake_expired = !it->second->is_handshake_complete() &&
                                 now - it->second->created_at() >= handshake_timeout;
        if (!it->second->is_alive() || handshake_expired) {
            LOG_DEBUG("HTTP/3: Cleaning up dead connection " + it->first.to_hex());
            auto* ptr = it->second.get();
            for (auto route = cid_routes_.begin(); route != cid_routes_.end();) {
                if (route->second == ptr) {
                    route = cid_routes_.erase(route);
                } else {
                    ++route;
                }
            }
            it = connections_.erase(it);
        } else {
            ++it;
        }
    }

    for (auto it = handshake_rates_.begin(); it != handshake_rates_.end(); ) {
        if (now - it->second.window_start >= std::chrono::seconds(1)) {
            it = handshake_rates_.erase(it);
        } else {
            ++it;
        }
    }
}

} // namespace js
