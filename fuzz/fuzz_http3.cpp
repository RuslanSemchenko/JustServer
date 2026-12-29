// HTTP/3 (QUIC) Fuzzer (libFuzzer)
//
// The harness drives the real server ingress path: a QuicDispatcher bound to a
// loopback UDP socket. Mutated datagrams are delivered through that socket, so
// they reach QuicDispatcher::process_packets() -> create_connection()/
// find_connection() -> Http3Connection::process_input() -> ngtcp2_conn_read_pkt.
//
// A throwaway self-signed certificate is generated with GnuTLS once per process
// into a private temporary directory; the files are unlinked immediately after
// the dispatcher has loaded them. Nothing is ever written to the repository.
//
// To get past header protection and packet decryption the harness also performs
// a real in-process QUIC handshake with an ngtcp2 client over the same loopback
// socket pair. Every input is replayed twice: once verbatim (Initial / routing /
// version negotiation paths) and once with its Destination Connection ID
// rewritten to the live, fully handshaken connection (keyed packet processing).
//
// PREREQUISITES. This harness exercises the production ingress path, and that
// path currently aborts on four defects it uncovered in src/http (all outside
// the scope of this file, see the audit notes):
//   1. initialize() never sets callbacks.update_key (also get_path_challenge_data
//      and version_negotiation) -> ngtcp2_conn_server_new() asserts/crashes for
//      every new connection.
//   2. process_input() calls write_packets() even after ngtcp2_conn_read_pkt()
//      failed -> conn_write_handshake_pkt() runs without Initial tx keys.
//   3. decode_packet() tests the raw first byte against NGTCP2_PKT_FLAG_LONG_FORM
//      (0x01, a parsed-header flag) instead of the wire bit 0x80, so real Initial
//      packets are usually not recognised as Initial.
//   4. initialize() passes original_dcid (the client's DCID) to
//      ngtcp2_conn_server_new() as the peer CID instead of dcid_ (the client's
//      SCID) -> initial_scid validation fails with ERR_TRANSPORT_PARAM.
// Until those are fixed the fuzzer stops on the first packet; with them fixed it
// runs clean and the in-process handshake completes (see the banner printed at
// startup).
//
// SEMANTIC SEAM. Every input is additionally interpreted as a sequence of
// stream chunks and fed straight into a fresh Http3Connection via
// enable_h3_without_quic()/feed_h3_stream(): nghttp3 with the production
// callbacks (header/data/end_stream -> request handler -> send_response), no
// QUIC and no encryption. Chunk format (repeated until input ends):
//   byte 0      : bits 0-1 stream (0: bidi 0, 1: bidi 4, 2: client control
//                 uni 2, 3: QPACK encoder uni 6), bit 7 FIN
//   bytes 1-2   : big-endian chunk length (clamped to the remaining input)
//   bytes 3..   : stream bytes
// fuzz/corpus/http3/h3_*.bin hold valid HTTP/3 requests in this format.
//
// Why the seam is needed: through the UDP path the HTTP/3 (nghttp3) layer sits
// behind QUIC packet protection. Mutated bytes cannot produce an AEAD tag that validates
// under the negotiated keys, so ngtcp2 discards them before any frame or
// nghttp3 callback runs. The handshake performed here exercises those callbacks
// once per process, but the fuzzer cannot steer them. Reaching them from
// mutated input would require either encrypting the mutated payload with the
// live connection keys (needs access to private ngtcp2 state) or the dedicated
// nghttp3-level entry point in Http3Connection used by the seam above.

#include "http/http3.hpp"
#include "http/http_parser.hpp"
#include "core/logger.hpp"

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_gnutls.h>
#include <gnutls/gnutls.h>
#include <gnutls/x509.h>
#include <openssl/rand.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <span>
#include <string>
#include <vector>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {

constexpr size_t max_input_size = 4096;
constexpr size_t routed_dcid_length = 16; // QuicDispatcher::decode_packet default
constexpr int maintenance_interval = 512;

uint64_t timestamp_ns() {
    auto now = std::chrono::steady_clock::now().time_since_epoch();
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());
}

void client_rand(uint8_t* dest, size_t destlen,
                 [[maybe_unused]] const ngtcp2_rand_ctx* rand_ctx) {
    if (RAND_bytes(dest, static_cast<int>(destlen)) != 1) std::abort();
}

int client_get_new_connection_id([[maybe_unused]] ngtcp2_conn* conn, ngtcp2_cid* cid,
                                 uint8_t* token, size_t cidlen,
                                 [[maybe_unused]] void* user_data) {
    if (cidlen > NGTCP2_MAX_CIDLEN ||
        RAND_bytes(cid->data, static_cast<int>(cidlen)) != 1 ||
        RAND_bytes(token, NGTCP2_STATELESS_RESET_TOKENLEN) != 1) {
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    cid->datalen = cidlen;
    return 0;
}

// Minimal self-signed certificate, generated in memory and spilled to a private
// temporary directory only because QuicDispatcher loads credentials from paths.
struct TemporaryCertificate {
    std::string directory;
    std::string cert_path;
    std::string key_path;
    bool valid = false;

    bool write_file(const std::string& path, const gnutls_datum_t& pem) const {
        FILE* file = std::fopen(path.c_str(), "wb");
        if (!file) return false;
        bool ok = std::fwrite(pem.data, 1, pem.size, file) == pem.size;
        return std::fclose(file) == 0 && ok;
    }

    bool generate() {
        std::array<char, 64> tmpl{};
        std::snprintf(tmpl.data(), tmpl.size(), "/tmp/js_fuzz_http3_XXXXXX");
        const char* dir = mkdtemp(tmpl.data());
        if (!dir) return false;
        directory = dir;
        cert_path = directory + "/cert.pem";
        key_path = directory + "/key.pem";

        gnutls_x509_privkey_t key = nullptr;
        gnutls_x509_crt_t crt = nullptr;
        gnutls_datum_t key_pem{}, cert_pem{};
        bool ok = false;

        if (gnutls_x509_privkey_init(&key) == GNUTLS_E_SUCCESS &&
            gnutls_x509_crt_init(&crt) == GNUTLS_E_SUCCESS &&
            gnutls_x509_privkey_generate(
                key, GNUTLS_PK_ECDSA,
                GNUTLS_CURVE_TO_BITS(GNUTLS_ECC_CURVE_SECP256R1), 0) ==
                GNUTLS_E_SUCCESS) {
            auto now = static_cast<time_t>(1700000000);
            const unsigned char serial[] = {0x01};
            ok = gnutls_x509_crt_set_version(crt, 3) == GNUTLS_E_SUCCESS &&
                 gnutls_x509_crt_set_serial(crt, serial, sizeof(serial)) ==
                     GNUTLS_E_SUCCESS &&
                 gnutls_x509_crt_set_activation_time(crt, now) == GNUTLS_E_SUCCESS &&
                 gnutls_x509_crt_set_expiration_time(crt, now + 315360000) ==
                     GNUTLS_E_SUCCESS &&
                 gnutls_x509_crt_set_dn_by_oid(crt, GNUTLS_OID_X520_COMMON_NAME, 0,
                                               "localhost", 9) == GNUTLS_E_SUCCESS &&
                 gnutls_x509_crt_set_key(crt, key) == GNUTLS_E_SUCCESS &&
                 gnutls_x509_crt_sign2(crt, crt, key, GNUTLS_DIG_SHA256, 0) ==
                     GNUTLS_E_SUCCESS &&
                 gnutls_x509_privkey_export2(key, GNUTLS_X509_FMT_PEM, &key_pem) ==
                     GNUTLS_E_SUCCESS &&
                 gnutls_x509_crt_export2(crt, GNUTLS_X509_FMT_PEM, &cert_pem) ==
                     GNUTLS_E_SUCCESS &&
                 write_file(cert_path, cert_pem) && write_file(key_path, key_pem);
        }

        if (cert_pem.data) gnutls_free(cert_pem.data);
        if (key_pem.data) gnutls_free(key_pem.data);
        if (crt) gnutls_x509_crt_deinit(crt);
        if (key) gnutls_x509_privkey_deinit(key);
        valid = ok;
        return ok;
    }

    // The credentials live in the dispatcher after init(); the files on disk are
    // no longer needed and must not survive the process.
    void remove() const {
        if (directory.empty()) return;
        unlink(cert_path.c_str());
        unlink(key_path.c_str());
        rmdir(directory.c_str());
    }
};

// An ngtcp2 client used once, at startup, to bring one server connection to a
// completed handshake so that mutated packets hit the keyed processing path.
class HandshakeClient {
public:
    ~HandshakeClient() {
        if (conn_) ngtcp2_conn_del(conn_);
        if (session_) gnutls_deinit(session_);
        if (credentials_) gnutls_certificate_free_credentials(credentials_);
        if (fd_ >= 0) close(fd_);
    }

    bool start(const sockaddr_in& server_addr, const js::QuicConnectionId& dcid) {
        server_addr_ = server_addr;

        fd_ = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
        if (fd_ < 0) return false;
        sockaddr_in local{};
        local.sin_family = AF_INET;
        local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (bind(fd_, reinterpret_cast<sockaddr*>(&local), sizeof(local)) < 0) return false;
        socklen_t local_len = sizeof(local_addr_);
        if (getsockname(fd_, reinterpret_cast<sockaddr*>(&local_addr_), &local_len) < 0) {
            return false;
        }

        if (gnutls_certificate_allocate_credentials(&credentials_) != GNUTLS_E_SUCCESS ||
            gnutls_init(&session_, GNUTLS_CLIENT) != GNUTLS_E_SUCCESS ||
            gnutls_priority_set_direct(session_, "NORMAL:-VERS-ALL:+VERS-TLS1.3",
                                       nullptr) != GNUTLS_E_SUCCESS ||
            gnutls_credentials_set(session_, GNUTLS_CRD_CERTIFICATE, credentials_) !=
                GNUTLS_E_SUCCESS ||
            ngtcp2_crypto_gnutls_configure_client_session(session_) != 0) {
            return false;
        }
        const gnutls_datum_t alpn{
            reinterpret_cast<unsigned char*>(const_cast<char*>("h3")), 2};
        if (gnutls_alpn_set_protocols(session_, &alpn, 1, 0) != GNUTLS_E_SUCCESS ||
            gnutls_server_name_set(session_, GNUTLS_NAME_DNS, "localhost", 9) !=
                GNUTLS_E_SUCCESS) {
            return false;
        }

        conn_ref_ = std::make_unique<ngtcp2_crypto_conn_ref>();
        conn_ref_->get_conn = &HandshakeClient::get_conn;
        conn_ref_->user_data = this;
        gnutls_session_set_ptr(session_, conn_ref_.get());

        ngtcp2_callbacks callbacks{};
        callbacks.client_initial = ngtcp2_crypto_client_initial_cb;
        callbacks.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
        callbacks.encrypt = ngtcp2_crypto_encrypt_cb;
        callbacks.decrypt = ngtcp2_crypto_decrypt_cb;
        callbacks.hp_mask = ngtcp2_crypto_hp_mask_cb;
        callbacks.recv_retry = ngtcp2_crypto_recv_retry_cb;
        callbacks.update_key = ngtcp2_crypto_update_key_cb;
        callbacks.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
        callbacks.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
        callbacks.get_path_challenge_data = ngtcp2_crypto_get_path_challenge_data_cb;
        callbacks.version_negotiation = ngtcp2_crypto_version_negotiation_cb;
        callbacks.rand = &client_rand;
        callbacks.get_new_connection_id = &client_get_new_connection_id;

        ngtcp2_settings settings;
        ngtcp2_settings_default(&settings);
        settings.initial_ts = timestamp_ns();

        ngtcp2_transport_params params;
        ngtcp2_transport_params_default(&params);
        params.initial_max_data = 1048576;
        params.initial_max_stream_data_bidi_local = 262144;
        params.initial_max_stream_data_bidi_remote = 262144;
        params.initial_max_stream_data_uni = 262144;
        params.initial_max_streams_bidi = 8;
        params.initial_max_streams_uni = 8;
        params.max_idle_timeout = 30ULL * NGTCP2_SECONDS;
        params.active_connection_id_limit = 2;

        ngtcp2_cid server_cid{};
        server_cid.datalen = dcid.len;
        std::memcpy(server_cid.data, dcid.data.data(), dcid.len);
        ngtcp2_cid client_cid{};
        client_cid.datalen = 8;
        if (RAND_bytes(client_cid.data, 8) != 1) return false;

        ngtcp2_path path{};
        path.local.addr = reinterpret_cast<ngtcp2_sockaddr*>(&local_addr_);
        path.local.addrlen = sizeof(local_addr_);
        path.remote.addr = reinterpret_cast<ngtcp2_sockaddr*>(&server_addr_);
        path.remote.addrlen = sizeof(server_addr_);

        if (ngtcp2_conn_client_new(&conn_, &server_cid, &client_cid, &path,
                                   NGTCP2_PROTO_VER_V1, &callbacks, &settings,
                                   &params, nullptr, this) != 0) {
            return false;
        }
        ngtcp2_conn_set_tls_native_handle(conn_, session_);
        return true;
    }

    // Returns true once the client reports a completed handshake.
    bool pump(js::QuicDispatcher& dispatcher) {
        if (!conn_) return false;
        std::array<uint8_t, 1452> buf{};
        for (int round = 0; round < 32 && !handshake_done(); ++round) {
            for (;;) {
                ngtcp2_path_storage ps;
                ngtcp2_path_storage_zero(&ps);
                ngtcp2_pkt_info pi{};
                auto n = ngtcp2_conn_write_pkt(conn_, &ps.path, &pi, buf.data(),
                                               buf.size(), timestamp_ns());
                if (n <= 0) break;
                sendto(fd_, buf.data(), static_cast<size_t>(n), 0,
                       reinterpret_cast<const sockaddr*>(&server_addr_),
                       sizeof(server_addr_));
            }
            dispatcher.process_packets();
            read_replies();
        }
        return handshake_done();
    }

    bool handshake_done() const {
        return conn_ && ngtcp2_conn_get_handshake_completed(conn_) != 0;
    }

    // Drop whatever the server sent back; keeps the socket buffer bounded.
    void drain() {
        std::array<uint8_t, 2048> buf{};
        for (int i = 0; i < 64; ++i) {
            auto n = recvfrom(fd_, buf.data(), buf.size(), 0, nullptr, nullptr);
            if (n < 0) break;
        }
    }

private:
    static ngtcp2_conn* get_conn(ngtcp2_crypto_conn_ref* conn_ref) {
        return static_cast<HandshakeClient*>(conn_ref->user_data)->conn_;
    }

    void read_replies() {
        std::array<uint8_t, 2048> buf{};
        for (int i = 0; i < 64; ++i) {
            sockaddr_in from{};
            socklen_t from_len = sizeof(from);
            auto n = recvfrom(fd_, buf.data(), buf.size(), 0,
                              reinterpret_cast<sockaddr*>(&from), &from_len);
            if (n < 0) break;
            ngtcp2_path path{};
            path.local.addr = reinterpret_cast<ngtcp2_sockaddr*>(&local_addr_);
            path.local.addrlen = sizeof(local_addr_);
            path.remote.addr = reinterpret_cast<ngtcp2_sockaddr*>(&server_addr_);
            path.remote.addrlen = sizeof(server_addr_);
            ngtcp2_pkt_info pi{};
            ngtcp2_conn_read_pkt(conn_, &path, &pi, buf.data(),
                                 static_cast<size_t>(n), timestamp_ns());
        }
    }

    int fd_ = -1;
    sockaddr_in local_addr_{};
    sockaddr_in server_addr_{};
    ngtcp2_conn* conn_ = nullptr;
    gnutls_session_t session_ = nullptr;
    gnutls_certificate_credentials_t credentials_ = nullptr;
    std::unique_ptr<ngtcp2_crypto_conn_ref> conn_ref_;
};

// Process-wide fuzzing environment: one dispatcher, one injector socket and one
// handshaken connection. Built lazily on the first input.
class Environment {
public:
    bool ready() const { return ready_; }
    bool handshaken() const { return handshaken_; }
    const js::QuicConnectionId& live_dcid() const { return live_dcid_; }

    static Environment& instance() {
        static Environment env;
        return env;
    }

    void send(const uint8_t* data, size_t size) {
        if (!ready_) return;
        sendto(injector_fd_, data, size, 0,
               reinterpret_cast<const sockaddr*>(&server_addr_), sizeof(server_addr_));
    }

    void pump() {
        if (!ready_) return;
        dispatcher_->process_packets();
        drain_injector();
        client_.drain();
        if (++iterations_ % maintenance_interval == 0) {
            dispatcher_->tick();
            if (dispatcher_->active_connections() == 0) {
                handshaken_ = false;
            }
        }
    }

private:
    Environment() { ready_ = setup(); }

    bool setup() {
        js::Logger::instance().set_level(js::LogLevel::ERROR);
        if (gnutls_global_init() != GNUTLS_E_SUCCESS) return false;
        if (!certificate_.generate()) return false;

        js::QuicDispatcher::Config config;
        config.port = 0; // ephemeral loopback port, nothing is exposed outside
        config.bind_address = "127.0.0.1";
        config.max_connections = 64;
        config.tls_cert_path = certificate_.cert_path;
        config.tls_key_path = certificate_.key_path;

        dispatcher_ = std::make_unique<js::QuicDispatcher>(
            config, [](const js::HttpRequest&, const std::string&) {
                return js::HttpResponse::make_error(200, "OK");
            });
        bool initialized = dispatcher_->init();
        certificate_.remove();
        if (!initialized) return false;

        socklen_t len = sizeof(server_addr_);
        if (getsockname(dispatcher_->socket_fd(),
                        reinterpret_cast<sockaddr*>(&server_addr_), &len) < 0) {
            return false;
        }
        server_addr_.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

        injector_fd_ = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
        if (injector_fd_ < 0) return false;
        sockaddr_in injector_addr{};
        injector_addr.sin_family = AF_INET;
        injector_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (bind(injector_fd_, reinterpret_cast<sockaddr*>(&injector_addr),
                 sizeof(injector_addr)) < 0) {
            return false;
        }

        live_dcid_ = js::QuicConnectionId::generate(routed_dcid_length);
        if (live_dcid_.len != routed_dcid_length) return false;
        handshaken_ = client_.start(server_addr_, live_dcid_) &&
                      client_.pump(*dispatcher_);
        std::fprintf(stderr, "INFO: fuzz_http3 dispatcher ready, in-process handshake %s\n",
                     handshaken_ ? "completed" : "FAILED (keyed paths unreachable)");
        return true;
    }

    // The injector socket may receive stateless replies; discard them.
    void drain_injector() {
        std::array<uint8_t, 2048> buf{};
        for (int i = 0; i < 64; ++i) {
            auto n = recvfrom(injector_fd_, buf.data(), buf.size(), 0, nullptr, nullptr);
            if (n < 0) break;
        }
    }

    TemporaryCertificate certificate_;
    std::unique_ptr<js::QuicDispatcher> dispatcher_;
    HandshakeClient client_;
    sockaddr_in server_addr_{};
    int injector_fd_ = -1;
    js::QuicConnectionId live_dcid_;
    bool ready_ = false;
    bool handshaken_ = false;
    uint64_t iterations_ = 0;
};

// Rewrite the Destination Connection ID so that the dispatcher routes the packet
// to the handshaken connection instead of treating it as a new Initial.
bool route_to_live_connection(std::span<uint8_t> packet,
                              const js::QuicConnectionId& dcid) {
    if (packet.empty()) return false;
    if ((packet[0] & 0x80) != 0) {
        // Long header: flags(1) version(4) dcidlen(1) dcid...
        if (packet.size() < 6 + dcid.len) return false;
        packet[5] = static_cast<uint8_t>(dcid.len);
        std::memcpy(packet.data() + 6, dcid.data.data(), dcid.len);
        return true;
    }
    if (packet.size() < 1 + dcid.len) return false;
    std::memcpy(packet.data() + 1, dcid.data.data(), dcid.len);
    return true;
}

void run_semantic_seam(const uint8_t* data, size_t size) {
    static constexpr int64_t stream_ids[4] = {0, 4, 2, 6};
    js::QuicTransportParams params;
    params.max_request_size_bytes = 1024; // reach the 413 path with small inputs
    js::Http3Connection conn(
        [](const js::HttpRequest& request, const std::string&) {
            auto response = js::HttpResponse::make_error(200, "OK");
            response.body = request.path + "\n" + request.body;
            return response;
        },
        params, "127.0.0.1");
    if (conn.enable_h3_without_quic() != 0) return;

    size_t offset = 0;
    while (size - offset >= 3) {
        uint8_t selector = data[offset];
        size_t length = (static_cast<size_t>(data[offset + 1]) << 8) | data[offset + 2];
        offset += 3;
        if (length > size - offset) length = size - offset;
        int rv = conn.feed_h3_stream(stream_ids[selector & 0x3],
                                     std::span<const uint8_t>(data + offset, length),
                                     (selector & 0x80) != 0);
        offset += length;
        if (rv != 0) break; // nghttp3 treats this as a connection error
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0 || size > max_input_size) return 0;

    // Keep exercising the cheap, pure decoder on every input.
    auto packet = js::QuicDispatcher::decode_packet(std::span<const uint8_t>(data, size));
    if (packet) {
        (void)packet->dcid.to_hex();
        (void)packet->scid.to_hex();
        (void)js::QuicConnectionIdHash{}(packet->dcid);
        (void)packet->initial;
    }

    // 0) HTTP/3 semantics without QUIC protection.
    run_semantic_seam(data, size);

    auto& env = Environment::instance();
    if (!env.ready()) return 0;

    // 1) Verbatim: routing, version negotiation and new-connection paths.
    env.send(data, size);

    // 2) Routed to the live connection: header protection and packet decryption.
    if (env.handshaken()) {
        std::array<uint8_t, max_input_size> routed{};
        std::memcpy(routed.data(), data, size);
        if (route_to_live_connection(std::span<uint8_t>(routed.data(), size),
                                     env.live_dcid())) {
            env.send(routed.data(), size);
        }
    }

    env.pump();
    return 0;
}
