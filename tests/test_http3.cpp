#include "http/http3.hpp"

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_gnutls.h>
#include <gnutls/gnutls.h>
#include <gnutls/x509.h>
#include <openssl/evp.h>
#include <openssl/ocsp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

namespace {

void run_http3_body_budget_tests() {
    using js::Http3BodyBudget;

    std::atomic<size_t> global{0};
    size_t connection = 0;

    assert(Http3BodyBudget::reserve(connection, global, 1024) ==
           Http3BodyBudget::Result::ok);
    assert(connection == 1024);
    assert(global.load() == 1024);

    // Per-connection quota is enforced before the global one and leaves the
    // counters untouched on failure.
    assert(Http3BodyBudget::reserve(connection, global,
                                    Http3BodyBudget::max_connection_bytes) ==
           Http3BodyBudget::Result::connection_limit);
    assert(connection == 1024);
    assert(global.load() == 1024);

    Http3BodyBudget::release(connection, global, 1024);
    assert(connection == 0);
    assert(global.load() == 0);

    // Releasing more than reserved must not underflow either counter.
    Http3BodyBudget::release(connection, global, 4096);
    assert(connection == 0);
    assert(global.load() == 0);

    // Many connections, each below its own quota, still hit the global cap.
    size_t connections[Http3BodyBudget::max_global_bytes /
                       Http3BodyBudget::max_connection_bytes]{};
    const size_t connection_count =
        sizeof(connections) / sizeof(connections[0]);
    for (size_t i = 0; i < connection_count; ++i) {
        assert(Http3BodyBudget::reserve(connections[i], global,
                                        Http3BodyBudget::max_connection_bytes) ==
               Http3BodyBudget::Result::ok);
    }
    assert(global.load() == Http3BodyBudget::max_global_bytes);

    size_t extra = 0;
    assert(Http3BodyBudget::reserve(extra, global, 1) ==
           Http3BodyBudget::Result::global_limit);
    assert(extra == 0);

    for (size_t i = 0; i < connection_count; ++i) {
        Http3BodyBudget::release(connections[i], global,
                                 Http3BodyBudget::max_connection_bytes);
    }
    assert(global.load() == 0);

    std::cout << "  [PASS] HTTP/3 aggregate request body budget\n";
}

void run_http3_handshake_rate_tests() {
    js::QuicDispatcher::HandshakeRate rate;
    auto now = std::chrono::steady_clock::now();

    assert(js::QuicDispatcher::allow_handshake(rate, now, 2));
    assert(js::QuicDispatcher::allow_handshake(rate, now, 2));
    assert(!js::QuicDispatcher::allow_handshake(rate, now, 2));
    assert(!js::QuicDispatcher::allow_handshake(rate, now + std::chrono::milliseconds(999), 2));

    // The window rolls over after one second.
    assert(js::QuicDispatcher::allow_handshake(rate, now + std::chrono::seconds(1), 2));

    std::cout << "  [PASS] HTTP/3 per-address handshake rate limit\n";
}

// === In-process QUIC handshake regression test ===
//
// Drives a real ngtcp2 client against a QuicDispatcher bound to an ephemeral
// loopback port. This is the only way to cover the ingress path end to end:
// the mandatory ngtcp2 callbacks, the wire long-form bit in decode_packet(),
// the peer connection ID passed to ngtcp2_conn_server_new() and the nanosecond
// units of max_idle_timeout. Nothing ever leaves the loopback interface and the
// throwaway certificate is unlinked as soon as the dispatcher has loaded it.

uint64_t test_timestamp_ns() {
    auto now = std::chrono::steady_clock::now().time_since_epoch();
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());
}

void test_rand(uint8_t* dest, size_t destlen,
               [[maybe_unused]] const ngtcp2_rand_ctx* rand_ctx) {
    if (RAND_bytes(dest, static_cast<int>(destlen)) != 1) std::abort();
}

int test_get_new_connection_id([[maybe_unused]] ngtcp2_conn* conn, ngtcp2_cid* cid,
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

struct TemporaryCertificate {
    std::string directory;
    std::string cert_path;
    std::string key_path;

    bool write_file(const std::string& path, const gnutls_datum_t& pem) const {
        FILE* file = std::fopen(path.c_str(), "wb");
        if (!file) return false;
        bool ok = std::fwrite(pem.data, 1, pem.size, file) == pem.size;
        return std::fclose(file) == 0 && ok;
    }

    bool generate(const std::string& common_name = "localhost") {
        std::array<char, 64> name{};
        std::snprintf(name.data(), name.size(), "/tmp/js_test_http3_XXXXXX");
        const char* dir = mkdtemp(name.data());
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
                 gnutls_x509_crt_set_dn_by_oid(
                     crt, GNUTLS_OID_X520_COMMON_NAME, 0, common_name.data(),
                     static_cast<unsigned>(common_name.size())) == GNUTLS_E_SUCCESS &&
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
        return ok;
    }

    // The credentials live inside the dispatcher after init(); no key material
    // must ever survive the test process, let alone reach the repository.
    void remove() const {
        if (directory.empty()) return;
        unlink(cert_path.c_str());
        unlink(key_path.c_str());
        rmdir(directory.c_str());
    }
};

class TestClient {
public:
    ~TestClient() {
        if (conn_) ngtcp2_conn_del(conn_);
        if (session_) gnutls_deinit(session_);
        if (credentials_) gnutls_certificate_free_credentials(credentials_);
        if (fd_ >= 0) close(fd_);
    }

    bool start(const sockaddr_in& server_addr, const js::QuicConnectionId& dcid,
               const char* server_name = "localhost", bool request_ocsp = false) {
        server_addr_ = server_addr;

        fd_ = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
        if (fd_ < 0) return false;
        sockaddr_in local{};
        local.sin_family = AF_INET;
        local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (bind(fd_, reinterpret_cast<sockaddr*>(&local), sizeof(local)) < 0) {
            return false;
        }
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
            (server_name &&
             gnutls_server_name_set(session_, GNUTLS_NAME_DNS, server_name,
                                    std::strlen(server_name)) != GNUTLS_E_SUCCESS) ||
            (request_ocsp && gnutls_ocsp_status_request_enable_client(
                                 session_, nullptr, 0, nullptr) != GNUTLS_E_SUCCESS)) {
            return false;
        }

        conn_ref_ = std::make_unique<ngtcp2_crypto_conn_ref>();
        conn_ref_->get_conn = &TestClient::get_conn;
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
        callbacks.rand = &test_rand;
        callbacks.get_new_connection_id = &test_get_new_connection_id;

        ngtcp2_settings settings;
        ngtcp2_settings_default(&settings);
        settings.initial_ts = test_timestamp_ns();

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

    // Writes one datagram without sending it; used to inspect the real Initial.
    std::vector<uint8_t> peek_initial() {
        std::array<uint8_t, 1452> buf{};
        ngtcp2_path_storage ps;
        ngtcp2_path_storage_zero(&ps);
        ngtcp2_pkt_info pi{};
        auto n = ngtcp2_conn_write_pkt(conn_, &ps.path, &pi, buf.data(), buf.size(),
                                       test_timestamp_ns());
        if (n <= 0) return {};
        pending_.assign(buf.begin(), buf.begin() + n);
        return pending_;
    }

    // Sends the datagram captured by peek_initial() without reading replies.
    void send_pending() {
        if (pending_.empty()) return;
        send_datagram(pending_.data(), pending_.size());
        pending_.clear();
    }

    bool pump(js::QuicDispatcher& dispatcher) {
        std::array<uint8_t, 1452> buf{};
        for (int round = 0; round < 32 && !handshake_done(); ++round) {
            if (!pending_.empty()) {
                send_datagram(pending_.data(), pending_.size());
                pending_.clear();
            }
            for (;;) {
                ngtcp2_path_storage ps;
                ngtcp2_path_storage_zero(&ps);
                ngtcp2_pkt_info pi{};
                auto n = ngtcp2_conn_write_pkt(conn_, &ps.path, &pi, buf.data(),
                                               buf.size(), test_timestamp_ns());
                if (n <= 0) break;
                send_datagram(buf.data(), static_cast<size_t>(n));
            }
            dispatcher.process_packets();
            read_replies();
        }
        return handshake_done();
    }

    bool handshake_done() const {
        return conn_ && ngtcp2_conn_get_handshake_completed(conn_) != 0;
    }

    // Common name of the leaf certificate presented by the server.
    std::string peer_common_name() const {
        unsigned int count = 0;
        const gnutls_datum_t* peers = gnutls_certificate_get_peers(session_, &count);
        if (!peers || count == 0) return {};
        gnutls_x509_crt_t crt = nullptr;
        std::string result;
        if (gnutls_x509_crt_init(&crt) == GNUTLS_E_SUCCESS &&
            gnutls_x509_crt_import(crt, &peers[0], GNUTLS_X509_FMT_DER) ==
                GNUTLS_E_SUCCESS) {
            std::array<char, 256> cn{};
            size_t size = cn.size();
            if (gnutls_x509_crt_get_dn_by_oid(crt, GNUTLS_OID_X520_COMMON_NAME, 0, 0,
                                              cn.data(), &size) == GNUTLS_E_SUCCESS) {
                result.assign(cn.data(), strnlen(cn.data(), cn.size()));
            }
        }
        if (crt) gnutls_x509_crt_deinit(crt);
        return result;
    }

    std::string stapled_ocsp() const {
        gnutls_datum_t response{};
        if (gnutls_ocsp_status_request_get(session_, &response) != GNUTLS_E_SUCCESS) {
            return {};
        }
        return std::string(reinterpret_cast<const char*>(response.data), response.size);
    }

    unsigned int session_flags() const { return gnutls_session_get_flags(session_); }

private:
    static ngtcp2_conn* get_conn(ngtcp2_crypto_conn_ref* conn_ref) {
        return static_cast<TestClient*>(conn_ref->user_data)->conn_;
    }

    void send_datagram(const uint8_t* data, size_t size) {
        auto sent = sendto(fd_, data, size, 0,
                           reinterpret_cast<const sockaddr*>(&server_addr_),
                           sizeof(server_addr_));
        (void)sent;
    }

    void read_replies() {
        std::array<uint8_t, 2048> buf{};
        for (int i = 0; i < 64; ++i) {
            auto n = recvfrom(fd_, buf.data(), buf.size(), 0, nullptr, nullptr);
            if (n < 0) break;
            ngtcp2_path path{};
            path.local.addr = reinterpret_cast<ngtcp2_sockaddr*>(&local_addr_);
            path.local.addrlen = sizeof(local_addr_);
            path.remote.addr = reinterpret_cast<ngtcp2_sockaddr*>(&server_addr_);
            path.remote.addrlen = sizeof(server_addr_);
            ngtcp2_pkt_info pi{};
            ngtcp2_conn_read_pkt(conn_, &path, &pi, buf.data(),
                                 static_cast<size_t>(n), test_timestamp_ns());
        }
    }

    int fd_ = -1;
    sockaddr_in local_addr_{};
    sockaddr_in server_addr_{};
    ngtcp2_conn* conn_ = nullptr;
    gnutls_session_t session_ = nullptr;
    gnutls_certificate_credentials_t credentials_ = nullptr;
    std::unique_ptr<ngtcp2_crypto_conn_ref> conn_ref_;
    std::vector<uint8_t> pending_;
};

// A syntactically valid Initial long header whose protected payload is garbage:
// ngtcp2_conn_read_pkt() must fail and the connection must not stay alive.
std::vector<uint8_t> make_corrupt_initial(const js::QuicConnectionId& dcid,
                                          const std::vector<uint8_t>& token = {}) {
    std::vector<uint8_t> packet;
    packet.push_back(0xc0); // long form, fixed bit, Initial, 1 byte packet number
    const uint32_t version = NGTCP2_PROTO_VER_V1;
    for (int shift = 24; shift >= 0; shift -= 8) {
        packet.push_back(static_cast<uint8_t>((version >> shift) & 0xff));
    }
    packet.push_back(static_cast<uint8_t>(dcid.len));
    packet.insert(packet.end(), dcid.data.begin(), dcid.data.begin() + dcid.len);
    packet.push_back(8); // SCID length
    for (int i = 0; i < 8; ++i) packet.push_back(static_cast<uint8_t>(0xa0 + i));
    assert(token.size() < 64);
    packet.push_back(static_cast<uint8_t>(token.size())); // token length (1 byte varint)
    packet.insert(packet.end(), token.begin(), token.end());
    packet.push_back(0x44); // length (varint, 2 bytes) ...
    packet.push_back(0xd0); // ... = 1232
    packet.resize(packet.size() + 1232, 0x5a);
    return packet;
}

// The fuzzing seam must drive the production nghttp3 callbacks end to end.
void run_http3_semantic_seam_tests() {
    const std::vector<uint8_t> control{0x00, 0x04, 0x00}; // control stream, SETTINGS
    // HEADERS: QPACK prefix, :method GET, :path /, :scheme https,
    // :authority localhost (literal with static name reference).
    std::vector<uint8_t> get{0x01, 0x10, 0x00, 0x00, 0xd1, 0xc1, 0xd7, 0x50, 0x09};
    const std::string authority = "localhost";
    get.insert(get.end(), authority.begin(), authority.end());
    std::vector<uint8_t> post_body = get;
    post_body[4] = 0xd4; // :method POST
    const std::vector<uint8_t> data_frame{0x00, 0x05, 'h', 'e', 'l', 'l', 'o'};
    post_body.insert(post_body.end(), data_frame.begin(), data_frame.end());

    std::vector<std::string> seen;
    js::QuicTransportParams params;
    params.max_request_size_bytes = 4;
    js::Http3Connection conn(
        [&seen](const js::HttpRequest& request, const std::string&) {
            seen.push_back(request.method_str + " " + request.path + " " +
                           request.headers.at("Host") + " " + request.body);
            return js::HttpResponse::make_error(200, "OK");
        },
        params, "127.0.0.1");
    assert(conn.enable_h3_without_quic() == 0);
    assert(conn.enable_h3_without_quic() != 0);
    assert(conn.feed_h3_stream(2, control, false) == 0);
    assert(conn.feed_h3_stream(0, get, true) == 0);
    assert(seen.size() == 1 && seen[0] == "GET / localhost ");

    // A body above max_request_size_bytes takes the 413 path, not the handler.
    assert(conn.feed_h3_stream(4, post_body, true) == 0);
    assert(seen.size() == 1);
    assert(conn.buffered_body_bytes() == 0);

    // Server-initiated stream IDs are not valid input.
    assert(conn.feed_h3_stream(3, control, false) != 0);
    std::cout << "  [PASS] HTTP/3 semantic seam drives production callbacks\n";
}

void run_http3_retry_token_tests() {
    using js::QuicDispatcher;
    QuicDispatcher::RetrySecret secret{};
    assert(RAND_bytes(secret.data(), static_cast<int>(secret.size())) == 1);
    QuicDispatcher::RetrySecret other_secret = secret;
    other_secret[0] ^= 0xff;

    sockaddr_in client{};
    client.sin_family = AF_INET;
    client.sin_port = htons(40000);
    client.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sockaddr_in other_client = client;
    other_client.sin_port = htons(40001);
    const auto* addr = reinterpret_cast<const sockaddr*>(&client);
    const auto* other_addr = reinterpret_cast<const sockaddr*>(&other_client);

    auto retry_scid = js::QuicConnectionId::generate(16);
    auto odcid = js::QuicConnectionId::generate(16);
    const uint64_t ts = test_timestamp_ns();
    auto token = QuicDispatcher::generate_retry_token(
        secret, NGTCP2_PROTO_VER_V1, addr, sizeof(client), retry_scid, odcid, ts);
    assert(!token.empty());

    auto ok = QuicDispatcher::verify_retry_token(secret, token, NGTCP2_PROTO_VER_V1, addr,
                                                 sizeof(client), retry_scid, ts + 1);
    assert(ok && *ok == odcid);

    // Bound to the client address, the secret, the Retry SCID and the TTL.
    assert(!QuicDispatcher::verify_retry_token(secret, token, NGTCP2_PROTO_VER_V1,
                                               other_addr, sizeof(other_client),
                                               retry_scid, ts + 1));
    assert(!QuicDispatcher::verify_retry_token(other_secret, token, NGTCP2_PROTO_VER_V1,
                                               addr, sizeof(client), retry_scid, ts + 1));
    assert(!QuicDispatcher::verify_retry_token(secret, token, NGTCP2_PROTO_VER_V1, addr,
                                               sizeof(client), odcid, ts + 1));
    auto expired_ts = ts + static_cast<uint64_t>(
        std::chrono::nanoseconds(QuicDispatcher::retry_token_ttl).count()) +
        NGTCP2_SECONDS;
    assert(!QuicDispatcher::verify_retry_token(secret, token, NGTCP2_PROTO_VER_V1, addr,
                                               sizeof(client), retry_scid, expired_ts));

    auto tampered = token;
    tampered[tampered.size() / 2] ^= 0x01;
    assert(!QuicDispatcher::verify_retry_token(secret, tampered, NGTCP2_PROTO_VER_V1, addr,
                                               sizeof(client), retry_scid, ts + 1));
    assert(!QuicDispatcher::verify_retry_token(secret, {}, NGTCP2_PROTO_VER_V1, addr,
                                               sizeof(client), retry_scid, ts + 1));

    std::cout << "  [PASS] HTTP/3 Retry token binding, expiry and forgery\n";
}

void run_http3_quic_handshake_tests() {
    assert(gnutls_global_init() == GNUTLS_E_SUCCESS);

    TemporaryCertificate certificate;
    assert(certificate.generate());

    js::QuicDispatcher::Config config;
    config.port = 0; // ephemeral loopback port, nothing is exposed outside
    config.bind_address = "127.0.0.1";
    config.max_connections = 16;
    config.tls_cert_path = certificate.cert_path;
    config.tls_key_path = certificate.key_path;

    js::QuicDispatcher dispatcher(config, [](const js::HttpRequest&, const std::string&) {
        return js::HttpResponse::make_error(200, "OK");
    });
    bool initialized = dispatcher.init();
    certificate.remove();
    assert(initialized);

    sockaddr_in server_addr{};
    socklen_t addr_len = sizeof(server_addr);
    assert(getsockname(dispatcher.socket_fd(),
                       reinterpret_cast<sockaddr*>(&server_addr), &addr_len) == 0);
    server_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    auto server_cid = js::QuicConnectionId::generate(16);
    assert(server_cid.len == 16);

    TestClient client;
    assert(client.start(server_addr, server_cid));

    // (a) A real Initial uses the wire long-form bit 0x80, not the parsed-header
    // flag 0x01, and must be recognised as an Initial packet.
    auto initial = client.peek_initial();
    assert(!initial.empty());
    assert((initial[0] & 0x80) != 0);
    auto decoded = js::QuicDispatcher::decode_packet(
        std::span<const uint8_t>(initial.data(), initial.size()));
    assert(decoded);
    assert(decoded->initial);
    assert(decoded->dcid == server_cid);

    // An Initial whose first byte has the parsed-header flag 0x01 clear (one
    // byte packet number) is still a long header and must be detected.
    auto long_form_cid = js::QuicConnectionId::generate(16);
    auto long_form_initial = make_corrupt_initial(long_form_cid);
    assert((long_form_initial[0] & NGTCP2_PKT_FLAG_LONG_FORM) == 0);
    auto long_form_decoded = js::QuicDispatcher::decode_packet(
        std::span<const uint8_t>(long_form_initial.data(), long_form_initial.size()));
    assert(long_form_decoded);
    assert(long_form_decoded->initial);

    // (b) An Initial without a token only gets a stateless Retry: no connection
    // object is created and no connection slot is used.
    client.send_pending();
    dispatcher.process_packets();
    assert(dispatcher.active_connections() == 0);
    assert(dispatcher.total_packets_sent() == 1);

    // (c) The client follows the Retry and the handshake completes against the
    // real dispatcher ingress path.
    assert(client.pump(dispatcher));
    assert(dispatcher.active_connections() == 1);

    // (d) Forged tokens (no valid integrity tag) are dropped without a reply.
    {
        auto forged_cid = js::QuicConnectionId::generate(16);
        std::vector<uint8_t> forged_token(48, 0x41);
        forged_token[0] = NGTCP2_CRYPTO_TOKEN_MAGIC_RETRY;
        auto forged = make_corrupt_initial(forged_cid, forged_token);
        int forger = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
        assert(forger >= 0);
        auto sent_before = dispatcher.total_packets_sent();
        sendto(forger, forged.data(), forged.size(), 0,
               reinterpret_cast<const sockaddr*>(&server_addr), sizeof(server_addr));
        dispatcher.process_packets();
        assert(dispatcher.active_connections() == 1);
        assert(dispatcher.total_packets_sent() == sent_before);
        close(forger);
    }

    // (e) A corrupt Initial must neither crash the server nor leave state behind.
    auto bogus_cid = js::QuicConnectionId::generate(16);
    auto corrupt = make_corrupt_initial(bogus_cid);
    int injector = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    assert(injector >= 0);
    sendto(injector, corrupt.data(), corrupt.size(), 0,
           reinterpret_cast<const sockaddr*>(&server_addr), sizeof(server_addr));
    dispatcher.process_packets();
    dispatcher.tick();
    close(injector);

    // Only the handshaken connection survives; the corrupt one was discarded.
    assert(dispatcher.active_connections() == 1);

    std::cout << "  [PASS] HTTP/3 in-process QUIC handshake and corrupt Initial\n";
}

// Builds a fresh "good" DER OCSP response for a self-signed certificate,
// signed by the certificate's own key, and writes it next to the cert.
std::string write_ocsp_response(const TemporaryCertificate& certificate,
                                const std::string& path) {
    BIO* cert_bio = BIO_new_file(certificate.cert_path.c_str(), "r");
    BIO* key_bio = BIO_new_file(certificate.key_path.c_str(), "r");
    X509* cert = cert_bio ? PEM_read_bio_X509(cert_bio, nullptr, nullptr, nullptr) : nullptr;
    EVP_PKEY* key =
        key_bio ? PEM_read_bio_PrivateKey(key_bio, nullptr, nullptr, nullptr) : nullptr;
    OCSP_BASICRESP* basic = OCSP_BASICRESP_new();
    OCSP_CERTID* id = cert ? OCSP_cert_to_id(nullptr, cert, cert) : nullptr;
    ASN1_TIME* this_update = X509_gmtime_adj(nullptr, -60);
    ASN1_TIME* next_update = X509_gmtime_adj(nullptr, 3600);
    OCSP_RESPONSE* response = nullptr;
    std::string der;
    if (cert && key && basic && id && this_update && next_update &&
        OCSP_basic_add1_status(basic, id, V_OCSP_CERTSTATUS_GOOD, 0, nullptr,
                               this_update, next_update) &&
        OCSP_basic_sign(basic, cert, key, EVP_sha256(), nullptr, 0) == 1) {
        response = OCSP_response_create(OCSP_RESPONSE_STATUS_SUCCESSFUL, basic);
    }
    if (response) {
        unsigned char* buffer = nullptr;
        const int length = i2d_OCSP_RESPONSE(response, &buffer);
        if (length > 0) der.assign(reinterpret_cast<char*>(buffer), static_cast<size_t>(length));
        OPENSSL_free(buffer);
    }
    OCSP_RESPONSE_free(response);
    ASN1_TIME_free(next_update);
    ASN1_TIME_free(this_update);
    OCSP_CERTID_free(id);
    OCSP_BASICRESP_free(basic);
    EVP_PKEY_free(key);
    X509_free(cert);
    BIO_free(key_bio);
    BIO_free(cert_bio);
    if (der.empty()) return {};
    std::ofstream out(path, std::ios::binary);
    out.write(der.data(), static_cast<std::streamsize>(der.size()));
    return out ? der : std::string{};
}

struct HandshakeOutcome {
    bool ok = false;
    std::string common_name;
    std::string ocsp;
    unsigned int flags = 0;
};

HandshakeOutcome quic_handshake(js::QuicDispatcher& dispatcher, const sockaddr_in& server_addr,
                                const char* server_name, bool request_ocsp,
                                std::unique_ptr<TestClient>* keep = nullptr) {
    auto client = std::make_unique<TestClient>();
    HandshakeOutcome outcome;
    if (!client->start(server_addr, js::QuicConnectionId::generate(16), server_name,
                       request_ocsp)) {
        return outcome;
    }
    outcome.ok = client->pump(dispatcher);
    outcome.common_name = client->peer_common_name();
    outcome.ocsp = client->stapled_ocsp();
    outcome.flags = client->session_flags();
    if (keep) *keep = std::move(client);
    return outcome;
}

void run_http3_sni_ocsp_tests() {
    TemporaryCertificate default_cert;
    TemporaryCertificate vhost_cert;
    TemporaryCertificate reloaded_cert;
    assert(default_cert.generate("default.test"));
    assert(vhost_cert.generate("vhost.test"));
    assert(reloaded_cert.generate("reloaded.test"));
    const std::string ocsp_path = default_cert.directory + "/ocsp.der";
    const std::string ocsp = write_ocsp_response(default_cert, ocsp_path);
    assert(!ocsp.empty());

    js::QuicDispatcher::Config config;
    config.port = 0;
    config.bind_address = "127.0.0.1";
    config.max_connections = 16;
    config.tls_cert_path = default_cert.cert_path;
    config.tls_key_path = default_cert.key_path;
    config.ocsp_staple_file = ocsp_path;
    config.sni_certificates.push_back(
        {{"vhost.test", "*.wild.test"}, vhost_cert.cert_path, vhost_cert.key_path});

    js::QuicDispatcher dispatcher(config, [](const js::HttpRequest&, const std::string&) {
        return js::HttpResponse::make_error(200, "OK");
    });
    assert(dispatcher.init());

    sockaddr_in server_addr{};
    socklen_t addr_len = sizeof(server_addr);
    assert(getsockname(dispatcher.socket_fd(),
                       reinterpret_cast<sockaddr*>(&server_addr), &addr_len) == 0);
    server_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    // Exact SNI match and a one-label wildcard select the vhost certificate.
    std::unique_ptr<TestClient> long_lived;
    auto exact = quic_handshake(dispatcher, server_addr, "vhost.test", false, &long_lived);
    assert(exact.ok && exact.common_name == "vhost.test");
    auto wildcard = quic_handshake(dispatcher, server_addr, "a.wild.test", false);
    assert(wildcard.ok && wildcard.common_name == "vhost.test");
    auto too_deep = quic_handshake(dispatcher, server_addr, "a.b.wild.test", false);
    assert(too_deep.ok && too_deep.common_name == "default.test");

    // Unknown or missing SNI falls back to the default certificate.
    auto unknown = quic_handshake(dispatcher, server_addr, "other.test", false);
    assert(unknown.ok && unknown.common_name == "default.test");
    auto no_sni = quic_handshake(dispatcher, server_addr, nullptr, false);
    assert(no_sni.ok && no_sni.common_name == "default.test");

    // A status_request gets the staple; tickets and 0-RTT stay disabled.
    auto stapled = quic_handshake(dispatcher, server_addr, nullptr, true);
    assert(stapled.ok && stapled.common_name == "default.test");
    assert(stapled.ocsp == ocsp);
    assert((stapled.flags & GNUTLS_SFLAGS_SESSION_TICKET) == 0);
    assert((stapled.flags & GNUTLS_SFLAGS_EARLY_DATA) == 0);
    std::cout << "  [PASS] HTTP/3 SNI certificate selection and OCSP stapling\n";

    // Oversized staple is rejected and the previous credentials stay active.
    {
        const std::string big_path = default_cert.directory + "/big.der";
        std::ofstream big(big_path, std::ios::binary);
        const std::string filler(64 * 1024 + 1, '\x30');
        big.write(filler.data(), static_cast<std::streamsize>(filler.size()));
        big.close();
        auto before = dispatcher.tls_credentials();
        assert(!dispatcher.reload_tls_credentials(big_path, {}));
        assert(dispatcher.tls_credentials() == before);
        unlink(big_path.c_str());
    }

    // Reload: new connections see the new vhost certificate, the established
    // connection keeps working with the credentials it started with.
    const size_t before_reload = dispatcher.active_connections();
    assert(dispatcher.reload_tls_credentials(
        ocsp_path,
        {{{"vhost.test"}, reloaded_cert.cert_path, reloaded_cert.key_path}}));
    auto reloaded = quic_handshake(dispatcher, server_addr, "vhost.test", false);
    assert(reloaded.ok && reloaded.common_name == "reloaded.test");
    dispatcher.tick();
    assert(long_lived->handshake_done());
    assert(dispatcher.active_connections() >= before_reload);
    std::cout << "  [PASS] HTTP/3 TLS reload keeps active connections\n";

    unlink(ocsp_path.c_str());
    default_cert.remove();
    vhost_cert.remove();
    reloaded_cert.remove();
}

} // namespace

void run_http3_tests() {
    auto cid = js::QuicConnectionId::generate();
    assert(cid.len == 16);
    assert(cid == cid);
    assert(cid.to_hex().size() == cid.len * 2);

    auto bounded_cid = js::QuicConnectionId::generate(1000);
    assert(bounded_cid.len == bounded_cid.data.size());
    assert(bounded_cid.to_hex().size() == bounded_cid.len * 2);

    js::QuicConnectionId invalid;
    invalid.len = invalid.data.size() + 1;
    assert(invalid.to_hex().empty());
    assert(!(invalid == invalid));
    assert(js::QuicConnectionIdHash{}(invalid) ==
           js::QuicConnectionIdHash{}(js::QuicConnectionId{}));

    assert(!js::QuicDispatcher::decode_packet({}));
    const std::array<uint8_t, 1> truncated_packet{0xc0};
    assert(!js::QuicDispatcher::decode_packet(truncated_packet));
    std::cout << "  [PASS] HTTP/3 connection ID bounds and packet decoding\n";

    run_http3_body_budget_tests();
    run_http3_handshake_rate_tests();
    run_http3_retry_token_tests();
    run_http3_semantic_seam_tests();
    run_http3_quic_handshake_tests();
    run_http3_sni_ocsp_tests();
}
