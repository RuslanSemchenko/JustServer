#include "http/http3.hpp"
#include "http3_internal.hpp"
#include "core/logger.hpp"

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_gnutls.h>
#include <nghttp3/nghttp3.h>
#include <gnutls/gnutls.h>

#include <openssl/rand.h>
#include <sys/socket.h>
#include <cstring>
#include <cstdlib>
#include <string>
#include <vector>

namespace js {
namespace {

void quic_rand(uint8_t* dest, size_t destlen,
               [[maybe_unused]] const ngtcp2_rand_ctx* rand_ctx) {
    if (RAND_bytes(dest, static_cast<int>(destlen)) != 1) {
        std::abort();
    }
}

int quic_get_new_connection_id([[maybe_unused]] ngtcp2_conn* conn,
                               ngtcp2_cid* cid, uint8_t* token, size_t cidlen,
                               [[maybe_unused]] void* user_data) {
    if (cidlen > NGTCP2_MAX_CIDLEN ||
        RAND_bytes(cid->data, static_cast<int>(cidlen)) != 1 ||
        RAND_bytes(token, NGTCP2_STATELESS_RESET_TOKENLEN) != 1) {
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    cid->datalen = cidlen;
    return 0;
}

} // namespace

// === Http3Connection: QUIC/TLS setup ===

int Http3Connection::initialize(const QuicConnectionId& original_dcid,
                               const QuicConnectionId& client_scid,
                               uint32_t version, const sockaddr* local_addr,
                               socklen_t local_addr_len, const sockaddr* remote_addr,
                               socklen_t remote_addr_len,
                               gnutls_certificate_credentials_t credentials) {
    if (original_dcid.len == 0 || original_dcid.len > original_dcid.data.size() ||
        client_scid.len > client_scid.data.size() ||
        !copy_socket_address(local_address_, local_address_len_, local_addr, local_addr_len) ||
        !copy_socket_address(remote_address_, remote_address_len_, remote_addr, remote_addr_len)) {
        LOG_ERROR("HTTP/3: invalid QUIC connection address or connection ID");
        return -1;
    }

    scid_ = QuicConnectionId::generate(16);
    if (scid_.len != 16) {
        LOG_ERROR("HTTP/3: failed to generate server connection ID");
        return -1;
    }
    dcid_ = client_scid;

    if (gnutls_init(&tls_session_, GNUTLS_SERVER) != GNUTLS_E_SUCCESS) {
        LOG_ERROR("HTTP/3: failed to initialize GnuTLS session");
        return -1;
    }
    if (gnutls_priority_set_direct(tls_session_, "NORMAL:-VERS-ALL:+VERS-TLS1.3", nullptr) !=
            GNUTLS_E_SUCCESS ||
        gnutls_credentials_set(tls_session_, GNUTLS_CRD_CERTIFICATE, credentials) !=
            GNUTLS_E_SUCCESS) {
        LOG_ERROR("HTTP/3: failed to configure QUIC TLS session");
        return -1;
    }

    const gnutls_datum_t alpn{reinterpret_cast<unsigned char*>(const_cast<char*>("h3")), 2};
    if (gnutls_alpn_set_protocols(tls_session_, &alpn, 1,
                                  GNUTLS_ALPN_SERVER_PRECEDENCE) != GNUTLS_E_SUCCESS ||
        ngtcp2_crypto_gnutls_configure_server_session(tls_session_) != 0) {
        LOG_ERROR("HTTP/3: failed to configure QUIC TLS/ALPN");
        return -1;
    }
    gnutls_session_set_ptr(tls_session_, conn_ref_.get());

    ngtcp2_callbacks callbacks{};
    callbacks.recv_client_initial = ngtcp2_crypto_recv_client_initial_cb;
    callbacks.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
    callbacks.handshake_completed = &Http3Connection::on_handshake_completed;
    callbacks.encrypt = ngtcp2_crypto_encrypt_cb;
    callbacks.decrypt = ngtcp2_crypto_decrypt_cb;
    callbacks.hp_mask = ngtcp2_crypto_hp_mask_cb;
    callbacks.recv_stream_data = &Http3Connection::on_recv_stream_data;
    callbacks.acked_stream_data_offset = &Http3Connection::on_acked_stream_data_offset;
    callbacks.stream_open = &Http3Connection::on_stream_open;
    callbacks.stream_close = &Http3Connection::on_stream_close;
    callbacks.rand = &quic_rand;
    callbacks.get_new_connection_id = &quic_get_new_connection_id;
    callbacks.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    callbacks.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    // Mandatory for ngtcp2_conn_server_new(): key update, path validation and
    // compatible version negotiation are all asserted on by the library.
    callbacks.update_key = ngtcp2_crypto_update_key_cb;
    callbacks.get_path_challenge_data = ngtcp2_crypto_get_path_challenge_data_cb;
    callbacks.version_negotiation = ngtcp2_crypto_version_negotiation_cb;

    ngtcp2_settings settings;
    ngtcp2_settings_default(&settings);
    settings.initial_ts = get_timestamp_ns();
    settings.max_tx_udp_payload_size = params_.max_udp_payload_size;

    ngtcp2_transport_params transport_params;
    ngtcp2_transport_params_default(&transport_params);
    ngtcp2_cid original_cid = to_ngtcp2_cid(original_dcid);
    transport_params.original_dcid = original_cid;
    transport_params.original_dcid_present = 1;
    transport_params.initial_max_data = params_.initial_max_data;
    transport_params.initial_max_stream_data_bidi_local =
        params_.initial_max_stream_data_bidi_local;
    transport_params.initial_max_stream_data_bidi_remote =
        params_.initial_max_stream_data_bidi_remote;
    transport_params.initial_max_stream_data_uni = params_.initial_max_stream_data_uni;
    transport_params.initial_max_streams_bidi = params_.initial_max_streams_bidi;
    transport_params.initial_max_streams_uni = params_.initial_max_streams_uni;
    // ngtcp2 durations are expressed in nanoseconds.
    transport_params.max_idle_timeout =
        params_.max_idle_timeout_ms * NGTCP2_MILLISECONDS;
    transport_params.max_udp_payload_size = params_.max_udp_payload_size;
    transport_params.active_connection_id_limit = 2;
    if (params_.disable_active_migration) {
        transport_params.disable_active_migration = 1;
    }

    ngtcp2_path path{};
    path.local.addr = reinterpret_cast<ngtcp2_sockaddr*>(&local_address_);
    path.local.addrlen = local_address_len_;
    path.remote.addr = reinterpret_cast<ngtcp2_sockaddr*>(&remote_address_);
    path.remote.addrlen = remote_address_len_;
    path.user_data = this;

    // ngtcp2 semantics: dcid is the peer's CID (the client's SCID), scid is our
    // own CID, and the client's original DCID only goes into transport params.
    auto dcid = to_ngtcp2_cid(dcid_);
    auto scid = to_ngtcp2_cid(scid_);
    int rv = ngtcp2_conn_server_new(&quic_conn_, &dcid, &scid, &path, version,
                                    &callbacks, &settings, &transport_params,
                                    nullptr, this);
    if (rv != 0) {
        LOG_ERROR("HTTP/3: failed to create QUIC connection: " +
                  std::string(ngtcp2_strerror(rv)));
        return -1;
    }
    ngtcp2_conn_set_tls_native_handle(quic_conn_, tls_session_);

    LOG_DEBUG("HTTP/3 connection created: scid=" + scid_.to_hex());
    return 0;
}

int Http3Connection::set_credentials(gnutls_certificate_credentials_t credentials) {
    if (!tls_session_) return 0;
    return gnutls_credentials_set(tls_session_, GNUTLS_CRD_CERTIFICATE, credentials);
}

// === QuicDispatcher: TLS credentials ===

bool QuicDispatcher::reload_tls_credentials() {
    gnutls_certificate_credentials_t updated_credentials = nullptr;
    int rv = gnutls_certificate_allocate_credentials(&updated_credentials);
    if (rv != GNUTLS_E_SUCCESS) {
        LOG_ERROR("HTTP/3: failed to allocate replacement TLS credentials: " +
                  std::string(gnutls_strerror(rv)));
        return false;
    }
    rv = gnutls_certificate_set_x509_key_file(
        updated_credentials, config_.tls_cert_path.c_str(), config_.tls_key_path.c_str(),
        GNUTLS_X509_FMT_PEM);
    if (rv != GNUTLS_E_SUCCESS) {
        LOG_ERROR("HTTP/3: failed to load replacement TLS certificate/key: " +
                  std::string(gnutls_strerror(rv)));
        gnutls_certificate_free_credentials(updated_credentials);
        return false;
    }

    std::lock_guard lock(connections_mutex_);
    std::vector<Http3Connection*> updated_connections;
    for (auto& [cid, conn] : connections_) {
        (void)cid;
        rv = conn->set_credentials(updated_credentials);
        if (rv != GNUTLS_E_SUCCESS) {
            for (auto* updated_conn : updated_connections) {
                if (updated_conn->set_credentials(tls_credentials_) != GNUTLS_E_SUCCESS) {
                    LOG_ERROR("HTTP/3: failed to restore old TLS credentials after reload error");
                }
            }
            LOG_ERROR("HTTP/3: failed to update connection TLS credentials: " +
                      std::string(gnutls_strerror(rv)));
            gnutls_certificate_free_credentials(updated_credentials);
            return false;
        }
        updated_connections.push_back(conn.get());
    }

    auto old_credentials = tls_credentials_;
    tls_credentials_ = updated_credentials;
    if (old_credentials) gnutls_certificate_free_credentials(old_credentials);
    return true;
}

} // namespace js
