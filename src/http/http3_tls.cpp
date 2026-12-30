#include "http/http3.hpp"
#include "http3_internal.hpp"
#include "core/logger.hpp"
#include "net/tls_context.hpp"

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_gnutls.h>
#include <nghttp3/nghttp3.h>
#include <gnutls/gnutls.h>

#include <openssl/rand.h>
#include <sys/socket.h>
#include <array>
#include <cstring>
#include <cstdlib>
#include <string>
#include <vector>

namespace js {

struct QuicTlsCredentials {
    struct SniEntry {
        std::vector<std::string> server_names;
        gnutls_certificate_credentials_t credentials = nullptr;
    };

    QuicTlsCredentials() = default;
    QuicTlsCredentials(const QuicTlsCredentials&) = delete;
    QuicTlsCredentials& operator=(const QuicTlsCredentials&) = delete;
    ~QuicTlsCredentials() {
        for (auto& entry : sni) {
            if (entry.credentials) gnutls_certificate_free_credentials(entry.credentials);
        }
        if (default_credentials) gnutls_certificate_free_credentials(default_credentials);
    }

    // First vhost whose pattern matches wins; otherwise the default.
    gnutls_certificate_credentials_t select(const std::string& server_name) const {
        for (const auto& entry : sni) {
            for (const auto& pattern : entry.server_names) {
                if (TLSContext::server_name_matches(pattern, server_name)) {
                    return entry.credentials;
                }
            }
        }
        return default_credentials;
    }

    gnutls_certificate_credentials_t default_credentials = nullptr;
    std::vector<SniEntry> sni;
};

namespace {

// Loads one certificate chain/key (and optional DER OCSP staple, bounded by
// TLSContext::MAX_OCSP_RESPONSE_SIZE) into fresh GnuTLS credentials.
gnutls_certificate_credentials_t load_quic_credentials(const std::string& cert_path,
                                                       const std::string& key_path,
                                                       const std::string& ocsp_path) {
    gnutls_certificate_credentials_t credentials = nullptr;
    int rv = gnutls_certificate_allocate_credentials(&credentials);
    if (rv != GNUTLS_E_SUCCESS) {
        LOG_ERROR("HTTP/3: failed to allocate TLS credentials: " +
                  std::string(gnutls_strerror(rv)));
        return nullptr;
    }
    // API v2: gnutls_certificate_set_x509_key_file2() returns the cert index.
    gnutls_certificate_set_flags(credentials, GNUTLS_CERTIFICATE_API_V2);
    rv = gnutls_certificate_set_x509_key_file2(credentials, cert_path.c_str(),
                                               key_path.c_str(), GNUTLS_X509_FMT_PEM,
                                               nullptr, 0);
    if (rv < 0) {
        LOG_ERROR("HTTP/3: failed to load TLS certificate/key " + cert_path + ": " +
                  std::string(gnutls_strerror(rv)));
        gnutls_certificate_free_credentials(credentials);
        return nullptr;
    }
    const auto index = static_cast<unsigned>(rv);

    if (!ocsp_path.empty()) {
        std::string response;
        if (!TLSContext::load_ocsp_response(ocsp_path, response)) {
            gnutls_certificate_free_credentials(credentials);
            return nullptr;
        }
        gnutls_datum_t datum{reinterpret_cast<unsigned char*>(response.data()),
                             static_cast<unsigned>(response.size()),};
        rv = gnutls_certificate_set_ocsp_status_request_mem(credentials, &datum, index,
                                                            GNUTLS_X509_FMT_DER);
        if (rv < 0) {
            LOG_ERROR("HTTP/3: OCSP staple rejected for " + cert_path + ": " +
                      std::string(gnutls_strerror(rv)));
            gnutls_certificate_free_credentials(credentials);
            return nullptr;
        }
    }
    return credentials;
}

std::shared_ptr<const QuicTlsCredentials> build_quic_credentials(
    const std::string& cert_path, const std::string& key_path,
    const std::string& ocsp_path, const std::vector<QuicSniCertificate>& sni_certificates) {
    auto set = std::make_shared<QuicTlsCredentials>();
    set->default_credentials = load_quic_credentials(cert_path, key_path, ocsp_path);
    if (!set->default_credentials) return nullptr;
    for (const auto& sni : sni_certificates) {
        if (sni.server_names.empty()) continue;
        QuicTlsCredentials::SniEntry entry;
        entry.server_names = sni.server_names;
        entry.credentials = load_quic_credentials(sni.cert_path, sni.key_path, {});
        if (!entry.credentials) return nullptr;
        set->sni.push_back(std::move(entry));
    }
    return set;
}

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
                               std::shared_ptr<const QuicTlsCredentials> credentials,
                               const QuicConnectionId* retry_scid,
                               std::span<const uint8_t> retry_token) {
    if (original_dcid.len == 0 || original_dcid.len > original_dcid.data.size() ||
        client_scid.len > client_scid.data.size() ||
        !copy_socket_address(local_address_, local_address_len_, local_addr, local_addr_len) ||
        !copy_socket_address(remote_address_, remote_address_len_, remote_addr, remote_addr_len) ||
        (retry_scid && (retry_scid->len == 0 || retry_scid->len > retry_scid->data.size()))) {
        LOG_ERROR("HTTP/3: invalid QUIC connection address or connection ID");
        return -1;
    }
    if (!credentials || !credentials->default_credentials) {
        LOG_ERROR("HTTP/3: no TLS credentials available");
        return -1;
    }
    tls_credentials_ = std::move(credentials);

    scid_ = QuicConnectionId::generate(16);
    if (scid_.len != 16) {
        LOG_ERROR("HTTP/3: failed to generate server connection ID");
        return -1;
    }
    dcid_ = client_scid;

    // 0-RTT is deliberately disabled: GNUTLS_ENABLE_EARLY_DATA is never set and
    // no session tickets are issued, so there is nothing to resume with early
    // data and replayable requests are never accepted.
    if (gnutls_init(&tls_session_, GNUTLS_SERVER | GNUTLS_NO_TICKETS) != GNUTLS_E_SUCCESS) {
        LOG_ERROR("HTTP/3: failed to initialize GnuTLS session");
        return -1;
    }
    if (gnutls_priority_set_direct(tls_session_, "NORMAL:-VERS-ALL:+VERS-TLS1.3", nullptr) !=
            GNUTLS_E_SUCCESS ||
        gnutls_credentials_set(tls_session_, GNUTLS_CRD_CERTIFICATE,
                               tls_credentials_->default_credentials) != GNUTLS_E_SUCCESS) {
        LOG_ERROR("HTTP/3: failed to configure QUIC TLS session");
        return -1;
    }

    static unsigned char alpn_h3[] = {'h', '3'};
    const gnutls_datum_t alpn{alpn_h3, sizeof(alpn_h3)};
    if (gnutls_alpn_set_protocols(tls_session_, &alpn, 1,
                                  GNUTLS_ALPN_SERVER_PRECEDENCE) != GNUTLS_E_SUCCESS ||
        ngtcp2_crypto_gnutls_configure_server_session(tls_session_) != 0) {
        LOG_ERROR("HTTP/3: failed to configure QUIC TLS/ALPN");
        return -1;
    }
    gnutls_session_set_ptr(tls_session_, conn_ref_.get());
    // SNI-based certificate selection once the ClientHello has been parsed.
    gnutls_handshake_set_post_client_hello_function(tls_session_,
                                                    &Http3Connection::on_client_hello);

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
    if (retry_scid) {
        // The token was verified by the dispatcher: the address is validated.
        settings.token = retry_token.data();
        settings.tokenlen = retry_token.size();
        settings.token_type = NGTCP2_TOKEN_TYPE_RETRY;
    }

    ngtcp2_transport_params transport_params;
    ngtcp2_transport_params_default(&transport_params);
    ngtcp2_cid original_cid = to_ngtcp2_cid(original_dcid);
    transport_params.original_dcid = original_cid;
    transport_params.original_dcid_present = 1;
    if (retry_scid) {
        transport_params.retry_scid = to_ngtcp2_cid(*retry_scid);
        transport_params.retry_scid_present = 1;
    }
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

int Http3Connection::on_client_hello(gnutls_session_t session) {
    auto* conn_ref = static_cast<ngtcp2_crypto_conn_ref*>(gnutls_session_get_ptr(session));
    auto* self = conn_ref ? static_cast<Http3Connection*>(conn_ref->user_data) : nullptr;
    if (!self || !self->tls_credentials_ || self->tls_credentials_->sni.empty()) return 0;

    std::array<char, 256> name{};
    size_t name_len = name.size();
    unsigned int type = 0;
    if (gnutls_server_name_get(session, name.data(), &name_len, &type, 0) !=
            GNUTLS_E_SUCCESS ||
        type != GNUTLS_NAME_DNS) {
        return 0; // No (usable) SNI: keep the default certificate.
    }
    const size_t len = strnlen(name.data(), name.size());
    if (len == 0 || len > 255) return 0;

    auto *selected = self->tls_credentials_->select(std::string(name.data(), len));
    if (selected == self->tls_credentials_->default_credentials) return 0;
    return gnutls_credentials_set(session, GNUTLS_CRD_CERTIFICATE, selected);
}

// === QuicDispatcher: TLS credentials ===

std::shared_ptr<const QuicTlsCredentials> QuicDispatcher::tls_credentials() const {
    std::lock_guard lock(tls_mutex_);
    return tls_credentials_;
}

bool QuicDispatcher::reload_tls_credentials() {
    std::string ocsp_staple_file;
    std::vector<QuicSniCertificate> sni_certificates;
    {
        std::lock_guard lock(tls_mutex_);
        ocsp_staple_file = config_.ocsp_staple_file;
        sni_certificates = config_.sni_certificates;
    }
    return reload_tls_credentials(std::move(ocsp_staple_file), std::move(sni_certificates));
}

bool QuicDispatcher::reload_tls_credentials(std::string ocsp_staple_file,
                                            std::vector<QuicSniCertificate> sni_certificates) {
    auto updated = build_quic_credentials(config_.tls_cert_path, config_.tls_key_path,
                                          ocsp_staple_file, sni_certificates);
    if (!updated) {
        LOG_ERROR("HTTP/3: TLS reload failed, keeping the previous credentials");
        return false;
    }
    // Active connections keep a reference to the set they were created with;
    // only new connections use the replacement.
    std::lock_guard lock(tls_mutex_);
    tls_credentials_ = std::move(updated);
    config_.ocsp_staple_file = std::move(ocsp_staple_file);
    config_.sni_certificates = std::move(sni_certificates);
    return true;
}

} // namespace js
