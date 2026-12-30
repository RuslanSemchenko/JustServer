#include "net/tls_context.hpp"
#include "security/anti_bot.hpp"
#include "core/logger.hpp"

#include <openssl/ocsp.h>
#include <poll.h>
#include <algorithm>
#include <cctype>
#include <ctime>
#include <cstring>
#include <fstream>
#include <memory>
#include <utility>

namespace js {

namespace {

constexpr unsigned char SESSION_ID_CONTEXT[] = "justserver";

// Per-SSL_CTX state stored in ex_data. It is released by OpenSSL together
// with the SSL_CTX, i.e. only after the last connection using it is gone.
struct CtxState {
    std::string ocsp_response;
    std::vector<std::pair<std::vector<std::string>, SSL_CTX*>> sni_contexts;

    CtxState() = default;
    CtxState(const CtxState&) = delete;
    CtxState& operator=(const CtxState&) = delete;
    ~CtxState() {
        for (auto& entry : sni_contexts) SSL_CTX_free(entry.second);
    }
};

void free_ctx_state(void* /*unused*/, void* ptr, CRYPTO_EX_DATA* /*unused*/, int /*unused*/, long /*unused*/, void* /*unused*/) {
    std::unique_ptr<CtxState> owned(static_cast<CtxState*>(ptr));
}

int ctx_state_index() {
    static const int index =
        SSL_CTX_get_ex_new_index(0, nullptr, nullptr, nullptr, free_ctx_state);
    return index;
}

CtxState* get_ctx_state(SSL_CTX* ctx) {
    if (!ctx) return nullptr;
    return static_cast<CtxState*>(SSL_CTX_get_ex_data(ctx, ctx_state_index()));
}

bool attach_ctx_state(SSL_CTX* ctx, std::unique_ptr<CtxState> state) {
    if (ctx_state_index() < 0) return false;
    if (SSL_CTX_set_ex_data(ctx, ctx_state_index(), state.get()) != 1) return false;
    // Ownership moved to the SSL_CTX ex_data (freed by free_ctx_state).
    [[maybe_unused]] CtxState* owned = state.release();
    return true;
}

std::string to_lower(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return value;
}

} // namespace

TLSContext::TLSContext() {
    SSL_library_init();
    OpenSSL_add_all_algorithms();
    SSL_load_error_strings();
}

TLSContext::~TLSContext() {
    std::lock_guard lock(ctx_mutex_);
    SSL_CTX_free(ctx_);
}

int TLSContext::alpn_select_callback(
    [[maybe_unused]] SSL* ssl,
    const unsigned char** out, unsigned char* outlen,
    const unsigned char* in, unsigned int inlen,
    [[maybe_unused]] void* arg)
{
    // Prefer h2, fallback to http/1.1
    // ALPN wire format: length-prefixed strings
    static const unsigned char h2[] = {2, 'h', '2'};
    static const unsigned char h1[] = {8, 'h', 't', 't', 'p', '/', '1', '.', '1'};

    // First pass: look for "h2"
    for (unsigned int i = 0; i < inlen; ) {
        unsigned int proto_len = in[i];
        if (i + 1 + proto_len > inlen) break;
        if (proto_len == 2 && std::memcmp(&in[i + 1], "h2", 2) == 0) {
            *out = &in[i + 1];
            *outlen = static_cast<unsigned char>(proto_len);
            return SSL_TLSEXT_ERR_OK;
        }
        i += 1 + proto_len;
    }

    // Second pass: look for "http/1.1"
    for (unsigned int i = 0; i < inlen; ) {
        unsigned int proto_len = in[i];
        if (i + 1 + proto_len > inlen) break;
        if (proto_len == 8 && std::memcmp(&in[i + 1], "http/1.1", 8) == 0) {
            *out = &in[i + 1];
            *outlen = static_cast<unsigned char>(proto_len);
            return SSL_TLSEXT_ERR_OK;
        }
        i += 1 + proto_len;
    }

    // Suppress unused variable warnings for the wire-format constants
    (void)h2;
    (void)h1;

    // No matching protocol - fall back to HTTP/1.1 behavior
    return SSL_TLSEXT_ERR_NOACK;
}

NegotiatedProtocol TLSContext::get_negotiated_protocol(SSL* ssl) {
    if (!ssl) return NegotiatedProtocol::HTTP_1_1;

    const unsigned char* proto = nullptr;
    unsigned int proto_len = 0;
    SSL_get0_alpn_selected(ssl, &proto, &proto_len);

    if (proto && proto_len == 2 && std::memcmp(proto, "h2", 2) == 0) {
        return NegotiatedProtocol::HTTP_2;
    }
    return NegotiatedProtocol::HTTP_1_1;
}

bool TLSContext::server_name_matches(const std::string& pattern, const std::string& name) {
    if (pattern.empty() || name.empty()) return false;
    const std::string p = to_lower(pattern);
    const std::string n = to_lower(name);
    if (p.size() > 2 && p.compare(0, 2, "*.") == 0) {
        const std::string suffix = p.substr(1);  // ".example.com"
        if (n.size() <= suffix.size()) return false;
        if (n.compare(n.size() - suffix.size(), suffix.size(), suffix) != 0) return false;
        // Exactly one non-empty label in front of the suffix.
        const std::string label = n.substr(0, n.size() - suffix.size());
        return !label.empty() && !label.contains('.');
    }
    return p == n;
}

bool TLSContext::load_ocsp_response(const std::string& path, std::string& out) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        LOG_ERROR("Cannot open OCSP staple file: " + path);
        return false;
    }
    std::string data(MAX_OCSP_RESPONSE_SIZE + 1, '\0');
    file.read(data.data(), static_cast<std::streamsize>(data.size()));
    const auto read = file.gcount();
    if (read <= 0) {
        LOG_ERROR("OCSP staple file is empty: " + path);
        return false;
    }
    if (static_cast<size_t>(read) > MAX_OCSP_RESPONSE_SIZE) {
        LOG_ERROR("OCSP staple file exceeds 64 KiB: " + path);
        return false;
    }
    data.resize(static_cast<size_t>(read));

    // Must be exactly one well-formed DER OCSPResponse.
    const auto* p = reinterpret_cast<const unsigned char*>(data.data());
    OCSP_RESPONSE* response = d2i_OCSP_RESPONSE(nullptr, &p, static_cast<long>(data.size()));
    const bool complete =
        response && p == reinterpret_cast<const unsigned char*>(data.data()) + data.size();
    OCSP_RESPONSE_free(response);
    if (!complete) {
        LOG_ERROR("OCSP staple file is not a valid DER OCSP response: " + path);
        return false;
    }
    out = std::move(data);
    return true;
}

int TLSContext::servername_callback(SSL* ssl, [[maybe_unused]] int* alert,
                                    [[maybe_unused]] void* arg) {
    const char* name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    if (!name) return SSL_TLSEXT_ERR_OK;
    const size_t name_len = strnlen(name, 256);
    if (name_len == 0 || name_len > 255) return SSL_TLSEXT_ERR_OK;
    const std::string server_name(name, name_len);

    CtxState* state = get_ctx_state(SSL_get_SSL_CTX(ssl));
    if (!state) return SSL_TLSEXT_ERR_OK;
    for (const auto& [names, sni_ctx] : state->sni_contexts) {
        for (const auto& pattern : names) {
            if (server_name_matches(pattern, server_name)) {
                SSL_set_SSL_CTX(ssl, sni_ctx);
                return SSL_TLSEXT_ERR_OK;
            }
        }
    }
    // No match: keep the default certificate.
    return SSL_TLSEXT_ERR_OK;
}

int TLSContext::ocsp_status_callback(SSL* ssl, [[maybe_unused]] void* arg) {
    CtxState* state = get_ctx_state(SSL_get_SSL_CTX(ssl));
    if (!state || state->ocsp_response.empty()) return SSL_TLSEXT_ERR_NOACK;
    const size_t len = state->ocsp_response.size();
    auto* copy = static_cast<unsigned char*>(OPENSSL_malloc(len));
    if (!copy) return SSL_TLSEXT_ERR_NOACK;
    std::copy_n(state->ocsp_response.begin(), len, copy);
    // OpenSSL takes ownership of `copy`.
    if (SSL_set_tlsext_status_ocsp_resp(ssl, copy, static_cast<long>(len)) != 1) {
        OPENSSL_free(copy);
        return SSL_TLSEXT_ERR_NOACK;
    }
    return SSL_TLSEXT_ERR_OK;
}

namespace {

// Creates a TLS 1.3-only server context with the common policy applied and
// the given certificate chain and key loaded.
SSL_CTX* create_server_ctx(const std::string& cert_path, const std::string& key_path,
                           const TlsOptions& options,
                           SSL_CTX_alpn_select_cb_func alpn_cb) {
    SSL_CTX* new_ctx = SSL_CTX_new(TLS_server_method());
    if (!new_ctx) {
        LOG_ERROR("Failed to create SSL context");
        return nullptr;
    }

    // Enforce TLS 1.3+ (ALPN h2 negotiation works fine with TLS 1.3)
    if (SSL_CTX_set_min_proto_version(new_ctx, TLS1_3_VERSION) != 1) {
        LOG_ERROR("Failed to set minimum TLS protocol version");
        SSL_CTX_free(new_ctx);
        return nullptr;
    }

    // Disable weak ciphers - TLS 1.3 ciphersuites only
    if (SSL_CTX_set_ciphersuites(new_ctx,
            "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256") != 1) {
        LOG_ERROR("Failed to set TLS 1.3 ciphersuites");
        SSL_CTX_free(new_ctx);
        return nullptr;
    }

    // 0-RTT early data is replayable: refuse it explicitly.
    if (SSL_CTX_set_max_early_data(new_ctx, 0) != 1 ||
        SSL_CTX_set_recv_max_early_data(new_ctx, 0) != 1) {
        LOG_ERROR("Failed to disable TLS early data");
        SSL_CTX_free(new_ctx);
        return nullptr;
    }

    // Session resumption. With tickets on, OpenSSL 3 generates random ticket
    // keys in memory per SSL_CTX; every (re)load builds a new SSL_CTX and
    // thereby rotates the keys.
    SSL_CTX_set_session_id_context(new_ctx, SESSION_ID_CONTEXT,
                                   sizeof(SESSION_ID_CONTEXT) - 1);
    if (options.session_timeout <= 0) {
        SSL_CTX_set_options(new_ctx, SSL_OP_NO_TICKET);
        SSL_CTX_set_session_cache_mode(new_ctx, SSL_SESS_CACHE_OFF);
        SSL_CTX_set_num_tickets(new_ctx, 0);
    } else {
        SSL_CTX_set_timeout(new_ctx, options.session_timeout);
        if (!options.session_tickets) {
            SSL_CTX_set_options(new_ctx, SSL_OP_NO_TICKET);
        }
    }

    // Setup ALPN callback for h2 / http/1.1 negotiation
    SSL_CTX_set_alpn_select_cb(new_ctx, alpn_cb, nullptr);
    install_ja3_client_hello_capture(new_ctx);

    // Load the certificate together with any intermediates that follow it in
    // the file: clients that do not already know the issuer cannot build a
    // chain from the leaf alone, and ACME stores the full chain in cert.pem.
    if (SSL_CTX_use_certificate_chain_file(new_ctx, cert_path.c_str()) != 1) {
        LOG_ERROR("Failed to load certificate chain: " + cert_path);
        SSL_CTX_free(new_ctx);
        return nullptr;
    }

    // Load private key
    if (SSL_CTX_use_PrivateKey_file(new_ctx, key_path.c_str(), SSL_FILETYPE_PEM) != 1) {
        LOG_ERROR("Failed to load private key: " + key_path);
        SSL_CTX_free(new_ctx);
        return nullptr;
    }

    // Verify key matches certificate
    if (SSL_CTX_check_private_key(new_ctx) != 1) {
        LOG_ERROR("Certificate and private key do not match");
        SSL_CTX_free(new_ctx);
        return nullptr;
    }

    // Mutual TLS: fail closed when the CA cannot be loaded.
    if (options.mtls_enabled) {
        if (options.mtls_ca_cert.empty() ||
            SSL_CTX_load_verify_locations(new_ctx, options.mtls_ca_cert.c_str(), nullptr) != 1) {
            LOG_ERROR("Failed to load mTLS CA certificate: " + options.mtls_ca_cert);
            SSL_CTX_free(new_ctx);
            return nullptr;
        }
        STACK_OF(X509_NAME)* ca_names = SSL_load_client_CA_file(options.mtls_ca_cert.c_str());
        if (!ca_names) {
            LOG_ERROR("mTLS CA file contains no certificates: " + options.mtls_ca_cert);
            SSL_CTX_free(new_ctx);
            return nullptr;
        }
        SSL_CTX_set_client_CA_list(new_ctx, ca_names);  // takes ownership
        SSL_CTX_set_verify(new_ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
        SSL_CTX_set_verify_depth(new_ctx, std::clamp(options.mtls_verify_depth, 1, 10));
    }
    return new_ctx;
}

} // namespace

bool TLSContext::init(const std::string& cert_path, const std::string& key_path) {
    TlsOptions options;
    {
        std::lock_guard lock(ctx_mutex_);
        options = options_;
    }
    return init(cert_path, key_path, options);
}

bool TLSContext::init(const std::string& cert_path, const std::string& key_path,
                      const TlsOptions& options) {
    auto state = std::make_unique<CtxState>();
    if (!options.ocsp_staple_file.empty() &&
        !load_ocsp_response(options.ocsp_staple_file, state->ocsp_response)) {
        return false;
    }

    for (const auto& sni : options.sni_certificates) {
        if (sni.server_names.empty()) continue;
        SSL_CTX* sni_ctx = create_server_ctx(sni.cert_path, sni.key_path, options,
                                             alpn_select_callback);
        if (!sni_ctx) {
            LOG_ERROR("Failed to load SNI certificate for " + sni.server_names.front());
            return false;  // state frees the contexts created so far
        }
        auto sni_state = std::make_unique<CtxState>();
        if (!attach_ctx_state(sni_ctx, std::move(sni_state))) {
            SSL_CTX_free(sni_ctx);
            return false;
        }
        SSL_CTX_set_tlsext_status_cb(sni_ctx, ocsp_status_callback);
        state->sni_contexts.emplace_back(sni.server_names, sni_ctx);
    }

    SSL_CTX* new_ctx = create_server_ctx(cert_path, key_path, options, alpn_select_callback);
    if (!new_ctx) return false;
    const bool has_sni = !state->sni_contexts.empty();
    const bool has_ocsp = !state->ocsp_response.empty();
    if (!attach_ctx_state(new_ctx, std::move(state))) {
        LOG_ERROR("Failed to attach TLS context state");
        SSL_CTX_free(new_ctx);
        return false;
    }
    SSL_CTX_set_tlsext_status_cb(new_ctx, ocsp_status_callback);
    if (has_sni) SSL_CTX_set_tlsext_servername_callback(new_ctx, servername_callback);

    SSL_CTX* old_ctx = nullptr;
    {
        std::lock_guard lock(ctx_mutex_);
        old_ctx = ctx_;
        ctx_ = new_ctx;
        options_ = options;
    }
    if (has_ocsp) LOG_INFO("OCSP stapling enabled: " + options.ocsp_staple_file);
    SSL_CTX_free(old_ctx);
    LOG_INFO("TLS context initialized (TLS 1.3 only) with ALPN (h2, http/1.1)");
    return true;
}

SSL_CTX* TLSContext::native() const {
    std::lock_guard lock(ctx_mutex_);
    return ctx_;
}

SSL* TLSContext::create_ssl(int fd) {
    SSL* ssl = nullptr;
    {
        std::lock_guard lock(ctx_mutex_);
        if (ctx_) ssl = SSL_new(ctx_);
    }
    if (!ssl) return nullptr;
    if (SSL_set_fd(ssl, fd) != 1) {
        SSL_free(ssl);
        return nullptr;
    }
    return ssl;
}

SSL* TLSContext::wrap_socket(int fd) {
    SSL* ssl = nullptr;
    {
        std::lock_guard lock(ctx_mutex_);
        if (ctx_) ssl = SSL_new(ctx_);
    }
    if (!ssl) return nullptr;

    SSL_set_fd(ssl, fd);

    // Retry loop: SSL_accept may return WANT_READ/WANT_WRITE on non-blocking fds.
    // Track elapsed time cumulatively so a slow-loris client cannot reset the
    // timeout by trickling just enough data to trigger WANT_READ each iteration.
    constexpr int handshake_timeout_ms = 5000;

    struct timespec deadline_ts{};
    clock_gettime(CLOCK_MONOTONIC, &deadline_ts);
    const auto deadline_ms = static_cast<long long>(deadline_ts.tv_sec) * 1000
                           + deadline_ts.tv_nsec / 1000000
                           + handshake_timeout_ms;

    while (true) {
        int ret = SSL_accept(ssl);
        if (ret == 1) {
            return ssl; // Handshake completed successfully
        }

        int ssl_err = SSL_get_error(ssl, ret);
        if (ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE) {
            struct timespec now_ts{};
            clock_gettime(CLOCK_MONOTONIC, &now_ts);
            const auto now_ms = static_cast<long long>(now_ts.tv_sec) * 1000
                              + now_ts.tv_nsec / 1000000;
            int remaining_ms = static_cast<int>(deadline_ms - now_ms);
            if (remaining_ms <= 0) {
                LOG_WARN("TLS handshake timed out (cumulative deadline exceeded)");
                SSL_free(ssl);
                return nullptr;
            }

            struct pollfd pfd{};
            pfd.fd = fd;
            pfd.events = (ssl_err == SSL_ERROR_WANT_READ) ? POLLIN : POLLOUT;

            int poll_ret = poll(&pfd, 1, remaining_ms);
            if (poll_ret <= 0) {
                LOG_WARN("TLS handshake timed out or poll error");
                SSL_free(ssl);
                return nullptr;
            }
            continue;
        }

        // Any other error is a real failure
        unsigned long err = ERR_get_error();
        char err_buf[256];
        ERR_error_string_n(err, err_buf, sizeof(err_buf));
        LOG_WARN(std::string("TLS handshake failed: ") + err_buf);
        SSL_free(ssl);
        return nullptr;
    }
}

} // namespace js
