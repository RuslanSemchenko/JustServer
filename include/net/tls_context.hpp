#pragma once

#include <cstdint>
#include <cstddef>
#include <string>
#include <mutex>
#include <vector>
#include <openssl/ssl.h>
#include <openssl/err.h>

namespace js {

enum class NegotiatedProtocol : std::uint8_t {
    HTTP_1_1,
    HTTP_2,
    UNKNOWN,
};

// Additional certificate served when the ClientHello SNI matches one of
// `server_names` (exact, or "*.example.com" for one extra label).
struct SniCertificate {
    std::vector<std::string> server_names;
    std::string cert_path;
    std::string key_path;
};

struct TlsOptions {
    std::string ocsp_staple_file;       // DER OCSP response for the default cert
    bool session_tickets = true;
    int session_timeout = 300;          // Seconds; 0 disables resumption
    std::vector<SniCertificate> sni_certificates;
    // Mutual TLS: clients must present a certificate chaining to mtls_ca_cert.
    // init() fails when enabled and the CA cannot be loaded.
    bool mtls_enabled = false;
    std::string mtls_ca_cert;
    int mtls_verify_depth = 3;
};

class TLSContext {
public:
    TLSContext();
    ~TLSContext();

    // Non-copyable
    TLSContext(const TLSContext&) = delete;
    TLSContext& operator=(const TLSContext&) = delete;

    // Initialize with cert and key files
    // Uses the options from the last call to the three-argument overload.
    bool init(const std::string& cert_path, const std::string& key_path);

    // Builds a fresh SSL_CTX (and per-SNI contexts); on any failure the
    // previously active context stays in place.
    bool init(const std::string& cert_path, const std::string& key_path,
              const TlsOptions& options);

    static constexpr size_t MAX_OCSP_RESPONSE_SIZE = 64 * 1024;

    // Reads and validates a DER OCSP response (bounded by MAX_OCSP_RESPONSE_SIZE).
    static bool load_ocsp_response(const std::string& path, std::string& out);

    // Case-insensitive SNI match; "*." patterns cover exactly one label.
    static bool server_name_matches(const std::string& pattern, const std::string& name);

    // Wrap a raw socket fd into an SSL connection
    SSL* wrap_socket(int fd);

    // Create an SSL object for `fd` without running the handshake; the caller
    // drives SSL_accept() itself (non-blocking sockets). Null on failure.
    SSL* create_ssl(int fd);

    // Get the negotiated ALPN protocol after handshake
    static NegotiatedProtocol get_negotiated_protocol(SSL* ssl);

    // Get the raw SSL_CTX
    SSL_CTX* native() const;

private:
    // ALPN selection callback
    static int alpn_select_callback(SSL* ssl, const unsigned char** out,
                                    unsigned char* outlen,
                                    const unsigned char* in, unsigned int inlen,
                                    void* arg);

    static int servername_callback(SSL* ssl, int* alert, void* arg);
    static int ocsp_status_callback(SSL* ssl, void* arg);

    SSL_CTX* ctx_ = nullptr;
    TlsOptions options_;
    mutable std::mutex ctx_mutex_;
};

} // namespace js
