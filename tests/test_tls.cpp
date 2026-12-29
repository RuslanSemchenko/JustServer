#include "security/anti_bot.hpp"
#include "net/tls_context.hpp"

#include <cassert>
#include <csignal>
#include <filesystem>
#include <iostream>
#include <fstream>
#include <memory>
#include <openssl/evp.h>
#include <openssl/ocsp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <string>
#include <vector>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

namespace {

bool create_test_certificate(const std::filesystem::path& cert_path,
                             const std::filesystem::path& key_path) {
    EVP_PKEY_CTX* key_context = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
    EVP_PKEY* key = nullptr;
    bool ok = key_context && EVP_PKEY_keygen_init(key_context) > 0 &&
              EVP_PKEY_CTX_set_ec_paramgen_curve_nid(key_context, NID_X9_62_prime256v1) > 0 &&
              EVP_PKEY_keygen(key_context, &key) > 0;
    X509* certificate = ok ? X509_new() : nullptr;
    ok = ok && certificate && X509_set_version(certificate, 2) == 1 &&
         ASN1_INTEGER_set(X509_get_serialNumber(certificate), 1) == 1 &&
         X509_gmtime_adj(X509_getm_notBefore(certificate), 0) != nullptr &&
         X509_gmtime_adj(X509_getm_notAfter(certificate), 3600) != nullptr &&
         X509_set_pubkey(certificate, key) == 1;
    X509_NAME* subject = certificate ? X509_get_subject_name(certificate) : nullptr;
    const unsigned char common_name[] = "localhost";
    ok = ok && subject &&
         X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC, common_name, -1, -1, 0) == 1 &&
         X509_set_issuer_name(certificate, subject) == 1 &&
         X509_sign(certificate, key, EVP_sha256()) > 0;
    BIO* cert_file = ok ? BIO_new_file(cert_path.c_str(), "w") : nullptr;
    BIO* key_file = ok ? BIO_new_file(key_path.c_str(), "w") : nullptr;
    ok = ok && cert_file && key_file &&
         PEM_write_bio_X509(cert_file, certificate) == 1 &&
         PEM_write_bio_PrivateKey(key_file, key, nullptr, nullptr, 0, nullptr, nullptr) == 1;
    BIO_free(cert_file);
    BIO_free(key_file);
    X509_free(certificate);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(key_context);
    return ok;
}

void test_client_hello_fingerprint() {
    signal(SIGPIPE, SIG_IGN);
    char directory_template[] = "/tmp/justserver-tls-test-XXXXXX";
    char* directory = mkdtemp(directory_template);
    assert(directory);
    auto cert_path = std::filesystem::path(directory) / "cert.pem";
    auto key_path = std::filesystem::path(directory) / "key.pem";
    assert(create_test_certificate(cert_path, key_path));

    js::TLSContext server_context;
    assert(server_context.init(cert_path.string(), key_path.string()));
    int sockets[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    js::TlsFingerprinter::Fingerprint fingerprint;
    std::thread server([&] {
        SSL* ssl = server_context.wrap_socket(sockets[0]);
        assert(ssl);
        fingerprint = js::TlsFingerprinter::extract_ja3(ssl, "local-test");
        SSL_free(ssl);
        close(sockets[0]);
    });

    SSL_CTX* client_context = SSL_CTX_new(TLS_client_method());
    assert(client_context);
    SSL_CTX_set_verify(client_context, SSL_VERIFY_NONE, nullptr);
    SSL* client_ssl = SSL_new(client_context);
    assert(client_ssl);
    assert(SSL_set_fd(client_ssl, sockets[1]) == 1);
    assert(SSL_connect(client_ssl) == 1);
    SSL_free(client_ssl);
    SSL_CTX_free(client_context);
    close(sockets[1]);
    server.join();

    assert(fingerprint.client_ip == "local-test");
    assert(fingerprint.ja3_hash.size() == 32);
    auto first = fingerprint.ja3_raw.find(',');
    auto second = fingerprint.ja3_raw.find(',', first + 1);
    auto third = fingerprint.ja3_raw.find(',', second + 1);
    auto fourth = fingerprint.ja3_raw.find(',', third + 1);
    assert(first != std::string::npos && second != std::string::npos &&
           third != std::string::npos && fourth != std::string::npos);
    assert(second > first + 1);
    assert(third > second + 1);
    assert(fourth > third);

    std::filesystem::remove_all(directory);
}

struct PkeyDeleter { void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); } };
struct X509Deleter { void operator()(X509* p) const { X509_free(p); } };
using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyDeleter>;
using X509Ptr = std::unique_ptr<X509, X509Deleter>;

PkeyPtr make_key() {
    return PkeyPtr(EVP_EC_gen("P-256"));
}

bool add_extension(X509* cert, X509* issuer, int nid, const char* value) {
    X509V3_CTX ctx;
    X509V3_set_ctx(&ctx, issuer, cert, nullptr, nullptr, 0);
    X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, value);
    if (!ext) return false;
    const bool ok = X509_add_ext(cert, ext, -1) == 1;
    X509_EXTENSION_free(ext);
    return ok;
}

// Issues a certificate for `cn`. Self-signed when issuer is null.
X509Ptr make_cert(const std::string& cn, EVP_PKEY* key, X509* issuer, EVP_PKEY* issuer_key,
                  bool is_ca, long serial) {
    X509Ptr cert(X509_new());
    if (!cert) return nullptr;
    X509* c = cert.get();
    X509_NAME* subject = X509_get_subject_name(c);
    bool ok = X509_set_version(c, 2) == 1 &&
              ASN1_INTEGER_set(X509_get_serialNumber(c), serial) == 1 &&
              X509_gmtime_adj(X509_getm_notBefore(c), -60) != nullptr &&
              X509_gmtime_adj(X509_getm_notAfter(c), 3600) != nullptr &&
              X509_set_pubkey(c, key) == 1 &&
              X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC,
                  reinterpret_cast<const unsigned char*>(cn.c_str()), -1, -1, 0) == 1 &&
              X509_set_issuer_name(c, issuer ? X509_get_subject_name(issuer) : subject) == 1;
    X509* signer = issuer ? issuer : c;
    if (is_ca) {
        ok = ok && add_extension(c, signer, NID_basic_constraints, "critical,CA:TRUE") &&
             add_extension(c, signer, NID_key_usage, "critical,keyCertSign,cRLSign");
    } else {
        const std::string san = "DNS:" + cn;
        ok = ok && add_extension(c, signer, NID_basic_constraints, "critical,CA:FALSE") &&
             add_extension(c, signer, NID_subject_alt_name, san.c_str());
    }
    ok = ok && X509_sign(c, issuer_key ? issuer_key : key, EVP_sha256()) > 0;
    if (!ok) return nullptr;
    return cert;
}

bool write_pem(const std::filesystem::path& cert_path, const std::vector<X509*>& chain,
               const std::filesystem::path& key_path, EVP_PKEY* key) {
    BIO* cert_file = BIO_new_file(cert_path.c_str(), "w");
    BIO* key_file = BIO_new_file(key_path.c_str(), "w");
    bool ok = cert_file && key_file;
    for (X509* cert : chain) ok = ok && PEM_write_bio_X509(cert_file, cert) == 1;
    ok = ok && PEM_write_bio_PrivateKey(key_file, key, nullptr, nullptr, 0, nullptr, nullptr) == 1;
    BIO_free(cert_file);
    BIO_free(key_file);
    return ok;
}

// Self-signed leaf + key written to <dir>/<stem>.{crt,key}.pem
bool write_self_signed(const std::filesystem::path& dir, const std::string& stem,
                       const std::string& cn) {
    PkeyPtr key = make_key();
    if (!key) return false;
    X509Ptr cert = make_cert(cn, key.get(), nullptr, nullptr, false, 7);
    return cert && write_pem(dir / (stem + ".crt.pem"), {cert.get()},
                             dir / (stem + ".key.pem"), key.get());
}

std::filesystem::path make_temp_dir() {
    char directory_template[] = "/tmp/justserver-tls-test-XXXXXX";
    char* directory = mkdtemp(directory_template);
    assert(directory);
    return directory;
}

struct HandshakeResult {
    bool ok = false;
    bool reused = false;
    long verify_result = -1;
    std::string peer_cn;
    std::string ocsp;
    SSL_SESSION* session = nullptr;  // owned by caller
};

HandshakeResult run_handshake(js::TLSContext& server_context, SSL_CTX* client_context,
                              const char* sni, bool request_ocsp,
                              SSL_SESSION* resume = nullptr) {
    int sockets[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    std::thread server([&] {
        SSL* ssl = server_context.wrap_socket(sockets[0]);
        if (ssl) {
            const char byte = 'x';
            SSL_write(ssl, &byte, 1);
            SSL_shutdown(ssl);
            SSL_free(ssl);
        }
        close(sockets[0]);
    });

    HandshakeResult result;
    SSL* client_ssl = SSL_new(client_context);
    assert(client_ssl);
    assert(SSL_set_fd(client_ssl, sockets[1]) == 1);
    if (sni) {
        assert(SSL_set_tlsext_host_name(client_ssl, sni) == 1);
        assert(SSL_set1_host(client_ssl, sni) == 1);
    }
    if (request_ocsp) SSL_set_tlsext_status_type(client_ssl, TLSEXT_STATUSTYPE_ocsp);
    if (resume) SSL_set_session(client_ssl, resume);
    if (SSL_connect(client_ssl) == 1) {
        char byte = 0;
        result.ok = SSL_read(client_ssl, &byte, 1) == 1 && byte == 'x';
        result.reused = SSL_session_reused(client_ssl) == 1;
        result.session = SSL_get1_session(client_ssl);
        X509* peer = SSL_get1_peer_certificate(client_ssl);
        if (peer) {
            char cn[256] = {};
            X509_NAME_get_text_by_NID(X509_get_subject_name(peer), NID_commonName, cn,
                                      sizeof(cn));
            result.peer_cn = cn;
            X509_free(peer);
        }
        const unsigned char* ocsp = nullptr;
        const long ocsp_len = SSL_get_tlsext_status_ocsp_resp(client_ssl, &ocsp);
        if (ocsp && ocsp_len > 0) {
            result.ocsp.assign(reinterpret_cast<const char*>(ocsp),
                               static_cast<size_t>(ocsp_len));
        }
        // A clean close_notify keeps the session resumable.
        SSL_shutdown(client_ssl);
    }
    result.verify_result = SSL_get_verify_result(client_ssl);
    SSL_free(client_ssl);
    close(sockets[1]);
    server.join();
    return result;
}

SSL_CTX* make_insecure_client() {
    SSL_CTX* client = SSL_CTX_new(TLS_client_method());
    assert(client);
    SSL_CTX_set_verify(client, SSL_VERIFY_NONE, nullptr);
    return client;
}

// Server sends leaf + intermediate, client trusts only the root.
void test_chain_with_intermediate() {
    signal(SIGPIPE, SIG_IGN);
    auto dir = make_temp_dir();
    PkeyPtr root_key = make_key(), inter_key = make_key(), leaf_key = make_key();
    assert(root_key && inter_key && leaf_key);
    X509Ptr root = make_cert("Test Root CA", root_key.get(), nullptr, nullptr, true, 1);
    assert(root);
    X509Ptr inter = make_cert("Test Intermediate CA", inter_key.get(), root.get(),
                              root_key.get(), true, 2);
    assert(inter);
    X509Ptr leaf = make_cert("localhost", leaf_key.get(), inter.get(), inter_key.get(),
                             false, 3);
    assert(leaf);
    assert(write_pem(dir / "chain.pem", {leaf.get(), inter.get()}, dir / "key.pem",
                     leaf_key.get()));
    assert(write_pem(dir / "leaf.pem", {leaf.get()}, dir / "key2.pem", leaf_key.get()));

    SSL_CTX* client = SSL_CTX_new(TLS_client_method());
    assert(client);
    assert(X509_STORE_add_cert(SSL_CTX_get_cert_store(client), root.get()) == 1);
    SSL_CTX_set_verify(client, SSL_VERIFY_PEER, nullptr);

    js::TLSContext full_chain;
    assert(full_chain.init((dir / "chain.pem").string(), (dir / "key.pem").string()));
    auto ok = run_handshake(full_chain, client, "localhost", false);
    assert(ok.ok);
    assert(ok.verify_result == X509_V_OK);
    SSL_SESSION_free(ok.session);

    // Leaf only: the client cannot reach its root and must reject.
    js::TLSContext leaf_only;
    assert(leaf_only.init((dir / "leaf.pem").string(), (dir / "key2.pem").string()));
    auto bad = run_handshake(leaf_only, client, "localhost", false);
    assert(!bad.ok);
    SSL_SESSION_free(bad.session);

    SSL_CTX_free(client);
    std::filesystem::remove_all(dir);
}

void test_sni_certificates() {
    signal(SIGPIPE, SIG_IGN);
    assert(js::TLSContext::server_name_matches("Example.test", "example.TEST"));
    assert(js::TLSContext::server_name_matches("*.example.test", "a.example.test"));
    assert(!js::TLSContext::server_name_matches("*.example.test", "example.test"));
    assert(!js::TLSContext::server_name_matches("*.example.test", "a.b.example.test"));
    assert(!js::TLSContext::server_name_matches("*.example.test", ".example.test"));
    assert(!js::TLSContext::server_name_matches("", "a"));

    auto dir = make_temp_dir();
    assert(write_self_signed(dir, "default", "default.test"));
    assert(write_self_signed(dir, "vhost", "vhost.example.test"));

    js::TlsOptions options;
    js::SniCertificate sni;
    sni.server_names = {"*.example.test", "other.test"};
    sni.cert_path = (dir / "vhost.crt.pem").string();
    sni.key_path = (dir / "vhost.key.pem").string();
    options.sni_certificates.push_back(sni);

    js::TLSContext context;
    assert(context.init((dir / "default.crt.pem").string(),
                        (dir / "default.key.pem").string(), options));
    SSL_CTX* client = make_insecure_client();

    auto matched = run_handshake(context, client, "a.example.test", false);
    assert(matched.ok && matched.peer_cn == "vhost.example.test");
    SSL_SESSION_free(matched.session);
    auto second = run_handshake(context, client, "OTHER.test", false);
    assert(second.ok && second.peer_cn == "vhost.example.test");
    SSL_SESSION_free(second.session);
    auto unmatched = run_handshake(context, client, "unknown.test", false);
    assert(unmatched.ok && unmatched.peer_cn == "default.test");
    SSL_SESSION_free(unmatched.session);
    auto no_sni = run_handshake(context, client, nullptr, false);
    assert(no_sni.ok && no_sni.peer_cn == "default.test");
    SSL_SESSION_free(no_sni.session);

    // A broken SNI certificate fails the whole init and keeps the old context.
    SSL_CTX* before = context.native();
    options.sni_certificates[0].key_path = (dir / "default.key.pem").string();
    assert(!context.init((dir / "default.crt.pem").string(),
                         (dir / "default.key.pem").string(), options));
    assert(context.native() == before);

    SSL_CTX_free(client);
    std::filesystem::remove_all(dir);
}

bool write_bytes(const std::filesystem::path& path, const std::string& data) {
    std::ofstream out(path, std::ios::binary);
    out.write(data.data(), static_cast<std::streamsize>(data.size()));
    return static_cast<bool>(out);
}

void test_ocsp_stapling() {
    signal(SIGPIPE, SIG_IGN);
    auto dir = make_temp_dir();
    assert(write_self_signed(dir, "server", "localhost"));
    const auto cert = (dir / "server.crt.pem").string();
    const auto key = (dir / "server.key.pem").string();

    OCSP_RESPONSE* response = OCSP_response_create(OCSP_RESPONSE_STATUS_TRYLATER, nullptr);
    assert(response);
    unsigned char* der = nullptr;
    const int der_len = i2d_OCSP_RESPONSE(response, &der);
    assert(der_len > 0);
    const std::string der_bytes(reinterpret_cast<const char*>(der), static_cast<size_t>(der_len));
    OPENSSL_free(der);
    OCSP_RESPONSE_free(response);
    assert(write_bytes(dir / "ocsp.der", der_bytes));

    js::TlsOptions options;
    options.ocsp_staple_file = (dir / "ocsp.der").string();
    js::TLSContext context;
    assert(context.init(cert, key, options));
    SSL_CTX* client = make_insecure_client();
    auto stapled = run_handshake(context, client, "localhost", true);
    assert(stapled.ok && stapled.ocsp == der_bytes);
    SSL_SESSION_free(stapled.session);

    // Not requested by the client -> nothing stapled.
    auto plain = run_handshake(context, client, "localhost", false);
    assert(plain.ok && plain.ocsp.empty());
    SSL_SESSION_free(plain.session);

    // Invalid inputs are rejected and keep the previous context.
    SSL_CTX* before = context.native();
    std::string loaded;
    assert(write_bytes(dir / "garbage.der", "not an ocsp response"));
    assert(!js::TLSContext::load_ocsp_response((dir / "garbage.der").string(), loaded));
    assert(write_bytes(dir / "trailing.der", der_bytes + "x"));
    assert(!js::TLSContext::load_ocsp_response((dir / "trailing.der").string(), loaded));
    assert(write_bytes(dir / "huge.der",
                       std::string(js::TLSContext::MAX_OCSP_RESPONSE_SIZE + 1, '\x30')));
    assert(!js::TLSContext::load_ocsp_response((dir / "huge.der").string(), loaded));
    assert(write_bytes(dir / "empty.der", ""));
    assert(!js::TLSContext::load_ocsp_response((dir / "empty.der").string(), loaded));
    assert(!js::TLSContext::load_ocsp_response((dir / "missing.der").string(), loaded));
    options.ocsp_staple_file = (dir / "huge.der").string();
    assert(!context.init(cert, key, options));
    assert(context.native() == before);

    // Reload picks up a changed file.
    OCSP_RESPONSE* other = OCSP_response_create(OCSP_RESPONSE_STATUS_INTERNALERROR, nullptr);
    der = nullptr;
    const int other_len = i2d_OCSP_RESPONSE(other, &der);
    assert(other_len > 0);
    const std::string other_bytes(reinterpret_cast<const char*>(der),
                                  static_cast<size_t>(other_len));
    OPENSSL_free(der);
    OCSP_RESPONSE_free(other);
    assert(write_bytes(dir / "ocsp.der", other_bytes));
    assert(context.init(cert, key));  // reuses the stored options (ocsp.der)
    auto reloaded = run_handshake(context, client, "localhost", true);
    assert(reloaded.ok && reloaded.ocsp == other_bytes);
    SSL_SESSION_free(reloaded.session);

    SSL_CTX_free(client);
    std::filesystem::remove_all(dir);
}

void test_session_resumption_and_early_data() {
    signal(SIGPIPE, SIG_IGN);
    auto dir = make_temp_dir();
    assert(write_self_signed(dir, "server", "localhost"));
    const auto cert = (dir / "server.crt.pem").string();
    const auto key = (dir / "server.key.pem").string();
    SSL_CTX* client = make_insecure_client();

    js::TLSContext context;
    assert(context.init(cert, key, js::TlsOptions{}));
    assert(SSL_CTX_get_max_early_data(context.native()) == 0);
    assert(SSL_CTX_get_recv_max_early_data(context.native()) == 0);
    assert(SSL_CTX_get_timeout(context.native()) == 300);
    assert(SSL_CTX_get_min_proto_version(context.native()) == TLS1_3_VERSION);

    auto first = run_handshake(context, client, "localhost", false);
    assert(first.ok && !first.reused && first.session);
    assert(SSL_SESSION_is_resumable(first.session) == 1);
    assert(SSL_SESSION_get_max_early_data(first.session) == 0);
    auto resumed = run_handshake(context, client, "localhost", false, first.session);
    assert(resumed.ok && resumed.reused);
    SSL_SESSION_free(resumed.session);

    // Reload rotates the in-memory ticket keys: old tickets no longer resume.
    assert(context.init(cert, key));
    auto after_reload = run_handshake(context, client, "localhost", false, first.session);
    assert(after_reload.ok && !after_reload.reused);
    SSL_SESSION_free(after_reload.session);
    SSL_SESSION_free(first.session);

    // Timeout 0 disables resumption entirely.
    js::TlsOptions no_resume;
    no_resume.session_timeout = 0;
    js::TLSContext disabled;
    assert(disabled.init(cert, key, no_resume));
    auto a = run_handshake(disabled, client, "localhost", false);
    assert(a.ok);
    auto b = run_handshake(disabled, client, "localhost", false, a.session);
    assert(b.ok && !b.reused);
    SSL_SESSION_free(a.session);
    SSL_SESSION_free(b.session);

    // Tickets off: no stateless tickets are issued.
    js::TlsOptions no_tickets;
    no_tickets.session_tickets = false;
    js::TLSContext stateful;
    assert(stateful.init(cert, key, no_tickets));
    assert((SSL_CTX_get_options(stateful.native()) & SSL_OP_NO_TICKET) != 0);
    assert((SSL_CTX_get_options(context.native()) & SSL_OP_NO_TICKET) == 0);

    SSL_CTX_free(client);
    std::filesystem::remove_all(dir);
}

void test_mutual_tls() {
    const auto dir = make_temp_dir();
    assert(write_self_signed(dir, "server", "localhost"));

    PkeyPtr ca_key = make_key();
    X509Ptr ca = make_cert("Test Client CA", ca_key.get(), nullptr, nullptr, true, 100);
    PkeyPtr client_key = make_key();
    X509Ptr client = make_cert("client", client_key.get(), ca.get(), ca_key.get(), false, 101);
    PkeyPtr rogue_ca_key = make_key();
    X509Ptr rogue_ca = make_cert("Rogue CA", rogue_ca_key.get(), nullptr, nullptr, true, 200);
    PkeyPtr rogue_key = make_key();
    X509Ptr rogue = make_cert("client", rogue_key.get(), rogue_ca.get(), rogue_ca_key.get(),
                              false, 201);
    assert(ca && client && rogue_ca && rogue);
    assert(write_pem(dir / "ca.pem", {ca.get()}, dir / "ca.key.pem", ca_key.get()));

    const std::string cert = (dir / "server.crt.pem").string();
    const std::string key = (dir / "server.key.pem").string();

    // Fail closed: enabled without CA, or with an unreadable/empty CA file.
    js::TlsOptions options;
    options.mtls_enabled = true;
    js::TLSContext broken;
    assert(!broken.init(cert, key, options));
    options.mtls_ca_cert = (dir / "missing.pem").string();
    assert(!broken.init(cert, key, options));
    { std::ofstream empty(dir / "empty.pem"); }
    options.mtls_ca_cert = (dir / "empty.pem").string();
    assert(!broken.init(cert, key, options));

    options.mtls_ca_cert = (dir / "ca.pem").string();
    js::TLSContext context;
    assert(context.init(cert, key, options));

    auto make_client = [](X509* client_cert, EVP_PKEY* client_pkey) {
        SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
        assert(ctx);
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
        if (client_cert) {
            assert(SSL_CTX_use_certificate(ctx, client_cert) == 1);
            assert(SSL_CTX_use_PrivateKey(ctx, client_pkey) == 1);
        }
        return ctx;
    };

    SSL_CTX* good = make_client(client.get(), client_key.get());
    auto accepted = run_handshake(context, good, nullptr, false);
    assert(accepted.ok);
    SSL_SESSION_free(accepted.session);
    SSL_CTX_free(good);

    SSL_CTX* none = make_client(nullptr, nullptr);
    auto no_cert = run_handshake(context, none, nullptr, false);
    assert(!no_cert.ok);
    SSL_SESSION_free(no_cert.session);
    SSL_CTX_free(none);

    SSL_CTX* bad = make_client(rogue.get(), rogue_key.get());
    auto wrong_ca = run_handshake(context, bad, nullptr, false);
    assert(!wrong_ca.ok);
    SSL_SESSION_free(wrong_ca.session);
    SSL_CTX_free(bad);

    // Without mTLS a client without certificate is accepted.
    js::TLSContext plain;
    assert(plain.init(cert, key, js::TlsOptions{}));
    SSL_CTX* anon = make_client(nullptr, nullptr);
    auto anon_result = run_handshake(plain, anon, nullptr, false);
    assert(anon_result.ok);
    SSL_SESSION_free(anon_result.session);
    SSL_CTX_free(anon);

    std::filesystem::remove_all(dir);
}

} // namespace

void run_tls_tests() {
    test_client_hello_fingerprint();
    std::cout << "  [PASS] TLS ClientHello JA3 fingerprint capture\n";
    test_chain_with_intermediate();
    std::cout << "  [PASS] TLS leaf+intermediate chain verifies against root only\n";
    test_sni_certificates();
    std::cout << "  [PASS] TLS SNI certificate selection with default fallback\n";
    test_ocsp_stapling();
    std::cout << "  [PASS] TLS OCSP stapling, size limit and reload\n";
    test_session_resumption_and_early_data();
    std::cout << "  [PASS] TLS session resumption, ticket rotation, no 0-RTT\n";
    test_mutual_tls();
    std::cout << "  [PASS] TLS mutual authentication (mtls_*) fails closed\n";
}
