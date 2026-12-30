#include "security/acme_client.hpp"
#include "acme_internal.hpp"

#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/sha.h>

#include <array>
#include <string>
#include <string_view>
#include <vector>

namespace js {

using namespace acme_detail;

namespace acme_detail {

std::string json_string(std::string_view value) {
    std::string result = "\"";
    for (unsigned char ch : value) {
        switch (ch) {
            case '"': result += "\\\""; break;
            case '\\': result += "\\\\"; break;
            case '\b': result += "\\b"; break;
            case '\f': result += "\\f"; break;
            case '\n': result += "\\n"; break;
            case '\r': result += "\\r"; break;
            case '\t': result += "\\t"; break;
            default:
                if (ch < 0x20) {
                    static constexpr char hex[] = "0123456789abcdef";
                    result += "\\u00";
                    result += hex[ch >> 4];
                    result += hex[ch & 0x0f];
                } else {
                    result += static_cast<char>(ch);
                }
        }
    }
    result += '"';
    return result;
}

std::string encode_base64url(std::string_view data) {
    static constexpr char table[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string result;
    result.reserve((data.size() + 2) / 3 * 4);
    size_t i = 0;
    for (; i + 2 < data.size(); i += 3) {
        uint32_t n = (static_cast<uint8_t>(data[i]) << 16) |
                     (static_cast<uint8_t>(data[i + 1]) << 8) |
                     static_cast<uint8_t>(data[i + 2]);
        result += table[(n >> 18) & 0x3f];
        result += table[(n >> 12) & 0x3f];
        result += table[(n >> 6) & 0x3f];
        result += table[n & 0x3f];
    }
    if (i + 1 == data.size()) {
        uint32_t n = static_cast<uint8_t>(data[i]) << 16;
        result += table[(n >> 18) & 0x3f];
        result += table[(n >> 12) & 0x3f];
    } else if (i + 2 == data.size()) {
        uint32_t n = (static_cast<uint8_t>(data[i]) << 16) |
                     (static_cast<uint8_t>(data[i + 1]) << 8);
        result += table[(n >> 18) & 0x3f];
        result += table[(n >> 12) & 0x3f];
        result += table[(n >> 6) & 0x3f];
    }
    return result;
}

std::optional<std::string> base64url_digest(std::string_view data) {
    std::array<unsigned char, SHA256_DIGEST_LENGTH> digest{};
    if (!EVP_Digest(data.data(), data.size(), digest.data(), nullptr, EVP_sha256(), nullptr))
        return std::nullopt;
    return encode_base64url(std::string_view(
        reinterpret_cast<const char*>(digest.data()), digest.size()));
}

} // namespace acme_detail

// === Crypto helpers ===

std::string AcmeClient::generate_ec_key() {
    EVP_PKEY* pkey = nullptr;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
    if (!ctx) return {};

    std::string result;

    if (EVP_PKEY_keygen_init(ctx) <= 0) { EVP_PKEY_CTX_free(ctx); return {}; }
    if (EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_X9_62_prime256v1) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        return {};
    }
    if (EVP_PKEY_keygen(ctx, &pkey) <= 0) { EVP_PKEY_CTX_free(ctx); return {}; }

    BIO* bio = BIO_new(BIO_s_mem());
    if (bio && PEM_write_bio_PrivateKey(bio, pkey, nullptr, nullptr, 0, nullptr, nullptr)) {
        char* data = nullptr;
        long len = BIO_get_mem_data(bio, &data);
        result.assign(data, static_cast<size_t>(len));
    }

    BIO_free(bio);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);

    return result;
}

std::string AcmeClient::create_csr(const std::vector<std::string>& domains,
                                    const std::string& key_pem) {
    if (domains.empty()) return {};
    BIO* key_bio = BIO_new_mem_buf(key_pem.data(), static_cast<int>(key_pem.size()));
    if (!key_bio) return {};

    EVP_PKEY* pkey = PEM_read_bio_PrivateKey(key_bio, nullptr, nullptr, nullptr);
    BIO_free(key_bio);
    if (!pkey) return {};

    X509_REQ* req = X509_REQ_new();
    if (!req) { EVP_PKEY_free(pkey); return {}; }

    X509_REQ_set_version(req, 0);

    X509_NAME* name = X509_REQ_get_subject_name(req);
    bool ok = X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
        reinterpret_cast<const unsigned char*>(domains.front().c_str()), -1, -1, 0) == 1;
    ok = ok && X509_REQ_set_pubkey(req, pkey) == 1;
    std::string san_names;
    for (const auto& domain : domains) {
        if (!valid_domain(domain)) {
            ok = false;
            break;
        }
        if (!san_names.empty()) san_names += ',';
        san_names += "DNS:" + domain;
    }
    X509_EXTENSION* san = X509V3_EXT_conf_nid(
        nullptr, nullptr, NID_subject_alt_name,
        san_names.data());
    if (san) {
        STACK_OF(X509_EXTENSION)* extensions = sk_X509_EXTENSION_new_null();
        if (extensions && sk_X509_EXTENSION_push(extensions, san) == 1) {
            ok = ok && X509_REQ_add_extensions(req, extensions) == 1;
            sk_X509_EXTENSION_pop_free(extensions, X509_EXTENSION_free);
        } else {
            X509_EXTENSION_free(san);
            sk_X509_EXTENSION_free(extensions);
            ok = false;
        }
    } else {
        ok = false;
    }
    ok = ok && X509_REQ_sign(req, pkey, EVP_sha256()) > 0;

    BIO* bio = BIO_new(BIO_s_mem());
    std::string result;
    if (ok && bio && i2d_X509_REQ_bio(bio, req)) {
        char* data = nullptr;
        long len = BIO_get_mem_data(bio, &data);
        result.assign(data, static_cast<size_t>(len));
    }

    BIO_free(bio);
    X509_REQ_free(req);
    EVP_PKEY_free(pkey);

    return result;
}

std::string AcmeClient::base64url_encode(std::string_view data) {
    return encode_base64url(data);
}

std::string AcmeClient::account_jwk(const std::string& account_key) {
    BIO* bio = BIO_new_mem_buf(account_key.data(), static_cast<int>(account_key.size()));
    if (!bio) return {};
    EVP_PKEY* pkey = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!pkey) return {};

    std::array<char, 80> group_name{};
    size_t group_name_length = 0;
    bool ok = EVP_PKEY_is_a(pkey, "EC") == 1 && EVP_PKEY_get_bits(pkey) == 256 &&
              EVP_PKEY_get_utf8_string_param(pkey, OSSL_PKEY_PARAM_GROUP_NAME,
                                             group_name.data(), group_name.size(),
                                             &group_name_length) == 1 &&
              (std::string_view(group_name.data()) == "prime256v1" ||
               std::string_view(group_name.data()) == "secp256r1");
    BIGNUM* x = nullptr;
    BIGNUM* y = nullptr;
    ok = ok && EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_X, &x) == 1 &&
         EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_Y, &y) == 1;
    std::array<unsigned char, 32> x_bytes{};
    std::array<unsigned char, 32> y_bytes{};
    ok = ok && BN_bn2binpad(x, x_bytes.data(), static_cast<int>(x_bytes.size())) ==
                   static_cast<int>(x_bytes.size()) &&
         BN_bn2binpad(y, y_bytes.data(), static_cast<int>(y_bytes.size())) ==
                   static_cast<int>(y_bytes.size());
    std::string result;
    if (ok) {
        result = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"" +
                 base64url_encode(std::string_view(
                     reinterpret_cast<const char*>(x_bytes.data()), x_bytes.size())) +
                 "\",\"y\":\"" +
                 base64url_encode(std::string_view(
                     reinterpret_cast<const char*>(y_bytes.data()), y_bytes.size())) +
                 "\"}";
    }
    BN_free(x);
    BN_free(y);
    EVP_PKEY_free(pkey);
    return result;
}

std::string AcmeClient::account_thumbprint(const std::string& account_key) {
    auto jwk = account_jwk(account_key);
    if (jwk.empty()) return {};
    return base64url_digest(jwk).value_or("");
}

std::string AcmeClient::create_jws(const std::string& payload, const std::string& url,
                                    const std::string& account_key, const std::string& kid,
                                    const std::string& nonce) {
    if (nonce.empty() || url.empty()) return {};
    std::string protected_json = "{\"alg\":\"ES256\",\"nonce\":" + json_string(nonce) +
                                 ",\"url\":" + json_string(url);
    if (kid.empty()) {
        auto jwk = account_jwk(account_key);
        if (jwk.empty()) return {};
        protected_json += ",\"jwk\":" + jwk;
    } else {
        protected_json += ",\"kid\":" + json_string(kid);
    }
    protected_json += '}';
    auto protected64 = base64url_encode(protected_json);
    auto payload64 = base64url_encode(payload);
    std::string signing_input = protected64 + "." + payload64;

    BIO* bio = BIO_new_mem_buf(account_key.data(), static_cast<int>(account_key.size()));
    if (!bio) return {};
    EVP_PKEY* pkey = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!pkey) return {};
    EVP_MD_CTX* context = EVP_MD_CTX_new();
    size_t signature_size = 0;
    bool ok = context && EVP_DigestSignInit(context, nullptr, EVP_sha256(), nullptr, pkey) == 1 &&
              EVP_DigestSignUpdate(context, signing_input.data(), signing_input.size()) == 1 &&
              EVP_DigestSignFinal(context, nullptr, &signature_size) == 1;
    std::vector<unsigned char> der(signature_size);
    ok = ok && EVP_DigestSignFinal(context, der.data(), &signature_size) == 1;
    der.resize(signature_size);
    const unsigned char* der_cursor = der.data();
    ECDSA_SIG* ecdsa_sig = ok ? d2i_ECDSA_SIG(nullptr, &der_cursor,
                                               static_cast<long>(der.size())) : nullptr;
    std::array<unsigned char, 64> raw_signature{};
    if (!ecdsa_sig) {
        ok = false;
    } else {
        const BIGNUM* r = nullptr;
        const BIGNUM* s = nullptr;
        ECDSA_SIG_get0(ecdsa_sig, &r, &s);
        ok = BN_bn2binpad(r, raw_signature.data(), 32) == 32 &&
             BN_bn2binpad(s, raw_signature.data() + 32, 32) == 32;
    }
    std::string result;
    if (ok) {
        result = "{\"protected\":" + json_string(protected64) +
                 ",\"payload\":" + json_string(payload64) +
                 ",\"signature\":\"" +
                 base64url_encode(std::string_view(
                     reinterpret_cast<const char*>(raw_signature.data()), raw_signature.size())) +
                 "\"}";
    }
    ECDSA_SIG_free(ecdsa_sig);
    EVP_MD_CTX_free(context);
    EVP_PKEY_free(pkey);
    return result;
}

} // namespace js
