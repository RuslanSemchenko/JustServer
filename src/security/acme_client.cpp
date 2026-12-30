#include "security/acme_client.hpp"
#include "acme_internal.hpp"
#include "core/logger.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <array>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <filesystem>
#include <sstream>
#include <vector>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace js {
namespace {

bool write_private_file(const std::filesystem::path& path, std::string_view contents) {
    auto temporary = path.string() + ".tmp.XXXXXX";
    std::vector<char> template_path(temporary.begin(), temporary.end());
    template_path.push_back('\0');
    int fd = mkstemp(template_path.data());
    if (fd < 0) return false;
    bool ok = fchmod(fd, 0600) == 0;
    if (ok && fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) ok = false;
    size_t written = 0;
    while (ok && written < contents.size()) {
        ssize_t count = write(fd, contents.data() + written, contents.size() - written);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) {
            ok = false;
            break;
        }
        written += static_cast<size_t>(count);
    }
    if (ok && fsync(fd) != 0) ok = false;
    if (close(fd) != 0) ok = false;
    if (ok && rename(template_path.data(), path.c_str()) == 0) return true;
    unlink(template_path.data());
    return false;
}

constexpr char kEncryptedKeyMagic[8] = {'J', 'S', 'A', 'C', 'M', 'E', '1', '\0'};
constexpr size_t kSaltSize = 16;
constexpr size_t kIvSize = 12;
constexpr size_t kTagSize = 16;
constexpr size_t kAesKeySize = 32;
constexpr int kPbkdf2Iterations = 600000;
constexpr size_t kMaxAccountKeyBytes = 1024 * 1024;
constexpr size_t kMaxSecretBytes = 65536;

bool derive_account_key(std::string_view secret, const unsigned char* salt,
                        std::array<unsigned char, kAesKeySize>& out_key) {
    return PKCS5_PBKDF2_HMAC(secret.data(), static_cast<int>(secret.size()),
                             salt, static_cast<int>(kSaltSize),
                             kPbkdf2Iterations, EVP_sha256(),
                             static_cast<int>(out_key.size()), out_key.data()) == 1;
}

std::optional<std::string> encrypt_account_key(std::string_view plaintext,
                                               std::string_view secret) {
    if (plaintext.empty() || plaintext.size() > kMaxAccountKeyBytes ||
        secret.empty() || secret.size() > kMaxSecretBytes) {
        return std::nullopt;
    }

    std::array<unsigned char, kSaltSize> salt{};
    std::array<unsigned char, kIvSize> iv{};
    if (RAND_bytes(salt.data(), static_cast<int>(salt.size())) != 1 ||
        RAND_bytes(iv.data(), static_cast<int>(iv.size())) != 1) {
        return std::nullopt;
    }

    std::array<unsigned char, kAesKeySize> aes_key{};
    if (!derive_account_key(secret, salt.data(), aes_key)) {
        OPENSSL_cleanse(aes_key.data(), aes_key.size());
        return std::nullopt;
    }

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        OPENSSL_cleanse(aes_key.data(), aes_key.size());
        return std::nullopt;
    }

    std::string out(sizeof(kEncryptedKeyMagic) + kSaltSize + kIvSize + kTagSize + plaintext.size(), '\0');
    size_t offset = 0;
    std::memcpy(out.data() + offset, kEncryptedKeyMagic, sizeof(kEncryptedKeyMagic));
    offset += sizeof(kEncryptedKeyMagic);
    std::memcpy(out.data() + offset, salt.data(), kSaltSize);
    offset += kSaltSize;
    std::memcpy(out.data() + offset, iv.data(), kIvSize);
    offset += kIvSize;
    size_t tag_offset = offset;
    offset += kTagSize;

    int len1 = 0;
    int len2 = 0;
    bool ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(kIvSize), nullptr) == 1 &&
              EVP_EncryptInit_ex(ctx, nullptr, nullptr, aes_key.data(), iv.data()) == 1 &&
              EVP_EncryptUpdate(ctx, reinterpret_cast<unsigned char*>(out.data() + offset), &len1,
                                reinterpret_cast<const unsigned char*>(plaintext.data()),
                                static_cast<int>(plaintext.size())) == 1 &&
              EVP_EncryptFinal_ex(ctx, reinterpret_cast<unsigned char*>(out.data() + offset + len1), &len2) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, static_cast<int>(kTagSize),
                                  out.data() + tag_offset) == 1;

    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(aes_key.data(), aes_key.size());
    if (!ok) return std::nullopt;

    out.resize(offset + static_cast<size_t>(len1 + len2));
    return out;
}

std::optional<std::string> decrypt_account_key(std::string_view blob,
                                               std::string_view secret) {
    constexpr size_t kHeaderSize = sizeof(kEncryptedKeyMagic) + kSaltSize + kIvSize + kTagSize;
    if (blob.size() <= kHeaderSize || blob.size() > kHeaderSize + kMaxAccountKeyBytes ||
        secret.empty() || secret.size() > kMaxSecretBytes) {
        return std::nullopt;
    }
    if (std::memcmp(blob.data(), kEncryptedKeyMagic, sizeof(kEncryptedKeyMagic)) != 0) {
        return std::nullopt;
    }

    const auto* salt = reinterpret_cast<const unsigned char*>(blob.data() + sizeof(kEncryptedKeyMagic));
    const auto* iv = salt + kSaltSize;
    const auto* tag = iv + kIvSize;
    const auto* ciphertext = tag + kTagSize;
    size_t ciphertext_len = blob.size() - kHeaderSize;

    std::array<unsigned char, kAesKeySize> aes_key{};
    if (!derive_account_key(secret, salt, aes_key)) {
        OPENSSL_cleanse(aes_key.data(), aes_key.size());
        return std::nullopt;
    }

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        OPENSSL_cleanse(aes_key.data(), aes_key.size());
        return std::nullopt;
    }

    std::string plaintext(ciphertext_len, '\0');
    std::array<unsigned char, kTagSize> tag_copy{};
    std::memcpy(tag_copy.data(), tag, kTagSize);

    int len1 = 0;
    int len2 = 0;
    bool ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(kIvSize), nullptr) == 1 &&
              EVP_DecryptInit_ex(ctx, nullptr, nullptr, aes_key.data(), iv) == 1 &&
              EVP_DecryptUpdate(ctx, reinterpret_cast<unsigned char*>(plaintext.data()), &len1,
                                ciphertext, static_cast<int>(ciphertext_len)) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, static_cast<int>(kTagSize),
                                  tag_copy.data()) == 1 &&
              EVP_DecryptFinal_ex(ctx, reinterpret_cast<unsigned char*>(plaintext.data() + len1), &len2) == 1;

    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(aes_key.data(), aes_key.size());
    if (!ok) {
        OPENSSL_cleanse(plaintext.data(), plaintext.size());
        return std::nullopt;
    }

    plaintext.resize(static_cast<size_t>(len1) + static_cast<size_t>(len2));
    return plaintext;
}

} // namespace

AcmeClient::AcmeClient(Config config)
    : config_(std::move(config)), http_client_(config_.http) {
    if (config_.use_staging &&
        config_.directory_url == "https://acme-v02.api.letsencrypt.org/directory") {
        config_.directory_url = "https://acme-staging-v02.api.letsencrypt.org/directory";
    }
}

AcmeClient::~AcmeClient() = default;

bool AcmeClient::initialize() {
    if (config_.directory_url.empty() || config_.domains.empty() ||
        config_.authorization_timeout.count() <= 0 ||
        config_.poll_interval.count() <= 0) {
        LOG_ERROR("ACME: invalid directory, domain list, or polling timeout");
        return false;
    }
    // The directory bootstraps every other endpoint, so it must be https.
    if (!acme_detail::secure_acme_url(config_.directory_url)) {
        LOG_ERROR("ACME: directory URL must use https: " + config_.directory_url);
        return false;
    }
    for (const auto& domain : config_.domains) {
        if (!valid_domain(domain)) {
            LOG_ERROR("ACME: invalid DNS domain: " + domain);
            return false;
        }
    }

    // Create storage directory
    std::error_code ec;
    std::filesystem::create_directories(config_.storage_path, ec);
    if (ec) {
        LOG_ERROR("ACME: Failed to create storage dir: " + config_.storage_path +
                  ": " + ec.message());
        return false;
    }
    std::filesystem::permissions(config_.storage_path, std::filesystem::perms::owner_all,
                                 std::filesystem::perm_options::replace, ec);
    if (ec) {
        LOG_ERROR("ACME: failed to restrict storage directory permissions: " + ec.message());
        return false;
    }

    const bool has_secret = !resolve_account_key_secret().empty();
    if (!has_secret) {
        LOG_WARN("ACME: no account key secret configured, account_key.pem is not encrypted");
    }

    // Load or generate account key. An existing key is never replaced by a new one.
    auto account_key_path = std::filesystem::path(config_.storage_path) / "account_key.pem";
    if (std::filesystem::exists(account_key_path)) {
        bool was_plaintext = false;
        auto key = load_account_key(&was_plaintext);
        if (!key) {
            LOG_ERROR("ACME: cannot load account key (encrypted key with a missing or "
                      "wrong secret, or a damaged file)");
            return false;
        }
        account_key_pem_ = *key;
        LOG_INFO("ACME: Loaded existing account key");
        if (was_plaintext && has_secret) {
            if (!save_account_key(account_key_pem_)) {
                LOG_ERROR("ACME: failed to encrypt existing account key");
                return false;
            }
            LOG_INFO("ACME: Encrypted existing account key");
        }
    } else {
        account_key_pem_ = generate_ec_key();
        if (account_key_pem_.empty()) {
            LOG_ERROR("ACME: Failed to generate account key");
            return false;
        }
        if (!save_account_key(account_key_pem_)) {
            LOG_ERROR("ACME: failed to persist account private key");
            return false;
        }
        LOG_INFO("ACME: Generated new EC P-256 account key");
    }

    // Load existing certificates
    for (const auto& domain : config_.domains) {
        auto cert = load_cert(domain);
        if (cert && cert->valid) {
            std::lock_guard lock(certs_mutex_);
            certificates_[domain] = *cert;
            LOG_INFO("ACME: Loaded certificate for " + domain);
        }
    }

    return register_account();
}

bool AcmeClient::obtain_certificates() {
    if (account_key_pem_.empty() || account_kid_.empty()) {
        LOG_ERROR("ACME: initialize must succeed before obtaining certificates");
        return false;
    }
    bool needs_order = false;
    auto now = std::chrono::system_clock::now();
    {
        std::lock_guard lock(certs_mutex_);
        for (const auto& domain : config_.domains) {
            auto it = certificates_.find(domain);
            if (it == certificates_.end() || !it->second.valid) {
                needs_order = true;
                break;
            }
            auto days_until_expiry = std::chrono::duration_cast<std::chrono::hours>(
                it->second.not_after - now).count() / 24;
            if (days_until_expiry <= config_.renew_before_days) {
                needs_order = true;
                break;
            }
        }
    }
    if (!needs_order) return true;
    LOG_INFO("ACME: obtaining a certificate covering all configured domains");
    return create_order(config_.domains.front());
}

bool AcmeClient::check_and_renew() {
    auto now = std::chrono::system_clock::now();
    bool needs_renewal = false;
    {
        std::lock_guard lock(certs_mutex_);
        for (const auto& domain : config_.domains) {
            auto it = certificates_.find(domain);
            if (it == certificates_.end() || !it->second.valid) {
                LOG_INFO("ACME: no valid cached certificate for " + domain + ", obtaining one");
                needs_renewal = true;
                continue;
            }
            auto days_until_expiry = std::chrono::duration_cast<std::chrono::hours>(
                it->second.not_after - now).count() / 24;
            if (days_until_expiry <= config_.renew_before_days) {
                LOG_INFO("ACME: Certificate for " + domain + " expires in " +
                         std::to_string(days_until_expiry) + " days, renewing...");
                needs_renewal = true;
            }
        }
    }
    if (needs_renewal && !create_order(config_.domains.front())) {
        LOG_ERROR("ACME: renewal failed");
        return false;
    }
    return true;
}

std::optional<AcmeClient::CertInfo> AcmeClient::get_certificate(std::string_view domain) const {
    std::lock_guard lock(certs_mutex_);
    auto it = certificates_.find(std::string(domain));
    if (it != certificates_.end()) return it->second;
    return std::nullopt;
}

std::optional<std::string> AcmeClient::handle_challenge(std::string_view token) const {
    std::lock_guard lock(challenges_mutex_);
    auto it = active_challenges_.find(std::string(token));
    if (it != active_challenges_.end()) return it->second;
    return std::nullopt;
}

bool AcmeClient::valid_domain(std::string_view domain) {
    if (domain.empty() || domain.size() > 253 || domain.front() == '.' ||
        domain.back() == '.' || domain.contains("..") ||
        domain.contains('*')) return false;
    size_t start = 0;
    while (start < domain.size()) {
        size_t end = domain.find('.', start);
        if (end == std::string_view::npos) end = domain.size();
        auto label = domain.substr(start, end - start);
        if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-')
            return false;
        for (unsigned char ch : label) {
            if (!std::isalnum(ch) && ch != '-') return false;
        }
        start = end + 1;
    }
    return true;
}

// === Storage helpers ===

bool AcmeClient::save_cert(const std::string& domain, const CertInfo& cert) const {
    if (!valid_domain(domain)) return false;
    auto dir = std::filesystem::path(config_.storage_path) / domain;
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    if (ec) return false;
    std::filesystem::permissions(dir, std::filesystem::perms::owner_all,
                                 std::filesystem::perm_options::replace, ec);
    if (ec) return false;

    {
        std::ofstream f(dir / "cert.pem", std::ios::binary | std::ios::trunc);
        if (!f) return false;
        f << cert.cert_pem;
        if (!f) return false;
    }
    return write_private_file(dir / "key.pem", cert.key_pem);
}

std::optional<AcmeClient::CertInfo> AcmeClient::load_cert(const std::string& domain) const {
    if (!valid_domain(domain)) return std::nullopt;
    auto dir = std::filesystem::path(config_.storage_path) / domain;
    auto cert_path = dir / "cert.pem";
    auto key_path = dir / "key.pem";

    if (!std::filesystem::exists(cert_path) || !std::filesystem::exists(key_path))
        return std::nullopt;

    CertInfo info;
    info.domain = domain;

    {
        std::ifstream f(cert_path);
        if (!f) return std::nullopt;
        std::ostringstream ss;
        ss << f.rdbuf();
        info.cert_pem = ss.str();
        if (f.bad()) return std::nullopt;
    }
    {
        std::ifstream f(key_path);
        if (!f) return std::nullopt;
        std::ostringstream ss;
        ss << f.rdbuf();
        info.key_pem = ss.str();
        if (f.bad()) return std::nullopt;
    }

    BIO* cert_bio = BIO_new_mem_buf(info.cert_pem.data(), static_cast<int>(info.cert_pem.size()));
    BIO* key_bio = BIO_new_mem_buf(info.key_pem.data(), static_cast<int>(info.key_pem.size()));
    X509* certificate = cert_bio ? PEM_read_bio_X509(cert_bio, nullptr, nullptr, nullptr) : nullptr;
    EVP_PKEY* private_key = key_bio ? PEM_read_bio_PrivateKey(key_bio, nullptr, nullptr, nullptr)
                                    : nullptr;
    EVP_PKEY* certificate_key = certificate ? X509_get_pubkey(certificate) : nullptr;
    struct tm expiry_tm{};
    const ASN1_TIME* expiry = certificate ? X509_get0_notAfter(certificate) : nullptr;
    bool parsed = certificate && private_key && certificate_key && expiry &&
                  X509_check_host(certificate, domain.c_str(), domain.size(), 0, nullptr) == 1 &&
                  EVP_PKEY_eq(private_key, certificate_key) == 1 &&
                  ASN1_TIME_to_tm(expiry, &expiry_tm) == 1;
    if (parsed) {
        info.not_after = std::chrono::system_clock::from_time_t(timegm(&expiry_tm));
        info.valid = std::chrono::system_clock::now() < info.not_after;
    }
    EVP_PKEY_free(certificate_key);
    EVP_PKEY_free(private_key);
    X509_free(certificate);
    BIO_free(key_bio);
    BIO_free(cert_bio);

    return info;
}

std::string AcmeClient::resolve_account_key_secret() const {
    if (!config_.account_key_secret.empty()) {
        return config_.account_key_secret;
    }
    // Read-only environment access; nothing in the server calls setenv().
    if (const char* env = std::getenv("JUSTSERVER_ACME_KEY_SECRET"); env && *env != '\0') {  // NOLINT(concurrency-mt-unsafe)
        return std::string(env);
    }
    return {};
}

bool AcmeClient::save_account_key(const std::string& key_pem) {
    auto path = std::filesystem::path(config_.storage_path) / "account_key.pem";
    auto secret = resolve_account_key_secret();
    if (secret.empty()) return write_private_file(path, key_pem);

    auto encrypted = encrypt_account_key(key_pem, secret);
    OPENSSL_cleanse(secret.data(), secret.size());
    return encrypted && write_private_file(path, *encrypted);
}

std::optional<std::string> AcmeClient::load_account_key(bool* was_plaintext) const {
    auto path = std::filesystem::path(config_.storage_path) / "account_key.pem";
    std::ifstream f(path, std::ios::binary);
    if (!f) return std::nullopt;
    std::ostringstream ss;
    ss << f.rdbuf();
    if (f.bad()) return std::nullopt;
    std::string contents = ss.str();

    if (contents.starts_with("-----BEGIN ")) {
        *was_plaintext = true;
        return contents;
    }
    *was_plaintext = false;
    auto secret = resolve_account_key_secret();
    auto decrypted = decrypt_account_key(contents, secret);
    OPENSSL_cleanse(secret.data(), secret.size());
    return decrypted;
}

} // namespace js
