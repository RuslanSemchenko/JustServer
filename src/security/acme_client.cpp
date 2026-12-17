#include "security/acme_client.hpp"
#include "acme_internal.hpp"
#include "core/logger.hpp"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <cctype>
#include <cerrno>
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

    // Load or generate account key
    auto key = load_account_key();
    if (key) {
        account_key_pem_ = *key;
        LOG_INFO("ACME: Loaded existing account key");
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
        domain.back() == '.' || domain.find("..") != std::string_view::npos ||
        domain.find('*') != std::string_view::npos) return false;
    size_t start = 0;
    while (start < domain.size()) {
        size_t end = domain.find('.', start);
        if (end == std::string_view::npos) end = domain.size();
        auto label = domain.substr(start, end - start);
        if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-')
            return false;
        for (unsigned char ch : label) {
            if (!(std::isalnum(ch) || ch == '-')) return false;
        }
        start = end + 1;
    }
    return true;
}

// === Storage helpers ===

bool AcmeClient::save_cert(const std::string& domain, const CertInfo& cert) {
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

bool AcmeClient::save_account_key(const std::string& key_pem) {
    auto path = std::filesystem::path(config_.storage_path) / "account_key.pem";
    return write_private_file(path, key_pem);
}

std::optional<std::string> AcmeClient::load_account_key() const {
    auto path = std::filesystem::path(config_.storage_path) / "account_key.pem";
    if (!std::filesystem::exists(path)) return std::nullopt;

    std::ifstream f(path);
    if (!f) return std::nullopt;
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

} // namespace js
