#include "security/acme_client.hpp"
#include "acme_internal.hpp"
#include "core/logger.hpp"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <charconv>
#include <cctype>
#include <ctime>
#include <iomanip>
#include <sstream>
#include <thread>

namespace js {

using namespace acme_detail;

namespace acme_detail {

namespace {
constexpr int MAX_BAD_NONCE_RETRIES = 5;

bool is_bad_nonce(const HttpClientResponse& response) {
    if (response.status != 400) return false;
    auto parsed = JsonParser(response.body).parse();
    if (!parsed) return false;
    const auto* type = parsed->get("type");
    return type && type->string() == "urn:ietf:params:acme:error:badNonce";
}

} // namespace

bool successful_status(const HttpClientResponse& response) {
    return response.status >= 200 && response.status < 300;
}

std::string acme_error(const HttpClientResponse& response) {
    auto parsed = JsonParser(response.body).parse();
    if (parsed) {
        std::string type;
        std::string detail;
        if (const auto* value = parsed->get("type")) type = value->string();
        if (const auto* value = parsed->get("detail")) detail = value->string();
        if (!type.empty() || !detail.empty()) return type + ": " + detail;
    }
    return "HTTP " + std::to_string(response.status) + " " + response.reason +
           (response.body.empty() ? "" : ": " + response.body.substr(0, 512));
}

std::chrono::seconds retry_after(const HttpClientResponse& response,
                                 std::chrono::seconds fallback) {
    auto value = response.header("Retry-After");
    if (value.empty()) return fallback;
    int64_t seconds = 0;
    auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), seconds);
    if (error == std::errc{} && end == value.data() + value.size() && seconds >= 0) {
        return std::max(fallback, std::chrono::seconds(seconds));
    }

    std::tm retry_time{};
    std::istringstream input(value);
    input >> std::get_time(&retry_time, "%a, %d %b %Y %H:%M:%S GMT");
    if (input.fail()) return fallback;
    input >> std::ws;
    if (!input.eof()) return fallback;
    auto retry_point = std::chrono::system_clock::from_time_t(timegm(&retry_time));
    auto delay = std::chrono::duration_cast<std::chrono::seconds>(
        retry_point - std::chrono::system_clock::now());
    return std::max(fallback, std::max(delay, std::chrono::seconds::zero()));
}

void sleep_before_poll(const HttpClientResponse& response,
                       std::chrono::seconds fallback,
                       std::chrono::steady_clock::time_point deadline) {
    auto remaining = std::chrono::duration_cast<std::chrono::seconds>(
        deadline - std::chrono::steady_clock::now());
    if (remaining <= std::chrono::seconds::zero()) return;
    std::this_thread::sleep_for(std::min(retry_after(response, fallback), remaining));
}

std::optional<std::string> absolute_url(std::string_view base, std::string_view reference) {
    if (reference.starts_with("https://") || reference.starts_with("http://")) {
        // A response from the CA must not be able to move the conversation to
        // plaintext, nor to downgrade an https base to http.
        if (!secure_acme_url(reference)) return std::nullopt;
        if (base.starts_with("https://") && !reference.starts_with("https://"))
            return std::nullopt;
        return std::string(reference);
    }
    auto parsed = HttpClient::parse_url(base);
    if (!parsed) return std::nullopt;
    auto origin = parsed->scheme + "://" + parsed->host_header();
    std::string resolved;
    if (reference.empty()) {
        resolved = std::string(base);
    } else if (reference.front() == '/') {
        resolved = origin + std::string(reference);
    } else {
        auto slash = parsed->target.rfind('/');
        std::string path = slash == std::string::npos ? "/" : parsed->target.substr(0, slash + 1);
        resolved = origin + path + std::string(reference);
    }
    if (!secure_acme_url(resolved)) return std::nullopt;
    return resolved;
}

} // namespace acme_detail

std::expected<void, std::string> AcmeClient::refresh_nonce() {
    if (new_nonce_url_.empty()) return std::unexpected("directory did not provide newNonce");
    auto response = http_client_.head(new_nonce_url_);
    if (!response) {
        return std::unexpected("nonce request failed: " + http_client_.last_error());
    }
    if (response->status < 200 || response->status >= 400) {
        return std::unexpected("nonce request failed: " + acme_error(*response));
    }
    nonce_ = response->header("Replay-Nonce");
    if (nonce_.empty()) return std::unexpected("nonce response is missing Replay-Nonce");
    return {};
}

std::expected<HttpClientResponse, std::string> AcmeClient::signed_post(const std::string& url,
                                                                       std::string_view payload) {
    // A CA may reject any nonce; the request is then signed again with the fresh
    // one from the error response (RFC 8555 Section 6.5)
    for (int attempt = 0;; ++attempt) {
        if (nonce_.empty()) {
            if (auto refreshed = refresh_nonce(); !refreshed) {
                return std::unexpected(std::move(refreshed.error()));
            }
        }
        auto jws = create_jws(std::string(payload), url, account_key_pem_, account_kid_, nonce_);
        if (jws.empty()) return std::unexpected("failed to sign request for " + url);
        nonce_.clear();
        auto response = http_client_.request("POST", url,
            {{"Content-Type", "application/jose+json"}}, jws);
        if (!response) {
            return std::unexpected("POST " + url + " failed: " + http_client_.last_error());
        }
        nonce_ = response->header("Replay-Nonce");
        if (attempt >= MAX_BAD_NONCE_RETRIES || !is_bad_nonce(*response)) {
            return std::move(*response);
        }
    }
}

bool AcmeClient::register_account() {
    auto directory_response = http_client_.get(config_.directory_url);
    if (!directory_response || !successful_status(*directory_response)) {
        LOG_ERROR("ACME: directory fetch failed: " +
                  (directory_response ? acme_error(*directory_response)
                                      : http_client_.last_error()));
        return false;
    }
    auto directory = JsonParser(directory_response->body).parse();
    if (!directory) {
        LOG_ERROR("ACME: directory response is invalid JSON");
        return false;
    }
    auto endpoint = [&](std::string_view key) -> std::string {
        const auto* value = directory->get(key);
        if (!value) return {};
        auto ref = value->string();
        auto resolved = absolute_url(config_.directory_url, ref);
        return resolved.value_or("");
    };
    new_nonce_url_ = endpoint("newNonce");
    new_account_url_ = endpoint("newAccount");
    new_order_url_ = endpoint("newOrder");
    if (new_nonce_url_.empty() || new_account_url_.empty() || new_order_url_.empty()) {
        LOG_ERROR("ACME: directory is missing required endpoints");
        return false;
    }
    nonce_ = directory_response->header("Replay-Nonce");
    if (nonce_.empty()) {
        if (auto refreshed = refresh_nonce(); !refreshed) {
            LOG_ERROR("ACME: " + refreshed.error());
            return false;
        }
    }

    std::string payload = "{\"termsOfServiceAgreed\":true";
    if (!config_.email.empty()) {
        payload += ",\"contact\":[" + json_string("mailto:" + config_.email) + "]";
    }
    payload += '}';
    auto response = signed_post(new_account_url_, payload);
    if (!response || (response->status != 200 && response->status != 201)) {
        LOG_ERROR("ACME: account registration failed: " +
                  (response ? acme_error(*response) : response.error()));
        return false;
    }
    account_kid_ = response->header("Location");
    if (account_kid_.empty()) {
        LOG_ERROR("ACME: account response is missing Location");
        return false;
    }
    if (auto resolved = absolute_url(new_account_url_, account_kid_)) account_kid_ = *resolved;
    LOG_INFO("ACME: registered account " + account_kid_);
    return true;
}

bool AcmeClient::create_order(const std::string& domain) {
    if (!valid_domain(domain)) {
        LOG_ERROR("ACME: invalid domain " + domain);
        return false;
    }
    LOG_INFO("ACME: creating order for " + domain);
    current_domain_key_pem_ = generate_ec_key();
    if (current_domain_key_pem_.empty()) {
        LOG_ERROR("ACME: failed to generate certificate private key");
        return false;
    }
    current_order_url_.clear();
    current_finalize_url_.clear();
    current_certificate_url_.clear();

    std::string payload = "{\"identifiers\":[";
    for (size_t i = 0; i < config_.domains.size(); ++i) {
        if (i) payload += ',';
        payload += "{\"type\":\"dns\",\"value\":" + json_string(config_.domains[i]) + "}";
    }
    payload += "]}";
    auto response = signed_post(new_order_url_, payload);
    if (!response || (response->status != 200 && response->status != 201)) {
        LOG_ERROR("ACME: order creation failed: " +
                  (response ? acme_error(*response) : response.error()));
        return false;
    }
    auto order = JsonParser(response->body).parse();
    if (!order) {
        LOG_ERROR("ACME: invalid order JSON");
        return false;
    }
    auto order_location = response->header("Location");
    if (!order_location.empty()) {
        auto resolved = absolute_url(new_order_url_, order_location);
        current_order_url_ = resolved.value_or("");
    }
    const auto* finalize = order->get("finalize");
    const auto* authorizations = order->get("authorizations");
    if (finalize) current_finalize_url_ = absolute_url(new_order_url_, finalize->string()).value_or("");
    if (current_order_url_.empty() || current_finalize_url_.empty() || !authorizations ||
        !authorizations->array()) {
        LOG_ERROR("ACME: order response is missing its location, finalize URL, or authorizations");
        return false;
    }

    auto thumbprint = account_thumbprint(account_key_pem_);
    if (thumbprint.empty()) {
        LOG_ERROR("ACME: failed to calculate account key thumbprint");
        return false;
    }
    for (const auto& authorization_ref : *authorizations->array()) {
        auto authorization_url = absolute_url(new_order_url_, authorization_ref.string());
        if (!authorization_url) {
            LOG_ERROR("ACME: invalid authorization URL");
            return false;
        }
        auto auth_response = signed_post(*authorization_url, "");
        if (!auth_response || !successful_status(*auth_response)) {
            LOG_ERROR("ACME: authorization fetch failed: " +
                      (auth_response ? acme_error(*auth_response) : auth_response.error()));
            return false;
        }
        auto authorization = JsonParser(auth_response->body).parse();
        if (!authorization) {
            LOG_ERROR("ACME: invalid authorization JSON");
            return false;
        }
        const auto* status = authorization->get("status");
        if (status && status->string() == "valid") continue;
        if (status && (status->string() == "invalid" || status->string() == "deactivated" ||
                       status->string() == "revoked" || status->string() == "expired")) {
            LOG_ERROR("ACME: authorization is " + status->string() + " for " + domain);
            return false;
        }
        const auto* identifier = authorization->get("identifier");
        const auto* identifier_value = identifier ? identifier->get("value") : nullptr;
        auto authorization_domain = identifier_value ? identifier_value->string() : std::string{};
        if (!valid_domain(authorization_domain) ||
            std::ranges::find(config_.domains, authorization_domain) ==
                config_.domains.end()) {
            LOG_ERROR("ACME: authorization returned an unexpected domain");
            return false;
        }
        const auto* challenges = authorization->get("challenges");
        if (!challenges || !challenges->array()) {
            LOG_ERROR("ACME: authorization has no challenges");
            return false;
        }
        bool solved = false;
        for (const auto& challenge : *challenges->array()) {
            const auto* type = challenge.get("type");
            if (!type || type->string() != "http-01") continue;
            const auto* token_value = challenge.get("token");
            const auto* url_value = challenge.get("url");
            if (!token_value || !url_value) continue;
            auto token = token_value->string();
            if (token.empty() || token.size() > 256 ||
                !std::ranges::all_of(token, [](unsigned char ch) {
                    return std::isalnum(ch) || ch == '-' || ch == '_';
                })) {
                LOG_ERROR("ACME: challenge has an invalid token");
                return false;
            }
            auto challenge_url = absolute_url(*authorization_url, url_value->string());
            if (!challenge_url) return false;
            if (!solve_http01_challenge(authorization_domain, token, std::string(token).append(".").append(thumbprint),
                                        *challenge_url, *authorization_url)) {
                return false;
            }
            solved = true;
            break;
        }
        if (!solved) {
            LOG_ERROR("ACME: authorization does not offer HTTP-01");
            return false;
        }
    }
    if (!finalize_order(domain)) return false;
    return download_certificate(domain);
}

bool AcmeClient::solve_http01_challenge(const std::string& domain, const std::string& token,
                                         const std::string& key_authorization,
                                         const std::string& challenge_url,
                                         const std::string& authorization_url) {
    LOG_INFO("ACME: publishing HTTP-01 challenge for " + domain);
    {
        std::lock_guard lock(challenges_mutex_);
        active_challenges_[token] = key_authorization;
    }
    auto response = signed_post(challenge_url, "{}");
    if (!response || (response->status != 200 && response->status != 202)) {
        std::lock_guard lock(challenges_mutex_);
        active_challenges_.erase(token);
        LOG_ERROR("ACME: challenge acknowledgement failed: " +
                  (response ? acme_error(*response) : response.error()));
        return false;
    }
    bool valid = wait_for_authorization(domain, authorization_url);
    {
        std::lock_guard lock(challenges_mutex_);
        active_challenges_.erase(token);
    }
    return valid;
}

bool AcmeClient::wait_for_authorization(const std::string& domain,
                                         const std::string& authorization_url) {
    auto deadline = std::chrono::steady_clock::now() + config_.authorization_timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        auto response = signed_post(authorization_url, "");
        if (!response || !successful_status(*response)) {
            LOG_ERROR("ACME: authorization polling failed for " + domain + ": " +
                      (response ? acme_error(*response) : response.error()));
            return false;
        }
        auto authorization = JsonParser(response->body).parse();
        if (!authorization) {
            LOG_ERROR("ACME: invalid authorization response while polling");
            return false;
        }
        const auto* status = authorization->get("status");
        if (status && status->string() == "valid") return true;
        if (status && (status->string() == "invalid" || status->string() == "deactivated" ||
                       status->string() == "revoked" || status->string() == "expired")) {
            LOG_ERROR("ACME: authorization became " + status->string() + " for " + domain);
            return false;
        }
        sleep_before_poll(*response, config_.poll_interval, deadline);
    }
    LOG_ERROR("ACME: authorization timed out for " + domain);
    return false;
}

bool AcmeClient::finalize_order(const std::string& domain) {
    std::string csr = create_csr(config_.domains, current_domain_key_pem_);
    if (csr.empty()) {
        LOG_ERROR("ACME: failed to create CSR for " + domain);
        return false;
    }
    auto payload = "{\"csr\":\"" + base64url_encode(csr) + "\"}";
    auto response = signed_post(current_finalize_url_, payload);
    if (!response || !successful_status(*response)) {
        LOG_ERROR("ACME: order finalization failed for " + domain + ": " +
                  (response ? acme_error(*response) : response.error()));
        return false;
    }
    auto order = JsonParser(response->body).parse();
    if (order) {
        if (const auto* cert = order->get("certificate")) {
            current_certificate_url_ = absolute_url(current_order_url_, cert->string()).value_or("");
        }
    }
    if (!wait_for_order(domain, "valid")) return false;
    return !current_certificate_url_.empty();
}

bool AcmeClient::wait_for_order(const std::string& domain, std::string_view expected_status) {
    auto deadline = std::chrono::steady_clock::now() + config_.authorization_timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        auto response = signed_post(current_order_url_, "");
        if (!response || !successful_status(*response)) {
            LOG_ERROR("ACME: order polling failed for " + domain + ": " +
                      (response ? acme_error(*response) : response.error()));
            return false;
        }
        auto order = JsonParser(response->body).parse();
        if (!order) {
            LOG_ERROR("ACME: invalid order response while polling");
            return false;
        }
        const auto* status = order->get("status");
        if (status && status->string() == expected_status) {
            const auto* certificate = order->get("certificate");
            if (certificate) {
                current_certificate_url_ =
                    absolute_url(current_order_url_, certificate->string()).value_or("");
            }
            return true;
        }
        if (status && (status->string() == "invalid" || status->string() == "expired" ||
                       status->string() == "deactivated")) {
            LOG_ERROR("ACME: order became " + status->string() + " for " + domain);
            return false;
        }
        sleep_before_poll(*response, config_.poll_interval, deadline);
    }
    LOG_ERROR("ACME: order timed out for " + domain);
    return false;
}

bool AcmeClient::download_certificate(const std::string& domain) {
    if (current_certificate_url_.empty()) {
        LOG_ERROR("ACME: certificate URL is missing for " + domain);
        return false;
    }
    auto response = signed_post(current_certificate_url_, "");
    if (!response || !successful_status(*response)) {
        LOG_ERROR("ACME: certificate download failed for " + domain + ": " +
                  (response ? acme_error(*response) : response.error()));
        return false;
    }
    BIO* cert_bio = BIO_new_mem_buf(response->body.data(),
                                    static_cast<int>(response->body.size()));
    BIO* key_bio = BIO_new_mem_buf(current_domain_key_pem_.data(),
                                   static_cast<int>(current_domain_key_pem_.size()));
    X509* certificate = cert_bio ? PEM_read_bio_X509(cert_bio, nullptr, nullptr, nullptr) : nullptr;
    EVP_PKEY* private_key = key_bio ? PEM_read_bio_PrivateKey(key_bio, nullptr, nullptr, nullptr) : nullptr;
    bool valid = certificate && private_key;
    for (const auto& configured_domain : config_.domains) {
        valid = valid && X509_check_host(certificate, configured_domain.c_str(),
                                         configured_domain.size(), 0, nullptr) == 1;
    }
    EVP_PKEY* certificate_key = certificate ? X509_get_pubkey(certificate) : nullptr;
    valid = valid && certificate_key && EVP_PKEY_eq(private_key, certificate_key) == 1;
    struct tm expiry_tm{};
    const ASN1_TIME* expiry = certificate ? X509_get0_notAfter(certificate) : nullptr;
    valid = valid && expiry && ASN1_TIME_to_tm(expiry, &expiry_tm) == 1;
    if (!valid) {
        LOG_ERROR("ACME: downloaded certificate is invalid or does not match " + domain);
        EVP_PKEY_free(certificate_key);
        EVP_PKEY_free(private_key);
        X509_free(certificate);
        BIO_free(key_bio);
        BIO_free(cert_bio);
        return false;
    }

    CertInfo info;
    info.cert_pem = response->body;
    info.key_pem = current_domain_key_pem_;
    info.not_after = std::chrono::system_clock::from_time_t(timegm(&expiry_tm));
    info.valid = info.not_after > std::chrono::system_clock::now();
    EVP_PKEY_free(certificate_key);
    EVP_PKEY_free(private_key);
    X509_free(certificate);
    BIO_free(key_bio);
    BIO_free(cert_bio);
    if (!info.valid) {
        LOG_ERROR("ACME: certificate expired or could not be stored for " + domain);
        return false;
    }
    for (const auto& configured_domain : config_.domains) {
        info.domain = configured_domain;
        if (!save_cert(configured_domain, info)) {
            LOG_ERROR("ACME: failed to store certificate for " + configured_domain);
            return false;
        }
        {
            std::lock_guard lock(certs_mutex_);
            certificates_[configured_domain] = info;
        }
        if (cert_updated_cb_) cert_updated_cb_(configured_domain, info);
        LOG_INFO("ACME: certificate installed for " + configured_domain);
    }
    return true;
}

} // namespace js
