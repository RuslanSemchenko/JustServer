#include "core/metrics.hpp"
#include "core/config.hpp"
#include <sstream>
#include <iomanip>

namespace js {

namespace {

constexpr std::string_view OTHER_VHOST = "_other";
constexpr std::string_view DEFAULT_VHOST = "_default";
constexpr std::string_view NO_LOCATION = "_none";

// Prometheus label value escaping (text format 0.0.4)
std::string escape_label(std::string_view value) {
    std::string out;
    out.reserve(value.size());
    for (char c : value) {
        if (c == '\\') out += "\\\\";
        else if (c == '"') out += "\\\"";
        else if (c == '\n') out += "\\n";
        else out += c;
    }
    return out;
}

std::string_view host_label(const VirtualHost* host) {
    return host ? std::string_view(host->name) : DEFAULT_VHOST;
}

std::string_view location_label(const LocationConfig* location) {
    return location ? std::string_view(location->pattern) : NO_LOCATION;
}

} // namespace

Metrics::Metrics()
    : start_time_(std::chrono::steady_clock::now()) {
    for (auto& b : latency_buckets_) {
        b.store(0);
    }
    std::unique_lock lock(labels_mutex_);
    other_series_ = add_series_locked(OTHER_VHOST, NO_LOCATION);
    add_series_locked(DEFAULT_VHOST, NO_LOCATION);
}

Metrics::LabeledSeries* Metrics::add_series_locked(std::string_view vhost,
                                                   std::string_view location) {
    auto host_it = label_index_.find(vhost);
    if (host_it != label_index_.end()) {
        auto loc_it = host_it->second.find(location);
        if (loc_it != host_it->second.end()) return loc_it->second;
    }
    if (series_.size() >= MAX_LABEL_SERIES) return nullptr;
    auto& series = series_.emplace_back();
    series.vhost.assign(vhost);
    series.location.assign(location);
    if (host_it == label_index_.end()) {
        host_it = label_index_.emplace(std::string(vhost), decltype(label_index_)::mapped_type{})
                      .first;
    }
    host_it->second.emplace(std::string(location), &series);
    return &series;
}

Metrics::LabeledSeries* Metrics::find_series(std::string_view vhost,
                                             std::string_view location) const {
    std::shared_lock lock(labels_mutex_);
    auto host_it = label_index_.find(vhost);
    if (host_it == label_index_.end()) return other_series_;
    auto loc_it = host_it->second.find(location);
    return loc_it == host_it->second.end() ? other_series_ : loc_it->second;
}

void Metrics::configure_labels(const Config& config) {
    std::unique_lock lock(labels_mutex_);
    for (const auto& host : config.virtual_hosts) {
        add_series_locked(host.name, NO_LOCATION);
        for (const auto& location : host.locations) {
            add_series_locked(host.name, location.pattern);
        }
    }
}

size_t Metrics::label_series_count() const {
    std::shared_lock lock(labels_mutex_);
    return series_.size();
}

Metrics& Metrics::instance() {
    static Metrics m;
    return m;
}

void Metrics::record_connection() {
    total_connections_.fetch_add(1, std::memory_order_relaxed);
    active_connections_.fetch_add(1, std::memory_order_relaxed);
}

void Metrics::record_disconnection() {
    active_connections_.fetch_sub(1, std::memory_order_relaxed);
}

void Metrics::record_request(int status_code, double latency_ms) {
    total_requests_.fetch_add(1, std::memory_order_relaxed);

    if (status_code >= 200 && status_code < 300) status_2xx_.fetch_add(1, std::memory_order_relaxed);
    else if (status_code >= 300 && status_code < 400) status_3xx_.fetch_add(1, std::memory_order_relaxed);
    else if (status_code >= 400 && status_code < 500) status_4xx_.fetch_add(1, std::memory_order_relaxed);
    else if (status_code >= 500) status_5xx_.fetch_add(1, std::memory_order_relaxed);

    // Latency histogram: only the first matching bucket is incremented here,
    // serve_metrics() turns the counts into the cumulative form Prometheus
    // expects. Incrementing every matching bucket as well would double count.
    for (size_t i = 0; i < LATENCY_BUCKETS; ++i) {
        if (latency_ms <= bucket_bounds_[i]) {
            latency_buckets_[i].fetch_add(1, std::memory_order_relaxed);
            break;
        }
    }
    latency_count_.fetch_add(1, std::memory_order_relaxed);

    // Atomic double add via CAS loop
    double old_sum = latency_sum_.load(std::memory_order_relaxed);
    while (!latency_sum_.compare_exchange_weak(old_sum, old_sum + latency_ms,
                                                std::memory_order_relaxed)) {}
}

void Metrics::record_request(int status_code, double latency_ms,
                             const VirtualHost* host, const LocationConfig* location) {
    record_request(status_code, latency_ms);

    // Only names registered by configure_labels() become label values
    LabeledSeries* series = find_series(host_label(host), location_label(location));
    if (series == nullptr) return;
    if (status_code >= 100 && status_code < 600) {
        series->status[static_cast<size_t>(status_code / 100 - 1)].fetch_add(
            1, std::memory_order_relaxed);
    }
    for (size_t i = 0; i < LATENCY_BUCKETS; ++i) {
        if (latency_ms <= bucket_bounds_[i]) {
            series->buckets[i].fetch_add(1, std::memory_order_relaxed);
            break;
        }
    }
    series->count.fetch_add(1, std::memory_order_relaxed);
    double old_sum = series->sum.load(std::memory_order_relaxed);
    while (!series->sum.compare_exchange_weak(old_sum, old_sum + latency_ms,
                                              std::memory_order_relaxed)) {}
}

void Metrics::record_blocked_ip() {
    blocked_ips_.fetch_add(1, std::memory_order_relaxed);
}

void Metrics::record_waf_block() {
    waf_blocks_.fetch_add(1, std::memory_order_relaxed);
}

void Metrics::record_bytes_sent(size_t bytes) {
    bytes_sent_.fetch_add(bytes, std::memory_order_relaxed);
}

void Metrics::record_bytes_received(size_t bytes) {
    bytes_received_.fetch_add(bytes, std::memory_order_relaxed);
}

void Metrics::record_worker_busy() {
    active_workers_.fetch_add(1, std::memory_order_relaxed);
}

void Metrics::record_worker_idle() {
    active_workers_.fetch_sub(1, std::memory_order_relaxed);
}

HttpResponse Metrics::serve_metrics() const {
    auto uptime = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now() - start_time_).count();

    std::ostringstream out;

    // Server info
    out << "# HELP justserver_info Server information\n";
    out << "# TYPE justserver_info gauge\n";
    out << "justserver_info{version=\"" JS_VERSION_STRING "\"} 1\n\n";

    // Uptime
    out << "# HELP justserver_uptime_seconds Server uptime in seconds\n";
    out << "# TYPE justserver_uptime_seconds counter\n";
    out << "justserver_uptime_seconds " << uptime << "\n\n";

    // Connections
    out << "# HELP justserver_connections_total Total connections accepted\n";
    out << "# TYPE justserver_connections_total counter\n";
    out << "justserver_connections_total " << total_connections_.load() << "\n\n";

    out << "# HELP justserver_connections_active Current active connections\n";
    out << "# TYPE justserver_connections_active gauge\n";
    out << "justserver_connections_active " << active_connections_.load() << "\n\n";

    // Requests
    out << "# HELP justserver_requests_total Total HTTP requests processed\n";
    out << "# TYPE justserver_requests_total counter\n";
    out << "justserver_requests_total " << total_requests_.load() << "\n\n";

    // Status codes
    out << "# HELP justserver_responses_total Total responses by status class\n";
    out << "# TYPE justserver_responses_total counter\n";
    out << "justserver_responses_total{code=\"2xx\"} " << status_2xx_.load() << "\n";
    out << "justserver_responses_total{code=\"3xx\"} " << status_3xx_.load() << "\n";
    out << "justserver_responses_total{code=\"4xx\"} " << status_4xx_.load() << "\n";
    out << "justserver_responses_total{code=\"5xx\"} " << status_5xx_.load() << "\n\n";

    // Security
    out << "# HELP justserver_blocked_ips_total IPs blocked by DDoS guard\n";
    out << "# TYPE justserver_blocked_ips_total counter\n";
    out << "justserver_blocked_ips_total " << blocked_ips_.load() << "\n\n";

    out << "# HELP justserver_waf_blocks_total Requests blocked by WAF\n";
    out << "# TYPE justserver_waf_blocks_total counter\n";
    out << "justserver_waf_blocks_total " << waf_blocks_.load() << "\n\n";

    // Bytes
    out << "# HELP justserver_bytes_sent_total Total bytes sent\n";
    out << "# TYPE justserver_bytes_sent_total counter\n";
    out << "justserver_bytes_sent_total " << bytes_sent_.load() << "\n\n";

    out << "# HELP justserver_bytes_received_total Total bytes received\n";
    out << "# TYPE justserver_bytes_received_total counter\n";
    out << "justserver_bytes_received_total " << bytes_received_.load() << "\n\n";

    // Workers
    out << "# HELP justserver_workers_active Currently busy workers\n";
    out << "# TYPE justserver_workers_active gauge\n";
    out << "justserver_workers_active " << active_workers_.load() << "\n\n";

    // Latency histogram
    out << "# HELP justserver_request_duration_ms Request latency in milliseconds\n";
    out << "# TYPE justserver_request_duration_ms histogram\n";

    static const char* bucket_labels[] = {
        "1", "5", "10", "25", "50", "100", "250", "500", "1000", "+Inf"
    };
    uint64_t cumulative = 0;
    for (size_t i = 0; i < LATENCY_BUCKETS; ++i) {
        cumulative += latency_buckets_[i].load();
        out << "justserver_request_duration_ms_bucket{le=\"" << bucket_labels[i] << "\"} "
            << cumulative << "\n";
    }
    out << "justserver_request_duration_ms_sum " << std::fixed << std::setprecision(2)
        << latency_sum_.load() << "\n";
    out << "justserver_request_duration_ms_count " << latency_count_.load() << "\n\n";

    // Per vhost/location series
    {
        std::shared_lock lock(labels_mutex_);
        static const char* status_labels[] = {"1xx", "2xx", "3xx", "4xx", "5xx"};
        out << "# HELP justserver_vhost_responses_total Responses by vhost, location and status class\n";
        out << "# TYPE justserver_vhost_responses_total counter\n";
        for (const auto& s : series_) {
            const std::string labels = "vhost=\"" + escape_label(s.vhost) + "\",location=\"" +
                                       escape_label(s.location) + "\"";
            for (size_t c = 0; c < s.status.size(); ++c) {
                out << "justserver_vhost_responses_total{" << labels << ",code=\""
                    << status_labels[c] << "\"} " << s.status[c].load() << "\n";
            }
        }
        out << "\n# HELP justserver_vhost_request_duration_ms Request latency by vhost and location\n";
        out << "# TYPE justserver_vhost_request_duration_ms histogram\n";
        for (const auto& s : series_) {
            const std::string labels = "vhost=\"" + escape_label(s.vhost) + "\",location=\"" +
                                       escape_label(s.location) + "\"";
            uint64_t running = 0;
            for (size_t i = 0; i < LATENCY_BUCKETS; ++i) {
                running += s.buckets[i].load();
                out << "justserver_vhost_request_duration_ms_bucket{" << labels << ",le=\""
                    << bucket_labels[i] << "\"} " << running << "\n";
            }
            out << "justserver_vhost_request_duration_ms_sum{" << labels << "} "
                << s.sum.load() << "\n";
            out << "justserver_vhost_request_duration_ms_count{" << labels << "} "
                << s.count.load() << "\n";
        }
    }

    HttpResponse resp;
    resp.status_code = 200;
    resp.status_text = "OK";
    resp.headers["Content-Type"] = "text/plain; version=0.0.4; charset=utf-8";
    resp.headers["Connection"] = "close";
    resp.body = out.str();
    return resp;
}

} // namespace js
