#include "core/metrics.hpp"

#include <cassert>
#include <iostream>
#include <string>

namespace {

// Extract the value of a single Prometheus sample line.
double sample_value(const std::string& body, const std::string& sample) {
    auto pos = body.find(sample);
    assert(pos != std::string::npos);
    pos += sample.size();
    auto end = body.find('\n', pos);
    return std::stod(body.substr(pos, end - pos));
}

} // namespace

void run_metrics_tests() {
    auto& metrics = js::Metrics::instance();

    // Histogram buckets used to be incremented for every matching bound and
    // then summed again while rendering, so a single request showed up in
    // le="5" twice. Buckets must stay cumulative and monotonic.
    const auto before = metrics.serve_metrics().body;
    const double base_le_1 = sample_value(before, "justserver_request_duration_ms_bucket{le=\"1\"} ");
    const double base_le_5 = sample_value(before, "justserver_request_duration_ms_bucket{le=\"5\"} ");
    const double base_inf =
        sample_value(before, "justserver_request_duration_ms_bucket{le=\"+Inf\"} ");
    const double base_count = sample_value(before, "justserver_request_duration_ms_count ");
    const double base_2xx = sample_value(before, "justserver_responses_total{code=\"2xx\"} ");
    const double base_5xx = sample_value(before, "justserver_responses_total{code=\"5xx\"} ");

    metrics.record_request(200, 0.5);
    metrics.record_request(500, 2000.0);

    const auto after = metrics.serve_metrics().body;
    const double le_1 = sample_value(after, "justserver_request_duration_ms_bucket{le=\"1\"} ");
    const double le_5 = sample_value(after, "justserver_request_duration_ms_bucket{le=\"5\"} ");
    const double inf = sample_value(after, "justserver_request_duration_ms_bucket{le=\"+Inf\"} ");
    const double count = sample_value(after, "justserver_request_duration_ms_count ");

    // The fast request lands in le="1" exactly once and is carried over into
    // every wider bucket; the slow one only appears in +Inf.
    assert(le_1 - base_le_1 == 1.0);
    assert(le_5 - base_le_5 == 1.0);
    assert(inf - base_inf == 2.0);
    assert(count - base_count == 2.0);

    // The widest bucket always equals the observation count.
    assert(inf == count);
    assert(le_1 <= le_5 && le_5 <= inf);

    assert(sample_value(after, "justserver_responses_total{code=\"2xx\"} ") - base_2xx == 1.0);
    assert(sample_value(after, "justserver_responses_total{code=\"5xx\"} ") - base_5xx == 1.0);

    std::cout << "  [PASS] Latency histogram buckets are cumulative and counted once\n";

    // The exposition must stay parseable and declared as Prometheus text.
    const auto resp = metrics.serve_metrics();
    assert(resp.status_code == 200);
    assert(resp.body.find("# TYPE justserver_request_duration_ms histogram") != std::string::npos);
    assert(resp.body.find("justserver_info{version=\"" JS_VERSION_STRING "\"} 1") != std::string::npos);
    assert(resp.headers.at("Content-Type").find("text/plain") == 0);
    std::cout << "  [PASS] Prometheus exposition format\n";
}
