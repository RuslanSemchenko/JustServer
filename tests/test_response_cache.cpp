#include "http/response_cache.hpp"
#include <cassert>
#include <ctime>
#include <iostream>
#include <thread>
#include <vector>

namespace {

js::HttpRequest make_get(const std::string& uri, const std::string& host = "Example.com") {
    js::HttpRequest req;
    req.method = js::HttpMethod::GET;
    req.method_str = "GET";
    req.uri = uri;
    req.path = uri;
    req.version = "HTTP/1.1";
    req.headers["Host"] = host;
    return req;
}

js::HttpResponse make_resp(const std::string& cache_control, const std::string& body = "x") {
    js::HttpResponse resp;
    resp.body = body;
    if (!cache_control.empty()) resp.headers["Cache-Control"] = cache_control;
    return resp;
}

std::string http_date(std::chrono::system_clock::time_point tp) {
    const time_t t = std::chrono::system_clock::to_time_t(tp);
    std::tm tm{};
    gmtime_r(&t, &tm);
    char buf[64];
    strftime(buf, sizeof(buf), "%a, %d %b %Y %H:%M:%S GMT", &tm);
    return buf;
}

void test_keys() {
    auto req = make_get("/a.php?x=1");
    auto key = js::ResponseCache::make_key(req);
    assert(key && *key == "GET\nexample.com\n/a.php?x=1");

    auto head = req;
    head.method = js::HttpMethod::HEAD;
    head.method_str = "HEAD";
    assert(js::ResponseCache::make_key(head) != key);

    auto post = req;
    post.method = js::HttpMethod::POST;
    assert(!js::ResponseCache::make_key(post));
    auto auth = req;
    auth.headers["Authorization"] = "Bearer t";
    assert(!js::ResponseCache::make_key(auth));
    auto cookie = req;
    cookie.headers["Cookie"] = "a=b";
    assert(!js::ResponseCache::make_key(cookie));
    auto no_host = req;
    no_host.headers.clear();
    assert(!js::ResponseCache::make_key(no_host));
    std::cout << "  [PASS] response cache keys\n";
}

void test_ttl() {
    using js::ResponseCache;
    assert(ResponseCache::response_ttl(make_resp("max-age=60"))->count() == 60);
    assert(ResponseCache::response_ttl(make_resp("public, max-age=60, s-maxage=10"))->count() == 10);
    assert(ResponseCache::response_ttl(make_resp("max-age=99999999999999999999"))->count() ==
           365LL * 24 * 3600);
    assert(!ResponseCache::response_ttl(make_resp("")));
    assert(!ResponseCache::response_ttl(make_resp("max-age=0")));
    assert(!ResponseCache::response_ttl(make_resp("no-store, max-age=60")));
    assert(!ResponseCache::response_ttl(make_resp("private, max-age=60")));
    assert(!ResponseCache::response_ttl(make_resp("no-cache, max-age=60")));
    assert(!ResponseCache::response_ttl(make_resp("max-age=-1")));
    assert(!ResponseCache::response_ttl(make_resp("max-age=1x")));

    auto cookie = make_resp("max-age=60");
    cookie.headers["set-cookie"] = "a=b";
    assert(!ResponseCache::response_ttl(cookie));
    auto vary = make_resp("max-age=60");
    vary.headers["Vary"] = "Accept-Encoding";
    assert(!ResponseCache::response_ttl(vary));
    auto error = make_resp("max-age=60");
    error.status_code = 500;
    assert(!ResponseCache::response_ttl(error));

    const auto now = std::chrono::system_clock::now();
    auto expires = make_resp("");
    expires.headers["Expires"] = http_date(now + std::chrono::seconds(120));
    auto ttl = ResponseCache::response_ttl(expires, now);
    assert(ttl && ttl->count() >= 118 && ttl->count() <= 120);
    expires.headers["Expires"] = http_date(now - std::chrono::seconds(10));
    assert(!ResponseCache::response_ttl(expires, now));
    expires.headers["Expires"] = "0";
    assert(!ResponseCache::response_ttl(expires, now));
    // max-age takes precedence over Expires.
    auto both = make_resp("max-age=5");
    both.headers["Expires"] = "0";
    assert(ResponseCache::response_ttl(both, now)->count() == 5);
    std::cout << "  [PASS] response cache freshness rules\n";
}

void test_lru_limits() {
    js::ResponseCache by_count(1 << 20, 2);
    by_count.store("a", make_resp("", "1"), std::chrono::seconds(60));
    by_count.store("b", make_resp("", "2"), std::chrono::seconds(60));
    assert(by_count.lookup("a"));  // "a" becomes most recently used
    by_count.store("c", make_resp("", "3"), std::chrono::seconds(60));
    assert(by_count.entries() == 2);
    assert(by_count.lookup("a") && by_count.lookup("c") && !by_count.lookup("b"));

    js::ResponseCache by_bytes(1000, 100);
    by_bytes.store("a", make_resp("", std::string(400, 'a')), std::chrono::seconds(60));
    by_bytes.store("b", make_resp("", std::string(400, 'b')), std::chrono::seconds(60));
    assert(by_bytes.entries() == 1 && by_bytes.lookup("b"));
    assert(by_bytes.bytes() <= 1000);
    by_bytes.store("huge", make_resp("", std::string(5000, 'h')), std::chrono::seconds(60));
    assert(!by_bytes.lookup("huge") && by_bytes.lookup("b"));

    js::ResponseCache expiring(1 << 20, 10);
    expiring.store("a", make_resp(""), std::chrono::seconds(0));
    assert(expiring.entries() == 0);
    std::cout << "  [PASS] response cache LRU byte/entry limits\n";
}

void test_fetch() {
    js::ResponseCache cache(1 << 20, 100);
    int calls = 0;
    auto backend = [&]() -> std::optional<js::HttpResponse> {
        ++calls;
        return make_resp("max-age=60", "body" + std::to_string(calls));
    };
    auto req = make_get("/x.php");
    assert(cache.fetch(req, backend)->body == "body1");
    assert(cache.fetch(req, backend)->body == "body1");
    assert(calls == 1);

    auto with_cookie = req;
    with_cookie.headers["Cookie"] = "s=1";
    assert(cache.fetch(with_cookie, backend)->body == "body2");
    assert(calls == 2);

    int uncached = 0;
    auto no_store = [&]() -> std::optional<js::HttpResponse> {
        ++uncached;
        return make_resp("no-store");
    };
    auto other = make_get("/y.php");
    cache.fetch(other, no_store);
    cache.fetch(other, no_store);
    assert(uncached == 2);

    auto failing = []() -> std::optional<js::HttpResponse> { return std::nullopt; };
    assert(!cache.fetch(make_get("/z.php"), failing));

    // Concurrent access stays consistent under the sanitizers.
    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([&cache, t] {
            for (int i = 0; i < 200; ++i) {
                auto r = make_get("/p" + std::to_string((i + t) % 50));
                cache.fetch(r, [] { return std::optional<js::HttpResponse>(make_resp("max-age=60")); });
            }
        });
    }
    for (auto& th : threads) th.join();
    assert(cache.entries() <= 100);
    std::cout << "  [PASS] response cache fetch\n";
}

} // namespace

void run_response_cache_tests() {
    std::cout << "=== Response Cache Tests ===\n";
    test_keys();
    test_ttl();
    test_lru_limits();
    test_fetch();
    std::cout << "=== All response cache tests passed ===\n\n";
}
