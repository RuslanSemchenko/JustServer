// Admin API, admin_* config keys, labelled metrics and multi-socket activation
#include "core/admin_api.hpp"
#include "core/config.hpp"
#include "core/metrics.hpp"
#include "core/sd_notify.hpp"

#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>

#include <atomic>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <string>

bool register_test(const char* name, std::function<bool()> func);

#define ADM_CHECK(expr) \
    do { if (!(expr)) { std::cerr << "  FAIL: " << #expr << " at " << __FILE__ << ":" << __LINE__ << "\n"; return false; } } while(0)

namespace {

const std::string TOKEN = "0123456789abcdef-test-token";

js::AdminApi make_api(std::atomic<int>& reloads, std::atomic<int>& purges) {
    js::AdminApi::Hooks hooks;
    hooks.status_json = [] { return std::string("{\"version\":\"x\"}"); };
    hooks.purge = [&purges] { ++purges; return std::vector<std::string>{"static", "re\"sp"}; };
    hooks.reload = [&reloads] { ++reloads; };
    js::AdminListenAddress addr;
    addr.host = "127.0.0.1";
    return js::AdminApi(addr, TOKEN, std::move(hooks));
}

bool test_admin_listen_parsing() {
    ADM_CHECK(js::parse_admin_listen("127.0.0.1:9091"));
    ADM_CHECK(js::parse_admin_listen("127.8.9.1:1"));
    ADM_CHECK(js::parse_admin_listen("localhost:9091"));
    auto v6 = js::parse_admin_listen("[::1]:9091");
    ADM_CHECK(v6 && v6->ipv6 && v6->port == 9091);
    auto unix_addr = js::parse_admin_listen("unix:/run/justserver/admin.sock");
    ADM_CHECK(unix_addr && unix_addr->is_unix && unix_addr->path == "/run/justserver/admin.sock");
    // Non-loopback and malformed values fail closed
    ADM_CHECK(!js::parse_admin_listen("0.0.0.0:9091"));
    ADM_CHECK(!js::parse_admin_listen("10.0.0.1:9091"));
    ADM_CHECK(!js::parse_admin_listen("[::]:9091"));
    ADM_CHECK(!js::parse_admin_listen("[::ffff:10.0.0.1]:9091"));
    ADM_CHECK(!js::parse_admin_listen("example.com:9091"));
    ADM_CHECK(!js::parse_admin_listen("127.0.0.1"));
    ADM_CHECK(!js::parse_admin_listen("127.0.0.1:0"));
    ADM_CHECK(!js::parse_admin_listen("127.0.0.1:65536"));
    ADM_CHECK(!js::parse_admin_listen("127.0.0.1:-1"));
    ADM_CHECK(!js::parse_admin_listen("127.0.0.1:80x"));
    ADM_CHECK(!js::parse_admin_listen("unix:relative.sock"));
    ADM_CHECK(!js::parse_admin_listen("unix:/" + std::string(200, 'a')));
    ADM_CHECK(!js::parse_admin_listen(""));
    return true;
}

bool test_constant_time_equals() {
    ADM_CHECK(js::constant_time_equals("secret-value", "secret-value"));
    ADM_CHECK(!js::constant_time_equals("secret-valuX", "secret-value"));
    ADM_CHECK(!js::constant_time_equals("secret", "secret-value"));
    ADM_CHECK(!js::constant_time_equals("secret-value-longer", "secret-value"));
    ADM_CHECK(!js::constant_time_equals("", "secret-value"));
    return true;
}

bool test_admin_dispatch() {
    std::atomic<int> reloads{0};
    std::atomic<int> purges{0};
    auto api = make_api(reloads, purges);
    const std::string auth = "Bearer " + TOKEN;

    // Authentication comes first, for every path
    ADM_CHECK(api.handle("GET", "/status", "").status == 401);
    ADM_CHECK(api.handle("GET", "/status", "Bearer wrong").status == 401);
    ADM_CHECK(api.handle("GET", "/status", "Basic " + TOKEN).status == 401);
    ADM_CHECK(api.handle("GET", "/nope", "").status == 401);
    ADM_CHECK(api.handle("POST", "/reload", "Bearer " + TOKEN + "x").status == 401);
    ADM_CHECK(reloads == 0);

    auto status = api.handle("GET", "/status", auth);
    ADM_CHECK(status.status == 200 && status.body.find("version") != std::string::npos);
    ADM_CHECK(api.handle("GET", "/status", "bearer " + TOKEN).status == 200);
    ADM_CHECK(api.handle("POST", "/status", auth).status == 405);

    ADM_CHECK(api.handle("GET", "/reload", auth).status == 405);
    ADM_CHECK(api.handle("POST", "/reload", auth).status == 202);
    ADM_CHECK(reloads == 1);

    auto purge = api.handle("POST", "/cache/purge", auth);
    ADM_CHECK(purge.status == 200 && purges == 1);
    ADM_CHECK(purge.body == "{\"purged\":[\"static\",\"re\\\"sp\"]}");
    ADM_CHECK(api.handle("GET", "/cache/purge", auth).status == 405);
    ADM_CHECK(api.handle("GET", "/status/../reload", auth).status == 404);
    return true;
}

bool test_admin_raw_requests() {
    std::atomic<int> reloads{0};
    std::atomic<int> purges{0};
    auto api = make_api(reloads, purges);
    const std::string auth = "Authorization: Bearer " + TOKEN + "\r\n";
    ADM_CHECK(api.handle_raw("GET /status HTTP/1.1\r\nHost: x\r\n" + auth + "\r\n").status == 200);
    ADM_CHECK(api.handle_raw("POST /reload HTTP/1.1\r\n" + auth + "\r\n").status == 202);
    ADM_CHECK(reloads == 1);
    // Duplicate credentials, missing header terminator, bad request line
    ADM_CHECK(api.handle_raw("GET /status HTTP/1.1\r\n" + auth + auth + "\r\n").status == 400);
    ADM_CHECK(api.handle_raw("GET /status HTTP/1.1\r\n" + auth).status == 400);
    ADM_CHECK(api.handle_raw("GET /status\r\n" + auth + "\r\n").status == 400);
    ADM_CHECK(api.handle_raw("GET /status HTTP/2\r\n" + auth + "\r\n").status == 400);
    ADM_CHECK(api.handle_raw("GET /status HTTP/1.1\r\nbroken\r\n\r\n").status == 400);
    ADM_CHECK(api.handle_raw(std::string(js::AdminApi::MAX_REQUEST_BYTES + 1, 'a')).status == 413);
    return true;
}

bool test_admin_socket_roundtrip() {
    std::atomic<int> reloads{0};
    js::AdminApi::Hooks hooks;
    hooks.reload = [&reloads] { ++reloads; };
    const auto path = std::filesystem::temp_directory_path() /
                      ("justserver-admin-" + std::to_string(getpid()) + ".sock");
    auto addr = js::parse_admin_listen("unix:" + path.string());
    ADM_CHECK(addr);
    js::AdminApi api(*addr, TOKEN, std::move(hooks));
    ADM_CHECK(api.start());

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    ADM_CHECK(fd >= 0);
    sockaddr_un sa{};
    sa.sun_family = AF_UNIX;
    std::memcpy(sa.sun_path, path.c_str(), path.string().size());
    ADM_CHECK(connect(fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) == 0);
    const std::string req = "POST /reload HTTP/1.1\r\nAuthorization: Bearer " + TOKEN + "\r\n\r\n";
    ADM_CHECK(send(fd, req.data(), req.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(req.size()));
    std::string resp;
    char buf[512];
    ssize_t n;
    while ((n = recv(fd, buf, sizeof(buf), 0)) > 0) resp.append(buf, static_cast<size_t>(n));
    close(fd);
    api.stop();
    ADM_CHECK(resp.rfind("HTTP/1.1 202", 0) == 0);
    ADM_CHECK(reloads == 1);
    // The socket file must not be accessible to other users
    struct stat st{};
    ADM_CHECK(stat(path.c_str(), &st) == 0 && (st.st_mode & 0077) == 0);
    std::filesystem::remove(path);
    return true;
}

js::Config load_config_text(const std::string& name, const std::string& text) {
    const auto path = std::filesystem::temp_directory_path() / name;
    std::ofstream(path) << text;
    auto config = js::Config::load_from_file(path.string());
    std::filesystem::remove(path);
    return config;
}

bool test_admin_config_keys() {
    // Default: disabled
    ADM_CHECK(js::Config::defaults().admin_listen.empty());
    ADM_CHECK(js::Config::defaults().admin_token.empty());

    auto ok = load_config_text("justserver-admin-ok.conf",
                               "admin_listen = 127.0.0.1:9091\nadmin_token = " + TOKEN + "\n");
    ADM_CHECK(ok.config_errors.empty());
    ADM_CHECK(ok.admin_listen == "127.0.0.1:9091" && ok.admin_token == TOKEN);

    // Token is mandatory and must not be weak
    auto no_token = load_config_text("justserver-admin-nt.conf", "admin_listen = 127.0.0.1:9091\n");
    ADM_CHECK(!no_token.config_errors.empty() && no_token.admin_listen.empty());
    auto weak = load_config_text("justserver-admin-weak.conf",
                                 "admin_listen = [::1]:9091\nadmin_token = short\n");
    ADM_CHECK(!weak.config_errors.empty() && weak.admin_listen.empty());

    // Only loopback / unix sockets
    auto public_addr = load_config_text("justserver-admin-pub.conf",
                                        "admin_listen = 0.0.0.0:9091\nadmin_token = " + TOKEN + "\n");
    ADM_CHECK(!public_addr.config_errors.empty() && public_addr.admin_listen.empty());
    return true;
}

double sample(const std::string& body, const std::string& line) {
    auto pos = body.find(line);
    if (pos == std::string::npos) return -1.0;
    pos += line.size();
    return std::stod(body.substr(pos, body.find('\n', pos) - pos));
}

bool test_labelled_metrics() {
    js::Config config;
    js::VirtualHost host;
    host.name = "label-test.example";
    js::LocationConfig api_loc;
    api_loc.pattern = "/api\"x";
    host.locations.push_back(api_loc);
    config.virtual_hosts.push_back(host);

    auto& metrics = js::Metrics::instance();
    metrics.configure_labels(config);
    const auto count_after_config = metrics.label_series_count();
    metrics.configure_labels(config);  // idempotent (reload)
    ADM_CHECK(metrics.label_series_count() == count_after_config);

    const std::string loc_labels =
        "vhost=\"label-test.example\",location=\"/api\\\"x\"";
    const std::string loc_2xx = "justserver_vhost_responses_total{" + loc_labels + ",code=\"2xx\"} ";
    const std::string other_4xx =
        "justserver_vhost_responses_total{vhost=\"_other\",location=\"_none\",code=\"4xx\"} ";
    auto before = metrics.serve_metrics().body;
    const double base_loc = sample(before, loc_2xx);
    const double base_other = sample(before, other_4xx);
    ADM_CHECK(base_loc >= 0 && base_other >= 0);

    const auto& cfg_host = config.virtual_hosts.front();
    metrics.record_request(200, 3.0, &cfg_host, &cfg_host.locations.front());

    // A host that is not part of the configured label set (e.g. built from an
    // attacker-controlled Host header) must never become a label value.
    js::VirtualHost rogue;
    rogue.name = "attacker-controlled.invalid";
    metrics.record_request(404, 1.0, &rogue, nullptr);

    auto after = metrics.serve_metrics().body;
    ADM_CHECK(sample(after, loc_2xx) - base_loc == 1.0);
    ADM_CHECK(sample(after, other_4xx) - base_other == 1.0);
    ADM_CHECK(after.find("attacker-controlled") == std::string::npos);
    ADM_CHECK(after.find("justserver_vhost_request_duration_ms_bucket{" + loc_labels +
                         ",le=\"5\"}") != std::string::npos);
    ADM_CHECK(after.find("# TYPE justserver_vhost_request_duration_ms histogram") !=
              std::string::npos);

    // Hard cap on the number of series regardless of configuration size
    js::Config big;
    js::VirtualHost many;
    many.name = "cap-test.example";
    for (size_t i = 0; i < js::Metrics::MAX_LABEL_SERIES + 50; ++i) {
        js::LocationConfig l;
        l.pattern = "/p" + std::to_string(i);
        many.locations.push_back(l);
    }
    big.virtual_hosts.push_back(many);
    metrics.configure_labels(big);
    ADM_CHECK(metrics.label_series_count() == js::Metrics::MAX_LABEL_SERIES);
    return true;
}

bool test_listen_fdnames() {
    auto names = js::parse_listen_fdnames("https:https6:http3", 3);
    ADM_CHECK(names.size() == 3 && names[0] == "https" && names[2] == "http3");
    // Wrong count -> all names ignored
    names = js::parse_listen_fdnames("a:b", 3);
    ADM_CHECK(names.size() == 3 && names[0].empty() && names[1].empty());
    names = js::parse_listen_fdnames("a:b:c:d", 3);
    ADM_CHECK(names.size() == 3 && names[0].empty());
    names = js::parse_listen_fdnames(nullptr, 2);
    ADM_CHECK(names.size() == 2 && names[0].empty());
    // Invalid entry is dropped individually
    names = js::parse_listen_fdnames("ok:bad name", 2);
    ADM_CHECK(names[0] == "ok" && names[1].empty());
    names = js::parse_listen_fdnames(("x:" + std::string(300, 'a')).c_str(), 2);
    ADM_CHECK(names[0] == "x" && names[1].empty());
    return true;
}

bool test_socket_classification_and_quic_selection() {
    int tcp4 = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    int tcp6 = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
    int udp4 = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    ADM_CHECK(tcp4 >= 0 && udp4 >= 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ADM_CHECK(bind(tcp4, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0);
    ADM_CHECK(listen(tcp4, 4) == 0);
    ADM_CHECK(bind(udp4, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0);

    std::vector<js::ListenSocket> socks(2);
    ADM_CHECK(js::classify_listen_socket(tcp4, socks[0]));
    ADM_CHECK(js::classify_listen_socket(udp4, socks[1]));
    ADM_CHECK(js::is_tcp_listener(socks[0]) && !js::is_tcp_listener(socks[1]));
    ADM_CHECK(socks[1].type == SOCK_DGRAM && socks[1].port != 0);

    if (tcp6 >= 0) {
        sockaddr_in6 a6{};
        a6.sin6_family = AF_INET6;
        a6.sin6_addr = in6addr_loopback;
        if (bind(tcp6, reinterpret_cast<sockaddr*>(&a6), sizeof(a6)) == 0 && listen(tcp6, 4) == 0) {
            js::ListenSocket s6;
            ADM_CHECK(js::classify_listen_socket(tcp6, s6));
            ADM_CHECK(js::is_tcp_listener(s6) && s6.family == AF_INET6);
        }
        close(tcp6);
    }

    // Matched by port without names, by name regardless of port
    ADM_CHECK(js::select_quic_socket(socks, socks[1].port) == 1);
    ADM_CHECK(js::select_quic_socket(socks, static_cast<uint16_t>(socks[1].port + 1)) == -1);
    socks[1].name = "http3";
    ADM_CHECK(js::select_quic_socket(socks, 1) == 1);
    // A TCP socket is never handed to QUIC
    socks[0].name = "quic";
    socks[1].name.clear();
    ADM_CHECK(js::select_quic_socket(socks, 1) == -1);

    js::ListenSocket closed;
    ADM_CHECK(!js::classify_listen_socket(-1, closed));
    close(tcp4);
    close(udp4);
    return true;
}

[[maybe_unused]] bool a1 = register_test("admin_listen_parsing", test_admin_listen_parsing);
[[maybe_unused]] bool a2 = register_test("admin_constant_time_equals", test_constant_time_equals);
[[maybe_unused]] bool a3 = register_test("admin_dispatch", test_admin_dispatch);
[[maybe_unused]] bool a4 = register_test("admin_raw_requests", test_admin_raw_requests);
[[maybe_unused]] bool a5 = register_test("admin_socket_roundtrip", test_admin_socket_roundtrip);
[[maybe_unused]] bool a6 = register_test("admin_config_keys", test_admin_config_keys);
[[maybe_unused]] bool a7 = register_test("metrics_vhost_location_labels", test_labelled_metrics);
[[maybe_unused]] bool a8 = register_test("sd_listen_fdnames", test_listen_fdnames);
[[maybe_unused]] bool a9 = register_test("sd_socket_classification", test_socket_classification_and_quic_selection);

} // namespace
