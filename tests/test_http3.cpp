#include "http/http3.hpp"

#include <atomic>
#include <cassert>
#include <chrono>
#include <iostream>

namespace {

void run_http3_body_budget_tests() {
    using js::Http3BodyBudget;

    std::atomic<size_t> global{0};
    size_t connection = 0;

    assert(Http3BodyBudget::reserve(connection, global, 1024) ==
           Http3BodyBudget::Result::ok);
    assert(connection == 1024);
    assert(global.load() == 1024);

    // Per-connection quota is enforced before the global one and leaves the
    // counters untouched on failure.
    assert(Http3BodyBudget::reserve(connection, global,
                                    Http3BodyBudget::max_connection_bytes) ==
           Http3BodyBudget::Result::connection_limit);
    assert(connection == 1024);
    assert(global.load() == 1024);

    Http3BodyBudget::release(connection, global, 1024);
    assert(connection == 0);
    assert(global.load() == 0);

    // Releasing more than reserved must not underflow either counter.
    Http3BodyBudget::release(connection, global, 4096);
    assert(connection == 0);
    assert(global.load() == 0);

    // Many connections, each below its own quota, still hit the global cap.
    size_t connections[Http3BodyBudget::max_global_bytes /
                       Http3BodyBudget::max_connection_bytes]{};
    const size_t connection_count =
        sizeof(connections) / sizeof(connections[0]);
    for (size_t i = 0; i < connection_count; ++i) {
        assert(Http3BodyBudget::reserve(connections[i], global,
                                        Http3BodyBudget::max_connection_bytes) ==
               Http3BodyBudget::Result::ok);
    }
    assert(global.load() == Http3BodyBudget::max_global_bytes);

    size_t extra = 0;
    assert(Http3BodyBudget::reserve(extra, global, 1) ==
           Http3BodyBudget::Result::global_limit);
    assert(extra == 0);

    for (size_t i = 0; i < connection_count; ++i) {
        Http3BodyBudget::release(connections[i], global,
                                 Http3BodyBudget::max_connection_bytes);
    }
    assert(global.load() == 0);

    std::cout << "  [PASS] HTTP/3 aggregate request body budget\n";
}

void run_http3_handshake_rate_tests() {
    js::QuicDispatcher::HandshakeRate rate;
    auto now = std::chrono::steady_clock::now();

    assert(js::QuicDispatcher::allow_handshake(rate, now, 2));
    assert(js::QuicDispatcher::allow_handshake(rate, now, 2));
    assert(!js::QuicDispatcher::allow_handshake(rate, now, 2));
    assert(!js::QuicDispatcher::allow_handshake(rate, now + std::chrono::milliseconds(999), 2));

    // The window rolls over after one second.
    assert(js::QuicDispatcher::allow_handshake(rate, now + std::chrono::seconds(1), 2));

    std::cout << "  [PASS] HTTP/3 per-address handshake rate limit\n";
}

} // namespace

void run_http3_tests() {
    auto cid = js::QuicConnectionId::generate();
    assert(cid.len == 16);
    assert(cid == cid);
    assert(cid.to_hex().size() == cid.len * 2);

    auto bounded_cid = js::QuicConnectionId::generate(1000);
    assert(bounded_cid.len == bounded_cid.data.size());
    assert(bounded_cid.to_hex().size() == bounded_cid.len * 2);

    js::QuicConnectionId invalid;
    invalid.len = invalid.data.size() + 1;
    assert(invalid.to_hex().empty());
    assert(!(invalid == invalid));
    assert(js::QuicConnectionIdHash{}(invalid) ==
           js::QuicConnectionIdHash{}(js::QuicConnectionId{}));

    assert(!js::QuicDispatcher::decode_packet({}));
    const std::array<uint8_t, 1> truncated_packet{0xc0};
    assert(!js::QuicDispatcher::decode_packet(truncated_packet));
    std::cout << "  [PASS] HTTP/3 connection ID bounds and packet decoding\n";

    run_http3_body_budget_tests();
    run_http3_handshake_rate_tests();
}
