#pragma once

#include "http/http_parser.hpp"
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>
#include <unordered_map>
#include <functional>
#include <optional>
#include <span>

namespace js {

// HTTP/2 Frame Types (RFC 7540 Section 6)
enum class H2FrameType : uint8_t {
    DATA          = 0x0,
    HEADERS       = 0x1,
    PRIORITY      = 0x2,
    RST_STREAM    = 0x3,
    SETTINGS      = 0x4,
    PUSH_PROMISE  = 0x5,
    PING          = 0x6,
    GOAWAY        = 0x7,
    WINDOW_UPDATE = 0x8,
    CONTINUATION  = 0x9,
};

// HTTP/2 Error Codes
enum class H2Error : uint32_t {
    NO_ERROR            = 0x0,
    PROTOCOL_ERROR      = 0x1,
    INTERNAL_ERROR      = 0x2,
    FLOW_CONTROL_ERROR  = 0x3,
    SETTINGS_TIMEOUT    = 0x4,
    STREAM_CLOSED       = 0x5,
    FRAME_SIZE_ERROR    = 0x6,
    REFUSED_STREAM      = 0x7,
    CANCEL              = 0x8,
    COMPRESSION_ERROR   = 0x9,
    CONNECT_ERROR       = 0xa,
    ENHANCE_YOUR_CALM   = 0xb,
    INADEQUATE_SECURITY = 0xc,
    HTTP_1_1_REQUIRED   = 0xd,
};

// HTTP/2 Frame Flags
namespace H2Flags {
    constexpr uint8_t END_STREAM  = 0x1;
    constexpr uint8_t END_HEADERS = 0x4;
    constexpr uint8_t PADDED      = 0x8;
    constexpr uint8_t PRIORITY    = 0x20;
}

// HTTP/2 Settings Parameters
enum class H2Setting : uint16_t {
    HEADER_TABLE_SIZE      = 0x1,
    ENABLE_PUSH            = 0x2,
    MAX_CONCURRENT_STREAMS = 0x3,
    INITIAL_WINDOW_SIZE    = 0x4,
    MAX_FRAME_SIZE         = 0x5,
    MAX_HEADER_LIST_SIZE   = 0x6,
    ENABLE_CONNECT_PROTOCOL = 0x8,  // RFC 8441
};

// Parsed HTTP/2 frame
struct H2Frame {
    uint32_t length = 0;         // 24-bit payload length
    H2FrameType type = H2FrameType::DATA;
    uint8_t flags = 0;
    uint32_t stream_id = 0;      // 31-bit stream identifier
    std::string payload;

    bool has_flag(uint8_t flag) const { return (flags & flag) != 0; }
};

// HPACK - Header Compression for HTTP/2 (RFC 7541)
class HPACKDecoder {
public:
    HPACKDecoder();

    // Largest dynamic table we accept; also advertised as SETTINGS_HEADER_TABLE_SIZE
    static constexpr size_t LOCAL_MAX_HEADER_TABLE_SIZE = 4096;

    // Maximum number of Dynamic Table Size Updates allowed per block (RFC 7541 Section 4.2)
    static constexpr size_t MAX_TABLE_SIZE_UPDATES_PER_BLOCK = 2;

    // Decode a header block
    std::optional<std::vector<std::pair<std::string, std::string>>>
    decode(std::span<const uint8_t> data);

    // Set dynamic table size
    void set_max_table_size(size_t size);

private:
    // Decode an integer with prefix bits
    static std::optional<uint64_t> decode_integer(
        std::span<const uint8_t>& data, uint8_t prefix_bits);

    // Decode a string (Huffman or literal)
    static std::optional<std::string> decode_string(std::span<const uint8_t>& data);

    // Static table lookup (RFC 7541 Appendix A)
    static std::pair<std::string_view, std::string_view> static_table_entry(size_t index);
    static size_t static_table_size();

    // Dynamic table
    struct TableEntry {
        std::string name;
        std::string value;
        size_t size() const { return name.size() + value.size() + 32; }
    };

    std::vector<TableEntry> dynamic_table_;
    size_t dynamic_table_size_ = 0;
    size_t max_dynamic_table_size_ = LOCAL_MAX_HEADER_TABLE_SIZE;

    void add_to_dynamic_table(std::string name, std::string value);
    std::optional<std::pair<std::string, std::string>> lookup(size_t index) const;
    void evict_dynamic_table();
};

class HPACKEncoder {
public:
    // Encode headers into HPACK format
    static std::string encode(const std::vector<std::pair<std::string, std::string>>& headers);

private:
    static void encode_integer(std::string& out, uint64_t value, uint8_t prefix_bits, uint8_t pattern);
    static void encode_string(std::string& out, std::string_view str);
};

// HTTP/2 Stream State Machine
enum class H2StreamState : std::uint8_t {
    IDLE,
    RESERVED_LOCAL,
    RESERVED_REMOTE,
    OPEN,
    HALF_CLOSED_LOCAL,
    HALF_CLOSED_REMOTE,
    CLOSED,
};

// Per-stream tunnel callback for RFC 8441 extended CONNECT: receives DATA
// payload from the client and returns bytes to send back on the stream.
// Setting `close` ends our side of the tunnel once the output is flushed.
using H2TunnelData = std::function<std::string(std::string_view data, bool& close)>;

// Asynchronous tunnel side (e.g. a proxied backend), polled by
// Http2Connection::poll_tunnels(). `room` is how many bytes the stream may
// still buffer for the client; `client_eof` is true once the client ended
// its half. The result carries data for the client, the number of client
// bytes delivered since the last poll (returned as stream flow-control
// credit), and whether the tunnel ended cleanly (`close`) or failed (`reset`).
struct H2TunnelPollResult {
    std::string data;
    size_t consumed = 0;
    bool close = false;
    bool reset = false;
};
using H2TunnelPoll = std::function<H2TunnelPollResult(size_t room, bool client_eof)>;

// Result of opening a tunnel: the tunnel is established only when the
// response is 2xx and on_data is set; otherwise the response is sent as is.
// With on_poll set, client DATA is only credited back once it is consumed.
struct H2TunnelOpen {
    HttpResponse response;
    H2TunnelData on_data;
    H2TunnelPoll on_poll;
};

struct H2Stream {
    uint32_t id = 0;
    H2StreamState state = H2StreamState::IDLE;
    int32_t window_size = 65535;           // Send window: DATA bytes we may still send on this stream
    std::string header_block;              // Accumulated header fragments (HEADERS + CONTINUATION)
    bool header_block_end_stream = false;  // END_STREAM flag of the HEADERS frame that opened the block
    HttpRequest request;                   // Decoded request
    bool headers_complete = false;
    bool request_dispatched = false;

    // Outgoing response, queued until the peer's flow-control windows allow sending
    bool response_queued = false;
    bool response_done = false;
    std::string out_data;
    size_t out_offset = 0;
    std::vector<std::pair<std::string, std::string>> out_trailers;

    // Extended CONNECT tunnel (RFC 8441)
    std::string protocol;                  // :protocol pseudo-header
    bool tunnel = false;
    bool tunnel_closing = false;           // flush out_data, then END_STREAM
    H2TunnelData on_tunnel_data;
    H2TunnelPoll on_tunnel_poll;           // asynchronous tunnel (proxied backend)
    size_t tunnel_recv_unacked = 0;        // client DATA not yet credited back
};

// HTTP/2 Connection Handler
class Http2Connection {
public:
    using RequestHandler = std::function<HttpResponse(const HttpRequest&)>;

    explicit Http2Connection(RequestHandler handler);

    // Process incoming data, returns frames to send back
    std::string process_input(std::span<const char> data);

    // Check if connection is still alive
    bool is_alive() const { return !goaway_sent_; }

    // Maximum accepted request body per stream (larger requests get 413)
    void set_max_request_body(size_t bytes) { max_request_body_ = bytes; }

    // Enable RFC 8441 extended CONNECT (must be called before any input).
    // Advertises SETTINGS_ENABLE_CONNECT_PROTOCOL; CONNECT requests carrying
    // :protocol go to `opener` instead of the regular handler.
    using TunnelOpener = std::function<H2TunnelOpen(const HttpRequest&, std::string_view protocol)>;
    void enable_extended_connect(TunnelOpener opener) { tunnel_opener_ = std::move(opener); }

    // Most tunnel output buffered per stream before the stream is cancelled
    static constexpr size_t MAX_TUNNEL_BUFFER = 1024 * 1024;

    // True while some response data is waiting for flow-control credit from the peer
    bool has_pending_output() const;

    // h2c upgrade (RFC 7540 Section 3.2). `settings` is the decoded
    // HTTP2-Settings payload; false (nothing changed) when it is malformed.
    bool apply_upgrade_settings(std::string_view settings);
    // After the 101 response: send our SETTINGS and answer `request` as
    // stream 1 (half-closed remote). Must be called before any input.
    std::string accept_upgrade(const HttpRequest& request);

    // Exchange data with asynchronous tunnels (H2TunnelOpen::on_poll)
    std::string poll_tunnels();
    bool has_polled_tunnels() const;

    // Number of streams currently tracked (open or with a response in flight)
    size_t active_streams() const { return streams_.size(); }

    // Get the connection preface to verify
    static constexpr std::string_view CLIENT_PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

    // Limits we advertise in our SETTINGS frame
    static constexpr uint32_t LOCAL_MAX_CONCURRENT_STREAMS = 100;
    static constexpr uint32_t LOCAL_INITIAL_WINDOW_SIZE = 65535;
    static constexpr uint32_t LOCAL_MAX_FRAME_SIZE = 16384;
    static constexpr size_t MAX_HEADER_BLOCK_SIZE = 64 * 1024;

    // Most un-parsed input we ever keep: one frame header plus one incomplete frame
    static constexpr size_t MAX_BUFFERED_INPUT = 9 + static_cast<size_t>(LOCAL_MAX_FRAME_SIZE);

private:
    // Consume whatever is currently in buffer_ (preface and complete frames)
    std::string process_buffer();

    // Parse a frame from buffer
    std::optional<H2Frame> parse_frame();

    // Handle individual frame types
    std::string handle_frame(const H2Frame& frame);
    std::string handle_priority(const H2Frame& frame);
    std::string handle_settings(const H2Frame& frame);
    // Apply a SETTINGS payload; returns the connection error, if any
    std::optional<H2Error> apply_settings(std::string_view payload, bool& window_changed);
    std::string handle_headers(const H2Frame& frame);
    std::string handle_continuation(const H2Frame& frame);
    std::string handle_data(const H2Frame& frame);
    std::string handle_window_update(const H2Frame& frame);
    std::string handle_rst_stream(const H2Frame& frame);
    std::string handle_ping(const H2Frame& frame);
    std::string handle_goaway(const H2Frame& frame);

    // Request/response processing
    std::string finish_header_block(H2Stream& stream);
    std::string dispatch_request(H2Stream& stream);
    std::string queue_response(H2Stream& stream, const HttpResponse& resp);
    std::string flush_stream(H2Stream& stream);
    std::string flush_all();
    void erase_stream_if_finished(uint32_t stream_id);

    // Build frames
    static std::string build_frame(H2FrameType type, uint8_t flags, uint32_t stream_id,
                                   std::string_view payload);
    std::string build_settings_frame(bool ack = false);
    std::string build_header_frames(uint32_t stream_id, std::string_view block, bool end_stream) const;
    static std::string build_rst_stream(uint32_t stream_id, H2Error error);
    static std::string build_window_update(uint32_t stream_id, uint32_t increment);
    std::string build_goaway(H2Error error, std::string_view debug = "");

    RequestHandler handler_;
    TunnelOpener tunnel_opener_;
    HPACKDecoder decoder_;
    HPACKEncoder encoder_;

    std::string buffer_;
    std::unordered_map<uint32_t, H2Stream> streams_;
    bool preface_received_ = false;
    bool settings_sent_ = false;
    bool goaway_sent_ = false;
    bool frame_size_error_ = false;
    uint32_t last_stream_id_ = 0;
    uint32_t continuation_stream_id_ = 0;  // Non-zero while a header block awaits CONTINUATION
    int32_t connection_window_ = 65535;    // Connection-level send window
    size_t max_request_body_ = 8 * 1024 * 1024;

    // Peer settings (limits for what WE send)
    uint32_t max_frame_size_ = 16384;
    uint32_t max_concurrent_streams_ = 100;
    uint32_t header_table_size_ = 4096;
    uint32_t initial_window_size_ = 65535;
};

} // namespace js
