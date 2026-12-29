#include "http/http2.hpp"
#include "core/logger.hpp"
#include <cstring>
#include <algorithm>
#include <arpa/inet.h>
#include <array>

namespace js {

std::optional<H2Frame> Http2Connection::parse_frame() {
    // Frame header is 9 bytes
    if (buffer_.size() < 9) return std::nullopt;

    H2Frame frame;

    // Length (24 bits)
    frame.length = (static_cast<uint32_t>(static_cast<uint8_t>(buffer_[0])) << 16) |
                   (static_cast<uint32_t>(static_cast<uint8_t>(buffer_[1])) << 8) |
                   static_cast<uint32_t>(static_cast<uint8_t>(buffer_[2]));

    // Type (8 bits)
    frame.type = static_cast<H2FrameType>(buffer_[3]);

    // Flags (8 bits)
    frame.flags = static_cast<uint8_t>(buffer_[4]);

    // Stream ID (31 bits, MSB reserved)
    frame.stream_id = (static_cast<uint32_t>(static_cast<uint8_t>(buffer_[5]) & 0x7F) << 24) |
                      (static_cast<uint32_t>(static_cast<uint8_t>(buffer_[6])) << 16) |
                      (static_cast<uint32_t>(static_cast<uint8_t>(buffer_[7])) << 8) |
                      static_cast<uint32_t>(static_cast<uint8_t>(buffer_[8]));

    // Frames larger than what we advertised are a connection error
    if (frame.length > LOCAL_MAX_FRAME_SIZE) {
        frame_size_error_ = true;
        return std::nullopt;
    }

    // Check we have full payload
    if (buffer_.size() < 9 + frame.length) return std::nullopt;

    frame.payload = buffer_.substr(9, frame.length);
    buffer_.erase(0, 9 + frame.length);

    return frame;
}

// ===== Frame building =====

std::string Http2Connection::build_frame(H2FrameType type, uint8_t flags,
                                          uint32_t stream_id, std::string_view payload) {
    std::string frame;
    frame.resize(9 + payload.size());

    uint32_t len = static_cast<uint32_t>(payload.size());
    frame[0] = static_cast<char>((len >> 16) & 0xFF);
    frame[1] = static_cast<char>((len >> 8) & 0xFF);
    frame[2] = static_cast<char>(len & 0xFF);
    frame[3] = static_cast<char>(type);
    frame[4] = static_cast<char>(flags);
    frame[5] = static_cast<char>((stream_id >> 24) & 0x7F);
    frame[6] = static_cast<char>((stream_id >> 16) & 0xFF);
    frame[7] = static_cast<char>((stream_id >> 8) & 0xFF);
    frame[8] = static_cast<char>(stream_id & 0xFF);

    if (!payload.empty()) {
        std::memcpy(frame.data() + 9, payload.data(), payload.size());
    }

    return frame;
}

std::string Http2Connection::build_settings_frame(bool ack) {
    if (ack) {
        return build_frame(H2FrameType::SETTINGS, 0x1, 0, "");
    }

    // Send our settings
    std::string payload;
    auto add_setting = [&payload](H2Setting id, uint32_t value) {
        uint16_t net_id = htons(static_cast<uint16_t>(id));
        uint32_t net_val = htonl(value);
        payload.append(reinterpret_cast<const char*>(&net_id), 2);
        payload.append(reinterpret_cast<const char*>(&net_val), 4);
    };

    add_setting(H2Setting::HEADER_TABLE_SIZE,
                static_cast<uint32_t>(HPACKDecoder::LOCAL_MAX_HEADER_TABLE_SIZE));
    add_setting(H2Setting::ENABLE_PUSH, 0);
    add_setting(H2Setting::MAX_CONCURRENT_STREAMS, LOCAL_MAX_CONCURRENT_STREAMS);
    add_setting(H2Setting::INITIAL_WINDOW_SIZE, LOCAL_INITIAL_WINDOW_SIZE);
    add_setting(H2Setting::MAX_FRAME_SIZE, LOCAL_MAX_FRAME_SIZE);
    add_setting(H2Setting::MAX_HEADER_LIST_SIZE, static_cast<uint32_t>(MAX_HEADER_BLOCK_SIZE));
    if (tunnel_opener_) add_setting(H2Setting::ENABLE_CONNECT_PROTOCOL, 1);

    return build_frame(H2FrameType::SETTINGS, 0, 0, payload);
}

std::string Http2Connection::build_header_frames(uint32_t stream_id, std::string_view block,
                                                 bool end_stream) const {
    // Split the header block into HEADERS + CONTINUATION frames that fit the peer's frame size
    std::string output;
    size_t offset = 0;
    bool first = true;
    do {
        size_t chunk = std::min(block.size() - offset, static_cast<size_t>(max_frame_size_));
        bool last = (offset + chunk >= block.size());
        uint8_t flags = last ? H2Flags::END_HEADERS : 0;
        if (first && end_stream) flags |= H2Flags::END_STREAM;
        output += build_frame(first ? H2FrameType::HEADERS : H2FrameType::CONTINUATION,
                              flags, stream_id, block.substr(offset, chunk));
        offset += chunk;
        first = false;
    } while (offset < block.size());
    return output;
}

std::string Http2Connection::build_rst_stream(uint32_t stream_id, H2Error error) {
    char buf[4];
    uint32_t net = htonl(static_cast<uint32_t>(error));
    std::memcpy(buf, &net, 4);
    return build_frame(H2FrameType::RST_STREAM, 0, stream_id, std::string_view(buf, 4));
}

std::string Http2Connection::build_window_update(uint32_t stream_id, uint32_t increment) {
    char buf[4];
    uint32_t net = htonl(increment & 0x7FFFFFFF);
    std::memcpy(buf, &net, 4);
    return build_frame(H2FrameType::WINDOW_UPDATE, 0, stream_id, std::string_view(buf, 4));
}

std::string Http2Connection::build_goaway(H2Error error, std::string_view debug) {
    goaway_sent_ = true;

    std::string payload;
    payload.resize(8 + debug.size());

    uint32_t last_id = htonl(last_stream_id_);
    uint32_t err_code = htonl(static_cast<uint32_t>(error));
    std::memcpy(payload.data(), &last_id, 4);
    std::memcpy(payload.data() + 4, &err_code, 4);
    if (!debug.empty()) {
        std::memcpy(payload.data() + 8, debug.data(), debug.size());
    }

    return build_frame(H2FrameType::GOAWAY, 0, 0, payload);
}

} // namespace js
