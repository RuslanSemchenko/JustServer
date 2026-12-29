#include "http/http3.hpp"
#include "http3_internal.hpp"
#include "core/logger.hpp"

#include <ngtcp2/ngtcp2.h>
#include <nghttp3/nghttp3.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace js {

int Http3Connection::create_h3_conn() {
    nghttp3_callbacks callbacks{};
    callbacks.recv_header = &Http3Connection::on_h3_recv_header;
    callbacks.end_headers = &Http3Connection::on_h3_end_headers;
    callbacks.recv_data = &Http3Connection::on_h3_recv_data;
    callbacks.end_stream = &Http3Connection::on_h3_end_stream;

    nghttp3_settings settings;
    nghttp3_settings_default(&settings);
    return nghttp3_conn_server_new(&h3_conn_, &callbacks, &settings, nullptr, this);
}

int Http3Connection::on_handshake_completed(ngtcp2_conn* conn, void* user_data) {
    auto* self = static_cast<Http3Connection*>(user_data);
    int rv = self->create_h3_conn();
    if (rv != 0) {
        LOG_ERROR("HTTP/3: failed to create HTTP/3 connection: " +
                  std::string(nghttp3_strerror(rv)));
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }

    int64_t control_stream_id = -1;
    int64_t qpack_encoder_stream_id = -1;
    int64_t qpack_decoder_stream_id = -1;
    if (ngtcp2_conn_open_uni_stream(conn, &control_stream_id, nullptr) != 0 ||
        ngtcp2_conn_open_uni_stream(conn, &qpack_encoder_stream_id, nullptr) != 0 ||
        ngtcp2_conn_open_uni_stream(conn, &qpack_decoder_stream_id, nullptr) != 0 ||
        nghttp3_conn_bind_control_stream(self->h3_conn_, control_stream_id) != 0 ||
        nghttp3_conn_bind_qpack_streams(self->h3_conn_, qpack_encoder_stream_id,
                                        qpack_decoder_stream_id) != 0) {
        LOG_ERROR("HTTP/3: failed to open or bind HTTP/3 control streams");
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }

    self->handshake_complete_ = true;
    LOG_INFO("HTTP/3: QUIC handshake complete");
    return 0;
}

// === Semantic seam (fuzzing / tests): nghttp3 without QUIC ===

int Http3Connection::enable_h3_without_quic() {
    if (quic_conn_ || h3_conn_) return -1;
    int rv = create_h3_conn();
    if (rv != 0) return rv;
    // Server-initiated unidirectional stream IDs: control, QPACK enc/dec.
    rv = nghttp3_conn_bind_control_stream(h3_conn_, 3);
    if (rv == 0) rv = nghttp3_conn_bind_qpack_streams(h3_conn_, 7, 11);
    return rv;
}

int Http3Connection::feed_h3_stream(int64_t stream_id, std::span<const uint8_t> data,
                                    bool fin) {
    if (!h3_conn_ || quic_conn_ || stream_id < 0) return -1;
    // Only client-initiated streams are valid input (bidi: id % 4 == 0, uni: 2).
    if ((stream_id & 0x1) != 0) return -1;
    if ((stream_id & 0x2) == 0 && !streams_.contains(stream_id)) {
        streams_[stream_id] = StreamContext{};
        ++streams_opened_;
    }

    auto nconsumed = nghttp3_conn_read_stream(h3_conn_, stream_id, data.data(),
                                              data.size(), fin ? 1 : 0);
    if (nconsumed < 0) return static_cast<int>(nconsumed);

    // Drain everything nghttp3 wants to write (responses, SETTINGS, QPACK) and
    // acknowledge it immediately so that buffers are released.
    for (int round = 0; round < 256; ++round) {
        int64_t out_stream = -1;
        int out_fin = 0;
        nghttp3_vec vec[16]{};
        auto count = nghttp3_conn_writev_stream(h3_conn_, &out_stream, &out_fin, vec, 16);
        if (count < 0 || out_stream < 0) break;
        uint64_t total = 0;
        for (nghttp3_ssize i = 0; i < count; ++i) total += vec[i].len;
        if (nghttp3_conn_add_write_offset(h3_conn_, out_stream, total) != 0) break;
        if (total > 0) nghttp3_conn_add_ack_offset(h3_conn_, out_stream, total);
        if (total == 0 && !out_fin) break;
    }
    return 0;
}

// === ngtcp2 callbacks ===

int Http3Connection::on_recv_stream_data([[maybe_unused]] ngtcp2_conn* conn,
                                           [[maybe_unused]] uint32_t flags,
                                           int64_t stream_id,
                                           [[maybe_unused]] uint64_t offset,
                                           const uint8_t* data, size_t datalen,
                                           void* user_data,
                                           [[maybe_unused]] void* stream_user_data) {
    auto* self = static_cast<Http3Connection*>(user_data);
    if (!self->h3_conn_) return 0;

    // Feed data to nghttp3
    auto nconsumed = nghttp3_conn_read_stream(self->h3_conn_, stream_id, data, datalen,
                                               (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0);
    if (nconsumed < 0) {
        LOG_ERROR("HTTP/3: nghttp3_conn_read_stream failed: " +
                  std::string(nghttp3_strerror(static_cast<int>(nconsumed))));
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }

    ngtcp2_conn_extend_max_stream_offset(conn, stream_id, static_cast<uint64_t>(nconsumed));
    ngtcp2_conn_extend_max_offset(conn, static_cast<uint64_t>(nconsumed));

    return 0;
}

int Http3Connection::on_stream_open([[maybe_unused]] ngtcp2_conn* conn,
                                      int64_t stream_id, void* user_data) {
    auto* self = static_cast<Http3Connection*>(user_data);
    self->streams_[stream_id] = StreamContext{};
    ++self->streams_opened_;
    LOG_DEBUG("HTTP/3 stream opened: " + std::to_string(stream_id));
    return 0;
}

int Http3Connection::on_stream_close([[maybe_unused]] ngtcp2_conn* conn,
                                       [[maybe_unused]] uint32_t flags,
                                       int64_t stream_id,
                                       [[maybe_unused]] uint64_t app_error_code,
                                       void* user_data,
                                       [[maybe_unused]] void* stream_user_data) {
    auto* self = static_cast<Http3Connection*>(user_data);

    if (self->h3_conn_) {
        nghttp3_conn_close_stream(self->h3_conn_, stream_id, app_error_code);
    }

    auto stream = self->streams_.find(stream_id);
    if (stream != self->streams_.end()) {
        self->release_stream_body_budget(stream->second);
        self->streams_.erase(stream);
    }
    self->response_bodies_.erase(stream_id);
    LOG_DEBUG("HTTP/3 stream closed: " + std::to_string(stream_id));
    return 0;
}

int Http3Connection::on_acked_stream_data_offset([[maybe_unused]] ngtcp2_conn* conn,
                                                    int64_t stream_id,
                                                    uint64_t offset, uint64_t datalen,
                                                    void* user_data,
                                                    [[maybe_unused]] void* stream_user_data) {
    auto* self = static_cast<Http3Connection*>(user_data);
    if (self->h3_conn_) {
        nghttp3_conn_add_ack_offset(self->h3_conn_, stream_id, datalen);
        (void)offset;
    }
    return 0;
}

// === nghttp3 callbacks ===

int Http3Connection::on_h3_recv_header([[maybe_unused]] nghttp3_conn* conn,
                                         int64_t stream_id,
                                         [[maybe_unused]] int32_t token,
                                         nghttp3_rcbuf* name, nghttp3_rcbuf* value,
                                         [[maybe_unused]] uint8_t flags,
                                         void* user_data,
                                         [[maybe_unused]] void* stream_user_data) {
    auto* self = static_cast<Http3Connection*>(user_data);
    auto it = self->streams_.find(stream_id);
    if (it == self->streams_.end()) return 0;

    auto name_vec = nghttp3_rcbuf_get_buf(name);
    auto value_vec = nghttp3_rcbuf_get_buf(value);
    std::string header_name(reinterpret_cast<const char*>(name_vec.base), name_vec.len);
    std::string header_value(reinterpret_cast<const char*>(value_vec.base), value_vec.len);

    auto& req = it->second.request;

    // Pseudo-headers
    if (header_name == ":method") {
        req.method_str = header_value;
        if (header_value == "GET") req.method = HttpMethod::GET;
        else if (header_value == "POST") req.method = HttpMethod::POST;
        else if (header_value == "PUT") req.method = HttpMethod::PUT;
        else if (header_value == "DELETE") req.method = HttpMethod::DELETE_;
        else if (header_value == "HEAD") req.method = HttpMethod::HEAD;
        else if (header_value == "OPTIONS") req.method = HttpMethod::OPTIONS;
        else if (header_value == "PATCH") req.method = HttpMethod::PATCH;
    } else if (header_name == ":path") {
        req.uri = header_value;
        req.path = header_value;
        auto q = req.path.find('?');
        if (q != std::string::npos) {
            req.query_string = req.path.substr(q + 1);
            req.path = req.path.substr(0, q);
        }
    } else if (header_name == ":scheme") {
        // Store but don't need to act on it
    } else if (header_name == ":authority") {
        req.headers["Host"] = header_value;
    } else {
        req.headers[header_name] = header_value;
    }

    return 0;
}

int Http3Connection::on_h3_end_headers([[maybe_unused]] nghttp3_conn* conn,
                                         int64_t stream_id,
                                         [[maybe_unused]] int token,
                                         void* user_data,
                                         [[maybe_unused]] void* stream_user_data) {
    auto* self = static_cast<Http3Connection*>(user_data);
    auto it = self->streams_.find(stream_id);
    if (it != self->streams_.end()) {
        it->second.headers_complete = true;
        it->second.request.version = "HTTP/3";
    }
    return 0;
}

int Http3Connection::on_h3_recv_data([[maybe_unused]] nghttp3_conn* conn,
                                       int64_t stream_id,
                                       const uint8_t* data, size_t datalen,
                                       void* user_data,
                                       [[maybe_unused]] void* stream_user_data) {
    auto* self = static_cast<Http3Connection*>(user_data);
    auto it = self->streams_.find(stream_id);
    if (it != self->streams_.end()) {
        if (it->second.response_submitted) return 0;
        const auto current_size = it->second.request.body.size();
        if (datalen > self->params_.max_request_size_bytes ||
            current_size > self->params_.max_request_size_bytes - datalen) {
            it->second.response_submitted = true;
            self->send_response(stream_id, HttpResponse::make_error(413, "Request body too large"));
            if (self->quic_conn_ &&
                ngtcp2_conn_shutdown_stream_read(self->quic_conn_, 0, stream_id,
                                                 NGHTTP3_H3_EXCESSIVE_LOAD) != 0) {
                LOG_WARN("HTTP/3: failed to stop oversized request body");
            }
            return 0;
        }

        // Aggregate (per-connection and process-wide) buffering budget: the
        // per-stream limit above does not bound memory across many streams.
        auto reservation = Http3BodyBudget::reserve(
            self->buffered_body_bytes_, global_buffered_body_bytes(), datalen);
        if (reservation != Http3BodyBudget::Result::ok) {
            it->second.response_submitted = true;
            it->second.request.body.clear();
            it->second.request.body.shrink_to_fit();
            self->release_stream_body_budget(it->second);
            if (reservation == Http3BodyBudget::Result::global_limit) {
                LOG_WARN("HTTP/3: global request body budget exhausted, closing connection");
                self->alive_ = false;
                return 0;
            }
            LOG_WARN("HTTP/3: connection request body budget exhausted, resetting stream " +
                     std::to_string(stream_id));
            if (self->quic_conn_ &&
                ngtcp2_conn_shutdown_stream(self->quic_conn_, 0, stream_id,
                                            NGHTTP3_H3_EXCESSIVE_LOAD) != 0) {
                LOG_WARN("HTTP/3: failed to reset over-budget stream");
            }
            return 0;
        }
        it->second.accounted_body_bytes += datalen;
        it->second.request.body.append(reinterpret_cast<const char*>(data), datalen);
    }
    return 0;
}

int Http3Connection::on_h3_end_stream([[maybe_unused]] nghttp3_conn* conn,
                                        int64_t stream_id,
                                        void* user_data,
                                        [[maybe_unused]] void* stream_user_data) {
    auto* self = static_cast<Http3Connection*>(user_data);
    auto it = self->streams_.find(stream_id);
    if (it == self->streams_.end()) return 0;
    if (it->second.response_submitted) return 0;

    it->second.data_complete = true;

    // Process the complete request through the handler
    auto& req = it->second.request;
    LOG_INFO("HTTP/3 " + req.method_str + " " + req.uri);

    auto resp = self->handler_(req, self->client_ip_);
    self->send_response(stream_id, resp);
    it->second.response_submitted = true;

    // The buffered body is no longer needed: give the budget back immediately.
    it->second.request.body.clear();
    it->second.request.body.shrink_to_fit();
    self->release_stream_body_budget(it->second);

    return 0;
}

// === Response sending ===

void Http3Connection::send_response(int64_t stream_id, const HttpResponse& resp) {
    if (!h3_conn_) return;

    std::string status_str = std::to_string(resp.status_code);
    std::vector<nghttp3_nv> nvs;
    nvs.reserve(resp.headers.size() + 2);
    std::vector<std::string> storage;
    storage.reserve((resp.headers.size() + 2) * 2);

    auto add_header = [&](std::string_view name, std::string_view value) {
        storage.emplace_back(name);
        storage.emplace_back(value);
        size_t idx = storage.size();
        nghttp3_nv nv;
        nv.name = reinterpret_cast<uint8_t*>(storage[idx - 2].data());
        nv.namelen = storage[idx - 2].size();
        nv.value = reinterpret_cast<uint8_t*>(storage[idx - 1].data());
        nv.valuelen = storage[idx - 1].size();
        nv.flags = NGHTTP3_NV_FLAG_NONE;
        nvs.push_back(nv);
    };

    add_header(":status", status_str);
    bool has_content_length = false;
    bool body_allowed = resp.status_code >= 200 && resp.status_code != 204 &&
                        resp.status_code != 304;
    auto request = streams_.find(stream_id);
    if (request != streams_.end() && request->second.request.method == HttpMethod::HEAD) {
        body_allowed = false;
    }
    std::string response_body = body_allowed ? resp.body : std::string{};
    auto is_hop_by_hop = [](std::string_view name) {
        return name == "connection" || name == "keep-alive" ||
               name == "proxy-connection" || name == "transfer-encoding" ||
               name == "upgrade";
    };
    for (const auto& [key, value] : resp.headers) {
        std::string lower_name = key;
        std::transform(lower_name.begin(), lower_name.end(), lower_name.begin(),
                       [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
        if (lower_name.empty() || lower_name.front() == ':' || is_hop_by_hop(lower_name) ||
            (lower_name == "te" && value != "trailers"))
            continue;
        if (lower_name == "content-length") has_content_length = true;
        add_header(lower_name, value);
    }
    if (!has_content_length) {
        add_header("content-length", std::to_string(response_body.size()));
    }

    nghttp3_data_reader dr{};
    ResponseBody* body_context = nullptr;
    if (!response_body.empty()) {
        auto body = std::make_unique<ResponseBody>();
        body->data = std::move(response_body);
        body_context = body.get();
        response_bodies_[stream_id] = std::move(body);
        dr.read_data = [](nghttp3_conn*, int64_t, nghttp3_vec* vec,
                          size_t veccnt, uint32_t* pflags,
                          void*, void* stream_user_data) -> nghttp3_ssize {
            auto* ctx = static_cast<ResponseBody*>(stream_user_data);
            if (!ctx) return NGHTTP3_ERR_CALLBACK_FAILURE;
            if (ctx->offset >= ctx->data.size()) {
                *pflags = NGHTTP3_DATA_FLAG_EOF;
                return 0;
            }
            if (veccnt == 0) return 0;
            vec[0].base = reinterpret_cast<uint8_t*>(ctx->data.data() + ctx->offset);
            vec[0].len = ctx->data.size() - ctx->offset;
            ctx->offset = ctx->data.size();
            *pflags = NGHTTP3_DATA_FLAG_EOF;
            return 1;
        };
    }

    int rv = nghttp3_conn_submit_response(h3_conn_, stream_id, nvs.data(), nvs.size(),
                                           body_context ? &dr : nullptr);
    if (rv != 0) {
        response_bodies_.erase(stream_id);
        LOG_ERROR("HTTP/3: failed to submit response: " + std::string(nghttp3_strerror(rv)));
        return;
    }
    if (body_context && nghttp3_conn_set_stream_user_data(h3_conn_, stream_id, body_context) != 0) {
        response_bodies_.erase(stream_id);
        nghttp3_conn_shutdown_stream_read(h3_conn_, stream_id);
        nghttp3_conn_shutdown_stream_write(h3_conn_, stream_id);
        LOG_ERROR("HTTP/3: failed to attach response body to stream");
    }
}

} // namespace js
