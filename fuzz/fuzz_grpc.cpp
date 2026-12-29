// Fuzz target for gRPC length-prefixed message parsing (GrpcHandler)
// Run: ./fuzz_grpc -max_len=65536

#include "http/grpc_handler.hpp"
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    std::string_view body(reinterpret_cast<const char*>(data), size);

    (void)js::GrpcHandler::parse_message(body);

    // Invariant: parsed messages re-encode to exactly the input bytes.
    if (auto msgs = js::GrpcHandler::parse_messages(body, 4096)) {
        std::string again;
        for (const auto& m : *msgs) {
            if (m.data.size() > 4096) std::abort();
            again += js::GrpcHandler::encode_message(m.data, m.compressed);
        }
        if (again != body) std::abort();
    }

    // Full request path: the health service decodes the protobuf payload,
    // unknown methods and compressed messages take the error paths.
    static js::GrpcHandler handler;
    static const bool registered = [] {
        handler.register_method("/fuzz.Echo/Echo", [](std::string_view req) {
            return std::pair{js::GrpcStatus::OK, std::string(req)};
        });
        return true;
    }();
    (void)registered;

    static constexpr const char* paths[] = {
        "/grpc.health.v1.Health/Check", "/fuzz.Echo/Echo", "/fuzz.Echo/Missing"};
    static constexpr const char* encodings[] = {"identity", "gzip", "deflate", "br"};

    js::HttpRequest req;
    req.method = js::HttpMethod::POST;
    req.method_str = "POST";
    req.version = "HTTP/2";
    req.headers["content-type"] = "application/grpc";
    req.headers["te"] = "trailers";
    unsigned sel = size > 0 ? data[0] : 0;
    req.path = paths[sel % 3];
    req.uri = req.path;
    req.headers["grpc-encoding"] = encodings[(sel >> 2) % 4];
    req.headers["grpc-accept-encoding"] = "gzip";
    req.body = std::string(body.substr(size > 0 ? 1 : 0));

    auto resp = handler.handle(req);
    (void)js::GrpcHandler::response_status(resp);
    return 0;
}
