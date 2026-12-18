#pragma once

#include "http/http_parser.hpp"
#include "core/config.hpp"
#include <filesystem>
#include <string>
#include <string_view>
#include <unordered_map>
#include <optional>

namespace js {

// Per-request overrides produced by the router. Empty fields fall back to the
// process-wide document root and index file, so a request routed without any
// virtual host behaves exactly as before.
struct FileRequestContext {
    std::filesystem::path document_root;
    std::string index_file;
    std::string path_override;  // Non-empty: serve this URI path instead of req.path
};

class FileHandler {
public:
    explicit FileHandler(const Config& config);

    // Resolve and serve a file, returns response
    HttpResponse serve(const HttpRequest& req) const;

    // Same, but honouring the document root / index file / path of the virtual
    // host and location that matched.
    HttpResponse serve(const HttpRequest& req, const FileRequestContext& ctx) const;

    // Read one specific URI path (custom error pages). Returns nullopt when
    // the file does not exist or escapes the document root.
    std::optional<HttpResponse> serve_uri_path(std::string_view uri_path,
                                               const FileRequestContext& ctx) const;

private:
    // Safely resolve a request path to a filesystem path below `root`
    // Returns std::nullopt if path traversal is detected
    std::optional<std::filesystem::path> resolve_path(std::string_view uri_path,
                                                      const std::filesystem::path& root) const;

    // Canonicalize an already constructed filesystem path (e.g. directory +
    // index file) and verify it stays inside `root`.
    // Returns std::nullopt if it escapes the root (symlinked index file)
    std::optional<std::filesystem::path> resolve_within_root(const std::filesystem::path& path,
                                                             const std::filesystem::path& root) const;

    // Document root / index file actually in effect for one request.
    const std::filesystem::path& effective_root(const FileRequestContext& ctx) const;
    const std::string& effective_index(const FileRequestContext& ctx) const;

    // Get MIME type for a file extension
    std::string_view mime_type(std::string_view extension) const;

    // Read file content
    std::optional<std::string> read_file(const std::filesystem::path& path) const;

    std::filesystem::path doc_root_;
    std::string index_file_;
    std::unordered_map<std::string, std::string> mime_types_;

public:
    // Sendfile support: resolve path and return fd + size for zero-copy transfer
    struct SendfileInfo {
        int fd = -1;
        size_t file_size = 0;
        std::string mime;
        std::string headers; // Pre-built HTTP headers
    };

    // Resolve file for sendfile(2) zero-copy. Returns nullopt if not suitable.
    std::optional<SendfileInfo> resolve_for_sendfile(const HttpRequest& req) const;
    std::optional<SendfileInfo> resolve_for_sendfile(const HttpRequest& req,
                                                     const FileRequestContext& ctx) const;
};

} // namespace js
