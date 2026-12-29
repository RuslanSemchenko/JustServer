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

    // Open `rel_path` (relative, no leading '/') strictly beneath the
    // directory `root_fd` with openat2(RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS).
    // Returns the fd or -1 with errno set (EXDEV/ELOOP: escape attempt).
    static int open_beneath(int root_fd, std::string_view rel_path, int flags);

    // Check that a canonical request path (see Router::normalize_path) is a
    // plain absolute path without dot segments, NUL or backslash. No decoding.
    static bool is_safe_uri_path(std::string_view uri_path);

    // Resolve the FastCGI SCRIPT_FILENAME for a canonical request path below
    // `root`: dot segments are rejected (400), the script must open as a
    // regular file strictly beneath root (otherwise 404). `path` is only set
    // when `ok` is true.
    struct ScriptResolution {
        bool ok = false;
        int status = 404;
        std::string path;
    };
    static ScriptResolution resolve_script(const std::filesystem::path& root,
                                           std::string_view uri_path);

private:
    // A file opened beneath the document root; everything (type check, size,
    // content, sendfile) is done on `fd`, never again by name.
    struct OpenedFile {
        int fd = -1;
        size_t size = 0;
        std::string rel_path;   // Path of the logical (uncompressed) file
        std::string encoding;   // "br" / "gzip" when a precompressed variant is used
    };

    // Returns the opened file or an HTTP status (403/404/500) on failure.
    // `accept_encoding` is only consulted when precompressed_static is on.
    std::optional<OpenedFile> open_file(std::string_view uri_path, const FileRequestContext& ctx,
                                        std::string_view accept_encoding, int& status) const;

    // Document root / index file actually in effect for one request.
    const std::filesystem::path& effective_root(const FileRequestContext& ctx) const;
    const std::string& effective_index(const FileRequestContext& ctx) const;

    // Get MIME type for a file extension
    std::string_view mime_type(std::string_view extension) const;

    // Read the whole content of an already opened file
    static std::optional<std::string> read_fd(int fd, size_t size);

    std::filesystem::path doc_root_;
    std::string index_file_;
    bool precompressed_static_ = false;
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
