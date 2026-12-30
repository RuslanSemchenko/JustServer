#include "http/file_handler.hpp"
#include "core/logger.hpp"
#include <system_error>
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <linux/openat2.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace js {

FileHandler::FileHandler(const Config& config)
    : doc_root_(config.document_root)
    , index_file_(config.index_file)
    , precompressed_static_(config.precompressed_static) {

    // Initialize MIME types
    mime_types_ = {
        {".html", "text/html; charset=utf-8"},
        {".htm",  "text/html; charset=utf-8"},
        {".css",  "text/css; charset=utf-8"},
        {".js",   "application/javascript; charset=utf-8"},
        {".mjs",  "application/javascript; charset=utf-8"},
        {".json", "application/json; charset=utf-8"},
        {".xml",  "application/xml; charset=utf-8"},
        {".txt",  "text/plain; charset=utf-8"},
        {".csv",  "text/csv; charset=utf-8"},
        {".svg",  "image/svg+xml"},
        {".png",  "image/png"},
        {".jpg",  "image/jpeg"},
        {".jpeg", "image/jpeg"},
        {".gif",  "image/gif"},
        {".ico",  "image/x-icon"},
        {".webp", "image/webp"},
        {".avif", "image/avif"},
        {".woff", "font/woff"},
        {".woff2","font/woff2"},
        {".ttf",  "font/ttf"},
        {".otf",  "font/otf"},
        {".eot",  "application/vnd.ms-fontobject"},
        {".pdf",  "application/pdf"},
        {".zip",  "application/zip"},
        {".gz",   "application/gzip"},
        {".mp4",  "video/mp4"},
        {".webm", "video/webm"},
        {".mp3",  "audio/mpeg"},
        {".ogg",  "audio/ogg"},
        {".wasm", "application/wasm"},
    };
}

const std::filesystem::path& FileHandler::effective_root(const FileRequestContext& ctx) const {
    return ctx.document_root.empty() ? doc_root_ : ctx.document_root;
}

const std::string& FileHandler::effective_index(const FileRequestContext& ctx) const {
    return ctx.index_file.empty() ? index_file_ : ctx.index_file;
}

namespace {

// Closes the descriptor on scope exit unless released.
struct ScopedFd {
    int fd = -1;
    explicit ScopedFd(int f = -1) : fd(f) {}
    ~ScopedFd() { if (fd >= 0) close(fd); }
    ScopedFd(const ScopedFd&) = delete;
    ScopedFd& operator=(const ScopedFd&) = delete;
    void reset(int f) { if (fd >= 0) close(fd); fd = f; }
    int release() { int f = fd; fd = -1; return f; }
};

// Is `coding` acceptable according to an Accept-Encoding value (q=0 excluded)?
bool accepts_encoding(std::string_view header, std::string_view coding) {
    while (!header.empty()) {
        auto comma = header.find(',');
        std::string_view item = header.substr(0, comma);
        header = (comma == std::string_view::npos) ? std::string_view{} : header.substr(comma + 1);

        std::string_view params;
        auto semi = item.find(';');
        if (semi != std::string_view::npos) {
            params = item.substr(semi + 1);
            item = item.substr(0, semi);
        }
        auto trim = [](std::string_view v) {
            while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.remove_prefix(1);
            while (!v.empty() && (v.back() == ' ' || v.back() == '\t')) v.remove_suffix(1);
            return v;
        };
        item = trim(item);
        if (item.size() != coding.size()) continue;
        bool same = true;
        for (size_t i = 0; i < item.size(); ++i) {
            if (std::tolower(static_cast<unsigned char>(item[i])) != coding[i]) { same = false; break; }
        }
        if (!same) continue;

        // "q=0", "q=0.0", "q=0.000" disable the coding
        params = trim(params);
        if (params.size() >= 2 && (params[0] == 'q' || params[0] == 'Q') && params[1] == '=') {
            auto q = trim(params.substr(2));
            if (!q.empty() && q.find_first_not_of("0.") == std::string_view::npos) return false;
        }
        return true;
    }
    return false;
}

} // namespace

int FileHandler::open_beneath(int root_fd, std::string_view rel_path, int flags) {
    if (rel_path.empty() || rel_path.front() == '/' ||
        rel_path.contains('\0')) {
        errno = EINVAL;
        return -1;
    }
    const std::string path(rel_path);
    struct open_how how{};
    how.flags = static_cast<uint64_t>(flags) | O_CLOEXEC;
    how.resolve = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS;
    // No glibc wrapper is required; without kernel support this fails closed.
    long rc = syscall(SYS_openat2, root_fd, path.c_str(), &how, sizeof(how));
    if (rc < 0) return -1;
    return static_cast<int>(rc);
}

bool FileHandler::is_safe_uri_path(std::string_view uri_path) {
    if (uri_path.empty() || uri_path.front() != '/') return false;
    for (const char c : uri_path) {
        const auto u = static_cast<unsigned char>(c);
        if (u < 0x20 || u == 0x7f || c == '\\') return false;
    }
    size_t start = 1;
    while (start <= uri_path.size()) {
        auto end = uri_path.find('/', start);
        if (end == std::string_view::npos) end = uri_path.size();
        const auto segment = uri_path.substr(start, end - start);
        if (segment == "." || segment == "..") return false;
        start = end + 1;
    }
    return true;
}

FileHandler::ScriptResolution FileHandler::resolve_script(const std::filesystem::path& root,
                                                         std::string_view uri_path) {
    ScriptResolution result;
    if (!is_safe_uri_path(uri_path) || uri_path.size() < 2) {
        result.status = 400;
        return result;
    }

    ScopedFd root_fd(open(root.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
    if (root_fd.fd < 0) return result;

    const std::string_view rel = uri_path.substr(1);
    ScopedFd fd(open_beneath(root_fd.fd, rel, O_PATH));
    if (fd.fd < 0) {
        if (errno == EXDEV || errno == ELOOP) {
            LOG_WARN("FastCGI script escaping document root blocked: " + std::string(uri_path));
        }
        return result;
    }
    struct stat st{};
    if (fstat(fd.fd, &st) < 0 || !S_ISREG(st.st_mode)) return result;

    result.ok = true;
    result.status = 200;
    result.path = (root / std::filesystem::path(std::string(rel))).string();
    return result;
}

std::optional<FileHandler::OpenedFile> FileHandler::open_file(
    std::string_view uri_path, const FileRequestContext& ctx,
    std::string_view accept_encoding, int& status) const {
    status = 404;
    if (!is_safe_uri_path(uri_path)) {
        status = 403;
        return std::nullopt;
    }

    const auto& root = effective_root(ctx);
    ScopedFd root_fd(open(root.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
    if (root_fd.fd < 0) {
        LOG_ERROR("Cannot open document root " + root.string() + ": " + std::system_category().message(errno));
        status = 500;
        return std::nullopt;
    }

    // O_NONBLOCK keeps a FIFO planted in the tree from blocking the open;
    // it has no effect on regular files.
    constexpr int kOpenFlags = O_RDONLY | O_NOCTTY | O_NONBLOCK;

    auto fail_open = [&](std::string_view what) {
        if (errno == EXDEV || errno == ELOOP) {
            LOG_WARN("Path escaping document root blocked: " + std::string(what));
            status = 403;
        } else if (errno == ENOSYS) {
            LOG_ERROR("openat2(2) unavailable: refusing to serve files");
            status = 500;
        } else {
            status = 404;
        }
    };

    std::string rel(uri_path.substr(1));
    if (rel.empty()) rel = ".";

    ScopedFd fd(open_beneath(root_fd.fd, rel, kOpenFlags));
    if (fd.fd < 0) {
        fail_open(uri_path);
        return std::nullopt;
    }

    struct stat st{};
    if (fstat(fd.fd, &st) < 0) {
        status = 500;
        return std::nullopt;
    }

    if (S_ISDIR(st.st_mode)) {
        const auto& index = effective_index(ctx);
        if (index.empty() || !is_safe_uri_path("/" + index)) {
            status = 403;
            return std::nullopt;
        }
        if (rel == ".") {
            rel = index;
        } else {
            if (rel.back() != '/') rel.push_back('/');
            rel += index;
        }
        fd.reset(open_beneath(root_fd.fd, rel, kOpenFlags));
        if (fd.fd < 0) {
            fail_open(uri_path);
            return std::nullopt;
        }
        if (fstat(fd.fd, &st) < 0) {
            status = 500;
            return std::nullopt;
        }
    }

    if (!S_ISREG(st.st_mode)) {
        status = 404;
        return std::nullopt;
    }

    OpenedFile result;
    result.rel_path = rel;
    result.size = static_cast<size_t>(st.st_size);

    if (precompressed_static_ && !accept_encoding.empty()) {
        static constexpr std::pair<std::string_view, std::string_view> kVariants[] = {
            {"br", ".br"}, {"gzip", ".gz"},};
        for (const auto& [coding, suffix] : kVariants) {
            if (!accepts_encoding(accept_encoding, coding)) continue;
            ScopedFd variant(open_beneath(root_fd.fd, rel + std::string(suffix), kOpenFlags));
            if (variant.fd < 0) continue;
            struct stat vst{};
            if (fstat(variant.fd, &vst) < 0 || !S_ISREG(vst.st_mode)) continue;
            fd.reset(variant.release());
            result.size = static_cast<size_t>(vst.st_size);
            result.encoding = std::string(coding);
            break;
        }
    }

    // Back to blocking mode for read()/sendfile() on the same descriptor.
    int fl = fcntl(fd.fd, F_GETFL);
    if (fl < 0 || fcntl(fd.fd, F_SETFL, fl & ~O_NONBLOCK) < 0) {
        status = 500;
        return std::nullopt;
    }

    result.fd = fd.release();
    return result;
}

std::optional<std::string> FileHandler::read_fd(int fd, size_t size) {
    std::string content;
    content.resize(size);
    size_t done = 0;
    while (done < size) {
        auto n = pread(fd, content.data() + done, size - done, static_cast<off_t>(done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return std::nullopt;
        }
        if (n == 0) break;  // File shrank: serve what is there
        done += static_cast<size_t>(n);
    }
    content.resize(done);
    return content;
}

HttpResponse FileHandler::serve(const HttpRequest& req) const {
    return serve(req, FileRequestContext{});
}

std::optional<HttpResponse> FileHandler::serve_uri_path(std::string_view uri_path,
                                                        const FileRequestContext& ctx) const {
    int status = 0;
    auto opened = open_file(uri_path, ctx, {}, status);
    if (!opened) return std::nullopt;
    ScopedFd guard(opened->fd);

    auto content = read_fd(opened->fd, opened->size);
    if (!content) return std::nullopt;

    const std::filesystem::path logical(opened->rel_path);
    HttpResponse resp;
    resp.headers["Content-Type"] = std::string(mime_type(logical.extension().string()));
    resp.headers["Content-Length"] = std::to_string(content->size());
    resp.headers["X-Content-Type-Options"] = "nosniff";
    resp.headers["Cache-Control"] = "no-store";
    resp.headers["Connection"] = "close";
    resp.body = std::move(*content);
    return resp;
}

HttpResponse FileHandler::serve(const HttpRequest& req, const FileRequestContext& ctx) const {
    // Only GET and HEAD
    if (req.method != HttpMethod::GET && req.method != HttpMethod::HEAD) {
        return HttpResponse::make_error(405, "Method not allowed for static files");
    }

    const std::string_view uri_path = ctx.path_override.empty() ? std::string_view(req.path)
                                                                : std::string_view(ctx.path_override);

    int status = 0;
    auto opened = open_file(uri_path, ctx, req.get_header("Accept-Encoding"), status);
    if (!opened) {
        if (status == 403) return HttpResponse::make_error(403, "Access denied");
        if (status == 500) return HttpResponse::make_error(500, "Failed to open file");
        return HttpResponse::make_error(404, "File not found");
    }
    ScopedFd guard(opened->fd);

    std::string content;
    if (req.method != HttpMethod::HEAD) {
        auto data = read_fd(opened->fd, opened->size);
        if (!data) return HttpResponse::make_error(500, "Failed to read file");
        content = std::move(*data);
    }

    HttpResponse resp;
    resp.status_code = 200;
    resp.status_text = "OK";

    const std::filesystem::path logical(opened->rel_path);
    resp.headers["Content-Type"] = std::string(mime_type(logical.extension().string()));
    resp.headers["Content-Length"] =
        std::to_string(req.method == HttpMethod::HEAD ? opened->size : content.size());
    resp.headers["X-Content-Type-Options"] = "nosniff";
    resp.headers["X-Frame-Options"] = "SAMEORIGIN";
    resp.headers["Cache-Control"] = "public, max-age=3600";
    resp.headers["Connection"] = "close";
    if (precompressed_static_) resp.headers["Vary"] = "Accept-Encoding";
    if (!opened->encoding.empty()) resp.headers["Content-Encoding"] = opened->encoding;

    resp.body = std::move(content);
    return resp;
}

std::string_view FileHandler::mime_type(std::string_view extension) const {
    std::string ext_lower(extension);
    std::transform(ext_lower.begin(), ext_lower.end(), ext_lower.begin(),
                   [](unsigned char c) { return std::tolower(c); });

    auto it = mime_types_.find(ext_lower);
    if (it != mime_types_.end()) {
        return it->second;
    }
    return "application/octet-stream";
}

std::optional<FileHandler::SendfileInfo> FileHandler::resolve_for_sendfile(const HttpRequest& req) const {
    return resolve_for_sendfile(req, FileRequestContext{});
}

std::optional<FileHandler::SendfileInfo> FileHandler::resolve_for_sendfile(
    const HttpRequest& req, const FileRequestContext& ctx) const {
    if (req.method != HttpMethod::GET) return std::nullopt;

    const std::string_view uri_path = ctx.path_override.empty() ? std::string_view(req.path)
                                                                : std::string_view(ctx.path_override);

    int status = 0;
    auto opened = open_file(uri_path, ctx, req.get_header("Accept-Encoding"), status);
    if (!opened) return std::nullopt;

    const std::filesystem::path logical(opened->rel_path);
    auto mt = std::string(mime_type(logical.extension().string()));

    // Build HTTP response headers
    std::string headers;
    headers += "HTTP/1.1 200 OK\r\n";
    headers += "Content-Type: ";
    headers += mt;
    headers += "\r\n";
    headers += "Content-Length: ";
    headers += std::to_string(opened->size);
    headers += "\r\n";
    if (!opened->encoding.empty()) {
        headers += "Content-Encoding: " + opened->encoding + "\r\n";
    }
    if (precompressed_static_) headers += "Vary: Accept-Encoding\r\n";
    headers += "Cache-Control: public, max-age=3600\r\n";
    headers += "X-Sendfile: true\r\n";
    headers += "Connection: close\r\n";
    // NOTE: Security headers (CSP, HSTS, X-Frame-Options, etc.) are injected
    // by Worker::try_sendfile() before sending, so they respect the config.
    // Do NOT terminate with \r\n here -- the caller appends headers then terminates.

    // The caller sends exactly opened->size bytes from this same descriptor.
    return SendfileInfo{opened->fd, opened->size, std::move(mt), std::move(headers)};
}

} // namespace js
