#include "plugins/wasm_plugin.hpp"
#include "plugins/wasm_interpreter.hpp"
#include "core/logger.hpp"

#include <filesystem>
#include <algorithm>
#include <mutex>
#include <shared_mutex>
#include <system_error>
#include <thread>

namespace js {
namespace {

// RFC 9110 token.
bool valid_header_name(const std::string& name) {
    constexpr std::string_view extra = "!#$%&'*+-.^_`|~";
    return !name.empty() && std::all_of(name.begin(), name.end(), [&](unsigned char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
               (c >= 'A' && c <= 'Z') || extra.find(static_cast<char>(c)) != extra.npos;
    });
}

// CR, LF and NUL would let a plugin start a new header or a new message.
bool valid_header_value(const std::string& value) {
    return value.find_first_of(std::string_view("\r\n\0", 3)) == std::string::npos;
}

// Header names are case-insensitive: replace every spelling, so that a value
// sent by the client cannot survive next to the one set by the plugin.
template <typename Headers>
void replace_header(Headers& headers, const std::string& name, const std::string& value) {
    std::erase_if(headers, [&](const auto& entry) {
        return std::equal(entry.first.begin(), entry.first.end(), name.begin(), name.end(),
                          [](unsigned char a, unsigned char b) {
                              return std::tolower(a) == std::tolower(b);
                          });
    });
    headers[name] = value;
}

} // namespace

// === PluginManager ===

PluginManager::PluginManager() : config_{} {}
PluginManager::PluginManager(Config config) : config_(std::move(config)) {}

PluginManager::~PluginManager() = default;

bool PluginManager::load_plugins() {
    if (!config_.enabled) {
        LOG_INFO("WASM plugins: disabled");
        return true;
    }

    // Fail closed: a plugin may be what enforces authentication, so the server
    // must not run without one that the operator expects.
    std::error_code error;
    std::filesystem::directory_iterator entries(config_.plugin_dir, error);
    if (error) {
        LOG_ERROR("Cannot read WASM plugin directory " + config_.plugin_dir + ": " +
                  error.message());
        return false;
    }

    std::vector<std::string> paths;
    for (const std::filesystem::directory_iterator end; entries != end;
         entries.increment(error)) {
        if (entries->path().extension() == ".wasm") paths.push_back(entries->path().string());
    }
    if (error) {
        LOG_ERROR("Cannot list WASM plugin directory: " + error.message());
        return false;
    }
    // Hooks run in load order; make it independent of the file system.
    std::sort(paths.begin(), paths.end());

    size_t loaded = 0;
    for (const auto& path : paths) {
        if (load_plugin(path)) ++loaded;
    }

    LOG_INFO("WASM plugins: loaded " + std::to_string(loaded) + " plugins from " +
             config_.plugin_dir);
    return loaded == paths.size();
}

bool PluginManager::load_plugin(const std::string& path) {
    LOG_INFO("Loading WASM plugin: " + path);

    size_t count = config_.instances_per_plugin;
    if (count == 0) {
        count = std::clamp<size_t>(std::thread::hardware_concurrency(), 1, 8);
    }

    LoadedPlugin plugin;
    plugin.path = path;
    for (size_t i = 0; i < count; ++i) {
        auto instance = std::make_unique<Instance>();
        instance->runtime = std::make_unique<WasmInterpreter>(
            config_.max_memory_per_plugin, config_.execution_timeout);
        if (!instance->runtime->load_module(path)) {
            LOG_ERROR("Failed to load WASM module: " + path);
            return false;
        }
        plugin.instances.push_back(std::move(instance));
    }

    plugin.info = plugin.instances.front()->runtime->get_info();
    plugin.info.name = std::filesystem::path(path).stem().string();

    LOG_INFO("WASM plugin loaded: " + plugin.info.name +
             " v" + plugin.info.version);

    {
        std::unique_lock lock(plugins_mutex_);
        plugins_.push_back(std::move(plugin));
    }
    return true;
}

bool PluginManager::unload_plugin(const std::string& name) {
    {
        std::unique_lock lock(plugins_mutex_);
        auto it = std::remove_if(plugins_.begin(), plugins_.end(),
            [&name](const LoadedPlugin& p) { return p.info.name == name; });

        if (it == plugins_.end()) return false;

        plugins_.erase(it, plugins_.end());
    }
    LOG_INFO("WASM plugin unloaded: " + name);
    return true;
}

PluginResult PluginManager::execute_hook(PluginHook hook, HttpRequest& req, HttpResponse& resp,
                                           const std::string& client_ip) {
    PluginResult result;

    // Shared lock: hooks of different connections run concurrently, but the
    // vector must not be reallocated by a loader while it is iterated.
    std::shared_lock plugins_lock(plugins_mutex_);
    for (auto& plugin : plugins_) {
        // Check if this plugin is registered for the hook
        bool registered = false;
        for (auto h : plugin.info.hooks) {
            if (h == hook) { registered = true; break; }
        }
        if (!registered) continue;

        // Set up host functions for this request
        PluginHostFunctions funcs;
        funcs.get_request_method = [&]() { return req.method_str; };
        funcs.get_request_uri = [&]() { return req.uri; };
        funcs.get_request_header = [&](const std::string& name) {
            return std::string(req.get_header(name));
        };
        funcs.get_request_body = [&]() { return req.body; };
        funcs.get_client_ip = [&]() { return client_ip; };

        funcs.set_request_header = [&](const std::string& name, const std::string& value) {
            if (!valid_header_name(name) || !valid_header_value(value)) {
                LOG_WARN("[plugin:" + plugin.info.name + "] set_request_header rejected: invalid header");
                return;
            }
            replace_header(req.headers, name, value);
            result.modified_request = true;
        };
        funcs.set_response_status = [&](int code) {
            if (code < 200 || code > 599) {
                LOG_WARN("[plugin:" + plugin.info.name + "] set_response_status rejected");
                return;
            }
            resp.status_code = code;
            resp.status_text = code == 200 ? "OK" : code == 401 ? "Unauthorized"
                : code == 403 ? "Forbidden" : code == 404 ? "Not Found"
                : code == 429 ? "Too Many Requests" : "Plugin Response";
            result.modified_response = true;
        };
        funcs.set_response_header = [&](const std::string& name, const std::string& value) {
            if (!valid_header_name(name) || !valid_header_value(value)) {
                LOG_WARN("[plugin:" + plugin.info.name + "] set_response_header rejected: invalid header");
                return;
            }
            replace_header(resp.headers, name, value);
            result.modified_response = true;
        };
        funcs.set_response_body = [&](const std::string& body) {
            resp.body = body;
            result.modified_response = true;
        };

        funcs.log_info = [&](const std::string& msg) {
            LOG_INFO("[plugin:" + plugin.info.name + "] " + msg);
        };
        funcs.log_error = [&](const std::string& msg) {
            LOG_ERROR("[plugin:" + plugin.info.name + "] " + msg);
        };

        funcs.kv_get = [this](const std::string& key) -> std::optional<std::string> {
            std::lock_guard lock(kv_mutex_);
            auto it = kv_store_.find(key);
            if (it != kv_store_.end()) return it->second;
            return std::nullopt;
        };
        funcs.kv_set = [this, &plugin](const std::string& key, const std::string& value) {
            std::lock_guard lock(kv_mutex_);
            // The store is shared across requests and plugins, so a plugin
            // must not be able to grow it without bound.
            auto it = kv_store_.find(key);
            const size_t previous = it == kv_store_.end()
                ? 0 : it->first.size() + it->second.size();
            const size_t added = key.size() + value.size();
            if (key.size() > KV_MAX_KEY_BYTES || value.size() > KV_MAX_VALUE_BYTES ||
                (it == kv_store_.end() && kv_store_.size() >= KV_MAX_ENTRIES) ||
                kv_store_bytes_ - previous + added > KV_MAX_TOTAL_BYTES) {
                LOG_WARN("[plugin:" + plugin.info.name + "] kv_set rejected: quota exceeded");
                return;
            }
            kv_store_bytes_ = kv_store_bytes_ - previous + added;
            kv_store_[key] = value;
        };

        // Take a free instance; if all are busy, wait for one.
        const size_t count = plugin.instances.size();
        const size_t first = std::hash<std::thread::id>{}(std::this_thread::get_id()) % count;
        Instance* instance = plugin.instances[first].get();
        std::unique_lock<std::mutex> runtime_lock(instance->mutex, std::try_to_lock);
        for (size_t i = 1; i < count && !runtime_lock.owns_lock(); ++i) {
            instance = plugin.instances[(first + i) % count].get();
            runtime_lock = std::unique_lock<std::mutex>(instance->mutex, std::try_to_lock);
        }
        if (!runtime_lock.owns_lock()) {
            instance = plugin.instances[first].get();
            runtime_lock = std::unique_lock<std::mutex>(instance->mutex);
        }
        // Nothing left over from another client's request may be visible.
        instance->runtime->reset_instance();
        instance->runtime->set_host_functions(funcs);

        // Call the appropriate hook function
        std::string hook_name;
        switch (hook) {
            case PluginHook::ON_REQUEST:  hook_name = "on_request"; break;
            case PluginHook::ON_RESPONSE: hook_name = "on_response"; break;
            case PluginHook::ON_ROUTE:    hook_name = "on_route"; break;
            case PluginHook::ON_AUTH:     hook_name = "on_auth"; break;
            case PluginHook::ON_LOG:      hook_name = "on_log"; break;
        }

        auto ret = instance->runtime->call_function(hook_name);
        if (!ret) {
            result.continue_processing = false;
            result.error = instance->runtime->last_error();
            LOG_ERROR("[plugin:" + plugin.info.name + "] " +
                      (result.error.empty() ? "hook execution failed" : result.error));
            break;
        }
        if (*ret != 0) {
            // Plugin returned non-zero = stop processing
            result.continue_processing = false;
            break;
        }
    }

    return result;
}

PluginResult PluginManager::execute_request_hooks(HttpRequest& req, HttpResponse& resp,
                                                  const std::string& client_ip) {
    PluginResult total;
    for (PluginHook hook : {PluginHook::ON_REQUEST, PluginHook::ON_AUTH,
                            PluginHook::ON_ROUTE}) {
        PluginResult step = execute_hook(hook, req, resp, client_ip);
        total.modified_request |= step.modified_request;
        total.modified_response |= step.modified_response;
        if (step.continue_processing) continue;
        total.continue_processing = false;
        total.error = std::move(step.error);
        if (hook == PluginHook::ON_AUTH && total.error.empty() && resp.status_code < 300) {
            resp.status_code = 403;
            resp.status_text = "Forbidden";
        }
        break;
    }
    return total;
}

std::vector<PluginInfo> PluginManager::list_plugins() const {
    std::shared_lock lock(plugins_mutex_);
    std::vector<PluginInfo> result;
    result.reserve(plugins_.size());
    for (const auto& p : plugins_) {
        result.push_back(p.info);
    }
    return result;
}

size_t PluginManager::plugin_count() const {
    std::shared_lock lock(plugins_mutex_);
    return plugins_.size();
}

bool PluginManager::has_plugins_for(PluginHook hook) const {
    std::shared_lock lock(plugins_mutex_);
    for (const auto& plugin : plugins_) {
        for (auto h : plugin.info.hooks) {
            if (h == hook) return true;
        }
    }
    return false;
}

} // namespace js
