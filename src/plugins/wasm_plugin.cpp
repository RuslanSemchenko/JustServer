#include "plugins/wasm_plugin.hpp"
#include "plugins/wasm_interpreter.hpp"
#include "core/logger.hpp"

#include <filesystem>
#include <algorithm>
#include <mutex>
#include <shared_mutex>

namespace js {

// === PluginManager ===

PluginManager::PluginManager() : config_{} {}
PluginManager::PluginManager(Config config) : config_(std::move(config)) {}

PluginManager::~PluginManager() = default;

bool PluginManager::load_plugins() {
    if (!config_.enabled) {
        LOG_INFO("WASM plugins: disabled");
        return true;
    }

    if (!std::filesystem::exists(config_.plugin_dir)) {
        LOG_WARN("WASM plugin directory does not exist: " + config_.plugin_dir);
        return true;
    }

    int loaded = 0;
    for (const auto& entry : std::filesystem::directory_iterator(config_.plugin_dir)) {
        if (entry.path().extension() == ".wasm") {
            if (load_plugin(entry.path().string())) {
                ++loaded;
            }
        }
    }

    LOG_INFO("WASM plugins: loaded " + std::to_string(loaded) + " plugins from " + config_.plugin_dir);
    return true;
}

bool PluginManager::load_plugin(const std::string& path) {
    LOG_INFO("Loading WASM plugin: " + path);

    auto runtime = std::make_unique<WasmInterpreter>(
        config_.max_memory_per_plugin, config_.execution_timeout);
    if (!runtime->load_module(path)) {
        LOG_ERROR("Failed to load WASM module: " + path);
        return false;
    }

    auto info = runtime->get_info();
    info.name = std::filesystem::path(path).stem().string();

    LoadedPlugin plugin;
    plugin.info = std::move(info);
    plugin.runtime = std::move(runtime);
    plugin.path = path;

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
            req.headers[name] = value;
            result.modified_request = true;
        };
        funcs.set_response_status = [&](int code) {
            resp.status_code = code;
            result.modified_response = true;
        };
        funcs.set_response_header = [&](const std::string& name, const std::string& value) {
            resp.headers[name] = value;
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

        std::lock_guard runtime_lock(*plugin.runtime_mutex);
        plugin.runtime->set_host_functions(funcs);

        // Call the appropriate hook function
        std::string hook_name;
        switch (hook) {
            case PluginHook::ON_REQUEST:  hook_name = "on_request"; break;
            case PluginHook::ON_RESPONSE: hook_name = "on_response"; break;
            case PluginHook::ON_ROUTE:    hook_name = "on_route"; break;
            case PluginHook::ON_AUTH:     hook_name = "on_auth"; break;
            case PluginHook::ON_LOG:      hook_name = "on_log"; break;
        }

        auto ret = plugin.runtime->call_function(hook_name);
        if (!ret) {
            result.continue_processing = false;
            result.error = plugin.runtime->last_error();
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
