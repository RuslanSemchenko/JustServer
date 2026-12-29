// Every hook leaves a trace; on_auth denies "/private".
#include "common.h"
IMPORT("get_request_uri") int get_uri(char*, int);
IMPORT("set_request_header") void set_header(const char*, int, const char*, int);
IMPORT("set_response_header") void set_response(const char*, int, const char*, int);
IMPORT("kv_set") void kv_set(const char*, int, const char*, int);
IMPORT("log_info") void log_info(const char*, int);
HOOK(on_request) {
    set_header("X-User", 6, "plugin", 6);
    set_response("X-Bad", 5, "1\r\nSet-Cookie: a=b", 18);
    set_response("Bad Name", 8, "x", 1);
    return 0;
}
HOOK(on_auth) {
    char buf[64];
    int n = get_uri(buf, sizeof buf);
    return n == 8 && buf[1] == 'p';
}
HOOK(on_route) { kv_set("route", 5, "1", 1); return 0; }
HOOK(on_log) { log_info("on_log ran", 10); return 0; }
