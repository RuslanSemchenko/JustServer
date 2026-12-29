// Ordinary compiler output: stack buffer, mutable static, function pointers,
// memset/memcpy. on_request returns 0 only if all of them behave.
#include "common.h"
IMPORT("get_request_uri") int get_uri(char*, int);
static int calls;
static int twice(int x) { return x * 2; }
static int square(int x) { return x * x; }
static int (*volatile ops[2])(int) = {twice, square};
HOOK(on_request) {
    char buf[256];
    char copy[256];
    volatile int size = sizeof buf;
    __builtin_memset(buf, 0, size);
    int n = get_uri(buf, size - 1);
    __builtin_memcpy(copy, buf, size);
    ++calls;
    return !(n == 2 && copy[0] == '/' && copy[1] == 'x' && ops[0](21) == 42 &&
             ops[1](7) == 49 && calls >= 1);
}
