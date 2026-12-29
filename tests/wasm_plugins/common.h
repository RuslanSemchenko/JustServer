#define IMPORT(n) __attribute__((import_module("env"), import_name(n)))
#define HOOK(n) __attribute__((export_name(#n))) int n(void)
