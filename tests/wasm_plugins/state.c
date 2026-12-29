// Returns non-zero if anything survived from an earlier call.
#include "common.h"
static volatile int calls;
HOOK(on_request) { return ++calls != 1; }
