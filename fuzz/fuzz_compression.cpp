// Fuzz target for the decompression paths (gzip, brotli, zstd) with a bounded
// output size (decompression bomb protection), plus a compress/decompress
// round trip and Accept-Encoding negotiation.
// Run: ./fuzz_compression -max_len=65536

#include "http/compression.hpp"
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string_view>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0) return 0;
    // First byte selects the output limit; the rest is the compressed stream.
    const size_t limit = (static_cast<size_t>(data[0]) + 1) * 1024;
    std::string_view input(reinterpret_cast<const char*>(data + 1), size - 1);

    static constexpr js::CompressionAlgo algos[] = {
        js::CompressionAlgo::GZIP, js::CompressionAlgo::BROTLI, js::CompressionAlgo::ZSTD};

    for (auto algo : algos) {
        if (auto out = js::Compressor::decompress(input, algo, limit)) {
            if (out->size() > limit) std::abort();
        }
    }
    if (auto out = js::Compressor::gzip_decompress(input, limit); out && out->size() > limit)
        std::abort();
    if (auto out = js::Compressor::brotli_decompress(input, limit); out && out->size() > limit)
        std::abort();
    if (auto out = js::Compressor::zstd_decompress(input, limit); out && out->size() > limit)
        std::abort();

    // Round trip: whatever we compress must decompress back to the same bytes.
    if (input.size() <= 4096) {
        for (auto algo : algos) {
            auto packed = js::Compressor::compress(input, algo, 1);
            if (packed.empty()) continue;
            auto unpacked = js::Compressor::decompress(packed, algo, 8192);
            if (!unpacked || *unpacked != input) std::abort();
        }
    }

    (void)js::Compressor::negotiate(input);
    (void)js::Compressor::should_compress(input);
    return 0;
}
