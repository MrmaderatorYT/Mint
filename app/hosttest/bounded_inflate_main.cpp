// PERF-05. Exercise the raw ZIP decoder and the wrapped DWARF and Mach-O decoder.
#include "mint/loader/bounded_inflate.h"

#include <cstdlib>
#include <iostream>
#include <random>

namespace {
using namespace mint;
using Bytes = std::vector<u8>;

void require(bool ok, const char* reason) {
    if (!ok) {
        std::cerr << "bounded inflate: " << reason << '\n';
        std::exit(1);
    }
}

ByteView view(const Bytes& bytes) { return ByteView(bytes.data(), bytes.size()); }

Bytes encode(const Bytes& plain, int bits) {
    z_stream stream{};
    require(deflateInit2(&stream, 6, Z_DEFLATED, bits, 8, Z_DEFAULT_STRATEGY) == Z_OK, "fixture encoder");
    Bytes data(deflateBound(&stream, plain.size()));
    stream.next_in = const_cast<Bytef*>(plain.data());
    stream.avail_in = static_cast<uInt>(plain.size());
    stream.next_out = data.data();
    stream.avail_out = static_cast<uInt>(data.size());
    require(deflate(&stream, Z_FINISH) == Z_STREAM_END, "fixture compression");
    data.resize(stream.total_out);
    require(deflateEnd(&stream) == Z_OK, "encoder cleanup");
    return data;
}

void boundaries(size_t length, int bits) {
    const Bytes plain(length, 0x42);
    auto input = encode(plain, bits);
    Bytes result;
    const auto decode = [&](size_t size, bool exact) {
        return boundedInflate(view(input), bits, size, exact, &result);
    };
    require(decode(length, true) == InflateResult::kSuccess && result == plain, "exact length");
    require(decode(length + 1, false) == InflateResult::kSuccess && result == plain, "upper bound");
    const Bytes sentinel{1, 2, 3};
    result = sentinel;
    require(decode(length + 1, true) == InflateResult::kInvalid, "short output");
    if (length) require(decode(length - 1, false) == InflateResult::kInvalid, "output over budget");
    input.push_back(0);
    require(decode(length, true) == InflateResult::kInvalid, "trailing bytes");
    input.resize(input.size() - 2);
    require(decode(length, true) == InflateResult::kInvalid, "truncated input");
    require(result == sentinel, "no partial output");
}

void cancel(const Bytes& input, const Bytes& plain, int bits) {
    const Bytes sentinel{9};
    Bytes result = sentinel;
    std::atomic_bool flag{false};
    unsigned probes = 0;
    try {
        // Fourth checkpoint occurs after two chunks inside the zlib loop.
        cancellation::Scope scope(flag, [&] { return ++probes == 4; });
        boundedInflate(view(input), bits, plain.size(), true, &result);
        require(false, "decoder ignored cancellation");
    } catch (const cancellation::Stopped&) {
        require(probes == 4 && result == sentinel, "cancelled stream published bytes");
    }
    require(boundedInflate(view(input), bits, plain.size(), true, &result) == InflateResult::kSuccess &&
            result == plain, "fresh decoder after cancellation");
}
}  // namespace

int main() {
    Bytes noise(327689);
    std::mt19937 sequence(5);
    for (auto& byte : noise) byte = static_cast<u8>(sequence());
    for (int bits : {-MAX_WBITS, MAX_WBITS}) {
        for (size_t length : {0, 1, 65535, 65536, 65537, 131072}) boundaries(length, bits);
        const Bytes run(1024 * 1024, 0x5a);
        cancel(encode(run, bits), run, bits);
        // A poorly compressible stream crosses both input and output boundaries.
        cancel(encode(noise, bits), noise, bits);
    }
    // Empty stored blocks consume many input chunks without producing output.
    Bytes emptyBlocks;
    for (unsigned i = 0; i < 65536; ++i) emptyBlocks.insert(emptyBlocks.end(), {0, 0, 0, 255, 255});
    emptyBlocks.insert(emptyBlocks.end(), {1, 0, 0, 255, 255});
    cancel(emptyBlocks, {}, -MAX_WBITS);
    std::cout << "zlib and raw DEFLATE boundaries, cancellation and retry passed\n";
}
