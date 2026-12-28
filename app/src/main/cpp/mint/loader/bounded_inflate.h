#pragma once

#include "mint/base/byte_view.h"
#include "mint/base/cancellation.h"

#include <algorithm>
#include <vector>
#include <zlib.h>

namespace mint {

enum class InflateResult { kSuccess, kInitFailed, kInvalid };

// Limit both the input and output of each zlib call. A stream may consume
// many empty blocks without producing a byte, or expand tiny input rapidly.
// ZIP and DWARF declare an exact size. Mach-O only gives us a budget.
inline InflateResult boundedInflate(ByteView source, int windowBits, size_t limit,
                                    bool exact, std::vector<u8>* output) {
    cancellation::checkpoint();
    z_stream stream{};
    if (inflateInit2(&stream, windowBits) != Z_OK) return InflateResult::kInitFailed;
    struct End {
        z_stream* stream;
        ~End() { inflateEnd(stream); }
    } cleanup{&stream};

    constexpr size_t chunk = 64 * 1024;
    std::vector<u8> bytes;
    if (exact) bytes.reserve(limit);
    size_t supplied = 0;
    for (;;) {
        cancellation::checkpoint();
        if (!stream.avail_in && supplied < source.size()) {
            stream.next_in = const_cast<Bytef*>(source.data() + supplied);
            stream.avail_in = static_cast<uInt>(std::min<size_t>(chunk, source.size() - supplied));
            supplied += stream.avail_in;
        }
        // A full output buffer can still leave a trailer to consume. Give
        // zlib one spare byte and reject the stream if it actually uses it.
        const size_t start = bytes.size();
        const size_t space = std::min(chunk, limit - start);
        u8 spare = 0;
        bytes.resize(start + space);
        stream.next_out = space ? bytes.data() + start : &spare;
        stream.avail_out = static_cast<uInt>(space ? space : 1);
        const int code = inflate(&stream, Z_NO_FLUSH);
        if (!space && !stream.avail_out) return InflateResult::kInvalid;
        if (space) bytes.resize(start + space - stream.avail_out);
        if (code == Z_STREAM_END) break;
        if (code != Z_OK) return InflateResult::kInvalid;
    }
    if (stream.avail_in || supplied != source.size() || (exact && bytes.size() != limit))
        return InflateResult::kInvalid;
    cancellation::checkpoint();
    output->swap(bytes);
    return InflateResult::kSuccess;
}

}  // namespace mint
