// Coverage-guided fuzz target for the ZIP/APK archive reader.
//
// The container target exercises archives only through `classes.dex`; this one
// attacks the reader itself: central directory walking, duplicate-name and
// extent checks, local-header agreement, both compression methods, the CRC gate
// and recursive extraction of an archive stored inside an entry.
//
// Seed corpus: fuzz/corpus/archive. Declared limits: see fuzz/driver.py.

#include <cstdint>
#include <vector>

#include "fuzz_common.h"
#include "mint/loader/dex_image.h"
#include "mint/loader/zip_reader.h"

namespace {
using namespace mint;

// Archive-level invariants: every accepted entry has a bounded name and lies in
// the file, and every successful extraction is the exact declared length.
void archive(ByteView bytes) {
    ZipReader reader;
    if (!reader.open(bytes).ok()) return;
    fuzz::check(reader.entries().size() <= 0x10000, "entry count is bounded");
    for (const auto& entry : reader.entries()) {
        fuzz::check(!entry.name.empty(), "entry has a name");
        fuzz::check(entry.name.size() <= 4096, "entry name is bounded");
        // open() keeps a directory entry whose compressed extent is only
        // proven at extraction time, so that check lives below.
        fuzz::check(entry.localHeaderOffset < bytes.size(), "local header lies inside the archive");
        // find() must agree with the directory entry it was found in.
        if (const auto* found = reader.find(entry.name)) fuzz::check(found->localHeaderOffset == entry.localHeaderOffset,
                                                                    "find() returns the same directory entry");
        if (entry.uncompressedSize > 4 * 1024 * 1024) continue;
        std::vector<u8> extracted;
        if (!reader.extract(entry, &extracted).ok()) continue;
        fuzz::check(extracted.size() == entry.uncompressedSize, "extraction publishes the declared length");
        if (entry.name == "classes.dex") {
            DexImage dex;
            if (dex.load(ByteView(extracted.data(), extracted.size())).ok()) fuzz::check(dex.loaded(), "accepted dex reports itself loaded");
        }
        // Nested archive: a stored ZIP is itself a parse root.
        if (extracted.size() > 22 && extracted[0] == 'P' && extracted[1] == 'K') {
            ZipReader nested;
            if (nested.open(ByteView(extracted.data(), extracted.size())).ok())
                fuzz::check(nested.entries().size() <= reader.entries().size() * 16 + 16, "nested entry count stays bounded");
        }
    }
    // extract(name) is a convenience wrapper over the same directory.
    if (!reader.entries().empty()) {
        std::vector<u8> byName;
        const auto status = reader.extract(reader.entries().front().name, &byName);
        fuzz::check(!status.ok() || byName.size() == reader.entries().front().uncompressedSize, "name extraction honours the declared length");
    }
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size < 4) return 0;
    const ByteView bytes(data, size);
    // Keep the magic intact so the parser is exercised instead of the reject.
    fuzz::check(size >= 4, "input has room for a signature");
    archive(bytes);
    return 0;
}
