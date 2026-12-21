// Coverage-guided fuzz target for the whole native loader family.
//
// The property is not "parses correctly" but "a hostile container fails an
// analysis atomically, never the process, and never publishes a view outside
// the input". Every format the loader sniffs gets a slice: ELF64, ELF32, PE,
// Mach-O, DEX and a ZIP/APK whose classes.dex is recursively loaded, plus the
// ELF64 DWARF reader over a loaded image.
//
// Seed corpus: fuzz/corpus/container. Declared limits: see fuzz/driver.py.

#include <cstdint>
#include <cstring>
#include <vector>

#include "fuzz_common.h"
#include "mint/debug/dwarf_reader.h"
#include "mint/loader/dex_image.h"
#include "mint/loader/elf_image.h"
#include "mint/loader/zip_reader.h"

namespace {
using namespace mint;

// A load that reports success must publish a consistent image: a known format,
// a legal pointer width, and section views that fit inside the input.
void invariants(const ElfImage& image, ByteView file, const char* surface) {
    fuzz::check(image.loaded(), "loaded image reports itself loaded");
    const auto format = image.format();
    fuzz::check(format == ImageFormat::kElf64 || format == ImageFormat::kElf32 ||
                    format == ImageFormat::kPe64 || format == ImageFormat::kMachO64 || format == ImageFormat::kRaw,
                "loaded image has a known format");
    fuzz::check(image.pointerSize() == 4 || image.pointerSize() == 8, "loaded image has a 4 or 8 byte pointer width");
    for (const auto& section : image.sections()) {
        fuzz::check(section.data.size() <= file.size(), "section view is never larger than the input");
        if (!section.data.empty()) fuzz::check(file.covers(static_cast<u64>(section.data.data() - file.data()), section.data.size()),
                                               "section view lies inside the input");
    }
    for (const auto& segment : image.memory().segments()) {
        // A zero-fill segment legitimately carries no bytes, only an extent.
        fuzz::check(segment.size > 0, "published segment has an extent");
        fuzz::check(segment.data.size() <= segment.size, "segment bytes fit the extent");
    }
    // The loader can answer address questions for the image it just published.
    (void)image.canonicalAddress(image.imageBase());
    (void)surface;
}

void elfImage(ByteView bytes) {
    ElfImage image;
    if (!image.load(bytes).ok()) return;
    invariants(image, bytes, "elf");
    // A debug-only object reuses the same section views through another entry
    // point and must stay independently valid.
    ElfImage debugObject;
    if (debugObject.loadDebugObject(bytes).ok()) invariants(debugObject, bytes, "elf-debug-object");
    DwarfReport report;
    if (image.format() == ImageFormat::kElf64 || image.format() == ImageFormat::kElf32) {
        // readDwarf may reject the data; a successful report never carries
        // fewer counted DIEs than units.
        if (readDwarf(image, &report).ok()) fuzz::check(report.dies >= report.units, "dwarf unit/DIE counters agree");
    }
}

void zip(ByteView bytes) {
    ZipReader reader;
    if (!reader.open(bytes).ok()) return;
    fuzz::check(reader.entries().size() <= 0x10000, "entry count is bounded");
    for (const auto& entry : reader.entries()) {
        fuzz::check(entry.localHeaderOffset < bytes.size(), "local header lies inside the archive");
        if (entry.uncompressedSize > 4 * 1024 * 1024) continue;
        std::vector<u8> extracted;
        if (!reader.extract(entry, &extracted).ok()) continue;
        // Extraction publishes exactly the declared size, never a prefix.
        fuzz::check(extracted.size() == entry.uncompressedSize, "extracted length equals the declared length");
        if (entry.name == "classes.dex") {
            DexImage dex;
            (void)dex.load(ByteView(extracted.data(), extracted.size()));
        }
    }
    if (const auto* classes = reader.find("classes.dex")) {
        fuzz::check(classes->uncompressedSize <= 0xffffffffu, "classes.dex size is addressable");
    }
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size < 8) return 0;
    const ByteView bytes(data, size);
    if (size > 12 && std::memcmp(data, "dex\n", 4) == 0) {
        DexImage dex;
        if (dex.load(bytes).ok()) {
            fuzz::check(dex.loaded(), "loaded dex reports itself loaded");
            for (const auto& klass : dex.classes()) fuzz::check(!klass.descriptor.empty(), "dex class carries a descriptor");
            for (const auto& method : dex.methods()) fuzz::check(!method.name.empty(), "dex method carries a name");
        }
        return 0;
    }
    if (data[0] == 'P' && data[1] == 'K') {
        zip(bytes);
        return 0;
    }
    elfImage(bytes);
    return 0;
}
