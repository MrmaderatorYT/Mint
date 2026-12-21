// Coverage-guided fuzz target for ELF64 DWARF.
//
// A debug-only object is the untrusted document; the reader publishes into a
// caller-owned report and the contract is all-or-nothing, so a rejected
// document must leave the previous report untouched.
//
// Seed corpus: fuzz/corpus/debug. Declared limits: see fuzz/driver.py.

#include <cstdint>
#include <vector>

#include "fuzz_common.h"
#include "mint/debug/dwarf_reader.h"
#include "mint/loader/elf_image.h"

namespace {
using namespace mint;

// The parser must never touch the report before it knows the document is good.
void atomic(const DwarfReport& report) {
    fuzz::check(report.units == 99, "rejected document leaves the report unchanged");
    fuzz::check(report.functions.size() == 1 && report.functions[0].name == "keep", "rejected document keeps prior text");
}

DwarfReport seeded() {
    DwarfReport report;
    report.units = 99;
    report.functions.push_back({});
    report.functions.back().name = "keep";
    return report;
}

ElfImage sourceImage() {
    static const u8 zero[256] = {};
    ElfImage image;
    (void)image.loadRaw(ByteView(zero, sizeof zero), Arch::kAArch64, 0x1000, 0x1000);
    return image;
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size < 4) return 0;
    const ByteView payload(data, size);
    ElfImage external;
    if (!external.loadDebugObject(payload).ok()) return 0;
    fuzz::check(external.loaded(), "accepted debug object reports itself loaded");
    for (const auto& section : external.sections())
        fuzz::check(section.data.size() <= payload.size(), "debug section fits the input");

    ElfImage image = sourceImage();
    DwarfReport report = seeded();
    if (!readDwarf(image, external, &report).ok()) { atomic(report); return 0; }
    fuzz::check(report.units != 99, "accepted DWARF publishes a unit count");
    fuzz::check(!report.versions.empty(), "accepted DWARF publishes versions");
    fuzz::check(report.dies >= report.units, "DIE count covers every unit");
    for (const auto& function : report.functions)
        fuzz::check(function.name.size() <= 65536, "DWARF name stays bounded");
    for (const auto& type : report.types) fuzz::check(type.byteSize <= 0x10000000ull, "DWARF type size is plausible");
    return 0;
}
