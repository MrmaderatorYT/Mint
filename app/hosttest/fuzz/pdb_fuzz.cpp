// Coverage-guided fuzz target for the CodeView side of debug information.
//
// Two CodeView readers take untrusted bytes: the MSF7/DBI/TPI PDB reader and the
// C13 line reader. Both publish into a caller-owned report and must leave it
// untouched when the document is rejected, so a half-merged import cannot reach
// the analysis. The first input byte selects the branch.
//
// Seed corpus: fuzz/corpus/pdb. Declared limits: see fuzz/driver.py.

#include <cstdint>
#include <vector>

#include "fuzz_common.h"
#include "mint/debug/codeview_lines.h"
#include "mint/debug/dwarf_reader.h"
#include "mint/debug/pdb_reader.h"
#include "mint/loader/elf_image.h"

namespace {
using namespace mint;

// PDB and C13 address translation needs a source image; a raw one is enough
// because the CodeView records carry their own RVAs.
ElfImage sourceImage() {
    static const u8 zero[256] = {};
    ElfImage image;
    (void)image.loadRaw(ByteView(zero, sizeof zero), Arch::kX86_64, 0x1000, 0x1000);
    return image;
}

void atomicPdb(const DwarfReport& report) {
    fuzz::check(report.units == 99, "rejected PDB leaves the report unchanged");
    fuzz::check(report.functions.size() == 1 && report.functions[0].name == "keep", "rejected PDB keeps prior text");
}

void atomicLines(const std::vector<DwarfSourceRow>& rows) {
    fuzz::check(rows.size() == 1 && rows[0].address == 0xbeef && rows[0].file == "keep", "rejected C13 leaves rows unchanged");
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size < 2) return 0;
    const auto branch = data[0] % 2;
    const ByteView payload(data + 1, size - 1);
    ElfImage image = sourceImage();

    if (branch == 0) {
        DwarfReport report;
        report.units = 99;
        report.functions.push_back({});
        report.functions.back().name = "keep";
        // The raw image carries no RSDS record, so unverified import is required.
        if (!readPdb(image, payload, &report, true).ok()) { atomicPdb(report); return 0; }
        fuzz::check(report.format == "PDB7/CodeView", "accepted PDB is labelled by provenance");
        for (const auto& function : report.functions) fuzz::check(function.name.size() <= 4096, "PDB symbol name is bounded");
        for (const auto& type : report.types) fuzz::check(type.byteSize <= 0x10000000ull, "PDB type size is plausible");
        for (const auto& row : report.sources) fuzz::check(row.file.size() <= 4096, "PDB source path is bounded");
        return 0;
    }

    std::vector<DwarfSourceRow> rows = {{0xbeef, "keep", 99, 0, false}};
    if (!readCodeViewLines(image, payload, {}, &rows).ok()) { atomicLines(rows); return 0; }
    for (const auto& row : rows) {
        fuzz::check(row.file.size() <= 4096, "C13 file name is bounded");
        fuzz::check(row.column <= 0xffff, "C13 column is a 16-bit field");
    }
    return 0;
}
