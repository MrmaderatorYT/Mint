// Identity contract for explicitly selected external debug objects.
//
// Every object here is built from bytes in this file (no compiler, no real
// binary): ELF containers carrying a debuglink/CRC, a build-ID note or a split
// unit ID, and an MSF7 PDB paired with a PE carrying an RSDS record. The point
// is the rule from the roadmap, not a load: a real mismatch must fail even when
// the user acknowledges a missing ID, and evidence present on one side only is
// already a mismatch.
#include "mint/debug/dwarf_reader.h"
#include "mint/debug/pdb_reader.h"
#include "mint/loader/elf_image.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>
#include <zlib.h>

using namespace mint;
namespace {
unsigned checks = 0;
void require(bool value, const char* message) { ++checks; if (!value) { std::cerr << "Debug identity: " << message << '\n'; std::exit(1); } }
ByteView view(const std::vector<u8>& bytes) { return ByteView(bytes.data(), bytes.size()); }
void put(std::vector<u8>& bytes, u64 at, u64 value, unsigned width = 4) {
    if (at + width > bytes.size()) bytes.resize(at + width, 0);
    for (unsigned n = 0; n < width; ++n) bytes[at + n] = u8(value >> (n * 8));
}
const char* stateText(const DwarfReport& report, DwarfIdentity::Kind kind) {
    for (const auto& identity : report.identities) if (identity.kind == kind) return dwarfIdentityStateName(identity.state);
    return "absent";
}

// --- synthetic ELF64 (little-endian AArch64, sections only, no PT_LOAD) ------
struct Elf {
    std::vector<u8> file = std::vector<u8>(64);
    std::vector<std::pair<u32, std::pair<u32, u32>>> sections;  // shstrtab name offset, {file offset, size}
    std::string names = std::string(1, '\0');
    Elf() {
        file[0] = 0x7f; file[1] = 'E'; file[2] = 'L'; file[3] = 'F'; file[4] = 2; file[5] = 1; file[6] = 1;
        put(file, 16, 3, 2);     // ET_DYN
        put(file, 18, 0xb7, 2);  // EM_AARCH64
        put(file, 20, 1, 4);
        put(file, 52, 64, 2);  // e_ehsize
        put(file, 54, 56, 2);
        put(file, 58, 64, 2);  // e_shentsize
    }
    void add(const std::string& name, const std::vector<u8>& data) {
        while (file.size() % 4) file.push_back(0);
        const u32 at = static_cast<u32>(file.size());
        file.insert(file.end(), data.begin(), data.end());
        sections.push_back({static_cast<u32>(names.size()), {at, static_cast<u32>(data.size())}});
        names += name; names.push_back(0);
    }
    std::vector<u8> finish() {
        // The string table carries its own name, so it is registered first.
        add("x", {});
        sections.back().first = static_cast<u32>(names.size());
        names += ".shstrtab"; names.push_back(0);
        while (file.size() % 8) file.push_back(0);
        const size_t strings = file.size();
        file.insert(file.end(), names.begin(), names.end());
        sections.back().second = {static_cast<u32>(strings), static_cast<u32>(names.size())};
        while (file.size() % 8) file.push_back(0);
        const u64 shoff = file.size();
        file.resize(shoff + 64 * (sections.size() + 1), 0);
        for (size_t n = 0; n < sections.size(); ++n) {
            const auto& entry = sections[n];
            const u64 at = shoff + 64 * (n + 1);
            put(file, at, entry.first, 4);
            put(file, at + 4, n + 1 == sections.size() ? 3 : 1, 4);  // SHT_STRTAB for .shstrtab, else SHT_PROGBITS
            put(file, at + 24, entry.second.first, 8);
            put(file, at + 32, entry.second.second, 8);
            put(file, at + 48, 1, 8);  // addralign
        }
        put(file, 40, shoff, 8);  // e_shoff
        put(file, 60, sections.size() + 1, 2);  // e_shnum: the null entry plus every section
        put(file, 62, sections.size(), 2);  // e_shstrndx = index of the appended .shstrtab
        return file;
    }
};
std::vector<u8> elf(std::vector<std::pair<const char*, std::vector<u8>>> sections) {
    Elf builder;
    for (auto& section : sections) builder.add(section.first, section.second);
    return builder.finish();
}
// ElfImage keeps views into the bytes it was loaded from, so the backing storage
// must outlive the image. Buffers live in the outer vector and never move.
std::vector<std::vector<u8>> storage;
bool load(ElfImage* image, std::vector<u8> bytes) {
    storage.push_back(std::move(bytes));
    const auto status = image->loadDebugObject(view(storage.back()));
    if (!status.ok()) std::cerr << "synthetic fixture load: " << status.toString() << '\n';
    return status.ok();
}

// --- DWARF bodies -----------------------------------------------------------
std::vector<u8> abbrevTable() { return {0x01, 0x11, 0x00, 0x00, 0x00, 0x00}; }
std::vector<u8> unitV4() {
    std::vector<u8> info;
    put(info, 0, 0); put(info, 4, 4, 2); put(info, 6, 0, 4);
    info.push_back(8);  // address size
    info.push_back(1);  // root compile_unit DIE
    info.push_back(0);  // end of the root DIE
    put(info, 0, info.size() - 4);
    return info;
}
std::vector<u8> unitV5(u8 unitType, u64 id) {
    std::vector<u8> info;
    put(info, 0, 0); put(info, 4, 5, 2);
    info.push_back(unitType); info.push_back(8); put(info, 8, 0, 4); put(info, 12, id, 8);
    info.push_back(1); info.push_back(0);
    put(info, 0, info.size() - 4);
    return info;
}
// A version 5 unit with no unit ID at all is impossible (the header carries
// one), so a unit-ID-less split pair is a pre-v5 skeleton and dwo.
std::vector<u8> debuglink(const std::string& name, u32 crc) {
    std::vector<u8> data(name.begin(), name.end()); data.push_back(0);
    while (data.size() % 4) data.push_back(0);
    put(data, data.size(), crc);
    return data;
}
u32 fileCrc(const std::vector<u8>& bytes) { return static_cast<u32>(crc32(crc32(0, Z_NULL, 0), bytes.data(), static_cast<uInt>(bytes.size()))); }
std::vector<u8> buildIdNote(const std::vector<u8>& id) {
    std::vector<u8> note(16, 0);
    put(note, 0, 4); put(note, 4, id.size()); put(note, 8, 3);  // name size, descriptor size, NT_GNU_BUILD_ID
    std::memcpy(note.data() + 12, "GNU\0", 4);
    note.insert(note.end(), id.begin(), id.end());
    while (note.size() % 4) note.push_back(0);
    return note;
}
std::vector<u8> idBytes(u8 start) { std::vector<u8> id(16); for (unsigned n = 0; n < 16; ++n) id[n] = u8(start + n); return id; }
// Both sides need the sections readDwarf parses, plus whatever the case adds.
std::vector<u8> object(std::initializer_list<std::pair<const char*, std::vector<u8>>> extra = {}) {
    std::vector<std::pair<const char*, std::vector<u8>>> sections = {{".debug_info", unitV4()}, {".debug_abbrev", abbrevTable()}};
    for (auto& section : extra) sections.push_back(section);
    return elf(sections);
}
// Rejection must leave the caller's report untouched.
void rejected(const ElfImage& image, const ElfImage& external, const std::string& text, bool acknowledge = true) {
    DwarfReport sentinel; sentinel.units = 99;
    const auto status = readDwarf(image, external, &sentinel, acknowledge);
    require(!status.ok(), (text + ": accepted").c_str());
    require(status.message().find(text) != std::string::npos, (text + ": wrong diagnostic '" + status.message() + "'").c_str());
    require(sentinel.units == 99, (text + ": report mutated on failure").c_str());
}
void accepted(const ElfImage& image, const ElfImage& external, DwarfIdentity::Kind kind) {
    DwarfReport report;
    const auto status = readDwarf(image, external, &report, false);
    require(status.ok(), ("accept: " + status.message()).c_str());
    require(stateText(report, kind) == dwarfIdentityStateName(DwarfIdentity::State::kMatched), "matched identity state recorded");
    require(report.identityVerified && !report.partial, "verified report is complete");
    const std::string text = dwarfReportText(report);
    require(text.find("Identity: verified") != std::string::npos && text.find(dwarfIdentityName(kind)) != std::string::npos,
            "identity provenance rendered");
}

void debuglink() {
    const auto external = object();
    ElfImage none, debugImage, matched;
    require(load(&none, object()), "image without identity");
    require(load(&debugImage, external), "debuglink debug object");
    require(load(&matched, object({{".gnu_debuglink", debuglink("side.debug", fileCrc(external))}})), "debuglink image");
    accepted(matched, debugImage, DwarfIdentity::Kind::kDebuglinkCrc);
    // A recorded CRC that the selected object does not hash to is a real
    // mismatch, even with the unverified acknowledgement.
    ElfImage foreign; require(load(&foreign, object({{".gnu_debuglink", debuglink("side.debug", fileCrc(external) + 1)}})), "foreign CRC image");
    rejected(foreign, debugImage, "identity mismatch");
    {
        DwarfReport sentinel; sentinel.units = 99;
        const auto status = readDwarf(foreign, debugImage, &sentinel, true);
        require(status.message().find("debuglink CRC") != std::string::npos && status.message().find("side.debug") != std::string::npos,
                "CRC diagnostic names the evidence");
        require(sentinel.units == 99, "CRC rejection is atomic");
    }
    // Identity is settled before any DWARF parsing: a mutated debug object is
    // named by the CRC, not by a later parse failure.
    std::vector<u8> damaged = external; damaged.back() ^= 1;
    ElfImage damagedImage; require(load(&damagedImage, damaged), "physically damaged debug object");
    rejected(matched, damagedImage, "debuglink CRC");
    // A matching debuglink does not excuse a build-ID that disagrees with it:
    // the primary names `foreignId` correctly, yet carries another build-ID.
    const auto foreignBase = object({{".note.gnu.build-id", buildIdNote(idBytes(0x40))}});
    ElfImage foreignId; require(load(&foreignId, foreignBase), "foreign build-ID object");
    ElfImage conflicting;
    require(load(&conflicting, object({{".gnu_debuglink", debuglink("side.debug", fileCrc(foreignBase))}, {".note.gnu.build-id", buildIdNote(idBytes(0x10))}})),
            "debuglink+build-ID image");
    rejected(conflicting, foreignId, "identity mismatch");
    rejected(conflicting, foreignId, "build-ID");
}

void buildId() {
    const auto id = idBytes(0x01);
    ElfImage image, matched, foreign, none, plain;
    require(load(&image, object({{".note.gnu.build-id", buildIdNote(id)}})), "build-ID image");
    require(load(&matched, object({{".note.gnu.build-id", buildIdNote(id)}})), "matching build-ID object");
    accepted(image, matched, DwarfIdentity::Kind::kBuildId);
    require(load(&foreign, object({{".note.gnu.build-id", buildIdNote(idBytes(0x80))}})), "foreign build-ID image");
    rejected(foreign, matched, "build-ID");
    require(load(&none, object()), "image without identity");
    require(load(&plain, object()), "debug object without identity");
    // Evidence on one side only is already a mismatch: another link produced
    // it. The acknowledgement must not paper over that.
    rejected(none, matched, "present only in the debug object");
    rejected(image, plain, "present only in the image");
    rejected(image, plain, "identity mismatch");
    // Nothing at all on either side is the only case the acknowledgement covers.
    rejected(none, plain, "identity is unproven", false);
    DwarfReport report;
    const auto status = readDwarf(none, plain, &report, true);
    require(status.ok(), ("acknowledged object: " + status.message()).c_str());
    require(!report.identityVerified && report.partial && report.identities.empty(), "acknowledged object stays unverified and partial");
    require(dwarfReportText(report).find("UNVERIFIED external debug object") != std::string::npos, "acknowledgement is visible");
}

void splitUnit() {
    const u64 id = 0x1122334455667788ull;
    ElfImage skeleton, dwo, foreign, unitless;
    require(load(&skeleton, elf({{".debug_info", unitV5(4, id)}, {".debug_abbrev", abbrevTable()}})), "split skeleton");
    require(load(&dwo, elf({{".debug_info.dwo", unitV5(5, id)}, {".debug_abbrev.dwo", abbrevTable()}})), "split unit");
    accepted(skeleton, dwo, DwarfIdentity::Kind::kSplitUnitId);
    require(load(&foreign, elf({{".debug_info.dwo", unitV5(5, id ^ 1)}, {".debug_abbrev.dwo", abbrevTable()}})), "foreign split unit");
    rejected(skeleton, foreign, "split DWARF unit identity mismatch");
    // A dwo without a unit ID cannot be proven against the skeleton.
    require(load(&unitless, elf({{".debug_info.dwo", unitV4()}, {".debug_abbrev.dwo", abbrevTable()}})), "unitless split unit");
    rejected(skeleton, unitless, "present only in the skeleton");
    rejected(unitless, dwo, "present only in the split unit");
    rejected(unitless, unitless, "identity is unavailable");
}

// --- PDB --------------------------------------------------------------------
std::vector<u8> pe(bool rsds, const std::vector<u8>& guid, u32 age) {
    std::vector<u8> bytes(0x600, 0);
    put(bytes, 0, 0x5a4d, 2); put(bytes, 0x3c, 0x80); put(bytes, 0x80, 0x4550); put(bytes, 0x84, 0x8664, 2); put(bytes, 0x86, 2, 2);
    put(bytes, 0x94, 240, 2); put(bytes, 0x96, 0x22, 2);
    const u64 opt = 0x98;
    put(bytes, opt, 0x20b, 2); put(bytes, opt + 16, 0x1000); put(bytes, opt + 24, 0x140000000ull, 8); put(bytes, opt + 32, 0x1000);
    put(bytes, opt + 36, 0x200); put(bytes, opt + 56, 0x3000); put(bytes, opt + 60, 0x200); put(bytes, opt + 108, 16);
    if (rsds) { put(bytes, opt + 160, 0x2000); put(bytes, opt + 164, 28); }  // debug directory RVA/size
    std::memcpy(bytes.data() + 0x188, ".text", 6); put(bytes, 0x190, 0x200); put(bytes, 0x194, 0x1000); put(bytes, 0x198, 0x200); put(bytes, 0x19c, 0x200); put(bytes, 0x1ac, 0x60000020);
    std::memcpy(bytes.data() + 0x1b0, ".rdata", 7); put(bytes, 0x1b8, 0x200); put(bytes, 0x1bc, 0x2000); put(bytes, 0x1c0, 0x200); put(bytes, 0x1c4, 0x400); put(bytes, 0x1d4, 0x40000040);
    std::memset(bytes.data() + 0x200, 0xc3, 0x200);
    if (rsds) {
        put(bytes, 0x40c, 2); put(bytes, 0x410, 37); put(bytes, 0x414, 0x2020); put(bytes, 0x418, 0x420);
        put(bytes, 0x420, 0x53445352); for (unsigned n = 0; n < 16; ++n) bytes[0x424 + n] = guid[n];
        put(bytes, 0x434, age); std::memcpy(bytes.data() + 0x438, "identity.pdb", 13);
    }
    return bytes;
}
std::vector<u8> msf(u32 age, const std::vector<u8>& guid, u16 machine, u32 dbiAge) {
    std::vector<std::vector<u8>> streams(4);
    streams[1].resize(28); put(streams[1], 8, age); for (unsigned n = 0; n < 16; ++n) streams[1][12 + n] = guid[n];
    streams[3].resize(64); put(streams[3], 0, 0xffffffff); put(streams[3], 8, dbiAge); put(streams[3], 20, 0xffff, 2); put(streams[3], 58, machine, 2);
    const unsigned blockSize = 512;
    std::vector<u8> directory(4 + streams.size() * 4, 0); put(directory, 0, streams.size()); u32 block = 3;
    for (size_t n = 0; n < streams.size(); ++n) {
        put(directory, 4 + n * 4, streams[n].size());
        for (size_t at = 0; at < streams[n].size(); at += blockSize) put(directory, directory.size(), block++);
    }
    std::vector<u8> out(u64(block) * blockSize, 0);
    std::memcpy(out.data(), "Microsoft C/C++ MSF 7.00\r\n\x1a" "DS\0\0\0", 32);
    put(out, 32, blockSize); put(out, 40, block); put(out, 44, directory.size()); put(out, 52, 1); put(out, 512, 2);
    std::memcpy(out.data() + 1024, directory.data(), directory.size());
    block = 3;
    for (const auto& stream : streams) for (size_t at = 0; at < stream.size(); at += blockSize) {
        const auto length = std::min<size_t>(blockSize, stream.size() - at);
        std::memcpy(out.data() + u64(block++) * blockSize, stream.data() + at, length);
    }
    return out;
}
void pdbRejected(const ElfImage& image, const std::vector<u8>& pdb, const std::string& text, bool acknowledge = true) {
    DwarfReport sentinel; sentinel.units = 99;
    const auto status = readPdb(image, view(pdb), &sentinel, acknowledge);
    require(!status.ok(), (text + ": accepted").c_str());
    require(status.message().find(text) != std::string::npos, (text + ": wrong diagnostic '" + status.message() + "'").c_str());
    require(sentinel.units == 99, (text + ": report mutated on failure").c_str());
}
void pdb() {
    const std::vector<u8> guid = idBytes(0x20), other = idBytes(0x60);
    const auto peBytes = pe(true, guid, 3), pdbBytes = msf(3, guid, 0x8664, 3);
    ElfImage image, foreign;
    require(load(&image, peBytes), "RSDS PE loads");
    require(image.peCodeViewRecords().size() == 1 && image.peCodeViewRecords()[0].age == 3, "RSDS GUID/age parsed");
    require(load(&foreign, pe(true, other, 3)), "foreign RSDS PE loads");
    DwarfReport report;
    auto status = readPdb(image, view(pdbBytes), &report);
    require(status.ok(), ("PDB identity match: " + status.message()).c_str());
    require(stateText(report, DwarfIdentity::Kind::kPdbGuidAge) == dwarfIdentityStateName(DwarfIdentity::State::kMatched) && report.identityVerified,
            "matched PDB identity state recorded");
    require(dwarfReportText(report).find("Identity: verified") != std::string::npos, "PDB identity provenance rendered");
    // GUID and age are separate evidence components; both directions are
    // mismatches the acknowledgement cannot repair.
    pdbRejected(foreign, pdbBytes, "GUID differs");
    pdbRejected(image, msf(4, guid, 0x8664, 4), "age differs");
    pdbRejected(image, msf(3, other, 0x8664, 3), "GUID differs");
    // The DBI copy of the age is separate evidence from the identity stream.
    pdbRejected(image, msf(3, guid, 0x8664, 9), "DBI");
    // A PE with no RSDS record at all is the acknowledgement case.
    ElfImage bare; require(load(&bare, pe(false, guid, 0)), "PE without a debug directory");
    require(bare.peCodeViewRecords().empty(), "no RSDS record");
    pdbRejected(bare, pdbBytes, "identity is unproven", false);
    DwarfReport acknowledged;
    status = readPdb(bare, view(pdbBytes), &acknowledged, true);
    require(status.ok(), ("acknowledged PDB: " + status.message()).c_str());
    require(!acknowledged.identityVerified && acknowledged.partial &&
            stateText(acknowledged, DwarfIdentity::Kind::kPdbGuidAge) == dwarfIdentityStateName(DwarfIdentity::State::kUnavailable),
            "acknowledged PDB records an unverified state");
    // Identity never stands in for the rest of the MSF structure.
    for (size_t length : {size_t{32}, size_t{600}}) {
        DwarfReport sentinel; sentinel.units = 99;
        require(!readPdb(image, view(pdbBytes).subview(0, length), &sentinel).ok() && sentinel.units == 99, "truncated PDB stays atomic");
    }
}
}
int main() {
    debuglink();
    buildId();
    splitUnit();
    pdb();
    std::cout << "Debug identity: " << checks << " checks passed\n";
}
