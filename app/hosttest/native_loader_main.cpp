#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <limits>
#include <string>
#include <vector>
#include <iterator>
#include <unistd.h>

#include "mint/base/utf8.h"
#include "mint/detectors/detector.h"
#include "mint/loader/elf_image.h"
#include "mint/loader/image_text.h"
#include "mint/session.h"

namespace {
using namespace mint;
int checks = 0;
int failures = 0;
void expect(bool value, const char* description) {
    ++checks;
    if (!value) { ++failures; std::fprintf(stderr, "FAIL: %s\n", description); }
}
template <class T> void put(std::vector<u8>& bytes, size_t offset, T value) {
    if (offset + sizeof(T) > bytes.size()) std::abort();
    std::memcpy(bytes.data() + offset, &value, sizeof(T));
}
void text(std::vector<u8>& bytes, size_t offset, const std::string& value) {
    if (offset + value.size() + 1 > bytes.size()) std::abort();
    std::memcpy(bytes.data() + offset, value.c_str(), value.size() + 1);
}
ByteView view(const std::vector<u8>& bytes) { return ByteView(bytes.data(), bytes.size()); }

std::vector<u8> pe(Arch architecture) {
    std::vector<u8> bytes(0x800, 0);
    put<u16>(bytes, 0, 0x5a4d);
    put<u32>(bytes, 0x3c, 0x80);
    put<u32>(bytes, 0x80, 0x4550);
    put<u16>(bytes, 0x84, architecture == Arch::kX86_64 ? 0x8664 : 0xaa64);
    put<u16>(bytes, 0x86, 2);
    put<u16>(bytes, 0x94, 240);
    put<u16>(bytes, 0x96, 0x22);
    const size_t optional = 0x98;
    put<u16>(bytes, optional, 0x20b);
    put<u32>(bytes, optional + 16, 0x1000);
    put<u64>(bytes, optional + 24, 0x140000000);
    put<u32>(bytes, optional + 32, 0x1000);
    put<u32>(bytes, optional + 36, 0x200);
    put<u32>(bytes, optional + 56, 0x3000);
    put<u32>(bytes, optional + 60, 0x200);
    put<u16>(bytes, optional + 70, 0x40);
    put<u32>(bytes, optional + 108, 16);
    put<u32>(bytes, optional + 112, 0x2000);
    put<u32>(bytes, optional + 116, 0x80);
    put<u32>(bytes, optional + 120, 0x2080);
    put<u32>(bytes, optional + 124, 40);
    const size_t sections = optional + 240;
    text(bytes, sections, ".text");
    put<u32>(bytes, sections + 8, 0x180);
    put<u32>(bytes, sections + 12, 0x1000);
    put<u32>(bytes, sections + 16, 0x100);
    put<u32>(bytes, sections + 20, 0x200);
    put<u32>(bytes, sections + 36, 0x60000020);
    text(bytes, sections + 40, ".rdata");
    put<u32>(bytes, sections + 48, 0x400);
    put<u32>(bytes, sections + 52, 0x2000);
    put<u32>(bytes, sections + 56, 0x400);
    put<u32>(bytes, sections + 60, 0x400);
    put<u32>(bytes, sections + 76, 0x40000040);
    if (architecture == Arch::kX86_64) bytes[0x200] = 0xc3;
    else put<u32>(bytes, 0x200, 0xd65f03c0);
    // One named export and one imported IAT slot.
    put<u32>(bytes, 0x40c, 0x2060);
    put<u32>(bytes, 0x410, 1);
    put<u32>(bytes, 0x414, 1);
    put<u32>(bytes, 0x418, 1);
    put<u32>(bytes, 0x41c, 0x2030);
    put<u32>(bytes, 0x420, 0x2040);
    put<u32>(bytes, 0x424, 0x2048);
    put<u32>(bytes, 0x430, 0x1000);
    put<u32>(bytes, 0x440, 0x2050);
    put<u16>(bytes, 0x448, 0);
    text(bytes, 0x450, "fixture_entry");
    text(bytes, 0x460, "fixture.dll");
    put<u32>(bytes, 0x480, 0x2240);
    put<u32>(bytes, 0x48c, 0x2200);
    put<u32>(bytes, 0x490, 0x2260);
    text(bytes, 0x600, "kernel32.dll");
    put<u16>(bytes, 0x610, 0);
    text(bytes, 0x612, "ExitProcess");
    put<u64>(bytes, 0x640, 0x2210);
    put<u64>(bytes, 0x660, 0x2210);
    return bytes;
}

std::vector<u8> macho(Arch architecture) {
    std::vector<u8> bytes(0x600, 0);
    const Address base = 0x100000000;
    put<u32>(bytes, 0, 0xfeedfacf);
    put<u32>(bytes, 4, architecture == Arch::kX86_64 ? 0x01000007 : 0x0100000c);
    put<u32>(bytes, 8, 3);
    put<u32>(bytes, 12, 2);
    put<u32>(bytes, 16, 6);
    put<u32>(bytes, 20, 408);
    put<u32>(bytes, 24, 0x200000);
    size_t at = 32;
    put<u32>(bytes, at, 0x19);
    put<u32>(bytes, at + 4, 232);
    text(bytes, at + 8, "__TEXT");
    put<u64>(bytes, at + 24, base);
    put<u64>(bytes, at + 32, 0x400);
    put<u64>(bytes, at + 48, 0x400);
    put<u32>(bytes, at + 56, 5);
    put<u32>(bytes, at + 60, 5);
    put<u32>(bytes, at + 64, 2);
    text(bytes, at + 72, "__text");
    text(bytes, at + 88, "__TEXT");
    put<u64>(bytes, at + 104, base + 0x200);
    put<u64>(bytes, at + 112, 0x80);
    put<u32>(bytes, at + 120, 0x200);
    put<u32>(bytes, at + 136, 0x80000400);
    text(bytes, at + 152, "__cstring");
    text(bytes, at + 168, "__TEXT");
    put<u64>(bytes, at + 184, base + 0x280);
    put<u64>(bytes, at + 192, 0x40);
    put<u32>(bytes, at + 200, 0x280);
    put<u32>(bytes, at + 216, 2);
    at += 232;
    put<u32>(bytes, at, 0x19);
    put<u32>(bytes, at + 4, 72);
    text(bytes, at + 8, "__LINKEDIT");
    put<u64>(bytes, at + 24, base + 0x1000);
    put<u64>(bytes, at + 32, 0x200);
    put<u64>(bytes, at + 40, 0x400);
    put<u64>(bytes, at + 48, 0x200);
    put<u32>(bytes, at + 56, 1);
    put<u32>(bytes, at + 60, 1);
    at += 72;
    put<u32>(bytes, at, 0x80000028);
    put<u32>(bytes, at + 4, 24);
    put<u64>(bytes, at + 8, 0x200);
    at += 24;
    put<u32>(bytes, at, 2);
    put<u32>(bytes, at + 4, 24);
    put<u32>(bytes, at + 8, 0x400);
    put<u32>(bytes, at + 12, 2);
    put<u32>(bytes, at + 16, 0x420);
    put<u32>(bytes, at + 20, 0x20);
    at += 24;
    put<u32>(bytes, at, 0x26);
    put<u32>(bytes, at + 4, 16);
    put<u32>(bytes, at + 8, 0x450);
    put<u32>(bytes, at + 12, 4);
    at += 16;
    put<u32>(bytes, at, 0xc);
    put<u32>(bytes, at + 4, 40);
    put<u32>(bytes, at + 8, 24);
    text(bytes, at + 24, "libc.dylib");
    if (architecture == Arch::kX86_64) bytes[0x200] = 0xc3;
    else put<u32>(bytes, 0x200, 0xd65f03c0);
    text(bytes, 0x280, "hello native world");
    put<u32>(bytes, 0x400, 1);
    bytes[0x404] = 0xf;
    bytes[0x405] = 1;
    put<u64>(bytes, 0x408, base + 0x200);
    put<u32>(bytes, 0x410, 8);
    bytes[0x414] = 1;
    text(bytes, 0x421, "_entry");
    text(bytes, 0x428, "_puts");
    bytes[0x450] = 0x80;
    bytes[0x451] = 4;
    bytes[0x452] = 0x20;
    return bytes;
}

void peTests() {
    for (Arch architecture : {Arch::kX86_64, Arch::kAArch64}) {
        auto bytes = pe(architecture);
        ElfImage image;
        Status status = image.load(view(bytes));
        expect(status.ok(), status.toString().c_str());
        expect(image.loaded() && image.arch() == architecture && image.format() == ImageFormat::kPe64, "PE format/architecture");
        expect(image.entryPoint() == 0x140001000 && image.imageBase() == 0x140000000, "PE VA entry/base");
        expect(image.memory().segments().size() == 3, "PE headers and sections mapped");
        expect(image.memory().isExecutable(image.entryPoint()) && !image.memory().isExecutable(0x140002000), "PE section permissions");
        u32 bss = 1;
        expect(image.memory().readInt(0x140001100, &bss) && bss == 0, "PE virtual tail zero-filled");
        expect(image.soname() == "fixture.dll" && image.neededLibraries().size() == 1, "PE library names");
        const ElfSymbol* exported = image.findSymbol("fixture_entry");
        expect(exported && exported->isFunction() && !exported->undefined && exported->value == image.entryPoint(), "PE named export function");
        const ElfSymbol* imported = image.findSymbol("kernel32.dll!ExitProcess");
        expect(imported && imported->undefined && imported->value == 0, "PE imports not treated as functions at zero");
        expect(image.relocations().size() == 1 && image.relocations()[0].offset == 0x140002260, "PE IAT reference address");
        u64 offset = 0;
        expect(image.fileOffsetAt(image.entryPoint(), 1, &offset) && offset == 0x200, "PE VA to file mapping");
        const u8 replacement[] = {0x90};
        const u8 original = bytes[0x200];
        expect(image.applyPatch(image.entryPoint(), ByteView(replacement, sizeof(replacement))).ok(), "PE in-memory patch");
        expect(image.memory().viewAt(image.entryPoint(), 1).data()[0] == 0x90 && bytes[0x200] == original, "patch does not change source bytes");
        expect(image.findSection(".text")->data.data()[0] == 0x90, "patch updates section backing");
        expect(image.fileOffsetAt(image.entryPoint(), 1, &offset) && offset == 0x200, "patched mapping still points at original file offset");
        expect(!image.applyPatch(0x140001100, ByteView(replacement, 1)).ok(), "BSS patches rejected");
        ElfImage copy = image;
        const u8 second[] = {0xcc};
        expect(image.applyPatch(image.entryPoint(), ByteView(second, 1)).ok() &&
               copy.memory().viewAt(copy.entryPoint(), 1).data()[0] == 0x90, "patch is copy-on-write");
        image.resetPatches();
        expect(image.memory().viewAt(image.entryPoint(), 1).data()[0] == original &&
               image.findSection(".text")->data.data()[0] == original, "patch reset restores original mapping");
    }
    const auto fixture = pe(Arch::kX86_64);
    {
        auto more = fixture;
        const auto directory = [&](size_t index, u32 address) { put<u32>(more, 0x98 + 112 + index * 8, address); };
        directory(4, 0x1040);  // The certificates have a place in the file instead.
        directory(5, 0x3000); directory(6, 0x2fff);  // The image ends between these two.
        ElfImage image;
        expect(image.load(view(more)).ok() && image.directories() == std::vector<Address>{0x140002000, 0x140002080, 0x140002fff}, "PE directories in the image");
    }
    for (const auto& change : std::vector<std::pair<size_t, u32>>{
         {0x3c, 0xfffffff0}, {0x98 + 56, 0xffffffff}, {0x98 + 16, 0x4000},
         {0x188 + 12, 0x100}, {0x188 + 20, 0x7ff}, {0x188 + 52, 0x1000}}) {
        auto broken = fixture;
        put<u32>(broken, change.first, change.second);
        ElfImage image;
        expect(!image.load(view(broken)).ok() && !image.loaded(), "invalid PE extents rejected");
    }
    auto broken = fixture;
    put<u16>(broken, 0x98, 0x10b);
    ElfImage image;
    expect(!image.load(view(broken)).ok(), "PE32 explicitly unsupported");
    put<u16>(broken, 0x98, 0x20b);
    put<u16>(broken, 0x84, 0x14c);
    expect(!image.load(view(broken)).ok(), "PE x86-32 explicitly unsupported");
    broken = fixture;
    put<u32>(broken, 0x414, 0xffffffff);
    expect(image.load(view(broken)).ok() && !image.warnings().empty(), "malformed optional PE export metadata safely ignored");
    for (size_t length = 0; length < fixture.size(); ++length) {
        const Status ignored = image.load(ByteView(fixture.data(), length));
        (void)ignored;
    }
    for (Arch architecture : {Arch::kX86_64, Arch::kAArch64}) {
        auto extended = pe(architecture); const size_t optional = 0x98;
        put<u32>(extended, optional + 112 + 5 * 8, 0x20c0); put<u32>(extended, optional + 116 + 5 * 8, 12);
        put<u32>(extended, 0x4c0, 0x2000); put<u32>(extended, 0x4c4, 12); put<u16>(extended, 0x4c8, 0xa3e0);
        put<u64>(extended, 0x7e0, 0x140001000);
        put<u32>(extended, optional + 112 + 13 * 8, 0x20e0); put<u32>(extended, optional + 116 + 13 * 8, 64);
        put<u32>(extended, 0x4e0, 1); put<u32>(extended, 0x4e4, 0x2220); put<u32>(extended, 0x4ec, 0x22a0); put<u32>(extended, 0x4f0, 0x2280);
        text(extended, 0x620, "delay.dll"); put<u64>(extended, 0x680, 0x22c0); put<u64>(extended, 0x6a0, 0x22c0);
        text(extended, 0x6c2, "DelayedCall");
        put<u32>(extended, optional + 112 + 3 * 8, 0x2300); put<u32>(extended, optional + 116 + 3 * 8, architecture == Arch::kX86_64 ? 12 : 8);
        put<u32>(extended, 0x700, 0x1000);
        if (architecture == Arch::kX86_64) { put<u32>(extended, 0x704, 0x1001); put<u32>(extended, 0x708, 0x2310); extended[0x710] = 1; }
        else put<u32>(extended, 0x704, 5); // packed ARM64 unwind, four-byte range.
        ElfImage image; expect(image.load(view(extended)).ok(), "PE extended metadata loads");
        expect(image.findSymbol("delay.dll!DelayedCall") && image.findSymbol("delay.dll!DelayedCall")->undefined, "delay imports retain unresolved linkage identity");
        expect(image.relocations().size() == 3, "regular/delay IAT and base fixup records");
        Address pointer = 0; expect(image.resolvePointer(0x1400023e0, &pointer) && pointer == 0x140001000, "PE preferred base pointer remains exact");
        expect(!image.resolvePointer(0x1400022a0, &pointer), "unresolved delay thunk is not an executable pointer");
        expect(image.runtimeFunctions().size() == 1 && image.runtimeFunctions()[0].start == image.entryPoint() &&
            image.runtimeFunctions()[0].end == image.entryPoint() + (architecture == Arch::kX86_64 ? 1 : 4), "PE exception directory proves exact x64/ARM64 range");
        put<u32>(extended, 0x4c4, 10); put<u16>(extended, 0x4c8, 0x43e0);
        expect(image.load(view(extended)).ok() && image.relocations().size() == 2, "malformed HIGHADJ publishes no partial base table");
    }
}

void machoTests() {
    for (Arch architecture : {Arch::kX86_64, Arch::kAArch64}) {
        auto bytes = macho(architecture);
        ElfImage image;
        Status status = image.load(view(bytes));
        expect(status.ok(), status.toString().c_str());
        expect(image.format() == ImageFormat::kMachO64 && image.arch() == architecture, "Mach-O format/architecture");
        expect(image.entryPoint() == 0x100000200 && image.imageBase() == 0x100000000, "Mach-O LC_MAIN file offset translated");
        expect(image.memory().segments().size() == 2 && image.sections().size() == 2, "Mach-O segment/section mapping");
        expect(image.findSection("__TEXT,__text")->executable() &&
               !image.findSection("__TEXT,__cstring")->executable(), "Mach-O code/data section attributes");
        expect(image.memory().isExecutable(0x100000280) && image.holdsData(0x100000280) && image.holdsData(0x1000002bf) && !image.holdsData(0x1000002c0) &&
               image.holdsCode(0x100000200) && image.dataSegments().size() == 2, "Mach-O texts in the segment with the code");
        expect(image.findSymbol("_entry") && image.findSymbol("_entry")->value == image.entryPoint(), "Mach-O nlist symbol");
        expect(image.findSymbol("_puts") && image.findSymbol("_puts")->undefined, "Mach-O undefined import");
        expect(image.symbols().size() == 4 && image.neededLibraries().size() == 1, "Mach-O function starts and dylibs");
        expect(image.describeAddress(image.entryPoint()) == "_entry", "Mach-O real names outrank synthetic function starts");
        u64 offset = 0;
        expect(image.fileOffsetAt(image.entryPoint(), 4, &offset) && offset == 0x200, "Mach-O VA to file offset");
    }
    const auto fixture = macho(Arch::kX86_64);
    for (const auto& change : std::vector<std::pair<size_t, u32>>{
         {16, 0xffffffff}, {20, 0xffffffff}, {36, 7}, {32 + 64, 0xffffffff},
         {32 + 120, 0x5ff}, {32 + 184, 0}, {32 + 232 + 24, 0x100}}) {
        auto broken = fixture;
        put<u32>(broken, change.first, change.second);
        ElfImage image;
        expect(!image.load(view(broken)).ok() && !image.loaded(), "invalid Mach-O tables/mappings rejected");
    }
    auto broken = fixture;
    put<u32>(broken, 0, 0xbebafeca);
    ElfImage image;
    expect(!image.load(view(broken)).ok(), "fat Mach-O not silently selected");
    broken = fixture;
    put<u32>(broken, 0, 0xcffaedfe);
    expect(!image.load(view(broken)).ok(), "big-endian Mach-O unsupported");
    broken = fixture;
    put<u32>(broken, 4, 0x01000017);
    expect(!image.load(view(broken)).ok(), "unsupported Mach-O CPU rejected");
    for (size_t length = 0; length < fixture.size(); ++length) {
        const Status ignored = image.load(ByteView(fixture.data(), length));
        (void)ignored;
    }
    auto dyld = fixture;
    put<u32>(dyld, 16, 7); put<u32>(dyld, 20, 456);
    const size_t command = 32 + 408;
    put<u32>(dyld, command, 0x80000022); put<u32>(dyld, command + 4, 48);
    const u8 rebases[] = {0x11, 0x20, 0xe0, 5, 0x51, 0};
    const u8 bindings[] = {0x11, 0x40, '_', 'p', 'u', 't', 's', 0, 0x51, 0x70, 0xf0, 5, 0x90, 0};
    put<u32>(dyld, command + 8, 0x490); put<u32>(dyld, command + 12, sizeof(rebases)); std::memcpy(dyld.data() + 0x490, rebases, sizeof(rebases));
    put<u32>(dyld, command + 16, 0x480); put<u32>(dyld, command + 20, sizeof(bindings)); std::memcpy(dyld.data() + 0x480, bindings, sizeof(bindings));
    put<u64>(dyld, 0x2e0, 0x100000200); put<u64>(dyld, 0x2f0, 0x100000200);
    const u8 exports[] = {0, 1, '_', 'n', 'e', 'w', 0, 8, 3, 0, 0xa0, 4, 0};
    put<u32>(dyld, command + 40, 0x4b0); put<u32>(dyld, command + 44, sizeof(exports)); std::memcpy(dyld.data() + 0x4b0, exports, sizeof(exports));
    expect(image.load(view(dyld)).ok(), "Mach-O dyld streams load");
    expect(image.relocations().size() == 2 && image.findSymbol("_new") && image.findSymbol("_new")->value == 0x100000220, "dyld bind/rebase and export trie decoded");
    Address target = 0; expect(image.resolvePointer(0x1000002e0, &target) && target == 0x100000200, "dyld rebase pointer normalized");
    expect(!image.resolvePointer(0x1000002f0, &target), "dyld unresolved bind overrides misleading stored pointer");
    dyld[0x4b7] = 0; expect(image.load(view(dyld)).ok() && !image.findSymbol("_new"), "cyclic export trie rejected atomically");
    // A single offset-format chain with rebase and imported bind in one page.
    auto chained = fixture; put<u32>(chained, 16, 7); put<u32>(chained, 20, 424);
    put<u32>(chained, command, 0x80000034); put<u32>(chained, command + 4, 16);
    put<u32>(chained, command + 8, 0x480); put<u32>(chained, command + 12, 0x80);
    put<u32>(chained, 0x484, 28); put<u32>(chained, 0x488, 72); put<u32>(chained, 0x48c, 76);
    put<u32>(chained, 0x490, 1); put<u32>(chained, 0x494, 1); // one import format1.
    put<u32>(chained, 0x49c, 2); put<u32>(chained, 0x4a0, 12); // segment count and first starts record.
    put<u32>(chained, 0x4a8, 24); put<u16>(chained, 0x4ac, 0x1000); put<u16>(chained, 0x4ae, 6);
    put<u16>(chained, 0x4bc, 1); put<u16>(chained, 0x4be, 0x2e0);
    put<u32>(chained, 0x4c8, 1); text(chained, 0x4cc, "_puts");
    put<u64>(chained, 0x2e0, 0x200 | (u64{2} << 51)); put<u64>(chained, 0x2e8, u64{1} << 63);
    expect(image.load(view(chained)).ok() && image.relocations().size() == 2, "offset-format chained rebase/bind parsed");
    expect(image.resolvePointer(0x1000002e0, &target) && target == 0x100000200, "encoded chained offset resolves preferred VA");
    expect(!image.resolvePointer(0x1000002e8, &target), "encoded imported chain never becomes fake target");
    put<u16>(chained, 0x4ae, 99);
    expect(image.load(view(chained)).ok() && image.relocations().empty() && !image.resolvePointer(0x1000002e0, &target), "unsupported chained format fails closed for encoded pointers");
    // Universal selection keeps original-container file offsets for patches.
    std::vector<u8> universal(0x2600, 0); put<u32>(universal, 0, 0xcafebabe); put<u32>(universal, 4, 2);
    put<u32>(universal, 8, 0x01000007); put<u32>(universal, 16, 0x1000); put<u32>(universal, 20, fixture.size()); put<u32>(universal, 24, 12);
    put<u32>(universal, 28, 0x0100000c); put<u32>(universal, 36, 0x2000); put<u32>(universal, 40, fixture.size()); put<u32>(universal, 44, 12);
    std::memcpy(universal.data() + 0x1000, fixture.data(), fixture.size()); const auto arm = macho(Arch::kAArch64);
    std::memcpy(universal.data() + 0x2000, arm.data(), arm.size());
    expect(image.load(view(universal)).ok() && image.arch() == Arch::kX86_64, "universal default selects first supported table slice");
    u64 fileOffset = 0; expect(image.fileOffsetAt(image.entryPoint(), 1, &fileOffset) && fileOffset == 0x1200, "fat x64 patch offset is whole-container offset");
    expect(image.loadMachOSlice(view(universal), Arch::kAArch64).ok() && image.fileOffsetAt(image.entryPoint(), 4, &fileOffset) && fileOffset == 0x2200, "explicit fat slice selection preserves ARM patch offsets");
    put<u32>(universal, 36, 0x1000); expect(!image.load(view(universal)).ok(), "overlapping fat slices rejected");
    // Minimal thin32 i386 executable (no host ABI structs).
    std::vector<u8> narrow(0x300, 0); put<u32>(narrow, 0, 0xfeedface); put<u32>(narrow, 4, 7); put<u32>(narrow, 12, 2);
    put<u32>(narrow, 16, 2); put<u32>(narrow, 20, 148); size_t at = 28;
    put<u32>(narrow, at, 1); put<u32>(narrow, at + 4, 124); text(narrow, at + 8, "__TEXT");
    put<u32>(narrow, at + 24, 0x1000); put<u32>(narrow, at + 28, narrow.size()); put<u32>(narrow, at + 36, narrow.size());
    put<u32>(narrow, at + 40, 5); put<u32>(narrow, at + 44, 5); put<u32>(narrow, at + 48, 1);
    text(narrow, at + 56, "__text"); text(narrow, at + 72, "__TEXT"); put<u32>(narrow, at + 88, 0x1200);
    put<u32>(narrow, at + 92, 0x20); put<u32>(narrow, at + 96, 0x200); put<u32>(narrow, at + 112, 0x80000400);
    at += 124; put<u32>(narrow, at, 0x80000028); put<u32>(narrow, at + 4, 24); put<u64>(narrow, at + 8, 0x200); narrow[0x200] = 0xc3;
    expect(image.load(view(narrow)).ok() && image.arch() == Arch::kX86_32 && image.pointerSize() == 4 && std::string(image.formatName()) == "Mach-O32" && image.entryPoint() == 0x1200, "thin32 i386 loaded with exact pointer width and name");
}

void rawTests() {
    std::vector<u8> bytes{0xc0, 0x03, 0x5f, 0xd6, 0xc3};
    ElfImage image;
    expect(!image.load(view(bytes)).ok(), "unknown bytes require explicit raw import");
    expect(image.loadRaw(view(bytes), Arch::kAArch64, 0x1000, 0x1000).ok() &&
           image.format() == ImageFormat::kRaw && image.entryPoint() == 0x1000, "explicit raw mapping");
    u64 offset = 1;
    expect(image.fileOffsetAt(0x1000, 4, &offset) && offset == 0, "raw file offset mapping");
    expect(!image.loadRaw(view(bytes), Arch::kAArch64, 0x1000, 0x1001).ok(), "unaligned raw ARM entry rejected");
    expect(!image.loadRaw(view(bytes), Arch::kX86_64, 0x1000, 0x2000).ok(), "raw entry outside mapping rejected");
    expect(!image.loadRaw(view(bytes), Arch::kUnknown, 0, 0).ok(), "raw architecture must be explicit");
    expect(!image.loadRaw(view(bytes), Arch::kX86_64, std::numeric_limits<Address>::max() - 2,
                         std::numeric_limits<Address>::max() - 2).ok(), "raw mapping overflow rejected");
    expect(!image.loadRaw({}, Arch::kX86_64, 0, 0).ok(), "empty raw import rejected");
}

// The address space is the last gate every size, offset and virtual range passes
// through, so its own limits are exercised directly instead of only through a
// container that happens to be malformed.
void memoryMapTests() {
    const u8 four[] = {0x11, 0x22, 0x33, 0x44};
    MemoryMap map;
    expect(map.addSegment(0x1000, 0x10, ByteView(four, sizeof(four)), kMemRead | kMemExec, "code"),
           "file-backed range is accepted");
    expect(!map.addSegment(0x1000, 0, ByteView{}, kMemRead, "empty"), "zero size is rejected");
    expect(!map.addSegment(std::numeric_limits<Address>::max() - 3, 0x10, ByteView{}, kMemRead, "wrap"),
           "wrapping range is rejected");
    expect(!map.addSegment(0x1000, std::numeric_limits<Address>::max(), ByteView{}, kMemRead, "huge"),
           "range wrapping past the top is rejected");
    map.addSegment(0x2000, 0x10, ByteView{}, kMemRead | kMemWrite, "bss");
    map.finalize();
    expect(map.segments().size() == 2 && !map.hasOverlaps() && map.minAddress() == 0x1000 &&
           map.maxAddress() == 0x2010, "rejected ranges leave the map ordered and bounded");

    // File-backed prefix, zero-filled tail, and a hard stop at the end.
    u64 word = ~u64{0};
    expect(map.read(0x1000, &word, sizeof(word)) && word == 0x44332211, "file bytes are read verbatim");
    u32 tail = ~u32{0};
    expect(map.read(0x100c, &tail, sizeof(tail)) && tail == 0, "mapped but unbacked bytes read as zero");
    expect(!map.read(0x100e, &word, sizeof(word)), "a read that leaves the segment fails");
    expect(map.viewAt(0x1000, 0x10).size() == sizeof(four), "view is clipped to file-backed content");
    std::string name;
    expect(map.viewAt(0x100e, 0x10).empty() && !map.readCString(0x100e, &name),
           "zero-fill exposes no view and no string");
    expect(!map.read(0x1010, &word, 1) && map.viewAt(0x1010, 1).empty(), "reads stop at the segment end");
    expect(map.isExecutable(0x1000) && !map.isExecutable(0x2000), "exec is per segment, not per map");
    expect(map.segments().back().writable() && !map.segments().back().executable(),
           "data segment carries write but not exec");

    // Overlap is a signal: kept, flagged, and still resolvable.
    MemoryMap overlapped;
    overlapped.addSegment(0x1000, 0x20, ByteView(four, sizeof(four)), kMemRead, "first");
    overlapped.addSegment(0x1008, 0x10, ByteView(four, sizeof(four)), kMemRead | kMemExec, "second");
    overlapped.finalize();
    expect(overlapped.hasOverlaps() && overlapped.segmentAt(0x1008) != nullptr,
           "overlapping segments are kept and flagged");

    // Short backing keeps the declared size but not the bytes.
    MemoryMap sparse;
    sparse.addSegment(0x3000, 0x100, ByteView(four, sizeof(four)), kMemRead, "short");
    sparse.finalize();
    expect(sparse.segments().size() == 1 && sparse.segments()[0].data.size() == sizeof(four) &&
           sparse.segments()[0].size == 0x100, "short backing is clipped to the smaller of the two");
}

std::vector<u8> elf64Base() {
    std::vector<u8> bytes(0x800, 0);
    elf::Ehdr header{};
    std::memcpy(header.ident, elf::kMagic, sizeof(elf::kMagic));
    header.ident[elf::kEiClass] = elf::kElfClass64;
    header.ident[elf::kEiData] = elf::kElfData2Lsb;
    header.ident[elf::kEiVersion] = 1;
    header.type = elf::kEtDyn;
    header.machine = elf::kEmX86_64;
    header.version = 1;
    header.entry = 0x1080;
    header.phoff = sizeof(elf::Ehdr);
    header.phentsize = sizeof(elf::Phdr);
    header.phnum = 2;
    header.shoff = 0x500;
    header.shentsize = sizeof(elf::Shdr);
    header.shnum = 3;
    header.shstrndx = 0;
    std::memcpy(bytes.data(), &header, sizeof(header));
    auto segment = [&](u64 index, u32 flags, u64 offset, Address address, u64 fileSize, u64 memorySize) {
        elf::Phdr record{};
        record.type = elf::kPtLoad;
        record.flags = flags;
        record.offset = offset;
        record.vaddr = address;
        record.filesz = fileSize;
        record.memsz = memorySize;
        record.align = 0x100;
        std::memcpy(bytes.data() + header.phoff + index * sizeof(record), &record, sizeof(record));
    };
    // Code with an 0x80-byte zero-fill tail, then data with no tail at all.
    segment(0, elf::kPfR | elf::kPfX, 0x200, 0x1000, 0x100, 0x180);
    segment(1, elf::kPfR | elf::kPfW, 0x300, 0x2000, 0x80, 0x80);
    bytes[0x280] = 0xc3;
    auto section = [&](u64 index, u32 name, u32 type, u64 flags, u64 address, u64 offset, u64 size) {
        elf::Shdr record{};
        record.name = name;
        record.type = type;
        record.flags = flags;
        record.addr = address;
        record.offset = offset;
        record.size = size;
        std::memcpy(bytes.data() + header.shoff + index * sizeof(record), &record, sizeof(record));
    };
    section(0, 1, elf::kShtStrTab, 0, 0, 0x700, 16);
    section(1, 7, elf::kShtProgBits, elf::kShfAlloc | elf::kShfExecInstr, 0x1000, 0x200, 0x100);
    section(2, 14, elf::kShtProgBits, elf::kShfAlloc | elf::kShfWrite, 0x2000, 0x300, 0x80);
    text(bytes, 0x700, "\0.text\0.data");
    return bytes;
}

bool warned(const ElfImage& image, const std::string& needle) {
    for (const std::string& message : image.warnings()) {
        if (message.find(needle) != std::string::npos) return true;
    }
    return false;
}

// Every size, offset and virtual range the ELF64 loader takes from the header is
// checked before use. These cases prove the checks fire and that what survives
// stays inside the file, the address space and its own permissions.
void elfFormatTests() {
    auto base = elf64Base();
    ElfImage image;
    Status status = image.load(view(base));
    expect(status.ok(), status.toString().c_str());
    expect(image.loaded() && image.memory().segments().size() == 2 && !image.memory().hasOverlaps(),
           "ELF64 base fixture maps two segments");
    expect(image.memory().isExecutable(0x1000) && !image.memory().isExecutable(0x2000),
           "code segment is executable, data segment is not");
    expect(image.memory().segments()[1].writable() && !image.memory().segments()[0].writable(),
           "segment flags carry write from p_flags only");
    u32 zero = 1;
    expect(image.memory().readInt(0x1100, &zero) && zero == 0, "zero-fill tail reads as zero");
    expect(image.memory().viewAt(0x1100, 4).empty(), "zero-fill tail exposes no file view");
    u64 fileOffset = 0;
    expect(!image.fileOffsetAt(0x1100, 1, &fileOffset), "zero-fill tail has no file offset");
    expect(image.memory().read(0x117f, &zero, 1) && !image.memory().read(0x1180, &zero, 1),
           "zero-fill still stops at the declared end of memory");
    const u8 replacement[] = {0x90};
    expect(image.applyPatch(0x1080, ByteView(replacement, 1)).ok(), "code bytes are patchable");
    expect(!image.applyPatch(0x1100, ByteView(replacement, 1)).ok(), "zero-fill tail is not patchable");
    expect(image.fileOffsetAt(0x1080, 1, &fileOffset) && fileOffset == 0x280, "entry keeps its file offset");
    image.resetPatches();

    // Truncated header and truncated tables.
    expect(!image.load(ByteView(base.data(), sizeof(elf::Ehdr) - 1)).ok() && !image.loaded(),
           "header shorter than an ELF64 header is a truncation");
    expect(image.load(ByteView(base.data(), 0)).code() == ErrorCode::kTruncated, "empty input is a truncation");
    auto headerOf = [](std::vector<u8>* bytes, elf::Ehdr* header) {
        std::memcpy(header, bytes->data(), sizeof(*header));
    };
    auto storeHeader = [](std::vector<u8>* bytes, const elf::Ehdr& header) {
        std::memcpy(bytes->data(), &header, sizeof(header));
    };
    auto segmentOf = [](std::vector<u8>* bytes, u64 index, elf::Phdr* record) {
        std::memcpy(record, bytes->data() + sizeof(elf::Ehdr) + index * sizeof(*record), sizeof(*record));
    };
    auto storeSegment = [](std::vector<u8>* bytes, u64 index, const elf::Phdr& record) {
        std::memcpy(bytes->data() + sizeof(elf::Ehdr) + index * sizeof(record), &record, sizeof(record));
    };
    auto sectionOf = [](std::vector<u8>* bytes, u64 index, elf::Shdr* record) {
        std::memcpy(record, bytes->data() + 0x500 + index * sizeof(*record), sizeof(*record));
    };
    auto storeSection = [](std::vector<u8>* bytes, u64 index, const elf::Shdr& record) {
        std::memcpy(bytes->data() + 0x500 + index * sizeof(record), &record, sizeof(record));
    };
    {
        auto bytes = base;
        elf::Ehdr header{};
        headerOf(&bytes, &header);
        header.phnum = 0xffff;
        storeHeader(&bytes, header);
        expect(image.load(view(bytes)).ok() && warned(image, "program header table is truncated"),
               "declared segment count past the file warns once and keeps the readable prefix");
    }
    {
        auto bytes = base;
        elf::Ehdr header{};
        headerOf(&bytes, &header);
        header.phoff = std::numeric_limits<u64>::max() - 0xf;
        storeHeader(&bytes, header);
        expect(image.load(view(bytes)).ok() && warned(image, "program header table is truncated") &&
               image.memory().segments().size() == 2, "phoff past the file falls back to sections");
    }
    {
        auto bytes = base;
        elf::Ehdr header{};
        headerOf(&bytes, &header);
        header.phoff = std::numeric_limits<u64>::max() - 0xf;
        header.shnum = 0;
        storeHeader(&bytes, header);
        expect(!image.load(view(bytes)).ok() && !image.loaded(),
               "no readable segment or section table cannot publish an image");
    }
    {
        auto bytes = base;
        elf::Ehdr header{};
        headerOf(&bytes, &header);
        header.shoff = std::numeric_limits<u64>::max() - 0xf;
        storeHeader(&bytes, header);
        expect(image.load(view(bytes)).ok() && warned(image, "section header table is truncated"),
               "shoff past the file costs the section table, not the segments");
    }

    // Overflowing p_filesz and oversized p_memsz.
    {
        auto bytes = base;
        elf::Phdr record{};
        segmentOf(&bytes, 0, &record);
        record.filesz = 0x1000;
        storeSegment(&bytes, 0, record);
        expect(image.load(view(bytes)).ok() && warned(image, "claims more file bytes than the file contains"),
               "p_filesz past the file warns and clamps the backing view");
        expect(image.memory().segments().size() == 2 && image.memory().viewAt(0x1000, 4).size() == 4,
               "clamped segment still maps the bytes that exist");
    }
    {
        auto bytes = base;
        elf::Phdr record{};
        segmentOf(&bytes, 0, &record);
        record.filesz = 0x200;
        storeSegment(&bytes, 0, record);
        expect(image.load(view(bytes)).ok() && warned(image, "claims more file bytes than memory"),
               "p_filesz larger than p_memsz is reported");
        expect(image.memory().segments()[0].data.size() == 0x180, "memory size bounds the backing view");
    }

    // Virtual ranges that leave the address space or the file.
    {
        auto bytes = base;
        elf::Phdr record{};
        segmentOf(&bytes, 0, &record);
        record.vaddr = std::numeric_limits<Address>::max() - 0x10;
        storeSegment(&bytes, 0, record);
        expect(image.load(view(bytes)).ok() && warned(image, "wrapping the address space") &&
               image.memory().segments().size() == 1, "wrapping p_vaddr+p_memsz drops the segment");
    }
    {
        auto bytes = base;
        elf::Phdr record{};
        segmentOf(&bytes, 0, &record);
        record.offset = 0x900;              // Past the end of the file.
        record.vaddr = 0x1800;
        record.filesz = 0x40;
        record.memsz = 0x40;
        storeSegment(&bytes, 0, record);
        expect(image.load(view(bytes)).ok() && warned(image, "claims more file bytes than the file contains"),
               "segment wholly past the file warns");
        expect(image.memory().isExecutable(0x1800) && image.memory().viewAt(0x1800, 4).empty() &&
               image.memory().read(0x1800, &zero, 1) && zero == 0,
               "an unbacked executable segment stays mapped and reads as zero");
    }

    // Alignment congruence and permissions of the entry point.
    {
        auto bytes = base;
        elf::Phdr record{};
        segmentOf(&bytes, 0, &record);
        record.align = 0x30;
        storeSegment(&bytes, 0, record);
        expect(image.load(view(bytes)).ok() && warned(image, "p_align"), "non power-of-two p_align is reported");
    }
    {
        auto bytes = base;
        elf::Phdr record{};
        segmentOf(&bytes, 0, &record);
        record.offset = 0x210;
        storeSegment(&bytes, 0, record);
        expect(image.load(view(bytes)).ok() && warned(image, "p_align"), "p_vaddr/p_offset congruence is reported");
        expect(image.memory().isExecutable(0x1000), "an incongruent segment is mapped as declared");
    }
    {
        auto bytes = base;
        elf::Ehdr header{};
        headerOf(&bytes, &header);
        header.entry = 0x2000;              // Data segment: mapped, not executable.
        storeHeader(&bytes, header);
        expect(image.load(view(bytes)).ok() && warned(image, "non-executable memory") &&
               !image.memory().isExecutable(image.entryPoint()),
               "entry in data memory is reported and kept");
    }
    {
        auto bytes = base;
        elf::Ehdr header{};
        headerOf(&bytes, &header);
        header.entry = 0x9000;              // Past every segment.
        storeHeader(&bytes, header);
        expect(image.load(view(bytes)).ok() && warned(image, "not mapped by any segment"),
               "unmapped entry is reported");
    }
    {
        auto bytes = base;
        elf::Ehdr header{};
        headerOf(&bytes, &header);
        header.entry = 0;
        storeHeader(&bytes, header);
        expect(image.load(view(bytes)).ok() && !warned(image, "entry point"),
               "a zero entry (shared library) is not a complaint");
    }

    // Section-table fallback: only file-backed sections may become memory.
    {
        auto bytes = base;
        elf::Ehdr header{};
        headerOf(&bytes, &header);
        header.phnum = 0;
        storeHeader(&bytes, header);
        elf::Shdr record{};
        sectionOf(&bytes, 1, &record);
        record.offset = 0x7f0;
        record.size = 0x100;                // Runs past the end of the file.
        storeSection(&bytes, 1, record);
        expect(image.load(view(bytes)).ok() && warned(image, "is not used as memory layout"),
               "truncated section does not become address space");
        expect(image.memory().segments().size() == 1, "the intact section still provides layout");
    }
    {
        auto bytes = base;
        elf::Ehdr header{};
        headerOf(&bytes, &header);
        header.phnum = 0;
        storeHeader(&bytes, header);
        for (u64 index : {u64{1}, u64{2}}) {
            elf::Shdr record{};
            sectionOf(&bytes, index, &record);
            record.offset = 0x7f0;
            record.size = 0x100;
            storeSection(&bytes, index, record);
        }
        expect(!image.load(view(bytes)).ok() && !image.loaded(),
               "an image whose only sections are truncated is rejected");
    }

    // Truncation sweep: no prefix may publish a half-parsed image.
    for (size_t length = 0; length < base.size(); ++length) {
        ElfImage prefix;
        const Status ignored = prefix.load(ByteView(base.data(), length));
        (void)ignored;
        expect(!ignored.ok() || prefix.loaded(), "ELF64 prefix never publishes incomplete success");
    }
}

void elfPatchTests() {
    std::vector<u8> bytes(0x500, 0);
    elf::Ehdr header{};
    std::memcpy(header.ident, elf::kMagic, sizeof(elf::kMagic));
    header.ident[elf::kEiClass] = elf::kElfClass64;
    header.ident[elf::kEiData] = elf::kElfData2Lsb;
    header.machine = elf::kEmX86_64;
    header.type = elf::kEtDyn;
    header.entry = 0x1100;
    header.phoff = sizeof(header);
    header.phentsize = sizeof(elf::Phdr);
    header.phnum = 1;
    header.shoff = 0x300;
    header.shentsize = sizeof(elf::Shdr);
    header.shnum = 2;
    std::memcpy(bytes.data(), &header, sizeof(header));
    elf::Phdr segment{};
    segment.type = elf::kPtLoad;
    segment.flags = elf::kPfR | elf::kPfX;
    segment.vaddr = 0x1000;
    segment.filesz = bytes.size();
    segment.memsz = 0x580;
    std::memcpy(bytes.data() + header.phoff, &segment, sizeof(segment));
    elf::Shdr relocationSection{};
    relocationSection.type = elf::kShtRela;
    relocationSection.offset = 0x400;
    relocationSection.size = sizeof(elf::Rela);
    relocationSection.entsize = sizeof(elf::Rela);
    std::memcpy(bytes.data() + 0x300 + sizeof(elf::Shdr), &relocationSection, sizeof(relocationSection));
    elf::Rela relocation{};
    relocation.offset = 0x1200;
    relocation.info = elf::kRX86_64Relative;
    relocation.addend = 0x1100;
    std::memcpy(bytes.data() + 0x400, &relocation, sizeof(relocation));
    bytes[0x100] = 0xc3;
    ElfImage image;
    expect(image.load(view(bytes)).ok() && image.format() == ImageFormat::kElf64, "ELF64 semantics preserved");
    Address pointer = 0;
    expect(image.resolvePointer(0x1200, &pointer) && pointer == 0x1100, "original ELF relative relocation resolved");
    const Address replacement = 0x1300;
    expect(image.applyPatch(0x1200, ByteView(reinterpret_cast<const u8*>(&replacement), sizeof(replacement))).ok(), "ELF pointer patch applied");
    expect(image.resolvePointer(0x1200, &pointer) && pointer == replacement, "patched pointer overrides stale relocation addend");
    image.resetPatches();
    expect(image.resolvePointer(0x1200, &pointer) && pointer == 0x1100, "reset restores ELF relocation resolution");
    header.phnum = 2;
    std::memcpy(bytes.data(), &header, sizeof(header));
    segment.vaddr = 0x1100;
    segment.offset = 0x100;
    segment.filesz = 0x100;
    segment.memsz = 0x100;
    std::memcpy(bytes.data() + header.phoff + header.phentsize, &segment, sizeof(segment));
    expect(image.load(view(bytes)).ok() && image.memory().hasOverlaps(), "ELF overlapping segments remain analysable");
    const u8 one[] = {0x90};
    expect(!image.applyPatch(0x1100, ByteView(one, 1)).ok(), "ambiguous overlapping mapping cannot be patched");
}
// The first segment covers file offset 0, so the header, its table-of-tables
// and the parsed tables are all reachable by a patch — the layout of every real
// library, and the layout in which "patched bytes" and "parsed metadata" can be
// confused.
std::vector<u8> mappedHeaderFixture() {
    std::vector<u8> bytes(0x600, 0);
    elf::Ehdr header{};
    std::memcpy(header.ident, elf::kMagic, sizeof(elf::kMagic));
    header.ident[elf::kEiClass] = elf::kElfClass64;
    header.ident[elf::kEiData] = elf::kElfData2Lsb;
    header.machine = elf::kEmX86_64;
    header.type = elf::kEtDyn;
    header.entry = 0x1100;
    header.phoff = sizeof(header);
    header.phentsize = sizeof(elf::Phdr);
    header.phnum = 1;
    header.shoff = 0x400;
    header.shentsize = sizeof(elf::Shdr);
    header.shnum = 3;
    std::memcpy(bytes.data(), &header, sizeof(header));
    elf::Phdr segment{};
    segment.type = elf::kPtLoad;
    segment.flags = elf::kPfR | elf::kPfX;
    segment.vaddr = 0x1000;
    segment.filesz = bytes.size();
    segment.memsz = 0x700;
    std::memcpy(bytes.data() + header.phoff, &segment, sizeof(segment));
    auto section = [&](u64 index, u32 type, u64 flags, u64 address, u64 offset, u64 size) {
        elf::Shdr record{};
        record.type = type;
        record.flags = flags;
        record.addr = address;
        record.offset = offset;
        record.size = size;
        record.entsize = type == elf::kShtRela ? sizeof(elf::Rela) : 0;
        std::memcpy(bytes.data() + header.shoff + index * sizeof(record), &record, sizeof(record));
    };
    section(1, elf::kShtProgBits, elf::kShfAlloc | elf::kShfExecInstr, 0x1100, 0x100, 0x40);
    section(2, elf::kShtRela, elf::kShfAlloc, 0x1140, 0x140, sizeof(elf::Rela));
    elf::Rela relocation{};
    relocation.offset = 0x1200;
    relocation.info = elf::kRX86_64Relative;
    relocation.addend = 0x1100;
    std::memcpy(bytes.data() + 0x140, &relocation, sizeof(relocation));
    bytes[0x100] = 0xc3;
    return bytes;
}

bool marksRegion(const ElfImage& image, const std::string& needle) {
    for (const std::string& region : image.patchedMetadata()) {
        if (region.find(needle) != std::string::npos) return true;
    }
    return false;
}

bool coveredByMetadata(const std::vector<ContainerRegion>& regions, Address address) {
    for (const ContainerRegion& region : regions) {
        if (address >= region.start && address < region.end) return true;
    }
    return false;
}

// A patch changes mapped bytes. The parsed metadata of the original container is
// never re-read from those bytes, so the boundary has to be named instead of
// letting the loader state pose as a freshly parsed file.
void patchBoundaryTests() {
    auto bytes = mappedHeaderFixture();
    ElfImage image;
    expect(image.load(view(bytes)).ok(), "boundary fixture loads");
    const auto& regions = image.metadataRegions();
    expect(!regions.empty(), "container metadata regions are captured from the original file");
    bool sorted = true;
    for (size_t i = 1; i < regions.size(); ++i) {
        if (regions[i].start < regions[i - 1].start) sorted = false;
    }
    expect(sorted, "metadata regions are sorted for classification");
    bool headerRegion = false, tableRegion = false;
    for (const ContainerRegion& region : regions) {
        if (region.header && region.name == "ELF64 header") headerRegion = true;
        if (!region.header && region.name.rfind("relocation table", 0) == 0) tableRegion = true;
    }
    expect(headerRegion, "the ELF header is a header region");
    expect(tableRegion, "the relocation table is a table region");
    expect(!coveredByMetadata(regions, 0x1120) && !coveredByMetadata(regions, 0x1200),
           "code and data bytes are not metadata");

    const u8 one[] = {0xaa};
    // Negative pair 1: a code patch carries no metadata claim at all.
    expect(image.applyPatch(0x1120, ByteView(one, 1)).ok(), "code patch applies");
    expect(image.patchedMetadata().empty() && !image.patchedHeader(),
           "code patch marks no metadata stale");

    // Negative pair 2: a header patch is accepted, marked, and still not reported
    // as a re-parsed file — the loader values stay the original file's.
    expect(image.applyPatch(0x1018, ByteView(one, 1)).ok(), "header patch applies");
    expect(image.patchedHeader() && marksRegion(image, "ELF64 header"),
           "header patch is marked as a boundary");
    u8 entryByte = 0;
    expect(image.memory().read(0x1018, &entryByte, 1) && entryByte == 0xaa,
           "header overlay is visible in the mapped bytes");
    expect(image.entryPoint() == 0x1100, "loader entry point is still the original file's");

    // A section header entry is a table-of-tables patch and stays a header mark.
    ElfImage sectionTable;
    expect(sectionTable.load(view(bytes)).ok(), "boundary fixture reloads for a section header patch");
    expect(sectionTable.applyPatch(0x1404, ByteView(one, 1)).ok(), "section header patch applies");
    expect(sectionTable.patchedHeader() && marksRegion(sectionTable, "section header table"),
           "section header table patch names the stale table");

    // A table patch names the table and is not a header patch by itself.
    ElfImage table;
    expect(table.load(view(bytes)).ok(), "boundary fixture reloads for a table patch");
    expect(table.applyPatch(0x1148, ByteView(one, 1)).ok(), "table patch applies");
    expect(marksRegion(table, "relocation table") && !table.patchedHeader(),
           "table patch names the stale table without claiming a header change");

    // Boundary: one byte of a code/table seam is enough to stale the table.
    ElfImage edge;
    expect(edge.load(view(bytes)).ok(), "boundary fixture reloads for the seam case");
    const u8 two[] = {0xaa, 0xbb};
    expect(edge.applyPatch(0x113f, ByteView(two, 2)).ok(), "patch spanning the code/table seam applies");
    expect(marksRegion(edge, "relocation table"), "a patch touching one table byte marks the table");
    edge.resetPatches();
    expect(edge.patchedMetadata().empty() && !edge.patchedHeader(), "reset clears the boundary marks");
}

// Regions nest in real containers: `.debug_*` inside __LINKEDIT, or a header
// range that spans the tables behind it. Sorting by start says nothing about the
// ends, so a nested short region must not hide the long one that covers a patch.
void nestedRegionTests() {
    const std::vector<ContainerRegion> regions{
        {0x1000, 0x2000, "outer header", true},
        {0x1040, 0x1080, "inner table", false},
        {0x1100, 0x1140, "second table", false},
        {0x3000, 0x3010, "far table", false}};
    const auto outerOnly = classifyPatch(regions, 0x1800, 4);
    expect(outerOnly.header && outerOnly.regions == std::vector<std::string>{"outer header"},
           "a patch behind nested regions still marks the region that covers it");
    const auto both = classifyPatch(regions, 0x1050, 1);
    expect(both.header && both.regions == std::vector<std::string>({"outer header", "inner table"}),
           "a patch inside a nested region marks both");
    expect(!classifyPatch(regions, 0x2000, 0x1000).metadata(),
           "the gap between regions stays unmarked");
    expect(!classifyPatch(regions, 0x3010, 1).metadata(), "region ends are exclusive");
    expect(classifyPatch(regions, 0x3000, 1).regions == std::vector<std::string>{"far table"},
           "a region after nested ones is found");
}

// ELF32 has different header offsets from ELF64; its header and both tables are
// the same boundary.
void patchBoundaryElf32Tests() {
    std::vector<u8> bytes(0x600, 0);
    std::memcpy(bytes.data(), elf::kMagic, sizeof(elf::kMagic));
    bytes[elf::kEiClass] = 1;
    bytes[elf::kEiData] = elf::kElfData2Lsb;
    bytes[6] = 1;
    put<u16>(bytes, 0x10, elf::kEtDyn);
    put<u16>(bytes, 0x12, 3);
    put<u32>(bytes, 0x14, 1);
    put<u32>(bytes, 0x18, 0x1100);
    put<u32>(bytes, 0x1c, 0x34);
    put<u32>(bytes, 0x20, 0x400);
    put<u16>(bytes, 0x28, 0x34);
    put<u16>(bytes, 0x2a, 32);
    put<u16>(bytes, 0x2c, 1);
    put<u16>(bytes, 0x2e, 40);
    put<u16>(bytes, 0x30, 2);
    put<u32>(bytes, 0x34, elf::kPtLoad);
    put<u32>(bytes, 0x3c, 0x1000);
    put<u32>(bytes, 0x44, 0x600);
    put<u32>(bytes, 0x48, 0x600);
    put<u32>(bytes, 0x4c, elf::kPfR | elf::kPfX);
    put<u32>(bytes, 0x42c, elf::kShtProgBits);
    put<u32>(bytes, 0x430, elf::kShfAlloc | elf::kShfExecInstr);
    put<u32>(bytes, 0x434, 0x1100);
    put<u32>(bytes, 0x438, 0x100);
    put<u32>(bytes, 0x43c, 0x40);
    bytes[0x100] = 0xc3;
    const u8 one[] = {0xaa};
    const struct { Address address; const char* name; } headers[] = {
        {0x1018, "ELF32 header"}, {0x1033, "ELF32 header"},
        {0x1034, "program header table"}, {0x1053, "program header table"},
        {0x1400, "section header table"}, {0x144f, "section header table"}};
    for (const auto& item : headers) {
        ElfImage image;
        expect(image.load(view(bytes)).ok() && image.format() == ImageFormat::kElf32,
               "ELF32 boundary fixture loads");
        expect(image.applyPatch(item.address, ByteView(one, 1)).ok(), "ELF32 header patch applies");
        expect(image.patchedHeader() && marksRegion(image, item.name),
               "ELF32 header patch is marked as a boundary");
        expect(image.entryPoint() == 0x1100, "ELF32 entry point is still the original file's");
    }
    for (Address address : {Address{0x1054}, Address{0x1110}, Address{0x1450}}) {
        ElfImage image;
        expect(image.load(view(bytes)).ok() && image.applyPatch(address, ByteView(one, 1)).ok(),
               "ELF32 non-metadata patch applies");
        expect(!image.patchedHeader() && image.patchedMetadata().empty(),
               "ELF32 bytes outside the header and tables stay unmarked");
    }
}

// The mark must be recomputed from the persisted patch list on reopen, and it
// must reach the surface a user reads load results from.
void patchBoundarySessionTests() {
    struct OwnedFiles {
        std::vector<std::string> paths;
        ~OwnedFiles(){for(const auto& path:paths){unlink(path.c_str());unlink((path+".analysis").c_str());}}
        std::string fresh(bool absent=false){std::string path="/private/tmp/mint-patch-boundary-XXXXXX";const int fd=mkstemp(path.data());expect(fd>=0,"create owned patch-boundary fixture");if(fd<0)return {};close(fd);paths.push_back(path);if(absent)unlink(path.c_str());return path;}
    } files;
    const auto fixture = mappedHeaderFixture();
    const auto input = files.fresh(), tableProject = files.fresh(true), codeProject = files.fresh(true);
    const auto headerProject = files.fresh(true);
    if (input.empty() || tableProject.empty() || codeProject.empty() || headerProject.empty()) return;
    {
        std::ofstream output(input, std::ios::binary);
        output.write(reinterpret_cast<const char*>(fixture.data()), fixture.size());
        expect(output.good(), "write owned patch-boundary fixture");
    }
    {
        Session session;
        const auto opened = session.openPath(input);
        expect(opened.ok(), opened.toString().c_str());
        if (!opened.ok()) return;
        expect(session.attachProject(tableProject).ok() && session.analyze().ok(),
               "attach and analyze patch-boundary project");
        expect(session.editAnnotation(0x1148, "patch", "aa").ok(), "table patch is recorded");
        const auto summary = session.memoryBlocksText();
        expect(summary.find("not re-read") != std::string::npos &&
               summary.find("relocation table") != std::string::npos,
               "load results name the stale table");
    }
    {
        Session reopened;
        expect(reopened.openPath(input).ok() && reopened.attachProject(tableProject).ok(),
               "reopen patch-boundary project");
        expect(reopened.memoryBlocksText().find("relocation table") != std::string::npos,
               "stale-table marking survives reopen");
    }
    {
        // Negative pair: a code-only overlay keeps load results clean.
        Session session;
        expect(session.openPath(input).ok() && session.attachProject(codeProject).ok() &&
               session.analyze().ok(), "attach code-only overlay project");
        expect(session.editAnnotation(0x1120, "patch", "aa").ok(), "code patch is recorded");
        expect(session.memoryBlocksText().find("not re-read") == std::string::npos,
               "code-only patch leaves load results unmarked");
    }
    {
        // A header patch arrives in load results as a boundary, not as a new
        // entry point or segment layout.
        Session session;
        expect(session.openPath(input).ok() && session.attachProject(headerProject).ok() &&
               session.analyze().ok(), "attach header overlay project");
        expect(session.editAnnotation(0x1018, "patch", "aa").ok(), "header patch is recorded");
        const auto summary = session.memoryBlocksText();
        expect(summary.find("Header patch:") != std::string::npos &&
               summary.find("ELF64 header") != std::string::npos,
               "load results mark the header as a boundary");
        expect(session.image().entryPoint() == 0x1100,
               "patched header never rewrites the parsed entry point");
    }
}
void selectedMachOSessionTests() {
    struct OwnedFiles {
        std::vector<std::string> paths;
        ~OwnedFiles(){for(const auto& path:paths){unlink(path.c_str());unlink((path+".analysis").c_str());}}
        std::string fresh(bool absent=false){std::string path="/private/tmp/mint-macho-session-XXXXXX";const int fd=mkstemp(path.data());expect(fd>=0,"create owned Mach-O workflow fixture");if(fd<0)return {};close(fd);paths.push_back(path);if(absent)unlink(path.c_str());return path;}
    } files;
    const auto x86=macho(Arch::kX86_64);auto arm=macho(Arch::kAArch64);put<u32>(arm,0x200,0xd28000e0);put<u32>(arm,0x204,0xd65f03c0);
    std::vector<u8> universal(0x2600,0);put<u32>(universal,0,0xcafebabe);put<u32>(universal,4,2);
    put<u32>(universal,8,0x01000007);put<u32>(universal,16,0x1000);put<u32>(universal,20,x86.size());put<u32>(universal,24,12);
    put<u32>(universal,28,0x0100000c);put<u32>(universal,36,0x2000);put<u32>(universal,40,arm.size());put<u32>(universal,44,12);
    std::copy(x86.begin(),x86.end(),universal.begin()+0x1000);std::copy(arm.begin(),arm.end(),universal.begin()+0x2000);
    const auto input=files.fresh(),project=files.fresh(true),exported=files.fresh(true);if(input.empty()||project.empty()||exported.empty())return;
    {std::ofstream output(input,std::ios::binary);output.write(reinterpret_cast<const char*>(universal.data()),universal.size());expect(output.good(),"write owned fat Mach-O fixture");}
    const Address entry=0x100000200;std::string assembled;
    {Session selected;const auto opened=selected.openMachOPath(input,Arch::kAArch64);expect(opened.ok(),opened.toString().c_str());if(!opened.ok())return;
        expect(selected.image().arch()==Arch::kAArch64,"Session explicitly selects nonfirst fat slice");u64 offset=0;expect(selected.image().fileOffsetAt(entry,4,&offset)&&offset==0x2200,"Session retains complete-container second-slice patch offset");
        expect(selected.attachProject(project).ok()&&selected.analyze().ok(),"attach and analyze persistent explicitly selected slice");
        expect(selected.editAnnotation(entry,"name","selected_arm_entry").ok()&&selected.editAnnotation(entry,"comment","nonfirst slice persisted").ok()&&selected.defineType("FatSlicePacket=struct{tag:u32;length:u32}").ok(),"selected slice records real Program annotations and types");
        expect(selected.assembleAt(entry,"mov x0,9",true,&assembled).ok()&&selected.exportPatchedCopy(exported).ok(),"selected ARM assembler patch exports complete fat container");
    }
    {Session reopened;expect(reopened.openMachOPath(input,Arch::kAArch64).ok()&&reopened.attachProject(project).ok()&&reopened.analyze().ok(),"reopen explicit nonfirst slice and typed Program");expect(reopened.annotation(entry,"name")=="selected_arm_entry"&&reopened.annotation(entry,"comment")=="nonfirst slice persisted"&&reopened.typesCHeaderText().find("FatSlicePacket")!=std::string::npos&&!reopened.annotation(entry,"patch").empty(),"selected slice annotations/types/patch survive cold reopen");}
    {Session wrong;expect(wrong.openPath(input).ok()&&wrong.image().arch()==Arch::kX86_64&&!wrong.attachProject(project).ok(),"first-slice default cannot bind second-slice Program even at identical VA");}
    const auto read=[](const std::string& path){std::ifstream input(path,std::ios::binary);return std::vector<u8>(std::istreambuf_iterator<char>(input),std::istreambuf_iterator<char>());};
    auto expected=universal;put<u32>(expected,0x2200,0xd2800120);expect(read(exported)==expected,"export changes exact selected instruction bytes only; first slice/table/gaps untouched");expect(read(input)==universal,"selected-slice overlay never modifies original universal source");
    {Session patched;expect(patched.openMachOPath(exported,Arch::kAArch64).ok()&&patched.analyze().ok()&&patched.irTextFor(entry).find("9")!=std::string::npos,"exported whole container can reopen same explicit slice with changed IR");}
}
}  // namespace

/// 16-bit characters with the zero at their end.
std::vector<u8> wide(const std::u16string& text, ByteOrder order = ByteOrder::kLittle) {
    std::vector<u8> bytes;
    for (const char16_t unit : text + u'\0') {
        const u8 low = static_cast<u8>(unit), high = static_cast<u8>(unit >> 8);
        bytes.push_back(order == ByteOrder::kBig ? high : low);
        bytes.push_back(order == ByteOrder::kBig ? low : high);
    }
    return bytes;
}

void imageTextTests() {
    const auto mapped = [](const std::vector<u8>& bytes, ByteOrder order = ByteOrder::kLittle) {
        MemoryMap map;
        map.setByteOrder(order);
        // The loader fills the end of the segment with zeros.
        map.addSegment(0x1000, bytes.size() + 0x10, view(bytes), kMemRead, "data");
        map.finalize();
        return map;
    };
    const auto asBytes = [&](const std::string& text, size_t least = 4) {
        return byteTextAt(mapped(std::vector<u8>(text.c_str(), text.c_str() + text.size() + 1)), 0x1000, least).literal;
    };
    const auto asWide = [&](const std::u16string& text) { return wideTextAt(mapped(wide(text)), 0x1000).literal; };

    expect(asBytes("plain") == "\"plain\"" && asBytes("abc").empty() && asBytes("abc", 3) == "\"abc\"" && asBytes("", 1).empty() && asBytes("", 0) == "\"\"", "a text has at least the wanted length");
    expect(asBytes("a\tb\nc\r\\\"") == "\"a\\tb\\nc\\r\\\\\\\"\"", "characters with a meaning in C are escaped");
    expect(asBytes("\033[1mbold\033[0m") == "\"\\033[1mbold\\033[0m\"" && asBytes("\033bold").empty() && asBytes("bold\033").empty() && asBytes("bold\033(").empty() &&
           asWide(u"\u00a0\033[1mbold").empty(), "a text can color itself on a terminal, and nothing else starts with an escape");
    expect(asBytes("bell\a").empty() && asBytes("end\x7f").empty() && asBytes("\x80Text").empty() && asBytes("Text\xc0\xaf").empty() && asBytes("Text\xed\xa0\x80").empty() &&
           asBytes("Text\xf5\x80\x80\x80").empty() && asBytes("Text\xc2\x85").empty() && asBytes("Text\xd0").empty() && asBytes("Text\xe0\x80\xaf").empty(),
           "a byte that belongs to no character says that there is no text");
    expect(asBytes("Гра: €") == "\"Гра: €\"" && asBytes("Гра").empty() && asBytes("Гра", 3) == "\"Гра\"", "characters of UTF-8 are counted, not their bytes");
    expect(asBytes("left\xe2\x80\xaeright") == "\"left\\u202eright\"" && asBytes("cat \xf0\x9f\x90\x88") == "\"cat \\U0001f408\"" && asBytes("a\xc2\xa0 b") == "\"a\\u00a0 b\"",
           "characters that nobody can see or that turn the others around are escaped");
    const std::vector<u8> open = {'o', 'p', 'e', 'n'};
    expect(byteTextAt(mapped(open), 0x1000).literal.empty() && byteTextAt(mapped(open), 0x2000).literal.empty() && wideTextAt(mapped(open), 0x2000).literal.empty() &&
           byteTextAt(mapped(open), 0x1008).literal.empty(), "a text ends inside of the file");

    const std::string thousand(1000, 'x'), more = thousand + "yz";
    expect(asBytes(thousand) == "\"" + thousand + "\"" && asBytes(more) == "\"" + thousand + "\" /* and 2 more characters */", "a long text is cut and says so");
    expect(asWide(std::u16string(1001, u'x')) == "u\"" + thousand + "\" /* and 1 more characters */", "a long text of 16-bit characters is cut and says so");
    expect(!asBytes(std::string(65536, 'x')).empty() && asBytes(std::string(65537, 'x')).empty() && asWide(std::u16string(65537, u'x')).empty(), "one address is worth a bounded amount of work");
    expect(charactersOf("\"plain\"") == 5 && charactersOf("u\"\\n\\\\\\\"\\u202eГ\\U0001f408\"") == 6 && charactersOf("\"\\033[1m\"") == 4 && charactersOf(asBytes(more)) == 0 && charactersOf("") == 0, "the characters of a literal are counted");

    expect(asWide(u"Wide text\n") == "u\"Wide text\\n\"" && asWide(u"abc").empty() && asWide(u"").empty(), "16-bit characters make a text");
    expect(asWide(u"Гра: %d €") == "u\"Гра: %d €\"" && asWide(u"Größe: %d") == "u\"Größe: %d\"" && asWide(u"αβγδ ε") == "u\"αβγδ ε\"", "one more alphabet belongs to it");
    expect(asWide(u"Гра äöü").empty() && asWide(u"αβγ Гра").empty(), "two more alphabets do not");
    expect(asWide(u"\u00c0\u00c1\u00e9a").empty() && asWide(u"\u4e2d\u6587\u5b57\u7b26").empty() && asWide(u"text\u0007").empty() && asWide(u"text\xd83d\xdc08").empty(),
           "numbers without a letter of the alphabets are none");
    expect(asWide(u"\x20\x30\x40\x60").empty() && asWide(u"~}|{").empty() && asWide(u"\x20\x30\x40\x41\x35") == "u\" 0@A5\"", "numbers that only rise or fall are a table");
    expect(asWide(u"abcd") == "u\"abcd\"" && asWide(u"9876") == "u\"9876\"", "letters and digits in their order are a text");
    std::vector<u8> shifted = wide(u"shifted");
    shifted.insert(shifted.begin(), 0);
    expect(wideTextAt(mapped(shifted), 0x1001).literal.empty() && wideTextAt(mapped(wide(u"shifted")), 0x1002).literal == "u\"hifted\"", "16-bit characters stand at even addresses");
    std::vector<u8> endless = wide(u"endless");
    endless.resize(endless.size() - 2);
    expect(wideTextAt(mapped(endless), 0x1000).literal.empty(), "a text of 16-bit characters ends inside of the file, too");
    const std::vector<u8> big = wide(u"big end", ByteOrder::kBig);
    expect(wideTextAt(mapped(big, ByteOrder::kBig), 0x1000).literal == "u\"big end\"" && wideTextAt(mapped(big), 0x1000).literal.empty(), "the byte order of the image counts");

    // The list goes over all bytes once, and each text stands in it one time.
    std::vector<u8> all;
    const auto put = [&all](const std::vector<u8>& bytes) { all.insert(all.end(), bytes.begin(), bytes.end()); };
    const auto bytesOf = [](const std::string& text) { return std::vector<u8>(text.c_str(), text.c_str() + text.size() + 1); };
    put(bytesOf("first\nline"));               // 0x1000
    put({7, 7, 7});                            // 0x100b
    put(wide(u"wide one"));                    // 0x100e
    put(bytesOf("no\x01thing"));               // 0x1020, and only its end is a text
    put({0});
    put(bytesOf("Гра"));                       // 0x102a, too short
    put({0});
    put(wide(u"\x20\x30\x40\x60"));            // 0x1032, a table
    put(bytesOf(std::string(70000, 'x')));     // 0x103c
    put({'e', 'n', 'd', 's'});
    const MemoryMap map = mapped(all);
    std::vector<std::pair<Address, std::string>> found;
    forEachText(map, map.segments().front(), [&](Address at, const std::string& literal) { found.emplace_back(at, literal); });
    expect(found.size() == 4 && found[0] == std::make_pair(Address{0x1000}, std::string("\"first\\nline\"")) && found[1] == std::make_pair(Address{0x100e}, std::string("u\"wide one\"")) &&
           found[2] == std::make_pair(Address{0x1023}, std::string("\"thing\"")) && found[3].first == 0x103c && found[3].second.find("/* and 69000 more characters */") != std::string::npos,
           "the list holds every text once");
    // Without an end they are no texts. To find that out for every start takes hours.
    std::vector<u8> longRuns(4u << 20, 'x');
    longRuns.insert(longRuns.end(), {0xff, 0xff});
    for (size_t n = 0; n < (2u << 20); ++n) longRuns.insert(longRuns.end(), {0x36, 0x04});
    const MemoryMap runs = mapped(longRuns);
    found.clear();
    forEachText(runs, runs.segments().front(), [&](Address at, const std::string& literal) { found.emplace_back(at, literal); });
    expect(found.empty(), "a long run is read once");
    // Half of these letters have an accent.
    const std::vector<u8> accented = wide(u"\u00e9\u00e8\u00ea\u00ebtext");
    const MemoryMap accents = mapped(accented);
    forEachText(accents, accents.segments().front(), [&](Address at, const std::string& literal) { found.emplace_back(at, literal); });
    expect(found.empty(), "the end of what is no text of 16-bit characters is none either");
    expect(insideComment("a */ b /* c **/ d") == "a * / b /* c ** / d" && insideComment("*/*/") == "* /* /" && insideComment("plain") == "plain", "a text does not end the comment around it");
}

// Names of a file reach Java, and it takes only its own form of UTF-8.
void javaTextTests() {
    const auto read = [](const std::string& bytes, size_t left = std::string::npos) {
        size_t size = 0;
        const u32 character = utf8Character(reinterpret_cast<const u8*>(bytes.data()), std::min(left, bytes.size()), &size);
        return std::make_pair(character, size);
    };
    const auto one = [](u32 character, size_t size) { return std::make_pair(character, size); };
    for (const u32 character : {0x01u, 0x41u, 0x7fu, 0x80u, 0x7ffu, 0x800u, 0xd800u, 0xdfffu, 0xffffu, 0x10000u, 0x1f408u, 0x10ffffu}) {
        std::string text;
        appendUtf8(character, &text);
        const size_t size = character < 0x80 ? 1 : character < 0x800 ? 2 : character < 0x10000 ? 3 : 4;
        expect(text.size() == size && read(text) == one(character, size) && read(text + "\x80") == one(character, size), ("a character is read as it was written: " + std::to_string(character)).c_str());
        for (size_t less = 1; less < size; ++less) expect(read(text, less) == one(kNoCharacter, 1), ("a part of a character is none: " + std::to_string(character)).c_str());
    }
    expect(read("\xc0\x80") == one(0, 2) && read(std::string(1, '\0')) == one(0, 1), "a zero has two forms");
    for (const char* wrong : {"\x80", "\xbf", "\xc0\x81", "\xc1\xbf", "\xc3(", "\xe0\x80\x80", "\xe0\x9f\xbf", "\xe2(\xa1", "\xe2\x82(", "\xf0\x80\x80\x80", "\xf0\x8f\xbf\xbf", "\xf4\x90\x80\x80", "\xf5\x80\x80\x80", "\xff"})
        expect(read(wrong) == one(kNoCharacter, 1), "bytes that are no character");

    const std::string cat = "\xf0\x9f\x90\x88", halves = "\xed\xa0\xbd\xed\xb0\x88", zero("a\0b", 3), unknown = "\xef\xbf\xbd";
    expect(toJavaText("plain name") == "plain name" && toJavaText("Гра €") == "Гра €" && toJavaText("").empty(), "text that Java writes the same way stays");
    expect(toJavaText("a " + cat + ".") == "a " + halves + "." && fromJavaText("a " + halves + ".") == "a " + cat + ".", "a character above U+FFFF has two halves in Java");
    expect(toJavaText(halves) == halves && fromJavaText(cat) == cat, "the other form is kept");
    expect(toJavaText(zero) == "a\xc0\x80" "b" && fromJavaText("a\xc0\x80" "b") == "a\xc0\x80" "b", "a zero does not end the text");
    expect(toJavaText("\xff\xfe") == unknown + unknown && toJavaText("sub_\xe2\x82") == "sub_" + unknown + unknown && toJavaText("\xc3(") == unknown + "(", "bytes that are no character are replaced");
    expect(fromJavaText("\xed\xa0\xbd!") == "\xed\xa0\xbd!" && fromJavaText("\xed\xb0\x88\xed\xa0\xbd") == "\xed\xb0\x88\xed\xa0\xbd" &&
           fromJavaText("\xed\xa0\xbd" + halves) == "\xed\xa0\xbd" + cat, "a half alone stays as it is");

    expect(quotedText("say \"hi\"\n") == "\"say \\\"hi\\\"\\n\"" && quotedText("") == "\"\"" && quotedText("Гра") == "\"Гра\"", "a known text has any length");
    expect(quotedText("a " + halves) == "\"a \\U0001f408\"" && quotedText("\x01\x7f") == "\"\\u0001\\u007f\"" && quotedText("a\xc0\x80") == "\"a\\u0000\"" &&
           quotedText("\xed\xa0\xbd") == "\"\\ud83d\"" && quotedText("\xff") == "\"\\ufffd\"", "a known text can hold any character");
}

// Constants can lie in a segment with code, and only the section table tells the two apart (BLK-66).
void dataInCodeTests() {
    struct Part { u64 flags; Address start; u64 size; u32 type = elf::kShtProgBits; };
    constexpr u64 kData = elf::kShfAlloc, kCode = elf::kShfAlloc | elf::kShfExecInstr;
    // The addresses of the data between 0x1000 and 0x1200, as "1010-1020". The entry point is 0x1080.
    const auto found = [](const std::vector<Part>& parts, Address entry = 0x1080, Address called = 0, i64 tag = elf::kDtInit) {
        auto bytes = elf64Base();
        elf::Ehdr header{};
        std::memcpy(&header, bytes.data(), sizeof(header));
        header.shnum = static_cast<u16>(parts.size() + 1);
        header.entry = entry;
        if (called != 0) {
            // The dynamic table takes the place of the data.
            header.phnum = 3;
            elf::Phdr record{};
            record.type = elf::kPtDynamic; record.flags = elf::kPfR; record.offset = 0x300; record.vaddr = 0x2000; record.filesz = record.memsz = 32; record.align = 8;
            std::memcpy(bytes.data() + header.phoff + 2 * sizeof(record), &record, sizeof(record));
            put<u64>(bytes, 0x300, tag); put<u64>(bytes, 0x308, called);
        }
        std::memcpy(bytes.data(), &header, sizeof(header));
        for (size_t n = 0; n < parts.size(); ++n) {
            elf::Shdr record{};
            record.name = 7; record.type = parts[n].type; record.flags = parts[n].flags; record.addr = parts[n].start;
            record.offset = parts[n].start - 0x1000 + 0x200; record.size = parts[n].size;
            std::memcpy(bytes.data() + header.shoff + (n + 1) * sizeof(record), &record, sizeof(record));
        }
        ElfImage image;
        expect(image.load(view(bytes)).ok(), "sections in a segment with code load");
        expect(called == 0 || (tag == elf::kDtInit ? image.initializers() : image.finalizers()) == std::vector<Address>{called}, "what the loader calls is read");
        std::string shown, listed;
        for (Address at = 0x1000; at < 0x1200;) {
            if (!image.holdsData(at)) { ++at; continue; }
            const Address start = at;
            while (at < 0x1200 && image.holdsData(at)) { expect(!image.holdsCode(at), "data is no code"); ++at; }
            char text[40];
            std::snprintf(text, sizeof(text), "%s%x-%x", shown.empty() ? "" : " ", unsigned(start), unsigned(at));
            shown += text;
        }
        for (const MemorySegment& segment : image.dataSegments()) {
            if (segment.start >= 0x1200) { expect(segment.start == 0x2000 && segment.size == 0x80, "a segment without code is data as a whole"); continue; }
            char text[40];
            std::snprintf(text, sizeof(text), "%s%x-%x", listed.empty() ? "" : " ", unsigned(segment.start), unsigned(segment.end()));
            listed += text;
            expect(segment.data.size() == segment.size && segment.data.data() == bytes.data() + (segment.start - 0x1000 + 0x200), "its bytes are those of the file");
        }
        expect(shown == listed, "the parts and the addresses agree");
        expect(image.holdsData(0x2000) && !image.holdsData(0x9000) && !image.holdsCode(0x2000) && !image.holdsCode(0x9000) && image.holdsCode(0x1000) == !image.holdsData(0x1000), "other addresses");
        return shown;
    };
    const auto same = [](const std::string& actual, const char* wanted, const char* what) { expect(actual == wanted, (std::string(what) + ": " + actual + ", expected " + wanted).c_str()); };
    same(found({}), "", "no section");
    same(found({{kCode, 0x1000, 0x100}}), "", "only code");
    same(found({{kData, 0x1000, 0x40}, {kCode, 0x1040, 0xc0}}), "1000-1040", "constants in front of the code");
    same(found({{kCode, 0x1000, 0x90}, {kData, 0x1090, 0x70}}), "1090-1100", "constants behind it");
    same(found({{kData, 0x10c0, 0x20}, {kCode, 0x1020, 0xa0}, {kData, 0x1000, 0x20}}), "1000-1020 10c0-10e0", "in any order of the table");
    same(found({{kData, 0x1000, 0x20}, {kData, 0x1020, 0x20}, {kData, 0x1010, 0x8}, {kCode, 0x1040, 0x80}}), "1000-1040", "neighbours are one part");
    same(found({{kData, 0x1000, 0x20}}), "1000-1020", "what no section names stays code");
    same(found({{kCode, 0x1000, 0x100}, {kData, 0x1010, 0x20}}), "", "data inside a section with code");
    same(found({{kData, 0x1000, 0x50}, {kCode, 0x1040, 0x80}}), "", "data that reaches into code");
    same(found({{kCode, 0x1000, 0x50}, {kData, 0x1040, 0x20}}), "", "data that starts in code");
    same(found({{kCode, 0x1000, 0xf0}, {kCode, 0x1010, 0x10}, {kData, 0x1040, 0x20}}), "", "a small section inside a large one hides nothing");
    same(found({{0, 0x1000, 0x40}, {elf::kShfExecInstr, 0x1040, 0x40}}), "", "sections that are not loaded");
    same(found({{kData, 0x10f0, 0x40}}), "10f0-1100", "no more than the file has of the segment");
    same(found({{kData, 0x1100, 0x40}}), "", "no more than zeros");
    same(found({{kData, 0x1000, 0x40, elf::kShtNoBits}}), "", "a section without bytes");
    // A table of numbers is looked for in data only.
    for (const bool data : {false, true}) {
        auto bytes = elf64Base();
        const u8 box[] = {0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5};
        std::memcpy(bytes.data() + 0x210, box, sizeof(box));
        elf::Shdr record{};
        std::memcpy(&record, bytes.data() + 0x500 + sizeof(record), sizeof(record));
        record.flags = data ? kData : kCode; record.size = 0x40;
        std::memcpy(bytes.data() + 0x500 + sizeof(record), &record, sizeof(record));
        ElfImage image;
        expect(image.load(view(bytes)).ok(), "an image with a table loads");
        size_t tables = 0;
        for (const DetectorFinding& finding : runDetectors(image)) tables += finding.name == "AES S-box" && finding.address == 0x1010;
        expect(tables == (data ? 1u : 0u), "the table of AES is found next to the code and not inside of it");
    }
    // The loader calls these addresses whatever the table says.
    same(found({{kData, 0x1000, 0x100}}), "", "the entry point is in there");
    same(found({{kData, 0x1000, 0x100}}, 0), "1000-1100", "zero is no entry point");
    same(found({{kData, 0x1000, 0x20}, {kData, 0x1030, 0x50}}, 0x1080, 0x1030), "1000-1020", "an initializer is in one of them");
    same(found({{kData, 0x1000, 0x20}, {kData, 0x1030, 0x50}}, 0x1080, 0x1080), "1000-1020 1030-1080", "and here right behind it");
    same(found({{kData, 0x1000, 0x20}, {kData, 0x1030, 0x50}}, 0x1080, 0x101f, elf::kDtFini), "1030-1080", "a finalizer is in the other one");
    // Two segments with code side by side, and one at address zero of a file without an entry point.
    for (const Address base : {Address{0x1000}, Address{0}}) {
        auto bytes = elf64Base();
        elf::Ehdr header{};
        std::memcpy(&header, bytes.data(), sizeof(header));
        header.entry = 0;
        std::memcpy(bytes.data(), &header, sizeof(header));
        for (u64 n = 0; n < 2; ++n) {
            elf::Phdr segment{};
            segment.type = elf::kPtLoad; segment.flags = elf::kPfR | elf::kPfX; segment.offset = 0x200 + n * 0x100; segment.vaddr = base + n * 0x100;
            segment.filesz = segment.memsz = n == 0 ? 0x100 : 0x80; segment.align = 0x100;
            std::memcpy(bytes.data() + sizeof(header) + n * sizeof(segment), &segment, sizeof(segment));
            elf::Shdr section{};
            section.name = 7; section.type = elf::kShtProgBits; section.flags = kData; section.offset = n == 0 ? 0x200 : 0x300;
            section.addr = base + section.offset - 0x200; section.size = n == 0 ? 0x100 : 0x20;
            std::memcpy(bytes.data() + header.shoff + (n + 1) * sizeof(section), &section, sizeof(section));
        }
        ElfImage image;
        expect(image.load(view(bytes)).ok() && image.memory().segments().size() == 2, "two segments with code load");
        const auto parts = image.dataSegments();
        expect(parts.size() == 2 && parts[0].start == base && parts[0].size == 0x100 && parts[1].start == base + 0x100 && parts[1].size == 0x20 &&
               parts[0].data.size() == 0x100 && parts[1].data.size() == 0x20 && parts[1].data.data() == bytes.data() + 0x300, "each segment has its own part");
        expect(image.holdsData(base) && image.holdsData(base + 0xff) && image.holdsData(base + 0x100) && image.holdsData(base + 0x11f) && image.holdsCode(base + 0x120), "and all of them is data");
    }
}

int main(int argc, char** argv) {
    javaTextTests();
    peTests();
    machoTests();
    rawTests();
    memoryMapTests();
    imageTextTests();
    elfFormatTests();
    dataInCodeTests();
    elfPatchTests();
    patchBoundaryTests();
    nestedRegionTests();
    patchBoundaryElf32Tests();
    patchBoundarySessionTests();
    selectedMachOSessionTests();
    if (argc > 1) {
        std::ifstream input(argv[1], std::ios::binary | std::ios::ate);
        const std::streamoff length = input.tellg();
        expect(input && length > 0 && length < 512 * 1024 * 1024, "real input is readable and bounded");
        if (input && length > 0 && length < 512 * 1024 * 1024) {
            std::vector<u8> bytes(static_cast<size_t>(length));
            input.seekg(0);
            input.read(reinterpret_cast<char*>(bytes.data()), length);
            ElfImage image;
            const Status status = image.load(view(bytes));
            expect(status.ok(), status.toString().c_str());
            if (status.ok()) std::printf("real native input: %s %s, %zu blocks, %zu sections, %zu symbols\n",
                image.formatName(), archName(image.arch()), image.memory().segments().size(),
                image.sections().size(), image.symbols().size());
        }
    }
    std::printf("native loader contracts: %d checks, %d failures; truncated-prefix sweeps completed\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
