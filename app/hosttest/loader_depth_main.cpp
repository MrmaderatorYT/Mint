#include "mint/analysis/exception_metadata.h"
#include "mint/loader/elf_image.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

namespace {
using namespace mint;
size_t checks = 0;
void require(bool value, const char* description) {
    ++checks;
    if (!value) { std::cerr << "loader depth: " << description << '\n'; std::exit(1); }
}
template <typename T> void put(std::vector<u8>& bytes, size_t at, T value) {
    require(at <= bytes.size() && sizeof(T) <= bytes.size() - at, "fixture write bounds");
    std::memcpy(bytes.data() + at, &value, sizeof(T));
}
void text(std::vector<u8>& bytes, size_t at, const std::string& value) {
    require(at <= bytes.size() && value.size() + 1 <= bytes.size() - at, "fixture string bounds");
    std::memcpy(bytes.data() + at, value.c_str(), value.size() + 1);
}
ByteView view(const std::vector<u8>& bytes) { return ByteView(bytes.data(), bytes.size()); }
bool warning(const ElfImage& image, const std::string& needle) {
    return std::any_of(image.warnings().begin(), image.warnings().end(), [&](const auto& message) { return message.find(needle) != std::string::npos; });
}
constexpr Address machBase = 0x100000000;
constexpr Address peBase = 0x140000000;

std::vector<u8> mach(bool chained) {
    std::vector<u8> bytes(0x1400);
    put<u32>(bytes, 0, 0xfeedfacf); put<u32>(bytes, 4, 0x0100000c);
    put<u32>(bytes, 8, 2); put<u32>(bytes, 12, 2); put<u32>(bytes, 16, 4);
    put<u32>(bytes, 20, 424); put<u32>(bytes, 24, 0x200000);
    size_t at = 32;
    put<u32>(bytes, at, 0x19); put<u32>(bytes, at + 4, 312); text(bytes, at + 8, "__TEXT");
    put<u64>(bytes, at + 24, machBase); put<u64>(bytes, at + 32, 0x1000);
    put<u64>(bytes, at + 48, 0x1000); put<u32>(bytes, at + 56, 5); put<u32>(bytes, at + 60, 5); put<u32>(bytes, at + 64, 3);
    const auto section = [&](size_t index, const std::string& name, u32 offset, u32 size, u32 flags) {
        const size_t record = at + 72 + index * 80;
        text(bytes, record, name); text(bytes, record + 16, "__TEXT");
        put<u64>(bytes, record + 32, machBase + offset); put<u64>(bytes, record + 40, size);
        put<u32>(bytes, record + 48, offset); put<u32>(bytes, record + 64, flags);
    };
    section(0, "__text", 0x600, 0x80, 0x80000400);
    section(1, "__unwind_info", 0x800, 0x100, 0);
    section(2, "__gcc_except_tab", 0xa00, 0x40, 0);
    at += 312;
    put<u32>(bytes, at, 0x19); put<u32>(bytes, at + 4, 72); text(bytes, at + 8, "__LINKEDIT");
    put<u64>(bytes, at + 24, machBase + 0x2000); put<u64>(bytes, at + 32, 0x400);
    put<u64>(bytes, at + 40, 0x1000); put<u64>(bytes, at + 48, 0x400);
    put<u32>(bytes, at + 56, 1); put<u32>(bytes, at + 60, 1);
    at += 72;
    put<u32>(bytes, at, 0x80000028); put<u32>(bytes, at + 4, 24); put<u64>(bytes, at + 8, 0x600);
    at += 24;
    put<u32>(bytes, at, 0x80000034); put<u32>(bytes, at + 4, 16);
    put<u32>(bytes, at + 8, chained ? 0x1100 : 0); put<u32>(bytes, at + 12, chained ? 76 : 0);
    for (size_t code : {size_t{0x600}, size_t{0x620}, size_t{0x640}}) put<u32>(bytes, code, 0xd65f03c0);

    // Two-level regular compact-unwind page: one exact function, personality
    // index 1, a separate LSDA index and a mandatory terminal index entry.
    put<u32>(bytes, 0x800, 1); put<u32>(bytes, 0x804, 28); put<u32>(bytes, 0x808, 1);
    put<u32>(bytes, 0x80c, 32); put<u32>(bytes, 0x810, 1);
    put<u32>(bytes, 0x814, 36); put<u32>(bytes, 0x818, 2); put<u32>(bytes, 0x81c, 0x52000000);
    put<u32>(bytes, 0x820, 0x620);
    put<u32>(bytes, 0x824, 0x600); put<u32>(bytes, 0x828, 72); put<u32>(bytes, 0x82c, 60);
    put<u32>(bytes, 0x830, 0x650); put<u32>(bytes, 0x834, 0); put<u32>(bytes, 0x838, 68);
    put<u32>(bytes, 0x83c, 0x600); put<u32>(bytes, 0x840, 0xa00);
    put<u32>(bytes, 0x848, 2); put<u16>(bytes, 0x84c, 8); put<u16>(bytes, 0x84e, 1);
    put<u32>(bytes, 0x850, 0x600); put<u32>(bytes, 0x854, 0x52000000);
    // LPStart/ttype omitted, ULEB call-site encoding, one cleanup region.
    const u8 lsda[] = {0xff, 0xff, 0x01, 0x04, 0x00, 0x10, 0x20, 0x00};
    std::copy(std::begin(lsda), std::end(lsda), bytes.begin() + 0xa00);

    if (chained) {
        put<u32>(bytes, 0x1104, 28); put<u32>(bytes, 0x1108, 64); put<u32>(bytes, 0x110c, 68);
        put<u32>(bytes, 0x1110, 1); put<u32>(bytes, 0x1114, 1);
        put<u32>(bytes, 0x111c, 2); put<u32>(bytes, 0x1120, 12); put<u32>(bytes, 0x1124, 0);
        put<u32>(bytes, 0x1128, 24); put<u16>(bytes, 0x112c, 0x1000); put<u16>(bytes, 0x112e, 12);
        put<u16>(bytes, 0x113c, 1); put<u16>(bytes, 0x113e, 0xb00);
        text(bytes, 0x1144, "_linked");
        // ARM64E_USERLAND24 authenticated rebase, plain offset rebase, then
        // authenticated bind. PAC/diversity are inventoried, never evaluated.
        put<u64>(bytes, 0xb00, (u64{1} << 63) | (u64{1} << 51) | (u64{0x1234} << 32) | (u64{1} << 48) | 0x600);
        put<u64>(bytes, 0xb08, (u64{1} << 51) | 0x620);
        put<u64>(bytes, 0xb10, (u64{1} << 63) | (u64{1} << 62) | (u64{0xabcd} << 32) | (u64{2} << 49));
    }
    return bytes;
}

std::vector<u8> pe() {
    std::vector<u8> bytes(0x800);
    put<u16>(bytes, 0, 0x5a4d); put<u32>(bytes, 0x3c, 0x80); put<u32>(bytes, 0x80, 0x4550);
    put<u16>(bytes, 0x84, 0x8664); put<u16>(bytes, 0x86, 2); put<u16>(bytes, 0x94, 240); put<u16>(bytes, 0x96, 0x22);
    constexpr size_t optional = 0x98, table = optional + 240;
    put<u16>(bytes, optional, 0x20b); put<u32>(bytes, optional + 16, 0x1000); put<u64>(bytes, optional + 24, peBase);
    put<u32>(bytes, optional + 32, 0x1000); put<u32>(bytes, optional + 36, 0x200);
    put<u32>(bytes, optional + 56, 0x3000); put<u32>(bytes, optional + 60, 0x200); put<u32>(bytes, optional + 108, 16);
    put<u32>(bytes, optional + 112 + 3 * 8, 0x2000); put<u32>(bytes, optional + 116 + 3 * 8, 12);
    text(bytes, table, ".text"); put<u32>(bytes, table + 8, 0x200); put<u32>(bytes, table + 12, 0x1000);
    put<u32>(bytes, table + 16, 0x200); put<u32>(bytes, table + 20, 0x200); put<u32>(bytes, table + 36, 0x60000020);
    text(bytes, table + 40, ".rdata"); put<u32>(bytes, table + 48, 0x400); put<u32>(bytes, table + 52, 0x2000);
    put<u32>(bytes, table + 56, 0x400); put<u32>(bytes, table + 60, 0x400); put<u32>(bytes, table + 76, 0x40000040);
    bytes[0x200] = bytes[0x220] = 0xc3;
    put<u32>(bytes, 0x400, 0x1000); put<u32>(bytes, 0x404, 0x1040); put<u32>(bytes, 0x408, 0x2080);
    bytes[0x480] = 9; bytes[0x481] = 1; bytes[0x482] = 1;
    bytes[0x484] = 1; bytes[0x485] = 2; put<u32>(bytes, 0x488, 0x1020);
    return bytes;
}

void compactUnwind() {
    auto bytes = mach(false); ElfImage image;
    require(image.load(view(bytes)).ok(), "compact unwind image loads");
    require(image.runtimeFunctions().size() == 1, "one compact-unwind function range");
    const auto& frame = image.runtimeFunctions().front();
    require(frame.start == machBase + 0x600 && frame.end == machBase + 0x650, "exact compact function range");
    require(frame.personality == machBase + 0x620 && frame.lsda == machBase + 0xa00, "personality/LSDA indices resolved separately");
    auto exceptions = inspectExceptionMetadata(image);
    require(exceptions.functions.size() == 1 && exceptions.functions[0].callSites.size() == 1, "compact-unwind LSDA consumed without an eh_frame");
    const auto& function = exceptions.functions[0];
    require(function.landingPads.size() == 1 && function.landingPads[0].address == machBase + 0x620 && function.landingPads[0].regions.size() == 1, "landing pad protects exact region");
    const auto& region = function.landingPads[0].regions.front();
    require(region.start == machBase + 0x600 && region.end == machBase + 0x610 && region.cleanup && region.callSiteIndex == 0, "cleanup grouping preserves source action identity");

    auto badPersonality = bytes; put<u32>(badPersonality, 0x854, 0x62000000);
    ElfImage invalid; require(invalid.load(view(badPersonality)).ok(), "invalid compact personality still allows binary analysis");
    require(invalid.runtimeFunctions().empty() && warning(invalid, "compact unwind"), "bad personality table rejected atomically");
    auto badLsda = bytes; put<u32>(badLsda, 0x840, 0x5000);
    require(invalid.load(view(badLsda)).ok() && invalid.runtimeFunctions().empty(), "unmapped LSDA rejected without fake frame");
    auto compressed = bytes;
    put<u32>(compressed, 0x848, 3); put<u16>(compressed, 0x84c, 12); put<u16>(compressed, 0x850, 16); put<u16>(compressed, 0x852, 0);
    put<u32>(compressed, 0x854, 0); // common encoding 0, function delta 0.
    require(invalid.load(view(compressed)).ok() && invalid.runtimeFunctions().size() == 1 && invalid.runtimeFunctions()[0].lsda == machBase + 0xa00, "compressed second-level page resolves common encoding");
    put<u32>(compressed, 0x854, 0x01000000);
    require(invalid.load(view(compressed)).ok() && invalid.runtimeFunctions().empty(), "out-of-range compressed encoding fails closed");
}

void chainedPointers() {
    auto bytes = mach(true); ElfImage image; require(image.load(view(bytes)).ok(), "ARM64e chained image loads");
    require(image.relocations().size() == 3, "three exact ARM64e chain entries");
    Address raw = 0, target = 0;
    require(image.memory().readInt(machBase + 0xb00, &raw) && (raw >> 63), "authenticated original word retained for inventory");
    require(image.resolvePointer(machBase + 0xb00, &target) && target == machBase + 0x600, "authenticated rebase metadata strips PAC fields to its link-time offset");
    require(image.resolvePointer(machBase + 0xb08, &target) && target == machBase + 0x620, "ARM64e userland offset rebase normalized");
    require(!image.resolvePointer(machBase + 0xb10, &target), "authenticated external bind remains unresolved without runtime evidence");
    require(image.relocations().back().source == ElfRelocation::Source::kContainerBind && image.relocations().back().symbolName == "_linked", "authenticated bind preserves exact import identity");

    auto bad = bytes; put<u16>(bad, 0x112e, 4); ElfImage invalid;
    require(invalid.load(view(bad)).ok() && invalid.relocations().empty() && warning(invalid, "chained fixups"), "unknown authenticated chain format never guessed");
    require(!invalid.resolvePointer(machBase + 0xb00, &target), "unsupported encoded word is not a canonical runtime pointer");
    bad = bytes; put<u64>(bad, 0xb00, (u64{1} << 63) | (u64{0x7ff} << 51) | 0x600);
    require(invalid.load(view(bad)).ok() && invalid.relocations().empty() && !invalid.resolvePointer(machBase + 0xb00, &target), "out-of-page chain rejects all partial pointer records");
    bad = bytes; put<u64>(bad, 0xb10, (u64{1} << 63) | (u64{1} << 62) | 1);
    require(invalid.load(view(bad)).ok() && invalid.relocations().empty(), "out-of-range ARM64e import ordinal rejected atomically");
}

void windowsUnwind() {
    auto bytes = pe(); ElfImage image; require(image.load(view(bytes)).ok(), "PE handler fixture loads");
    require(image.runtimeFunctions().size() == 1 && image.runtimeFunctions()[0].unwindValidated, "x64 handler unwind structure validated");
    const auto& frame = image.runtimeFunctions()[0];
    require(frame.handler == peBase + 0x1020 && frame.personality == frame.handler && frame.handlerData == peBase + 0x208c, "SEH handler and opaque language data inventoried");

    auto chain = bytes; chain[0x480] = 33; chain[0x481] = chain[0x482] = 0;
    put<u32>(chain, 0x484, 0x1020); put<u32>(chain, 0x488, 0x1030); put<u32>(chain, 0x48c, 0x20c0); chain[0x4c0] = 1;
    ElfImage candidate; require(candidate.load(view(chain)).ok() && candidate.runtimeFunctions().size() == 1 && candidate.runtimeFunctions()[0].unwindValidated && candidate.runtimeFunctions()[0].chainedStart == peBase + 0x1020, "chained UNWIND_INFO exact function relationship");
    auto bad = bytes; bad[0x480] = 41;
    require(candidate.load(view(bad)).ok() && candidate.runtimeFunctions().size() == 1 && !candidate.runtimeFunctions()[0].unwindValidated, "handler and chained flags cannot coexist");
    bad = bytes; put<u32>(bad, 0x488, 0x2000);
    require(candidate.load(view(bad)).ok() && !candidate.runtimeFunctions()[0].unwindValidated && candidate.runtimeFunctions()[0].handler == kNoAddress, "non-executable handler not published");
    bad = chain; put<u32>(bad, 0x48c, 0x2080);
    require(candidate.load(view(bad)).ok() && !candidate.runtimeFunctions()[0].unwindValidated && candidate.runtimeFunctions()[0].chainedStart == kNoAddress, "self-referential unwind chain not published");
    bad = bytes; put<u32>(bad, 0x408, 0x23fe);
    require(candidate.load(view(bad)).ok() && !candidate.runtimeFunctions()[0].unwindValidated, "truncated x64 unwind header remains a bounded partial range");
    bad = bytes; put<u32>(bad, 0x98 + 116 + 3 * 8, 11);
    require(candidate.load(view(bad)).ok() && candidate.runtimeFunctions().empty(), "partial exception-directory entry rejects ranges atomically");
}

// An ELF image without sections that imports three functions from two libraries through four slots.
struct Machine { const char* name; u16 number; bool wide, big, addends; u32 jump, global, word; };
class Linked {
public:
    enum : size_t { kStrings = 0x200, kSymbols = 0x300, kHash = 0x400, kVersions = 0x440, kNeeds = 0x480, kRelocations = 0x500, kDynamic = 0x600, kCode = 0x800, kSlots = 0xa00 };
    static constexpr Address kSlot = 0x2a00, kStub = 0x1800;

    explicit Linked(const Machine& machine) : machine_(machine), bytes_(0xc00) {
        const u8 word = width();
        const u8 magic[] = {0x7f, 'E', 'L', 'F', static_cast<u8>(machine.wide ? 2 : 1), static_cast<u8>(machine.big ? 2 : 1), 1};
        std::copy(std::begin(magic), std::end(magic), bytes_.begin());
        at(16, 2, 3); at(18, 2, machine.number); at(20, 4, 1);
        const size_t header = machine.wide ? 64 : 52, record = machine.wide ? 56 : 32;
        at(machine.wide ? 32 : 28, word, header);
        const size_t sizes = machine.wide ? 52 : 40;
        at(sizes, 2, header); at(sizes + 2, 2, record); at(sizes + 4, 2, 4); at(sizes + 6, 2, machine.wide ? 64 : 40);
        const auto segment = [&](size_t index, u32 type, u32 flags, u64 offset, u64 address, u64 size) {
            const size_t start = header + index * record;
            at(start, 4, type);
            if (machine.wide) { at(start + 4, 4, flags); at(start + 8, 8, offset); at(start + 16, 8, address); at(start + 32, 8, size); at(start + 40, 8, size); at(start + 48, 8, 8); }
            else { at(start + 4, 4, offset); at(start + 8, 4, address); at(start + 16, 4, size); at(start + 20, 4, size); at(start + 24, 4, flags); at(start + 28, 4, 8); }
        };
        segment(0, 1, 4, 0, 0, 0x800); segment(1, 1, 5, kCode, 0x1800, 0x200); segment(2, 1, 6, kSlots, kSlot, 0x200); segment(3, 2, 6, kDynamic, kDynamic, 0x200);
        for (const char* name : {"", "libc.so", "LIBC", "LIBC_N", "libm.so", "strlen", "memcpy", "cosf", "own"}) { strings_.push_back(static_cast<u32>(used_)); text(bytes_, kStrings + used_, name); used_ += std::strlen(name) + 1; }
        symbol(1, "strlen", 0, 0); symbol(2, "memcpy", 0, 0); symbol(3, "cosf", 0, 0); symbol(4, "own", 1, 0x1840);
        at(kHash, 4, 1); at(kHash + 4, 4, 5);
        for (size_t n = 1; n < 5; ++n) version(n, n < 4 ? n + 1 : 1);
        need(0, "libc.so", 2, 0x10, 0x30); option(0x10, 2, "LIBC", 0x10); option(0x20, 3, "LIBC_N", 0);
        need(0x30, "libm.so", 1, 0x10, 0); option(0x40, 4, "LIBC", 0);
        relocation(0, 0, machine.jump, 1); relocation(1, 1, machine.global, 2); relocation(2, 2, machine.word, 3); relocation(3, 3, machine.global, 4);
        size_t entry = kDynamic;
        const auto dynamic = [&](u64 tag, u64 value) { at(entry, word, tag); at(entry + word, word, value); entries_.push_back({tag, entry + word}); entry += 2 * word; };
        dynamic(4, kHash); dynamic(5, kStrings); dynamic(6, kSymbols); dynamic(10, 0x100); dynamic(11, machine.wide ? 24 : 16);
        dynamic(machine.addends ? 7 : 17, kRelocations); dynamic(machine.addends ? 8 : 18, 4 * stride()); dynamic(machine.addends ? 9 : 19, stride());
        dynamic(0x6ffffff0, kVersions); dynamic(0x6ffffffe, kNeeds); dynamic(0x6fffffff, 2);
        dynamic(1, name("libc.so")); dynamic(1, name("libm.so")); dynamic(0, 0);
        const u8 arm64[] = {0x10, 0, 0, 0xb0, 0x11, 0x02, 0x45, 0xf9, 0x10, 0x02, 0x28, 0x91, 0x20, 0x02, 0x1f, 0xd6};  // adrp x16, +1 ; ldr x17, [x16, #0xa00] ; add ; br x17
        const u8 x64[] = {0xff, 0x25, 0xfa, 0x11, 0, 0};                                                                // jmp *0x11fa(%rip)
        if (machine.number == 183) std::copy(std::begin(arm64), std::end(arm64), bytes_.begin() + kCode);
        if (machine.number == 62) std::copy(std::begin(x64), std::end(x64), bytes_.begin() + kCode);
    }
    u8 width() const { return machine_.wide ? 8 : 4; }
    Address slot(size_t index) const { return kSlot + index * width(); }
    size_t stride() const { return size_t{width()} * (machine_.addends ? 3 : 2); }
    void at(size_t offset, unsigned size, u64 value) {
        require(offset + size <= bytes_.size(), "fixture field bounds");
        for (unsigned n = 0; n < size; ++n) bytes_[offset + (machine_.big ? size - 1 - n : n)] = static_cast<u8>(value >> (n * 8));
    }
    void byte(size_t offset, u8 value) { at(offset, 1, value); }
    u32 name(const std::string& wanted) const {
        const char* const names[] = {"", "libc.so", "LIBC", "LIBC_N", "libm.so", "strlen", "memcpy", "cosf", "own"};
        for (size_t n = 0; n < strings_.size(); ++n) if (wanted == names[n]) return strings_[n];
        return 0;
    }
    void symbol(size_t index, const std::string& label, u16 section, u64 value) {
        const size_t start = kSymbols + index * (machine_.wide ? 24 : 16);
        at(start, 4, name(label));
        if (machine_.wide) { at(start + 4, 1, 0x12); at(start + 6, 2, section); at(start + 8, 8, value); }
        else { at(start + 4, 4, value); at(start + 12, 1, 0x12); at(start + 14, 2, section); }
    }
    void version(size_t index, u64 value) { at(kVersions + index * 2, 2, value); }
    void need(size_t start, const std::string& library, u16 count, u32 first, u32 next) {
        at(kNeeds + start, 2, 1); at(kNeeds + start + 2, 2, count); at(kNeeds + start + 4, 4, name(library)); at(kNeeds + start + 8, 4, first); at(kNeeds + start + 12, 4, next);
    }
    void option(size_t start, u16 index, const std::string& label, u32 next) { at(kNeeds + start + 6, 2, index); at(kNeeds + start + 8, 4, name(label)); at(kNeeds + start + 12, 4, next); }
    void relocation(size_t index, size_t target, u32 type, u32 symbol, u64 addend = 0) {
        const size_t start = kRelocations + index * stride();
        at(start, width(), slot(target));
        at(start + width(), width(), machine_.wide ? u64{symbol} << 32 | type : u64{symbol} << 8 | type);
        if (machine_.addends) at(start + 2 * width(), width(), addend); else at(kSlots + target * width(), width(), addend);
    }
    void dynamic(u64 tag, u64 value) { for (const auto& entry : entries_) if (entry.first == tag) { at(entry.second, width(), value); return; } require(false, "fixture dynamic tag"); }
    ElfImage load(const char* what) const { ElfImage image; const Status status = image.load(view(bytes_)); require(status.ok(), what); return image; }

private:
    const Machine& machine_;
    std::vector<u8> bytes_;
    std::vector<u32> strings_;
    std::vector<std::pair<u64, size_t>> entries_;
    size_t used_ = 0;
};
std::string binding(const ElfImage& image, Address slot) {
    ImportBinding found;
    if (!image.importAt(slot, &found)) return "none";
    require(found.slot == slot, "an import remembers its slot");
    return found.name + " " + found.library + " " + found.version;
}

void importBindings() {
    const Machine machines[] = {
        {"AArch64", 183, true, false, true, 1026, 1025, 257}, {"AArch64 big-endian", 183, true, true, true, 1026, 1025, 257}, {"x86-64", 62, true, false, true, 7, 6, 1},
        {"RV64", 243, true, false, true, 5, 2, 2}, {"RV32", 243, false, false, true, 5, 1, 1}, {"ARM", 40, false, false, false, 22, 21, 2}, {"i386", 3, false, false, false, 7, 6, 1},
    };
    for (const Machine& machine : machines) {
        std::cerr << std::flush;
        const auto check = [&](const std::function<void(Linked&)>& change, const std::vector<std::string>& expected, const char* what, const char* message = nullptr) {
            Linked file(machine);
            change(file);
            const ElfImage image = file.load(what);
            for (size_t n = 0; n < expected.size(); ++n) {
                const std::string found = binding(image, file.slot(n));
                if (found != expected[n]) std::cerr << machine.name << ": slot " << n << ": " << found << ", not " << expected[n] << "\n";
                require(found == expected[n], what);
            }
            require(message == nullptr || warning(image, message), what);
        };
        const std::string strlen = "strlen libc.so LIBC", memcpy = "memcpy libc.so LIBC_N", cosf = "cosf libm.so LIBC";
        const std::vector<std::string> bare{"strlen  ", "memcpy  ", "cosf  ", "none"};
        const char* const refused = "invalid ELF version requirements";
        check([](Linked&) {}, {strlen, memcpy, cosf, "none"}, "every import has its own library and version, a defined symbol is no import");
        check([](Linked& f) { f.version(1, 0x8002); }, {strlen, memcpy, cosf}, "the hidden bit is no part of a version index");
        check([](Linked& f) { f.version(1, 1); f.version(2, 0); f.version(3, 9); }, bare, "an index without a requirement names no library");
        check([](Linked& f) { f.option(0x20, 2, "LIBC_N", 0); }, {"strlen  ", "memcpy  ", cosf}, "two requirements under one index say nothing");
        check([](Linked& f) { f.at(Linked::kNeeds, 2, 2); }, bare, "unknown revision of the requirements", refused);
        check([](Linked& f) { f.need(0, "libc.so", 2, 8, 0x30); }, bare, "versions inside the record of the library", refused);
        check([](Linked& f) { f.need(0, "libc.so", 2, 0x10, 8); }, bare, "libraries that overlap", refused);
        check([](Linked& f) { f.option(0x10, 2, "LIBC", 8); }, bare, "versions that overlap", refused);
        check([](Linked& f) { f.need(0, "", 2, 0x10, 0x30); }, bare, "a library without a name", refused);
        check([](Linked& f) { f.option(0x20, 3, "", 0); }, bare, "a version without a name", refused);
        check([](Linked& f) { f.at(Linked::kNeeds + 4, 4, 0x5000); }, bare, "a name outside the string table", refused);
        check([](Linked& f) { f.dynamic(0x6fffffff, 3); }, bare, "more libraries than records", refused);
        check([](Linked& f) { f.dynamic(0x6fffffff, 5000); }, bare, "too many libraries", refused);
        check([](Linked& f) { f.dynamic(0x6ffffffe, 0x7ffc); }, bare, "requirements outside the image", refused);
        check([](Linked& f) { f.dynamic(0x6ffffff0, 0x7fc); }, bare, "version indices past the mapped bytes", "truncated ELF symbol version table");
        check([](Linked& f) { f.dynamic(0x6fffffff, 1); }, {strlen, memcpy, "cosf  "}, "fewer libraries than records");
        check([](Linked& f) { f.symbol(1, "strlen", 1, 0x1840); }, {"none", memcpy}, "a symbol the image defines");
        check([](Linked& f) { f.symbol(1, "", 0, 0); }, {"none", memcpy}, "a symbol without a name");
        check([&](Linked& f) { f.relocation(3, 0, machine.global, 2); }, {"none", memcpy, cosf}, "two symbols for one slot");
        check([&](Linked& f) { f.relocation(3, 0, machine.global, 1); }, {strlen, memcpy, cosf}, "one symbol twice");
        check([&](Linked& f) { f.relocation(2, 2, machine.word, 3, 8); }, {strlen, memcpy, "none"}, "an address inside another function");
        check([&](Linked& f) { f.relocation(0, 0, machine.jump, 1, 8); }, {machine.addends ? "none" : strlen, memcpy}, "a slot with its binding helper has no addend, one with an addend is no function");
        check([&](Linked& f) { f.relocation(0, 0, machine.jump + 40, 1); }, {"none", memcpy}, "a relocation that does not fill a pointer");
        check([&](Linked& f) { f.relocation(0, 0, machine.jump, 200); }, {"none", memcpy}, "a symbol outside the table");

        Linked file(machine);
        ElfImage image = file.load("import fixture loads");
        ImportBinding found;
        require(!image.importAt(file.slot(0), nullptr) && !image.importAt(file.slot(0) + 1, &found) && !image.importAt(file.slot(9), &found), "only a slot is an import");
        const std::vector<u8> bytes(file.width(), 0x5a);
        require(image.applyPatch(file.slot(0), ByteView(bytes.data(), bytes.size())).ok(), "a slot can be edited");
        require(binding(image, file.slot(0)) == "none" && binding(image, file.slot(1)) == memcpy, "an edited slot is no import, the others are");
        require(!image.pltBinding(Linked::kStub, &found), "an edited slot cannot prove a PLT binding");
        image.resetPatches();
        require(binding(image, file.slot(0)) == strlen, "an undone edit brings the import back");

        if (machine.number != 183 && machine.number != 62) continue;
        require(image.pltBinding(Linked::kStub, &found) && found.name == "strlen" && found.library == "libc.so" && found.version == "LIBC",
                "the PLT binding keeps the library and required symbol version");
        require(image.importedCallee(Linked::kStub, &found) && found.name == "strlen" && found.library == "libc.so" && found.slot == file.slot(0), "a stub calls the import of its slot");
        require(!image.importedCallee(Linked::kStub + 4, &found) && !image.importedCallee(file.slot(0), &found) && !image.importedCallee(0x9000, &found), "other addresses call no import");
        const u8 other[] = {0x00, 0x02, 0x1f, 0xd6}, call[] = {0xff, 0x15};
        if (machine.number == 183) require(image.applyPatch(Linked::kStub + 12, ByteView(other, sizeof other)).ok(), "a stub can be edited");
        else require(image.applyPatch(Linked::kStub, ByteView(call, sizeof call)).ok(), "a stub can be edited");
        require(!image.importedCallee(Linked::kStub, &found), "an edited stub is read as it is now");
        require(!image.pltBinding(Linked::kStub, &found), "the original name cannot prove an edited stub");
    }
}

// A linker puts a short piece of code between a call and a function that the call cannot reach or that has the other
// instruction set.
void linkerThunks() {
    const Machine machine = {"ARM", 40, false, false, false, 22, 21, 2};
    constexpr Address kImport = 0x1840, kThunk = 0x1880, kEnd = 0x1a00;
    using Halves = std::vector<u16>;
    const auto words = [](const std::vector<u32>& code) {
        Halves halves;
        for (const u32 word : code) { halves.push_back(static_cast<u16>(word)); halves.push_back(static_cast<u16>(word >> 16)); }
        return halves;
    };
    // movw ip, #low ; movt ip, #high
    const auto thumb = [](u32 value) {
        Halves halves;
        for (const u32 half : {value & 0xffff, value >> 16}) {
            halves.push_back(static_cast<u16>((halves.empty() ? 0xf240 : 0xf2c0) | (half >> 11 & 1) << 10 | half >> 12));
            halves.push_back(static_cast<u16>((half >> 8 & 7) << 12 | 0xc00 | (half & 0xff)));
        }
        return halves;
    };
    const auto arm = [](u32 value) {
        const auto field = [](u32 half) { return (half >> 12) << 16 | (half & 0xfff); };
        return std::vector<u32>{0xe300c000 | field(value & 0xffff), 0xe340c000 | field(value >> 16)};
    };
    const auto joined = [](auto first, const auto& more) { first.insert(first.end(), more.begin(), more.end()); return first; };
    struct Placed { std::unique_ptr<Linked> file; ElfImage image; };  // The image reads the bytes of the file.
    const auto placed = [&](Address at, const Halves& code) {
        Placed result{std::make_unique<Linked>(machine), {}};
        Linked& file = *result.file;
        // add ip, pc, #0 ; add ip, ip, #0x1000 ; ldr pc, [ip, #0x1b8]!
        const Halves stub = words({0xe28fc600, 0xe28cca01, 0xe5bcf1b8});
        const auto put = [&](Address address, const Halves& halves) {
            for (size_t n = 0; n < halves.size(); ++n) for (unsigned part = 0; part < 2; ++part) file.byte(Linked::kCode + (address - 0x1800) + n * 2 + part, static_cast<u8>(halves[n] >> (part * 8)));
        };
        put(kImport, stub);
        put(at, code);
        result.image = file.load("linker thunk loads");
        return result;
    };
    const auto behind = [&](Address at, const Halves& code) {
        const Placed linked = placed(at, code);
        const ElfImage& image = linked.image;
        const Address target = image.linkerThunkTarget(at);
        ImportBinding found, direct;
        const bool imported = image.importedCallee(at, &found);
        require(imported == image.importedCallee(target, &direct) && (!imported || (found.name == "strlen" && found.slot == 0x2a00 && direct.slot == found.slot)), "a call of the thunk calls the import behind it");
        require(imported || target != kImport, "the import is one");
        return target;
    };
    const auto away = [](Address from) { return static_cast<u32>(kImport - from); };
    const Halves near = joined(thumb(away(kThunk + 12)), Halves{0x44fc, 0x4760}), far = joined(thumb(kImport), Halves{0x4760});
    const Halves armNear = words(joined(arm(away(kThunk + 16)), std::vector<u32>{0xe08cc00f, 0xe12fff1c})), armFar = words(joined(arm(kImport), std::vector<u32>{0xe12fff1c}));
    require(behind(kThunk, near) == kImport && behind(kThunk, far) == kImport, "a Thumb thunk counts from itself or names the address");
    require(behind(kThunk, armNear) == kImport && behind(kThunk, armFar) == kImport, "an ARM thunk counts from itself or names the address");
    const Halves odd = joined(thumb(away(kThunk + 2 + 12)), Halves{0x44fc, 0x4760});
    require(behind(kThunk + 2, odd) == kImport, "Thumb code needs no address that four divides");
    require(behind(kThunk, joined(thumb(0x1841), Halves{0x4760})) == kImport, "the lowest bit only chooses the instruction set");
    require(behind(kThunk, joined(thumb(0x12345678), Halves{0x4760})) == 0x12345678 && behind(kThunk, joined(thumb(0xfedcba98), Halves{0x4760})) == 0xfedcba98 &&
            behind(kThunk, words(joined(arm(0x89abcdee), std::vector<u32>{0xe12fff1c}))) == 0x89abcdee, "every bit of the address is read");
    require(behind(kThunk, joined(Halves{0x4778, 0x46c0}, words({0xe28fc600, 0xe28cca01, 0xe5bcf174}))) == kThunk + 4, "a switch to ARM code continues behind itself");

    // Each of these changes one instruction.
    const auto other = [&](Halves code, size_t at, u16 bits, const char* what) { code[at] = static_cast<u16>(code[at] ^ bits); require(behind(kThunk, code) == 0, what); };
    for (const Halves& code : {near, far}) {
        for (const size_t at : {size_t{0}, size_t{2}}) other(code, at, 0x0010, "another operation with a constant");
        for (const size_t at : {size_t{1}, size_t{3}}) other(code, at, 0x0100, "a constant for another register");
        other(code, code.size() - 1, 0x0008, "a jump through another register");
        other(code, code.size() - 1, 0x0080, "a call");
    }
    other(near, 4, 0x0001, "an addition to another register");
    other(near, 4, 0x0008, "an addition of another register");
    for (const Halves& code : {armNear, armFar}) {
        for (const size_t at : {size_t{0}, size_t{2}}) other(code, at, 0x1000, "a constant for another register of ARM");
        for (const size_t at : {size_t{1}, size_t{3}}) other(code, at, 0x0080, "another operation with a constant of ARM");
        other(code, code.size() - 2, 0x0001, "a jump of ARM through another register");
        other(code, code.size() - 1, 0x1000, "a jump of ARM with a condition");
    }
    other(armNear, 4, 0x0001, "an addition of another register of ARM");
    require(behind(kThunk + 2, armFar) == 0 && behind(kThunk + 2, Halves{0x4778, 0x46c0}) == 0, "ARM code needs an address that four divides");
    require(behind(kEnd - 10, far) == 0, "a thunk of ten bytes at the end of the code is not read");
    require(behind(kEnd - 12, near) == 0x1840 + (kEnd - 12 - kThunk), "a thunk of twelve bytes at the end of the code is");
    require(behind(kEnd - 12, words(joined(arm(kImport), std::vector<u32>{0xe08cc00f}))) == 0, "a thunk without its jump is none");

    std::vector<u8> raw;
    for (const u16 half : joined(far, Halves{0, 0, 0})) { raw.push_back(static_cast<u8>(half)); raw.push_back(static_cast<u8>(half >> 8)); }
    for (const Arch arch : {Arch::kThumb, Arch::kArm32, Arch::kAArch64, Arch::kRiscV32, Arch::kRiscV64, Arch::kX86_32, Arch::kX86_64}) {
        ElfImage code;
        require(code.loadRaw(ByteView(raw.data(), raw.size()), arch, kThunk, kThunk).ok(), "code without a file format loads");
        require(code.linkerThunkTarget(kThunk) == (arch == Arch::kThumb || arch == Arch::kArm32 ? kImport : 0), "the same bytes are no thunk on another processor");
    }

    Placed linked = placed(kThunk, near);
    ElfImage& image = linked.image;
    ImportBinding found;
    const u8 returns[] = {0x70, 0x47};
    require(image.linkerThunkTarget(0x2a00) == 0 && image.linkerThunkTarget(0x9000) == 0, "only code can be a thunk");
    require(image.importedCallee(kThunk, &found) && image.applyPatch(kThunk + 10, ByteView(returns, sizeof returns)).ok(), "a thunk can be edited");
    require(!image.importedCallee(kThunk, &found) && image.linkerThunkTarget(kThunk) == 0, "an edited thunk is read as it is now");
    image.resetPatches();
    require(image.importedCallee(kThunk, &found) && found.name == "strlen", "an undone edit brings the thunk back");
}
} // namespace

int main() {
    compactUnwind(); chainedPointers(); windowsUnwind(); importBindings(); linkerThunks();
    std::cout << "loader depth: " << checks << " checks passed\n";
}
