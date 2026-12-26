#include <algorithm>
#include <cstring>
#include <fstream>
#include <iostream>
#include <iterator>
#include <vector>

#include "mint/loader/elf_image.h"
#include "mint/disasm/disassembler.h"
#include "mint/analysis/code_analyzer.h"
#include "mint/analysis/unwind_roots.h"

namespace {
using namespace mint;
int checks = 0, failures = 0;
bool expect(bool condition, const std::string& name) {
    ++checks;
    if (!condition) { ++failures; std::cerr << "FAIL " << name << '\n'; }
    return condition;
}
template<class T> void put(std::vector<u8>* bytes, size_t offset, T value) {
    if (offset + sizeof(T) > bytes->size()) std::abort();
    std::memcpy(bytes->data() + offset, &value, sizeof(value));
}
ByteView view(const std::vector<u8>& bytes) { return ByteView(bytes.data(), bytes.size()); }

std::vector<u8> elf32(u16 machine) {
    std::vector<u8> bytes(1024);
    const u8 ident[16] = {0x7f, 'E', 'L', 'F', 1, 1, 1};
    std::memcpy(bytes.data(), ident, sizeof(ident));
    put<u16>(&bytes, 16, elf::kEtDyn); put<u16>(&bytes, 18, machine); put<u32>(&bytes, 20, 1);
    put<u32>(&bytes, 24, machine == 40 ? 0x1001 : 0x1000);
    put<u32>(&bytes, 28, 52); put<u32>(&bytes, 32, 0x340); put<u16>(&bytes, 40, 52);
    put<u16>(&bytes, 42, 32); put<u16>(&bytes, 44, 2); put<u16>(&bytes, 46, 40);
    put<u16>(&bytes, 48, 8); put<u16>(&bytes, 50, 7);
    auto segment = [&](size_t offset, u32 type, u32 fileOffset, u32 address, u32 fileSize, u32 memorySize, u32 flags) {
        put<u32>(&bytes, offset, type); put<u32>(&bytes, offset + 4, fileOffset);
        put<u32>(&bytes, offset + 8, address); put<u32>(&bytes, offset + 16, fileSize);
        put<u32>(&bytes, offset + 20, memorySize); put<u32>(&bytes, offset + 24, flags); put<u32>(&bytes, offset + 28, 1);
    };
    segment(52, elf::kPtLoad, 0x100, 0x1000, 0x200, 0x240, elf::kPfR | elf::kPfX);
    segment(84, elf::kPtDynamic, 0x140, 0x1040, 64, 64, elf::kPfR);
    if (machine == 40) {
        put<u16>(&bytes, 0x100, 0x2007); put<u16>(&bytes, 0x102, 0x4770); // Thumb movs/bx lr
        put<u32>(&bytes, 0x108, 0xe3a00007); put<u32>(&bytes, 0x10c, 0xe12fff1e); // ARM mov/bx lr
    } else if (machine == 3) {
        bytes[0x100] = 0xb8; put<u32>(&bytes, 0x101, 7); bytes[0x105] = 0xc3;
    } else { put<u32>(&bytes, 0x100, 0x00700513); put<u32>(&bytes, 0x104, 0x00008067); }
    put<u32>(&bytes, 0x118, machine == 40 ? 0x1001 : 0x1000);
    put<u32>(&bytes, 0x11c, 0xdeadbeef); put<u32>(&bytes, 0x130, machine == 40 ? 0x1001 : 0x1000);
    const char strings[] = "\0main\0imported\0libdemo.so\0demo.so\0$a\0";
    std::memcpy(bytes.data() + 0x240, strings, sizeof(strings));
    auto dynamic = [&](size_t index, i32 tag, u32 value) { put<i32>(&bytes, 0x140 + index * 8, tag); put<u32>(&bytes, 0x144 + index * 8, value); };
    dynamic(0, elf::kDtStrTab, 0x1140); dynamic(1, elf::kDtStrSz, sizeof(strings));
    dynamic(2, elf::kDtNeeded, 15); dynamic(3, elf::kDtSoName, 26);
    dynamic(4, elf::kDtInitArray, 0x1030); dynamic(5, elf::kDtInitArraySz, 4); dynamic(6, elf::kDtNull, 0);
    auto symbol = [&](size_t index, u32 name, u32 value, u32 size, u8 info, u16 section) {
        const size_t at = 0x200 + index * 16;
        put<u32>(&bytes, at, name); put<u32>(&bytes, at + 4, value); put<u32>(&bytes, at + 8, size);
        bytes[at + 12] = info; put<u16>(&bytes, at + 14, section);
    };
    symbol(1, 1, machine == 40 ? 0x1001 : 0x1000, 8, 0x12, 1);
    symbol(2, 6, 0, 0, 0x12, 0); symbol(3, 34, 0x1008, 0, 0, 1);
    const u32 relative = machine == 40 ? 23 : (machine == 3 ? 8 : 3);
    put<u32>(&bytes, 0x280, 0x1018); put<u32>(&bytes, 0x284, relative);
    const char names[] = "\0.text\0.dynstr\0.dynsym\0.rel.dyn\0.dynamic\0.bss\0.shstrtab\0";
    std::memcpy(bytes.data() + 0x300, names, sizeof(names));
    auto section = [&](size_t index, u32 name, u32 type, u32 flags, u32 address, u32 offset, u32 size, u32 link, u32 info, u32 stride) {
        const size_t at = 0x340 + index * 40;
        put<u32>(&bytes, at, name); put<u32>(&bytes, at + 4, type); put<u32>(&bytes, at + 8, flags);
        put<u32>(&bytes, at + 12, address); put<u32>(&bytes, at + 16, offset); put<u32>(&bytes, at + 20, size);
        put<u32>(&bytes, at + 24, link); put<u32>(&bytes, at + 28, info); put<u32>(&bytes, at + 32, 4); put<u32>(&bytes, at + 36, stride);
    };
    // Increase fixture size before writing the final table entries.
    bytes.resize(0x500);
    section(1, 1, elf::kShtProgBits, 6, 0x1000, 0x100, 0x20, 0, 0, 0);
    section(2, 7, elf::kShtStrTab, 2, 0x1140, 0x240, sizeof(strings), 0, 0, 0);
    section(3, 15, elf::kShtDynSym, 2, 0x1100, 0x200, 64, 2, 1, 16);
    section(4, 23, elf::kShtRel, 2, 0x1180, 0x280, 8, 3, 1, 8);
    section(5, 32, elf::kShtDynamic, 2, 0x1040, 0x140, 64, 2, 0, 8);
    section(6, 41, elf::kShtNoBits, 3, 0x1200, 0, 0x40, 0, 0, 0);
    section(7, 46, elf::kShtStrTab, 0, 0, 0x300, sizeof(names), 0, 0, 0);
    return bytes;
}

void loadContracts(u16 machine, Arch arch) {
    auto bytes = elf32(machine);
    ElfImage image;
    expect(image.load(view(bytes)).ok(), "load ELF32 " + std::string(archName(arch)));
    expect(image.loaded() && image.format() == ImageFormat::kElf32 && image.arch() == arch && image.pointerSize() == 4, "ELF32 architecture/format/pointer width");
    expect(image.entryPoint() == 0x1000 && image.isPositionIndependent(), "ELF32 canonical entry and PIE");
    expect(image.memory().isExecutable(0x1000) && !image.memory().segments().front().writable(), "ELF32 segment permissions");
    u32 zero = 1; expect(image.memory().readInt(0x1200, &zero) && zero == 0, "ELF32 BSS is zero-filled");
    const auto* main = image.findSymbol("main"), *imported = image.findSymbol("imported");
    expect(main && main->isFunction() && main->value == 0x1000 && imported && imported->undefined, "ELF32 symbols and imports");
    expect(image.neededLibraries() == std::vector<std::string>{"libdemo.so"} && image.soname() == "demo.so", "ELF32 dynamic dependency metadata");
    Address pointer = 0;
    expect(image.resolvePointer(0x1018, &pointer) && pointer == (machine == 40 ? 0x1001 : 0x1000), "ELF32 REL implicit addend pointer");
    expect(image.initializers() == std::vector<Address>{machine == 40 ? Address{0x1001} : Address{0x1000}}, "ELF32 four-byte initializer array");
    const u8 patch[4] = {0x10, 0x10, 0, 0};
    expect(image.applyPatch(0x1018, ByteView(patch, sizeof(patch))).ok() && image.resolvePointer(0x1018, &pointer) && pointer == 0x1010, "ELF32 edited pointer overrides REL");
    u64 offset = 0; expect(image.fileOffsetAt(0x1018, 4, &offset) && offset == 0x118, "ELF32 patched pointer retains original file offset");
    image.resetPatches(); expect(image.resolvePointer(0x1018, &pointer) && pointer == (machine == 40 ? 0x1001 : 0x1000), "ELF32 reset restores relative pointer");
    if (machine == 40) {
        expect(image.architectureAt(0x1000) == Arch::kThumb && image.architectureAt(0x1008) == Arch::kArm32 &&
               image.architectureAt(0x1009) == Arch::kThumb && image.canonicalAddress(0x1001) == 0x1000, "ELF32 ARM/Thumb mode map");
    }
    auto broken = bytes; broken[5] = 2;
    expect(!image.load(view(broken)).ok(), "ELF32 big-endian rejected");
    broken = bytes; put<u16>(&broken, 18, 0xffff);
    expect(!image.load(view(broken)).ok(), "ELF32 unknown machine rejected");
    broken = bytes; put<u32>(&broken, 52 + 16, 0xffffffff); put<u32>(&broken, 32, 0); put<u16>(&broken, 48, 0);
    expect(!image.load(view(broken)).ok(), "ELF32 invalid segment cannot manufacture a file mapping");
    broken = bytes; put<u32>(&broken, 52 + 8, 0xfffffff0); put<u32>(&broken, 32, 0); put<u16>(&broken, 48, 0);
    expect(!image.load(view(broken)).ok(), "ELF32 virtual overflow rejected");
    broken = bytes; put<u16>(&broken, 46, 1);
    expect(image.load(view(broken)).ok() && !image.warnings().empty(), "ELF32 broken sections preserve usable PT_LOAD");
    for (size_t size = 0; size < bytes.size(); ++size) {
        ElfImage prefix;
        const auto status = prefix.load(ByteView(bytes.data(), size));
        expect(!status.ok() || prefix.loaded(), "ELF32 prefix parser never publishes incomplete success");
    }
}

void decoded(Arch arch, Address address, const std::vector<u8>& bytes, FlowKind flow, Address target, unsigned size, const char* label) {
    Disassembler decoder;
    expect(decoder.open(arch).ok(), std::string(label) + " decoder opens");
    DecodedInsn result;
    expect(decoder.decodeVerbose(address, view(bytes), &result) && result.record.flow == flow &&
           result.record.target == target && result.record.size == size && !result.mnemonic.empty(), std::string(label) + " decoded flow/target/size");
}
// The conditions of an `it` belong to the instructions right behind it, whatever is read next.
void conditionContracts() {
    Disassembler decoder;
    expect(decoder.open(Arch::kThumb).ok(), "Thumb decoder opens");
    const auto read = [&](Address address, u16 first, u16 second = 0) {
        std::vector<u8> bytes(4);
        put<u16>(&bytes, 0, first); put<u16>(&bytes, 2, second);
        InsnRecord record;
        expect(decoder.decode(address, view(bytes), &record), "Thumb instruction decodes");
        return record;
    };
    constexpr u16 kIt = 0xbf88, kItt = 0xbf84, kItttt = 0xbf81, kMove = 0x2007, kReturns = 0x4770, kCallFirst = 0xf000, kCallSecond = 0xf800;
    (void)read(0x100, kIt);
    expect(read(0x102, kReturns).flow == FlowKind::kCondReturn && read(0x104, kReturns).flow == FlowKind::kReturn, "an it block has one instruction");
    (void)read(0x100, kItt); (void)read(0x102, kMove);
    const InsnRecord inside = read(0x104, kCallFirst, kCallSecond), behind = read(0x108, kCallFirst, kCallSecond);
    expect(inside.flow == FlowKind::kCall && inside.conditional && behind.flow == FlowKind::kCall && !behind.conditional, "a call in an it block has its condition");
    (void)read(0x100, kItttt);
    const InsnRecord elsewhere = read(0x200, kCallFirst, kCallSecond);
    expect(elsewhere.flow == FlowKind::kCall && !elsewhere.conditional && read(0x204, kReturns).flow == FlowKind::kReturn &&
           read(0x102, kReturns).flow == FlowKind::kReturn, "code elsewhere is not in the it block that was read last");
    expect(decoder.open(Arch::kArm32).ok(), "ARM decoder opens");
    const auto conditional = [&](u32 word) {
        std::vector<u8> bytes(4);
        put<u32>(&bytes, 0, word);
        InsnRecord record;
        return decoder.decode(0x1000, view(bytes), &record) && fallsThrough(record.flow) && record.conditional;
    };
    // blne, blxne r3, bl, blx to Thumb code, blx r3
    expect(conditional(0x1b000002) && conditional(0x112fff33) && !conditional(0xeb000002) && !conditional(0xfa000002) && !conditional(0xe12fff33),
           "an ARM call has the condition of its encoding");
}
bool pluginDecode(Address address, ByteView bytes, DecodedInsn* output) {
    if (bytes.empty() || bytes.data()[0] != 0x7a) return false;
    output->record.address = address; output->record.size = 1; output->record.flow = FlowKind::kReturn;
    output->mnemonic = "plugin-ret"; return true;
}
void decoderContracts() {
    conditionContracts();
    decoded(Arch::kArm32, 0x1000, {0x1e,0xff,0x2f,0xe1}, FlowKind::kReturn, kNoAddress, 4, "ARM bx lr");
    decoded(Arch::kArm32, 0x1000, {0x02,0,0,0xeb}, FlowKind::kCall, 0x1010, 4, "ARM direct bl");
    decoded(Arch::kThumb, 0x1001, {0x70,0x47}, FlowKind::kReturn, kNoAddress, 2, "Thumb canonical bx lr");
    decoded(Arch::kThumb, 0x1000, {0x02,0xe0}, FlowKind::kJump, 0x1009, 2, "Thumb tagged direct b");
    decoded(Arch::kX86_32, 0x1000, {0xe8,0x0b,0,0,0}, FlowKind::kCall, 0x1010, 5, "x86-32 direct call");
    decoded(Arch::kX86_32, 0x1000, {0xc3}, FlowKind::kReturn, kNoAddress, 1, "x86-32 ret");
    for (const auto arch : {Arch::kRiscV32, Arch::kRiscV64}) {
        decoded(arch, 0x1000, {0x67,0x80,0,0}, FlowKind::kReturn, kNoAddress, 4, "RISC-V jalr return");
        decoded(arch, 0x1000, {0xef,0,0,0x01}, FlowKind::kCall, 0x1010, 4, "RISC-V jal ra");
        decoded(arch, 0x1000, {0x6f,0,0,0x01}, FlowKind::kJump, 0x1010, 4, "RISC-V jal zero");
        decoded(arch, 0x1000, {0x63,0x04,0,0}, FlowKind::kCondJump, 0x1008, 4, "RISC-V conditional branch");
        decoded(arch, 0x1000, {0x82,0x80}, FlowKind::kReturn, kNoAddress, 2, "RISC-V compressed return");
        decoded(arch, 0x1000, {0x02,0x90}, FlowKind::kTrap, kNoAddress, 2, "RISC-V compressed breakpoint");
    }
    const auto builtin = architectureDescriptions();
    expect(builtin.size() >= 7, "native architecture registry includes every builtin");
    for (const auto& item : builtin) {
        Disassembler decoder; expect(decoder.open(item.architecture).ok() && decoder.minInstructionSize() == item.minInstructionSize &&
                                    decoder.maxInstructionSize() == item.maxInstructionSize, "registry descriptor agrees with decoder");
    }
    ArchitectureDescription plugin{static_cast<Arch>(128), "test-native", "Test native decoder", 4, 1, 1, 1, 0, 0, false, pluginDecode};
    expect(registerArchitectureDescription(plugin).ok(), "register real external decoder descriptor");
    expect(!registerArchitectureDescription(plugin).ok(), "external decoder cannot replace existing descriptor");
    decoded(plugin.architecture, 0x1000, {0x7a}, FlowKind::kReturn, kNoAddress, 1, "external callback");
    auto invalid = plugin; invalid.architecture = Arch::kAArch64;
    expect(!registerArchitectureDescription(invalid).ok(), "architecture plugin cannot replace builtin");
    invalid = plugin; invalid.architecture = static_cast<Arch>(129); invalid.id = "bad-size"; invalid.maxInstructionSize = 255;
    expect(!registerArchitectureDescription(invalid).ok(), "architecture plugin instruction bounds validated");
}

void analyzerContracts() {
    for (const auto machine : {u16{40}, u16{3}, u16{243}}) {
        auto bytes = elf32(machine);
        ElfImage image; expect(image.load(view(bytes)).ok(), "ELF32 analyzer source loads");
        CodeAnalyzer::Options options; options.linearSweepFallback = false;
        options.debugFunctionEntries = {0x1008};
        if (machine != 40) {
            if (machine == 3) bytes[0x108] = 0xc3;
            else put<u32>(&bytes, 0x108, 0x00008067);
            expect(image.load(view(bytes)).ok(), "ELF32 debug-root fixture loads");
        }
        CodeAnalyzer analyzer;
        expect(analyzer.analyze(image, options).ok() && analyzer.functionAt(0x1000) && analyzer.functionAt(0x1008), "ELF32 recursive descent and DWARF roots");
        const auto* debug = analyzer.functionAt(0x1008);
        expect(debug && debug->origin == FunctionOrigin::kDwarf && debug->decodeArch == image.architectureAt(0x1008), "DWARF provenance and actual decode architecture");
        CodeAnalyzer restored;
        const auto state = analyzer.snapshot();
        expect(restored.restore(image, options, state).ok() && restored.code().instructions().size() == state.instructions.size() &&
               restored.functionAt(0x1008) && restored.functionAt(0x1008)->decodeArch == debug->decodeArch, "ELF32 native snapshot restores modes and debug roots");
        options.userFunctionEntries = {0x1008};
        expect(analyzer.analyze(image, options).ok() && analyzer.functionAt(0x1008)->origin == FunctionOrigin::kUser, "explicit user function overrides DWARF root");
        options.excludedRanges = {{0x1038, 0x1040}};
        expect(analyzer.analyze(image, options).ok(), "analyze with authoritative scalar data");
        const u8 scalar[] = {0x55}; expect(image.applyPatch(0x1038, ByteView(scalar, sizeof(scalar))).ok(), "patch authoritative scalar data");
        CodeAnalyzer::IncrementalResult update;
        expect(analyzer.reanalyzeChanged(image, options, {{0x1038,0x1039}}, &update).ok() && update.used && update.functionsReanalyzed == 0,
               "safe classified data-only patch does not rediscover code");
    }
    auto bytes = elf32(40);
    put<u32>(&bytes, 24, 0x1000); put<u32>(&bytes, 0x214, 0x1000); // ARM entry/main
    put<u32>(&bytes, 0x100, 0xfa000002); // blx Thumb function at 0x1010
    put<u32>(&bytes, 0x104, 0xe12fff1e); // bx lr
    put<u16>(&bytes, 0x110, 0x2009); put<u16>(&bytes, 0x112, 0x4770);
    put<u32>(&bytes, 0x118, 0x1000); put<u32>(&bytes, 0x130, 0x1000);
    ElfImage image; expect(image.load(view(bytes)).ok(), "mixed ARM-to-Thumb call image loads");
    CodeAnalyzer::Options options; options.linearSweepFallback = false;
    CodeAnalyzer analyzer;
    expect(analyzer.analyze(image, options).ok() && analyzer.functionAt(0x1000) && analyzer.functionAt(0x1010) &&
           analyzer.functionAt(0x1000)->decodeArch == Arch::kArm32 && analyzer.functionAt(0x1010)->decodeArch == Arch::kThumb,
           "BLX creates canonical Thumb callee despite preceding ARM mapping");
    expect(analyzer.code().find(0x1000) && analyzer.code().find(0x1000)->target == 0x1010 &&
           analyzer.code().find(0x1010) && analyzer.code().find(0x1010)->size == 2 && !analyzer.code().find(0x1011),
           "mixed ARM/Thumb code map stores canonical instruction and target addresses");
    CodeAnalyzer restored;
    expect(restored.restore(image, options, analyzer.snapshot()).ok() && restored.functionAt(0x1010)->decodeArch == Arch::kThumb,
           "mixed ARM/Thumb snapshot validates encoded BLX mode");
    const u8 immediate[] = {0x0b,0x20};
    expect(image.applyPatch(0x1010, ByteView(immediate, sizeof(immediate))).ok(), "patch Thumb callee arithmetic");
    CodeAnalyzer::IncrementalResult update;
    expect(analyzer.reanalyzeChanged(image, options, {{0x1010,0x1012}}, &update).ok() && update.used && update.functionsReanalyzed == 1,
           "Thumb callee patch reanalyzes only its correctly decoded owner");
    expect(restored.restore(image, options, analyzer.snapshot()).ok(), "patched mixed-mode snapshot remains restorable");
}

constexpr u32 kTable = 0x1100, kInline = 0x80b0b0b0, kNever = 1;
constexpr u32 kArmReturn = 0xe12fff1e, kArmMove = 0xe3a00001, kArmMaybe = 0x03a00001, kThumbCode = 0x47702001;

/// A program without symbols that starts at 0x1000. Each entry of the table names an address and says how to unwind.
/// Sections of code have a start and an end.
std::vector<u8> unwound(const std::vector<std::pair<u32, u32>>& code, const std::vector<std::pair<u32, u32>>& table, u16 machine = 40,
                        const std::vector<std::pair<u32, u32>>& sections = {}) {
    std::vector<u8> bytes(0x300 + (sections.empty() ? 0 : (sections.size() + 1) * 40));
    const u8 ident[16] = {0x7f, 'E', 'L', 'F', 1, 1, 1};
    std::memcpy(bytes.data(), ident, sizeof(ident));
    put<u16>(&bytes, 16, elf::kEtDyn); put<u16>(&bytes, 18, machine); put<u32>(&bytes, 20, 1); put<u32>(&bytes, 24, 0x1000);
    put<u32>(&bytes, 28, 52); put<u16>(&bytes, 40, 52); put<u16>(&bytes, 42, 32); put<u16>(&bytes, 44, 2);
    const u32 size = static_cast<u32>(table.size() * 8);
    const u32 segments[2][8] = {{elf::kPtLoad, 0x100, 0x1000, 0x1000, 0x200, 0x200, elf::kPfR | elf::kPfX, 0x100},
                                {elf::kPtArmExidx, 0x200, kTable, kTable, size, size, elf::kPfR, 4}};
    std::memcpy(bytes.data() + 52, segments, sizeof(segments));
    for (const auto& [address, word] : code) put<u32>(&bytes, address - 0xf00, word);
    for (size_t n = 0; n < table.size(); ++n) {
        const u32 at = kTable + static_cast<u32>(n * 8);
        put<u32>(&bytes, at - 0xf00, (table[n].first - at) & 0x7fffffff);
        put<u32>(&bytes, at - 0xf00 + 4, table[n].second);
    }
    if (sections.empty()) return bytes;
    put<u32>(&bytes, 32, 0x300); put<u16>(&bytes, 46, 40); put<u16>(&bytes, 48, static_cast<u16>(sections.size() + 1));
    for (size_t n = 0; n < sections.size(); ++n) {
        const auto [start, end] = sections[n];
        const u32 header[10] = {0, elf::kShtProgBits, static_cast<u32>(elf::kShfAlloc | elf::kShfExecInstr), start, start - 0xf00, end - start, 0, 0, 4, 0};
        std::memcpy(bytes.data() + 0x300 + (n + 1) * 40, header, sizeof(header));
    }
    return bytes;
}

void unwindTables() {
    const std::vector<std::pair<u32, u32>> code = {{0x1000, kArmMove}, {0x1004, kArmReturn}, {0x1010, kArmMove}, {0x1014, kArmReturn},
                                                   {0x1020, kArmMove}, {0x1024, kArmReturn}, {0x1080, 0x80b0b0b0}};
    // The unwind instructions stand in the entry or in a table of their own, here at 0x1080.
    const std::vector<std::pair<u32, u32>> table = {{0x1000, kInline}, {0x1010, 0x1080 - (kTable + 12) + 0x80000000u}, {0x1020, kNever}, {0x1030, kNever}};
    const auto entries = [](const std::vector<u8>& bytes, std::vector<std::string>* warnings, size_t most = 100) {
        ElfImage image; expect(image.load(view(bytes)).ok(), "a program with an ARM unwind table loads");
        return collectArmUnwindEntries(image, most, warnings);
    };
    const auto good = unwound(code, table);
    std::vector<std::string> warnings;
    const auto found = entries(good, &warnings);
    expect(warnings.empty() && found.size() == 3 && found[0].start == 0x1000 && found[1].start == 0x1010 && found[2].start == 0x1020 &&
           found[0].unwinds && found[1].unwinds && !found[2].unwinds && found[1].record == kTable + 8 && found[2].record == kTable + 16,
           "the entries of an ARM unwind table without the one that ends it");
    expect(entries(unwound(code, {{0x1000, kInline}, {0x1010, kInline}}), &warnings).size() == 2, "a last entry that unwinds is a function");
    expect(entries(good, &warnings, 4).size() == 3 && warnings.empty(), "as many entries as allowed");
    expect(entries(unwound(code, table, 3), &warnings).empty() && warnings.empty(), "no other processor has this table");
    const auto refused = [&](std::vector<u8> bytes, const char* name, size_t most = 100) {
        warnings.clear();
        expect(entries(bytes, &warnings, most).empty() && warnings.size() == 1 && warnings[0].rfind(".ARM.exidx: ", 0) == 0, std::string("refused table: ") + name);
    };
    refused(good, "more entries than allowed", 3);
    refused(unwound(code, {{0x1010, kInline}, {0x1000, kInline}, {0x1030, kNever}}), "not sorted");
    refused(unwound(code, {{0x1000, 0x81b0b0b0}, {0x1030, kNever}}), "unwind instructions that do not fit into an entry");
    refused(unwound(code, {{0x1000, 0x00100000}, {0x1030, kNever}}), "unwind instructions outside the file");
    auto bytes = good; put<u32>(&bytes, kTable - 0xf00, 0x80000000u | (0x1000 - kTable));
    refused(bytes, "a distance of 32 bits");
    bytes = good; put<u32>(&bytes, 52 + 32 + 16, 28);
    refused(bytes, "half an entry");
    bytes = good; put<u32>(&bytes, 52 + 32 + 16, 0x1000);
    refused(bytes, "a table that is longer than the file");

    CodeAnalyzer::Options options; options.linearSweepFallback = false;
    const auto origin = [](const CodeAnalyzer& analyzer, Address entry, Arch mode) {
        const Function* function = analyzer.functionAt(entry);
        return function != nullptr && function->decodeArch == mode ? function->origin : FunctionOrigin::kUser;
    };
    ElfImage image; CodeAnalyzer analyzer;
    expect(image.load(view(good)).ok() && analyzer.analyze(image, options).ok() && analyzer.functions().size() == 3 &&
           origin(analyzer, 0x1010, Arch::kArm32) == FunctionOrigin::kUnwind && origin(analyzer, 0x1020, Arch::kArm32) == FunctionOrigin::kAddress,
           "an entry that unwinds is a function, the other one names an address");
    CodeAnalyzer restored;
    expect(restored.restore(image, options, analyzer.snapshot()).ok() && restored.functions().size() == 3 &&
           origin(restored, 0x1010, Arch::kArm32) == FunctionOrigin::kUnwind && origin(restored, 0x1020, Arch::kArm32) == FunctionOrigin::kAddress,
           "a saved analysis keeps what the unwind table names");
    auto invented = analyzer.snapshot();
    for (Function& function : invented.functions) if (function.entry == 0x1020) function.origin = FunctionOrigin::kUnwind;
    expect(!restored.restore(image, options, invented).ok(), "a saved analysis cannot say that another address unwinds");
    // A called function has the mode of the call, and the table still says that it is one. Linkers may set the Thumb bit.
    bytes = unwound({{0x1000, 0xfa000002}, {0x1004, kArmReturn}, {0x1010, kThumbCode}, {0x1020, kThumbCode}}, {{0x1000, kInline}, {0x1010, kInline}, {0x1021, kInline}, {0x1030, kNever}});
    expect(image.load(view(bytes)).ok() && analyzer.analyze(image, options).ok() && origin(analyzer, 0x1010, Arch::kThumb) == FunctionOrigin::kUnwind &&
           origin(analyzer, 0x1020, Arch::kThumb) == FunctionOrigin::kUnwind, "a call or the Thumb bit tells the mode of an entry");

    // `add r0, pc, #25` returns the address of Thumb code, although the functions around it are ARM code.
    bytes = unwound({{0x1000, 0xe28f0019}, {0x1004, kArmReturn}, {0x1010, kArmMove}, {0x1014, kArmReturn}, {0x1020, kThumbCode}, {0x1030, kArmMove}, {0x1034, kArmReturn}},
                    {{0x1000, kInline}, {0x1010, kInline}, {0x1020, kNever}, {0x1030, kInline}, {0x1040, kNever}});
    expect(image.load(view(bytes)).ok() && analyzer.analyze(image, options).ok() && origin(analyzer, 0x1020, Arch::kThumb) == FunctionOrigin::kAddress &&
           analyzer.addressEvidence().count(0x1020) != 0 && analyzer.addressEvidence().at(0x1020).site == 0x1000, "an address in the code comes before the unwind table");
    const u32 nothing = 0xe1a00000;
    CodeAnalyzer::IncrementalResult without;
    expect(image.applyPatch(0x1000, ByteView(reinterpret_cast<const u8*>(&nothing), 4)).ok() && analyzer.analyze(image, options).ok() &&
           analyzer.functionAt(0x1020) == nullptr, "without that address the bytes do not fit the mode that the table suggests");

    // Such an address can stand in a function that only another address names.
    bytes = unwound({{0x1000, 0xe28f0008}, {0x1004, kArmReturn}, {0x1010, 0xe28f0009}, {0x1014, kArmReturn}, {0x1020, kThumbCode}, {0x1030, kArmMove}, {0x1034, kArmReturn}},
                    {{0x1000, kInline}, {0x1010, kNever}, {0x1020, kNever}, {0x1030, kInline}, {0x1040, kNever}});
    expect(image.load(view(bytes)).ok() && analyzer.analyze(image, options).ok() && origin(analyzer, 0x1010, Arch::kArm32) == FunctionOrigin::kAddress &&
           origin(analyzer, 0x1020, Arch::kThumb) == FunctionOrigin::kAddress && analyzer.addressEvidence().at(0x1020).site == 0x1010,
           "every address in the code comes before the unwind table");
    // The Thumb function that an address names does not tell the mode of the entry behind it.
    bytes = unwound({{0x1000, 0xe28f0019}, {0x1004, kArmReturn}, {0x1010, kArmMove}, {0x1014, kArmReturn}, {0x1020, kThumbCode},
                     {0x1024, kArmMaybe}, {0x1028, kArmMaybe}, {0x102c, kArmReturn}, {0x1030, kArmMove}, {0x1034, kArmReturn}},
                    {{0x1000, kInline}, {0x1010, kInline}, {0x1020, kNever}, {0x1024, kNever}, {0x1030, kInline}, {0x1040, kNever}});
    expect(image.load(view(bytes)).ok() && analyzer.analyze(image, options).ok() && origin(analyzer, 0x1020, Arch::kThumb) == FunctionOrigin::kAddress &&
           origin(analyzer, 0x1024, Arch::kArm32) == FunctionOrigin::kAddress, "a candidate does not tell the mode of others");

    // An instruction ends where the table names a function, so the last two bytes in front of it are none.
    bytes = unwound({{0x1000, 0xf64f2001}, {0x1004, 0x477070ff}}, {{0x1000, kInline}, {0x1004, kInline}, {0x1010, kNever}});
    put<u32>(&bytes, 24, 0x1001);
    expect(image.load(view(bytes)).ok() && analyzer.analyze(image, options).ok() && origin(analyzer, 0x1004, Arch::kThumb) == FunctionOrigin::kUnwind &&
           analyzer.functionAt(0x1000)->instructions.size() == 2 && analyzer.functionAt(0x1004)->instructions.size() == 2,
           "no instruction reaches into a function of the table");

    // Code does not run on into another section, but it may jump there.
    const auto sections = [&](u32 last) {
        const auto bytes = unwound({{0x1000, kArmMove}, {0x1004, kArmReturn}, {0x1010, kArmMove}, {0x1014, last}, {0x1018, kArmMove}, {0x101c, kArmReturn}},
                                   {{0x1000, kInline}, {0x1010, kNever}, {0x1020, kNever}}, 40, {{0x1000, 0x1018}, {0x1018, 0x1020}});
        ElfImage image; CodeAnalyzer analyzer;
        expect(image.load(view(bytes)).ok() && image.sections().size() == 3 && analyzer.analyze(image, options).ok() && analyzer.functionAt(0x1000) != nullptr,
               "a program with two sections of code");
        return analyzer.functionAt(0x1010) != nullptr;
    };
    expect(!sections(kArmMove), "what runs on into the next section is no function");
    expect(sections(0xeaffffff), "a function can jump into the next section");

    // Whatever the table names has to be code.
    auto marked = options;
    marked.excludedRanges = {{0x1010, 0x1018}};
    expect(image.load(view(good)).ok() && analyzer.analyze(image, marked).ok() && analyzer.functions().size() == 2 && analyzer.functionAt(0x1010) == nullptr,
           "data is no function, although the table names it");
    bytes = unwound(code, {{0x1000, kInline}, {0x5000, kInline}, {0x5010, kNever}});
    expect(image.load(view(bytes)).ok() && analyzer.analyze(image, options).ok() && analyzer.functions().size() == 1, "the table can name an address outside the program");

    // With a limit the functions that are certain come first: the entry, what it calls and what unwinds.
    auto few = options;
    few.maxFunctions = 4;
    bytes = unwound({{0x1000, 0xeb00000e}, {0x1004, 0xeb000011}, {0x1008, kArmReturn}, {0x1010, kArmMove}, {0x1014, kArmReturn}, {0x1020, kArmMove}, {0x1024, kArmReturn},
                     {0x1040, kArmMove}, {0x1044, kArmReturn}, {0x1050, kArmMove}, {0x1054, kArmReturn}},
                    {{0x1000, kInline}, {0x1010, kInline}, {0x1020, kNever}, {0x1030, kNever}});
    expect(image.load(view(bytes)).ok() && analyzer.analyze(image, options).ok() && analyzer.functions().size() == 5 &&
           analyzer.analyze(image, few).ok() && analyzer.functions().size() == 4 && origin(analyzer, 0x1010, Arch::kArm32) == FunctionOrigin::kUnwind,
           "a limit leaves out the function that only an address names");

    // The functions around an entry tell its mode, and its bytes where these differ or where there are none.
    const auto mode = [](std::vector<std::pair<u32, Arch>> known, std::vector<u32> words, u32 start = 0x1040) {
        std::vector<std::pair<u32, u32>> written = {{0x1000, kArmMove}, {0x1004, kArmReturn}};
        for (size_t n = 0; n < words.size(); ++n) written.push_back({0x1040 + static_cast<u32>(n * 4), words[n]});
        const auto bytes = unwound(written, {});
        ElfImage image; expect(image.load(view(bytes)).ok(), "a program for the mode of an entry loads");
        ArmModes modes;
        for (const auto& [entry, arch] : known) modes.add(entry, arch);
        return modes.pointerTo(image, start) == (start | 1) ? Arch::kThumb : Arch::kArm32;
    };
    const Arch arm = Arch::kArm32, thumb = Arch::kThumb;
    const std::vector<u32> armCode = {kArmMove, kArmReturn}, thumbCode = {kThumbCode, kThumbCode};
    expect(mode({{0x1000, arm}, {0x1080, arm}}, thumbCode) == arm && mode({{0x1000, thumb}, {0x1080, thumb}}, armCode) == thumb, "both neighbours tell the mode");
    expect(mode({{0x1000, thumb}}, armCode) == thumb && mode({{0x1080, thumb}}, armCode) == thumb && mode({{0x1000, arm}}, thumbCode) == arm, "one neighbour tells the mode");
    expect(mode({{0x1000, arm}, {0x1080, thumb}}, armCode) == arm && mode({{0x1000, thumb}, {0x1080, arm}}, thumbCode) == thumb &&
           mode({}, armCode) == arm && mode({}, thumbCode) == thumb, "the bytes tell the mode");
    expect(mode({}, {kArmMove, kArmMaybe, kArmMove, kArmReturn, 1, 2, 3, 4, 5, 6}) == arm, "data behind a short function does not count");
    expect(mode({}, {kArmMaybe, kArmMove, kArmMove, kArmReturn}) == arm, "one condition at the start does not tell the mode");
    expect(mode({{0x1000, arm}, {0x1080, arm}}, armCode, 0x1042) == thumb, "ARM code starts at a multiple of 4");

    // A guess does not teach the next one: 0x1010 is Thumb code, and so is 0x1030, which is called. Between them is ARM code.
    bytes = unwound({{0x1000, kArmMove}, {0x1004, 0xfa000009}, {0x1008, kArmReturn}, {0x1010, kThumbCode}, {0x1020, kArmMove}, {0x1024, kArmReturn}, {0x1030, kThumbCode}},
                    {{0x1000, kInline}, {0x1010, kInline}, {0x1020, kInline}, {0x1030, kInline}, {0x1040, kNever}});
    expect(image.load(view(bytes)).ok() && analyzer.analyze(image, options).ok() && origin(analyzer, 0x1010, thumb) == FunctionOrigin::kUnwind &&
           origin(analyzer, 0x1020, arm) == FunctionOrigin::kUnwind && origin(analyzer, 0x1030, thumb) == FunctionOrigin::kUnwind, "only what is known tells the mode");

    // A patch may change what the bytes tell. Then the functions are found again, as in the patched file.
    bytes = unwound({{0x1000, kArmMove}, {0x1004, 0xfa000005}, {0x1008, kArmReturn}, {0x1010, kArmMove}, {0x1014, kArmMove}, {0x1018, kArmReturn}, {0x1020, kThumbCode}},
                    {{0x1000, kInline}, {0x1010, kInline}, {0x1020, kInline}, {0x1030, kNever}});
    expect(image.load(view(bytes)).ok() && analyzer.analyze(image, options).ok() && origin(analyzer, 0x1010, arm) == FunctionOrigin::kUnwind &&
           origin(analyzer, 0x1020, thumb) == FunctionOrigin::kUnwind, "the bytes tell the mode between ARM and Thumb code");
    CodeAnalyzer::IncrementalResult update;
    const u32 other = kArmMove + 1, maybe[] = {kArmMaybe, kArmMaybe};
    expect(image.applyPatch(0x1010, ByteView(reinterpret_cast<const u8*>(&other), 4)).ok() &&
           analyzer.reanalyzeChanged(image, options, {{0x1010, 0x1014}}, &update).ok() && update.used && update.functionsReanalyzed == 1,
           "a patch that leaves the mode analyzes one function again");
    expect(image.applyPatch(0x1010, ByteView(reinterpret_cast<const u8*>(maybe), 8)).ok() &&
           analyzer.reanalyzeChanged(image, options, {{0x1010, 0x1018}}, &update).ok() && !update.used, "a patch that can change the mode analyzes the file again");

    // The entry is Thumb code and calls 0x1020, which is ARM code. So is 0x1010, although nothing behind the entry has a name.
    bytes = unwound({{0x1000, 0xe80ef000}, {0x1004, 0x47704770}, {0x1010, kArmMove}, {0x1014, kArmMove}, {0x1018, kArmReturn}, {0x1020, kArmMove}, {0x1024, kArmReturn}},
                    {{0x1000, kInline}, {0x1010, kInline}, {0x1020, kInline}, {0x1030, kNever}});
    put<u32>(&bytes, 24, 0x1001);
    expect(image.load(view(bytes)).ok() && image.architectureAt(0x1010) == thumb && analyzer.analyze(image, options).ok() &&
           origin(analyzer, 0x1000, thumb) == FunctionOrigin::kEntryPoint && origin(analyzer, 0x1010, arm) == FunctionOrigin::kUnwind &&
           origin(analyzer, 0x1020, arm) == FunctionOrigin::kUnwind, "ARM code behind a Thumb function that has a name");
    expect(image.applyPatch(0x1010, ByteView(reinterpret_cast<const u8*>(&other), 4)).ok() &&
           analyzer.reanalyzeChanged(image, options, {{0x1010, 0x1014}}, &update).ok() && update.used && update.functionsReanalyzed == 1,
           "a patch behind such a function leaves the mode");
}

/// Words of the data name code. The Thumb bit tells its mode, and without it other things do.
void namedByWords() {
    CodeAnalyzer::Options options; options.linearSweepFallback = false;
    // The function `main` at 0x1000 is the entry, and the word at 0x1018 names the code at 0x1008.
    const auto named = [&](u32 word, Arch main, std::vector<u32> code, u32 unwinding, Arch mode) {
        auto bytes = elf32(40);
        put<u32>(&bytes, 0x230, 0);  // No symbol tells the mode of 0x1008.
        if (main == Arch::kArm32) {
            for (const size_t at : {24, 0x130, 0x214}) put<u32>(&bytes, at, 0x1000);
            put<u32>(&bytes, 0x100, kArmMove); put<u32>(&bytes, 0x104, kArmReturn);
        }
        put<u32>(&bytes, 0x118, word);
        for (size_t n = 0; n < 4; ++n) put<u32>(&bytes, 0x108 + n * 4, n < code.size() ? code[n] : 0xffffffff);
        if (unwinding != 0) {
            // The unwind table takes the place of the dynamic segment.
            const u32 segment[8] = {elf::kPtArmExidx, 0x180, 0x1080, 0x1080, 24, 24, elf::kPfR, 4};
            std::memcpy(bytes.data() + 84, segment, sizeof(segment));
            const u32 table[6] = {(0x1000u - 0x1080u) & 0x7fffffff, kInline, (0x1008u - 0x1088u) & 0x7fffffff, unwinding, (0x1018u - 0x1090u) & 0x7fffffff, kNever};
            std::memcpy(bytes.data() + 0x180, table, sizeof(table));
        }
        ElfImage image; CodeAnalyzer analyzer;
        expect(image.load(view(bytes)).ok() && analyzer.analyze(image, options).ok(), "a program with a word that names code");
        const Function* function = analyzer.functionAt(0x1008);
        return function != nullptr && function->decodeArch == mode ? function->origin : FunctionOrigin::kUser;
    };
    const Arch arm = Arch::kArm32, thumb = Arch::kThumb;
    const std::vector<u32> armCode = {kArmMove, kArmReturn}, thumbCode = {kThumbCode, kThumbCode}, maybe = {kArmMaybe, kArmMaybe, kArmMaybe, kArmReturn};
    expect(named(0x1009, arm, thumbCode, 0, thumb) == FunctionOrigin::kRelocation && named(0x1009, thumb, thumbCode, 0, thumb) == FunctionOrigin::kRelocation,
           "a word with the Thumb bit names Thumb code");
    expect(named(0x1008, thumb, armCode, 0, arm) == FunctionOrigin::kRelocation, "a word names ARM code behind a Thumb function");
    expect(named(0x1008, thumb, thumbCode, 0, thumb) == FunctionOrigin::kRelocation, "a word names a label in Thumb code");
    expect(named(0x1008, arm, maybe, 0, arm) == FunctionOrigin::kRelocation, "without Thumb code around it such a word names ARM code");
    expect(named(0x1008, thumb, maybe, kInline, arm) == FunctionOrigin::kUnwind, "the unwind table has no labels");
    expect(named(0x1008, thumb, maybe, kNever, arm) == FunctionOrigin::kRelocation, "an entry that does not unwind only names an address");

    // The word names a place in `main` that nothing leads to. Its Thumb code calls 0x1010.
    auto bytes = elf32(40);
    put<u32>(&bytes, 0x230, 0); put<u32>(&bytes, 0x218, 12); put<u32>(&bytes, 0x118, 0x1004);
    put<u32>(&bytes, 0x104, 0xf804f000); put<u32>(&bytes, 0x108, 0x47704770); put<u32>(&bytes, 0x110, 0x47702009);
    ElfImage image; CodeAnalyzer analyzer;
    expect(image.load(view(bytes)).ok() && analyzer.analyze(image, options).ok() && analyzer.functionAt(0x1004) == nullptr &&
           analyzer.functionAt(0x1010) != nullptr && analyzer.functionAt(0x1010)->decodeArch == thumb &&
           analyzer.functionAt(0x1010)->origin == FunctionOrigin::kCallTarget, "a label has the mode of the function around it");
}

void calledModes() {
    ElfImage image; const auto bytes = elf32(40);
    expect(image.load(view(bytes)).ok() && image.calledArchitecture(0x1000) == Arch::kArm32 && image.calledArchitecture(0x1001) == Arch::kThumb &&
           image.calledArchitecture(0x1002) == Arch::kThumb && image.calledArchitecture(0x1004) == Arch::kArm32, "a pointer to ARM or Thumb code");
    const auto other = elf32(243);
    expect(image.load(view(other)).ok() && image.calledArchitecture(0x1002) == Arch::kRiscV32, "other processors have one mode");
}
}

int main(int argc, char** argv) {
    loadContracts(40, Arch::kArm32); loadContracts(3, Arch::kX86_32); loadContracts(243, Arch::kRiscV32);
    decoderContracts();
    analyzerContracts();
    unwindTables();
    namedByWords();
    calledModes();
    for (int i = 1; i < argc; ++i) {
        std::ifstream input(argv[i], std::ios::binary);
        const std::vector<u8> bytes{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
        ElfImage image; expect(!bytes.empty() && image.load(view(bytes)).ok(), std::string("real ELF image ") + argv[i]);
        if (image.loaded()) {
            Disassembler decoder; const Address entry = image.entryPoint();
            expect(decoder.open(image.architectureAt(entry)).ok(), "real image entry decoder");
            DecodedInsn decodedEntry; expect(decoder.decodeVerbose(entry, image.memory().viewAt(entry, 16), &decodedEntry), "real image entry instruction");
            std::cout << image.formatName() << ' ' << archName(image.arch()) << ": " << image.symbols().size() << " symbols, " << image.relocations().size() << " relocations\n";
        }
    }
    std::cout << "ELF32/native decoder contracts: " << checks << " checks, " << failures << " failures\n";
    return failures ? 1 : 0;
}
