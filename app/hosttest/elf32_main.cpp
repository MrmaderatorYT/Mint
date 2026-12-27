#include <algorithm>
#include <cstring>
#include <fstream>
#include <iostream>
#include <iterator>
#include <vector>

#include "mint/loader/elf_image.h"
#include "mint/disasm/disassembler.h"
#include "mint/analysis/address_entries.h"
#include "mint/analysis/code_analyzer.h"
#include "mint/analysis/unwind_roots.h"
#include "mint/ir/lifter.h"
#include "mint/ir/normalize.h"
#include "mint/ssa/ssa_builder.h"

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

std::vector<u8> words(const std::vector<u32>& values) {
    std::vector<u8> bytes(values.size() * 4);
    for (size_t n = 0; n < values.size(); ++n) put<u32>(&bytes, n * 4, values[n]);
    return bytes;
}

/// The addresses that a program names whose code starts at 0x1000. Nothing is known about the four bytes at `gap`.
std::vector<Address> named(const ElfImage& image, Arch arch, const std::vector<u8>& code, size_t gap = SIZE_MAX) {
    Disassembler decoder;
    expect(decoder.open(arch).ok(), "the decoder opens");
    CodeMap instructions;
    for (size_t at = 0; at < code.size();) {
        InsnRecord record;
        if (!expect(decoder.decode(0x1000 + at, view(code).subview(at, code.size() - at), &record) && record.size != 0, "an instruction that names an address decodes")) break;
        if (at != gap) instructions.insert(record);
        at += record.size;
    }
    instructions.finalize();
    return writtenAddresses(image, instructions);
}

/// Where a table without a limit can end.
void namedAddressContracts() {
    using Found = std::vector<Address>;
    // The bytes of the instructions are loaded, too, so the last address is where they end.
    const auto same = [](const char* name, Arch arch, const std::vector<u8>& code, Found expected, size_t gap = SIZE_MAX, ByteOrder order = ByteOrder::kLittle) {
        ElfImage image;
        expect(image.loadRaw(view(code), arch, 0x1000, 0x1000, order).ok(), std::string(name) + " loads");
        expected.push_back(0x1000 + code.size());
        std::sort(expected.begin(), expected.end());
        expect(named(image, arch, code, gap) == expected, std::string("named addresses: ") + name);
    };
    const Arch x86 = Arch::kX86_64, a64 = Arch::kAArch64, rv64 = Arch::kRiscV64;
    same("lea rcx, [rip + d]", x86, {0x48, 0x8d, 0x0d, 0x20, 1, 0, 0}, {0x1127});
    same("mov eax, [rip + d]", x86, {0x8b, 0x05, 0x20, 1, 0, 0}, {0x1126});
    same("mov eax, [rip - d]", x86, {0x8b, 0x05, 0xf0, 0xff, 0xff, 0xff}, {0xff6});
    same("cmp dword [rip + d], n", x86, {0x81, 0x3d, 0x20, 1, 0, 0, 1, 2, 3, 4}, {0x112a});
    same("movdqa xmm0, [rip + d]", x86, {0x66, 0x0f, 0x6f, 0x05, 0x20, 1, 0, 0}, {0x1128});
    same("movss xmm8, [rip + d]", x86, {0xf3, 0x44, 0x0f, 0x10, 0x05, 0x20, 1, 0, 0}, {0x1129});
    same("movsd xmm0, [rip + d]", x86, {0xf2, 0x0f, 0x10, 0x05, 0x20, 1, 0, 0}, {0x1128});
    same("pshufb xmm0, [rip + d]", x86, {0x66, 0x0f, 0x38, 0x00, 0x05, 0x20, 1, 0, 0}, {0x1129});
    same("palignr xmm0, [rip + d], n", x86, {0x66, 0x0f, 0x3a, 0x0f, 0x05, 0x20, 1, 0, 0, 8}, {0x112a});
    same("vmovups xmm0, [rip + d]", x86, {0xc5, 0xf8, 0x10, 0x05, 0x20, 1, 0, 0}, {0x1128});
    same("vbroadcastss xmm0, [rip + d]", x86, {0xc4, 0xe2, 0x79, 0x18, 0x05, 0x20, 1, 0, 0}, {0x1129});
    same("vmovups zmm0, [rip + d]", x86, {0x62, 0xf1, 0x7c, 0x48, 0x10, 0x05, 0x20, 1, 0, 0}, {0x112a});
    same("mov rax, [rcx + d]", x86, {0x48, 0x8b, 0x81, 0x20, 1, 0, 0}, {});
    same("call and jz", x86, {0xe8, 0x05, 1, 0, 0, 0x0f, 0x84, 0x05, 1, 0, 0}, {});

    // `adrp x1` stands for the page at 0x2000.
    constexpr u32 kPage = 0xb0000001, kNothing = 0xd503201f, kSum = 0x91048020;  // add x0, x1, #0x120
    for (const ByteOrder order : {ByteOrder::kLittle, ByteOrder::kBig}) {
        same("adr", a64, words({0x30000920}), {0x1125}, SIZE_MAX, order);
        same("adrp and add", a64, words({kPage, kSum}), {0x2120}, SIZE_MAX, order);
    }
    same("adrp and add of pages", a64, words({kPage, 0x91400420}), {0x3000});
    same("adrp and ldr x", a64, words({kPage, 0xf9409420}), {0x2128});
    same("adrp and ldrb", a64, words({kPage, 0x39448420}), {0x2121});
    // What a load writes to a vector register or a store reads leaves the page where it is.
    same("adrp, ldr q and add", a64, words({kPage, 0x3dc04c21, kSum}), {0x2120, 0x2130});
    same("adrp, ldr d and add", a64, words({kPage, 0xfd409421, kSum}), {0x2120, 0x2128});
    same("adrp, str and add", a64, words({kPage, 0xf9009421, kSum}), {0x2120, 0x2128});
    same("a page that is overwritten", a64, words({kPage, 0x91048021, 0x91050020}), {0x2120});
    same("a page that a load overwrites", a64, words({kPage, 0xf9409421, kSum}), {0x2128});
    same("another register", a64, words({kPage, 0x91048040}), {});
    same("halves next to each other", a64, words({kPage, kNothing, kNothing, kNothing, kNothing, kNothing, kNothing, kNothing, kSum}), {0x2120});
    same("halves far from each other", a64, words({kPage, kNothing, kNothing, kNothing, kNothing, kNothing, kNothing, kNothing, kNothing, kSum}), {});
    same("halves in different code", a64, words({kPage, kNothing, kSum}), {}, 4);

    constexpr u32 kFar = 0x00001517;  // auipc a0, 1
    same("auipc and addi", rv64, words({kFar, 0x12050513}), {0x2120});
    same("auipc and lw", rv64, words({kFar, 0x12452583}), {0x2124});
    same("auipc, flw and addi", rv64, words({kFar, 0x12452507, 0x14050593}), {0x2124, 0x2140});
    same("auipc, addi and addi", rv64, words({kFar, 0x12050513, 0x14050593}), {0x2120});
    same("lui and addi", rv64, words({0x00002537, 0xff050513}), {0x1ff0});
    same("c.lui and addi", rv64, {0x09, 0x65, 0x13, 0x05, 0x05, 0xff}, {0x1ff0});
    same("c.lui of a negative number", Arch::kRiscV32, {0x7d, 0x75, 0x13, 0x05, 0x05, 0x01}, {0xfffff010});
    same("c.addi16sp and addi", rv64, {0x05, 0x61, 0x13, 0x05, 0x01, 0x01}, {});
    same("another register of RISC-V", rv64, words({kFar, 0x12060593}), {});
    same("addresses of 32 bits", Arch::kRiscV32, words({0xffffe517, 0x12452503}), {0xfffff124});

    // 32-bit x86 code counts from the global offset table. The rest of this image: its symbols, sections and pointers.
    Found others = {0, 0x1000, 0x1008, 0x1020, 0x1080, 0x10a4, 0x1140, 0x1166, 0x1188, 0x1200, 0x1240};
    auto bytes = elf32(3);
    put<u32>(&bytes, 0x118, 0x10a4);  // The word that the loader corrects.
    ElfImage image;
    expect(image.load(view(bytes)).ok() && image.offsetTable() == 0 && named(image, Arch::kX86_32, {0x8d, 0x83, 0x20, 1, 0, 0}).empty(),
           "without the global offset table nothing is known");
    put<u32>(&bytes, 0x140 + 6 * 8, elf::kDtPltGot); put<u32>(&bytes, 0x144 + 6 * 8, 0x11c0);
    expect(image.load(view(bytes)).ok() && image.offsetTable() == 0x11c0, "the global offset table of the dynamic section");
    expect(named(image, Arch::kX86_32, {0x90}) == others, "symbols, pointers and the ends of sections and segments");
    const auto counted = [&](const char* name, const std::vector<u8>& code, Address address) {
        Found expected = others;
        if (address != 0) expected.insert(std::upper_bound(expected.begin(), expected.end(), address), address);
        std::copy(code.begin(), code.end(), bytes.begin() + 0x100);
        expect(image.load(view(bytes)).ok() && named(image, Arch::kX86_32, code) == expected, std::string("named addresses: ") + name);
    };
    counted("lea eax, [ebx + d]", {0x8d, 0x83, 0x20, 1, 0, 0}, 0x12e0);
    counted("lea eax, [ebx - d]", {0x8d, 0x83, 0x20, 0xff, 0xff, 0xff}, 0x10e0);
    counted("mov eax, [ebx + ecx*4 + d]", {0x8b, 0x84, 0x8b, 0x20, 1, 0, 0}, 0x12e0);
    counted("movzx eax, byte [ebx + ecx + d]", {0x0f, 0xb6, 0x84, 0x0b, 0x20, 1, 0, 0}, 0x12e0);
    counted("vmovups xmm0, [ebx + d]", {0xc5, 0xf8, 0x10, 0x83, 0x20, 1, 0, 0}, 0x12e0);
    counted("lds eax, [ebx + d]", {0xc5, 0x83, 0x20, 1, 0, 0}, 0x12e0);
    counted("bound eax, [ebx + d]", {0x62, 0x83, 0x20, 1, 0, 0}, 0x12e0);
    counted("mov eax, [esp + d]", {0x8b, 0x84, 0x24, 0x20, 1, 0, 0}, 0);
    counted("mov eax, [ebp + 8]", {0x8b, 0x45, 0x08}, 0);
    counted("mov dword [ebp + 8], n", {0xc7, 0x45, 0x08, 0x20, 1, 0, 0}, 0);
    // The tables of ARM code lie in the code.
    bytes = elf32(40);
    expect(image.load(view(bytes)).ok() && named(image, Arch::kArm32, {0x07, 0, 0xa0, 0xe3}).empty(), "nothing is known about ARM programs");
}

/// Which numbers of a function are addresses. Only the loader can place this image, so they come from the program counter.
void addressesOfFunctions() {
    using Found = std::vector<Address>;
    const auto same = [](const char* name, Arch arch, std::vector<u8> code, const Found& expected, bool fixed = false) {
        const std::vector<u8> back = arch == Arch::kArm32 ? words({0xe12fff1e}) : std::vector<u8>{0x70, 0x47};  // bx lr
        code.insert(code.end(), back.begin(), back.end());
        auto bytes = elf32(40);
        if (fixed) put<u16>(&bytes, 16, elf::kEtExec);
        std::copy(code.begin(), code.end(), bytes.begin() + 0x100);
        ElfImage image;
        Disassembler decoder;
        Lifter lifter;
        CodeMap instructions;
        Function function;
        IrFunction ir;
        SsaFunction ssa;
        function.entry = 0x1000;
        function.decodeArch = arch;
        bool ready = image.load(view(bytes)).ok() && decoder.open(arch).ok() && lifter.open(arch).ok();
        for (size_t at = 0; ready && at < code.size();) {
            InsnRecord record;
            if (!(ready = decoder.decode(0x1000 + at, view(code).subview(at, code.size() - at), &record))) break;
            instructions.insert(record);
            function.instructions.push_back(record.address);
            at += record.size;
        }
        instructions.finalize();
        function.cfg = ControlFlowGraph::build(instructions, function.instructions, function.entry);
        ready = ready && lifter.liftFunction(function, image.memory(), &ir).ok();
        if (ready) normalizeRegisterAccesses(&ir);
        if (!expect(ready && buildSsa(ir, &ssa).ok(), std::string(name) + " has a model")) return;
        const Found found = namedAddresses(image, instructions, ir, ssa);
        std::string text;
        for (Address address : found) text += " " + std::to_string(address);
        expect(found == expected, std::string("addresses of a function: ") + name + " gives" + text);
    };
    const auto arm = [&](const char* name, u32 word, const Found& expected, bool fixed = false) { same(name, Arch::kArm32, words({word}), expected, fixed); };
    arm("add r0, pc, 32", 0xe28f0020, {0x1028});
    arm("sub r0, pc, 8", 0xe24f0008, {0x1000});
    arm("mov r0, pc", 0xe1a0000f, {0x1008});
    arm("add r0, r1, pc", 0xe081000f, {0x1008});
    arm("ldr r0, [pc, 32]", 0xe59f0020, {0x1028});
    arm("ldr r0, [pc, r1]", 0xe79f0001, {0x1008});
    arm("ldrh r0, [pc, 32]", 0xe1df02b0, {0x1028});
    arm("ldrd r0, [pc, 32]", 0xe1cf02d0, {0x1028, 0x102c});
    arm("vldr d0, [pc, 32]", 0xed9f0b08, {0x1028});
    arm("mov r0, 0x1100", 0xe3a00c11, {});
    arm("movw r0, 0x1100", 0xe3010100, {});
    arm("add r0, r1, 0x1100", 0xe2810c11, {});
    arm("uxtb r0, r1", 0xe6ef0071, {});
    const auto more = [&](const char* name, const std::vector<u32>& code, const Found& expected) { same(name, Arch::kArm32, words(code), expected); };
    more("mov r1, 32; add r0, r1, pc", {0xe3a01020, 0xe081000f}, {0x102c});
    // The loader corrects the word at 0x1018 and not the one behind it.
    more("ldr r0, [0x1018]; add r1, r0, 4; add r2, r0, 8", {0xe59f0010, 0xe2801004, 0xe2802008}, {0x1005, 0x1009, 0x1018});
    more("ldr r0, [0x101c]; add r1, r0, 4", {0xe59f0014, 0xe2801004}, {0x101c});
    more("ldr r1, [0x1018]; sub r0, r1, pc", {0xe59f1010, 0xe041000f}, {0x1018});
    more("ldr r1, [0x1018]; sub r0, r1, 1", {0xe59f1010, 0xe2410001}, {0x1000, 0x1018});
    // In this one every number counts, also the one that takes the Thumb bit off for `bx lr`.
    arm("mov r0, 0x1100 in a program with a fixed place", 0xe3a00c11, {0x1100, 0xfffffffe}, true);

    const auto thumb = [&](const char* name, const std::vector<u8>& code, const Found& expected, bool fixed = false) { same(name, Arch::kThumb, code, expected, fixed); };
    thumb("adr r0, 32", {0x08, 0xa0}, {0x1024});
    thumb("ldr r0, [pc, 32]", {0x08, 0x48}, {0x1024});
    thumb("nop; ldr r0, [pc, 32]", {0x00, 0xbf, 0x08, 0x48}, {0x1024});  // This one rounds the counter down to a multiple of four.
    thumb("nop; add r0, pc", {0x00, 0xbf, 0x78, 0x44}, {0x1006});
    thumb("add r0, pc", {0x78, 0x44}, {0x1004});
    thumb("mov r0, pc", {0x78, 0x46}, {0x1004});
    thumb("ldr.w r0, [pc, 32]", {0xdf, 0xf8, 0x20, 0x00}, {0x1024});
    thumb("ldr.w r0, [pc, -4]", {0x5f, 0xf8, 0x04, 0x00}, {0x1000});
    thumb("ldrb.w r0, [pc, 32]", {0x9f, 0xf8, 0x20, 0x00}, {0x1024});
    thumb("ldrd r0, [pc, 32]", {0xdf, 0xe9, 0x08, 0x01}, {0x1024, 0x1028});
    thumb("vldr d0, [pc, 32]", {0x9f, 0xed, 0x08, 0x0b}, {0x1024});
    thumb("adr.w r0, 32", {0x0f, 0xf2, 0x20, 0x00}, {0x1024});
    thumb("adr.w r0, -4", {0xaf, 0xf2, 0x04, 0x00}, {0x1000});
    thumb("adr.w r0, 2048", {0x0f, 0xf6, 0x00, 0x00}, {0x1804});
    thumb("movw r0, 0x1100", {0x41, 0xf2, 0x00, 0x10}, {});
    thumb("mov.w r0, 0x1100", {0x4f, 0xf4, 0x88, 0x50}, {});
    thumb("add.w r0, r1, 0x1100", {0x01, 0xf5, 0x88, 0x50}, {});
    thumb("movw r0, 0x1100 in a program with a fixed place", {0x41, 0xf2, 0x00, 0x10}, {0x1100, 0xfffffffe}, true);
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
    const auto named = [&](u32 word, Arch main, std::vector<u32> code, u32 unwinding, Arch mode, u32 size = 8, u32 other = 0, u32 first = kArmMove) {
        auto bytes = elf32(40);
        put<u32>(&bytes, 0x230, 0);  // No symbol tells the mode of 0x1008.
        put<u32>(&bytes, 0x218, size);
        put<u32>(&bytes, 0x37c, 0x18);  // The words lie behind the code.
        if (other != 0) { put<u32>(&bytes, 0x11c, other); put<u32>(&bytes, 0x288, 0x101c); put<u32>(&bytes, 0x28c, 23); put<u32>(&bytes, 0x3f4, 16); }
        if (main == Arch::kArm32) {
            for (const size_t at : {24, 0x130, 0x214}) put<u32>(&bytes, at, 0x1000);
            put<u32>(&bytes, 0x100, first); put<u32>(&bytes, 0x104, kArmReturn);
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

    expect(named(0x1009, arm, {0, 0, kThumbCode}, 0, thumb) == FunctionOrigin::kUser && named(0x1008, arm, {0, kArmReturn}, 0, arm) == FunctionOrigin::kUser,
           "no function starts with empty bytes");
    expect(named(0x1009, arm, {}, 0, thumb) == FunctionOrigin::kUser && named(0x1008, arm, {}, 0, arm) == FunctionOrigin::kUser, "no function starts without an instruction");
    expect(named(0x1009, arm, {0x47700000}, 0, thumb) == FunctionOrigin::kRelocation, "two empty bytes can be code");
    // The code up to the first call has to be that of a function.
    const auto function = [&](const char* what, const std::vector<u32>& code, bool is) {
        for (const u32 size : {8, 0})  // The size in the symbol of `main` says what belongs to it, and so does its code.
            expect((named(0x1008, arm, code, 0, arm, size) == FunctionOrigin::kRelocation) == is, std::string("a word names ") + what);
    };
    function("str r4, [r0]; bx lr", {0xe5804000, kArmReturn}, false);
    function("mov r4, 1; str r4, [r0]; bx lr", {0xe3a04001, 0xe5804000, kArmReturn}, true);
    function("eor r4, r4, r4; str r4, [r0]; bx lr", {0xe0244004, 0xe5804000, kArmReturn}, true);
    function("a jump to `main`", {0xeafffffc}, true);
    function("a jump into `main`", {0xeafffffd}, false);
    function("a jump to nothing", {0xea0fffff}, false);
    function("code that runs into constants", {kArmMove, kArmMove, 0xffffffff}, false);
    function("a call with constants behind it", {kArmMove, 0xebfffffb, 0xffffffff}, true);
    function("a call into `main`", {kArmMove, 0xebfffffc, 0xffffffff}, true);
    function("a call of nothing", {kArmMove, 0xeb0fffff, 0xffffffff}, false);
    function("a call with code of somebody else behind it", {kArmMove, 0xebfffffb, 0xe5804000, kArmReturn}, true);
    function("1: ldr r1, [r4], #4; subs r0, r0, #1; bne 1b; bx lr", {0xe4941004, 0xe2500001, 0x1afffffc, kArmReturn}, false);
    expect(named(0x1008, arm, {kArmMove, kArmMove, kArmReturn}, 0, arm, 8, 0x100c) == FunctionOrigin::kRelocation, "a word names code that runs into the code of another word");
    // `main` is beq 0x1008; bx lr. Its other way goes back to the return.
    expect(named(0x1008, arm, {kArmMove, 0xeafffffc}, 0, arm, 0, 0, 0x0a000000) == FunctionOrigin::kUser, "a word names a way through `main`");
    // As ARM code this would be fine: ldrbmi r6, [r0, -r12]!; bx lr. It lies behind Thumb code and is str r4, [r1]; bx lr.
    expect(named(0x1008, thumb, {0x4770600c, kArmReturn}, 0, thumb) == FunctionOrigin::kUser && named(0x1008, thumb, {0x4770600c, kArmReturn}, 0, arm) == FunctionOrigin::kUser,
           "a word names a label in Thumb code that uses a register of its function");
    // test ecx, ecx; je 1f; mov ebx, [ecx]; 1: test ecx, ecx; je 2f; mov [edx], ebx; 2: ret. Without the first jump it is a function, too.
    for (const u8 jump : {0x74, 0x90}) {
        std::vector<u8> twice = elf32(3);
        const u8 code[13] = {0x85, 0xc9, jump, static_cast<u8>(jump == 0x74 ? 2 : 0x90), 0x8b, 0x19, 0x85, 0xc9, 0x74, 2, 0x89, 0x1a, 0xc3};
        std::memcpy(twice.data() + 0x108, code, sizeof(code)); put<u32>(&twice, 0x118, 0x1008);
        ElfImage image; CodeAnalyzer analyzer;
        expect(image.load(view(twice)).ok() && analyzer.analyze(image, options).ok() && analyzer.functionAt(0x1008) != nullptr, "a word names code that tests a condition twice");
    }
    for (const auto& [machine, code] : {std::pair{u16{3}, 0x00c3c031u}, std::pair{u16{243}, 0x00008067u}}) {  // xor eax, eax and ret; ret
        auto empty = elf32(machine);
        put<u32>(&empty, 0x118, 0x1008);
        ElfImage image; CodeAnalyzer analyzer, saved; CodeAnalyzer::IncrementalResult update;
        expect(image.load(view(empty)).ok() && analyzer.analyze(image, options).ok() && analyzer.functionAt(0x1008) == nullptr, "a word names an empty place");
        expect(saved.restore(image, options, analyzer.snapshot()).ok() && saved.functionAt(0x1008) == nullptr, "a word names an empty place in a saved analysis");
        expect(image.applyPatch(0x1008, ByteView(reinterpret_cast<const u8*>(&code), 4)).ok() && saved.reanalyzeChanged(image, options, {{0x1008, 0x100c}}, &update).ok() &&
               (update.used || saved.analyze(image, options).ok()) && saved.functionAt(0x1008) != nullptr &&
               saved.functionAt(0x1008)->origin == FunctionOrigin::kRelocation, "a patch puts code into an empty place");
    }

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
    namedAddressContracts();
    addressesOfFunctions();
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
