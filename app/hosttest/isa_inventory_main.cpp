// What Mint does with the instructions compilers emit, per mnemonic (ISA-01).
//
// Input: corpus binaries, only read. Output: one tab-separated row per execution mode
// and mnemonic: uses, uses the lifter modelled, distinct encodings tried, and how many
// of those the optimizer accepted, the interpreter executed to known values and the
// assembler rebuilt from their own text.
#include <cstdlib>
#include <iostream>
#include <map>
#include <set>
#include <unordered_map>

#include "mint/analysis/code_analyzer.h"
#include "mint/base/mapped_file.h"
#include "mint/decompile/decompiler.h"
#include "mint/interp/emulator.h"
#include "mint/ir/lifter.h"
#include "mint/ir/registers.h"
#include "mint/patch/assembler.h"

using namespace mint;
namespace {
constexpr size_t kSamples = 6;
constexpr Address kCode = 0x1000;

struct Row {
    unsigned long uses = 0, lifted = 0;
    std::map<std::vector<u8>, std::string> samples;
    unsigned optimized = 0, executed = 0, assembled = 0;
};
std::map<std::pair<u8, std::string>, Row> rows;

const char* modeName(Arch arch) {
    switch (arch) {
        case Arch::kAArch64: return "aarch64";
        case Arch::kX86_64: return "x86_64";
        case Arch::kX86_32: return "x86_32";
        case Arch::kArm32: return "arm32";
        case Arch::kThumb: return "thumb";
        case Arch::kRiscV32: return "riscv32";
        case Arch::kRiscV64: return "riscv64";
        default: return "other";
    }
}
std::vector<u8> returnBytes(Arch arch) {
    switch (arch) {
        case Arch::kAArch64: return {0xc0, 0x03, 0x5f, 0xd6};
        case Arch::kArm32: return {0x1e, 0xff, 0x2f, 0xe1};
        case Arch::kThumb: return {0x70, 0x47};
        case Arch::kRiscV32: case Arch::kRiscV64: return {0x67, 0x80, 0x00, 0x00};
        default: return {0xc3};
    }
}
bool opaque(const IrInsn& insn) { return insn.op == MintOp::kIntrinsic; }

void collect(const char* path) {
    MappedFile file;
    ElfImage image;
    if (!file.open(path).ok() || !image.load(file.view()).ok()) { std::cerr << path << ": not loaded\n"; std::exit(2); }
    CodeAnalyzer analyzer;
    if (!analyzer.analyze(image, CodeAnalyzer::Options{}).ok()) { std::cerr << path << ": not analyzed\n"; std::exit(2); }
    std::unordered_map<u8, Disassembler> decoders;
    std::unordered_map<u8, Lifter> lifters;
    for (const Function& function : analyzer.functions()) {
        if (function.origin == FunctionOrigin::kPltStub) continue;
        const u8 key = static_cast<u8>(function.decodeArch);
        if (decoders.count(key) == 0 && (!decoders[key].open(function.decodeArch).ok() || !lifters[key].open(function.decodeArch).ok())) continue;
        IrFunction ir;
        const bool ok = lifters[key].liftFunction(function, image.memory(), &ir).ok();
        std::set<Address> unmodelled;
        for (const IrInsn& insn : ir.insns) if (opaque(insn)) unmodelled.insert(insn.address);
        for (Address address : function.instructions) {
            DecodedInsn decoded;
            if (!decoders[key].decodeVerbose(address, image.memory().viewAt(address, 16), &decoded)) continue;
            Row& row = rows[{key, decoded.mnemonic}];
            ++row.uses;
            row.lifted += ok && unmodelled.count(address) == 0;
            if (row.samples.size() < kSamples)
                row.samples.emplace(std::vector<u8>(decoded.bytes, decoded.bytes + decoded.record.size), decoded.text());
        }
    }
}

/// Runs one encoding on its own at 0x1000. Mapped memory is filled with return
/// instructions, so a branch anywhere ends, and every read sees a nonzero value.
void probe(Arch arch, const std::vector<u8>& bytes, const std::string& text, Row* row) {
    std::vector<u8> memory(0x40000);
    const auto ends = returnBytes(arch);
    for (size_t at = 0; at + ends.size() <= memory.size(); at += ends.size()) std::copy(ends.begin(), ends.end(), memory.begin() + at);
    std::copy(bytes.begin(), bytes.end(), memory.begin());
    for (size_t at = bytes.size(), n = 0; n < ends.size() * 8; ++at, ++n) memory[at] = ends[n % ends.size()];
    ElfImage image;
    if (!image.loadRaw(ByteView(memory.data(), memory.size()), arch, kCode, kCode).ok()) return;
    CodeAnalyzer analyzer;
    CodeAnalyzer::Options options;
    options.linearSweepFallback = false;
    if (!analyzer.analyze(image, options).ok()) return;
    const Function* function = analyzer.functionAt(kCode);
    Lifter lifter;
    IrFunction ir;
    if (function == nullptr || !lifter.open(arch).ok() || !lifter.liftFunction(*function, image.memory(), &ir).ok() || !ir.verify().empty()) return;
    std::vector<u8> again;
    row->assembled += assemble(arch, kCode, text, &again).ok() && again == bytes;
    for (const IrInsn& insn : ir.insns) if (insn.address == kCode && opaque(insn)) return;
    DecompileResult result;
    row->optimized += decompileIr(ir, &result).ok() && !result.cSource.empty();
    // Only this instruction: a trailing return or a taken branch is not the subject.
    IrFunction one = ir;
    one.blocks.resize(1);
    u32 count = 0;
    while (count < one.blocks[0].insnCount && one.insns[one.blocks[0].firstInsn + count].address == kCode) ++count;
    if (one.blocks[0].insnCount == 0 && ir.blocks.size() > 1) {  // The separate entry of a loop.
        one.blocks[0] = ir.blocks[1];
        while (count < one.blocks[0].insnCount && one.insns[one.blocks[0].firstInsn + count].address == kCode) ++count;
    }
    if (count == 0) { ++row->executed; return; }  // No effect at all, such as a hint.
    const u32 first = one.blocks[0].firstInsn;
    one.insns.assign(ir.insns.begin() + first, ir.insns.begin() + first + count);
    one.blocks[0] = IrBlock{};
    one.blocks[0].start = kCode;
    one.blocks[0].insnCount = count;
    InterpOptions run;
    run.assumeDefaultFloatingPoint = true;
    const bool wide = arch == Arch::kAArch64 || arch == Arch::kX86_64 || arch == Arch::kRiscV64;
    const bool arm = arch == Arch::kArm32 || arch == Arch::kThumb, x86 = arch == Arch::kX86_64 || arch == Arch::kX86_32;
    // Every address the instruction reads becomes known data; a second or third run
    // is needed when an address itself comes from memory.
    std::set<Address> reads;
    Emulator emulator(arch);
    for (unsigned attempt = 0; attempt < 3; ++attempt) {
        emulator = Emulator(arch);
        InterpState& state = emulator.state();
        // Vector registers hold 2.0 in every lane; integer ones a small address.
        for (u64 offset = 0; offset < registerFileSize(arch); ++offset) state.setRegister(offset, offset % 4 == 3 ? 0x40 : 0, 1);
        for (u64 offset = 0; offset + 8 <= registerFileSize(arch) && offset < 256 && !(arm && offset >= 64); offset += arm ? 4 : 8)
            state.setRegister(offset, 0x2000, wide ? 8 : 4);
        if (x86) for (u64 offset = x86::kFlagCf; offset <= x86::kFlagOf; ++offset) state.setRegister(offset, 0, 1);
        if (arch == Arch::kRiscV32 || arch == Arch::kRiscV64)  // Round to nearest, no exceptions.
            for (u64 offset = riscv::kFflags; offset < riscv::kFileSize; ++offset) state.setRegister(offset, 0, 1);
        if (x86) state.setRegister(x86::kRdx, 0, wide ? 8 : 4);  // A quotient that fits.
        if (arm) for (u64 offset = arm32::kFlagN; offset <= arm32::kFlagV; ++offset) state.setRegister(offset, 0, 1);
        for (Address address : reads) for (u64 i = 0; i < 64; ++i) state.memory().writeByte(address + i, i % 4 == 3 ? 0x40 : 0x10);
        const InterpState start = state;
        InterpResult outcome;
        if (!emulator.run(one, run, &outcome).ok() || outcome.stopReason.find("unmodeled") != std::string::npos) return;
        const size_t before = reads.size();
        for (const IrInsn& insn : one.insns)
            if (insn.op == MintOp::kLoad) {
                const InterpValue address = (insn.a.isRegister() ? start : state).read(insn.a);
                if (!address.isUnknown()) reads.insert(address.bits);
            }
        if (reads.size() == before) break;
    }
    bool known = true;
    std::set<std::pair<u64, u8>> undefined;
    for (const IrInsn& insn : one.insns) if (insn.op == MintOp::kUndefined) undefined.emplace(insn.dest.offset, insn.dest.size);
    for (const IrInsn& insn : one.insns)
        if (insn.dest.isRegister() && undefined.count({insn.dest.offset, insn.dest.size}) == 0)
            known &= !emulator.state().registerValue(insn.dest.offset, insn.dest.size).isUnknown();
    row->executed += known;
}
}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) { std::cerr << "usage: mint_isa_inventory binary...\n"; return 2; }
    for (int i = 1; i < argc; ++i) collect(argv[i]);
    for (auto& [key, row] : rows)
        for (const auto& [bytes, text] : row.samples) probe(static_cast<Arch>(key.first), bytes, text, &row);
    for (const auto& [key, row] : rows)
        std::cout << modeName(static_cast<Arch>(key.first)) << '\t' << key.second << '\t' << row.uses << '\t' << row.lifted << '\t' << row.samples.size()
                  << '\t' << row.optimized << '\t' << row.executed << '\t' << row.assembled << '\t' << row.samples.begin()->second << '\n';
    return 0;
}
