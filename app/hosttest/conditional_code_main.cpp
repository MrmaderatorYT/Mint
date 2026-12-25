// Checks how conditional instructions of ARM and Thumb are put together (BLK-35).
//
// usage: mint_conditional_code_test elf [runs]
//
// Neighbouring instructions with the same condition or the opposite one become one test with two parts. The functions of
// the ELF are random code made by conditional_code_test.py and are only read. Each one is lifted as it is, and once more
// with every instruction in a block of its own, where nothing is put together. In the interpreter both must leave the
// same registers, flags and memory behind, with the same calls.
#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <random>
#include <set>
#include <string>

#include "mint/analysis/cfg.h"
#include "mint/analysis/code_map.h"
#include "mint/base/mapped_file.h"
#include "mint/disasm/disassembler.h"
#include "mint/interp/executor.h"
#include "mint/ir/lifter.h"
#include "mint/ir/registers.h"
#include "mint/loader/elf_image.h"

using namespace mint;
namespace {

/// What the code reads and writes: around r4, and around the stack pointer.
constexpr Address kData = 0x20000000, kStack = 0x30000000;
constexpr u32 kAround = 256;
constexpr u32 kValues[] = {0, 1, 2, 5, 7, 0x7f, 0x80, 0xff, 0x100, 0x7fffffff, 0x80000000, 0xffffffff};

InterpState randomState(Arch arch, std::mt19937_64* random) {
    InterpState state(arch);
    for (unsigned n = 0; n < 15; ++n)
        state.setRegister(arm32::kRn(n), (*random)() % 4 == 0 ? static_cast<u32>((*random)()) : kValues[(*random)() % std::size(kValues)], 4);
    state.setRegister(arm32::kRn(4), kData, 4);
    state.setRegister(arm32::kRn(13), kStack, 4);
    for (u64 flag = arm32::kFlagN; flag <= arm32::kFlagV; ++flag) state.setRegister(flag, (*random)() & 1, 1);
    for (const Address base : {kData, kStack})
        for (Address at = base - kAround; at < base + kAround; ++at) state.memory().writeByte(at, static_cast<u8>((*random)()));
    return state;
}

bool same(const InterpValue& a, const InterpValue& b) {
    return a.isUnknown() == b.isUnknown() && (a.isUnknown() || a.bits == b.bits);
}

/// The first thing in which two runs differ, or nothing.
std::string difference(const InterpState& a, const InterpResult& one, const InterpState& b, const InterpResult& other) {
    if (one.stopReason != other.stopReason) return "ends with `" + one.stopReason + "` and with `" + other.stopReason + "`";
    if (one.calls.size() != other.calls.size()) return std::to_string(one.calls.size()) + " and " + std::to_string(other.calls.size()) + " calls";
    for (size_t n = 0; n < one.calls.size(); ++n) {
        const InterpCall &x = one.calls[n], &y = other.calls[n];
        if (x.address != y.address || x.target != y.target || !std::equal(x.arguments.begin(), x.arguments.end(), y.arguments.begin(), y.arguments.end(), same))
            return "call " + std::to_string(n);
    }
    for (unsigned n = 0; n < 15; ++n)
        if (!same(a.registerValue(arm32::kRn(n), 4), b.registerValue(arm32::kRn(n), 4))) return "r" + std::to_string(n);
    for (u64 flag = arm32::kFlagN; flag <= arm32::kFlagV; ++flag)
        if (!same(a.registerValue(flag, 1), b.registerValue(flag, 1))) return std::string("flag ") + "NZCV"[flag - arm32::kFlagN];
    for (const Address base : {kData, kStack})
        for (Address at = base - kAround; at < base + kAround; ++at) {
            u8 x = 0, y = 0;
            const bool known = a.memory().readByte(at, &x), again = b.memory().readByte(at, &y);
            if (known != again || x != y) return "a byte of memory";
        }
    return {};
}

/// The conditions that are tested, by a jump or for a value.
size_t tests(const IrFunction& function) {
    return static_cast<size_t>(std::count_if(function.insns.begin(), function.insns.end(), [](const IrInsn& insn) { return insn.op == MintOp::kCondBranch; }));
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 2 && argc != 3) { std::cerr << "usage: mint_conditional_code_test elf [runs]\n"; return 2; }
    const size_t runs = argc == 3 ? std::strtoul(argv[2], nullptr, 10) : 24;
    MappedFile file;
    ElfImage image;
    if (!file.open(argv[1]).ok() || !image.load(file.view()).ok()) return 2;
    std::mt19937_64 random(35);
    std::set<Address> seen;
    size_t functions = 0, joined = 0, alone = 0, unread = 0, wrong = 0, open = 0, calls = 0, returns = 0;
    for (const ElfSymbol& symbol : image.symbols()) {
        if (symbol.size == 0 || symbol.name.empty() || symbol.name[0] != 's' || !seen.insert(symbol.value).second) continue;
        Function function;
        function.entry = image.canonicalAddress(symbol.value);
        function.decodeArch = image.architectureAt(symbol.value);
        CodeMap code;
        Disassembler disassembler;
        Lifter lifter;
        if (!disassembler.open(function.decodeArch).ok() || !lifter.open(function.decodeArch).ok()) return 2;
        for (Address at = function.entry; at < function.entry + symbol.size;) {
            InsnRecord record;
            if (!disassembler.decode(at, image.memory().viewAt(at, 4), &record)) break;
            // The low bit of a target says Thumb.
            if (record.hasKnownTarget()) record.target = image.canonicalAddress(record.target);
            code.insert(record);
            function.instructions.push_back(at);
            at = record.next();
        }
        code.finalize();
        // Something could lead to every instruction.
        ResolvedIndirectJump everywhere;
        everywhere.targets = function.instructions;
        IrFunction lifted[2];
        bool good = function.instructions.back() + code.find(function.instructions.back())->size == function.entry + symbol.size;
        for (const bool apart : {false, true}) {
            Function shape = function;
            shape.cfg = ControlFlowGraph::build(code, function.instructions, function.entry, apart ? std::vector<ResolvedIndirectJump>{everywhere} : std::vector<ResolvedIndirectJump>{}, {});
            good = good && lifter.liftFunction(shape, image.memory(), &lifted[apart]).ok() && lifted[apart].verify().empty() && lifted[apart].intrinsicCount == 0;
        }
        if (!good) {
            ++unread;
            std::cout << "not read: " << symbol.name << '\n';
            continue;
        }
        ++functions;
        joined += tests(lifted[0]);
        alone += tests(lifted[1]);
        for (size_t run = 0; run < runs; ++run) {
            const InterpState start = randomState(function.decodeArch, &random);
            InterpState state[2] = {start, start};
            InterpResult result[2];
            InterpOptions options;
            options.stopOnCall = run % 2 != 0;
            options.maxSteps = 500;
            for (const int n : {0, 1})
                if (!executeIr(lifted[n], &state[n], options, &result[n]).ok()) return 2;
            // A call leaves the flags open, and the interpreter just goes on then. A loop without end stops anywhere.
            if (result[0].hitUnknownBranch || result[1].hitUnknownBranch || result[0].hitCycleLimit || result[1].hitCycleLimit) { ++open; continue; }
            calls += result[1].calls.size();
            returns += result[1].returned;
            const std::string found = difference(state[0], result[0], state[1], result[1]);
            if (found.empty()) continue;
            ++wrong;
            if (wrong <= 20) std::cout << "wrong: " << symbol.name << ": " << found << '\n';
            break;
        }
    }
    std::cout << "functions " << functions << ", conditional jumps " << joined << " instead of " << alone << ", runs with calls " << calls << ", with a return " << returns
              << ", without an end " << open << ", not read " << unread << ", wrong " << wrong << '\n';
    return wrong != 0 || unread != 0;
}
