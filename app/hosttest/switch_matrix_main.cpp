// Checks recovered jump tables by execution. Input lines: function, selector, value, expected result, recovered
// index or -1, number of cases. The interpreter runs the lifted code; it knows nothing about the range proof.
// It runs the functions that this code calls, too.
// A function with an unproved jump is reported with the labels that the table names. It runs as well, and a run
// may end at a jump whose targets are not known.
#include <algorithm>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <set>
#include <sstream>

#include "mint/interp/emulator.h"
#include "mint/ir/lifter.h"
#include "mint/ir/registers.h"
#include "mint/session.h"

using namespace mint;
namespace {
constexpr Address kStack = 0x6000000, kBuffer = 0x6100000;

struct Body { const Function* function = nullptr; IrFunction ir; std::string text; };
struct Open { bool claimed = false, indexed = false; size_t labels = 0; unsigned stopped = 0; };

std::vector<u64> argumentRegisters(Arch arch, bool windows) {
    if (arch == Arch::kAArch64) return {arm64::kXn(0), arm64::kXn(1), arm64::kXn(2)};
    if (arch == Arch::kArm32 || arch == Arch::kThumb) return {arm32::kRn(0), arm32::kRn(1), arm32::kRn(2), arm32::kRn(3)};
    if (arch == Arch::kRiscV32 || arch == Arch::kRiscV64) return {riscv::kXn(10), riscv::kXn(11), riscv::kXn(12), riscv::kXn(13)};
    if (arch == Arch::kX86_64 && windows) return {x86::kRcx, x86::kRdx, x86::kGpr(8)};
    if (arch == Arch::kX86_64) return {x86::kRdi, x86::kRsi, x86::kRdx};
    return {};
}

u64 stackRegister(Arch arch) {
    return arch == Arch::kAArch64 ? arm64::kSp : arch == Arch::kArm32 || arch == Arch::kThumb ? arm32::kSp :
        arch == Arch::kRiscV32 || arch == Arch::kRiscV64 ? riscv::kSp : x86::kRsp;
}

/// Runs a function with everything it calls. The interpreter stops at a call; what is behind it becomes an entry.
Status follow(Emulator& emulator, const std::map<Address, const IrFunction*>& known, const IrFunction& function, u8 word,
              std::set<u32>* entered, InterpResult* result, unsigned depth = 0) {
    constexpr Address kBehind = 0x7fff0000;
    const bool x86 = function.arch == Arch::kX86_32 || function.arch == Arch::kX86_64;
    IrFunction rest;
    for (const IrFunction* next = &function;;) {
        std::set<u32> blocks;
        InterpOptions options;
        options.stopOnCall = true;
        options.enteredBlocks = &blocks;
        *result = {};
        const Status status = emulator.run(*next, options, result);
        for (u32 id : blocks) if (entered && id < function.blocks.size()) entered->insert(id);
        if (!status.ok() || !result->stoppedOnCall || result->stopReason != "call") return status;
        const InterpCall call = result->calls.back();
        const auto callee = known.find(call.target & ~Address{function.arch == Arch::kThumb});
        if (callee == known.end() || depth > 4) return status;
        InterpState& state = emulator.state();
        if (x86) {
            const u64 stack = state.registerValue(x86::kRsp, word).bits - word;
            state.setRegister(x86::kRsp, stack, word);
            state.memory().write(stack, InterpValue::concrete(kBehind, word), word);
        }
        InterpResult inner;
        const Status called = follow(emulator, known, *callee->second, word, nullptr, &inner, depth + 1);
        if (!called.ok() || !inner.returned) { result->stopReason = "callee: " + inner.stopReason; return called; }
        for (const Varnode& unit : abiCallerSavedRegisters(function.arch, function.windowsAbi)) state.write(unit, InterpValue::unknown(unit.size));
        const auto at = std::find_if(function.insns.begin(), function.insns.end(), [&](const IrInsn& insn) { return insn.op == MintOp::kCall && insn.address == call.address; });
        const u32 index = static_cast<u32>(at - function.insns.begin());
        const auto block = std::find_if(function.blocks.begin(), function.blocks.end(), [&](const IrBlock& item) { return index >= item.firstInsn && index < item.firstInsn + item.insnCount; });
        rest = function;
        rest.blocks.push_back(*block);
        rest.blocks.back().id = static_cast<u32>(function.blocks.size());
        rest.blocks.back().start = rest.entry = kBehind;
        rest.blocks.back().firstInsn = index + 1;
        rest.blocks.back().insnCount = block->firstInsn + block->insnCount - index - 1;
        next = &rest;
    }
}
}  // namespace

int main(int argc, char** argv) {
    if (argc != 3) return 2;
    Session session;
    if (!session.openPath(argv[1]).ok() || !session.analyze().ok()) { std::cerr << "cannot analyze " << argv[1] << '\n'; return 2; }
    std::map<std::string, Body> bodies;
    for (const auto& function : session.analyzer().functions()) {
        Lifter lifter;
        Body body;
        body.function = &function;
        if (!lifter.open(function.decodeArch).ok() || !lifter.liftFunction(function, session.image().memory(), &body.ir).ok() ||
            !body.ir.verify().empty()) continue;
        body.text = session.decompiledCFor(function.entry);
        std::string name = session.nameAt(function.entry);
        if (name.size() > 1 && name[0] == '_') name.erase(0, 1);  // Mach-O and i386 COFF decoration.
        bodies.emplace(std::move(name), std::move(body));
    }
    std::map<Address, const IrFunction*> known;
    for (const auto& [name, body] : bodies) known.emplace(body.function->entry, &body.ir);
    unsigned runs = 0, failures = 0;
    std::map<std::string, std::set<u64>> seen;
    std::map<std::string, Open> left;
    std::set<std::string> reported, called;
    std::ifstream table(argv[2]);
    for (std::string line; std::getline(table, line);) {
        std::istringstream fields(line);
        std::string name;
        i64 selector = 0, value = 0, expected = 0, index = 0;
        size_t cases = 0;
        fields >> name >> selector >> value >> expected >> index >> cases;
        const auto fail = [&](const std::string& why) {
            ++failures;
            if (reported.insert(name + why).second) std::cout << "wrong\t" << name << "\tselector " << selector << ": " << why << '\n';
        };
        const auto found = bodies.find(name);
        if (found == bodies.end()) { fail("function not lifted"); continue; }
        const Body& body = found->second;
        const ResolvedIndirectJump* jump = nullptr;
        size_t labels = 0;
        for (const auto& item : body.function->resolvedIndirectJumps) {
            labels = std::max(labels, item.targets.size());
            if (item.switchCases.size() == cases) jump = &item;
        }
        if (!jump && body.function->indirectJumps == 0) continue;  // The compiler made a call of it.
        if (!jump && std::any_of(body.function->instructions.begin(), body.function->instructions.end(),
                                 [&](Address at) { return session.analyzer().leavesThroughPointer(body.function->entry, at); })) {
            if (called.insert(name).second) std::cout << "call\t" << name << '\n';
            if (body.function->incomplete || body.text.find("Unresolved indirect transfer") != std::string::npos || body.text.find(")call)(") == std::string::npos)
                fail("the call through a table of functions is not in the text");
            continue;
        }
        const bool proven = jump && !body.function->incomplete;
        // Nothing may be claimed about a table without a proof.
        if (!proven) left.insert({name, {!body.function->incomplete || body.text.find("proven table indices") != std::string::npos, jump != nullptr, labels, 0}});
        else if (body.text.find("proven table indices") == std::string::npos) fail("no indexed switch in pseudo-C");
        const Arch arch = body.function->decodeArch;
        Emulator emulator(arch);
        InterpState& state = emulator.state();
        state.memory().map(session.image().memory(), InterpMemory::Outside::Scratch);
        for (const ElfRelocation& relocation : session.image().relocations())
            if (Address pointer = 0; session.image().resolvePointer(relocation.offset, &pointer))
                state.memory().write(relocation.offset, InterpValue::concrete(pointer, session.image().pointerSize()), session.image().pointerSize());
        for (u64 at = 0; at < registerFileSize(arch); ++at) state.setRegister(at, 0, 1);
        const u8 word = session.image().pointerSize();
        state.setRegister(stackRegister(arch), kStack, word);
        for (u64 at = 0; at < 0x200; ++at) state.memory().writeByte(kStack - 0x100 + at, 0);
        for (u64 n = 0; n < 8; ++n)
            state.memory().write(kBuffer + n * 4, InterpValue::concrete(static_cast<u32>((selector + i64(n) * 3) & 31), 4), 4);
        std::vector<u64> values{static_cast<u64>(selector), static_cast<u64>(value), kBuffer};
        if (word == 4 && name == "wide") values.insert(values.begin() + 1, static_cast<u64>(selector) >> 32);
        const auto registers = argumentRegisters(arch, session.image().memory().windowsAbi());
        for (unsigned n = 0; n < values.size(); ++n) {
            // The upper half of a 32-bit argument is not defined by any 64-bit convention here.
            const bool narrow = word == 8 && n < 2 && name != "wide";
            const u64 bits = arch == Arch::kRiscV64 && narrow ? u64(i64(static_cast<i32>(values[n])))
                : narrow ? (values[n] & 0xffffffff) | u64{0xa5a5a5a5} << 32 : values[n];
            if (registers.empty()) state.memory().write(kStack + 4 + n * 4, InterpValue::concrete(static_cast<u32>(bits), 4), 4);
            else state.setRegister(registers[n], bits, word);
        }
        std::set<u32> entered;
        InterpResult result;
        const Status status = follow(emulator, known, body.ir, word, &entered, &result);
        if (!proven && status.ok() && !result.returned && result.stopReason == "indirect branch") { ++left[name].stopped; continue; }
        ++runs;
        if (!status.ok() || !result.returned) { fail("did not return: " + result.stopReason); continue; }
        const bool x86 = arch == Arch::kX86_32 || arch == Arch::kX86_64;
        const InterpValue got = state.registerValue(x86 ? x86::kRax : registers.front(), 4);
        if (!got.concreteLike() || static_cast<i32>(got.bits) != static_cast<i32>(expected)) fail("another result than the source");
        const auto visits = [&](Address address) {
            return std::any_of(entered.begin(), entered.end(), [&](u32 id) { return body.ir.blocks[id].start == address; });
        };
        if (index < 0 || !jump) continue;  // A table without a proof still says which value leads to which label.
        const auto arm = std::find_if(jump->switchCases.begin(), jump->switchCases.end(), [&](const auto& item) { return item.value == static_cast<u64>(index); });
        if (arm == jump->switchCases.end() || !visits(arm->target)) { fail("the label of this index names another block"); continue; }
        seen[name].insert(static_cast<u64>(index));
    }
    for (const auto& [name, open] : left)
        std::cout << "open\t" << name << '\t' << (open.claimed ? "CLAIMED" : "partial") << '\t' << open.labels << '\t' << (open.indexed ? "indexed" : "by address") << '\t' << open.stopped << '\n';
    unsigned labels = 0;
    for (const auto& [name, indices] : seen) labels += static_cast<unsigned>(indices.size());
    std::cout << "passed\t" << runs << '\t' << labels << '\t' << seen.size() << '\n';
    return failures != 0;
}
