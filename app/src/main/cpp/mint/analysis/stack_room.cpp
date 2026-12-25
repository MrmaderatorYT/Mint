#include "mint/analysis/stack_room.h"

#include <algorithm>
#include <array>

#include "mint/interp/executor.h"
#include "mint/ir/registers.h"

namespace mint {
namespace {

constexpr size_t kMaxInstructions = 48;
constexpr u32 kTop = 0x7f00abcc, kReturn = 0x51515150;
/// Such a helper changes eax and the flags only, and compilers count on that.
constexpr std::array<u64, 6> kKept{x86::kRcx, x86::kRdx, x86::kRbx, x86::kRbp, x86::kRsi, x86::kRdi};

/// True for `mov esp, reg` and `xchg esp, reg`. An ordinary function takes its stack pointer back from ebp.
bool setsStackPointer(Address address, u32 size, const MemoryMap& memory) {
    u8 bytes[2];
    if (size == 1) return memory.read(address, bytes, 1) && bytes[0] == 0x94;
    if (size != 2 || !memory.read(address, bytes, 2) || bytes[1] < 0xc0) return false;
    const unsigned reg = bytes[1] >> 3 & 7, other = bytes[1] & 7;
    return (bytes[0] == 0x8b && reg == 4 && other != 5) || (bytes[0] == 0x89 && other == 4 && reg != 5) || (bytes[0] == 0x87 && (reg == 4 || other == 4));
}

/// The number that the block puts into eax in front of the instruction at this index, or an invalid node.
Varnode literalSize(const IrFunction& function, const IrBlock& block, u32 at) {
    while (at-- > block.firstInsn) {
        const IrInsn& insn = function.insns[at];
        if (insn.op == MintOp::kCall || insn.op == MintOp::kCallInd || insn.op == MintOp::kIntrinsic) break;
        if (!insn.dest.isRegister() || insn.dest.offset >= x86::kRax + 8) continue;
        if (insn.op == MintOp::kCopy && insn.dest == Varnode::reg(x86::kRax, 4) && insn.a.isConstant() && insn.a.size == 4) return insn.a;
        break;
    }
    return {};
}

}  // namespace

u8 stackRoom(const Function& function, const MemoryMap& memory, Lifter* lifter, const std::function<u8(Address)>& behindJump) {
    if (function.decodeArch != Arch::kX86_32 || function.instructions.size() < 4 || function.instructions.size() > kMaxInstructions) return 0;
    bool possible = false;
    Address onward = kNoAddress;
    for (const Address address : function.instructions) {
        const auto next = std::upper_bound(function.instructions.begin(), function.instructions.end(), address);
        possible |= setsStackPointer(address, static_cast<u32>((next == function.instructions.end() ? function.highAddress : *next) - address), memory);
    }
    IrFunction ir;
    for (const Address target : function.callees) if (behindJump(target) == 1) { onward = target; possible = true; }
    if (!possible || (!lifter->ready() && !lifter->open(Arch::kX86_32).ok()) || !lifter->liftFunction(function, memory, &ir).ok()) return 0;
    const auto before = [](u64 name) { return static_cast<u32>(0x01010101 * (name + 1)); };
    u8 result = 0;
    // The last digit shows whether the stack pointer is rounded.
    for (const u32 size : {0x14u, 0x1004u, 0x2344u, 0x12344u}) {
        InterpState state(Arch::kX86_32);
        for (const u64 name : kKept) state.setRegister(name, before(name), 4);
        state.setRegister(x86::kRax, size, 4);
        state.setRegister(x86::kRsp, kTop, 4);
        state.memory().write(kTop, InterpValue::concrete(kReturn, 4), 4);
        InterpOptions options;
        options.maxSteps = 4000;
        options.stopOnCall = true;
        InterpResult run;
        if (!executeIr(ir, &state, options, &run).ok() || run.hitUnknownBranch || !run.calls.empty()) return 0;
        InterpValue top = state.registerValue(x86::kRsp, 4), back = run.returnValue;
        if (!run.returned) {
            // It has changed the number in eax only, and the helper behind the jump does the rest.
            const InterpValue rest = state.registerValue(x86::kRax, 4);
            if (onward == kNoAddress || run.stopReason != "unresolved branch" || !top.concreteLike() || !rest.concreteLike()) return 0;
            back = state.memory().read(top.bits, 4);
            top = InterpValue::concrete((top.bits + 4 - rest.bits) & 0xffffffff, 4);
        }
        if (!top.concreteLike() || !back.concreteLike() || back.bits != kReturn ||
            std::any_of(kKept.begin(), kKept.end(), [&](u64 name) { const auto held = state.registerValue(name, 4); return !held.concreteLike() || held.bits != before(name); })) return 0;
        const u32 exact = kTop + 4 - size;
        const u8 multiple = top.bits == exact ? 1 : top.bits == (exact & ~7u) ? 8 : top.bits == (exact & ~15u) ? 16 : 0;
        if (multiple == 0 || (result != 0 && result != multiple)) return 0;
        result = multiple;
    }
    return result;
}

u8 stackRoomByName(const std::string& name) {
    const size_t start = name.find_first_not_of('_');
    const std::string plain = start == std::string::npos ? "" : name.substr(start);
    return start == 0 ? 0 : plain == "chkstk" || plain == "alloca_probe" ? 1 : plain == "alloca_probe_8" ? 8 : plain == "alloca_probe_16" ? 16 : 0;
}

unsigned addStackRoom(IrFunction* function, const std::function<u8(Address)>& roomOf) {
    if (function->arch != Arch::kX86_32) return 0;
    const auto roomBehind = [&](const IrBlock& block, u32 at) -> u8 {
        const IrInsn& insn = function->insns[at];
        if (insn.op != MintOp::kCall || !insn.a.isConstant() || (at + 1 == block.firstInsn + block.insnCount && !block.exceptionSuccessors.empty())) return 0;
        return roomOf(insn.a.offset);
    };
    unsigned changed = 0;
    for (const IrBlock& block : function->blocks)
        for (u32 at = block.firstInsn; at < block.firstInsn + block.insnCount; ++at) changed += roomBehind(block, at) != 0;
    if (changed == 0) return 0;
    const Varnode stack = Varnode::reg(x86::kRsp, 4);
    std::vector<IrInsn> insns;
    insns.reserve(function->insns.size() + changed * 7);
    std::vector<std::pair<u32, u32>> ranges;
    for (const IrBlock& block : function->blocks) {
        const u32 first = static_cast<u32>(insns.size());
        for (u32 at = block.firstInsn; at < block.firstInsn + block.insnCount; ++at) {
            const u8 room = roomBehind(block, at);
            const auto add = [&](MintOp op, const Varnode& dest, const Varnode& a, const Varnode& b = {}) {
                IrInsn insn;
                insn.op = op; insn.dest = dest; insn.a = a; insn.b = b; insn.address = function->insns[at].address;
                insns.push_back(insn);
            };
            const auto held = [&](u64 name) {
                const Varnode copy = Varnode::temp(function->tempCount++, 4);
                add(MintOp::kCopy, copy, Varnode::reg(name, 4));
                return copy;
            };
            if (room == 0) { insns.push_back(function->insns[at]); continue; }
            Varnode size = literalSize(*function, block, at);
            if (!size.isConstant()) size = held(x86::kRax);
            const Varnode ecx = held(x86::kRcx), edx = held(x86::kRdx);
            insns.push_back(function->insns[at]);
            add(MintOp::kCopy, Varnode::reg(x86::kRcx, 4), ecx);
            add(MintOp::kCopy, Varnode::reg(x86::kRdx, 4), edx);
            add(MintOp::kSub, stack, stack, size);
            if (room > 1) add(MintOp::kAnd, stack, stack, Varnode::constant(static_cast<u32>(-i32{room}), 4));
        }
        ranges.push_back({first, static_cast<u32>(insns.size()) - first});
    }
    for (size_t n = 0; n < ranges.size(); ++n) { function->blocks[n].firstInsn = ranges[n].first; function->blocks[n].insnCount = ranges[n].second; }
    function->insns = std::move(insns);
    return changed;
}

}  // namespace mint
