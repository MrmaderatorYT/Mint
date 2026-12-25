#pragma once
// Calling conventions written down apart from the engine's tables, library functions with a
// contract, and a writer of IR functions that follow a convention. Shared by the memory
// effect rules and by their random check.
#include "mint/ir/ir_function.h"
#include "mint/ir/memory_contract.h"
#include "mint/ir/registers.h"
#include <algorithm>
#include <initializer_list>
#include <memory>
#include <vector>

namespace mint::fixture {

struct Abi {
    const char* name; Arch arch; bool windows; u8 width; bool x86; u64 shadow;
    std::vector<u64> arguments, scratch, saved;
    u64 result, sp;
    // 32-bit x86: compilers hand the first arguments to functions of the same file in these registers.
    std::vector<u64> further = {};
    i64 returnSlot() const { return x86 ? width : 0; }
    // Arguments in registers, for a function that takes `held` of its arguments from `further`.
    size_t inRegisters(unsigned held = 0) const { return arguments.empty() ? held : arguments.size(); }
    u64 argumentRegister(size_t n) const { return arguments.empty() ? further.at(n) : arguments.at(n); }
    // Argument `n` on the stack, from the stack pointer at the call.
    i64 stackArgument(size_t n, unsigned held = 0) const { return static_cast<i64>(shadow) + static_cast<i64>(n - inRegisters(held)) * width; }
    u64 mask(u8 size) const { return size >= 8 ? ~u64{0} : (u64{1} << (size * 8)) - 1; }
};
template <typename Register> std::vector<u64> registers(Register name, std::initializer_list<unsigned> numbers) {
    std::vector<u64> out;
    for (unsigned n : numbers) out.push_back(name(n));
    return out;
}
inline std::vector<Abi> abis() {
    const auto a64 = [](std::initializer_list<unsigned> n) { return registers(arm64::kXn, n); };
    const auto a32 = [](std::initializer_list<unsigned> n) { return registers(arm32::kRn, n); };
    const auto rv = [](std::initializer_list<unsigned> n) { return registers(riscv::kXn, n); };
    const auto ia = [](std::initializer_list<unsigned> n) { return registers(x86::kGpr, n); };  // ax cx dx bx sp bp si di r8..
    return {
        {"aarch64", Arch::kAArch64, false, 8, false, 0, a64({0, 1, 2, 3, 4, 5, 6, 7}), a64({0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 30}), a64({19, 20, 21, 22}), arm64::kXn(0), arm64::kSp},
        {"x86_64", Arch::kX86_64, false, 8, true, 0, ia({7, 6, 2, 1, 8, 9}), ia({0, 7, 6, 2, 1, 8, 9, 10, 11}), ia({3, 12, 13, 14}), x86::kRax, x86::kRsp},
        {"windows64", Arch::kX86_64, true, 8, true, 32, ia({1, 2, 8, 9}), ia({0, 1, 2, 8, 9, 10, 11}), ia({3, 6, 7, 12}), x86::kRax, x86::kRsp},
        {"arm32", Arch::kArm32, false, 4, false, 0, a32({0, 1, 2, 3}), a32({0, 1, 2, 3, 12, 14}), a32({4, 5, 6, 7}), arm32::kRn(0), arm32::kSp},
        {"thumb", Arch::kThumb, false, 4, false, 0, a32({0, 1, 2, 3}), a32({0, 1, 2, 3, 12, 14}), a32({4, 5, 6, 7}), arm32::kRn(0), arm32::kSp},
        {"riscv64", Arch::kRiscV64, false, 8, false, 0, rv({10, 11, 12, 13, 14, 15, 16, 17}), rv({1, 5, 6, 7, 10, 11, 12, 13, 14, 15, 16, 17, 28, 29, 30, 31}), rv({8, 9, 18, 19}), riscv::kXn(10), riscv::kSp},
        {"riscv32", Arch::kRiscV32, false, 4, false, 0, rv({10, 11, 12, 13, 14, 15, 16, 17}), rv({1, 5, 6, 7, 10, 11, 12, 13, 14, 15, 16, 17, 28, 29, 30, 31}), rv({8, 9, 18, 19}), riscv::kXn(10), riscv::kSp},
        {"x86_32", Arch::kX86_32, false, 4, true, 0, {}, ia({0, 1, 2}), ia({3, 6, 7, 5}), x86::kRax, x86::kRsp, ia({1, 2, 0})},
    };
}

// Functions outside the program. Targets below kAllocate have no contract.
enum External : Address {
    kOpaque = 0x800000,
    kAllocate = 0x900000, kAllocateInto = 0x900100, kCopyNode = 0x900200, kFind = 0x900300, kLibrary = 0x900400, kKeep = 0x900500, kErrno = 0x900600, kFill = 0x900700,
};
inline std::shared_ptr<const MemoryContract> contractFor(Address target, u8 width) {
    MemoryContract c;
    c.set = "fixture"; c.revision = 1;
    using Result = MemoryContract::Result; using Extent = MemoryContract::Extent;
    switch (target) {
        case kAllocate: c.arguments = 1; c.result = Result::kFresh; c.sizeArgument = 0; c.setsErrno = true; break;
        case kAllocateInto: c.arguments = 2; c.writes.push_back({0, Extent::kFixed, width, MemoryContract::kNoArgument}); c.storesNew = true; c.result = Result::kScalar; break;
        case kCopyNode: c.arguments = 3; c.writes.push_back({0, Extent::kArgument, 0, 2}); c.copiesFrom = 1; c.copiesTo = 0; c.result = Result::kArgument; c.resultArgument = 0; break;
        case kFind: c.arguments = 2; c.result = Result::kInsideArgument; c.resultArgument = 0; break;
        case kLibrary: c.arguments = 2; c.library = true; c.setsErrno = true; c.result = Result::kScalar; break;
        case kKeep: c.arguments = 1; c.captures = 1; c.result = Result::kUnknown; break;
        case kErrno: c.result = Result::kErrno; break;
        case kFill: c.arguments = 1; c.writes.push_back({0, Extent::kObject, 0, MemoryContract::kNoArgument}); c.result = Result::kScalar; break;
        default: return nullptr;
    }
    return std::make_shared<MemoryContract>(c);
}

class Writer {
public:
    Writer(const Abi& abi, Address entry) : abi_(abi), w_(abi.width), entry_(entry) {}
    // What the code of a 32-bit x86 function shows about the bytes that callees without a contract remove.
    StackBehindCall behindUnknown = StackBehindCall::kKnown;
    Varnode reg(u64 offset) const { return Varnode::reg(offset, w_); }
    Varnode sp() const { return reg(abi_.sp); }
    Varnode temp(u8 size = 0) { return Varnode::temp(temps_++, size ? size : w_); }
    Varnode constant(u64 value, u8 size = 0) const { const u8 bytes = size ? size : w_; return Varnode::constant(value & abi_.mask(bytes), bytes); }
    u32 reserve() { code_.emplace_back(); successors_.emplace_back(); return static_cast<u32>(code_.size() - 1); }
    void enter(u32 block) { current_ = block; }
    void block() { enter(reserve()); }
    Address start(u32 block) const { return entry_ + block * 0x1000u; }
    // Address of the operation written last. Only a call and what puts its stack back share one.
    Address last() const { return start(current_) + 2 * (code_[current_].size() - 1); }
    void op(MintOp code, Varnode dest = {}, Varnode a = {}, Varnode b = {}) { IrInsn insn; insn.op = code; insn.dest = dest; insn.a = a; insn.b = b; code_[current_].push_back(insn); }
    void branch(Varnode condition, u32 taken, u32 other) { op(MintOp::kCondBranch, {}, condition, constant(start(taken))); successors_[current_] = {taken, other}; }
    void jump(u32 next) { op(MintOp::kBranch, {}, constant(start(next))); successors_[current_] = {next}; }
    Varnode copy(Varnode from) { const Varnode value = temp(from.size); op(MintOp::kCopy, value, from); return value; }
    Varnode plus(Varnode base, i64 offset) { const Varnode value = temp(); op(MintOp::kAdd, value, base, constant(static_cast<u64>(offset))); return value; }
    Varnode local(i64 offset) { return plus(sp(), offset); }
    void store(Varnode address, Varnode value) { op(MintOp::kStore, {}, address, value); }
    Varnode load(Varnode address, u8 size = 0) { const Varnode value = temp(size); op(MintOp::kLoad, value, address); return value; }
    // With an alignment the last preserved register keeps the stack pointer as it was.
    void enterFrame(i64 bytes, u64 alignment = 0) {
        frame_ = bytes; realigned_ = alignment != 0;
        if (realigned_) {
            op(MintOp::kSub, sp(), sp(), constant(2u * w_));
            store(sp(), top());
            op(MintOp::kAdd, top(), sp(), constant(2u * w_));
        }
        op(MintOp::kSub, sp(), sp(), constant(static_cast<u64>(bytes)));
        if (realigned_) op(MintOp::kAnd, sp(), sp(), constant(~(alignment - 1)));
    }
    // `offset` from the stack pointer at entry, with the frame in place.
    Varnode incoming(i64 offset) { return realigned_ ? plus(top(), offset) : local(frame_ + offset); }
    Varnode parameter(size_t n) { return n < abi_.inRegisters(held_) ? copy(reg(abi_.argumentRegister(n))) : load(incoming(abi_.returnSlot() + abi_.stackArgument(n, held_))); }
    // Arguments of a call lie at the bottom of the frame. A callee can take `removed` bytes of them
    // off the stack; the caller moves its stack pointer down again. `held`: see Abi::inRegisters().
    void invoke(Address target, const std::vector<Varnode>& values, u64 removed = 0, unsigned held = 0) {
        std::vector<Varnode> copies;
        for (const Varnode& value : values) copies.push_back(copy(value));
        for (size_t n = values.size(); n-- > 0;)
            if (n >= abi_.inRegisters(held)) store(local(abi_.stackArgument(n, held)), copies[n]);
        for (size_t n = std::min(values.size(), abi_.inRegisters(held)); n-- > 0;) op(MintOp::kCopy, reg(abi_.argumentRegister(n)), copies[n]);
        op(MintOp::kCall, {}, constant(target));
        if (removed) { cleanUp(removed); op(MintOp::kSub, sp(), sp(), constant(removed)); }
    }
    // The same for a caller that looks at the result.
    Varnode call(Address target, const std::vector<Varnode>& values, u64 removed = 0, unsigned held = 0) { invoke(target, values, removed, held); return copy(reg(abi_.result)); }
    void cleanUp(u64 bytes) { op(MintOp::kAdd, sp(), sp(), constant(bytes)); cleanups_.push_back({current_, static_cast<u32>(code_[current_].size() - 1)}); }
    void leaveFrame(u64 removed = 0) {
        if (realigned_) {
            op(MintOp::kSub, sp(), top(), constant(2u * w_));
            op(MintOp::kCopy, top(), load(sp()));
        }
        op(MintOp::kAdd, sp(), sp(), constant(static_cast<u64>((realigned_ ? 2 * w_ : frame_) + abi_.returnSlot()) + removed));
        op(MintOp::kReturn, {}, constant(0x7000));
    }
    IrFunction write() const {
        IrFunction ir;
        ir.arch = abi_.arch; ir.windowsAbi = abi_.windows; ir.entry = entry_; ir.name = "generated"; ir.tempCount = temps_;
        for (u32 n = 0; n < code_.size(); ++n) {
            IrBlock block;
            block.id = n; block.start = start(n); block.end = start(n + 1); block.firstInsn = static_cast<u32>(ir.insns.size()); block.insnCount = static_cast<u32>(code_[n].size()); block.successors = successors_[n];
            for (size_t i = 0; i < code_[n].size(); ++i) { ir.insns.push_back(code_[n][i]); ir.insns.back().address = block.start + 2 * i; }
            ir.blocks.push_back(block);
        }
        for (IrInsn& insn : ir.insns) if (insn.op == MintOp::kCall && insn.a.isConstant() && insn.a.offset >= kOpaque && insn.a.offset < kAllocate) insn.stackBehind = behindUnknown;
        for (const auto& cleanup : cleanups_) ir.insns[ir.blocks[cleanup.first].firstInsn + cleanup.second].address = lastCall(ir, cleanup);
        for (const auto& pad : pads_) ir.blocks[pad.first].exceptionSuccessors.push_back({pad.second, {}, {{ir.insns[ir.blocks[pad.first].firstInsn + ir.blocks[pad.first].insnCount - 1].address}}});
        for (const IrBlock& block : std::vector<IrBlock>(ir.blocks)) for (u32 next : block.successors) ir.blocks[next].predecessors.push_back(block.id);
        return ir;
    }

protected:
    const Abi& abi_; const u8 w_; const Address entry_;
    std::vector<std::vector<IrInsn>> code_; std::vector<std::vector<u32>> successors_;
    std::vector<std::pair<u32, u32>> pads_;  // Block ending in a protected call, landing pad.
    std::vector<std::pair<u32, u32>> cleanups_;  // Block, operation.
    // The call in front, in the block before when a protected call ends that one.
    static Address lastCall(const IrFunction& ir, const std::pair<u32, u32>& cleanup) {
        const IrBlock& block = ir.blocks[cleanup.second ? cleanup.first : cleanup.first - 1];
        return ir.insns[block.firstInsn + (cleanup.second ? cleanup.second : block.insnCount) - 1].address;
    }
    u32 current_ = 0, temps_ = 0;
    unsigned held_ = 0;  // Own arguments in the registers of Abi::further.
    i64 frame_ = 0;
    bool realigned_ = false;
    Varnode top() const { return reg(abi_.saved.back()); }
};

}  // namespace mint::fixture
