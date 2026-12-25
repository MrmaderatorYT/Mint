#include "mint/analysis/callee_cleanup.h"

#include <algorithm>
#include <unordered_map>

#include "mint/ir/registers.h"

namespace mint {
namespace {

constexpr i32 kNone = -1, kDisagree = -2;

// The operand of `ret imm16`, whatever prefixes stand in front of it.
i32 removedBy(const InsnRecord& insn, const MemoryMap& memory) {
    u8 bytes[3];
    if (insn.size < 3 || !memory.read(insn.next() - 3, bytes, 3) || bytes[0] != 0xc2) return 0;
    return bytes[1] | bytes[2] << 8;
}

bool meet(i32* into, i32 next) {
    if (next == kNone || *into == kDisagree || *into == next) return false;
    *into = *into == kNone ? next : kDisagree;
    return true;
}

}  // namespace

void deriveRemovedArguments(const CodeMap& code, const MemoryMap& memory, std::vector<Function>* functions) {
    std::unordered_map<Address, size_t> index;
    std::vector<i32> removed(functions->size(), kNone);
    std::vector<std::pair<size_t, size_t>> onward;
    for (size_t n = 0; n < functions->size(); ++n) {
        (*functions)[n].removedArguments = 0;
        if ((*functions)[n].decodeArch == Arch::kX86_32) index.emplace((*functions)[n].entry, n);
    }
    for (const auto& item : index) {
        const Function& function = (*functions)[item.second];
        for (Address address : function.instructions) {
            const InsnRecord* insn = code.find(address);
            if (insn == nullptr) continue;
            if (insn->flow == FlowKind::kReturn) meet(&removed[item.second], removedBy(*insn, memory));
            const bool jumps = insn->flow == FlowKind::kJump || insn->flow == FlowKind::kCondJump;
            const auto target = index.find(jumps ? insn->target : insn->flow == FlowKind::kIndirectJump ? function.leavesFor(address) : kNoAddress);
            if (target != index.end() && target->second != item.second) onward.push_back({item.second, target->second});
        }
    }
    // Every value changes twice at most.
    for (bool changed = true; changed;) {
        changed = false;
        for (const auto& [from, to] : onward) changed |= meet(&removed[from], removed[to]);
    }
    for (const auto& item : index) (*functions)[item.second].removedArguments = static_cast<u16>(std::max(removed[item.second], 0));
}

unsigned addCalleeCleanup(IrFunction* function, const std::function<u32(Address)>& removedArguments) {
    if (function->arch != Arch::kX86_32) return 0;
    const auto bytes = [&](const IrInsn& insn) { return insn.op == MintOp::kCall && insn.a.isConstant() ? removedArguments(insn.a.offset) : 0; };
    if (std::none_of(function->insns.begin(), function->insns.end(), bytes)) return 0;
    std::vector<std::vector<IrInsn>> bodies(function->blocks.size());
    unsigned changed = 0;
    const auto cleanup = [&](const IrInsn& call) {
        const Varnode stack = Varnode::reg(x86::kRsp, 4);
        IrInsn insn;
        insn.op = MintOp::kAdd; insn.dest = stack; insn.a = stack;
        insn.b = Varnode::constant(bytes(call), 4); insn.address = call.address;
        ++changed;
        return insn;
    };
    for (const IrBlock& block : function->blocks) {
        for (u32 n = 0; n < block.insnCount; ++n) {
            const IrInsn& insn = function->insns[block.firstInsn + n];
            bodies[block.id].push_back(insn);
            if (!bytes(insn)) continue;
            const u32 next = block.successors.size() == 1 ? block.successors[0] : kNoBlock;
            const bool guarded = n + 1 == block.insnCount && !block.exceptionSuccessors.empty() && next < bodies.size() && next != block.id &&
                                 function->blocks[next].predecessors.size() == 1;
            auto& body = bodies[guarded ? next : block.id];
            body.insert(guarded ? body.begin() : body.end(), cleanup(insn));
        }
    }
    std::vector<IrInsn> insns;
    insns.reserve(function->insns.size() + changed);
    for (IrBlock& block : function->blocks) {
        block.firstInsn = static_cast<u32>(insns.size());
        block.insnCount = static_cast<u32>(bodies[block.id].size());
        insns.insert(insns.end(), bodies[block.id].begin(), bodies[block.id].end());
    }
    function->insns = std::move(insns);
    return changed;
}

}  // namespace mint
