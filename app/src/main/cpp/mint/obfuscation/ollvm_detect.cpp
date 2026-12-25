#include "mint/obfuscation/ollvm_detect.h"

#include <cstdio>
#include <set>

namespace mint {

bool isFlattenedDispatcher(const IrFunction& function, const IrBlock& block) {
    if (block.successors.size() < 4) return false;
    std::vector<bool> leadsBack(function.blocks.size());
    std::vector<u32> pending{block.id};
    while (!pending.empty()) {
        const u32 at = pending.back();
        pending.pop_back();
        for (u32 from : function.blocks[at].predecessors)
            if (from < leadsBack.size() && !leadsBack[from]) { leadsBack[from] = true; pending.push_back(from); }
    }
    size_t back = 0;
    for (u32 to : block.successors) back += to < leadsBack.size() && leadsBack[to];
    return back * 4 >= block.successors.size() * 3;
}

bool recoverOpaquePredicate(MintOp op, const Varnode& a, const Varnode& b, bool* result) {
    if (!result) return false;
    if (op == MintOp::kXor && a == b) { *result = false; return true; }
    if (op == MintOp::kOr && a == b && a.isConstant()) { *result = a.offset != 0; return true; }
    if ((op == MintOp::kEqual || op == MintOp::kNotEqual) && a.isConstant() && b.isConstant()) {
        const bool equal = a.offset == b.offset;
        *result = op == MintOp::kEqual ? equal : !equal;
        return true;
    }
    if (op == MintOp::kAdd && b.isConstant() && b.offset == 0) return false;
    return false;
}

namespace {
/// True when operation `index` gives the same result whatever its operands hold.
bool neverChanges(const IrFunction& function, const IrBlock& block, u32 index) {
    const IrInsn& insn = function.insns[index];
    bool value = false;
    if (recoverOpaquePredicate(insn.op, insn.a, insn.b, &value)) return true;
    if (insn.op != MintOp::kOr && insn.op != MintOp::kXor) return false;
    for (u32 prior = block.firstInsn; prior < index; ++prior) {
        const IrInsn& definition = function.insns[prior];
        if (definition.op == MintOp::kNot && ((definition.dest == insn.a && definition.a == insn.b) || (definition.dest == insn.b && definition.a == insn.a))) return true;
    }
    return false;
}
}  // namespace

std::vector<OllvmFinding> detectOllvm(const IrFunction& function) {
    std::vector<OllvmFinding> findings;
    std::set<std::vector<u32>> choices;
    for (const IrBlock& block : function.blocks) {
        // An interpreter can have a copy of its choice behind every step.
        if (isFlattenedDispatcher(function, block) && choices.insert(block.successors).second)
            findings.push_back({OllvmPattern::kFlattenedDispatcher, block.id, block.start, 75});
        for (u32 at = block.firstInsn; at < block.firstInsn + block.insnCount; ++at) {
            // `xor r, r` only clears a register. It is a predicate where a jump rests on it.
            const IrInsn& jump = function.insns[at];
            if (jump.op != MintOp::kCondBranch) continue;
            u32 behind = at;  // Behind the operation that computes the condition.
            while (behind > block.firstInsn && function.insns[behind - 1].dest != jump.a) --behind;
            if (behind > block.firstInsn && neverChanges(function, block, behind - 1)) findings.push_back({OllvmPattern::kOpaquePredicate, block.id, jump.address, 92});
        }
        if (block.successors.size() == 1 && block.successors.front() == block.id) findings.push_back({OllvmPattern::kSuspiciousDeadLoop, block.id, block.start, 65});
    }
    return findings;
}

std::string controlFlowComment(const std::vector<OllvmFinding>& findings) {
    constexpr size_t kMostNamed = 8;
    const auto places = [&](OllvmPattern pattern) {
        std::string text;
        size_t count = 0;
        for (const OllvmFinding& finding : findings) {
            if (finding.pattern != pattern || ++count > kMostNamed + 1) continue;
            char place[32];
            std::snprintf(place, sizeof(place), "0x%llx", static_cast<unsigned long long>(finding.address));
            text += count == 1 ? " at " : ", ";
            text += count > kMostNamed ? "..." : place;
        }
        return text;
    };
    std::string text;
    const auto add = [&](const char* before, OllvmPattern pattern, const char* behind) {
        const std::string named = places(pattern);
        if (!named.empty()) text += (text.empty() ? "" : "; ") + std::string(before) + named + behind;
    };
    add("nearly every way leads back to the choice", OllvmPattern::kFlattenedDispatcher,
        ", as in an interpreter, a state machine or flattened code");
    add("the condition", OllvmPattern::kOpaquePredicate, " never changes");
    add("the loop", OllvmPattern::kSuspiciousDeadLoop, " has no end");
    return text.empty() ? text : "/* Control flow: " + text + " */\n";
}

}  // namespace mint
