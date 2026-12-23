#include "mint/ssa/path_conditions.h"

#include <algorithm>

namespace mint {
namespace {

constexpr u32 kNowhere = ~u32{0};      // Constants and entry values are there before the first block.
constexpr unsigned kMaxFacts = 64;     // Conditions followed upwards from one block.
constexpr u32 kBoth = 0x100;           // Not an operation of the IR: two conditions that hold together.

/// The value depends on its operands alone.
bool pure(MintOp op) {
    switch (op) {
        case MintOp::kInvalid: case MintOp::kLoad: case MintOp::kStore: case MintOp::kCall: case MintOp::kCallInd:
        case MintOp::kIntrinsic: case MintOp::kUndefined: case MintOp::kVectorLoad: case MintOp::kVectorStore:
            return false;
        default:
            return true;
    }
}

}  // namespace

PathConditions::PathConditions(const SsaFunction& function, const Dominance& dominance)
    : f_(function), dominance_(dominance), depth_(function.blocks.size()), facts_(function.values.size()) {
    for (u32 block : dominance.rpo) depth_[block] = dominance.idom[block] == block ? 0 : depth_[dominance.idom[block]] + 1;

    // Equal expressions over equal values get the number of the first one.
    std::vector<u32> number(function.values.size()), computed(function.values.size(), kNowhere);
    std::vector<bool> flag(function.values.size());
    std::map<u32, std::pair<u32, u32>> differences;
    std::map<std::pair<u64, u8>, u32> constants;
    for (SsaId id = 0; id < function.values.size(); ++id) {
        const SsaValue& value = function.values[id];
        number[id] = value.def == SsaDef::kConstant ? constants.try_emplace({value.storage.offset, value.storage.size}, id).first->second : id;
        if (value.def == SsaDef::kPhi && value.defIndex < function.phis.size()) computed[id] = function.phis[value.defIndex].block;
        if (value.def == SsaDef::kInsn && value.defIndex < function.insns.size()) computed[id] = function.insns[value.defIndex].block;
        facts_[id] = name(static_cast<u32>(MintOp::kInvalid), number[id], 0, computed[id]);
    }
    const auto constant = [&](SsaId id, u64 expected) {
        return id < function.values.size() && function.values[id].def == SsaDef::kConstant && function.values[id].storage.offset == expected;
    };
    std::map<std::tuple<MintOp, u8, u8, u32, u32, u32>, u32> known;
    for (u32 block : dominance.rpo) {
        const SsaBlock& current = function.blocks[block];
        for (u32 index = current.firstInsn; index < current.firstInsn + current.insnCount; ++index) {
            const SsaInsn& insn = function.insns[index];
            const SsaId id = insn.dest;
            if (id >= function.values.size() || !pure(insn.op)) continue;
            u32 operands[3] = {kNowhere, kNowhere, kNowhere}, at = kNowhere;
            for (unsigned slot = 0; slot < 3; ++slot) if (insn.use[slot] < function.values.size()) {
                operands[slot] = number[insn.use[slot]];
                at = later(at, computed[insn.use[slot]]);
            }
            const SsaId a = insn.use[0], b = insn.use[1];
            computed[id] = at;
            const bool unchanged = insn.op == MintOp::kCopy || ((insn.op == MintOp::kAdd || insn.op == MintOp::kSub || insn.op == MintOp::kOr || insn.op == MintOp::kXor) && constant(b, 0));
            number[id] = unchanged ? operands[0] :
                known.try_emplace({insn.op, function.values[id].storage.size, insn.laneWidth, operands[0], operands[1], operands[2]}, id).first->second;
            if (insn.op == MintOp::kSub && !unchanged) differences.try_emplace(number[id], operands[0], operands[1]);
            const auto opposite = [](PathFact fact) { fact.holds = !fact.holds; return fact; };
            const auto pair = [&](PathFact first, PathFact second) {
                const u32 low = first.condition * 2 + first.holds, high = second.condition * 2 + second.holds;
                return name(kBoth, std::min(low, high), std::max(low, high), at);
            };
            const auto compare = [&](MintOp op, u32 first, u32 second) { return name(static_cast<u32>(op), first, second, at); };
            const bool bits = a < flag.size() && flag[a], both = bits && b < flag.size() && (flag[b] || constant(b, 0) || constant(b, 1));
            flag[id] = true;
            switch (insn.op) {
                case MintOp::kEqual: case MintOp::kNotEqual: {
                    const bool equal = insn.op == MintOp::kEqual;
                    if (bits && (constant(b, 0) || constant(b, 1))) facts_[id] = constant(b, 1) == equal ? facts_[a] : opposite(facts_[a]);
                    else {
                        // Machine flags compare a difference with zero.
                        const auto difference = constant(b, 0) ? differences.find(operands[0]) : differences.end();
                        if (difference != differences.end()) { operands[0] = difference->second.first; operands[1] = difference->second.second; }
                        facts_[id] = compare(MintOp::kEqual, std::min(operands[0], operands[1]), std::max(operands[0], operands[1]));
                        if (!equal) facts_[id] = opposite(facts_[id]);
                    }
                    break;
                }
                case MintOp::kLessU: case MintOp::kBorrowSub: facts_[id] = compare(MintOp::kLessU, operands[0], operands[1]); break;
                case MintOp::kLessS: facts_[id] = compare(MintOp::kLessS, operands[0], operands[1]); break;
                case MintOp::kLessEqU: facts_[id] = opposite(compare(MintOp::kLessU, operands[1], operands[0])); break;
                case MintOp::kLessEqS: facts_[id] = opposite(compare(MintOp::kLessS, operands[1], operands[0])); break;
                case MintOp::kCopy: case MintOp::kZeroExt: case MintOp::kTrunc:
                    flag[id] = bits;
                    if (bits) facts_[id] = facts_[a];
                    break;
                case MintOp::kAnd:
                    flag[id] = both || constant(b, 1);
                    if (both && constant(b, 1)) facts_[id] = facts_[a];
                    else if (both && flag[b]) facts_[id] = pair(facts_[a], facts_[b]);
                    else facts_[id] = compare(MintOp::kInvalid, number[id], 0);
                    break;
                case MintOp::kOr:
                    flag[id] = both && flag[b];
                    if (flag[id]) facts_[id] = opposite(pair(opposite(facts_[a]), opposite(facts_[b])));
                    break;
                case MintOp::kXor:
                    flag[id] = both;
                    if (both && constant(b, 1)) facts_[id] = opposite(facts_[a]);
                    else facts_[id] = compare(MintOp::kInvalid, number[id], 0);
                    break;
                case MintOp::kCarryAdd: case MintOp::kOverflowAdd: case MintOp::kOverflowSub:
                    facts_[id] = compare(MintOp::kInvalid, number[id], 0);
                    break;
                default:
                    flag[id] = false;
                    facts_[id] = compare(MintOp::kInvalid, number[id], 0);
                    break;
            }
        }
    }
}

PathFact PathConditions::name(u32 op, u32 first, u32 second, u32 block) {
    const auto [found, added] = conditions_.try_emplace(std::make_tuple(op, first, second), static_cast<u32>(settled_.size()));
    if (added) settled_.push_back(block);
    return {found->second, true};
}

/// Of two blocks that compute operands of one instruction, the one the other dominates.
u32 PathConditions::later(u32 first, u32 second) const {
    if (first == kNowhere) return second;
    if (second == kNowhere) return first;
    return depth_[first] < depth_[second] ? second : first;
}

bool PathConditions::branch(u32 from, u32 to, PathFact* fact) const {
    const SsaBlock& block = f_.blocks[from];
    // Not an exception edge, which is no branch.
    if (block.insnCount == 0 || block.successors.size() != 2 || block.successors[0] == block.successors[1] ||
        (to != block.successors[0] && to != block.successors[1])) return false;
    const SsaInsn& last = f_.insns[block.firstInsn + block.insnCount - 1];
    if (last.op != MintOp::kCondBranch || last.use[0] >= f_.values.size()) return false;
    *fact = facts_[last.use[0]];
    if (to != block.successors[0]) fact->holds = !fact->holds;
    return true;
}

void PathConditions::at(u32 block, std::vector<PathFact>* facts) const {
    for (unsigned step = 0; step < kMaxFacts && dominance_.reachable(block) && dominance_.idom[block] != block; ++step) {
        PathFact fact;
        const auto& before = f_.blocks[block].predecessors;
        // The dominators do not see the ways through a landing pad.
        if (std::any_of(before.begin(), before.end(), [&](u32 previous) { return !dominance_.reachable(previous); })) return;
        if (before.size() == 1 && branch(before[0], block, &fact)) facts->push_back(fact);
        block = dominance_.idom[block];
    }
}

void PathConditions::between(u32 from, u32 to, std::vector<PathFact>* facts) const {
    PathFact fact;
    if (branch(from, to, &fact)) facts->push_back(fact);
    at(from, facts);
}

bool PathConditions::settledBefore(u32 condition, u32 block) const {
    const u32 last = settled_[condition];
    return last == kNowhere || (last != block && dominance_.dominates(last, block));
}

bool PathConditions::contradictory(std::vector<PathFact>* facts) {
    std::sort(facts->begin(), facts->end());
    facts->erase(std::unique(facts->begin(), facts->end()), facts->end());
    return std::adjacent_find(facts->begin(), facts->end(), [](const PathFact& a, const PathFact& b) { return a.condition == b.condition; }) != facts->end();
}

}  // namespace mint
