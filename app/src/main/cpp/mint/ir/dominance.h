#pragma once

#include <vector>

#include "mint/base/types.h"
#include "mint/ir/ir_function.h"

namespace mint {

struct SsaFunction;

/// A list of blocks for every block. All of them share one array.
class BlockLists {
public:
    struct List {
        const u32 *from = nullptr, *to = nullptr;
        const u32* begin() const { return from; }
        const u32* end() const { return to; }
        size_t size() const { return static_cast<size_t>(to - from); }
        bool empty() const { return from == to; }
        u32 operator[](size_t n) const { return from[n]; }
    };
    BlockLists() = default;
    /// Puts `items[n]` into the list of `owners[n]`, one after the other.
    BlockLists(size_t count, const std::vector<u32>& owners, const std::vector<u32>& items);
    List operator[](size_t block) const { return {items_.data() + start_[block], items_.data() + start_[block + 1]}; }
    size_t size() const { return start_.empty() ? 0 : start_.size() - 1; }
    bool empty() const { return size() == 0; }

private:
    std::vector<u32> start_, items_;
};

/// Dominator tree and dominance frontiers for one lifted function.
///
/// Everything downstream needs this: SSA places its phi nodes on the frontier, loop
/// detection finds a back edge by asking whether the target dominates the source,
/// and control-flow structuring emits an `if` only where the join point is dominated
/// by the test. Computing it once and sharing it keeps those three from each
/// growing their own half-correct version.
struct Dominance {
    static constexpr u32 kUnreachable = ~0u;

    /// Blocks in reverse postorder from the entry. Iterating an analysis in this
    /// order means a block is visited after every predecessor that can reach it
    /// other than through a back edge, which is what makes the fixed point converge
    /// in a couple of passes rather than one pass per block.
    std::vector<u32> rpo;
    /// Block id to its position in `rpo`, or kUnreachable.
    std::vector<u32> rpoIndex;
    /// Immediate dominator per block. The entry is its own; unreachable blocks are
    /// kUnreachable.
    std::vector<u32> idom;
    /// Dominator-tree children, so a caller can walk the tree without inverting
    /// idom itself.
    BlockLists children;
    /// Numbers of the blocks in a walk through that tree. The ones that a block dominates, itself
    /// among them, have those from its `first` up to its `end`.
    std::vector<u32> first, end;
    /// Dominance frontier per block: the blocks this one dominates a predecessor of
    /// but does not itself dominate.
    BlockLists frontier;
    /// Predecessors, recomputed from the successor lists rather than read from the
    /// block records. The lifter is not required to fill them in, and a dominator
    /// computation that silently believed an empty predecessor list would report
    /// every block as unreachable.
    BlockLists predecessors;

    bool reachable(u32 block) const {
        return block < rpoIndex.size() && rpoIndex[block] != kUnreachable;
    }

    /// True when `a` dominates `b`.
    bool dominates(u32 a, u32 b) const;
};

/// Works from a bare successor list so that the same computation serves the machine
/// IR and the SSA form, which have different block types but the same graph.
Dominance computeDominance(const std::vector<std::vector<u32>>& successors);

Dominance computeDominance(const IrFunction& function);
/// With the edges into the landing pads, behind the others of their block.
Dominance computeDominance(const SsaFunction& function);

}  // namespace mint
