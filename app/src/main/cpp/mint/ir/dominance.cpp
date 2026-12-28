#include "mint/ir/dominance.h"

#include <algorithm>

#include "mint/base/cancellation.h"
#include "mint/ssa/ssa_function.h"

namespace mint {
namespace {

/// Iterative postorder, so that a function with a few thousand blocks in a chain
/// cannot overflow the stack. Obfuscated code reaches those shapes routinely, and a
/// recursive walk here would turn a hostile input into a crash.
std::vector<u32> postorder(const BlockLists& graph) {
    const size_t count = graph.size();
    std::vector<u32> order;
    if (count == 0) return order;

    std::vector<u8> state(count, 0);  // 0 = new, 1 = on stack, 2 = emitted
    std::vector<std::pair<u32, size_t>> stack;  // block, next successor to try
    stack.push_back({0, 0});
    state[0] = 1;

    while (!stack.empty()) {
        cancellation::tick();
        auto& [block, next] = stack.back();
        const BlockLists::List successors = graph[block];
        if (next < successors.size()) {
            const u32 successor = successors[next++];
            if (successor < count && state[successor] == 0) {
                state[successor] = 1;
                stack.push_back({successor, 0});
            }
            continue;
        }
        state[block] = 2;
        order.push_back(block);
        stack.pop_back();
    }
    return order;
}

Dominance dominanceOf(size_t count, const std::vector<u32>& from, const std::vector<u32>& to);

}  // namespace

BlockLists::BlockLists(size_t count, const std::vector<u32>& owners, const std::vector<u32>& items) : start_(count + 1, 0), items_(items.size()) {
    for (u32 owner : owners) ++start_[owner + 1];
    for (size_t block = 0; block < count; ++block) start_[block + 1] += start_[block];
    std::vector<u32> next(start_.begin(), start_.end() - 1);
    for (size_t n = 0; n < items.size(); ++n) items_[next[owners[n]]++] = items[n];
}

bool Dominance::dominates(u32 a, u32 b) const {
    return reachable(a) && reachable(b) && first[a] <= first[b] && first[b] < end[a];
}

Dominance computeDominance(const IrFunction& function) {
    std::vector<u32> from, to;
    for (u32 block = 0; block < function.blocks.size(); ++block)
        for (u32 successor : function.blocks[block].successors) from.push_back(block), to.push_back(successor);
    return dominanceOf(function.blocks.size(), from, to);
}

Dominance computeDominance(const SsaFunction& function) {
    std::vector<u32> from, to;
    for (u32 block = 0; block < function.blocks.size(); ++block) {
        for (u32 successor : function.blocks[block].successors) from.push_back(block), to.push_back(successor);
        for (const ExceptionCfgEdge& edge : function.blocks[block].exceptionSuccessors) from.push_back(block), to.push_back(edge.target);
    }
    return dominanceOf(function.blocks.size(), from, to);
}

Dominance computeDominance(const std::vector<std::vector<u32>>& successors) {
    std::vector<u32> from, to;
    for (u32 block = 0; block < successors.size(); ++block)
        for (u32 successor : successors[block]) from.push_back(block), to.push_back(successor);
    return dominanceOf(successors.size(), from, to);
}

namespace {
/// The edges come in the order of their first block. One to a block that is not there counts for nothing.
Dominance dominanceOf(size_t count, const std::vector<u32>& from, const std::vector<u32>& to) {
    Dominance result;
    result.rpoIndex.assign(count, Dominance::kUnreachable);
    result.idom.assign(count, Dominance::kUnreachable);
    if (count == 0) return result;

    std::vector<u32> owners, items;
    owners.reserve(to.size());
    items.reserve(to.size());
    for (size_t n = 0; n < to.size(); ++n) if (to[n] < count) owners.push_back(to[n]), items.push_back(from[n]);
    result.predecessors = BlockLists(count, owners, items);
    const BlockLists graph(count, items, owners);

    result.rpo = postorder(graph);
    std::reverse(result.rpo.begin(), result.rpo.end());
    for (size_t i = 0; i < result.rpo.size(); ++i) {
        result.rpoIndex[result.rpo[i]] = static_cast<u32>(i);
    }

    // Cooper, Harvey and Kennedy: walk in reverse postorder repeatedly, setting each
    // block's dominator to the meet of its already-processed predecessors, until
    // nothing changes. Chosen over Lengauer-Tarjan because it is a page of code
    // instead of several and converges in two or three passes on real control flow,
    // and dominance is not where this tool spends its time.
    const u32 entry = result.rpo.empty() ? 0 : result.rpo.front();
    result.idom[entry] = entry;

    auto meet = [&](u32 a, u32 b) {
        // Climb the partially built tree in lockstep by reverse-postorder number
        // until both sides land on the same block.
        while (a != b) {
            while (result.rpoIndex[a] > result.rpoIndex[b]) a = result.idom[a];
            while (result.rpoIndex[b] > result.rpoIndex[a]) b = result.idom[b];
        }
        return a;
    };

    bool changed = true;
    while (changed) {
        cancellation::checkpoint();
        changed = false;
        for (u32 block : result.rpo) {
            if (block == entry) continue;
            u32 candidate = Dominance::kUnreachable;
            for (u32 predecessor : result.predecessors[block]) {
                cancellation::tick();
                if (result.idom[predecessor] == Dominance::kUnreachable) continue;
                candidate = candidate == Dominance::kUnreachable
                                ? predecessor
                                : meet(predecessor, candidate);
            }
            if (candidate != Dominance::kUnreachable && result.idom[block] != candidate) {
                result.idom[block] = candidate;
                changed = true;
            }
        }
    }

    owners.clear();
    items.clear();
    for (u32 block : result.rpo)
        if (block != entry && result.idom[block] != Dominance::kUnreachable) owners.push_back(result.idom[block]), items.push_back(block);
    result.children = BlockLists(count, owners, items);
    // A dominator comes earlier in reverse postorder. So the sizes of the subtrees can be summed up from the end.
    std::vector<u32> size(count, 1);
    for (size_t i = result.rpo.size(); i-- > 1;) size[result.idom[result.rpo[i]]] += size[result.rpo[i]];
    result.first.assign(count, 0);
    result.end.assign(count, 0);
    for (u32 block : result.rpo) {
        u32 next = result.first[block] + 1;
        for (u32 child : result.children[block]) {
            result.first[child] = next;
            next += size[child];
        }
        result.end[block] = next;
    }

    // A block sits on the frontier of everything from its predecessor up to, but not
    // including, its own dominator: those are precisely the blocks that reach it
    // without dominating it, which is where a value defined in them stops being the
    // only definition that can arrive.
    owners.clear();
    items.clear();
    std::vector<u32> latest(count, Dominance::kUnreachable);  // In the frontier of each block.
    for (u32 block : result.rpo) {
        if (result.predecessors[block].size() < 2) continue;
        for (u32 predecessor : result.predecessors[block]) {
            if (!result.reachable(predecessor)) continue;
            u32 runner = predecessor;
            while (runner != result.idom[block] && runner != Dominance::kUnreachable) {
                cancellation::tick();
                if (latest[runner] == block) break;  // Another predecessor has come this way.
                latest[runner] = block;
                owners.push_back(runner);
                items.push_back(block);
                const u32 next = result.idom[runner];
                if (next == runner) break;  // reached the entry
                runner = next;
            }
        }
    }
    result.frontier = BlockLists(count, owners, items);

    return result;
}
}  // namespace

}  // namespace mint
