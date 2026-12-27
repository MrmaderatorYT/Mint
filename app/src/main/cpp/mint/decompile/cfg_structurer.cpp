#include "mint/decompile/cfg_structurer.h"

#include "mint/ir/dominance.h"

namespace mint {

ControlFlowStructure structureControlFlow(const SsaFunction& function) {
    ControlFlowStructure out;
    std::vector<std::vector<u32>> successors(function.blocks.size());
    for (const SsaBlock& block : function.blocks) successors[block.id] = block.successors;
    const Dominance dominance = computeDominance(successors);
    for (const SsaBlock& block : function.blocks) {
        if (block.successors.size() > 2) ++out.switches;
        for (u32 target : block.successors) if (dominance.dominates(target, block.id)) ++out.loops;
    }
    return out;
}

}  // namespace mint
