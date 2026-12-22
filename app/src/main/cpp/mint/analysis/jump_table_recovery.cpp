#include "mint/analysis/jump_table_recovery.h"

#include <algorithm>

namespace mint {
Status recoverJumpTables(const ElfImage& image, const IrFunction& function,
                         JumpTableRecovery* result) {
    if (!result) return Status::error(ErrorCode::kInternalError, "null jump-table result");
    *result = {};
    for (const IrBlock& block : function.blocks) {
        if (!block.insnCount) continue;
        const IrInsn& terminator = function.insns[block.firstInsn + block.insnCount - 1];
        if (terminator.op != MintOp::kBranchInd) continue;
        ++result->indirectJumps;
        // Switch edges come only from the guarded-table proof in the analyzer. A scan
        // of the lifted function cannot show that a range test dominates the jump.
        JumpTable table;
        table.block = block.id;
        for (const auto& item : terminator.switchCases)
            if (std::find(table.targets.begin(), table.targets.end(), item.target) == table.targets.end())
                table.targets.push_back(item.target);
        if (table.targets.empty()) continue;
        ++result->recoveredJumps;
        result->tables.push_back(std::move(table));
    }
    return Status::success();
}

u32 recoveredIrCfgEdges(const IrFunction& function,
                        const JumpTableRecovery& recovery) {
    u32 represented = 0;
    for (const JumpTable& table : recovery.tables) {
        if (table.block >= function.blocks.size()) continue;
        const IrBlock& source = function.blocks[table.block];
        for (Address target : table.targets) {
            u32 targetId = kNoBlock;
            for (const IrBlock& candidate : function.blocks) {
                if (target >= candidate.start && target < candidate.end) {
                    targetId = candidate.id;
                    break;
                }
            }
            if (targetId != kNoBlock &&
                std::find(source.successors.begin(), source.successors.end(),
                          targetId) != source.successors.end()) {
                ++represented;
            }
        }
    }
    return represented;
}

u32 augmentIrCfg(IrFunction* function, const JumpTableRecovery& recovery) {
    if (!function) return 0;
    u32 added = 0;
    for (const JumpTable& table : recovery.tables) {
        IrBlock* block = table.block < function->blocks.size() ? &function->blocks[table.block] : nullptr;
        if (!block) continue;
        for (Address target : table.targets) {
            u32 targetId = ~u32(0);
            for (const IrBlock& candidate : function->blocks) {
                if (candidate.start == candidate.end) continue;  // separateEntryBlock() made it
                if (candidate.start == target ||
                    (target >= candidate.start && target < candidate.end)) {
                    targetId = candidate.id;
                    break;
                }
            }
            if (targetId == ~u32(0) || std::find(block->successors.begin(), block->successors.end(), targetId) != block->successors.end()) continue;
            block->successors.push_back(targetId);
            if (block->insnCount) function->insns[block->firstInsn + block->insnCount - 1].targetsProven = false;
            ++added;
        }
    }
    if (added) separateEntryBlock(function);
    for (IrBlock& block : function->blocks) block.predecessors.clear();
    for (const IrBlock& block : function->blocks) for (u32 target : block.successors) if (target < function->blocks.size()) function->blocks[target].predecessors.push_back(block.id);
    return added;
}

}  // namespace mint
