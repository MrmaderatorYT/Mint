#pragma once

#include <functional>
#include <vector>

#include "mint/analysis/address_entries.h"
#include "mint/analysis/indirect_flow.h"

namespace mint {

/// The labels that a computed jump can go to when nothing limits its index, as in `goto *labels[*code++]`.
struct LabelTable {
    std::vector<IndirectFlowTarget> targets;           ///< In order, each one once.
    std::vector<SwitchCaseTarget> cases;               ///< The word of each target in the table. Empty when several tables were read.
    Address start = kNoAddress;                        ///< The first word of that one table.
    std::vector<IndirectFlowDependency> dependencies;  ///< The words of the table and the one that ends it.
};

/// Reads the tables that the target of an indirect jump is loaded from. A table ends at the first word
/// that is no address of code, at an address in `named`, which are the constants of the function in order, and at
/// 4096 words. A word that is not one of the function's labels is left out, and a table that starts with such a word
/// is not read at all. Of more than 256 labels none is given, and of more than 256 words no positions.
///
/// This is no proof. The index can go past the end, and another table can follow without a gap.
LabelTable readLabelTable(const ElfImage& image, const SsaFunction& ssa, const SsaInsn& jump, TargetTables* tables,
                          const std::vector<Address>& named, const std::function<bool(Address)>& isLabel);

/// True when the operand of a jump is a word as memory holds it, on every way. An entry of a table of
/// distances has to be added up first.
bool isTableWord(const SsaFunction& ssa, SsaId target, u8 width);

}  // namespace mint
