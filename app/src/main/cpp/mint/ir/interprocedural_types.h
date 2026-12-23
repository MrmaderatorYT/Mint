#pragma once

#include "mint/ir/type_recovery.h"
#include "mint/ir/memory_analysis.h"
#include "mint/analysis/abi_model.h"

namespace mint {
struct InterproceduralTypeOptions {
    size_t maxFunctions=64, maxDepth=16, maxFields=256, maxIterations=64, maxWork=2000000, maxCallers=8;
    std::function<UserPrototype(Address)> prototypes;
    AbiTypeResolver typeLayouts;
    // Used when the memory analysis of the function comes from the convention model: the callee
    // bodies of that run, the options to look at one caller by itself, and the direct callers: all
    // of them, or none when there can be another way into the function.
    const std::map<Address,MemoryBody>* bodies=nullptr;
    MemoryAnalysisOptions model;
    std::function<std::vector<Address>(Address)> callers;
};
// Layout hypotheses that cross calls (full text: docs/production/type-memory-contract.md).
//
// - A callee shows the fields it uses behind an argument, and those of the object it returns.
// - Direct callers show what lies behind an argument, but only fields that every call site has.
// - An offset between the two pointers moves the fields. It never becomes the start of an object,
//   and fields can lie in front of a pointer.
// - Accesses that contradict each other leave the layout of the function itself.
//
// Under the convention model this works for every architecture with a described convention. With
// the strict analysis it is limited to AArch64 argument registers that no call could have changed.
// No declarations, object identities, aliases or memory effects are derived from a layout.
Status recoverInterproceduralTypes(const SsaFunction& function,TypeRecovery* output,
    const MemoryAnalysis* memory,const MemoryFunctionResolver& functions,
    const InterproceduralTypeOptions& options={});
}
