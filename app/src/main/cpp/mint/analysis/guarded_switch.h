#pragma once

#include <vector>

#include "mint/analysis/indirect_flow.h"

namespace mint {

struct GuardedSwitch {
    ResolvedIndirectJump jump;
    std::vector<IndirectFlowDependency> dependencies;
};

struct GuardedSwitchOptions {
    size_t maxSites = 64, maxBlocks = 8192, maxInstructions = 200000, maxWork = 2000000;
};

/// AArch64 range-guarded jump tables, proved over register SSA.
///
/// A site is reported only when all of these hold on the supplied graph:
///  - every path to the dispatcher takes the in-range edge of an unsigned
///    `value <= bound` test, with a bound below 256, or the value is a phi and
///    each argument passes such a test (or is a constant) on its own edge;
///  - the table load is indexed by that same SSA value, so a clobber, a second
///    definition or an index changed after the test cannot go unnoticed;
///  - evaluating the branch operand for each index from 0 to the bound reads only
///    uniquely mapped, read-only, relocation-free file bytes, and yields an aligned
///    executable address.
///
/// The result is local evidence. The caller still has to check that all targets are
/// decoded in this function and that no other transfer in it is unresolved; until
/// then the targets are discovery candidates, not a complete edge set.
Status recoverGuardedSwitches(const ElfImage& image, const SsaFunction& function,
                              std::vector<GuardedSwitch>* output,
                              const GuardedSwitchOptions& options = {});

}  // namespace mint
