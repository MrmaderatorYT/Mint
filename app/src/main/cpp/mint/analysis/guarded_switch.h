#pragma once

#include <vector>

#include "mint/analysis/indirect_flow.h"
#include "mint/ssa/ssa_builder.h"

namespace mint {

struct GuardedSwitch {
    ResolvedIndirectJump jump;
    std::vector<IndirectFlowDependency> dependencies;
};

struct GuardedSwitchOptions {
    size_t maxSites = 64, maxBlocks = 8192, maxInstructions = 200000, maxWork = 2000000;
};

/// Range-guarded jump tables, proved over register SSA.
///
/// A site is reported only when all of these hold on the supplied graph:
///  - the index is bounded below 256: every path to the dispatcher takes the in-range
///    edge of an unsigned test, or the value is masked, shifted or reduced where it is
///    defined, or it is a phi and each argument is bounded on its own edge;
///  - the branch operand is a function of that same SSA value, so a clobber, a second
///    definition or an index changed after the test cannot go unnoticed;
///  - evaluating the operand for each index from 0 to the bound reads only uniquely
///    mapped, read-only, relocation-free file bytes (one table, or an index table and
///    an address table), and yields an aligned executable address of the same mode;
///  - some instruction of the dispatcher reads a register that holds the index.
///
/// The proof does not match instruction patterns, so it is the same for every native
/// architecture and for relative, scaled and absolute tables.
///
/// The result is local evidence. The caller still has to check that all targets are
/// decoded in this function and that no other transfer in it is unresolved; until
/// then the targets are discovery candidates, not a complete edge set.
/// `registers` comes from buildSsa() of the same function.
Status recoverGuardedSwitches(const ElfImage& image, const SsaFunction& function,
                              const std::vector<SsaRegisterRead>& registers,
                              std::vector<GuardedSwitch>* output,
                              const GuardedSwitchOptions& options = {});

}  // namespace mint
