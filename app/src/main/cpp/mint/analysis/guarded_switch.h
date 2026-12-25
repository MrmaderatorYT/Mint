#pragma once

#include <functional>
#include <vector>

#include "mint/analysis/indirect_flow.h"
#include "mint/ssa/ssa_builder.h"

namespace mint {

struct GuardedSwitch {
    ResolvedIndirectJump jump;
    std::vector<IndirectFlowDependency> dependencies;
    /// No test and no mask limits the index. It is a byte, and all 256 words are code. A shorter table of
    /// functions looks the same when others follow it, so the caller has to check whose code the targets are.
    bool byteIndex = false;
};

struct GuardedSwitchOptions {
    size_t maxSites = 1024, maxBlocks = 8192, maxInstructions = 200000, maxWork = 2000000;
};

/// Range-guarded jump tables, proved over register SSA.
///
/// A site is reported only when all of these hold on the supplied graph:
///  - the index is bounded below 256: every path to the dispatcher takes the in-range
///    edge of an unsigned test, or the value is masked, shifted or reduced where it is
///    defined, or it is a phi and each argument is bounded on its own edge, or it is a
///    byte that selects a whole address, or what arithmetic leaves of one (`byte % 7`);
///  - the branch operand is a function of that same SSA value, so a clobber, a second
///    definition or an index changed after the test cannot go unnoticed;
///  - evaluating the operand for each index from 0 to the bound reads only uniquely
///    mapped bytes that nobody writes, from one table or from an index table and an
///    address table, and yields an aligned executable address of the same mode. Such
///    bytes are read-only and have no relocation, or they are words that the loader
///    corrects before it makes them read-only;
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

/// Describes jumps by the index of their table although nothing limits that index. Each has the
/// address of its branch and the cases that the caller found in the table. They are confirmed as above:
/// with index n the jump goes to the target of n. `assume` gives the number behind a value where a proof has
/// none, for the address of a table that the function keeps in its frame. Returns the ones with a value that is
/// that index, and `openEnded` set.
std::vector<ResolvedIndirectJump> indexOpenTables(const ElfImage& image, const SsaFunction& function,
                                                  const std::vector<SsaRegisterRead>& registers,
                                                  const std::vector<ResolvedIndirectJump>& jumps,
                                                  const std::function<bool(SsaId, u64*)>& assume);

}  // namespace mint
