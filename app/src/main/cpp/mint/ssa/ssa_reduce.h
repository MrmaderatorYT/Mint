#pragma once

#include <functional>
#include <vector>

#include "mint/ssa/ssa_function.h"

namespace mint {

/// Follows copies that no pinned value stops.
SsaId copySource(const SsaFunction& function, SsaId id, const std::vector<bool>& pinned);

/// The bits of a word that the program cannot change, or false.
using FixedWord = std::function<bool(u64 address, u8 size, u64* value)>;

/// Rewrites pure instructions into shorter ones that compute the same bits, for display only.
///
/// Every value keeps its number, its definition and its bits. An instruction may only start to
/// read operands of its own operands, which dominate it already, or a constant. A redundant one
/// becomes a copy, and so does the read of a word that `fixed` knows. Other loads, stores, calls
/// and every other effect stay as they are. The function it returns no longer has consistent use
/// counts: call countUses() after it.
///
/// `pinned` marks values the user named or typed: they are never looked through.
void reduceForDisplay(SsaFunction* function, const std::vector<bool>& pinned, const FixedWord& fixed = {});

struct UseRoots {
    /// Values read by something that is not an operand: a call argument placed by the
    /// convention, or a result.
    std::vector<SsaId> values;
    /// Instructions whose operands need no statement, such as a proven return address.
    std::vector<bool> ignored;
    /// Loads and stores whose address is a named stack variable, so nothing reads the address.
    std::vector<bool> namedAddress;
    /// Loads that stay visible although nothing reads them any more.
    std::vector<bool> keptLoads;
};

/// Counts only the uses that a live statement needs. A copy passes its uses to its source.
void countUses(SsaFunction* function, const std::vector<bool>& pinned, const UseRoots& roots);

}  // namespace mint
