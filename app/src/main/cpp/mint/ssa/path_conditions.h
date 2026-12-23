#pragma once

#include <map>
#include <tuple>
#include <vector>

#include "mint/ir/dominance.h"
#include "mint/ssa/ssa_function.h"

namespace mint {

/// One condition and the outcome it has.
struct PathFact {
    u32 condition = 0;
    bool holds = false;
    bool operator<(const PathFact& other) const { return std::tie(condition, holds) < std::tie(other.condition, other.holds); }
    bool operator==(const PathFact& other) const { return condition == other.condition && holds == other.holds; }
};

/// The branch conditions that hold at a block, as far as edges with one source tell.
///
/// Compilers test the same thing twice and leave a register alone where the second test will not
/// read it. So a condition is named by what it compares, not by the instruction that does it, and
/// a test and its opposite are one condition with two outcomes.
class PathConditions {
public:
    PathConditions(const SsaFunction& function, const Dominance& dominance);

    /// The condition behind a value that is zero or one. `holds` is the outcome that makes it one.
    PathFact factOf(SsaId value) const { return facts_[value]; }
    /// Adds what holds while `block` runs.
    void at(u32 block, std::vector<PathFact>* facts) const;
    /// Adds what holds when control goes from `from` to `to`.
    void between(u32 from, u32 to, std::vector<PathFact>* facts) const;
    /// The condition cannot get another outcome between two visits of `block`: everything it compares
    /// is computed before. A fact is only carried through a phi of `block` when this holds.
    bool settledBefore(u32 condition, u32 block) const;
    /// Sorts the facts and tells whether two of them contradict each other.
    static bool contradictory(std::vector<PathFact>* facts);

private:
    PathFact name(u32 op, u32 first, u32 second, u32 block);
    u32 later(u32 first, u32 second) const;
    bool branch(u32 from, u32 to, PathFact* fact) const;

    const SsaFunction& f_;
    const Dominance& dominance_;
    std::vector<u32> depth_;
    std::vector<PathFact> facts_;  ///< By value.
    std::vector<u32> settled_;     ///< By condition: the last block that computes something it compares.
    std::map<std::tuple<u32, u32, u32>, u32> conditions_;
};

}  // namespace mint
