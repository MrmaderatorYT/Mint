#pragma once

#include <array>
#include <functional>
#include <map>
#include <set>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "mint/disasm/instruction.h"
#include "mint/ir/lifter.h"
#include "mint/loader/memory_map.h"

namespace mint {

/// A conditional jump that the code right before it decides, as in `xor ecx, ecx; je 1f`. Obfuscated
/// code leads its reader into bytes that are no code that way.
struct DecidedBranch {
    InsnRecord jump;  ///< As decoded.
    /// The first instruction that the answer needs. It holds as long as nothing else leads to what follows.
    Address first = kNoAddress;
    bool taken = false;

    Address otherWay() const { return taken ? jump.next() : jump.target; }
};
using DecidedBranches = std::map<Address, DecidedBranch>;  ///< By the address of the jump.

/// The jumps that go both ways when something else leads to `target`.
std::vector<Address> restingOn(const DecidedBranches& branches, Address target);

/// Decides conditional jumps by the few instructions in front of them.
///
/// Only values count that these set themselves, and what an earlier jump that was not taken says. So
/// `jz 1f; jnz 1f` always ends up at the label. A condition that depends on memory or a call, or that only
/// arithmetic decides, such as an even `x * (x + 1)`, stays open.
///
/// An answer is remembered together with the instructions that were looked at for it. So the bytes of the code must
/// stay the same until forget().
class BranchJudge {
public:
    /// Gives the instruction that runs right before another one. Null when there is none, or when
    /// something else leads there too. It can be a conditional jump, which was not taken then.
    using Previous = std::function<const InsnRecord*(const InsnRecord&)>;

    bool decide(const MemoryMap& memory, Arch arch, const InsnRecord& jump, const Previous& previous, DecidedBranch* result);
    void forget() { known_.clear(); }

private:
    /// The jump and the instructions in front of it, going up. Each of them is asked for once.
    class Way;
    static constexpr size_t kLongestWay = 16;
    struct Answer {
        Arch arch = Arch::kUnknown;
        bool decided = false, taken = false;
        u8 first = 0;   ///< The place of DecidedBranch::first on the way.
        u8 looked = 0;  ///< How many places of the way were looked at.
        /// The sizes of the instructions there, which also say where each of them is. 0: the way starts behind this place.
        std::array<u8, kLongestWay> sizes{};
    };
    Answer judge(const MemoryMap& memory, Arch arch, Way* way);

    Lifter lifter_;
    std::unordered_map<Address, Answer> known_;  ///< By the address of the jump.
};

/// Decides the conditional jumps that a walk through code meets, and takes that back when the walk
/// finds another way into the code that a decision rests on.
class BranchWalk {
public:
    /// The jumps in `open` go both ways. Without a judge every jump does.
    BranchWalk(BranchJudge* judge, const MemoryMap& memory, Arch arch, Address entry, const std::set<Address>& open)
        : judge_(judge), memory_(memory), arch_(arch), open_(open), entered_{entry} {}

    /// Adds the instruction that the walk is at. A jump that can only go one way gets the flow that it has.
    void add(InsnRecord* record);
    /// Notes that a jump leads to `target`. The jumps in the result go both ways now, so the walk has to
    /// follow the other one too.
    std::vector<DecidedBranch> enter(Address target);

    /// The instruction added last and the ones that ran straight into it.
    const std::vector<InsnRecord>& run() const { return run_; }
    const DecidedBranches& decided() const { return decided_; }

    /// How much of a long run is kept at least.
    static constexpr size_t kLongestRun = 32;

private:
    const InsnRecord* previous(const InsnRecord& record) const;

    BranchJudge* judge_;
    const MemoryMap& memory_;
    Arch arch_;
    const std::set<Address>& open_;
    std::vector<InsnRecord> run_;
    std::unordered_map<Address, InsnRecord> passed_;  ///< Conditional jumps, by the instruction behind them.
    std::unordered_set<Address> entered_;
    DecidedBranches decided_;
};

}  // namespace mint
