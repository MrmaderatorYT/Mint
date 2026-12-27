#pragma once

#include <functional>
#include <set>
#include <vector>

#include "mint/ssa/ssa_function.h"

namespace mint {

/// Follows copies that no pinned value stops.
SsaId copySource(const SsaFunction& function, SsaId id, const std::vector<bool>& pinned);

/// The bits of a word that the program cannot change, or false.
using FixedWord = std::function<bool(u64 address, u8 size, u64* value)>;
/// The value that the load with this index certainly reads, or kNoValue.
using StoredValue = std::function<SsaId(u32 instruction)>;
/// Every value that the load with this index can read. Empty when nobody knows them all.
using StoredValues = std::function<std::vector<SsaId>(u32 instruction)>;

/// Rewrites pure instructions into shorter ones that compute the same bits, for display only.
///
/// Every value keeps its number, its definition and its bits. An instruction, a phi and a return may
/// only start to read operands of their own operands, which dominate them already, or a constant. A
/// redundant instruction becomes a copy, and so does the read of a word that `fixed` knows. Other
/// loads, stores, calls and every other effect stay as they are. The function it returns no longer
/// has consistent use counts: call countUses() after it.
///
/// `pinned` marks values the user named or typed: they are never looked through. `stored` only tells how the
/// x87 rounds, because its control word goes through memory. `floats` marks RISC-V registers that are known to hold
/// a `float`: the upper half is all ones then.
///
/// Returns an instruction that sets another rounding of the x87 than the usual one, which every operation shows,
/// for a calculation or for code behind this function, or kNoAddress.
Address reduceForDisplay(SsaFunction* function, const std::vector<bool>& pinned, const FixedWord& fixed = {}, const StoredValue& stored = {},
                         const std::vector<bool>& floats = {});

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

/// Something that no instruction shows reads these bits of a value.
struct ReadValue {
    SsaId value = kNoValue;
    unsigned __int128 bits = ~static_cast<unsigned __int128>(0);
};
/// Inputs of calls, by the index of the call.
using CallInputs = std::set<std::pair<u32, SsaId>>;
/// The bits of each value that somebody reads, `values` among them. What goes into memory or into another effect counts
/// as a whole. Of a whole register in the frame only that counts which the function reads again, and a call reads a
/// number of eight bytes. What it reads of the inputs in `named` stands in `values`.
std::vector<unsigned __int128> readBits(const SsaFunction& function, const std::vector<ReadValue>& values, const CallInputs& named = {});

/// The numbers that a value can be: more than one where the function chooses. Empty when it can be something else, too,
/// or when there are more than `most`. `fixed` and `stored` say what a load reads.
std::set<u64> possibleNumbers(const SsaFunction& function, SsaId id, const FixedWord& fixed, const StoredValues& stored, size_t most);

}  // namespace mint
