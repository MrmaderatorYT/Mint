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

/// A table that holds distances and not whole addresses, in the code behind its jump as for `tbb [pc, r0]` or
/// `add pc, r1, r0`, or in the data as for `movslq (%rcx, %rax, 4), %rax`. A compiler that knows every value of the
/// index does not test it, so nothing in the code limits it.
struct OpenDistances {
    /// What stands at an address: a label of this function, or nothing. Entries for values between the cases lead to
    /// an empty place at the end of the function or in front of its constants.
    enum class Place : u8 { kElsewhere, kNothing, kLabel };
    Address branch = 0;
    Address start = 0;                        ///< Right behind the jump. Entries of four bytes start at a multiple of four.
    bool inData = false;                      ///< The table starts where the jump reads for 0.
    /// Where a table that starts there has to end: at the next address that the code names, or at once when no table
    /// can start there. Nearly every distance of one or two bytes leads to a label, so those have to go on up to it.
    std::function<Address(Address)> endOf;
    std::function<Place(Address)> placeAt;
    std::function<bool(Address)> isCode;      ///< An instruction that something leads to starts there.
    std::function<bool(SsaId, u64*)> assume;  ///< As above.
};

/// Reads such a table for the value that gives its first entry for 0: up to the first of the labels behind it, to
/// code that something else leads to, or to an entry that leads elsewhere. Short entries find a label too easily, so
/// a table of bytes or half words has to end exactly where code starts. As above this is no proof: `openEnded` is
/// set. Without a register that holds the index the selector stays empty. False without at least two labels, and
/// with more than 256 entries.
bool readOpenDistances(const ElfImage& image, const SsaFunction& function, const std::vector<SsaRegisterRead>& registers,
                       const OpenDistances& table, GuardedSwitch* output);

}  // namespace mint
