#pragma once

#include <string>
#include <vector>

#include "mint/analysis/cfg.h"
#include "mint/analysis/exception_metadata.h"
#include "mint/base/types.h"

namespace mint {

/// How a function came to the analyser's attention. Worth keeping: a function
/// only reachable through an indirect call is far more interesting than one named
/// in the symbol table, and the UI should be able to say which is which.
enum class FunctionOrigin : u8 {
    kEntryPoint = 0,
    kSymbol,        ///< Named by .symtab or .dynsym.
    kInitializer,   ///< Reached from DT_INIT / .init_array — packer territory.
    kCallTarget,    ///< Discovered as the target of a direct call.
    kPltStub,
    kJniExport,     ///< Named Java_* or JNI_OnLoad.
    kUser,          ///< Explicit persistent user-defined function entry.
    kUnwind,        ///< Validated ELF EH-frame binary-search entry.
    kRelocation,    ///< A pointer in the file, named by a relocation, that holds this address.
    kLinearSweep,   ///< Prologue heuristic; lower confidence than metadata.
    kDwarf,         ///< Validated debug-information function entry.
    kAddress,       ///< Known code computes this address and hands it on. Never a proof.
};
constexpr FunctionOrigin kLastFunctionOrigin = FunctionOrigin::kAddress;

const char* functionOriginName(FunctionOrigin origin);

/// How well the entry address itself is established. Deliberately five states,
/// not a boolean: a proved entry, a heuristic candidate, code shared with another
/// function, a body a neighbour merely falls off the end into, and a linear run
/// with no control transfer at all that reads like data are different answers, and
/// only the first is a proof that a function starts there.
///
/// Derived from origin plus structure after discovery, so it survives listing,
/// decompilation and the UI as a field instead of being re-guessed per surface.
/// Precedence is the enum order below, not source order: shared code outranks a
/// tail exit because it changes navigation, an exit outranks provenance because a
/// named-but-never-called body is reached from one place only, and "reads like
/// data" only applies once nothing proved the entry.
enum class EntryEvidence : u8 {
    kProven = 0,   ///< Authoritative metadata, or an exact direct call target.
    kCandidate,    ///< Heuristic root: plausible, unproved.
    kShared,       ///< The entry bytes are also interior code of another function.
    kTailExit,     ///< No caller; a neighbour's block only falls off its end into it.
    kLooksLikeData ///< Unproved, and the body has no control transfer at all.
};

const char* entryEvidenceName(EntryEvidence evidence);

struct Function {
    Address entry = 0;
    std::string name;
    FunctionOrigin origin = FunctionOrigin::kCallTarget;
    Arch decodeArch = Arch::kUnknown; ///< Function entry mode; ARM and Thumb may coexist.

    /// Address span actually covered by decoded instructions. Not necessarily
    /// contiguous — obfuscated code is routinely scattered — so this is a hull,
    /// not an extent.
    Address lowAddress = 0;
    Address highAddress = 0;

    /// Instruction addresses belonging to this function, ascending.
    std::vector<Address> instructions;

    ControlFlowGraph cfg;

    /// Direct call targets, deduplicated. The call graph is built from these.
    std::vector<Address> callees;

    /// Set when the descent could not follow something: an indirect branch with
    /// no recovered targets, or undecodable bytes reached through a live path.
    /// The decompiler must know this, because output for an incomplete function
    /// is a partial view and should be labelled as one rather than quietly
    /// presented as the whole thing.
    bool incomplete = false;

    /// Count of indirect branches. A function whose body is one big switch on a
    /// state variable — the shape OLLVM's control-flow flattening produces — shows
    /// up here first.
    u32 indirectJumps = 0;

    /// Indirect branches whose table targets were recovered during descent.
    /// CFG construction consumes these after every target has been decoded.
    std::vector<ResolvedIndirectJump> resolvedIndirectJumps;

    /// Transient, verified direct tail exits. No successor block is invented in
    /// this function; the target remains a separate callee. Rebuilt on restore.
    std::vector<ResolvedTailCall> tailCalls;

    /// Validated LSDA call sites for this body, low-level. They become exception
    /// edges in the CFG; nothing here is a reconstructed `try`/`catch`.
    /// Derived like `tailCalls`, and re-derived on restore.
    std::vector<ExceptionRegion> exceptionRegions;
    /// How far exception control flow for this body is proved. `kAbsent` is the
    /// conservative default of "nothing claimed", not "cannot throw".
    ExceptionSupport exceptionSupport = ExceptionSupport::kAbsent;
    /// Reason when an LSDA exists but could not be read. Surfaced next to the
    /// function so the boundary is visible instead of the edge silently vanishing.
    std::string exceptionDiagnostic;

    /// Entries this body's control falls off the end into, ascending. A weaker
    /// relation than tailCalls: no ABI contract has been re-proved, only that the
    /// last instruction here runs off into another function's entry. The bytes
    /// beyond stay out of `instructions` so the neighbour is not absorbed; the
    /// exit block keeps no successor. Set by deriveNoReturn() and re-derived on restore.
    std::vector<Address> exitedTo;

    /// How far the entry itself is proved. Derived like `exitedTo`; the default is
    /// the honest one of "not proved yet" until classification runs.
    EntryEvidence entryEvidence = EntryEvidence::kCandidate;

    /// No normal exit is reachable, so nothing after a call to this function runs.
    /// Proved by deriveNoReturn(); false means "not proved". Re-derived on restore.
    bool noReturn = false;

    /// Bytes of its stack arguments this function removes when it returns, on 32-bit x86, and whether its
    /// code says so. Set by deriveRemovedArguments() and re-derived on restore.
    u16 removedArguments = 0;
    bool removalKnown = false;
    /// Set when this function lowers the stack pointer of its caller by eax, as `__chkstk` does: the new one is
    /// a multiple of this number. Derived together with removedArguments. See stackRoom().
    u8 stackRoom = 0;

    /// Bytes that failed to decode inside the function's span, which usually means
    /// data inlined into code.
    u32 undecodableSites = 0;

    size_t instructionCount() const { return instructions.size(); }

    /// The one place outside of this body that the computed jump at `branch` leads to on every
    /// path, or kNoAddress. Such a jump leaves the function as a direct one does.
    Address leavesFor(Address branch) const;
};

}  // namespace mint
