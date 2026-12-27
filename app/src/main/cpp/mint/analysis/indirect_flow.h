#pragma once
#include <functional>
#include <string>
#include <vector>
#include "mint/base/status.h"
#include "mint/loader/elf_image.h"
#include "mint/ssa/ssa_function.h"
#include "mint/analysis/cfg.h"

namespace mint {
struct IndirectFlowTarget {
    Address address = 0;
    Address rawPointer = 0;
    Arch decodeArch = Arch::kUnknown;
};
struct IndirectFlowDependency { Address start = 0, end = 0; };
enum class IndirectFlowConfidence : u8 { kUnknown, kPartial, kProven };
struct IndirectFlowSite {
    Address address = 0;
    bool call = false;
    bool complete = false;
    // The targets are proved here, by a table or on every path that is known, but the
    // function around them is not closed yet. They are followed as candidates; the CFG
    // stays incomplete.
    bool candidate = false;
    // The slot of an import, when every path takes the target from it. Only the loader fills
    // such a slot, so the target itself stays unknown.
    Address importSlot = kNoAddress;
    // That import is TerminateProcess, and the process it gets is the running one.
    bool endsProcess = false;
    // The jump leaves the function for one that a pointer names, as `return object->method();` does, so it is a call and a
    // return. Which function that is can be as unknown as for any call through a pointer.
    bool pointerExit = false;
    /// True when the targets are the entries of other functions, not labels of this one.
    bool calls() const { return call || pointerExit; }
    ResolvedIndirectJump switchTable;
    IndirectFlowConfidence confidence = IndirectFlowConfidence::kUnknown;
    std::vector<IndirectFlowTarget> targets;
    std::vector<IndirectFlowDependency> dependencies;
    std::vector<std::string> provenance;
    std::string reason;
};
struct IndirectFlowReport {
    Address functionEntry = 0;
    std::vector<IndirectFlowSite> sites;
    std::vector<ResolvedTailCall> tailCalls;
    std::vector<IndirectFlowDependency> tailDependencies;
    size_t iterations = 0;
    bool converged = false;
    // An instruction without a model may change any register, so no path is fully known.
    bool opaque = false;
};
/// Where a jump gets its target from.
struct IndirectFlowSources {
    std::vector<u64> code;        ///< Targets that are numbers.
    std::vector<Address> words;   ///< The words at fixed addresses that hold a target.
    std::vector<Address> tables;  ///< Where the words begin among which an index chooses the target.
};
struct IndirectFlowOptions {
    size_t maxValues = 200000;
    size_t maxInstructions = 200000;
    size_t maxSites = 4096;
    size_t maxSetSize = 32;
    size_t maxDependencies = 128;
    size_t maxIterations = 256;
    size_t maxWork = 4000000; ///< Includes Cartesian products, not only SSA nodes.
    /// Decides about a jump with several known targets, or one whose target comes on every way from where programs keep
    /// the address of a function: a register that the caller has filled, the result of a call, a word behind a pointer, or
    /// what `from` names. True makes it an IndirectFlowSite::pointerExit.
    std::function<bool(Address jump, const IndirectFlowSources& from)> leaves;
};
/// True when the jump at `address`, which is Thumb code, stays in Thumb state whatever the lowest bit of its
/// target is: `mov pc, rN`, `add pc, rN`, `tbb` and `tbh`. Tables for them can hold plain addresses.
bool staysInThumb(const ElfImage& image, Address address);

/// Folds one integer operation. `a` and `b` are `width` bytes wide. Returns false
/// for an unsupported operation and for a trapping division.
bool foldIntegerBinary(MintOp op, u64 a, u64 b, u8 width, u8 outputWidth, u64* result);

/// Register-SSA finite-set dataflow, never an execution trace guess. Unknown
/// paths retain partial evidence but prohibit CFG completion. A jump that every known
/// path answers is a candidate while something else in the function is open. Reads are
/// proved only from uniquely mapped immutable bytes, with exact patch dependencies.
Status recoverIndirectFlow(const ElfImage& image, const SsaFunction& function,
                           IndirectFlowReport* output,
                           const IndirectFlowOptions& options = {});
}
