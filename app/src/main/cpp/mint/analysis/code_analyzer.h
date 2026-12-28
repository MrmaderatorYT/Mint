#pragma once

#include <string>
#include <atomic>
#include <memory>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <map>
#include <set>
#include <tuple>
#include <utility>

#include "mint/analysis/cfg.h"
#include "mint/analysis/code_map.h"
#include "mint/analysis/decided_branch.h"
#include "mint/analysis/function.h"
#include "mint/analysis/indirect_flow.h"
#include "mint/base/status.h"
#include "mint/base/types.h"
#include "mint/disasm/disassembler.h"
#include "mint/ir/lifter.h"
#include "mint/loader/elf_image.h"

namespace mint {

struct SsaRegisterRead;
struct GuardedSwitch;
class TargetTables;

/// Finds and disassembles the code in a loaded image.
///
/// Recursive descent from known entry points, not a linear sweep of .text. A
/// linear sweep over an obfuscated library produces garbage: constant pools,
/// jump tables and deliberately inserted junk bytes all sit inside .text, and on
/// x86-64 a sweep that starts one byte off stays wrong for a long stretch.
/// Descent only decodes bytes something actually branches to, which costs
/// coverage where targets are indirect — and that gap is recorded per function
/// rather than hidden, because knowing what was *not* reached is what tells the
/// user a dispatcher still needs resolving.
class CodeAnalyzer {
public:
    struct AddressRange {
        Address start = 0;
        Address end = 0;  ///< Exclusive; empty/reversed ranges are rejected.
    };

    struct Options {
        /// Whether a direct call seeds a new function. Off would leave the call
        /// graph empty, so this exists for isolating a single function on demand.
        bool followCalls = true;

        /// Hard ceiling on decoded instructions, so a hostile file cannot make
        /// analysis run until the process is killed. Roughly 100 MB of records.
        size_t maxInstructions = 4000000;

        /// Ceiling on discovered functions.
        size_t maxFunctions = 200000;

        /// Sweep executable sections linearly after descent, to pick up functions
        /// that nothing reachable calls. Finds more, at the cost of some false
        /// functions, so it is reported separately.
        bool linearSweepFallback = true;

        /// Explicit user entries take naming/provenance precedence and are
        /// installed as boundaries before any descent, independent of order.
        std::vector<Address> userFunctionEntries;
        /// Debug-information roots; explicit user entries retain precedence.
        std::vector<Address> debugFunctionEntries;

        /// Authoritative user-defined data: decoding cannot start in, or span
        /// across, these half-open ranges. Applies to every discovery source.
        std::vector<AddressRange> excludedRanges;

        /// Optional cooperative cancellation owned by the caller. Analysis is
        /// deliberately cancellable at worklist boundaries so a mobile UI can
        /// stop a scan without closing the mapped file underneath it.
        const std::atomic_bool* cancel = nullptr;
        std::atomic_int* progress = nullptr;
        size_t progressTotalBytes = 0;
    };

    // Two overloads rather than a defaulted argument: Options has default member
    // initialisers and is declared inside this class, so `= {}` here would need
    // the enclosing class to be complete.
    Status analyze(const ElfImage& image);
    Status analyze(const ElfImage& image, const Options& options);

    struct Snapshot {
        std::vector<InsnRecord> instructions;
        std::vector<Function> functions;
        std::vector<std::string> warnings;
        std::vector<Address> functionBoundaries;
        bool reachedInstructionLimit = false;
    };
    Snapshot snapshot() const;
    /// The fresh fixed point left cases provisional and fell back to static
    /// discovery. This partial result is usable, but not offered for replay.
    bool discardedSwitchProposals() const { return discardedSwitchProposals_; }

    /// Validates persisted instruction/function ownership against the current
    /// image and options, then rebuilds derived CFGs, indexes and statistics.
    /// A rejected snapshot leaves the current analysis unchanged.
    Status restore(const ElfImage& image, const Options& options, const Snapshot& state);

    struct IncrementalResult {
        bool used = false;
        size_t functionsReanalyzed = 0;
        std::string reason;
    };
    /// Re-decodes all owners of patched instructions and reuses unaffected
    /// functions when authoritative metadata/membership stay fixed. Proven local
    /// direct-branch retargeting rebuilds affected CFGs; other flow changes fall back.
    /// Unsupported/uncertain cases fall back to full analysis with a reason.
    Status reanalyzeChanged(const ElfImage& image, const Options& options,
                            const std::vector<AddressRange>& dirtyRanges,
                            IncrementalResult* result);

    /// Where a function certainly begins, in address order: known before any code was read.
    const std::vector<Address>& functionBoundaries() const { return sortedFunctionBoundaries_; }
    const CodeMap& code() const { return code_; }
    const std::vector<Function>& functions() const { return functions_; }

    /// Functions by entry address.
    const Function* functionAt(Address entry) const;

    /// The function whose decoded instructions include `addr`, or nullptr. Built
    /// after analysis; an address can belong to more than one function when code
    /// is shared, in which case the one with the lowest entry wins.
    const Function* functionContaining(Address addr) const;

    /// Callers of each function, derived from every function's callee list.
    const std::vector<Address>& callersOf(Address entry) const;

    /// The same callers, but none for code that another body runs into without a call:
    /// what all callers have in common says nothing about that way in.
    const std::vector<Address>& everyCallerOf(Address entry) const;

    const std::vector<std::string>& warnings() const { return warnings_; }
    /// Derived SSA evidence. Cache restore re-proves it from current bytes;
    /// only complete sites contribute actual CFG edges or discovered callees.
    const std::map<Address, IndirectFlowReport>& indirectFlowReports() const { return indirectFlowReports_; }
    /// Why an address is taken for a function that no symbol, call or unwind entry names.
    struct AddressEvidence {
        Address pointer = 0;  ///< The address as it is kept, with the Thumb bit.
        Address site = 0;     ///< The instruction that computes it, or the word of the file that holds it.
        /// kAddress, kRelocation, or kCallTarget for a call that only a computed goto leads to.
        FunctionOrigin origin = FunctionOrigin::kAddress;
    };
    /// The addresses for which that evidence holds in the current state, by function entry.
    const std::map<Address, AddressEvidence>& addressEvidence() const { return addressEvidence_; }
    /// The slot of an import that an indirect call or jump of the function takes its target from on
    /// every path, or kNoAddress. x86 can name the slot in the instruction; otherwise SSA proves it.
    Address importSlot(const ElfImage& image, Address functionEntry, const InsnRecord& record) const;
    /// True when the call or jump at `site` ends the running process. See endsOwnProcess().
    bool endsProcess(Address functionEntry, Address site) const;
    /// True when the jump at `site` calls a function through a pointer and ends the function. See IndirectFlowSite::pointerExit.
    bool leavesThroughPointer(Address functionEntry, Address site) const;

    struct Stats {
        size_t instructions = 0;
        size_t functions = 0;
        size_t blocks = 0;
        size_t edges = 0;
        size_t indirectJumps = 0;
        size_t undecodableSites = 0;
        size_t incompleteFunctions = 0;
        size_t functionsFromSweep = 0;
        size_t reachedInstructionLimit = 0;
        /// Entry-evidence spread, so an unproved root count is reportable rather
        /// than invisible. Every function is in exactly one of these buckets.
        size_t provenEntries = 0;
        size_t candidateEntries = 0;
        size_t sharedEntries = 0;
        size_t tailExitEntries = 0;
        size_t dataEntries = 0;
    };
    const Stats& stats() const { return stats_; }

private:
    /// A function entry waiting to be analysed, with why it is a candidate.
    struct Root {
        Address address;
        FunctionOrigin origin;
        std::string name;
        Arch decodeArch = Arch::kUnknown;
    };
    Status prepareState(const ElfImage& image, const Options& options,
                        std::vector<Root>* roots);

    void collectRoots(const ElfImage& image, const Options& options,
                      std::vector<Root>* roots);
    void seedRoot(Address addr, FunctionOrigin origin, std::string name,
                  std::vector<Root>* roots, Arch mode = Arch::kUnknown);

    /// Depth-first walk of one function's body. Appends newly found call targets
    /// to `pending`.
    void descend(const ElfImage& image, const Options& options, const Root& root,
                 std::vector<Root>* pending);

    void linearSweep(const ElfImage& image, const Options& options,
                     std::vector<Root>* pending);

    /// Cuts every body at another function's entry it only walks into, so a
    /// neighbour is not absorbed just to make one CFG look complete. Cuts are
    /// entries that are not branch targets of the body: a jumped-to entry is
    /// shared code and stays. Requires a finalized code map and every function
    /// already discovered: `known` are the ones that count as neighbours.
    void detachAbsorbedEntries(const ElfImage& image, const std::vector<Function>& known);

    /// Captures LSDA evidence from the validated unwind frames and decodes each
    /// landing pad into the body that protects it. Pads are entered by the
    /// runtime, so without this pass their bytes would never be reached by
    /// descent. Runs before the code map is finalized.
    void decodeExceptionHandlers(const ElfImage& image, const Options& options);

    /// Seeds a function root at every prologue-shaped instruction that a body only
    /// reached by falling through into it. The sweep cannot do this by itself: an
    /// absorbed neighbour is already decoded, so the sweep skips it, and without a
    /// root `detachAbsorbedEntries` has nothing to cut at. Seeded roots are
    /// unproved candidates by origin. AArch64 only, like the sweep it extends.
    void seedInteriorEntries(const ElfImage& image, const Options& options,
                             std::vector<Root>* pending);

    /// True when the four bytes at `address` open a function on AArch64: a frame
    /// push, a stack allocation, or `paciasp`. The single prologue vocabulary the
    /// sweep and interior seeding share.
    bool plausiblePrologue(const ElfImage& image, Address address) const;

    /// Derives Function::entryEvidence for every function from origin, callers,
    /// exits and sharing. Requires built indexes, detached bodies and deriveEnds().
    void classifyEntries(const ElfImage& image);

    void buildIndexes();
    void addWarning(std::string message);
    /// Canonical warning order, with the 256-entry cap applied *after* sorting so
    /// the retained set does not depend on which pass emitted first.
    void publishWarnings();

    /// The range of data that holds `address`, or null: a mapping symbol or the user marked it.
    const AddressRange* dataAround(Address address) const;
    bool excluded(Address address) const { return dataAround(address) != nullptr; }
    /// What unwind data, or else a symbol with a size, says about the function that `address` lies in, or null.
    const AddressRange* extentAround(Address address) const;
    /// True inside such a function but not at its start: a label of it, unless a call or a symbol says otherwise.
    bool insideExtent(Address address) const;
    /// The mode of the code that a word of the data names.
    Arch wordArchitecture(const ElfImage& image, Address pointer) const;
    size_t decodeLimit(Address address, size_t requested) const;
    bool hasBreakpointContinuation(const ElfImage& image, Arch arch, const InsnRecord& trap) const;
    /// A jump cannot change the mode without leaving the function, so its body is decoded in the mode of
    /// its entry, whatever the symbols around say. Without `functionArch` the mode of an earlier look counts.
    bool decodeRecord(const ElfImage& image, Address address, InsnRecord* record, Arch functionArch = Arch::kUnknown);
    /// Records an indirect jump that ends a path of the function and returns its known targets.
    /// PE has no list of its import thunks. A jump to one is a tail call, as a jump to a PLT
    /// stub is, so the target becomes a boundary when such a jump is met.
    void noteImportThunk(const ElfImage& image, Address target);
    /// The name of a function that no symbol, unwind entry or user names.
    static std::string generatedName(const ElfImage& image, Address entry);
    /// True for a call of an import or of a function that never returns, unless a condition decides whether it
    /// happens: discovery stops there, because what follows may be padding, constants, a PLT or another function.
    bool callEndsPath(const ElfImage& image, Address functionEntry, const InsnRecord& record) const;
    /// `run` ends with the jump. See BranchWalk::run().
    std::vector<Address> leaveIndirectly(const ElfImage& image, Function* function, const std::vector<InsnRecord>& run);
    /// Gives a jump of the graph what the answer says about it: the index, its cases and how sure they are.
    static void describeJump(const IndirectFlowSite& site, ResolvedIndirectJump* jump);
    bool recoverBranchTargets(const ElfImage& image, Address functionEntry,
                              const InsnRecord& record, std::vector<Address>* targets);
    /// What is known about the targets of a transfer. With `calls` they are entries of functions, otherwise labels. See
    /// IndirectFlowSite::calls().
    const IndirectFlowSite* provenIndirectSite(Address functionEntry, Address site, bool calls) const;
    /// True for a function with a transfer that proveIndirectFlow() has an answer for.
    bool hasComputedFlow(const ElfImage& image, const Function& function) const;
    /// Without `overPaths` only the instructions right before each transfer are looked at.
    Status proveIndirectFlow(const ElfImage& image, const Function& function, IndirectFlowReport* report, bool overPaths = true) const;
    /// The proof over all paths of the function. Null, or what makes it impossible. `weakened` is set
    /// when a jump that the graph has targets for is no longer proved.
    const char* proveOverPaths(const ElfImage& image, const Function& function, IndirectFlowReport* report, bool* weakened) const;
    /// Makes `lifter_` ready for the proofs in code of this kind. To open a lifter takes longer than most of them.
    bool openLifter(Arch arch) const { return (lifter_.ready() && lifter_.arch() == arch) || lifter_.open(arch).ok(); }
    /// Everything that proveOverPaths() reads for a function without computed jumps, apart from the bytes of the image.
    std::vector<u64> proofInputs(const ElfImage& image, const Function& function) const;
    /// The code that can hold a label of a function. `certain` when a symbol or unwind data says where it
    /// ends. Otherwise it ends at the next function.
    struct Labels { AddressRange code; bool certain = false; Arch arch = Arch::kUnknown; unsigned alignment = 1; };
    Labels labelsOf(const Function& function) const;
    bool isLabel(const Labels& labels, Address address) const;
    /// True when the code at `address` only runs into `constants` of the function or out of its end, or is none.
    bool runsOut(const ElfImage& image, const Labels& labels, Address address, const std::vector<AddressRange>& constants) const;
    /// See writtenAddresses(). Made when a table without a limit is found first.
    const std::vector<Address>& writtenBy(const ElfImage& image) const;
    /// The cases of a jump whose table holds distances. It lies right behind the jump, as ARM and Thumb code has them, or
    /// `inData`. There it ends where the code of the program names something else: the next table often belongs to the
    /// next function, whose code is as near.
    bool readDistances(const ElfImage& image, const Labels& labels, const SsaFunction& ssa, const std::vector<SsaRegisterRead>& registers,
                       const SsaInsn& jump, TargetTables* tables, const std::vector<Address>& named, bool inData, GuardedSwitch* output) const;
    /// Gives the open jumps of the function the labels that their tables name. No proof stands behind that
    /// list, so the function stays open. The addresses of the jumps that got one, and whether their table has distances.
    std::map<Address, bool> nameLabels(const ElfImage& image, const Labels& labels, const IrFunction& ir, const SsaFunction& ssa,
                                       const std::vector<SsaRegisterRead>& registers, IndirectFlowReport* report) const;
    /// Keeps the entries, and those that do not rest on an address or on the sweep for labelsOf().
    void rememberEntries(const std::vector<Function>& functions);
    /// Decides about IndirectFlowSite::pointerExit. The frame has to be gone, and nothing may speak for a label of this
    /// function: neither what the pointer holds when the program starts nor a label that no jump is known to lead to. A
    /// table with an index has to consist of functions.
    bool isPointerExit(const ElfImage& image, const Function& function, const IrFunction& ir, const SsaFunction& ssa, Address jump,
                       const IndirectFlowSources& from) const;
    /// True when a function starts at `address`. An entry that rests on nothing but its address can be a label when it lies
    /// in the code of the function that `labels` are of.
    bool isStart(const Labels& labels, Address address) const;

    /// The run of an instruction in a finished body: what its block runs right before it.
    std::vector<InsnRecord> runBefore(const Function& function, const InsnRecord& record) const;
    /// Answers a computed transfer from the instructions right before it alone. When they give every
    /// target, nothing else in the function can change the answer, whatever is open or unknown there.
    bool proveFromRun(const ElfImage& image, Arch arch, const std::vector<InsnRecord>& run, IndirectFlowSite* site) const;
    /// Does that for the sites that the proof over all paths leaves open.
    void proveFromRuns(const ElfImage& image, const Function& function, IndirectFlowReport* report) const;
    /// Does that during the walk, for a transfer that no proof has seen yet. One walk then goes
    /// through a whole chain of computed jumps, or of functions that only computed calls lead to.
    /// The proof of the finished body checks the answer.
    void answerFromRun(const ElfImage& image, const Function& function, const std::vector<InsnRecord>& run);
    /// The part of a function reachable when one indirect jump leads nowhere.
    Function withoutIndirectEdges(const Function& function, Address branch) const;
    /// True when every indirect jump of the function has its proved targets in the
    /// graph and no other code of the function is missing from it.
    bool closedOverIndirectJumps(const Function& function, const IndirectFlowReport& report) const;
    Status analyzeDiscovery(const ElfImage& image, const Options& options,
                           const std::map<Address, IndirectFlowReport>& proven,
                           const std::map<Address, AddressEvidence>& named);
    /// Its first part: the functions and their instructions.
    Status findCode(const ElfImage& image, const Options& options,
                    const std::map<Address, IndirectFlowReport>& proven,
                    const std::map<Address, AddressEvidence>& named);
    /// Its second part: cuts the bodies at the entries they only run into and builds their graphs.
    void buildBodies(const ElfImage& image, const std::map<Address, AddressEvidence>& named);
    /// Gives the jumps that the walks have decided the one way they go. False when something in the code found
    /// leads into the instructions behind such a decision. Those jumps then are in `openBranches_`, and the
    /// code has to be found again. Requires a finalized code map.
    bool settleBranches();
    /// What the passes of one analysis have learned about computed transfers. A site is named by the
    /// entry of its function and its address.
    struct ComputedFlow {
        using Site = std::pair<Address, Address>;
        std::map<Address, IndirectFlowReport> proofs;
        /// Guarded tables that vanished once other tables' case bodies were known. Proposing one
        /// again would only repeat the same discovery.
        std::set<Site> refuted;
        /// Sites whose answer does not settle. They stay open, and nothing else does because of them.
        std::set<Site> open;
        std::map<Site, unsigned> lost;       ///< How often an answer was taken back.
        std::map<Address, unsigned> growing; ///< Passes in a row that changed a function.
        std::set<Address> spent;             ///< Functions that settleAlone() could not finish within its bound.
        size_t work = 0;       ///< Instructions of all passes, decoded and proved.
        size_t aloneWork = 0;  ///< Instructions of settleAlone().
    };
    /// Repeats discovery until the proofs of indirect flow and the code found agree.
    Status settleIndirectFlow(const ElfImage& image, const Options& options,
                              const std::map<Address, AddressEvidence>& named,
                              ComputedFlow* flow, bool* settled);
    /// Repeats the walk and the proof of one function until they agree, so that a chain of computed
    /// jumps does not cost a pass over the program for each of them. This analyzer has no other
    /// function. The next pass over the program checks the result.
    void settleAlone(const ElfImage& image, const Options& options, const Function& function,
                     ComputedFlow* flow, IndirectFlowReport* report);
    /// Takes back the answers that `flow` does not allow. `function` is null when it is gone.
    void withholdAnswers(const ComputedFlow& flow, Address entry, const Function* function, IndirectFlowReport* report) const;
    /// Names the functions with sites that `flow` leaves open. False when there are none.
    bool warnAboutOpenJumps(const ComputedFlow& flow);

    /// Finds the functions that never come back. It depends on the proofs of indirect flow.
    void deriveEnds(const ElfImage& image);
    /// The functions of this file behind stubs of its own linkage table, for deriveNoReturn(). Another library can
    /// replace such a function, and the replacement can return. A stub counts when a compiler has put nothing behind
    /// one of its calls, which says that no replacement may.
    std::unordered_map<Address, Address> definitionsBehindStubs(const ElfImage& image) const;
    /// The jumps that do what a call and a return do: something else calls the function where they lead, and
    /// the frame is gone in front of them. By the entry of the function that holds the jump and the address of
    /// the jump. The value is false when only an address speaks for the other function.
    using LeavingJumps = std::map<Address, std::map<Address, bool>>;
    LeavingJumps findLeavingJumps(const ElfImage& image) const;
    /// Does both and keeps the result for the walks. False when they have gone by something else: they have
    /// followed code behind a call that does not return or behind a jump that leaves, or missed some. It has
    /// to be found again.
    bool settleEnds(const ElfImage& image);
    /// Every walk of the function would give the same body with `ends` as the functions that never return.
    bool bodyKeeps(const Function& function, const std::unordered_set<Address>& ends) const;
    /// True for a function that is here only because of an address somewhere.
    bool knownByAddressOnly(const Function& function) const;
    /// Looks for code addresses that known code computes and hands on or that a relocated word of
    /// the data holds, where no better-founded function is. Each one is kept only when the code
    /// there reads like a function: it decodes, it leaves the way a call returns, and
    /// it does not run into the middle of something else. A function of the current state never
    /// speaks for itself, so the answer for a state is the same however it was reached.
    /// `labels` gets the places inside a function that a relocation of an ELF file names.
    Status collectAddressEvidence(const ElfImage& image, const Options& options,
                                  std::map<Address, AddressEvidence>* evidence, std::set<Address>* labels) const;
    /// One thing that discovery does because of a proof: the transfer it belongs to, what it is, and two
    /// values that describe it.
    using ProvenFlow = std::tuple<Address, unsigned, u64, u64>;
    std::vector<ProvenFlow> provenFlow(const ElfImage& image, const IndirectFlowReport& report) const;  ///< In order.
    bool sameProvenFlow(const ElfImage& image, const IndirectFlowReport& a, const IndirectFlowReport& b) const;
    // Session keeps ownership of the published state until the edit's cache
    // and references have also succeeded. A stop must not start another scan.
    friend class Session;
    Status reanalyzeForEdit(const ElfImage& image, const Options& options,
                            const std::vector<AddressRange>& dirtyRanges,
                            IncrementalResult* result, CodeAnalyzer* previous);
    void adoptState(CodeAnalyzer&& state);

    mutable Disassembler disassembler_;
    mutable Lifter lifter_;  ///< See openLifter().
    CodeMap code_;
    std::vector<Function> functions_;

    /// Entry addresses already queued as roots, so a call seen a thousand times
    /// is only queued once.
    std::unordered_set<Address> knownEntries_;

    /// Entry addresses descent has already run on. Distinct from knownEntries_
    /// because descent appends new roots as it goes, and those arrive without
    /// having passed through seedRoot.
    std::unordered_set<Address> analyzed_;

    /// Addresses that authoritatively begin a function: symbol table entries, PLT
    /// stubs, initialiser-array targets, the entry point. Reaching one of these
    /// ends the current function instead of extending it, which is what turns a
    /// tail call into a call rather than a merge.
    ///
    /// Only pre-descent sources go in here. Call targets discovered while
    /// descending are function entries too, but adding them as we go would make
    /// the result depend on the order functions happened to be visited in.
    std::unordered_set<Address> functionBoundaries_;
    std::vector<Address> sortedFunctionBoundaries_;

    std::unordered_map<Address, size_t> functionByEntry_;
    std::unordered_map<Address, size_t> functionByInstruction_;
    std::unordered_map<Address, std::vector<Address>> callers_;

    std::vector<std::string> warnings_;
    std::vector<AddressRange> excludedRanges_;
    std::vector<Address> userFunctionEntries_;
    std::vector<Address> debugFunctionEntries_;
    Arch imageArch_ = Arch::kUnknown;
    std::unordered_map<Address, Arch> branchModeHints_;
    std::unordered_map<Address, Arch> instructionArchitectures_;
    std::map<Address, IndirectFlowReport> indirectFlowReports_;
    std::map<Address, AddressEvidence> addressEvidence_;
    /// Targets of relocations that a computed goto of a function takes, and tables that a file lists as functions. They are no
    /// entries.
    std::set<Address> labels_;
    /// Validated extents of functions from unwind tables and from symbols, in order. See insideExtent().
    std::vector<AddressRange> unwindExtents_, symbolExtents_;
    std::vector<Address> foundedEntries_, everyEntry_;  ///< See rememberEntries(). In order.
    /// The addresses that the instructions of `code_` name, or null as long as no table needs them. See writtenBy().
    mutable std::shared_ptr<const std::vector<Address>> written_;
    const CodeAnalyzer* whole_ = nullptr;  ///< The analysis of the whole program, when this one settles a single function for it.
    /// What the unwind table of an ARM program names, for finding its functions. An entry that unwinds starts one. The
    /// others can also stand where the code of a file ends. See ArmUnwindEntry.
    std::vector<Address> unwindStarts_;
    std::vector<ArmUnwindEntry> unwindMarks_;
    /// Per-entry LSDA evidence, keyed by function entry. Captured with the unwind
    /// frames in `collectRoots`, so no path re-parses `.eh_frame` for it.
    std::map<Address, ExceptionEvidence> exceptionEvidence_;
    /// Validated frame extent per entry, the bound a landing-pad walk may use.
    std::map<Address, UnwindFrame> exceptionFrames_;
    bool followedCalls_ = true;
    bool linearSweepEnabled_ = true;
    size_t instructionLimit_ = 4000000;
    size_t functionLimit_ = 200000;
    bool hasState_ = false;
    bool discardedSwitchProposals_ = false;
    bool answersFromRuns_ = true;  ///< See answerFromRun().
    /// What the rounds of analyze() have found out. They come to the same code again and again, and the bytes of the
    /// image stay the same meanwhile.
    struct Rounds {
        struct Proof { std::vector<u64> inputs; IndirectFlowReport report; };
        DecodeMemo decoded;
        std::unordered_map<Address, Proof> proofs;  ///< By the entry of the function.
    };
    std::shared_ptr<Rounds> rounds_;
    BranchJudge* branchJudge() { return decidesBranches_ ? &branchJudge_ : nullptr; }
    BranchJudge branchJudge_;
    bool decidesBranches_ = true;
    DecidedBranches decidedBranches_;   ///< What the walks have decided. The code map has it once it is complete.
    std::set<Address> openBranches_;    ///< Conditional jumps that go both ways, whatever is in front of them.
    std::unordered_set<Address> noReturn_;  ///< Functions behind whose calls the walks do not go on.
    LeavingJumps leavingJumps_;             ///< Jumps behind which they do not go on either.
    bool followsEnds_ = true;
    Stats stats_;
};

}  // namespace mint
