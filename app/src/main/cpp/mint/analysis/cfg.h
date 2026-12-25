#pragma once

#include <string>
#include <unordered_map>
#include <vector>

#include "mint/base/types.h"
#include "mint/disasm/instruction.h"

namespace mint {

class CodeMap;

/// Invalid block id. Blocks are referenced by index, so a sentinel is needed for
/// "no such block".
constexpr u32 kNoBlock = ~static_cast<u32>(0);

enum class EdgeKind : u8 {
    /// Control reaches the next block because the previous one ran off its end.
    kFallthrough = 0,
    /// The taken side of a conditional branch.
    kTaken,
    /// The not-taken side of a conditional branch. Distinguished from
    /// kFallthrough because the decompiler has to know which side a condition
    /// guards in order to emit the right sense of an `if`.
    kNotTaken,
    /// An unconditional branch.
    kJump,
    /// A resolved indirect branch — a recovered jump-table entry, or a target
    /// proved by emulating an OLLVM dispatcher. Kept distinct so the UI can show
    /// which edges were recovered rather than read directly.
    kResolvedIndirect,
};

const char* edgeKindName(EdgeKind kind);

struct CfgEdge {
    u32 target = kNoBlock;
    EdgeKind kind = EdgeKind::kFallthrough;
};

/// Which ordered LSDA actions a protected region dispatches to. The three facts
/// are independent: a region can run cleanups and then catch a type.
struct ExceptionActions {
    bool cleanup = false;
    bool catchType = false;
    bool catchAll = false;
    bool exceptionSpecification = false;
    bool any() const { return cleanup || catchType || catchAll || exceptionSpecification; }
};

/// One validated LSDA call site: the unwinder may leave `[start, end)` for
/// `landingPad`. A landing pad is entered by the runtime, not by a branch, so the
/// edge is kept in its own relation instead of `successors`.
struct ExceptionRegion {
    Address start = 0, end = 0;
    Address landingPad = kNoAddress;
    ExceptionActions actions;
    /// UnwindFrame::pushedArguments, as far as they concern this range.
    std::vector<std::pair<Address, u32>> pushedArguments{};
};

/// How far exception control flow for one body is proved. Shared by analysis, IR
/// and the emitted text so all three describe the same boundary.
enum class ExceptionSupport : u8 {
    /// The body has no LSDA pointer at all (no EH frame, or a frame without `zL`).
    /// Typical for `noexcept`/C code. Nothing is claimed about it, and absence
    /// never proves absence of `throw`.
    kAbsent = 0,
    /// LSDA parsed. The regions and pads are low-level evidence, not a
    /// reconstructed `try`/`catch`.
    kDecoded,
    /// A frame carries an LSDA pointer but it could not be decoded. The support
    /// boundary is kept with a diagnostic instead of a silently dropped edge.
    kUnreadable,
};

/// A resolved exception edge, `from` being the block that owns the protected code.
struct ExceptionCfgEdge {
    struct Call {
        Address address = 0;
        u32 pushed = 0;  ///< Bytes of arguments on the stack, which the unwinder drops.
        bool operator==(const Call& other) const { return address == other.address && pushed == other.pushed; }
    };
    u32 target = kNoBlock;
    ExceptionActions actions;
    /// The calls of the block that the protected range covers. Empty when the range
    /// holds no decoded call: then only the block itself is known to unwind.
    std::vector<Call> calls{};
    bool names(Address call) const {
        for (const Call& item : calls) if (item.address == call) return true;
        return false;
    }
};

/// Targets recovered while recursive descent was still building the function.
/// Keeping the branch address lets CFG construction mark every target as a leader
/// and attach the edges after block IDs are known.
struct SwitchCaseTarget {u64 value=0;Address target=0;};
// A direct terminal transfer with the native entry-stack/preserved-register
// contract re-proved against current bytes. Typed source calls need an ABI
// declaration and argument bindings separately.
struct ResolvedTailCall {Address branch=0,target=0;};
struct ResolvedIndirectJump {
    Address branch = 0;
    std::vector<Address> targets;
    // Transient, re-proved switch semantics. Cache files persist target edges
    // only; selector/case metadata is rebuilt from effective bytes on restore.
    std::vector<SwitchCaseTarget> switchCases{};
    Address selectorAddress=kNoAddress;
    u64 selectorRegister=0;
    u8 selectorWidth=0;
    Address table=kNoAddress;
    // The targets are the whole finite set the branch can take. Transient like
    // the case metadata: only a fresh proof over effective bytes sets it.
    bool targetsProven=false;
    // The index can have values without a case: nothing proves where the table ends.
    bool openEnded=false;
};

/// Drops every instruction that is only reachable through one of `cut`.
///
/// `cut` holds entries of *other* functions that a linear walk of this body ran
/// into. They must be present in `addresses` and must not be branch targets: an
/// entry something jumps to is shared code and stays. Everything reachable from
/// `entry` without passing through a cut is kept, in the original address order.
/// `exits` receives the cuts a kept instruction actually falls off its end into,
/// ascending — the evidence that this body ends at a neighbour rather than a gap.
///
/// `exceptionRoots` are walked as additional roots. Landing pads are entered by
/// the unwinder rather than by a branch, so without them every exception handler
/// would look unreachable here and be cut out of its own function.
///
/// The result is a membership list; the caller rebuilds the graph from it. Block
/// boundaries fall out of it for free, because the next kept instruction is no
/// longer contiguous with the last one before a cut.
std::vector<Address> detachEntryCuts(const CodeMap& code,
                                     const std::vector<Address>& addresses, Address entry,
                                     const std::vector<Address>& cut,
                                     const std::vector<ResolvedIndirectJump>& resolvedIndirects,
                                     std::vector<Address>* exits,
                                     const std::vector<Address>& exceptionRoots = {});

struct BasicBlock {
    u32 id = kNoBlock;
    Address start = 0;
    /// One past the last byte of the last instruction.
    Address end = 0;

    /// How many instructions the block has. The code map owns them: `follow(start, insnCount)`.
    u32 insnCount = 0;

    FlowKind terminator = FlowKind::kNormal;

    std::vector<CfgEdge> successors;
    std::vector<u32> predecessors;

    /// Exception edges out of this block, from validated LSDA call sites.
    ///
    /// Deliberately not folded into `successors`. Static flow and exception flow
    /// are different questions: the unwinder reaches a landing pad from a call
    /// that also returns normally, so an exception edge is neither a fallthrough
    /// nor a jump and the structurer must not treat it as one. Keeping them apart
    /// means dominance, phi placement and `Successors` based structuring keep
    /// their existing meaning while the edge stays visible and cannot be dropped.
    std::vector<ExceptionCfgEdge> exceptionSuccessors;
    /// Blocks whose protected code can unwind into this one. The reverse of
    /// `exceptionSuccessors`; the normal predecessor list is unaffected.
    std::vector<u32> exceptionPredecessors;
    /// True when this block starts a validated landing pad.
    bool landingPad = false;

    bool contains(Address addr) const { return addr >= start && addr < end; }
};

/// A conditional jump that only goes one way, so the graph has one edge for it. See DecidedBranch.
struct DecidedJump {
    Address address = 0;
    bool taken = false;
};

/// The first `most` of them as text: `0x1040 always, 0x1052 never`.
std::string decidedJumpsText(const std::vector<DecidedJump>& jumps, size_t most);

/// The control-flow graph of one function.
///
/// Blocks are stored in ascending address order, which makes the common
/// "render the function" and "walk in address order" cases trivial, and is also
/// the order the dominator computation wants as a starting point.
class ControlFlowGraph {
public:
    const std::vector<BasicBlock>& blocks() const { return blocks_; }
    std::vector<BasicBlock>& mutableBlocks() { return blocks_; }
    size_t size() const { return blocks_.size(); }
    bool empty() const { return blocks_.empty(); }

    u32 entry() const { return entry_; }
    void setEntry(u32 id) { entry_ = id; }

    const BasicBlock* block(u32 id) const {
        return id < blocks_.size() ? &blocks_[id] : nullptr;
    }
    /// The block starting exactly at `addr`.
    u32 blockAt(Address addr) const;

    /// In address order.
    const std::vector<DecidedJump>& decidedJumps() const { return decidedJumps_; }
    /// The one at `address`, or null.
    const DecidedJump* decidedJumpAt(Address address) const;

    /// Builds the graph for the instructions listed in `addresses`, which must all
    /// be present in `code`. `entryAddress` becomes the entry block.
    ///
    /// `addresses` is taken by value and sorted: a function's instruction list
    /// arrives in discovery order, which is depth-first and not useful here.
    ///
    /// `exceptionRegions` are validated LSDA call sites. Each landing pad address
    /// becomes a leader so the pad is never absorbed into the block before it, and
    /// each region whose protected start and pad both resolve to blocks adds an
    /// exception edge. A region that resolves to nothing is counted in
    /// `unresolvedExceptionEdges()` rather than dropped silently.
    static ControlFlowGraph build(const CodeMap& code, std::vector<Address> addresses,
                                  Address entryAddress,
                                  const std::vector<ResolvedIndirectJump>&
                                      resolvedIndirects = {},
                                  const std::vector<ExceptionRegion>& exceptionRegions = {});

    /// Number of edges, for reporting and for the flattening heuristic — an
    /// OLLVM-flattened function has an unusually high edge-to-block ratio
    /// concentrated on one dispatcher block. Exception edges are not included:
    /// the heuristic is about static structure.
    size_t edgeCount() const;

    /// Exception edges across the function.
    size_t exceptionEdgeCount() const;
    /// Validated regions whose protected start or landing pad had no block.
    u32 unresolvedExceptionEdges() const { return unresolvedExceptionEdges_; }
    /// Edges whose protected range lies past the block its body ended in. The
    /// LSDA belongs to the unwind frame, so the range can outlive the analysis
    /// cut; these are kept rather than dropped, but flagged.
    u32 fallbackExceptionEdges() const { return fallbackExceptionEdges_; }

    /// Blocks with no successors. A function with none is either an infinite loop
    /// or a failed analysis.
    std::vector<u32> exitBlocks() const;

private:
    void addEdge(u32 from, u32 to, EdgeKind kind);
    void computePredecessors();

    std::vector<BasicBlock> blocks_;
    std::unordered_map<Address, u32> blockByStart_;
    std::vector<DecidedJump> decidedJumps_;
    u32 entry_ = kNoBlock;
    u32 unresolvedExceptionEdges_ = 0;
    u32 fallbackExceptionEdges_ = 0;
};

}  // namespace mint
