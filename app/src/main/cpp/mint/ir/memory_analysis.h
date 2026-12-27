#pragma once

#include <string>
#include <vector>
#include <functional>
#include <memory>
#include <array>
#include <map>
#include "mint/base/status.h"
#include "mint/ir/memory_contract.h"
#include "mint/ssa/ssa_function.h"

namespace mint {
enum class MemoryBaseKind : u8 { kUnknown, kAbsolute, kEntryStack, kSymbolic };
struct MemoryAddress {
    MemoryBaseKind kind = MemoryBaseKind::kUnknown;
    SsaId base = kNoValue;
    u64 absolute = 0;
    i64 offset = 0;
    u8 pointerWidth = 0;
    bool exact() const {return kind==MemoryBaseKind::kAbsolute||kind==MemoryBaseKind::kEntryStack||kind==MemoryBaseKind::kSymbolic;}
};
struct MemoryAccess {
    u32 instruction = 0;
    MemoryAddress address;
    u8 width = 0;
    bool store = false;
    u32 memoryVersion = 0;
    u32 reachingStore = kNoValue;
    u32 reachingPhi = kNoValue;
    SsaId reachingValue = kNoValue;
    // Facts are killed by every possibly overlapping/unknown-alias write.
    u32 invalidatedDefinitions = 0;
    // The reaching definition holds only under the assumptions of the calling
    // convention model or of a library contract. Never set by the strict analysis.
    bool assumed = false;
};
// Bounded all-path reaching-definition merge for one exact byte range. This
// sidecar does not insert register phis, rewrite loads, or delete stores.
struct MemoryPhiEvidence {
    u32 version = 0;
    MemoryAddress address;
    u8 width = 0;
    std::vector<u32> stores;
    SsaId agreedValue = kNoValue;
};
// A resolver supplies immutable, verified local machine-code body snapshots.
// Missing/external targets stay unknown; linkage names and declarations alone
// never establish purity. The resolver must refer to the same image snapshot
// throughout one analysis/decompilation request.
using MemoryFunctionResolver=std::function<std::shared_ptr<const SsaFunction>(Address)>;
// A width of zero is a write of unknown position inside the object.
struct MemoryWriteEffect {MemoryAddress address;u64 width=0;};
// Information order of one caller-visible callee summary; see the summary
// contract below the access structure.
enum class MemorySummaryState : u8 {
    kUnknown, // Bottom entry value: the write set is not a fact, widen.
    kReachable, // Convention model only: any memory the callee can name may be
                // written, but no object whose address was never given out.
    kClean,   // Validated may-write set is empty.
    kWrites   // Validated non-empty may-write set.
};
// Why a summary stayed kUnknown. kNone whenever the state is known.
enum class MemorySummaryReason : u8 {
    kNone,
    kNoBody,           // No resolver, external target, unsupported arch, malformed body.
    kUnrootedWrite,    // A possible write address or hidden input could not be rooted.
    kUnmodeledEffect,  // Nested indirect/unknown call, intrinsic, fence, trap, exotic branch.
    kReturnContract,   // Preserved register or stack balance unproven at a reachable return.
    kBudget,           // A bounded resource was exhausted.
    kNotConverged      // The recursive component has no simultaneous fixed point.
};
// What the result register holds, when that is known.
struct MemoryCallResult {
    enum class Kind:u8{kUnknown,kArgument,kFresh} kind=Kind::kUnknown;
    SsaId value=kNoValue;
    u8 argument=0;i64 offset=0;  // kArgument: that argument plus a displacement.
    bool sized=false;u64 size=0; // kFresh: constant byte size of the object.
};
// Bytes that the caller left on the stack for a callee, written by one store on every way. `offset` counts from the
// stack pointer at the call.
struct MemoryHandedWord {
    i64 offset=0;u8 width=0;
    std::vector<SsaId> values; // What the ways store there, each value once.
    SsaId value() const {return values.size()==1?values[0]:kNoValue;}
};
struct MemoryCallEffect {
    u32 instruction=0;
    Address target=kNoAddress;
    MemorySummaryState state=MemorySummaryState::kUnknown;
    MemorySummaryReason reason=MemorySummaryReason::kNoBody;
    std::vector<MemoryWriteEffect> writes; // Only meaningful when state != kUnknown.
    // Pairs of published ranges on the same root that overlap without being
    // identical: the published body disagreed about an offset or width. Both
    // ranges stay published, so a consumer keeps the byte overlap; this counter
    // only makes the disagreement visible instead of a silently joined union.
    u32 overlaps=0;
    // Filled by the convention model only.
    std::shared_ptr<const MemoryContract> contract; // Set when a library contract supplied the effect.
    bool assumed=false;                             // Rests on an assumption, not on a body alone.
    u32 captured=0;                                 // Argument positions whose pointer outlives the call.
    MemoryCallResult result;
    std::vector<MemoryHandedWord> handed;           // In the order of their offsets. Every path wrote them.
    // The write set is a fact. A reachable effect says only what stays untouched.
    bool complete() const {return state==MemorySummaryState::kClean||state==MemorySummaryState::kWrites;}
};
struct MemoryCallInputs {
    u32 instruction=0;
    Address target=kNoAddress;
    std::array<MemoryAddress,8> arguments{};
    // Convention model only: the result register definition, and the value in each position when
    // one is known to be there.
    SsaId result=kNoValue;
    std::array<SsaId,8> values{kNoValue,kNoValue,kNoValue,kNoValue,kNoValue,kNoValue,kNoValue,kNoValue};
    // The own argument that is still in this position, for one that no instruction of the body
    // looks at. Such an argument has no value.
    static constexpr u8 kNotPassed=0xff;
    std::array<u8,8> passed{kNotPassed,kNotPassed,kNotPassed,kNotPassed,kNotPassed,kNotPassed,kNotPassed,kNotPassed};
    // Positions the callee may look at. Something is in the others as well: whatever was left there.
    u32 reads=~0u;
};
struct MemoryDependencyBinding {
    std::shared_ptr<const SsaFunction> function;
    u64 fingerprint=0;
};
struct MemoryAnalysis {
    std::vector<MemoryAddress> values;
    std::vector<MemoryAccess> accesses;
    std::vector<u32> accessByInstruction;
    std::vector<MemoryPhiEvidence> phis;
    std::vector<MemoryCallEffect> calls;
    std::vector<MemoryDependencyBinding> dependencies;
    u32 exactDependencies = 0;
    u32 agreedValueDependencies = 0;
    // Barrier instructions, partitioned by the published summary state of their
    // call effect. Call barriers with an unknown state are widened, never
    // treated as clean; escapedCalls and returnContractRejections are the two
    // MEM-01 diagnostics inside that group.
    u32 callBarriers = 0;
    u32 escapedCalls = 0;
    u32 returnContractRejections = 0;
    u32 readOnlyCalls = 0;  // state == kClean
    u32 selectiveCalls = 0; // state == kWrites
    u32 unknownWrites = 0;
    u32 unresolvedAccesses = 0;
    // Convention model only. Reachable calls keep unpublished objects; assumed
    // dependencies are the exact ones that rest on the model's assumptions.
    bool convention = false;
    u32 reachableCalls = 0;
    u32 contractCalls = 0;
    u32 assumedDependencies = 0;
    std::vector<MemoryCallInputs> inputs;
    // The value that holds each argument on entry, if the body looks at it.
    std::array<SsaId,8> parameters{kNoValue,kNoValue,kNoValue,kNoValue,kNoValue,kNoValue,kNoValue,kNoValue};
    // A stack pointer the body rounded down. Addresses with this base lie in its own frame.
    SsaId roundedStack = kNoValue;
    // Transient caller/dependency binding only; no serialized facts or reuse
    // after any bound function's memory semantics change.
    const SsaFunction* analyzedFunction = nullptr;
    u64 functionFingerprint = 0;
    bool matches(const SsaFunction& function) const;
    std::string toText(const SsaFunction& function) const;
};

// General memory sidecar: absolute globals, entry-SP-relative slots, and exact
// SSA symbolic base + constant displacement. Distinct symbolic bases MAY alias;
// equality is propagated through copies/equal phis, not guessed from register
// names. CFG joins retain at most 32 possible reaching stores per exact range.
// A reaching value is proven only when every reachable incoming path defines
// the same bytes with the same SSA value. Unknown aliases/barriers kill facts.
// This is evidence only: no stores are removed and loads are not folded.
Status analyzeMemory(const SsaFunction& function, MemoryAnalysis* result);
// Optional bounded native-body effects retain facts across verified local
// direct calls only when all possible ordinary-memory writes are modeled.
//
// Call summary contract. A callee summary is a value of this lattice, ordered
// by information (full text: docs/production/memory-summary-contract.md):
//
//     kUnknown  <  kClean  <  kWrites(non-empty set)
//
// - Every call site starts at kUnknown. Nothing under-approximates by starting
//   empty.
// - join unions write sets only between known values. kUnknown on either side
//   makes the join kUnknown, so an unknown callee is never absorbed into a
//   clean sibling. A recursive SCC publishes simultaneously and component-wide:
//   one unknown member keeps every member kUnknown.
// - The in-flight fixed point seeds each member with the empty set as an
//   approximant. An empty intermediate set is not a read-only claim: kClean and
//   kWrites exist only after a round revalidated the whole component against its
//   own fixed point and every body, call binding and return contract held.
// - Writes are possible (may) writes along every finite execution prefix; no
//   termination, heap allocation or private-frame/disjointness fact is implied.
// - A pointer argument whose stored range is modeled keeps its effect. A write
//   whose address cannot be rooted in an absolute range or a stable input-
//   relative range is an escape: the effect becomes kUnknown(kUnrootedWrite)
//   rather than losing the range.
// - The return contract (ABI-preserved registers and x86 stack balance) is
//   validated at every reachable return. A path that never returns contributes
//   its writes but does not inherit the fallthrough return contract.
//
// Recursive SCCs publish only after a bounded simultaneous may-write fixed
// point. Missing bodies, unknown effects, growing footprints and resource
// exhaustion stay barriers. x86 includes the implicit return-slot write at
// every call depth.
//
// Bounds and determinism of that fixed point:
// - At most 64 rounds, at most 64 published ranges per member, at most 64
//   cached bodies, at most 16 nested discovery levels, and one shared work
//   budget. A component that keeps growing stops at the round or footprint cap.
// - A failed component publishes nothing at all: every member stays kUnknown
//   with a reason and every caller of a member widens.
// - The reason of a failed component is aggregated over all member failures
//   with a fixed precedence (kNoBody, kUnmodeledEffect, kReturnContract,
//   kUnrootedWrite, kBudget, kNotConverged), so neither the published reason nor
//   the published write sets depend on the component iteration order or on which
//   member an iteration reached first. Ranges are a sorted set: the join is a
//   deterministic set union, and a real disagreement between members keeps both
//   ranges instead of picking one.
Status analyzeMemory(const SsaFunction& function, MemoryAnalysis* result,
                     const MemoryFunctionResolver& functions);
// The convention model (full text: docs/production/memory-effect-model.md).
//
// The strict analysis above lets every unrooted write reach everything, which is
// what a proof builds on. The model answers the reader's question instead:
// what holds for code that follows its calling convention. One proof uses it too:
// what a jump table needs can wait in the own frame of 32-bit x86 while a callee
// runs, as it waits elsewhere in a register that the callee keeps. It assumes that
//  - memory below the entry stack pointer, a fresh allocation and errno are private
//    objects: other code reaches them only through an address that was given out;
//  - a callee without a counterexample in its body keeps the preserved registers
//    and the stack pointer, reads its inputs from argument positions only and
//    leaves nothing meaningful in a scratch register;
//  - pointer arithmetic stays inside the object it started from, and an index is
//    not the pointer;
//  - a library contract with a proven identity describes that function.
// Facts that need one of these are marked `assumed`. A body that contradicts the
// convention switches the whole function back to the strict analysis.
// The analysis of a callee body the model went through, with the function it belongs to.
struct MemoryBody {
    std::shared_ptr<const SsaFunction> function;
    std::shared_ptr<const MemoryAnalysis> memory;
};
// What was found out about callees, kept for further questions about the same program. It saves
// time and changes nothing: a result is kept with everything it depends on, and with the work it
// took, which counts against the bounds as if it was done again. It keeps no function alive.
struct CalleeCache {
    struct Effects;struct Types;
    std::shared_ptr<Effects> effects; // Of the convention model,
    std::shared_ptr<Types> types;     // of the types behind it.
    struct Statistics {size_t functions=0,results=0,values=0;u64 solved=0,reused=0;};
    Statistics effectStatistics() const,typeStatistics() const;
};
struct MemoryAnalysisOptions {
    MemoryFunctionResolver functions;
    MemoryContractResolver contracts;
    // Constants below 4096 count as offsets and sizes. This says which of them are
    // addresses of writable image memory all the same.
    std::function<bool(u64)> globalAddress;
    // Says which addresses hold the pointer to an import. Only the loader writes there, so a read
    // that nothing uses has no effect.
    std::function<bool(u64)> importSlot;
    // The bits of a word that the program cannot change. The text shows them in place of the read.
    std::function<bool(u64,u8,u64*)> fixedWord;
    bool convention=false;
    // 32-bit x86: how many of ecx, edx and eax, in this order, a function without a body can take arguments
    // from. On Windows two, as __fastcall and __thiscall do. A function that only its own file calls can
    // take all three, so that is the number when nobody looked for the body. Elsewhere all are on the stack.
    u8 registerArguments=0;
    // Separate models, each sound without the others.
    bool frame=true;       // Own frame is private until its address is given out.
    bool allocations=true; // So is the object an allocator returned.
    bool captures=true;    // Which arguments a known callee can keep.
    bool saves=true;       // No pointer reaches the slots where registers are put aside.
    // Receives every callee body whose summary is final and keeps the convention, by entry.
    std::map<Address,MemoryBody>* bodies=nullptr;
    // Belongs to one program. All that `functions` leads to and all options above it have to stay the same.
    CalleeCache* cache=nullptr;
};
Status analyzeMemory(const SsaFunction& function, MemoryAnalysis* result,
                     const MemoryAnalysisOptions& options);
// Architectural pre-call bindings for AArch64 x0-x7 at reachable direct calls
// with native-width constant targets. Every predecessor must agree; inputs
// affected by earlier calls/intrinsics, including backedges, remain unknown.
// This does not establish pointer types, source argument counts, calling
// conventions, target identity or purity. Consumers must validate authoritative
// ABI/prototype constraints separately. Matching memory contributes address
// facts only; otherwise those facts are recomputed. Unsupported/malformed or
// over-budget input leaves outputs unchanged, never publishing partial bindings.
// Optional priorEffects flags instructions reachable after a call/intrinsic;
// consumers must not export stale physical-entry address evidence there.
Status bindAapcs64CallInputs(const SsaFunction& function,const MemoryAnalysis* memory,
                            std::vector<MemoryCallInputs>* output,
                            std::vector<u8>* priorEffects=nullptr);
bool memoryMayAlias(const MemoryAddress& a,u64 aWidth,const MemoryAddress& b,u64 bWidth);
} // namespace mint
