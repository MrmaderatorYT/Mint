#pragma once

#include <string>
#include <vector>
#include <functional>
#include <memory>
#include <array>
#include "mint/base/status.h"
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
struct MemoryWriteEffect {MemoryAddress address;u8 width=0;};
// Information order of one caller-visible callee summary; see the summary
// contract below the access structure.
enum class MemorySummaryState : u8 {
    kUnknown, // Bottom entry value: the write set is not a fact, widen.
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
    bool complete() const {return state!=MemorySummaryState::kUnknown;}
};
struct MemoryCallInputs {
    u32 instruction=0;
    Address target=kNoAddress;
    std::array<MemoryAddress,8> arguments{};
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
bool memoryMayAlias(const MemoryAddress& a,u8 aWidth,const MemoryAddress& b,u8 bWidth);
} // namespace mint
