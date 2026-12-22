#pragma once
#include <map>
#include <string>
#include <vector>
#include "mint/analysis/indirect_flow.h"
#include "mint/analysis/user_prototype.h"

namespace mint {
/// Whether a call input actually proves a callee parameter.
///
/// Position alone is not proof: a register number, a nearby assignment or a
/// convenient predecessor is only a candidate. `kProven` requires that the
/// value, its width and its storage location agree with the declared
/// convention, so an unproven slot never becomes an argument on its own.
enum class PrototypeBindingState : u8 {
    kNoBinding = 0, ///< No call input mentions this ABI position.
    kUnproven = 1,  ///< Something reaches the slot, but not provably the value.
    kProven = 2,    ///< Storage, value and width all agree with the convention.
};
struct PrototypeScalarEvidence {
    u8 width = 0; ///< Zero means unknown, not void. Bytes, never register count.
    bool pointer = false; ///< Used as an address, or required by an authoritative type.
    std::vector<std::string> provenance;
    /// Worst case over call inputs; a single unproven input keeps the position
    /// short of `kProven` so callers can see the missing proof.
    PrototypeBindingState binding = PrototypeBindingState::kNoBinding;
    bool floating = false; ///< The position is a floating-point register.
    bool stack = false;    ///< The position is a stack slot.
};
struct FunctionPrototypeEvidence {
    Address entry = 0;
    Arch architecture = Arch::kUnknown;
    bool authoritative = false;
    bool parameterCountKnown = false;
    bool returnsVoid = false; ///< Only an authoritative declaration can assert void.
    UserPrototype declaration; ///< Never synthesized from uncertain evidence.
    /// Default integer result register. `binding` is kProven once an analyzed caller
    /// reads it; a definition that merely reaches the return may be scratch data.
    PrototypeScalarEvidence result;
    /// Filled only from callers that read the register after the call.
    PrototypeScalarEvidence secondResult, floatingResult;
    bool indirectResult = false; ///< AArch64: the entry `x8` is used as an address.
    /// The body saves its unnamed argument registers. Only named positions with a use
    /// of their own are reported then, and no stack position is.
    bool variadic = false;
    /// ABI position, including unknown holes: integer registers, stack slots, then
    /// floating-point registers. x86-32's stack arguments keep
    /// their position in the stack instead of being misread as SysV64 registers.
    std::vector<PrototypeScalarEvidence> parameters;
};
/// One audited call input. `storage` is the register byte offset or the caller
/// SP offset the convention assigns to `slot`; `reason` is stable text.
struct PrototypeArgumentBinding {
    u32 slot = 0;
    u64 storage = 0;
    bool stack = false;
    bool floating = false;
    SsaId value = kNoValue;
    std::vector<SsaId> joined; ///< The values of different paths when no single one reaches.
    u8 width = 0; ///< Value width in bytes, zero when the value has no proven width.
    PrototypeBindingState state = PrototypeBindingState::kUnproven;
    std::string reason;
};
struct PrototypeCallEvidence {
    Address caller = 0, site = 0;
    std::vector<Address> targets;
    bool complete = false;
    std::vector<PrototypeArgumentBinding> arguments;
};
struct InterproceduralPrototypeReport {
    std::vector<FunctionPrototypeEvidence> functions;
    std::vector<PrototypeCallEvidence> calls;
    size_t iterations = 0;
    bool converged = false;
};
struct InterproceduralPrototypeOptions {
    /// Convention the container declares; empty selects the default of each architecture.
    std::string convention;
    size_t maxFunctions = 20000;
    size_t maxValues = 1000000;
    size_t maxInstructions = 1000000;
    size_t maxCalls = 100000;
    size_t maxIterations = 64;
    size_t maxWork = 4000000;
};
/// Deterministic monotone call-graph fixedpoint over observed register SSA.
/// Authoritative imported/user declarations win. A missing result, unknown
/// argument count, partial indirect call or live runtime target stays unknown.
/// A callee parameter is only widened by a call input whose value, width and
/// storage location are all proven against the convention's slot table; a
/// stack slot is proven by stores into it on every path since the last call. Borrowed functions need not be sorted; duplicates and malformed SSA
/// fail transactionally. The pass does not modify SSA or user declarations.
Status inferInterproceduralPrototypes(
    const std::vector<const SsaFunction*>& functions,
    const std::map<Address, UserPrototype>& authoritative,
    const std::vector<IndirectFlowReport>& indirectFlow,
    InterproceduralPrototypeReport* output,
    const InterproceduralPrototypeOptions& options = {});
}
