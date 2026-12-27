#pragma once
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>
#include "mint/analysis/abi_model.h"
#include "mint/analysis/function_result.h"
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
    bool vector = false;   ///< More of that register is used than a scalar fills.
    bool stack = false;    ///< The position is a stack slot.
    bool kept = false;     ///< The body puts the register into its frame, as unoptimized code does with every parameter.
};
/// AAPCS32 passes up to sixteen arguments in q0 to q3. Bit n stands for the four bytes of them that are called s<n>.
struct VfpParts {
    u16 read = 0;   ///< Used.
    u16 wide = 0;   ///< Used as a half of eight bytes.
    u16 whole = 0;  ///< Used as a quarter of a whole register.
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
    ResultKind returned = ResultKind::kUnknown; ///< What `InterproceduralPrototypeOptions::returned` said.
    bool indirectResult = false; ///< AArch64: the entry `x8` is used as an address.
    /// The body saves its unnamed argument registers. Only named positions with a use
    /// of their own are reported then, and no stack position is.
    bool variadic = false;
    /// A register position the body pushes for a call. It is a parameter only if that callee
    /// reads the stack argument: a push makes room for something else as often.
    struct Pushed { u32 position = 0; Address target = 0; u32 word = 0; };
    std::vector<Pushed> pushed;   ///< The target of an indirect call is kNoAddress.
    /// A call gets the value that the floating-point register `from` holds at entry, in the register `to`.
    /// Something else is in its first `over` bytes, and only the first `most` bytes get there. `whole`: it waited in the
    /// frame as sixteen bytes, where a compiler for AArch64 saves only as many as the value has.
    struct Handed { u64 from = 0; Address target = 0; u64 to = 0; u8 over = 0; bool whole = false; u8 most = 16; };
    std::vector<Handed> handed;   ///< Only with InterproceduralPrototypeOptions::handed.
    /// A jump to another function leaves it the stack arguments of this one. The word `word` of them is the first one there.
    struct HandedStack { Address target = 0; u32 word = 0; };
    std::vector<HandedStack> handedStack;  ///< Sorted. The target of a computed jump is kNoAddress.
    std::vector<Address> formatted;  ///< The calls whose unnamed arguments a format names, sorted. They count as uses.
    bool stackKept = false;       ///< It keeps the address of a stack argument, so there can be more of them.
    bool stackList = false;       ///< That is the word right behind those it loads, as `va_start` gives it.
    u32 stackWords = 0;           ///< Words up to the last stack argument it loads, listed below or not.
    VfpParts parts;               ///< `aapcs32-vfp`: what it uses of the things the caller left in q0 to q3.
    bool partsKept = false;       ///< And puts all of that into its frame, like PrototypeScalarEvidence::kept.
    /// A call gets the entry value of part `from` in part `to`, in a register that the body names.
    struct HandedPart { Address target = 0; u8 from = 0, to = 0; };
    std::vector<HandedPart> handedParts;  ///< Only with InterproceduralPrototypeOptions::handed.
    u32 passedBack = 0;           ///< Bit per position: its register can hold the entry value and a result at a return.
                                  ///< q0 to q3 of `aapcs32-vfp` follow behind the last position.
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
/// How to find out what the calls of functions with a format take.
struct FormatCalls {
    /// The arguments of a call of `target` whose last named argument is the address `format`. Without an address: only
    /// the named arguments. No value: this is no function with a format, or nobody knows what this one asks for.
    std::function<std::optional<AbiModel>(Address target, const Address* format)> arguments;
    /// A word of the image that nothing changes, such as a constant next to the code.
    std::function<bool(Address address, u8 bytes, u64* value)> fixedWord;
    bool unnamedOnStack = false;  ///< See UserPrototype.
};
/// A value that is written into a register for calls only. Several can get it, and at least one of them reads it.
struct SharedInput {
    Address write = 0;  ///< The instruction that puts it there.
    Address call = 0;
    u64 storage = 0;    ///< Offset of the register.
};
struct InterproceduralPrototypeOptions {
    /// Convention the container declares; empty selects the default of each architecture.
    std::string convention;
    /// What a function without a declaration leaves for its caller. Empty, and for an unknown
    /// result, every value that reaches the return is reported.
    std::function<ResultKind(Address)> returned;
    /// A call says nothing about the width of a floating-point value it gets. Without this it counts as a `double`.
    bool handed = false;
    std::vector<SharedInput> shared;
    FormatCalls formats;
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
