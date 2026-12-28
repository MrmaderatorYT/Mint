#pragma once

#include <string>

#include "mint/base/types.h"

namespace mint {

/// The MintIR opcode set.
///
/// Kept small on purpose. Every op added here is an op that the SSA pass, the
/// dataflow pass, the emulator, the deobfuscator and the C emitter each have to
/// handle, so the cost of a new opcode is five implementations, not one. The rule
/// used throughout: if a machine instruction can be expressed as a short sequence
/// of existing ops, it is lifted into that sequence rather than given its own
/// opcode.
///
/// Two properties the whole pipeline relies on:
///
/// - **No implicit side effects.** A machine instruction that sets flags lifts to
///   explicit writes of the individual flag varnodes. Nothing downstream has to
///   know that `subs` touches NZCV, which is exactly what makes flag-based
///   condition recovery a plain dataflow query later.
/// - **Unmodelled is explicit.** An instruction the lifter does not understand
///   becomes kIntrinsic, never nothing. Silently dropping an instruction would
///   make the emulator and the decompiler confidently wrong, which is far worse
///   than a listing that admits a gap.
///
/// Both properties are stated per opcode by its OpEffects row. An opcode with a
/// missing effect row is not "harmless" by default: see opEffects().
enum class MintOp : u8 {
    /// Placeholder; never emitted.
    kInvalid = 0,

    // -- movement ----------------------------------------------------------
    kCopy,   ///< dest = a
    kLoad,   ///< dest = *(a), reading dest.size bytes
    kStore,  ///< *(a) = b, writing b.size bytes. No dest.

    // -- integer arithmetic, wrapping at the operand width ------------------
    kAdd,
    kSub,
    kMul,
    /// The upper half of a full-width multiply. Present as its own opcode because
    /// it cannot be expressed at all in terms of the others — a 64x64 multiply's
    /// high word needs 128-bit intermediates — and because compilers emit it
    /// constantly for division by a constant, so leaving it out would put an
    /// intrinsic in the middle of every such division.
    kMulHiU,
    kMulHiS,
    kDivU,
    kDivS,
    kRemU,
    kRemS,
    /// Division of a double-width dividend: `dest = (b:a) / c`, with `a` the low
    /// half and `b` the high half. The remainder form is `dest = (b:a) % c`.
    ///
    /// These exist because x86's one-operand DIV and IDIV divide RDX:RAX — 128 bits
    /// over 64 — and no combination of the fixed-width opcodes says that. The
    /// alternative was a 128-bit Varnode, which would have reached into register
    /// windows, SSA, the interpreter's value type and the emitter to express
    /// something only this one instruction family needs. Passing the halves as two
    /// sources keeps every width in the IR a real machine width.
    ///
    /// The quotient can overflow `dest` — that is the #DE fault on real hardware —
    /// and is left wrapping here rather than modelled as a trap.
    kDivWideU,
    kDivWideS,
    kRemWideU,
    kRemWideS,
    kNeg,  ///< dest = -a

    // -- bitwise -----------------------------------------------------------
    kAnd,
    kOr,
    kXor,
    kNot,   ///< dest = ~a
    kShl,
    kShrU,  ///< logical right shift
    kShrS,  ///< arithmetic right shift
    kRotL,
    kRotR,

    // -- comparison. dest is always 1 byte holding 0 or 1 ------------------
    //
    // Only the less-than forms exist: `a > b` is `b < a`, and having one spelling
    // per relation means the simplifier and the C emitter each handle half as
    // many cases.
    kEqual,
    kNotEqual,
    kLessU,
    kLessS,
    kLessEqU,
    kLessEqS,

    // -- width changes -----------------------------------------------------
    kZeroExt,  ///< dest.size > a.size
    kSignExt,  ///< dest.size > a.size
    kTrunc,    ///< dest.size < a.size

    // -- flag computation. dest is 1 byte ----------------------------------
    //
    // These exist as opcodes rather than as lifted sequences because carry and
    // overflow are genuinely awkward to express in terms of the other ops, and
    // because recognising them by name is how the decompiler later turns a
    // flag comparison back into a signed or unsigned relational operator.
    kCarryAdd,     ///< unsigned carry out of a + b
    kBorrowSub,    ///< unsigned borrow out of a - b
    kOverflowAdd,  ///< signed overflow of a + b
    kOverflowSub,  ///< signed overflow of a - b

    // -- bit counting ------------------------------------------------------
    kPopCount,
    kClz,  ///< count leading zeros
    kCtz,  ///< count trailing zeros

    // -- floating point and SIMD ------------------------------------------
    // Scalar FP values use 4- or 8-byte varnodes, and 10-byte ones for the registers
    // of the x87. Vectors use a 16-byte varnode, with arrangement/lane information
    // retained by the producer.
    kFloatAdd,
    kFloatSub,
    kFloatMul,
    kFloatDiv,
    kFloatSqrt,
    kFloatAbs,
    kFloatNeg,
    /// Produces packed NZCV bits in a 4-byte value; the AArch64 lifter expands
    /// those bits to the ordinary flag varnodes used by integer branches.
    kFloatCmp,
    kIntToFloat,
    kFloatToInt,
    kVectorAdd,
    kVectorSub,
    kVectorMul,
    /// Widening multiply of alternating lanes: x86's PMULUDQ takes the even 32-bit
    /// lanes and produces 64-bit products. Distinct from kVectorMul because the
    /// result lanes are not the operand lanes.
    kVectorMulWideU,
    kVectorMulWideS,
    /// Lane-wise compare producing an all-ones or all-zeros mask per lane, which is
    /// how every SIMD compare reports and what the following blend consumes.
    kVectorCmpEq,
    kVectorCmpGtS,
    kVectorMinU,
    kVectorMinS,
    kVectorMaxU,
    kVectorMaxS,
    /// Lane-wise shifts by a scalar count in `b`.
    kVectorShl,
    kVectorShrU,
    kVectorShrS,
    /// Narrow two vectors into one of half-width lanes, clamping rather than
    /// truncating. Saturation is the whole point of the instruction, so it cannot
    /// be modelled as a truncating narrow.
    kVectorPackS,
    kVectorPackU,
    /// Widen the low half of `a` into lanes twice as wide. laneWidth is the source lane.
    kVectorExtendS,
    kVectorExtendU,
    /// `dest = a` with lane `c` replaced by scalar `b`.
    kVectorInsert,
    /// `dest` = lane `b` of `a`, as a scalar.
    kVectorExtract,
    /// Per-lane select: `dest[i] = mask[i] ? b[i] : a[i]`, mask in `c`.
    kVectorSelect,
    /// Byte n of dest is byte c[n] of the pair b:a, with a holding bytes 0 to 15, and
    /// zero for an index of 32 or more. Every fixed permutation lifts to this.
    kVectorShuffle,
    /// Lane permutation by an immediate control word, as x86's PSHUFD does. Kept
    /// apart from kVectorShuffle because it takes two sources rather than three,
    /// and the verifier holds every opcode to a fixed arity.
    kVectorPermute,
    kVectorSplat,
    kVectorLoad,
    kVectorStore,
    kVectorBit,
    kVectorBif,

    /// dest = a ? b : c — `a` is the 1-byte condition, `b` the value when it
    /// holds, `c` the value when it does not.
    ///
    /// The IR has no branching inside a single machine instruction, so predicated
    /// instructions — `csel`, `cmov`, `cset` — lift to this. That restriction is
    /// what keeps an IR basic block exactly a machine basic block, which in turn
    /// keeps every later CFG pass simple.
    kSelect,

    // -- control flow ------------------------------------------------------
    //
    // Each of these ends a block. `a` carries the destination: a constant for
    // direct forms, any varnode for indirect ones.
    kBranch,
    kCondBranch,  ///< if (a) goto b, with b constant
    kBranchInd,
    kCall,
    kCallInd,
    kReturn,  ///< a is the return address when known, otherwise invalid; for Dalvik it is the result

    /// A machine instruction with no MintIR modelling yet.
    ///
    /// `intrinsicId` names the machine instruction. An intrinsic must be treated
    /// as "may read and write anything", which costs precision but never
    /// correctness. Counting these is how we measure how complete the lifter
    /// actually is, rather than guessing.
    ///
    /// Its OpEffects row is the only one that is entirely `kUnknown`: every other
    /// opcode says which dimensions it touches, and the intrinsic says that nobody
    /// knows, so any pass that folds or deletes one is guessing.
    kIntrinsic,

    /// The named output is architecturally undefined or has no modeled value.
    ///
    /// Real instruction sets leave flags undefined after some operations, and
    /// saying so lets the decompiler drop a comparison it would otherwise have to
    /// treat as meaningful.
    kUndefined,

    /// Control does not continue past this instruction: a debugger trap, an
    /// undefined-instruction fault, a halt.
    ///
    /// Separate from kIntrinsic on purpose. An intrinsic means "the lifter does not
    /// know what this does", which is a gap in coverage; a trap is fully understood
    /// — it raises a signal and never returns — it simply has no effect expressible
    /// as values. Filing traps under intrinsic conflated the two, and on a real
    /// x86 library that single instruction accounted for 43% of the reported gap,
    /// which made coverage look far worse than it was. Being a terminator also
    /// stops later passes believing execution falls through into whatever padding
    /// follows.
    kTrap,

    // -- floating-point predicates -----------------------------------------
    //
    // Three separate ops rather than one compare returning a code, because IEEE
    // comparison is not a total order: two values can be neither equal, nor less,
    // nor greater, when either is a NaN. x86's `ucomis*` reports exactly that
    // distinction across three flags, and folding it into a single result would
    // lose the one case — unordered — that the flags exist to signal.
    /// dest = 1 when a and b are ordered and equal.
    kFloatEqual,
    /// dest = 1 when a and b are ordered and a < b.
    kFloatLess,
    /// dest = 1 when either operand is a NaN, so no ordering holds.
    kFloatUnordered,
    kIntToFloatU, ///< Unsigned integer -> IEEE scalar; distinct from signed.
    kFloatToIntU, ///< IEEE scalar -> unsigned integer, truncate toward zero.
    kFloatConvert, ///< The same number in another floating-point width, not a copy.
    kMemoryFence, ///< Ordering barrier; no single-thread value effect.
    // Atomic memory: one indivisible access, never a load/store pair.
    //
    // These carry the access, not a memory model. Ordering strength is not a
    // field, so emission is one of `__ATOMIC_ACQUIRE`/`RELEASE`/`SEQ_CST`, which
    // is never weaker than the lifted instruction but can be stronger (a relaxed
    // A64 LDXR prints as an acquire load). Exclusive reservation state — the
    // A64 monitor, x86's bus lock against competitors, RISC-V LR/SC pairs — is
    // not modelled: the reservation itself stays a barrier, and a program is
    // only proven sequentially. A thread-interleaving claim needs more than a
    // single-threaded interpreter run; see docs/production/known-issues.md.
    kAtomicLoad,
    kAtomicStore,
    kAtomicExchange,
    kAtomicAdd,
    /// Returns original memory; write c iff original memory equals b.
    kAtomicCompareExchange,
    // Append-only: native extension opcode numbers remain stable.
    kAtomicAnd,
    kAtomicOr,
    kAtomicXor,
    kAtomicMinS,
    kAtomicMaxS,
    kAtomicMinU,
    kAtomicMaxU,
    kFloatFma, ///< IEEE fused a*b+c, one rounding at the declared precision.
    kTailCall, ///< Direct terminal transfer; no CALL push, RET pop or result def.
    kByteSwap,   ///< dest = a with its bytes in the opposite order, 2, 4 or 8 bytes
    kBitReverse, ///< dest = a with its bits in the opposite order
    /// IEEE value rounded to an integral IEEE value of the same width. b is the mode:
    /// 0 nearest with ties to even, 1 down, 2 up, 3 toward zero, 4 nearest with ties away.
    /// Only the x87 takes it from a register, and then it is one of the first four.
    kFloatRound,
    kBreakpoint, ///< Execution may continue if the debugger resumes without edits.
};

inline bool isOrderingFence(MintOp op) {
    return op == MintOp::kMemoryFence || op == MintOp::kBreakpoint;
}

/// How much is known about one dimension of an opcode's effect.
///
/// The distinction between `kMay` and `kUnknown` is the whole point of this enum.
/// `kNone` is a *proof* that the effect does not happen, so a pass may rely on it.
/// `kMay` is a known possibility, so a pass must stay conservative. `kUnknown`
/// means nobody wrote the effect down: the description is missing, not the
/// effect, and a pass that treats it like `kNone` is claiming knowledge it does
/// not have. Every consumer is expected to give `kUnknown` the same conservative
/// answer as `kMay` *and* to keep the gap visible.
enum class Effect : u8 {
    kNone,     ///< proved to happen never
    kMay,      ///< known to be possible
    kUnknown,  ///< no description; consumers must assume it may happen
};

/// Where control reaches after the instruction.
///
/// Derived from the same three-valued rule: `kFallsThrough` is a proof, and an
/// op whose control is `kUnknown` may or may not have a successor.
enum class ControlFlow : u8 {
    kFallsThrough,  ///< execution continues at the next instruction
    kTerminates,    ///< no machine successor (branch, return, trap)
    kUnknown,       ///< not described; assume it may not fall through
};

/// Everything an opcode may do to state other than writing its destination.
///
/// One field per dimension the roadmap names. `registerRead`/`registerWrite` are
/// the *implicit* accesses, i.e. those the operand list does not name: an
/// intrinsic reads registers the lifter could not attribute, a call writes
/// caller-saved units. `memoryEscape` says the accessed address is not a provable
/// root, so the fact computed from it cannot be relied on later.
struct OpEffects {
    ControlFlow control = ControlFlow::kUnknown;
    Effect memoryRead = Effect::kUnknown;
    Effect memoryWrite = Effect::kUnknown;
    Effect memoryEscape = Effect::kUnknown;
    Effect registerRead = Effect::kUnknown;
    Effect registerWrite = Effect::kUnknown;
    Effect flagsRead = Effect::kUnknown;
    Effect flagsWrite = Effect::kUnknown;
    /// May throw, fault or otherwise not return normally. Independent of
    /// `control`: an op can both fault and fall through.
    Effect mayTrap = Effect::kUnknown;
    /// Must not be reordered with the surrounding accesses.
    Effect ordering = Effect::kUnknown;

    /// True when every *effect dimension* has a description. Control is separate:
    /// a call legitimately answers `kUnknown` there — a callee may not return — so
    /// that is not a gap in the row. False here means a consumer would be guessing;
    /// `undescribedEffects` names the dimensions, for diagnostics and tests.
    bool described() const {
        return memoryRead != Effect::kUnknown &&
               memoryWrite != Effect::kUnknown && memoryEscape != Effect::kUnknown &&
               registerRead != Effect::kUnknown && registerWrite != Effect::kUnknown &&
               flagsRead != Effect::kUnknown && flagsWrite != Effect::kUnknown &&
               mayTrap != Effect::kUnknown && ordering != Effect::kUnknown;
    }

    /// Field-wise equality; the table is compared in tests and audits.
    bool operator==(const OpEffects& other) const {
        return control == other.control && memoryRead == other.memoryRead &&
               memoryWrite == other.memoryWrite && memoryEscape == other.memoryEscape &&
               registerRead == other.registerRead && registerWrite == other.registerWrite &&
               flagsRead == other.flagsRead && flagsWrite == other.flagsWrite &&
               mayTrap == other.mayTrap && ordering == other.ordering;
    }
};

const OpEffects& opEffects(MintOp op);

/// True for operations that may not be deleted and whose destination may not be
/// assumed to be their whole effect.
///
/// Fail-closed by construction: an opcode with an undescribed dimension, or one
/// that does not provably fall through, returns true. That is the rule the
/// intrinsic relies on — it has no description, so no pass may optimise on the
/// silence.
inline bool hasSideEffect(MintOp op) {
    const OpEffects& effects = opEffects(op);
    return !effects.described() || effects.control != ControlFlow::kFallsThrough ||
           effects.memoryWrite != Effect::kNone || effects.registerWrite != Effect::kNone ||
           effects.flagsWrite != Effect::kNone || effects.ordering != Effect::kNone;
}

/// True when the op reads storage its operands do not name (registers or flags),
/// so a definition of such storage is still observed after the op.
inline bool readsImplicitState(MintOp op) {
    const OpEffects& effects = opEffects(op);
    return effects.registerRead != Effect::kNone || effects.flagsRead != Effect::kNone;
}

/// One line per undescribed dimension, for diagnostics and test failure text.
/// Returns an empty string when the op is fully described.
std::string undescribedEffects(MintOp op);

/// Static facts about an opcode, for the printer, the verifier and the emulator.
struct OpInfo {
    const char* name;
    /// How many of the three source slots the op reads.
    u8 sources;
    bool hasDest;
    /// True when the op ends a basic block.
    bool terminator;
    /// What the op does beyond writing its destination. See OpEffects.
    OpEffects effects;
};

/// How many opcodes exist. Callers that enumerate them — a printer, a test that
/// declares a helper per opcode — need a bound that cannot go stale when an opcode
/// is appended, which naming the last one cannot give.
unsigned opCount();

const OpInfo& opInfo(MintOp op);

inline const char* opName(MintOp op) { return opInfo(op).name; }
inline bool isTerminator(MintOp op) { return opInfo(op).terminator; }

/// With the same register twice the result is all zeros or all ones, whatever was there. Compilers fill registers that way.
inline bool fillsRegister(MintOp op) { return op == MintOp::kXor || op == MintOp::kVectorCmpEq; }

/// True for ops whose dest is a 1-byte boolean, which is the set the condition
/// recovery pass looks for.
bool producesBoolean(MintOp op);

inline bool isAtomicRmw(MintOp op) {
    return op == MintOp::kAtomicExchange || op == MintOp::kAtomicAdd ||
           op == MintOp::kAtomicCompareExchange ||
           (op >= MintOp::kAtomicAnd && op <= MintOp::kAtomicMaxU);
}
inline bool isAtomicMemory(MintOp op) {
    return op == MintOp::kAtomicLoad || op == MintOp::kAtomicStore || isAtomicRmw(op);
}

}  // namespace mint
