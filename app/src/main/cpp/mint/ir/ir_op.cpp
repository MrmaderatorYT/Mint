#include "mint/ir/ir_op.h"

namespace mint {
namespace {

// ---------------------------------------------------------------------------
// Effect rows.
//
// Every opcode carries one. The rule for filling them in: kNone is a proof, so
// anything that can happen on real hardware says so, and anything the IR does
// not model at all (FP status flags, the x86 #DE on a zero divisor, callee
// effects) is named rather than left silently empty. The row for kIntrinsic and
// for kInvalid is all-unknown, which is what makes the fail-closed rule in
// hasSideEffect() work: an opcode nobody described cannot be optimised away.
// ---------------------------------------------------------------------------

constexpr Effect kNone = Effect::kNone;
constexpr Effect kMay = Effect::kMay;
constexpr Effect kUnknown = Effect::kUnknown;
constexpr ControlFlow kFalls = ControlFlow::kFallsThrough;
constexpr ControlFlow kEnds = ControlFlow::kTerminates;

/// No effect at all; control continues at the next instruction.
constexpr OpEffects pureEffects() {
    OpEffects effects;
    effects.control = kFalls;
    effects.memoryRead = kNone;
    effects.memoryWrite = kNone;
    effects.memoryEscape = kNone;
    effects.registerRead = kNone;
    effects.registerWrite = kNone;
    effects.flagsRead = kNone;
    effects.flagsWrite = kNone;
    effects.mayTrap = kNone;
    effects.ordering = kNone;
    return effects;
}

/// Falls through, and the fault is possible but not modelled as one.
constexpr OpEffects pureMayTrap() {
    OpEffects effects = pureEffects();
    effects.mayTrap = kMay;
    return effects;
}

/// Reads memory at an address the analysis may not be able to root.
constexpr OpEffects loadEffects() {
    OpEffects effects = pureEffects();
    effects.memoryRead = kMay;
    effects.memoryEscape = kMay;
    effects.mayTrap = kMay;
    return effects;
}

/// Writes memory at an address the analysis may not be able to root.
constexpr OpEffects storeEffects() {
    OpEffects effects = pureEffects();
    effects.memoryWrite = kMay;
    effects.memoryEscape = kMay;
    effects.mayTrap = kMay;
    return effects;
}

/// One indivisible access that is both a read and a write, and ordered.
constexpr OpEffects atomicRmwEffects() {
    OpEffects effects = pureEffects();
    effects.memoryRead = kMay;
    effects.memoryWrite = kMay;
    effects.memoryEscape = kMay;
    effects.mayTrap = kMay;
    effects.ordering = kMay;
    return effects;
}

/// An atomic read: nothing is written back, but it still orders.
constexpr OpEffects atomicLoadEffects() {
    OpEffects effects = pureEffects();
    effects.memoryRead = kMay;
    effects.memoryEscape = kMay;
    effects.mayTrap = kMay;
    effects.ordering = kMay;
    return effects;
}

/// A control transfer this IR does model the reachability of.
constexpr OpEffects terminatorEffects() {
    OpEffects effects = pureEffects();
    effects.control = kEnds;
    return effects;
}

/// Nothing known about any dimension.
constexpr OpEffects undescribedEffects() { return OpEffects{}; }

/// A control transfer this IR does model the reachability of, that can still fault.
constexpr OpEffects trapEffects() {
    OpEffects effects = terminatorEffects();
    effects.mayTrap = kMay;
    return effects;
}

/// A terminal transfer into another body, which may read anything it likes there.
constexpr OpEffects tailCallEffects() {
    OpEffects effects = terminatorEffects();
    effects.registerRead = kMay;
    effects.mayTrap = kMay;
    effects.ordering = kMay;
    return effects;
}

/// An ordering barrier with no value of its own.
constexpr OpEffects fenceEffects() {
    OpEffects effects = pureEffects();
    effects.ordering = kMay;
    return effects;
}

constexpr OpEffects breakpointEffects() {
    OpEffects effects = fenceEffects();
    effects.mayTrap = kMay;
    return effects;
}

/// A store that also orders.
constexpr OpEffects orderedStoreEffects() {
    OpEffects effects = storeEffects();
    effects.ordering = kMay;
    return effects;
}

// name, sources, hasDest, terminator, effects
constexpr OpInfo kTable[] = {
    {"invalid", 0, false, false, undescribedEffects()},

    {"copy", 1, true, false, pureEffects()},
    {"load", 1, true, false, loadEffects()},
    {"store", 2, false, false, storeEffects()},

    {"add", 2, true, false, pureEffects()},
    {"sub", 2, true, false, pureEffects()},
    {"mul", 2, true, false, pureEffects()},
    {"mulhiu", 2, true, false, pureEffects()},
    {"mulhis", 2, true, false, pureEffects()},
    // Divide by zero faults on x86 and traps on every other modelled ISA; the
    // IR keeps the quotient wrapping rather than modelling the fault, so the
    // possibility is named here and not relied on by any pass yet.
    {"divu", 2, true, false, pureMayTrap()},
    {"divs", 2, true, false, pureMayTrap()},
    {"remu", 2, true, false, pureMayTrap()},
    {"rems", 2, true, false, pureMayTrap()},
    {"divwideu", 3, true, false, pureMayTrap()},
    {"divwides", 3, true, false, pureMayTrap()},
    {"remwideu", 3, true, false, pureMayTrap()},
    {"remwides", 3, true, false, pureMayTrap()},
    {"neg", 1, true, false, pureEffects()},

    {"and", 2, true, false, pureEffects()},
    {"or", 2, true, false, pureEffects()},
    {"xor", 2, true, false, pureEffects()},
    {"not", 1, true, false, pureEffects()},
    {"shl", 2, true, false, pureEffects()},
    {"shru", 2, true, false, pureEffects()},
    {"shrs", 2, true, false, pureEffects()},
    {"rotl", 2, true, false, pureEffects()},
    {"rotr", 2, true, false, pureEffects()},

    {"eq", 2, true, false, pureEffects()},
    {"ne", 2, true, false, pureEffects()},
    {"ltu", 2, true, false, pureEffects()},
    {"lts", 2, true, false, pureEffects()},
    {"leu", 2, true, false, pureEffects()},
    {"les", 2, true, false, pureEffects()},

    {"zext", 1, true, false, pureEffects()},
    {"sext", 1, true, false, pureEffects()},
    {"trunc", 1, true, false, pureEffects()},

    {"carry", 2, true, false, pureEffects()},
    {"borrow", 2, true, false, pureEffects()},
    {"ovfadd", 2, true, false, pureEffects()},
    {"ovfsub", 2, true, false, pureEffects()},

    {"popcount", 1, true, false, pureEffects()},
    {"clz", 1, true, false, pureEffects()},
    {"ctz", 1, true, false, pureEffects()},

    {"fadd", 2, true, false, pureEffects()},
    {"fsub", 2, true, false, pureEffects()},
    {"fmul", 2, true, false, pureEffects()},
    {"fdiv", 2, true, false, pureEffects()},
    {"fsqrt", 1, true, false, pureEffects()},
    {"fabs", 1, true, false, pureEffects()},
    {"fneg", 1, true, false, pureEffects()},
    {"fcmp", 2, true, false, pureEffects()},
    {"inttof", 1, true, false, pureEffects()},
    {"ftoint", 1, true, false, pureEffects()},
    {"vadd", 2, true, false, pureEffects()},
    {"vsub", 2, true, false, pureEffects()},
    {"vmul", 2, true, false, pureEffects()},
    {"vmulwideu", 2, true, false, pureEffects()},
    {"vmulwides", 2, true, false, pureEffects()},
    {"vcmpeq", 2, true, false, pureEffects()},
    {"vcmpgts", 2, true, false, pureEffects()},
    {"vminu", 2, true, false, pureEffects()},
    {"vmins", 2, true, false, pureEffects()},
    {"vmaxu", 2, true, false, pureEffects()},
    {"vmaxs", 2, true, false, pureEffects()},
    {"vshl", 2, true, false, pureEffects()},
    {"vshru", 2, true, false, pureEffects()},
    {"vshrs", 2, true, false, pureEffects()},
    {"vpacks", 2, true, false, pureEffects()},
    {"vpacku", 2, true, false, pureEffects()},
    {"vextends", 1, true, false, pureEffects()},
    {"vextendu", 1, true, false, pureEffects()},
    {"vinsert", 3, true, false, pureEffects()},
    {"vextract", 2, true, false, pureEffects()},
    {"vselect", 3, true, false, pureEffects()},
    {"vshuffle", 3, true, false, pureEffects()},
    {"vpermute", 2, true, false, pureEffects()},
    {"vsplat", 1, true, false, pureEffects()},
    {"vload", 1, true, false, loadEffects()},
    {"vstore", 2, false, false, storeEffects()},
    {"vbit", 3, true, false, pureEffects()},
    {"vbif", 3, true, false, pureEffects()},

    {"select", 3, true, false, pureEffects()},

    {"branch", 1, false, true, terminatorEffects()},
    {"cbranch", 2, false, true, terminatorEffects()},
    {"branchind", 1, false, true, terminatorEffects()},
    // A call is not a terminator: flow returns and continues at the next
    // instruction, so a block does not end here. This matches the machine-level
    // FlowKind, and the two must agree or IR blocks would stop mirroring machine
    // blocks — which every pass above assumes.
    //
    // Control is nevertheless unknown rather than kFallsThrough: a callee may not
    // return, and nothing here can prove that it does. Every other dimension is a
    // known may — the ABI may write caller-saved units, read argument units, and
    // touch any memory — though which ones is unattributable without a body.
    {"call", 1, false, false, OpEffects{ControlFlow::kUnknown, kMay, kMay, kMay,
                                        kMay, kMay, kMay, kMay, kMay, kMay}},
    {"callind", 1, false, false, OpEffects{ControlFlow::kUnknown, kMay, kMay, kMay,
                                           kMay, kMay, kMay, kMay, kMay, kMay}},
    {"return", 1, false, true, terminatorEffects()},

    {"intrinsic", 0, false, false, undescribedEffects()},
    {"undefined", 0, true, false, pureEffects()},
    {"trap", 0, false, true, trapEffects()},

    {"feq", 2, true, false, pureEffects()},
    {"flt", 2, true, false, pureEffects()},
    {"funord", 2, true, false, pureEffects()},
    {"uinttof", 1, true, false, pureEffects()},
    {"ftouint", 1, true, false, pureEffects()},
    {"fconvert", 1, true, false, pureEffects()},
    // A fence carries no value, so nothing is written; what it orders is every
    // surrounding access, and getting that wrong is a real miscompile.
    {"memory_fence", 0, false, false, fenceEffects()},
    {"atomic_load", 1, true, false, atomicLoadEffects()},
    {"atomic_store", 2, false, false, orderedStoreEffects()},
    {"atomic_exchange", 2, true, false, atomicRmwEffects()},
    {"atomic_add", 2, true, false, atomicRmwEffects()},
    {"atomic_compare_exchange", 3, true, false, atomicRmwEffects()},
    {"atomic_and", 2, true, false, atomicRmwEffects()},
    {"atomic_or", 2, true, false, atomicRmwEffects()},
    {"atomic_xor", 2, true, false, atomicRmwEffects()},
    {"atomic_mins", 2, true, false, atomicRmwEffects()},
    {"atomic_maxs", 2, true, false, atomicRmwEffects()},
    {"atomic_minu", 2, true, false, atomicRmwEffects()},
    {"atomic_maxu", 2, true, false, atomicRmwEffects()},
    {"ffma", 3, true, false, pureEffects()},
    {"tailcall", 1, false, true, tailCallEffects()},
    {"bswap", 1, true, false, pureEffects()},
    {"bitrev", 1, true, false, pureEffects()},
    {"fround", 2, true, false, pureEffects()},
    {"breakpoint", 0, false, false, breakpointEffects()},
};

static_assert(sizeof(kTable) / sizeof(kTable[0]) ==
                  static_cast<size_t>(MintOp::kBreakpoint) + 1,
              "the opcode table must have exactly one entry per MintOp");

}  // namespace

unsigned opCount() {
    return static_cast<unsigned>(sizeof(kTable) / sizeof(kTable[0]));
}

const OpInfo& opInfo(MintOp op) {
    const auto index = static_cast<size_t>(op);
    if (index >= sizeof(kTable) / sizeof(kTable[0])) return kTable[0];
    return kTable[index];
}

const OpEffects& opEffects(MintOp op) { return opInfo(op).effects; }

std::string undescribedEffects(MintOp op) {
    const OpEffects& effects = opEffects(op);
    std::string missing;
    auto note = [&](const char* name) {
        if (!missing.empty()) missing += ", ";
        missing += name;
    };
    if (effects.memoryRead == Effect::kUnknown) note("memory read");
    if (effects.memoryWrite == Effect::kUnknown) note("memory write");
    if (effects.memoryEscape == Effect::kUnknown) note("memory escape");
    if (effects.registerRead == Effect::kUnknown) note("register read");
    if (effects.registerWrite == Effect::kUnknown) note("register write");
    if (effects.flagsRead == Effect::kUnknown) note("flags read");
    if (effects.flagsWrite == Effect::kUnknown) note("flags write");
    if (effects.mayTrap == Effect::kUnknown) note("exception");
    if (effects.ordering == Effect::kUnknown) note("ordering");
    return missing;
}

bool producesBoolean(MintOp op) {
    switch (op) {
        case MintOp::kEqual:
        case MintOp::kNotEqual:
        case MintOp::kLessU:
        case MintOp::kLessS:
        case MintOp::kLessEqU:
        case MintOp::kLessEqS:
        case MintOp::kCarryAdd:
        case MintOp::kBorrowSub:
        case MintOp::kOverflowAdd:
        case MintOp::kOverflowSub:
        case MintOp::kFloatEqual:
        case MintOp::kFloatLess:
        case MintOp::kFloatUnordered:
            return true;
        default:
            return false;
    }
}

}  // namespace mint
