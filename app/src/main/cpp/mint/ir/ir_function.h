#pragma once

#include <map>
#include <optional>
#include <string>
#include <vector>

#include "mint/analysis/cfg.h"
#include "mint/analysis/exception_metadata.h"
#include "mint/base/types.h"
#include "mint/ir/ir_op.h"
#include "mint/ir/varnode.h"

namespace mint {

struct IrSwitchCase { u64 value = 0; Address target = 0; };

/// One IR operation.
///
/// Three source slots because kSelect needs three and nothing needs four. Slots
/// past an op's arity are left invalid, except for the proven switch selector
/// in kBranchInd's second slot. The verifier checks that contract.
/// The most argument registers one transfer can name.
constexpr unsigned kMaxCallInputs = 32;
/// Whether `op` may carry this many explicit inputs.
inline bool validCallInputs(MintOp op, size_t count) {
    return count == 0 || (op == MintOp::kTailCall ? count <= 6 : (op == MintOp::kCall || op == MintOp::kCallInd) && count <= kMaxCallInputs);
}

/// Where the stack pointer is behind a call. Only on 32-bit x86 does the convention leave that open: there
/// a callee can take its arguments off the stack.
enum class StackBehindCall : u8 {
    kKnown,
    kAssumed,  ///< The number of bytes is an assumption. Nothing that is read from the stack depends on it.
    kOpen,     ///< It is an assumption, and something that is read behind the call depends on it.
};

struct IrInsn {
    MintOp op = MintOp::kInvalid;
    Varnode dest;
    Varnode a;
    Varnode b;
    Varnode c;
    /// The machine instruction this came from. Several IR ops share one address,
    /// which is what lets the UI show machine and IR views side by side and lets a
    /// breakpoint on an address mean something.
    Address address = 0;
    /// For kIntrinsic: the Capstone instruction id, so the listing can name what
    /// was not modelled instead of just admitting defeat.
    u16 intrinsicId = 0;

    /// Bytes per lane for the vector ops; 0 everywhere else.
    ///
    /// Without it a vector operation is only half-specified: `add v0.4s, ...` and
    /// `add v0.16b, ...` are different arithmetic — the second does not carry
    /// between bytes — and both used to lift to the same kVectorAdd. The IR could
    /// not say which, so neither could anything reading it.
    ///
    /// A field rather than an opcode per width, because the alternative is four
    /// opcodes for every vector operation and a table that has to grow in lockstep.
    u8 laneWidth = 0;

    // A proven table-index mapping for kBranchInd only. Operand a remains the
    // machine target; optional operand b snapshots the index before its register
    // is overwritten. Repeated targets retain distinct case values.
    std::vector<IrSwitchCase> switchCases{};
    // kBranchInd only: the block's successors are every target the branch can take.
    bool targetsProven = false;
    // kBranchInd with switchCases only: the index can have values without a case.
    bool openEnded = false;
    // Argument registers a declared callee reads (and the stack pointer when it reads
    // stack arguments). They are ordinary uses, so SSA merges them where paths join.
    // Empty alone never establishes a zero-argument source signature.
    std::vector<Varnode> callInputs{};
    // kCall only: registers the convention lets the callee destroy and its code leaves alone,
    // one bit for each register of abiCallerSavedRegisters(). See bindKeptRegisters().
    u64 kept = 0;
    // kCall only: the callee just comes back or ends the program, as a stack check does.
    bool checks = false;
    // kCall and kCallInd only. See addCalleeCleanup().
    StackBehindCall stackBehind = StackBehindCall::kKnown;

    const Varnode& source(unsigned index) const {
        if(index>=3)return callInputs.at(index-3);
        switch (index) {
            case 0: return a;
            case 1: return b;
            default: return c;
        }
    }
};

/// A straight-line run of IR ops, mirroring one machine basic block.
///
/// A machine block is one IR block unless it holds a predicated ARM instruction that
/// may not run speculatively: a memory access, a call or an exit. Each of those adds
/// a block for its body and one for what follows. Other predication becomes kSelect.
/// A call that can unwind into this function also ends its block.
struct IrBlock {
    u32 id = 0;
    Address start = 0;
    Address end = 0;  ///< exclusive
    /// Half-open range into IrFunction::insns.
    u32 firstInsn = 0;
    u32 insnCount = 0;
    std::vector<u32> successors;
    std::vector<u32> predecessors;
    /// Exception edges from validated LSDA call sites, kept apart from
    /// `successors` so structuring and phi placement keep their static meaning.
    std::vector<ExceptionCfgEdge> exceptionSuccessors;
};

/// Which operations a function is lifted to. kRelease09 repeats those of Mint 0.9 for common
/// code: a name saved by 0.9 refers to its variable by the number it had in that form. The
/// form serves to find such variables again and is never shown.
enum class LiftForm : u8 { kCurrent, kRelease09 };

/// The lifted form of one function.
///
/// **Lifting is per function and on demand, never program-wide.** A large
/// obfuscated library holds a few hundred thousand machine instructions; at the
/// four-to-six IR ops each that real code averages, lifting everything at once
/// would cost tens of megabytes of a phone's heap for data that is only needed for
/// the function currently being decompiled. So this is the unit of work, and
/// whoever holds these is expected to bound how many it keeps.
struct IrFunction {
    LiftForm form = LiftForm::kCurrent;
    Address entry = 0;
    std::string name;
    Arch arch = Arch::kUnknown;
    ByteOrder byteOrder = ByteOrder::kLittle; // Data accesses; instruction decoding is separate.
    bool windowsAbi = false; // Windows x64 registers for undeclared calls.
    /// Registers of the result. A function can pass on the result of its last call without an
    /// instruction that names them. Set by bindCallInputs() from the declaration, and by
    /// expectResult() for a function without one.
    std::vector<Varnode> declaredResult;
    /// What held the machine target of a computed call or jump now bound to a
    /// constant or to the Windows x64 Control Flow Guard callback in RAX, by site.
    /// `slot` is set when that constant is the slot of an import. See bindImports() and bindJumps().
    struct ComputedTarget { Varnode value; bool slot = false; };
    std::map<Address, ComputedTarget> computedTargets;

    std::vector<IrInsn> insns;
    std::vector<IrBlock> blocks;

    /// How many temporaries the lifter allocated. An emulator or SSA pass needs
    /// this to size its temporary storage.
    u32 tempCount = 0;

    /// Machine instructions that had to be lifted as kIntrinsic. Kept as a count
    /// rather than inferred, because "how much of this function do we actually
    /// understand" is the first thing to check when a decompilation looks wrong.
    u32 intrinsicCount = 0;
    /// Mnemonics for unmodeled opcodes, captured while the decoder is open.
    std::map<u16, std::string> intrinsicNames;
    /// Machine instructions covered, for the same reason.
    u32 machineInsnCount = 0;
    /// A hash of the bytes of each machine instruction, in address order. A name that the user
    /// gave to a variable carries it, so the name does not stay on an instruction that a patch
    /// has replaced.
    struct MachineCode { Address address; u32 hash; };
    std::vector<MachineCode> machineCode;

    /// Exception support inherited from analysis: whether a landing-pad edge
    /// exists here, and why one is missing when an LSDA could not be read.
    ExceptionSupport exceptionSupport = ExceptionSupport::kAbsent;
    std::string exceptionDiagnostic;

    const IrBlock* blockAt(Address address) const;
    /// Structural self-check: operand widths agree, arities match, terminators
    /// only ever appear last in a block, block ranges tile insns exactly. Returns
    /// an empty vector when the function is well formed.
    ///
    /// Worth having as a first-class function rather than a test helper: a lifter
    /// bug produces IR that looks plausible and then poisons every pass above it,
    /// and the cheapest place to catch that is the moment the IR is built.
    std::vector<std::string> verify() const;

    /// The IR listing, for the UI and for diffing lifter output in tests.
    std::string toText() const;
};

/// The registers in which `function` can return its result, as its form knows them: Mint 0.9 knew
/// only r0 and r1 on ARM. What is written to them last is kept, and what they hold gets a value.
std::vector<Varnode> abiResultRegisters(const IrFunction& function);

/// Puts an empty block in front of block `entry` when it is not block 0 or when
/// something jumps to it. Call it once successors are set and before predecessors are.
///
/// Every pass above starts at block 0 and gives entry values to it. That is wrong when
/// code jumps back to the entry, because the first pass and the jump then meet without
/// a join, and when the body reaches below its entry address. `buildSsa` rejects IR
/// whose block 0 has a predecessor.
void separateEntryBlock(IrFunction* function, u32 entry = 0);

/// Makes every exception edge leave a block that ends with the call it belongs to.
/// Call it once successors are set and before predecessors are. Returns the new number
/// of block `entry`.
///
/// The unwinder enters a pad with the registers of the one call that threw. An edge out
/// of a block with two calls, or with code behind its call, has no single state, and a
/// handler would read what a variable became after the whole block. The registers that
/// carry the exception are written by the unwinder, so each pad starts by leaving them
/// undefined instead of naming the result of a call that never returned. A pad that code
/// branches to with other values in them gets that start as a block of its own, and so does
/// one that the unwinder enters after dropping arguments that x86 code pushed for a call.
///
/// An edge whose protected range holds no lifted call stays on the last piece of its block.
u32 separateProtectedCalls(IrFunction* function, u32 entry = 0);

/// Lets computed jumps with the same choice of targets go through one block that decides.
///
/// The compiler can end every case of an interpreter loop with its own copy of the jump to the next
/// one. Each copy leads to every case, so a function with 80 cases has 6400 edges and as many labels
/// in its text. The new block has no code of its own. It lies at the first of the jumps and gets the
/// target, and the index where there is one, in a temporary. Copies of a proven choice stay
/// as long as they are few.
void shareComputedJumps(IrFunction* function);

/// Position in a block of the instruction that exception edge `edge` leaves from: the call
/// the edge names, the first call when it names none here, or `count` without a call.
/// `Insn` is IrInsn or SsaInsn.
template <class Insn>
u32 unwindPosition(const Insn* insns, u32 count, const ExceptionCfgEdge& edge) {
    u32 first = count;
    for (u32 i = 0; i < count; ++i) {
        if (insns[i].op != MintOp::kCall && insns[i].op != MintOp::kCallInd) continue;
        if (edge.names(insns[i].address)) return i;
        if (first == count) first = i;
    }
    return first;
}

/// Accumulates IR ops for one function.
///
/// Lifters talk to this rather than pushing onto the vector directly, so that
/// temporary allocation and the current machine address are handled in one place
/// instead of in every instruction handler.
class IrBuilder {
public:
    explicit IrBuilder(IrFunction* function) : function_(function) {}

    bool asRelease09() const { return function_->form == LiftForm::kRelease09; }

    /// Sets the machine instruction subsequent ops are attributed to.
    void setAddress(Address address) { address_ = address; }
    Address address() const { return address_; }
    const IrInsn& last() const { return function_->insns.back(); }

    /// A fresh temporary of the given width.
    Varnode newTemp(u8 size) {
        return Varnode::temp(function_->tempCount++, size);
    }

    void emit(MintOp op, const Varnode& dest, const Varnode& a = Varnode::invalid(),
              const Varnode& b = Varnode::invalid(),
              const Varnode& c = Varnode::invalid());

    /// kIntrinsic, for an instruction with no modelling. Separate from emit() so
    /// that every unmodelled instruction is counted without the caller having to
    /// remember to.
    void emitIntrinsic(u16 capstoneId);

    /// Convenience wrappers that read at the call site the way the operation reads
    /// in the machine listing.
    Varnode binary(MintOp op, const Varnode& a, const Varnode& b);
    /// For the three-source ops — currently the wide divisions, whose dividend
    /// arrives as a pair of halves.
    Varnode ternary(MintOp op, const Varnode& a, const Varnode& b, const Varnode& c);
    Varnode unary(MintOp op, const Varnode& a, u8 destSize);

    /// A vector op, tagged with its lane width in bytes.
    ///
    /// Separate from binary()/ternary() so the lane width cannot be forgotten: a
    /// vector op emitted without one is the bug this field exists to prevent, and
    /// a distinct entry point makes that a compile error rather than a default.
    Varnode vector(MintOp op, u8 laneWidth, const Varnode& a,
                   const Varnode& b = Varnode::invalid(),
                   const Varnode& c = Varnode::invalid(), u8 destSize = 16);
    /// kVectorStore and friends, which have no destination.
    void vectorVoid(MintOp op, u8 laneWidth, const Varnode& a, const Varnode& b);

    void assign(const Varnode& dest, const Varnode& value);
    /// Widens or narrows `value` to `size`, emitting nothing when it already fits.
    Varnode resize(const Varnode& value, u8 size, bool signExtend);

    /// Runs [body, otherwise) only when a condition holds, and [otherwise, end) only when it does not. The operations stay
    /// in one row, and the caller that owns the blocks cuts them at `guards()`: test, body, the other part, continuation.
    /// A body that repeats ends with a conditional branch back to itself. `always` leaves out the test in front of it.
    struct Guard { u32 body = 0, otherwise = 0, end = 0; Address next = 0; bool repeats = false, always = false; };
    void allowGuards() { guardsAllowed_ = true; }
    bool guardsAllowed() const { return guardsAllowed_; }
    std::vector<Guard>& guards() { return guards_; }

    /// Neighbours in one block that run under the same condition or under the opposite one. The first of them that must
    /// not run otherwise puts all of them behind one test, which is then the last guard.
    struct ConditionalRun {
        u32 first = 0, end = 0;        ///< Its operations.
        Address start = 0, next = 0;   ///< Its instructions.
        unsigned condition = 0, count = 0;
        bool guarded = false;
        std::vector<IrInsn> parts[2];  ///< Under the condition, and under the opposite one.
    };
    std::optional<ConditionalRun>& conditionalRun() { return conditionalRun_; }

    /// The operations of the machine block that is being written start here.
    void openBlock() { blockFirst_ = insnCount(); }
    u32 blockFirst() const { return blockFirst_; }

    u32 insnCount() const { return static_cast<u32>(function_->insns.size()); }
    IrFunction* function() { return function_; }

private:
    IrFunction* function_;
    Address address_ = 0;
    u32 blockFirst_ = 0;
    bool guardsAllowed_ = false;
    std::vector<Guard> guards_;
    std::optional<ConditionalRun> conditionalRun_;
};

}  // namespace mint
