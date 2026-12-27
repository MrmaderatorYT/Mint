#include "mint/ir/call_arguments.h"

#include <algorithm>
#include <map>
#include <set>

#include "mint/ir/registers.h"

namespace mint {
namespace {

bool isCall(MintOp op) { return op == MintOp::kCall || op == MintOp::kCallInd; }

u64 stackPointer(Arch arch) {
    if (arch == Arch::kX86_64 || arch == Arch::kX86_32) return x86::kRsp;
    if (arch == Arch::kArm32 || arch == Arch::kThumb) return arm32::kSp;
    if (arch == Arch::kRiscV32 || arch == Arch::kRiscV64) return riscv::kSp;
    return arm64::kSp;
}

class Search {
public:
    Search(const IrFunction& function, const std::vector<Varnode>& registers, std::function<u64(Address)> leaves = {})
        : f_(function), all_((u64{1} << registers.size()) - 1), leaves_(std::move(leaves)) {
        for (size_t n = 0; n < registers.size(); ++n) {
            const Varnode& unit = registers[n];
            if (table_.size() < unit.offset + unit.size) table_.resize(unit.offset + unit.size);
            for (u64 at = unit.offset; at < unit.offset + unit.size; ++at) table_[at] = static_cast<u8>(n + 1);
        }
        const std::vector<Varnode> results = abiResultRegisters(f_.arch);
        for (const Varnode& result : results) results_ |= units(result);
        if (!results.empty()) exception_ = results[0];
        // Two integers and a floating-point value. x86 writes `edx` on the side too often.
        for (size_t n = 0; n < std::min<size_t>(results.size(), 3); ++n) if (n != 1 || !x86())
            for (size_t entry = 0; entry < registers.size(); ++entry) if (registers[entry] == results[n]) result_[entry] = u64{1} << (kFirstResult + n);
        for (const IrBlock& block : f_.blocks) for (const ExceptionCfgEdge& edge : block.exceptionSuccessors) pads_.insert(edge.target);
        destroyed_ = abiCallerSavedRegisters(f_.arch, f_.windowsAbi);
        flags_ = f_.arch == Arch::kAArch64 ? arm64::kFlagN : f_.arch == Arch::kX86_64 || f_.arch == Arch::kX86_32 ? x86::kFlagCf :
                 f_.arch == Arch::kArm32 || f_.arch == Arch::kThumb ? arm32::kFlagN : ~u64{0};
    }

    std::vector<CallRegisters> run() {
        summarize();
        findUnused();
        const std::vector<State> states = statesBefore();
        std::vector<CallRegisters> calls;
        for (const IrBlock& block : f_.blocks) {
            State state = states[block.id];
            for (u32 index = block.firstInsn; index < block.firstInsn + block.insnCount; ++index) {
                if (isCall(f_.insns[index].op)) {
                    calls.push_back({index, 0, 0, static_cast<u32>(state.untouched), static_cast<u32>(state.waited), static_cast<u32>(state.destroyed), static_cast<u32>(state.returned), used_[index], {}});
                    writtenFor(block, index, &calls.back());
                }
                state = after(state, index);
            }
        }
        return calls;
    }

    /// Of two listed registers, the ones of a result. For the search a return reads only the first of them.
    SecondResult second() {
        constexpr u64 kFirst = 1, kSecond = 2;
        results_ = kFirst;
        summarize();
        findUnused();
        SecondResult out;
        bool firstPassed = false, passed = false;
        const std::vector<Write> firsts = lastWrites(kFirst, &firstPassed);
        returned_.resize(f_.insns.size());
        for (const Write& first : firsts) {
            returned_[first.index] = 1;
            // `vmov r2, r1, d16` and `mov r0, r2`: the first half can take another way.
            const Varnode& from = f_.insns[first.index].a;
            u32 at = first.index;
            if (f_.insns[at].op != MintOp::kCopy || !from.isRegister()) continue;
            while (at > f_.blocks[first.block].firstInsn && !f_.insns[at].dest.overlaps(from)) --at;
            if (f_.insns[at].dest == from) returned_[at] = 1;
        }
        const bool argument = std::any_of(firsts.begin(), firsts.end(), [&](const Write& write) { return f_.insns[write.index].op == MintOp::kLoad && ownStackArgument(write.index); });
        for (const Write& write : lastWrites(kSecond, &passed)) {
            const IrInsn& insn = f_.insns[write.index];
            if (isCall(insn.op)) {
                const bool both = std::any_of(firsts.begin(), firsts.end(), [&](const Write& first) { return first.index == write.index; });
                out.calls.push_back({insn.op == MintOp::kCall && insn.a.isConstant() ? insn.a.offset : kNoAddress, both});
            } else if (insn.op != MintOp::kIntrinsic && insn.op != MintOp::kUndefined) {
                const IrBlock& block = f_.blocks[write.block];
                // The register allocator leaves copies of the first register behind, and a call further on can take an argument from the second.
                if ((wantedBehind(block, write.index) & kSecond) || (insn.op == MintOp::kCopy && (units(insn.a) & kFirst)) || reachesCall(write.block, write.index, kSecond)) continue;
                out.written |= onlyResult(block, write.index) || upperProduct(block, write.index) ||
                               (argument && insn.op == MintOp::kLoad && ownStackArgument(write.index));
            }
        }
        // The other targets pass an argument in both of these registers, and it can come back in them.
        out.absent = passed && (f_.arch == Arch::kX86_64 || (f_.arch == Arch::kX86_32 && !firstPassed));
        return out;
    }

private:
    bool x86() const { return f_.arch == Arch::kX86_64 || f_.arch == Arch::kX86_32; }
    /// The listed registers a node overlaps, and above them one bit per condition flag. The registers
    /// of a result have a second bit, which only an instruction that wants the result reads.
    u64 units(const Varnode& node) const {
        if (!node.isRegister()) return 0;
        if (node.size == 1) return node.offset >= flags_ && node.offset < flags_ + 8 ? u64{1} << (kFirstFlag + node.offset - flags_) : 0;
        u64 mask = 0;
        for (u64 at = node.offset; at < node.offset + node.size && at < table_.size(); at += 4)
            if (table_[at]) mask |= u64{1} << (table_[at] - 1) | result_[table_[at] - 1];
        return mask;
    }
    /// The operation only keeps what it does not write: around a byte or a lane, or where the
    /// condition of an ARM instruction does not hold. A push can make room only.
    bool idle(u32 index) const {
        const IrInsn& insn = f_.insns[index];
        switch (insn.op) {
            case MintOp::kAnd: return insn.b.isConstant() && (insn.b.offset & 0xff) == 0;
            case MintOp::kXor: case MintOp::kVectorCmpEq: return insn.a == insn.b;
            case MintOp::kVectorInsert: return true;
            case MintOp::kSelect: return f_.arch == Arch::kArm32 || f_.arch == Arch::kThumb;
            case MintOp::kStore: return x86() && index != 0 && f_.insns[index - 1].address == insn.address && f_.insns[index - 1].dest == Varnode::reg(x86::kRsp, insn.a.size);
            default: return false;
        }
    }

    /// Per instruction and per block: which reads lie behind a point, seen from in front of it.
    /// The live registers become `(live & passes) | reads`.
    void summarize() {
        reads_.resize(f_.insns.size());
        passes_.resize(f_.insns.size());
        writes_.resize(f_.insns.size());
        ends_.resize(f_.insns.size());
        blocks_.resize(f_.blocks.size());
        for (const IrBlock& block : f_.blocks) {
            Block& whole = blocks_[block.id];
            for (u32 n = block.insnCount; n--;) {
                const u32 index = block.firstInsn + n;
                const IrInsn& insn = f_.insns[index];
                const bool leaves = insn.op == MintOp::kTailCall || (insn.op == MintOp::kBranchInd && !insn.targetsProven);
                u64 reads = 0;
                for (unsigned slot = 0; slot < 3 + insn.callInputs.size(); ++slot) reads |= units(insn.source(slot));
                // The register with the address of the callee is there for the call, but it is no argument.
                if (isCall(insn.op) && !f_.computedTargets.empty())
                    if (const auto target = f_.computedTargets.find(insn.address); target != f_.computedTargets.end()) reads |= units(target->second.value);
                if (idle(index)) reads &= kPlain;
                writes_[index] = units(insn.dest);
                ends_[index] = isCall(insn.op) || insn.op == MintOp::kIntrinsic;
                passes_[index] = ~writes_[index];
                if (insn.op == MintOp::kReturn) reads = results_;
                else if (insn.op == MintOp::kIntrinsic || leaves) reads = kPlain;
                if (insn.op == MintOp::kReturn || insn.op == MintOp::kTrap || leaves || ends_[index]) passes_[index] = 0;
                reads_[index] = reads;
                whole.reads = (whole.reads & passes_[index]) | reads;
                whole.passes &= passes_[index];
                whole.writes |= writes_[index];
                whole.ends |= ends_[index];
            }
        }
    }

    u64 behind(const IrBlock& block) const {
        // Where the recovered code ends, anything may be read.
        u64 live = block.successors.empty() && block.exceptionSuccessors.empty() ? kPlain : 0;
        for (u32 next : block.successors) if (next < blocks_.size()) live |= blocks_[next].live;
        for (const ExceptionCfgEdge& edge : block.exceptionSuccessors) if (edge.target < blocks_.size()) live |= blocks_[edge.target].live;
        return live;
    }

    /// Finds the writes no instruction reads. Calls do not count as readers here.
    void findUnused() {
        for (bool changed = true; changed;) {
            changed = false;
            for (size_t b = blocks_.size(); b--;) {
                const u64 live = (behind(f_.blocks[b]) & blocks_[b].passes) | blocks_[b].reads;
                changed |= live != blocks_[b].live;
                blocks_[b].live = live;
            }
        }
        unused_.resize(f_.insns.size());
        used_.resize(f_.insns.size());
        for (const IrBlock& block : f_.blocks) {
            u64 live = behind(block);
            for (u32 n = block.insnCount; n--;) {
                const u32 index = block.firstInsn + n;
                if (f_.insns[index].op != MintOp::kIntrinsic) unused_[index] = writes_[index] & ~live;
                if (isCall(f_.insns[index].op)) for (unsigned unit = 0; unit < 32; ++unit) if (live & result_[unit]) used_[index] |= u32{1} << unit;
                live = (live & passes_[index]) | reads_[index];
            }
        }
    }

    /// The registers that hold their entry value, those that still do behind other calls, and those that hold what a
    /// call left, on some path.
    struct State {
        u64 untouched = 0, waited = 0, destroyed = 0, returned = 0;
        bool add(const State& other) {
            const State old = *this;
            untouched |= other.untouched; waited |= other.waited; destroyed |= other.destroyed; returned |= other.returned;
            return untouched != old.untouched || waited != old.waited || destroyed != old.destroyed || returned != old.returned;
        }
    };
    State after(State state, u32 index) {
        const IrInsn& insn = f_.insns[index];
        // Nobody knows what an instruction without a model writes.
        if (ends_[index] && !isCall(insn.op)) return {};
        if (ends_[index]) {
            const u64 kept = listed(insn.kept), lost = all_ & ~kept;
            u64 waited = state.untouched | state.waited;
            if (waited != 0) waited &= kept | (insn.op == MintOp::kCall && insn.a.isConstant() ? leftAlone(insn.a.offset) : 0);
            return {0, waited, (state.destroyed & kept) | (lost & ~results_), (state.returned & kept) | (lost & results_)};
        }
        return {state.untouched & ~writes_[index], state.waited & ~writes_[index], state.destroyed & ~writes_[index], state.returned & ~writes_[index]};
    }
    u64 leftAlone(Address callee) {
        if (!leaves_) return 0;
        const auto [known, added] = left_.try_emplace(callee);
        if (added) known->second = listed(leaves_(callee));
        return known->second;
    }
    std::vector<State> statesBefore() {
        std::vector<State> in(blocks_.size());
        if (in.empty()) return in;
        in[0].untouched = all_;
        std::vector<u32> pending;
        for (size_t b = blocks_.size(); b--;) pending.push_back(static_cast<u32>(b));
        while (!pending.empty()) {
            const IrBlock& block = f_.blocks[pending.back()];
            pending.pop_back();
            State out = in[block.id];
            for (u32 at = block.firstInsn; at < block.firstInsn + block.insnCount; ++at) out = after(out, at);
            for (u32 next : block.successors) if (next < in.size() && in[next].add(out)) pending.push_back(next);
        }
        return in;
    }

    /// The machine instruction only copies a register that calls destroy. The register allocator
    /// leaves such copies behind.
    bool copies(u32 index) const {
        const IrInsn& insn = f_.insns[index];
        if (!insn.a.isRegister() || !(insn.op == MintOp::kCopy || (insn.op == MintOp::kAdd && insn.b.isConstant() && insn.b.offset == 0))) return false;
        return std::any_of(destroyed_.begin(), destroyed_.end(), [&](const Varnode& unit) { return unit.overlaps(insn.a); });
    }

    /// Flags and floating-point status, which many instructions write on the side.
    bool status(const Varnode& node) const {
        if (node.size == 1) return true;
        if (f_.arch == Arch::kArm32 || f_.arch == Arch::kThumb) return node.offset == arm32::kFpscr;
        if (f_.arch == Arch::kRiscV32 || f_.arch == Arch::kRiscV64) return node.offset >= riscv::kFflags;
        return f_.arch == Arch::kAArch64 && node.offset == arm64::kFpsr;
    }

    /// The load reads a stack argument of this function. Code without optimization loads all of
    /// them on entry, used or not.
    bool ownStackArgument(u32 index) const {
        const IrBlock& block = f_.blocks[0].insnCount || f_.blocks.size() < 2 ? f_.blocks[0] : f_.blocks[1];
        if (index < block.firstInsn || index >= block.firstInsn + block.insnCount) return false;
        std::map<std::pair<Space, u64>, i64> distance{{{Space::kRegister, stackPointer(f_.arch)}, 0}};  // From the entry stack pointer.
        const auto known = [&](const Varnode& node) { return distance.find({node.space, node.offset}); };
        for (u32 at = block.firstInsn; at < index; ++at) {
            const IrInsn& insn = f_.insns[at];
            const auto base = known(insn.a);
            const bool moves = (insn.op == MintOp::kAdd || insn.op == MintOp::kSub) && insn.b.isConstant();
            if (base != distance.end() && (moves || insn.op == MintOp::kCopy)) {
                const i64 step = !moves ? 0 : insn.op == MintOp::kAdd ? static_cast<i64>(insn.b.offset) : -static_cast<i64>(insn.b.offset);
                const i64 sum = base->second + step;
                distance[{insn.dest.space, insn.dest.offset}] = insn.dest.size == 4 ? static_cast<i32>(sum) : sum;
            } else if (insn.dest.valid()) {
                distance.erase({insn.dest.space, insn.dest.offset});
            }
        }
        const auto address = known(f_.insns[index].a);
        return address != distance.end() && address->second >= 0;
    }

    /// The machine instruction only puts values that were there into registers, like `vmov r0, r1, d16` and `ldm sp, {r0, r1}`.
    /// The operations of the same machine instruction.
    std::pair<std::vector<IrInsn>::const_iterator, std::vector<IrInsn>::const_iterator> instruction(const IrBlock& block, u32 index) const {
        u32 first = index, end = index + 1;
        while (first > block.firstInsn && f_.insns[first - 1].address == f_.insns[index].address) --first;
        while (end < block.firstInsn + block.insnCount && f_.insns[end].address == f_.insns[index].address) ++end;
        return {f_.insns.begin() + first, f_.insns.begin() + end};
    }
    /// The value comes from memory. An address that the instruction updates does not.
    bool loaded(const IrBlock& block, u32 index) const {
        const auto [first, end] = instruction(block, index);
        const Varnode& from = f_.insns[index].a;
        return f_.insns[index].op == MintOp::kLoad ||
               (f_.insns[index].op == MintOp::kCopy && std::any_of(first, end, [&](const IrInsn& insn) { return insn.op == MintOp::kLoad && insn.dest == from; }));
    }
    /// The instruction loads two listed registers and nothing else.
    bool loadsPair(const IrBlock& block, u32 index) const {
        const auto [first, end] = instruction(block, index);
        const auto listed = [&](const IrInsn& insn) { return insn.op == MintOp::kCopy && (units(insn.dest) & all_) != 0; };
        return std::count_if(first, end, [](const IrInsn& insn) { return insn.op == MintOp::kLoad; }) == 2 && std::count_if(first, end, listed) == 2;
    }
    bool onlyMoves(const IrBlock& block, u32 index) const {
        const auto [first, end] = instruction(block, index);
        return std::all_of(first, end, [](const IrInsn& insn) {
            return insn.op == MintOp::kCopy || insn.op == MintOp::kTrunc || insn.op == MintOp::kVectorExtract || (insn.op == MintOp::kShrU && insn.b.isConstant()) ||
                   insn.op == MintOp::kLoad || (insn.op == MintOp::kAdd && insn.b.isConstant() && !insn.dest.isRegister());
        });
    }

    /// The machine instruction writes this register and nothing else. The other half of a product
    /// or of a division, an address that moved on and a register popped to move the stack are
    /// written because the instruction does so, not because somebody wants them.
    bool onlyResult(const IrBlock& block, u32 index) const {
        const IrInsn& insn = f_.insns[index];
        // `mov r0, r0` and the like only fill space.
        if (insn.a == insn.dest && (insn.op == MintOp::kCopy || (insn.op == MintOp::kAdd && insn.b.isConstant() && insn.b.offset == 0))) return false;
        if (insn.op == MintOp::kLoad && ownStackArgument(index)) return false;
        const auto other = [&](u32 at) {
            const IrInsn& near = f_.insns[at];
            if (near.op == MintOp::kStore || near.op == MintOp::kVectorStore || (near.op == MintOp::kLoad && ownStackArgument(at))) return true;
            // x86 and Thumb have to name a register when only the condition is wanted.
            if (near.dest.size == 1 && f_.arch != Arch::kAArch64 && (writes_[at] & ~unused_[at])) return true;
            // `ldrd r0, r1, [sp], #8` also frees the stack. A `pop` can do that with registers that nobody wants.
            if (near.dest.isRegister() && near.dest.offset == stackPointer(f_.arch) && loadsPair(block, index)) return false;
            // Nobody loads two values to use one. The halves of a number can only move together: when something else
            // reads the other one, the instruction may be there for that.
            const u64 unit = writes_[at] & all_;
            const bool idle = (unit != 0 && (unit & ~unused_[at]) == 0) || (at < returned_.size() && returned_[at]);
            const bool both = (loaded(block, index) && loaded(block, at)) || (idle && near.op == MintOp::kCopy && insn.op == MintOp::kCopy && onlyMoves(block, index));
            return near.dest.isRegister() && !status(near.dest) && !near.dest.overlaps(insn.dest) && !both;
        };
        for (u32 at = index; at-- > block.firstInsn && f_.insns[at].address == insn.address;) if (other(at)) return false;
        for (u32 at = index + 1; at < block.firstInsn + block.insnCount && f_.insns[at].address == insn.address; ++at) if (other(at)) return false;
        return true;
    }

    /// The instruction writes a product that fills two registers, and its upper half where the upper half
    /// of a result is. Then `index` writes the second register.
    bool upperProduct(const IrBlock& block, u32 index) const {
        u32 first = index, end = index + 1;
        while (first > block.firstInsn && f_.insns[first - 1].address == f_.insns[index].address) --first;
        while (end < block.firstInsn + block.insnCount && f_.insns[end].address == f_.insns[index].address) ++end;
        bool product = false;
        for (u32 at = first; at < end; ++at) {
            const IrInsn& insn = f_.insns[at];
            product |= insn.op == MintOp::kMul;
            if (insn.op == MintOp::kStore || (insn.dest.isRegister() && !status(insn.dest) && !(units(insn.dest) & all_))) return false;
        }
        Varnode half = f_.insns[index].dest;
        for (u32 at = index + 1; product && at-- > first;) {
            const IrInsn& insn = f_.insns[at];
            if (insn.dest != half) continue;
            if (insn.op != MintOp::kCopy && insn.op != MintOp::kTrunc && insn.op != MintOp::kZeroExt) {
                const bool upper = insn.op == MintOp::kMulHiU || insn.op == MintOp::kMulHiS || (insn.op == MintOp::kShrU && insn.b.isConstant() && insn.b.offset == 32);
                return upper == (f_.byteOrder == ByteOrder::kLittle);
            }
            half = insn.a;
        }
        return false;
    }

    /// What is read behind the machine instruction of `index`, flags that it sets itself aside.
    u64 wantedBehind(const IrBlock& block, u32 index) const {
        u64 live = behind(block);
        for (u32 at = block.firstInsn + block.insnCount; --at > index && f_.insns[at].address != f_.insns[index].address;) live = (live & passes_[at]) | reads_[at];
        return live;
    }

    /// What the instruction leaves in `unit` is still there at a call.
    bool reachesCall(u32 blockId, u32 index, u64 unit) const {
        std::vector<u8> seen(blocks_.size());
        std::vector<std::pair<u32, u32>> pending{{blockId, index + 1}};
        while (!pending.empty()) {
            const auto [b, first] = pending.back();
            pending.pop_back();
            const IrBlock& block = f_.blocks[b];
            const u32 end = block.firstInsn + block.insnCount;
            u32 at = first;
            while (at < end && (f_.insns[at].checks || !(ends_[at] || (writes_[at] & unit)))) ++at;
            if (at < end && isCall(f_.insns[at].op)) return true;
            if (at < end) continue;
            for (u32 next : block.successors) if (next < seen.size() && !seen[next]) seen[next] = 1, pending.push_back({next, f_.blocks[next].firstInsn});
        }
        return false;
    }

    struct Write { u32 block, index; };
    /// The last writes of `unit` in front of the returns. `passed` is set when there is none on a path.
    std::vector<Write> lastWrites(u64 unit, bool* passed) const {
        std::vector<Write> found;
        if (blocks_.empty()) return found;
        std::vector<u8> reached(blocks_.size()), seen(blocks_.size()), written(f_.insns.size());
        std::vector<u32> forward{0};
        reached[0] = 1;
        while (!forward.empty()) {
            const IrBlock& block = f_.blocks[forward.back()];
            forward.pop_back();
            const auto go = [&](u32 next) { if (next < reached.size() && !reached[next]) reached[next] = 1, forward.push_back(next); };
            for (u32 next : block.successors) go(next);
            for (const ExceptionCfgEdge& edge : block.exceptionSuccessors) go(edge.target);
        }
        std::vector<Write> pending;  // The instructions to look in front of.
        for (const IrBlock& block : f_.blocks)
            if (reached[block.id] && block.insnCount && f_.insns[block.firstInsn + block.insnCount - 1].op == MintOp::kReturn) pending.push_back({block.id, block.firstInsn + block.insnCount - 1});
        while (!pending.empty()) {
            auto [b, at] = pending.back();
            pending.pop_back();
            const IrBlock& block = f_.blocks[b];
            bool open = true;
            while (open && at > block.firstInsn) {
                const IrInsn& insn = f_.insns[--at];
                if (!ends_[at] && !(writes_[at] & unit)) continue;
                // A check stands between the result and the return.
                if (insn.op == MintOp::kCall && insn.checks && (insn.kept & keptBit(unit))) continue;
                if (!written[at]) found.push_back({b, at});
                written[at] = 1;
                // Where its condition does not hold, the register stays what it was.
                open = insn.op == MintOp::kSelect && (insn.b == insn.dest || insn.c == insn.dest);
            }
            if (!open) continue;
            if (b == 0) *passed = true;
            for (u32 previous : block.predecessors) {
                if (previous >= blocks_.size() || !reached[previous] || seen[previous]) continue;
                seen[previous] = 1;
                pending.push_back({previous, f_.blocks[previous].firstInsn + f_.blocks[previous].insnCount});
            }
        }
        return found;
    }
    /// The listed registers of a mask like IrInsn::kept.
    u64 listed(u64 kept) const {
        u64 mask = 0;
        for (size_t n = 0; kept != 0 && n < std::min<size_t>(destroyed_.size(), 64); ++n) if (kept >> n & 1) mask |= units(destroyed_[n]) & all_;
        return mask;
    }
    /// The bit of a listed register in IrInsn::kept.
    u64 keptBit(u64 unit) const {
        for (size_t n = 0; n < std::min<size_t>(destroyed_.size(), 64); ++n) if (units(destroyed_[n]) & unit) return u64{1} << n;
        return 0;
    }

    /// The unwinder puts the exception here, and a landing pad hands it on. The other register it
    /// writes only says why, which many pads do not ask.
    bool exceptionObject(const IrBlock& block, u32 index) const {
        const IrInsn& insn = f_.insns[index];
        return insn.op == MintOp::kUndefined && insn.dest == exception_ && insn.address == block.start && pads_.count(block.id) != 0;
    }

    bool work(u32 amount) {
        if (amount > budget_) { budget_ = 0; return false; }
        budget_ -= amount;
        return true;
    }

    /// Marks a block as visited by the current search. False when it was already.
    bool visit(u32 block, std::vector<u32>* marks, u32 round) const {
        if (block >= blocks_.size() || (*marks)[block] == round) return false;
        (*marks)[block] = round;
        return true;
    }

    /// Whether every path behind the write at `index` leads the value to `call`. A copy that is
    /// lost on one of them can be a leftover of the register allocator.
    bool reachesOnly(u32 blockId, u32 index, u64 unit, u32 call) {
        std::vector<std::pair<u32, u32>> pending{{blockId, index + 1}};
        if (forward_.empty()) forward_.resize(blocks_.size());
        ++forwardRound_;
        for (unsigned steps = 0; !pending.empty(); ++steps) {
            const auto [b, first] = pending.back();
            pending.pop_back();
            const IrBlock& block = f_.blocks[b];
            const u32 end = block.firstInsn + block.insnCount;
            bool arrived = false;
            if (blocks_[b].ends || (blocks_[b].writes & unit)) {
                if (!work(end - first)) return false;
                for (u32 at = first; at < end && !arrived; ++at) {
                    if (at == call) arrived = true;
                    else if (ends_[at] || (writes_[at] & unit)) return false;
                }
            }
            if (arrived) continue;
            if (steps > 64 || block.successors.empty()) return false;
            for (u32 next : block.successors) if (visit(next, &forward_, forwardRound_)) pending.push_back({next, f_.blocks[next].firstInsn});
        }
        return true;
    }

    void writtenFor(const IrBlock& home, u32 call, CallRegisters* result) {
        // Per block: the registers whose last write is still to be found.
        std::vector<std::pair<u32, u64>> pending{{home.id, all_}};
        if (backward_.empty()) { backward_.resize(blocks_.size()); searched_.resize(blocks_.size()); }
        ++backwardRound_;
        for (unsigned steps = 0; !pending.empty() && steps < 256; ++steps) {
            auto [b, open] = pending.back();
            pending.pop_back();
            const IrBlock& block = f_.blocks[b];
            const bool same = steps == 0;
            if (blocks_[b].ends || (blocks_[b].writes & open)) {
                const u32 end = same ? call : block.firstInsn + block.insnCount;
                if (!work(end - block.firstInsn)) return;
                for (u32 at = end; open && at-- > block.firstInsn;) {
                    if (ends_[at]) { open = 0; break; }
                    const u64 unit = writes_[at] & open;
                    if (!unit) continue;
                    open &= ~unit;
                    if (!(unused_[at] & unit) || !(onlyResult(block, at) || exceptionObject(block, at))) continue;
                    if (!same && !reachesOnly(b, at, unit, call)) {
                        result->shared.push_back({at, static_cast<u32>(unit)});
                        continue;
                    }
                    result->written |= static_cast<u32>(unit);
                    if (copies(at)) result->copied |= static_cast<u32>(unit);
                }
            }
            if (!open) continue;
            for (u32 previous : block.predecessors) {
                if (visit(previous, &backward_, backwardRound_)) searched_[previous] = 0;
                if (previous >= blocks_.size() || !(open & ~searched_[previous])) continue;
                const u64 next = open & ~searched_[previous];
                searched_[previous] |= next;
                pending.push_back({previous, next});
            }
        }
    }

    struct Block { u64 reads = 0, passes = ~u64{0}, writes = 0, live = 0; bool ends = false; };
    static constexpr unsigned kFirstFlag = 40, kFirstResult = 48;
    static constexpr u64 kPlain = (u64{1} << kFirstResult) - 1;  // Without the second bits.
    const IrFunction& f_;
    const u64 all_;
    const std::function<u64(Address)> leaves_;
    std::map<Address, u64> left_;
    u64 results_ = 0, flags_ = ~u64{0};
    Varnode exception_ = Varnode::invalid();  // The register the unwinder hands the exception over in.
    std::vector<Varnode> destroyed_;
    std::vector<u8> table_;  // Register byte offset -> entry of the list, plus one.
    u64 result_[32] = {};    // Entry of the list -> its second bit.
    std::vector<u32> used_;  // Per call: the result registers somebody reads.
    std::vector<u64> reads_, passes_, writes_, unused_;
    std::vector<u8> returned_;  // Per instruction, for second(): the first register of the result comes from it.
    std::vector<bool> ends_;  // A call or an instruction without a model: no value survives.
    std::set<u32> pads_;      // Landing pads.
    std::vector<Block> blocks_;
    std::vector<u32> forward_, backward_;
    std::vector<u64> searched_;
    u32 forwardRound_ = 0, backwardRound_ = 0;
    u32 budget_ = 4000000;
};

}  // namespace

std::vector<CallRegisters> callRegisters(const IrFunction& function, const std::vector<Varnode>& registers, std::function<u64(Address)> leaves) {
    if (registers.empty() || registers.size() > 32) return {};
    return Search(function, registers, std::move(leaves)).run();
}

SecondResult secondResult(const IrFunction& function) {
    const Varnode second = secondResultRegister(function.arch, function.windowsAbi);
    SecondResult none;
    none.absent = true;
    return second.valid() ? Search(function, {abiResultRegisters(function.arch).front(), second}).second() : none;
}

}  // namespace mint
