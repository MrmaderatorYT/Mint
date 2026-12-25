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
    Search(const IrFunction& function, const std::vector<Varnode>& registers)
        : f_(function), all_((u64{1} << registers.size()) - 1) {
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
                    calls.push_back({index, 0, 0, static_cast<u32>(state.untouched), static_cast<u32>(state.destroyed), static_cast<u32>(state.returned), used_[index]});
                    writtenFor(block, index, &calls.back());
                }
                state = after(state, index);
            }
        }
        return calls;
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
            case MintOp::kXor: return insn.a == insn.b;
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

    /// The registers that hold their entry value, and those that hold what a call left, on some path.
    struct State {
        u64 untouched = 0, destroyed = 0, returned = 0;
        bool add(const State& other) {
            const State old = *this;
            untouched |= other.untouched; destroyed |= other.destroyed; returned |= other.returned;
            return untouched != old.untouched || destroyed != old.destroyed || returned != old.returned;
        }
    };
    State after(State state, u32 index) const {
        // Nobody knows what an instruction without a model writes.
        if (ends_[index] && !isCall(f_.insns[index].op)) return {};
        if (ends_[index]) return {0, all_ & ~results_, all_ & results_};
        return {state.untouched & ~writes_[index], state.destroyed & ~writes_[index], state.returned & ~writes_[index]};
    }
    std::vector<State> statesBefore() const {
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
            return near.dest.isRegister() && !status(near.dest) && !near.dest.overlaps(insn.dest) &&
                   !(near.op == MintOp::kLoad && insn.op == MintOp::kLoad && (writes_[at] & all_));
        };
        for (u32 at = index; at-- > block.firstInsn && f_.insns[at].address == insn.address;) if (other(at)) return false;
        for (u32 at = index + 1; at < block.firstInsn + block.insnCount && f_.insns[at].address == insn.address; ++at) if (other(at)) return false;
        return true;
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
                    if (!(unused_[at] & unit) || !(onlyResult(block, at) || exceptionObject(block, at)) || !(same || reachesOnly(b, at, unit, call))) continue;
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
    u64 results_ = 0, flags_ = ~u64{0};
    Varnode exception_ = Varnode::invalid();  // The register the unwinder hands the exception over in.
    std::vector<Varnode> destroyed_;
    std::vector<u8> table_;  // Register byte offset -> entry of the list, plus one.
    u64 result_[32] = {};    // Entry of the list -> its second bit.
    std::vector<u32> used_;  // Per call: the result registers somebody reads.
    std::vector<u64> reads_, passes_, writes_, unused_;
    std::vector<bool> ends_;  // A call or an instruction without a model: no value survives.
    std::set<u32> pads_;      // Landing pads.
    std::vector<Block> blocks_;
    std::vector<u32> forward_, backward_;
    std::vector<u64> searched_;
    u32 forwardRound_ = 0, backwardRound_ = 0;
    u32 budget_ = 4000000;
};

}  // namespace

std::vector<CallRegisters> callRegisters(const IrFunction& function, const std::vector<Varnode>& registers) {
    if (registers.empty() || registers.size() > 32) return {};
    return Search(function, registers).run();
}

}  // namespace mint
