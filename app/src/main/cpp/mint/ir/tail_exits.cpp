#include "mint/ir/tail_exits.h"

#include <algorithm>
#include <map>

#include "mint/ir/registers.h"

namespace mint {
namespace {

enum class Kind : u8 { kConstant, kStack, kLink };
struct Fact {
    Kind kind = Kind::kConstant;
    u64 value = 0;  // A constant, or the wrapped distance from the entry stack pointer.
    bool operator==(const Fact& other) const { return kind == other.kind && value == other.value; }
};
/// Full-width registers whose content is known; everything absent is unknown.
using Facts = std::map<u64, Fact>;

struct Machine {
    u8 word = 8;
    u64 stack = 0, link = kNoAddress;
    std::vector<u64> saved;
};

bool machineFor(Arch arch, Machine* machine) {
    const auto save = [&](u64 (*name)(unsigned), unsigned first, unsigned last) {
        for (unsigned n = first; n <= last; ++n) machine->saved.push_back(name(n));
    };
    switch (arch) {
        case Arch::kAArch64:
            machine->stack = arm64::kSp;
            machine->link = arm64::kXn(30);
            save([](unsigned n) { return arm64::kXn(n); }, 19, 29);
            break;
        case Arch::kArm32: case Arch::kThumb:
            machine->word = 4;
            machine->stack = arm32::kSp;
            machine->link = arm32::kLr;
            save([](unsigned n) { return arm32::kRn(n); }, 4, 11);
            break;
        case Arch::kRiscV32: case Arch::kRiscV64:
            machine->word = arch == Arch::kRiscV32 ? 4 : 8;
            machine->stack = riscv::kXn(2);
            machine->link = riscv::kXn(1);
            save([](unsigned n) { return riscv::kXn(n); }, 8, 9);
            save([](unsigned n) { return riscv::kXn(n); }, 18, 27);
            break;
        case Arch::kX86_64:
            machine->stack = x86::kRsp;
            machine->saved = {x86::kRbx, x86::kRbp, x86::kGpr(12), x86::kGpr(13), x86::kGpr(14), x86::kGpr(15)};
            break;
        case Arch::kX86_32:
            machine->word = 4;
            machine->stack = x86::kRsp;
            machine->saved = {x86::kRbx, x86::kRbp, x86::kRsi, x86::kRdi};
            break;
        default: return false;
    }
    machine->saved.push_back(machine->stack);
    return true;
}

class Frames {
public:
    Frames(const IrFunction& function, const Machine& machine) : function_(function), machine_(machine) {}

    bool solve() {
        in_.resize(function_.blocks.size());
        known_.assign(function_.blocks.size(), 0);
        if (function_.blocks.empty()) return false;
        in_[0][machine_.stack] = {Kind::kStack, 0};
        if (machine_.link != kNoAddress) in_[0][machine_.link] = {Kind::kLink, 0};
        known_[0] = 1;
        std::vector<u32> work{0};
        size_t steps = 0;
        while (!work.empty()) {
            const u32 id = work.back();
            work.pop_back();
            const IrBlock& block = function_.blocks[id];
            steps += block.insnCount + 1;
            if (steps > 4000000) return false;
            const Facts out = run(block, block.insnCount);
            for (u32 successor : block.successors) if (join(successor, out)) work.push_back(successor);
            // An unwinder enters a pad with the frame of the call, in unknown registers.
            for (const ExceptionCfgEdge& edge : block.exceptionSuccessors) if (join(edge.target, {})) work.push_back(edge.target);
        }
        return true;
    }

    /// True when the frame is gone in front of the last instruction of `block`, or behind it.
    bool leavesFrame(const IrBlock& block, bool behind = false) const {
        if ((block.insnCount == 0 && !behind) || !known_[block.id]) return false;
        const Facts facts = run(block, block.insnCount - (behind ? 0 : 1));
        const auto stack = facts.find(machine_.stack);
        if (stack == facts.end() || !(stack->second == Fact{Kind::kStack, 0})) return false;
        if (machine_.link == kNoAddress) return true;
        const auto link = facts.find(machine_.link);
        return link != facts.end() && link->second.kind == Kind::kLink;
    }

private:
    u64 wrapped(u64 value) const { return machine_.word == 8 ? value : value & 0xffffffff; }
    /// The caller's part of the stack starts at the entry stack pointer.
    bool below(u64 distance) const { return machine_.word == 8 ? static_cast<i64>(distance) < 0 : static_cast<i32>(distance) < 0; }

    bool join(u32 id, const Facts& facts) {
        if (id >= in_.size()) return false;
        if (!known_[id]) { known_[id] = 1; in_[id] = facts; return true; }
        bool changed = false;
        for (auto it = in_[id].begin(); it != in_[id].end();) {
            const auto other = facts.find(it->first);
            if (other != facts.end() && other->second == it->second) { ++it; continue; }
            it = in_[id].erase(it);
            changed = true;
        }
        return changed;
    }

    Facts run(const IrBlock& block, u32 count) const {
        Facts registers = in_[block.id], temps;
        const auto read = [&](const Varnode& node, Fact* fact) {
            if (node.size != machine_.word) return false;
            if (node.isConstant()) { *fact = {Kind::kConstant, node.offset}; return true; }
            const Facts& from = node.isTemp() ? temps : registers;
            const auto found = node.isTemp() || node.isRegister() ? from.find(node.offset) : from.end();
            if (found == from.end()) return false;
            *fact = found->second;
            return true;
        };
        for (u32 i = 0; i < count; ++i) {
            const IrInsn& insn = function_.insns[block.firstInsn + i];
            if (insn.op == MintOp::kIntrinsic) { registers.clear(); temps.clear(); continue; }
            if (insn.op == MintOp::kCall || insn.op == MintOp::kCallInd) {
                for (auto it = registers.begin(); it != registers.end();)
                    it = std::count(machine_.saved.begin(), machine_.saved.end(), it->first) ? std::next(it) : registers.erase(it);
                continue;
            }
            if (!insn.dest.valid()) continue;
            Fact a, b, result;
            bool known = false;
            if (insn.op == MintOp::kCopy) {
                known = read(insn.a, &result);
            } else if ((insn.op == MintOp::kAdd || insn.op == MintOp::kSub) && read(insn.a, &a) && read(insn.b, &b)) {
                if (insn.op == MintOp::kAdd && a.kind == Kind::kConstant) std::swap(a, b);
                known = a.kind != Kind::kLink && b.kind == Kind::kConstant;
                result = {a.kind, wrapped(insn.op == MintOp::kAdd ? a.value + b.value : a.value - b.value)};
            } else if (insn.op == MintOp::kLoad && insn.dest.size == machine_.word && read(insn.a, &a)) {
                // Only the link register gives a meaning to a word reloaded from the frame.
                known = a.kind == Kind::kStack && below(a.value);
                result = {Kind::kLink, 0};
            }
            Facts& into = insn.dest.isTemp() ? temps : registers;
            if (insn.dest.isTemp()) into.erase(insn.dest.offset);
            else for (auto it = into.lower_bound(insn.dest.offset < machine_.word ? 0 : insn.dest.offset - machine_.word + 1);
                      it != into.end() && it->first < insn.dest.offset + insn.dest.size;) it = into.erase(it);
            if (known && insn.dest.size == machine_.word) into[insn.dest.offset] = result;
        }
        return registers;
    }

    const IrFunction& function_;
    const Machine& machine_;
    std::vector<Facts> in_;
    std::vector<u8> known_;
};

}  // namespace

unsigned lowerTailExits(IrFunction* function, const std::function<bool(Address)>& isEntry,
                        const std::function<bool(Address)>& keepsTailCall,
                        const std::function<i64(Address)>& removedArguments,
                        const std::function<bool(Address)>& throughPointer) {
    Machine machine;
    if (!machineFor(function->arch, &machine)) return 0;
    const u8 word = machine.word;
    const auto leaves = [&](const Varnode& target) {
        return target.isConstant() && target.offset != function->entry && isEntry(target.offset);
    };
    const auto last = [&](const IrBlock& block) -> const IrInsn* {
        return block.insnCount == 0 ? nullptr : &function->insns[block.firstInsn + block.insnCount - 1];
    };
    const auto direct = [&](const IrBlock& block) {
        const IrInsn* insn = last(block);
        return insn != nullptr && block.successors.empty() && leaves(insn->a) &&
               (insn->op == MintOp::kBranch || (insn->op == MintOp::kTailCall && !keepsTailCall(insn->a.offset)));
    };
    const auto computed = [&](const IrBlock& block) {
        const IrInsn* insn = last(block);
        return insn != nullptr && block.successors.empty() && insn->op == MintOp::kBranchInd && insn->switchCases.empty() &&
               throughPointer && throughPointer(insn->address);
    };
    // Only the taken side can leave: the other one is the next instruction.
    const auto conditional = [&](const IrBlock& block) {
        const IrInsn* insn = last(block);
        return insn != nullptr && block.successors.size() == 1 && insn->op == MintOp::kCondBranch && leaves(insn->b) &&
               block.successors[0] < function->blocks.size() && function->blocks[block.successors[0]].start != insn->b.offset;
    };
    // The code runs on into the next function. Behind a call that is no way: such a call does not come back.
    const auto runsOn = [&](const IrBlock& block) {
        const IrInsn* insn = last(block);
        return block.successors.empty() && leaves(Varnode::constant(static_cast<i64>(block.end), word)) &&
               (insn == nullptr || !(isTerminator(insn->op) || insn->op == MintOp::kCall || insn->op == MintOp::kCallInd));
    };
    if (std::none_of(function->blocks.begin(), function->blocks.end(),
                     [&](const IrBlock& block) { return direct(block) || computed(block) || conditional(block) || runsOn(block); })) return 0;
    Frames frames(*function, machine);
    if (!frames.solve()) return 0;
    unsigned changed = 0;
    std::vector<IrInsn> insns;
    insns.reserve(function->insns.size() + 16);
    const auto callAndReturn = [&](Address address, const Varnode& callee) {
        const auto add = [&](MintOp op, const Varnode& dest, const Varnode& a, const Varnode& b = {}) {
            IrInsn insn;
            insn.op = op; insn.dest = dest; insn.a = a; insn.b = b; insn.address = address;
            insns.push_back(insn);
        };
        const MintOp call = callee.isConstant() ? MintOp::kCall : MintOp::kCallInd;
        const Varnode target = Varnode::temp(function->tempCount++, word);
        if (machine.link != kNoAddress) {
            add(MintOp::kCopy, target, Varnode::reg(machine.link, word));
            add(call, {}, callee);
        } else {
            // The callee takes over this function's return address. Popped first, the call
            // stands where any call does: its stack arguments start at the stack pointer.
            const Varnode stack = Varnode::reg(machine.stack, word);
            add(MintOp::kLoad, target, stack);
            add(MintOp::kAdd, stack, stack, Varnode::constant(word, word));
            add(call, {}, callee);
            const i64 removed = call == MintOp::kCallInd ? (word == 4 ? -1 : 0) : removedArguments ? removedArguments(callee.offset) : 0;
            // Then nobody knows what this function takes off the stack either.
            if (removed < 0) insns.back().stackBehind = StackBehindCall::kAssumed;
            if (removed > 0) add(MintOp::kAdd, stack, stack, Varnode::constant(removed, word));
        }
        add(MintOp::kReturn, {}, target);
        ++changed;
    };
    struct Exit { u32 from; Address address; Varnode callee; };
    std::vector<Exit> exits;
    for (IrBlock& block : function->blocks) {
        const bool lowered = (direct(block) || computed(block)) && frames.leavesFrame(block);
        if (conditional(block) && frames.leavesFrame(block)) exits.push_back({block.id, last(block)->address, last(block)->b});
        const auto first = function->insns.begin() + block.firstInsn;
        const u32 start = static_cast<u32>(insns.size());
        insns.insert(insns.end(), first, first + block.insnCount);
        if (lowered) {
            const IrInsn branch = insns.back();
            insns.pop_back();
            callAndReturn(branch.address, branch.a);
        } else if (runsOn(block) && frames.leavesFrame(block, true)) {
            callAndReturn(block.insnCount == 0 ? block.start : insns.back().address, Varnode::constant(static_cast<i64>(block.end), word));
        }
        block.firstInsn = start;
        block.insnCount = static_cast<u32>(insns.size()) - start;
    }
    for (const Exit& exit : exits) {
        IrBlock block;
        block.id = static_cast<u32>(function->blocks.size());
        block.start = block.end = exit.callee.offset;  // Matched by address, like any taken side.
        block.firstInsn = static_cast<u32>(insns.size());
        callAndReturn(exit.address, exit.callee);
        block.insnCount = static_cast<u32>(insns.size()) - block.firstInsn;
        block.predecessors.push_back(exit.from);
        IrBlock& from = function->blocks[exit.from];
        from.successors.insert(from.successors.begin(), block.id);
        function->blocks.push_back(std::move(block));
    }
    function->insns = std::move(insns);
    return changed;
}

std::vector<Address> leavingJumps(const IrFunction& function, const std::vector<Address>& sites) {
    std::vector<Address> result;
    Machine machine;
    if (sites.empty() || !machineFor(function.arch, &machine)) return result;
    Frames frames(function, machine);
    if (!frames.solve()) return result;
    for (const IrBlock& block : function.blocks) {
        if (block.insnCount == 0) continue;
        const IrInsn& last = function.insns[block.firstInsn + block.insnCount - 1];
        if ((last.op == MintOp::kBranch || last.op == MintOp::kCondBranch || last.op == MintOp::kBranchInd) &&
            std::find(sites.begin(), sites.end(), last.address) != sites.end() && frames.leavesFrame(block)) result.push_back(last.address);
    }
    std::sort(result.begin(), result.end());
    result.erase(std::unique(result.begin(), result.end()), result.end());
    return result;
}

bool leavesFrame(const IrFunction& function, Address site) { return !leavingJumps(function, {site}).empty(); }

void bindImports(IrFunction* function, const std::function<Address(Address)>& importSlot) {
    Machine machine;
    if (!machineFor(function->arch, &machine)) return;
    for (const IrBlock& block : function->blocks) for (u32 i = 0; i < block.insnCount; ++i) {
        IrInsn& insn = function->insns[block.firstInsn + i];
        const bool jump = insn.op == MintOp::kBranchInd && block.successors.empty() && insn.switchCases.empty();
        if (insn.op != MintOp::kCallInd && !jump) continue;
        const Address slot = importSlot(insn.address);
        if (slot == kNoAddress) continue;
        function->computedTargets.insert_or_assign(insn.address, IrFunction::ComputedTarget{insn.a, true});
        insn.op = jump ? MintOp::kBranch : MintOp::kCall;
        insn.a = Varnode::constant(static_cast<i64>(slot), machine.word);
    }
}

void bindJumps(IrFunction* function, const std::function<Address(Address)>& target) {
    Machine machine;
    if (!machineFor(function->arch, &machine)) return;
    for (const IrBlock& block : function->blocks) {
        if (block.insnCount == 0 || !block.successors.empty()) continue;
        IrInsn& last = function->insns[block.firstInsn + block.insnCount - 1];
        const Address to = last.op == MintOp::kBranchInd && last.switchCases.empty() ? target(last.address) : kNoAddress;
        if (to == kNoAddress) continue;
        function->computedTargets.insert_or_assign(last.address, IrFunction::ComputedTarget{last.a, false});
        last.op = MintOp::kBranch;
        last.a = Varnode::constant(static_cast<i64>(to), machine.word);
    }
}

void unbindJumps(IrFunction* function) {
    auto& targets = function->computedTargets;
    if (targets.empty()) return;
    for (IrInsn& insn : function->insns) {
        const auto computed = insn.op == MintOp::kBranch ? targets.find(insn.address) : targets.end();
        if (computed == targets.end() || !computed->second.slot) continue;
        insn.op = MintOp::kBranchInd;
        insn.a = computed->second.value;
        targets.erase(computed);
    }
}

}  // namespace mint
