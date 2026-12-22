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
    u64 stack = 0, link = kNoAddress;
    std::vector<u64> saved;
};

Machine machineFor(Arch arch) {
    Machine machine;
    if (arch == Arch::kAArch64) {
        machine.stack = arm64::kSp;
        machine.link = arm64::kXn(30);
        for (unsigned n = 19; n <= 29; ++n) machine.saved.push_back(arm64::kXn(n));
    } else {
        machine.stack = x86::kRsp;
        machine.saved = {x86::kRbx, x86::kRbp, x86::kGpr(12), x86::kGpr(13), x86::kGpr(14), x86::kGpr(15)};
    }
    machine.saved.push_back(machine.stack);
    return machine;
}

class Frames {
public:
    explicit Frames(const IrFunction& function) : function_(function), machine_(machineFor(function.arch)) {}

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

    /// True when the frame is gone in front of the last instruction of `block`.
    bool leavesFrame(const IrBlock& block) const {
        if (block.insnCount == 0 || !known_[block.id]) return false;
        const Facts facts = run(block, block.insnCount - 1);
        const auto stack = facts.find(machine_.stack);
        if (stack == facts.end() || !(stack->second == Fact{Kind::kStack, 0})) return false;
        if (machine_.link == kNoAddress) return true;
        const auto link = facts.find(machine_.link);
        return link != facts.end() && link->second.kind == Kind::kLink;
    }

    const Machine& machine() const { return machine_; }

private:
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
            if (node.size != 8) return false;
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
                result = {a.kind, insn.op == MintOp::kAdd ? a.value + b.value : a.value - b.value};
            } else if (insn.op == MintOp::kLoad && insn.dest.size == 8 && read(insn.a, &a)) {
                // Only the link register gives a meaning to a word reloaded from the frame.
                known = a.kind == Kind::kStack && static_cast<i64>(a.value) < 0;
                result = {Kind::kLink, 0};
            }
            Facts& into = insn.dest.isTemp() ? temps : registers;
            if (insn.dest.isTemp()) into.erase(insn.dest.offset);
            else for (auto it = into.lower_bound(insn.dest.offset < 8 ? 0 : insn.dest.offset - 7);
                      it != into.end() && it->first < insn.dest.offset + insn.dest.size;) it = into.erase(it);
            if (known && insn.dest.size == 8) into[insn.dest.offset] = result;
        }
        return registers;
    }

    const IrFunction& function_;
    Machine machine_;
    std::vector<Facts> in_;
    std::vector<u8> known_;
};

}  // namespace

unsigned lowerTailExits(IrFunction* function, const std::function<bool(Address)>& isEntry,
                        const std::function<bool(Address)>& keepsTailCall) {
    if (function->arch != Arch::kAArch64 && function->arch != Arch::kX86_64) return 0;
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
    // Only the taken side can leave: the other one is the next instruction.
    const auto conditional = [&](const IrBlock& block) {
        const IrInsn* insn = last(block);
        return insn != nullptr && block.successors.size() == 1 && insn->op == MintOp::kCondBranch && leaves(insn->b) &&
               block.successors[0] < function->blocks.size() && function->blocks[block.successors[0]].start != insn->b.offset;
    };
    if (std::none_of(function->blocks.begin(), function->blocks.end(),
                     [&](const IrBlock& block) { return direct(block) || conditional(block); })) return 0;
    Frames frames(*function);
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
        const Varnode target = Varnode::temp(function->tempCount++, 8);
        if (frames.machine().link != kNoAddress) {
            add(MintOp::kCopy, target, Varnode::reg(frames.machine().link, 8));
            add(MintOp::kCall, {}, callee);
        } else {
            // The callee takes over this function's return address. Popped first, the call
            // stands where any call does: its stack arguments start at the stack pointer.
            const Varnode stack = Varnode::reg(frames.machine().stack, 8);
            add(MintOp::kLoad, target, stack);
            add(MintOp::kAdd, stack, stack, Varnode::constant(8, 8));
            add(MintOp::kCall, {}, callee);
        }
        add(MintOp::kReturn, {}, target);
        ++changed;
    };
    struct Exit { u32 from; Address address; Varnode callee; };
    std::vector<Exit> exits;
    for (IrBlock& block : function->blocks) {
        const bool lowered = direct(block) && frames.leavesFrame(block);
        if (conditional(block) && frames.leavesFrame(block)) exits.push_back({block.id, last(block)->address, last(block)->b});
        const auto first = function->insns.begin() + block.firstInsn;
        const u32 start = static_cast<u32>(insns.size());
        insns.insert(insns.end(), first, first + block.insnCount);
        if (lowered) {
            const IrInsn branch = insns.back();
            insns.pop_back();
            callAndReturn(branch.address, branch.a);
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

}  // namespace mint
