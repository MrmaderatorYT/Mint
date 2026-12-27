#include "mint/analysis/kept_registers.h"

#include <algorithm>
#include <map>
#include <set>
#include <tuple>

#include "mint/analysis/abi_model.h"
#include "mint/ir/registers.h"

namespace mint {
namespace {

constexpr size_t kMaxFunctions = 64;  // Functions one question is followed through.

/// The scratch registers of one convention, and which of them an operand touches.
class Units {
public:
    explicit Units(const IrFunction& function) : units_(abiCallerSavedRegisters(function.arch, function.windowsAbi)) {}
    bool valid() const { return !units_.empty() && units_.size() <= 64; }
    u64 all() const { return units_.size() >= 64 ? ~u64{0} : (u64{1} << units_.size()) - 1; }
    u64 touched(const Varnode& operand) const {
        if (!operand.isRegister()) return 0;
        u64 mask = 0;
        for (size_t n = 0; n < units_.size(); ++n)
            if (operand.offset < units_[n].offset + units_[n].size && units_[n].offset < operand.offset + operand.size) mask |= u64{1} << n;
        return mask;
    }
    /// What the instruction reads. A register that it only fills is not read.
    u64 read(const IrFunction& function, u32 index) const {
        const IrInsn& insn = function.insns[index];
        if ((fillsRegister(insn.op) && insn.a == insn.b) || filled(function, index)) return 0;
        u64 mask = 0;
        for (unsigned slot = 0; slot < 3 + insn.callInputs.size(); ++slot) mask |= touched(insn.source(slot));
        return mask;
    }

private:
    /// It takes the lower half of a register for `xor edi, edi`, which takes it twice and fills the register.
    static bool filled(const IrFunction& function, u32 index) {
        const auto half = [&](u32 n) { return n < function.insns.size() && function.insns[n].op == MintOp::kTrunc && function.insns[n].address == function.insns[index].address; };
        if (!half(index)) return false;
        const u32 first = index != 0 && half(index - 1) ? index - 1 : index;
        if (!half(first + 1) || first + 2 >= function.insns.size()) return false;
        const IrInsn &one = function.insns[first], &other = function.insns[first + 1], &fills = function.insns[first + 2];
        return fillsRegister(fills.op) && one.a == other.a && fills.a == one.dest && fills.b == other.dest;
    }

    std::vector<Varnode> units_;
};

/// The registers a caller passes arguments in, unless both sides agreed on something else.
u64 argumentRegisters(const IrFunction& function, const Units& units) {
    std::string convention = "windows64";
    std::vector<AbiSlotLayout> slots;
    u64 out = 0;
    if (!(function.windowsAbi && function.arch == Arch::kX86_64) && !defaultAbiConvention(function.arch, &convention).ok()) return out;
    for (const auto& table : {abiArgumentSlots, abiFloatingSlots})
        if (table(function.arch, convention, &slots).ok())
            for (const AbiSlotLayout& slot : slots) if (slot.kind == AbiStorageKind::kRegister) out |= units.touched(Varnode::reg(slot.offset, slot.width));
    return out;
}

/// True when one of `functions` passes an argument of its caller in `registers` on to code that needs it.
bool passesOn(const std::set<Address>& functions, u64 registers, const std::function<RegisterEffects(Address)>& effects) {
    std::map<Address, u64> asked;
    std::vector<RegisterEffects::Passed> pending;
    const auto add = [&](Address function, u64 wanted) {
        for (const auto& call : effects(function).passed) if ((call.registers & wanted) != 0) pending.push_back({call.callee, call.registers & wanted});
    };
    for (Address function : functions) add(function, registers);
    while (!pending.empty()) {
        const auto [callee, wanted] = pending.back();
        pending.pop_back();
        u64& before = asked[callee];
        const u64 fresh = wanted & ~before;
        before |= wanted;
        if (fresh == 0) continue;
        if (asked.size() > kMaxFunctions) return false;
        if ((effects(callee).needed & fresh) != 0) return true;
        add(callee, fresh);
    }
    return false;
}

bool stays(const IrFunction& function, const IrBlock& block, u64 target) {
    return std::any_of(block.successors.begin(), block.successors.end(), [&](u32 next) {
        return next < function.blocks.size() && function.blocks[next].start == target;
    });
}

}  // namespace

RegisterEffects registerEffects(const IrFunction& function) {
    RegisterEffects out;
    const Units units(function);
    const auto& blocks = function.blocks;
    if (!units.valid() || blocks.empty()) return out;

    std::vector<u8> reached(blocks.size(), 0), returns(blocks.size(), 0);
    std::vector<std::vector<u32>> previous(blocks.size());
    std::vector<u32> pending{0};
    reached[0] = 1;
    while (!pending.empty()) {
        const u32 at = pending.back();
        pending.pop_back();
        const auto go = [&](u32 next) {
            if (next >= blocks.size()) return;
            previous[next].push_back(at);
            if (!reached[next]) reached[next] = 1, pending.push_back(next);
        };
        for (u32 next : blocks[at].successors) go(next);
        for (const ExceptionCfgEdge& edge : blocks[at].exceptionSuccessors) go(edge.target);
    }
    // Where the function is left. A block can end in a jump to code that is another function, or run on into it.
    const auto exits = [&](const IrBlock& block, const auto& leave) {
        const Varnode next = Varnode::constant(block.end, 8);
        if (block.successors.empty() && block.insnCount != 0 && runsOn(function.insns[block.firstInsn + block.insnCount - 1].op)) leave(&next);
        for (u32 n = block.firstInsn; n < block.firstInsn + block.insnCount; ++n) {
            const IrInsn& insn = function.insns[n];
            if (insn.op == MintOp::kReturn) leave(nullptr);
            if (insn.op == MintOp::kTailCall) leave(&insn.a);
            if (insn.op == MintOp::kBranchInd && !insn.targetsProven) leave(&insn.a);
            if (insn.op == MintOp::kBranch && (!insn.a.isConstant() || !stays(function, block, insn.a.offset))) leave(&insn.a);
            if (insn.op == MintOp::kCondBranch && (!insn.b.isConstant() || !stays(function, block, insn.b.offset))) leave(&insn.b);
        }
    };
    for (u32 at = 0; at < blocks.size(); ++at)
        if (reached[at]) exits(blocks[at], [&](const Varnode*) { if (!returns[at]) returns[at] = 1, pending.push_back(at); });
    while (!pending.empty()) {
        const u32 at = pending.back();
        pending.pop_back();
        for (u32 from : previous[at]) if (!returns[from]) returns[from] = 1, pending.push_back(from);
    }

    out.written = out.read = 0;
    out.acts = false;
    const auto unknown = [&] { out.written = out.read = ~u64{0}; out.acts = true; };
    for (u32 at = 0; at < blocks.size(); ++at) {
        if (!reached[at]) continue;
        if (!returns[at]) { out.stops = true; continue; }
        const IrBlock& block = blocks[at];
        for (u32 n = block.firstInsn; n < block.firstInsn + block.insnCount; ++n) {
            const IrInsn& insn = function.insns[n];
            out.written |= units.touched(insn.dest);
            out.read |= units.read(function, n);
            if (insn.op == MintOp::kCall && insn.a.isConstant()) out.callees.push_back(insn.a.offset);
            else if (insn.op == MintOp::kCall || insn.op == MintOp::kCallInd || insn.op == MintOp::kIntrinsic) unknown();
            else if (hasSideEffect(insn.op) && !isTerminator(insn.op)) out.acts = true;
        }
        exits(block, [&](const Varnode* target) {
            if (target == nullptr) return;
            if (target->isConstant()) out.callees.push_back(target->offset);
            else unknown();
        });
    }
    std::sort(out.callees.begin(), out.callees.end());
    out.callees.erase(std::unique(out.callees.begin(), out.callees.end()), out.callees.end());

    // Argument registers that still hold what the caller put there, on some way to the block.
    std::vector<u64> untouched(blocks.size(), 0);
    const auto run = [&](u32 at, bool note) {
        const IrBlock& block = blocks[at];
        u64 left = untouched[at];
        for (u32 n = block.firstInsn; n < block.firstInsn + block.insnCount && left != 0; ++n) {
            const IrInsn& insn = function.insns[n];
            if (note) {
                out.needed |= units.read(function, n) & left;
                if (insn.op == MintOp::kCall && insn.a.isConstant()) out.passed.push_back({insn.a.offset, left});
            }
            const bool open = insn.op == MintOp::kCall || insn.op == MintOp::kCallInd || insn.op == MintOp::kIntrinsic;
            left = open ? 0 : left & ~units.touched(insn.dest);
        }
        if (note && left != 0) exits(block, [&](const Varnode* target) { if (target != nullptr && target->isConstant()) out.passed.push_back({target->offset, left}); });
        return left;
    };
    untouched[0] = argumentRegisters(function, units);
    pending.push_back(0);
    while (!pending.empty()) {
        const u32 at = pending.back();
        pending.pop_back();
        const u64 left = run(at, false);
        const auto go = [&](u32 next) { if (next < blocks.size() && (left & ~untouched[next]) != 0) untouched[next] |= left, pending.push_back(next); };
        for (u32 next : blocks[at].successors) go(next);
        for (const ExceptionCfgEdge& edge : blocks[at].exceptionSuccessors) go(edge.target);
    }
    for (u32 at = 0; at < blocks.size(); ++at) if (reached[at]) run(at, true);
    return out;
}

CallEffect resolveCallEffect(Address function, u64 always, u64 ifCheck, const std::function<RegisterEffects(Address)>& effects) {
    std::set<Address> seen{function};
    std::vector<Address> pending{function};
    bool acts = false, stops = false;
    u64 unread = ifCheck;
    // A function that calls itself keeps what everything else in it keeps.
    while (!pending.empty() && (always | unread) != 0) {
        const RegisterEffects known = effects(pending.back());
        pending.pop_back();
        acts |= known.acts;
        stops |= known.stops;
        always &= ~known.written;
        unread &= ~(known.written | known.read);
        for (Address callee : known.callees) if (seen.insert(callee).second) pending.push_back(callee);
        if (seen.size() > kMaxFunctions) return {};
    }
    if ((always | unread) == 0) return {};
    if (acts || !stops) return {always, false, unread};
    // What it passes on to the code that ends the program was put there for the call.
    return {always | unread, !passesOn(seen, unread, effects), 0};
}

void bindKeptRegisters(IrFunction* function, const std::vector<Varnode>& returned, const CalleeRegisters& callees) {
    const Units units(*function);
    auto& blocks = function->blocks;
    if (!units.valid() || !callees.effect || std::none_of(function->insns.begin(), function->insns.end(), [](const IrInsn& insn) { return insn.op == MintOp::kCall; })) return;
    const auto mask = [&](const std::vector<Varnode>& registers) {
        u64 all = 0;
        for (const Varnode& unit : registers) all |= units.touched(unit);
        return all;
    };
    const u64 own = mask(returned);
    struct Callee { u64 arguments = 0, results = 0; };
    std::map<Address, Callee> known;
    for (const IrInsn& insn : function->insns) {
        if (insn.op != MintOp::kCall || !insn.a.isConstant()) continue;
        const auto [callee, added] = known.try_emplace(insn.a.offset);
        if (added && callees.arguments) callee->second.arguments = mask(callees.arguments(insn.a.offset));
        if (added && callees.results) callee->second.results = mask(callees.results(insn.a.offset));
    }

    // What is read later on, before something else is written there: by the function, and by its caller.
    struct Live { u64 read = 0, returned = 0; };
    std::vector<Live> entry(blocks.size());
    const auto walk = [&](u32 at, const auto& call) {
        const IrBlock& block = blocks[at];
        Live live;
        for (u32 next : block.successors) if (next < blocks.size()) live.read |= entry[next].read, live.returned |= entry[next].returned;
        for (const ExceptionCfgEdge& edge : block.exceptionSuccessors) if (edge.target < blocks.size()) live.read |= entry[edge.target].read, live.returned |= entry[edge.target].returned;
        for (u32 n = block.firstInsn + block.insnCount; n > block.firstInsn; --n) {
            IrInsn& insn = function->insns[n - 1];
            u64 lost = units.touched(insn.dest);
            if (insn.op == MintOp::kCallInd || insn.op == MintOp::kIntrinsic) lost = units.all();
            if (insn.op == MintOp::kCall) {
                call(block, &insn, live);
                lost |= units.all() & ~insn.kept;
            }
            live.read &= ~lost;
            live.returned &= ~lost;
            if (insn.op == MintOp::kReturn) live.returned |= own;
            live.read |= units.read(*function, n - 1);
            if (insn.op == MintOp::kCall && insn.a.isConstant()) live.read |= known[insn.a.offset].arguments;
        }
        const bool changed = live.read != entry[at].read || live.returned != entry[at].returned;
        entry[at] = live;
        return changed;
    };
    const auto settle = [&] {
        for (Live& live : entry) live = {};
        for (bool changed = true; changed;) {
            changed = false;
            for (u32 at = static_cast<u32>(blocks.size()); at > 0; --at) changed |= walk(at - 1, [](const IrBlock&, IrInsn*, const Live&) {});
        }
    };
    // A register that one call keeps can have come through the call in front of it as well.
    std::map<std::tuple<Address, u64, u64>, CallEffect> answers;
    for (bool found = true; found;) {
        found = false;
        settle();
        for (u32 at = 0; at < blocks.size(); ++at) {
            const Live before = entry[at];
            walk(at, [&](const IrBlock& block, IrInsn* insn, const Live& live) {
                if (!insn->a.isConstant()) return;
                // Where the callee returns something, the code behind the call gets that. The unwinder restores none of
                // these registers, so nothing in one is left for the code that it goes to.
                u64 lost = insn->kept | known[insn->a.offset].results;
                for (const ExceptionCfgEdge& edge : block.exceptionSuccessors) if (edge.target < blocks.size()) lost |= entry[edge.target].read | entry[edge.target].returned;
                const u64 always = live.read & ~lost, ifCheck = live.returned & ~lost;
                if ((always | ifCheck) == 0) return;
                const auto [answer, added] = answers.try_emplace({insn->a.offset, always, ifCheck});
                if (added) answer->second = callees.effect(insn->a.offset, always, ifCheck);
                // A result can wait for the return while another function runs.
                const u64 kept = answer->second.kept | answer->second.unread;
                if (kept == 0) return;
                insn->kept |= kept;
                insn->checks = answer->second.checks;
                found = true;
            });
            entry[at] = before;
        }
    }
}

u64 keptRegisterBit(Arch arch, bool windowsAbi, const Varnode& unit) {
    const std::vector<Varnode> units = abiCallerSavedRegisters(arch, windowsAbi);
    const size_t index = static_cast<size_t>(std::find(units.begin(), units.end(), unit) - units.begin());
    return index < std::min<size_t>(units.size(), 64) ? u64{1} << index : 0;
}

}  // namespace mint
