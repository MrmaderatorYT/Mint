#pragma once
// Programs whose pointers have a known layout, and the recovery of layouts for one function of
// such a program. Shared by the rules for layouts that cross calls and by their random check.
#include "memory_fixture.h"
#include "mint/ir/interprocedural_types.h"
#include "mint/ir/normalize.h"
#include "mint/ir/tail_exits.h"
#include "mint/ssa/ssa_builder.h"
#include <algorithm>
#include <cstdlib>
#include <functional>
#include <map>
#include <stdexcept>
#include <string>

namespace mint::fixture {

inline void need(bool yes, const std::string& what) { if (!yes) throw std::runtime_error(what); }

// Functions lie far enough apart for the 0x1000 bytes that the fixture gives a block.
enum : Address { kRoot = 0x20000, kCallee = 0x60000, kOther = 0xa0000, kCallers = 0x100000, kStep = 0x20000, kGlobal = 0x40000000 };

class Body : public Writer {
public:
    explicit Body(const Abi& abi, Address entry = kRoot, u64 alignment = 0) : Writer(abi, entry) {
        block();
        enterFrame(static_cast<i64>(abi.shadow) + 32 * abi.width, alignment);
    }
    const Abi& abi() const { return abi_; }
    u8 width() const { return w_; }
    // Before a call can change the registers.
    void take(size_t count) { for (size_t n = 0; n < count; ++n) given.push_back(parameter(n)); }
    std::vector<Varnode> given;
    // Two words each, above the area of outgoing arguments.
    Varnode slot(unsigned n) { return local(static_cast<i64>(abi_.shadow) + (16 + 2 * static_cast<i64>(n)) * w_); }
    Varnode unknown(u8 size = 0) { return load(constant(kGlobal + 0x100), size); }
    // An object that nobody else speaks about.
    Varnode object(unsigned n = 0) { return load(constant(kGlobal + n * w_)); }
    // A value that is computed, not copied.
    Varnode computed(u8 size) { const Varnode value = temp(size); op(MintOp::kMul, value, unknown(size), constant(3, size)); return value; }
    void read(Varnode at, i64 offset, u8 size = 0) { load(plus(at, offset), size); }
    void write(Varnode at, i64 offset, u8 size = 0) { store(plus(at, offset), computed(size ? size : w_)); }
    void zero(Varnode at, i64 offset, u8 size = 0) { store(plus(at, offset), constant(0, size)); }
    // The same with a number that takes two instructions to write.
    void preset(Varnode at, i64 offset, u8 size) { const Varnode low = copy(constant(8, size)), value = temp(size); op(MintOp::kOr, value, low, constant(0x100, size)); store(plus(at, offset), value); }
    // Sets one bit of what lies at `from`.
    void mark(Varnode at, i64 offset, u8 size, i64 from) { const Varnode value = temp(size); op(MintOp::kOr, value, load(plus(at, from), size), constant(2, size)); store(plus(at, offset), value); }
    // The same with bits nobody knows.
    void change(Varnode at, i64 offset, u8 size) { const Varnode value = temp(size); op(MintOp::kOr, value, load(plus(at, offset), size), unknown(size)); store(plus(at, offset), value); }
    // Through one half of a register for vectors. Only for architectures with 64-bit pointers.
    Varnode vector(Varnode value) { const Varnode wide = Varnode::reg(abi_.arch == Arch::kAArch64 ? arm64::kV0 : x86::kXmm0, 16), low = temp(8); op(MintOp::kZeroExt, wide, value); op(MintOp::kTrunc, low, wide); return low; }
    void copyField(Varnode at, i64 offset, u8 size) { store(constant(kGlobal + 0x200), load(plus(at, offset), size)); }
    // The field is used as an address, or as a number with a fraction.
    void follow(Varnode at, i64 offset) { load(load(plus(at, offset))); }
    void real(Varnode at, i64 offset, u8 size) { const Varnode value = temp(size); op(MintOp::kFloatAdd, value, unknown(size), unknown(size)); store(plus(at, offset), value); }
    void ratio(Varnode at, i64 offset, u8 size) { const Varnode value = temp(size); op(MintOp::kDivS, value, computed(size), constant(3, size)); store(plus(at, offset), value); }
    void share(Varnode at, i64 offset, u8 size) { const Varnode value = temp(size); op(MintOp::kFloatToIntU, value, unknown(size)); store(plus(at, offset), value); }
    Varnode condition() { const Varnode bit = temp(1); op(MintOp::kNotEqual, bit, unknown(), constant(0)); return bit; }
    void either(const std::function<void()>& one, const std::function<void()>& other) {
        const Varnode bit = condition();
        const u32 yes = reserve(), no = reserve(), after = reserve();
        branch(bit, yes, no);
        enter(yes); one(); jump(after);
        enter(no); other(); jump(after);
        enter(after);
    }
    void repeat(const std::function<void()>& round) {
        const u32 head = reserve(), body = reserve(), after = reserve();
        jump(head);
        enter(head); branch(condition(), body, after);
        enter(body); round(); jump(head);
        enter(after);
    }
    void give(Varnode value) { op(MintOp::kCopy, reg(abi_.result), value); gave_ = true; }
    void give(Varnode value, const std::function<void()>& unless) { give(value); either(unless, [] {}); }
    // One way out. The others still have to say what they return.
    void leave(Varnode value) { const bool gave = gave_; give(value); restore(); leaveFrame(); gave_ = gave; }
    // Returns here, on one of two ways.
    void leaveWith(const std::function<Varnode()>& early) {
        const Varnode bit = condition();
        const u32 out = reserve(), on = reserve();
        branch(bit, out, on);
        enter(out); leave(early());
        enter(on);
    }
    // A call with a handler for what it throws. The handler ends the function. Returns where the call is.
    Address guard(Address target, const std::vector<Varnode>& values, const std::function<void()>& handler) {
        invoke(target, values);
        const Address call = last();
        const u32 pad = reserve(), on = reserve();
        pads_.push_back({current_, pad}); successors_[current_] = {on};
        enter(pad); op(MintOp::kUndefined, reg(abi_.result)); handler();
        enter(on);
        return call;
    }
    void choose(Varnode dest, Varnode yes, Varnode no) { const Varnode bit = condition(); op(MintOp::kSelect, dest, bit, yes); code_[current_].back().c = no; }
    // A function that calls others before it hands over its return address has to keep it.
    void keepLink() { if (!abi_.x86) keep(reg(link()), 4); }
    // Puts a register aside. It comes back on every way out.
    Varnode keep(Varnode held, unsigned n) { store(slot(n), held); kept_.push_back({held, n}); return held; }
    // The same arguments go on to another function that returns in place of this one.
    void tail(Address target) {
        restore();
        op(MintOp::kAdd, sp(), sp(), constant(static_cast<u64>(frame_)));
        op(MintOp::kBranch, {}, constant(target)); tails_.push_back(target);
    }
    // One that is known to be such a jump already and stays one. Only on 64-bit x86.
    void transfer(Address target) { restore(); op(MintOp::kAdd, sp(), sp(), constant(static_cast<u64>(frame_))); op(MintOp::kTailCall, {}, constant(target)); }
    // The same with arguments of its own. They have to fit into registers.
    void leaveFor(Address target, const std::vector<Varnode>& values) {
        std::vector<Varnode> held;
        for (const Varnode& value : values) held.push_back(copy(value));
        for (size_t n = 0; n < values.size(); ++n) op(MintOp::kCopy, reg(abi_.arguments.at(n)), held[n]);
        tail(target);
    }
    // One way out of the body that nobody can follow.
    void escape() {
        const Varnode bit = condition(), target = unknown();
        const u32 out = reserve(), on = reserve();
        branch(bit, out, on);
        enter(out); restore(); op(MintOp::kAdd, sp(), sp(), constant(static_cast<u64>(frame_))); op(MintOp::kBranchInd, {}, target);
        enter(on);
    }
    std::shared_ptr<const SsaFunction> finish(bool close = true) {
        // What was left in the result register would be a result.
        if (close && !gave_) give(constant(0));
        if (close) { restore(); leaveFrame(); }
        IrFunction ir = write_();
        const auto problems = ir.verify();
        need(problems.empty(), "the fixture is valid IR: " + (problems.empty() ? "" : problems.front()));
        const auto known = [&](Address target) { return std::count(tails_.begin(), tails_.end(), target) != 0; };
        need(lowerTailExits(&ir, known, [](Address) { return false; }) == tails_.size(), "every jump to a function becomes a call");
        normalizeRegisterAccesses(&ir);
        auto ssa = std::make_shared<SsaFunction>();
        need(buildSsa(ir, ssa.get()).ok() && ssa->verify().empty(), "the fixture has a valid SSA form");
        return ssa;
    }

private:
    std::vector<Address> tails_;
    std::vector<std::pair<Varnode, unsigned>> kept_;
    bool gave_ = false;
    void restore() { for (const auto& held : kept_) op(MintOp::kCopy, held.first, load(slot(held.second))); }
    u64 link() const { return abi_.arch == Arch::kAArch64 ? arm64::kXn(30) : abi_.arch == Arch::kRiscV64 || abi_.arch == Arch::kRiscV32 ? riscv::kXn(1) : arm32::kRn(14); }
    IrFunction write_() const { return Writer::write(); }
};
struct Program {
    explicit Program(const Abi& a) : abi(a) {}
    const Abi& abi;
    std::map<Address, std::shared_ptr<const SsaFunction>> bodies;
    std::map<Address, UserPrototype> prototypes;
    std::map<Address, std::vector<Address>> callers;
    InterproceduralTypeOptions limits;
    // Always the same object for one function: results that are kept are told apart by it.
    mutable std::map<Address, std::shared_ptr<const MemoryContract>> contracts;
    std::shared_ptr<const MemoryContract> contract(Address target) const {
        auto& known = contracts[target];
        if (!known) known = contractFor(target, abi.width);
        return known;
    }
    void add(Address entry, size_t parameters, const std::function<void(Body&)>& write, bool close = true) {
        Body body(abi, entry);
        body.take(parameters); write(body);
        bodies[entry] = body.finish(close);
    }
    void declare(Address entry, const std::string& text) { need(parseUserPrototype(text, &prototypes[entry]).ok(), "the declaration parses"); }
};
inline std::string text(const std::vector<RecoveredField>& fields) {
    std::string out;
    for (const auto& field : fields) out += (out.empty() ? "" : " ") + std::to_string(field.offset) + ":" + std::to_string(field.width);
    return out;
}
struct Answer {
    std::shared_ptr<const SsaFunction> function;
    MemoryAnalysis memory;
    TypeRecovery types;
    SsaId parameter(size_t n) const { return memory.parameters.at(n); }
    // The object that the n-th call returned.
    SsaId result(size_t n = 0) const { return memory.values.at(memory.inputs.at(n).result).base; }
    const RecoveredStruct* layout(SsaId base) const {
        const auto found = std::find_if(types.structs.begin(), types.structs.end(), [&](const auto& item) { return item.base == base; });
        return found == types.structs.end() ? nullptr : &*found;
    }
    std::string fields(SsaId base) const { const auto* found = layout(base); return found ? text(found->fields) : ""; }
    bool conflict(SsaId base) const { return std::count(types.conflictingLayouts.begin(), types.conflictingLayouts.end(), base) != 0; }
    size_t evidence(TypeCallEvidence::Kind kind) const { return static_cast<size_t>(std::count_if(types.callEvidence.begin(), types.callEvidence.end(), [&](const auto& item) { return item.kind == kind; })); }
};
inline Answer recover(const Program& program, Address entry = kRoot, CalleeCache* cache = nullptr) {
    Answer answer;
    answer.function = program.bodies.at(entry);
    const auto find = [&](Address at) -> std::shared_ptr<const SsaFunction> { const auto found = program.bodies.find(at); return found == program.bodies.end() ? nullptr : found->second; };
    std::map<Address, MemoryBody> bodies;
    InterproceduralTypeOptions options = program.limits;
    options.model.convention = true;
    options.model.functions = find;
    options.model.contracts = [&](Address target, bool slot) { return slot ? nullptr : program.contract(target); };
    options.model.cache = cache;
    MemoryAnalysisOptions model = options.model;
    model.bodies = &bodies;
    const Status modeled = analyzeMemory(*answer.function, &answer.memory, model);
    need(modeled.ok() && answer.memory.convention, "the convention model applies: " + modeled.toString());
    options.bodies = &bodies;
    options.callers = [&](Address at) { const auto found = program.callers.find(at); return found == program.callers.end() ? std::vector<Address>{} : found->second; };
    options.prototypes = [&](Address at) { const auto found = program.prototypes.find(at); return found == program.prototypes.end() ? UserPrototype{} : found->second; };
    const std::string before = answer.memory.toText(*answer.function);
    const Status recovered = recoverInterproceduralTypes(*answer.function, &answer.types, &answer.memory, find, options);
    need(recovered.ok(), "the recovery succeeds: " + recovered.toString());
    need(answer.memory.matches(*answer.function) && answer.memory.toText(*answer.function) == before, "a layout adds nothing to the memory analysis");
    for (const auto& layout : answer.types.structs) need(layout.fields.size() >= 2 && std::is_sorted(layout.fields.begin(), layout.fields.end(), [](const auto& a, const auto& b) { return a.offset < b.offset; }), "a layout has several fields in order");
    return answer;
}

}  // namespace mint::fixture
