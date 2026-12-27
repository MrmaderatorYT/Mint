// Rules of the convention model, one small function per case, for every described calling
// convention. Each case states what the strict analysis proves and what the model adds.
#include "memory_fixture.h"
#include "mint/ir/memory_analysis.h"
#include "mint/ir/normalize.h"
#include "mint/ssa/ssa_builder.h"
#include <algorithm>
#include <cstdlib>
#include <functional>
#include <iostream>
#include <map>
#include <set>
using namespace mint;
using namespace mint::fixture;
namespace {

unsigned checks = 0;
std::string context;
u64 alignment = 0;  // Of the stack pointer in every fixture.
void require(bool yes, const std::string& label) {
    ++checks;
    if (!yes) { std::cerr << "memory effects: " << context << ": " << label << '\n'; std::exit(1); }
}

// Extra contracts of single cases.
enum : Address { kScan = 0x910000, kTwice = 0x910100, kStop = 0x910200, kAllocateMany = 0x910300, kUnsized = 0x910400, kAppend = 0x910500, kNested = 0x2000, kInner = 0x60000, kThird = 0xa0000, kGlobal = 0x40000000 };
std::shared_ptr<const MemoryContract> contract(Address target, u8 width) {
    MemoryContract c;
    c.set = "fixture"; c.revision = 1;
    switch (target) {
        case kScan: c.arguments = 1; c.variadic = true; c.result = MemoryContract::Result::kScalar; break;
        case kTwice: c.returnsTwice = true; break;
        case kStop: c.arguments = 1; c.noReturn = true; c.captures = 1; break;
        case kAllocateMany: c.arguments = 2; c.result = MemoryContract::Result::kFresh; c.sizeArgument = 0; c.countArgument = 1; break;
        case kUnsized: c.arguments = 1; c.result = MemoryContract::Result::kFresh; break;
        case kAppend: c.arguments = 2; c.writes.push_back({0, MemoryContract::Extent::kUpward, 0, MemoryContract::kNoArgument}); c.result = MemoryContract::Result::kScalar; break;
        default: return contractFor(target, width);
    }
    return std::make_shared<MemoryContract>(c);
}

// The object whose bytes are watched. Its address is the parameter of every case.
enum class Object { kFrame, kArgument, kGlobal, kNew, kError };

class Case : public Writer {
public:
    // `silent`: a body that does not touch its parameters unless it is told to.
    explicit Case(const Abi& abi, Address entry = 0x1000, bool silent = false) : Writer(abi, entry) {
        block();
        enterFrame(static_cast<i64>(abi.shadow) + 24 * abi.width, alignment);
        for (size_t n = 0; n < 2 && !silent; ++n) given_.push_back(Writer::parameter(n));  // Before a call can change the registers.
    }
    Varnode parameter(size_t n) { return n < given_.size() ? given_[n] : Writer::parameter(n); }
    // Three slots above the area of outgoing arguments, with room for two words each.
    Varnode slot(unsigned n) { return local(static_cast<i64>(abi_.shadow) + (12 + 3 * static_cast<i64>(n)) * w_); }
    Varnode object(Object kind) {
        switch (kind) {
            case Object::kFrame: return slot(0);
            case Object::kArgument: return parameter(0);
            case Object::kGlobal: return constant(kGlobal);
            case Object::kNew: return call(kAllocate, {constant(4 * w_)});
            case Object::kError: return call(kErrno, {});
        }
        return {};
    }
    const Abi& abi() const { return abi_; }
    u8 width() const { return w_; }
    Address loaded(Varnode address, u8 size = 0) { load(address, size); return last(); }
    Address stored(Varnode address, Varnode value) { store(address, value); return last(); }
    Address called(Address target, const std::vector<Varnode>& values) { call(target, values); return code_[current_].size() > 1 ? last() - 2 : last(); }
    // The store whose bytes are followed, and the load that asks for them.
    Address watched = 0, asked = 0;
    void watch(Varnode address, u8 size = 0) { watched = stored(address, constant(5, size)); }
    void ask(Varnode address, u8 size = 0) { asked = loaded(address, size); }
    // A call without a word about its arguments, with the stack pointer moved down before it.
    void bare(Address target, i64 below = 0) {
        if (below) op(MintOp::kSub, sp(), sp(), constant(static_cast<u64>(below)));
        op(MintOp::kCall, {}, constant(target));
        if (below) op(MintOp::kAdd, sp(), sp(), constant(static_cast<u64>(below)));
    }
    // A call that hands on the incoming stack area: the stack pointer is where it was at entry.
    Varnode through(Address target, const std::vector<Varnode>& registers) {
        const Varnode held = copy(sp()), top = copy(incoming(0));
        for (size_t n = 0; n < registers.size() && n < abi_.arguments.size(); ++n) op(MintOp::kCopy, reg(abi_.arguments[n]), registers[n]);
        op(MintOp::kCopy, sp(), top);
        op(MintOp::kCall, {}, constant(target));
        const Varnode value = copy(reg(abi_.result));
        op(MintOp::kCopy, sp(), held);
        return value;
    }
    void give(Varnode value) { op(MintOp::kCopy, reg(abi_.result), value); }
    // A value nobody knows.
    Varnode unclear() {
        const Varnode bit = temp(1);
        op(MintOp::kNotEqual, bit, load(constant(0x40000000 + 0x200)), constant(0));
        return bit;
    }
    // One of two ways that lead to the same block.
    void fork(const std::function<void()>& one, const std::function<void()>& other, u32 to) {
        const u32 yes = reserve(), no = reserve();
        branch(unclear(), yes, no);
        enter(yes); one(); jump(to);
        enter(no); other(); jump(to);
    }
    void either(const std::function<void()>& one, const std::function<void()>& other) { const u32 after = reserve(); fork(one, other, after); enter(after); }
    // The same with a return at the end of either way.
    void split(const std::function<Varnode()>& one, const std::function<Varnode()>& other) {
        const u32 yes = reserve(), no = reserve();
        branch(unclear(), yes, no);
        enter(yes); give(one()); leaveFrame();
        enter(no); give(other());
    }
    // On one of two ways the body ends with a stack pointer nobody knows.
    void leap(bool jumps) {
        const u32 away = reserve(), on = reserve();
        const Varnode bit = temp(1), by = load(constant(0x40000000 + 0x208));
        op(MintOp::kNotEqual, bit, load(constant(0x40000000 + 0x200)), constant(0));
        branch(bit, away, on);
        enter(away); op(MintOp::kAdd, sp(), sp(), by);
        if (jumps) op(MintOp::kBranch, {}, constant(kOpaque)); else op(MintOp::kReturn, {}, constant(0x7000));
        enter(on);
    }
    // `one` or a global, through a variable on the stack.
    Varnode mixed(Varnode one) {
        const Varnode variable = slot(2);
        either([&] { store(variable, one); }, [&] { store(variable, constant(0x40000000 + 0x100)); });
        return load(variable);
    }
    void choose(Varnode dest, Varnode bit, Varnode yes, Varnode no) { op(MintOp::kSelect, dest, bit, yes); code_[current_].back().c = no; }
    void pad(u32 from, u32 to) { pads_.push_back({from, to}); }
    void falls(u32 to) { successors_[current_] = {to}; }
    std::shared_ptr<SsaFunction> finish(bool close = true, u64 removed = 0) {
        if (close) leaveFrame(removed);
        IrFunction ir = write();
        const auto problems = ir.verify();
        require(problems.empty(), "the fixture is valid IR: " + (problems.empty() ? "" : problems.front()));
        normalizeRegisterAccesses(&ir);
        auto ssa = std::make_shared<SsaFunction>();
        require(buildSsa(ir, ssa.get()).ok() && ssa->verify().empty(), "the fixture has a valid SSA form");
        return ssa;
    }

private:
    std::vector<Varnode> given_;
};

using Bodies = std::map<Address, std::shared_ptr<const SsaFunction>>;
struct Result {
    std::shared_ptr<const SsaFunction> function;
    MemoryAnalysis analysis;
    u32 at(Address address) const {
        for (u32 n = 0; n < function->insns.size(); ++n) if (function->insns[n].address == address) return n;
        return kNoValue;
    }
    const MemoryAccess& access(Address address) const { return analysis.accesses.at(analysis.accessByInstruction.at(at(address))); }
    // The load reads what this very store left.
    bool reads(Address load, Address store) const { const auto& a = access(load); return a.reachingStore != kNoValue && a.reachingStore == at(store); }
    const MemoryCallEffect& call(size_t n) const { return analysis.calls.at(n); }
};
MemoryAnalysisOptions options(const Abi& abi, const Bodies& bodies) {
    MemoryAnalysisOptions result;
    result.convention = true;
    result.functions = [&bodies](Address entry) -> std::shared_ptr<const SsaFunction> { const auto found = bodies.find(entry); return found == bodies.end() ? nullptr : found->second; };
    auto known = std::make_shared<std::map<Address, std::shared_ptr<const MemoryContract>>>();
    result.contracts = [known, width = abi.width](Address target, bool slot) { auto& c = (*known)[target]; if (!c && !slot) c = contract(target, width); return c; };
    return result;
}
Result run(const std::shared_ptr<const SsaFunction>& f, const MemoryAnalysisOptions& with) {
    Result result{f, {}};
    const Status status = analyzeMemory(*f, &result.analysis, with);
    require(status.ok() && result.analysis.matches(*f), "the analysis succeeds: " + status.toString());
    if (!result.analysis.convention) return result;
    // The model only adds to what the code proves.
    MemoryAnalysis strict;
    require(analyzeMemory(*f, &strict, with.functions).ok(), "the strict analysis succeeds");
    for (const MemoryAccess& access : result.analysis.accesses) {
        const auto known = [](const MemoryAccess& a) { return a.reachingStore != kNoValue || a.reachingPhi != kNoValue; };
        const MemoryAccess& proven = strict.accesses.at(strict.accessByInstruction.at(access.instruction));
        require(!known(proven) || known(access), "a proven fact is a fact of the model");
    }
    return result;
}
const Bodies kNoBodies;

// ---- A fact about one object, something that happens, and the fact afterwards ----

struct Expected { bool strict, model, proven = false; };  // `proven`: the model needs no assumption either.
using Event = std::function<void(Case&, Varnode object)>;
struct Row { const char* label; Object object; Expected expected; Event event; bool opaque = false; };  // `opaque`: calls code without a body or contract.

// A 32-bit x86 callee that nobody has seen may remove its arguments. The code around the call shows how many, or
// leaves one likely number, or nothing says where the stack pointer is behind it.
std::vector<StackBehindCall> behindCallees(const Abi& abi, bool opaque) {
    if (!opaque || abi.arch != Arch::kX86_32) return {StackBehindCall::kKnown};
    return {StackBehindCall::kKnown, StackBehindCall::kAssumed, StackBehindCall::kOpen};
}
const char* named(StackBehindCall behind) { return behind == StackBehindCall::kKnown ? "" : behind == StackBehindCall::kAssumed ? ", with a likely stack behind the call" : ", with an unknown stack behind the call"; }

void check(const Abi& abi, const Row& row, StackBehindCall behind, const Bodies& bodies) {
    context = std::string(abi.name) + (alignment ? ", rounded stack pointer, " : ", ") + row.label + named(behind);
    Case f(abi);
    f.behindUnknown = behind;
    const Varnode object = f.object(row.object);
    const u8 size = row.object == Object::kError ? 4 : abi.width;
    const Address store = f.stored(object, f.constant(5, size));
    row.event(f, object);
    const Address load = f.loaded(object, size);
    const auto ssa = f.finish();
    auto with = options(abi, bodies);
    const Result model = run(ssa, with);
    with.convention = false;
    const Result strict = run(ssa, with);
    require(!strict.analysis.convention && strict.analysis.assumedDependencies == 0, "the strict analysis assumes nothing");
    require(strict.reads(load, store) == row.expected.strict, row.expected.strict ? "the strict analysis proves the load" : "the strict analysis does not prove the load");
    if (behind == StackBehindCall::kOpen) {
        require(!model.analysis.convention && model.reads(load, store) == row.expected.strict, "a callee that may remove anything returns to the strict analysis");
        return;
    }
    require(model.analysis.convention, "the model applies");
    require(model.reads(load, store) == row.expected.model, row.expected.model ? "the model keeps the store" : "the model gives the store up");
    if (row.expected.model) require(model.access(load).assumed != (row.expected.strict || row.expected.proven), row.expected.strict || row.expected.proven ? "the fact rests on no assumption" : "the fact is marked as assumed");
}
void check(const Abi& abi, const Row& row, const Bodies& bodies = kNoBodies) {
    for (const StackBehindCall behind : behindCallees(abi, row.opaque)) check(abi, row, behind, bodies);
}
void rows(const Abi& abi) {
    const auto opaque = [](Case& f, std::vector<Varnode> values) { f.call(kOpaque, values); };
    const std::vector<Row> table{
        // Own frame.
        {"an unknown callee cannot name the frame", Object::kFrame, {false, true}, [&](Case& f, Varnode) { opaque(f, {f.constant(1)}); }, true},
        {"an unknown callee writes what it is shown", Object::kFrame, {false, false}, [&](Case& f, Varnode at) { opaque(f, {at}); }, true},
        {"any address inside the frame stands for the frame", Object::kFrame, {false, false}, [&](Case& f, Varnode) { opaque(f, {f.slot(2)}); }, true},
        {"an unknown callee keeps what it was shown", Object::kFrame, {false, false}, [&](Case& f, Varnode at) { f.call(kKeep, {at}); f.store(at, f.constant(6)); opaque(f, {}); f.store(f.slot(1), at); }, true},
        {"an address in a global is out", Object::kFrame, {false, false}, [&](Case& f, Varnode at) { f.store(f.constant(kGlobal + 64), at); opaque(f, {}); }, true},
        {"an address behind an argument is out", Object::kFrame, {false, false}, [&](Case& f, Varnode at) { f.store(f.parameter(0), at); opaque(f, {}); }, true},
        {"an address put aside in the frame is not out", Object::kFrame, {false, true}, [&](Case& f, Varnode at) { f.store(f.slot(1), at); opaque(f, {f.constant(1)}); f.load(f.slot(1)); }, true},
        {"an address that nobody reads back, from a later round of a loop", Object::kNew, {false, false}, [&](Case& f, Varnode at) {
            const Varnode carried = f.reg(f.abi().saved[0]);
            f.store(f.slot(2), carried);
            f.op(MintOp::kCopy, carried, f.constant(kGlobal));
            const u32 again = f.reserve(), after = f.reserve();
            f.jump(again);
            f.enter(again);
            f.store(f.slot(1), carried); opaque(f, {f.constant(1)}); f.op(MintOp::kCopy, carried, f.plus(at, 0));
            f.branch(f.unclear(), again, after);
            f.enter(after);
            f.op(MintOp::kCopy, carried, f.load(f.slot(2))); }, true},
        {"an address nobody reads back may be an argument on the stack", Object::kFrame, {false, false}, [&](Case& f, Varnode at) { f.store(f.slot(1), at); opaque(f, {f.constant(1)}); }, true},
        {"an address in half a register is still an address", Object::kFrame, {false, false}, [&](Case& f, Varnode at) {
            const Varnode low = f.temp(f.width() / 2), back = f.temp(); f.op(MintOp::kTrunc, low, at); f.op(MintOp::kZeroExt, back, low); opaque(f, {back}); }, true},
        {"a comparison result is not an address", Object::kFrame, {false, true}, [&](Case& f, Varnode at) {
            const Varnode bit = f.temp(1), whole = f.temp(); f.op(MintOp::kNotEqual, bit, at, f.constant(0)); f.op(MintOp::kZeroExt, whole, bit); opaque(f, {whole}); }, true},
        {"an address that went through a register of the x87 is still an address", Object::kFrame, {false, false}, [&](Case& f, Varnode at) {
            const Varnode number = f.temp(x86::kStSize), back = f.temp(); f.op(MintOp::kIntToFloat, number, at); f.op(MintOp::kFloatToInt, back, number); opaque(f, {back}); }, true},
        {"a number calculated from it is not", Object::kFrame, {false, true}, [&](Case& f, Varnode at) {
            const Varnode number = f.temp(x86::kStSize), sum = f.temp(x86::kStSize), back = f.temp();
            f.op(MintOp::kIntToFloat, number, at); f.op(MintOp::kFloatAdd, sum, number, number); f.op(MintOp::kFloatToInt, back, sum); opaque(f, {back}); }, true},
        {"bytes below the stack pointer belong to a callee", Object::kFrame, {false, true}, [&](Case& f, Varnode) { opaque(f, {f.constant(1)}); f.store(f.slot(1), f.constant(1)); }, true},
        {"an argument does not point into the frame", Object::kFrame, {false, true}, [&](Case& f, Varnode) { f.store(f.parameter(0), f.constant(1)); }},
        {"a pointer from memory reaches the frame once its address is out", Object::kFrame, {false, false}, [&](Case& f, Varnode at) { f.store(f.constant(kGlobal), at); f.store(f.load(f.constant(kGlobal + 64)), f.constant(1)); }},
        {"a pointer from memory does not reach a private frame", Object::kFrame, {false, true}, [&](Case& f, Varnode) { f.store(f.load(f.constant(kGlobal + 64)), f.constant(1)); }},
        {"an unknown index stays in its object", Object::kFrame, {false, false}, [&](Case& f, Varnode at) { const Varnode moved = f.temp(); f.op(MintOp::kAdd, moved, at, f.parameter(1)); f.store(moved, f.constant(1)); }},
        {"another thread sees what is out", Object::kFrame, {false, false}, [&](Case& f, Varnode at) { f.store(f.constant(kGlobal), at); f.op(MintOp::kMemoryFence); }},
        {"another thread does not see a private frame", Object::kFrame, {false, true}, [&](Case& f, Varnode) { f.op(MintOp::kMemoryFence); }},
        {"an unmodelled instruction ends every fact", Object::kFrame, {false, false}, [&](Case& f, Varnode) { f.op(MintOp::kIntrinsic); }},
        // Memory of others.
        {"an unknown callee writes what an argument points to", Object::kArgument, {false, false}, [&](Case& f, Varnode) { opaque(f, {f.constant(1)}); }, true},
        {"an unknown callee writes globals", Object::kGlobal, {false, false}, [&](Case& f, Varnode) { opaque(f, {f.constant(1)}); }, true},
        {"two arguments may be the same pointer", Object::kArgument, {false, false}, [&](Case& f, Varnode) { f.store(f.parameter(1), f.constant(1)); }},
        {"an argument may point to a global", Object::kGlobal, {false, false}, [&](Case& f, Varnode) { f.store(f.parameter(0), f.constant(1)); }},
        {"a scaled index is not the pointer", Object::kArgument, {false, true}, [&](Case& f, Varnode) {
            const Varnode index = f.temp(), moved = f.temp(); f.op(MintOp::kShl, index, f.parameter(1), f.constant(3)); f.op(MintOp::kAdd, moved, f.slot(1), index); f.store(moved, f.constant(1)); }},
        {"either part of a sum may be the pointer", Object::kArgument, {false, false}, [&](Case& f, Varnode) { const Varnode moved = f.temp(); f.op(MintOp::kAdd, moved, f.slot(1), f.parameter(1)); f.store(moved, f.constant(1)); }},
        // New objects.
        {"a new object is private", Object::kNew, {false, true}, [&](Case& f, Varnode) { opaque(f, {f.constant(1)}); }, true},
        {"a new object is written by whom it is shown to", Object::kNew, {false, false}, [&](Case& f, Varnode at) { opaque(f, {at}); }, true},
        {"a new object in a global is out", Object::kNew, {false, false}, [&](Case& f, Varnode at) { f.store(f.constant(kGlobal), at); opaque(f, {}); }, true},
        {"two new objects are different", Object::kNew, {false, true}, [&](Case& f, Varnode) { f.store(f.call(kAllocate, {f.constant(16)}), f.constant(1)); }},
        {"no argument points to a new object", Object::kNew, {false, true}, [&](Case& f, Varnode) { f.store(f.parameter(0), f.constant(1)); }},
        {"an object without a known size is new as well", Object::kNew, {false, true}, [&](Case& f, Varnode) { f.store(f.call(kUnsized, {f.constant(1)}), f.constant(1)); }},
        {"an object inside a private one is private", Object::kNew, {false, true}, [&](Case& f, Varnode at) { f.store(f.call(kAllocate, {f.constant(16)}), at); opaque(f, {f.constant(1)}); }, true},
        {"an object behind a shown one is shown", Object::kNew, {false, false}, [&](Case& f, Varnode at) { const Varnode box = f.call(kAllocate, {f.constant(16)}); f.store(box, at); opaque(f, {box}); }, true},
        {"an object behind one that is out is out", Object::kNew, {false, false}, [&](Case& f, Varnode at) { const Varnode box = f.call(kAllocate, {f.constant(16)}); f.store(box, at); f.store(f.constant(kGlobal), box); opaque(f, {}); }, true},
        {"copied bytes hand on the pointers inside", Object::kNew, {false, false}, [&](Case& f, Varnode at) {
            const Varnode box = f.call(kAllocate, {f.constant(16)}); f.store(box, at); f.call(kCopyNode, {f.constant(kGlobal), box, f.constant(16)}); f.op(MintOp::kMemoryFence); }},
        // The error number.
        {"a function without errors leaves the error number", Object::kError, {false, true}, [&](Case& f, Varnode at) { f.call(kFind, {at, f.constant(1)}); }},
        {"a failing function writes the error number", Object::kError, {false, false}, [&](Case& f, Varnode) { f.call(kAllocate, {f.constant(1)}); }},
        {"an unknown callee writes the error number", Object::kError, {false, false}, [&](Case& f, Varnode) { opaque(f, {f.constant(1)}); }, true},
        {"a pointer found by others may be the error number", Object::kError, {false, false}, [&](Case& f, Varnode) { f.store(f.load(f.constant(kGlobal)), f.constant(1, 4)); }},
        {"a displaced pointer is not the error number", Object::kError, {false, true}, [&](Case& f, Varnode) { f.store(f.plus(f.load(f.constant(kGlobal)), 16), f.constant(1, 4)); }},
        {"the error number is not in the frame", Object::kFrame, {false, true}, [&](Case& f, Varnode) { f.store(f.call(kErrno, {}), f.constant(1, 4)); }},
        // Contracts.
        {"a copy with a constant length ends there", Object::kFrame, {false, true}, [&](Case& f, Varnode at) { f.call(kCopyNode, {f.plus(at, f.width()), f.constant(kGlobal), f.constant(f.width())}); }},
        {"a copy writes its destination", Object::kFrame, {false, false}, [&](Case& f, Varnode at) { f.call(kCopyNode, {at, f.constant(kGlobal), f.constant(f.width())}); }},
        {"a copy of nothing writes nothing", Object::kFrame, {false, true}, [&](Case& f, Varnode at) { f.call(kCopyNode, {at, f.constant(kGlobal), f.constant(0)}); }},
        {"a copy with an unknown length goes on upward", Object::kFrame, {false, false}, [&](Case& f, Varnode at) { f.call(kCopyNode, {f.plus(at, -f.width()), f.constant(kGlobal), f.parameter(0)}); }},
        {"and never downward", Object::kFrame, {false, true}, [&](Case& f, Varnode at) { f.call(kCopyNode, {f.plus(at, f.width()), f.constant(kGlobal), f.parameter(0)}); }},
        {"text goes on upward", Object::kFrame, {false, false}, [&](Case& f, Varnode at) { f.call(kAppend, {f.plus(at, -f.width()), f.constant(kGlobal)}); }},
        {"a reader writes nothing", Object::kFrame, {false, true}, [&](Case& f, Varnode at) { f.call(kFind, {at, f.constant(1)}); }},
        {"a pointer into an argument writes its object", Object::kFrame, {false, false}, [&](Case& f, Varnode at) { f.store(f.call(kFind, {at, f.constant(1)}), f.constant(1)); }},
        {"a pointer into another object does not", Object::kFrame, {false, true}, [&](Case& f, Varnode) { f.store(f.call(kFind, {f.constant(kGlobal), f.constant(1)}), f.constant(1)); }},
        {"library state is not in the frame", Object::kFrame, {false, true}, [&](Case& f, Varnode at) { f.call(kLibrary, {at, f.constant(1)}); }},
        {"library state may be what an argument points to", Object::kArgument, {false, false}, [&](Case& f, Varnode) { f.call(kLibrary, {f.constant(1), f.constant(1)}); }},
        {"a captured address is out", Object::kFrame, {false, false}, [&](Case& f, Varnode at) { f.call(kKeep, {at}); f.call(kLibrary, {f.constant(1), f.constant(1)}); }},
        {"further arguments are filled in", Object::kFrame, {false, false}, [&](Case& f, Varnode at) { f.call(kScan, {f.constant(kGlobal), at}); }},
        {"named arguments of the same function are read", Object::kFrame, {false, true}, [&](Case& f, Varnode at) { f.call(kScan, {at, f.constant(1)}); }},
        {"an address stored by a contract is new", Object::kFrame, {false, true}, [&](Case& f, Varnode) { f.call(kAllocateInto, {f.slot(1), f.constant(16)}); f.store(f.load(f.slot(1)), f.constant(1)); }},
    };
    for (const Row& row : table) check(abi, row);
    if (abi.arch != Arch::kX86_32) return;
    for (const bool replaced : {false, true}) {
        const auto together = [replaced](Case& f, Varnode second) {
            f.store(f.slot(1), f.constant(kGlobal)); f.store(f.plus(f.slot(1), 4), second);
            f.store(f.local(0), f.load(f.slot(1), 8));
            f.load(f.slot(1)); f.load(f.plus(f.slot(1), 4));  // What the function reads back is not there for the callee.
            if (replaced) f.store(f.local(0), f.constant(kGlobal));  // Then only the second one comes from that store.
            f.op(MintOp::kCall, {}, f.constant(kScan));
        };
        check(abi, {"one store puts two arguments on the stack, and the second one is an address", Object::kFrame, {false, false}, together});
        check(abi, {"one store puts two arguments on the stack, and the second one is a number", Object::kFrame, {false, true}, [&](Case& f, Varnode) { together(f, f.constant(1)); }});
    }
}

// ---- Callees with a body ----

std::shared_ptr<const SsaFunction> body(const Abi& abi, const std::function<void(Case&)>& write, Address entry = kNested, bool silent = false) {
    Case f(abi, entry, silent);
    write(f);
    return f.finish();
}
void bodies(const Abi& abi) {
    const auto result = [](Case& f, Varnode value) { f.op(MintOp::kCopy, f.reg(f.abi().result), value); };
    const auto event = [](Case& f, Varnode at) { f.call(kNested, {at}); f.op(MintOp::kMemoryFence); };
    struct Callee { const char* label; bool kept, proven; std::function<void(Case&)> write; Event event; Object object = Object::kFrame; };
    const std::vector<Callee> table{
        {"a reader does not keep an address", true, false, [](Case& f) { f.load(f.parameter(0)); }, event},
        {"a callee that stores an address in a global keeps it", false, false, [](Case& f) { f.store(f.constant(kGlobal), f.parameter(0)); }, event},
        {"a callee that stores it behind another argument keeps it", false, false, [](Case& f) { f.store(f.parameter(1), f.parameter(0)); }, [](Case& f, Varnode at) { f.call(kNested, {at, f.parameter(0)}); f.op(MintOp::kMemoryFence); }},
        {"a callee that stores it in its own frame does not", true, false, [](Case& f) { f.store(f.slot(0), f.parameter(0)); f.load(f.slot(0)); }, event},
        {"a callee writes the bytes it names", false, false, [](Case& f) { f.store(f.parameter(0), f.constant(1)); }, event},
        {"and leaves the others", true, false, [](Case& f) { f.store(f.plus(f.parameter(0), 2 * f.width()), f.constant(1)); }, event},
        {"a callee writes behind a pointer it finds in an argument", false, false, [](Case& f) { f.store(f.load(f.parameter(0)), f.constant(1)); },
            [](Case& f, Varnode at) { const Varnode box = f.call(kAllocate, {f.constant(16)}); f.store(box, at); f.call(kNested, {box}); }, Object::kNew},
        {"a callee hands on what it finds in an argument", false, false, [](Case& f) { f.store(f.constant(kGlobal), f.load(f.parameter(0))); },
            [](Case& f, Varnode at) { const Varnode box = f.call(kAllocate, {f.constant(16)}); f.store(box, at); f.call(kNested, {box}); f.op(MintOp::kMemoryFence); }, Object::kNew},
        {"a returned argument is the argument", false, false, [&](Case& f) { result(f, f.parameter(0)); }, [](Case& f, Varnode at) { f.store(f.call(kNested, {at}), f.constant(1)); }},
        {"a returned argument with a displacement", true, true, [&](Case& f) { result(f, f.plus(f.parameter(0), 2 * f.width())); }, [](Case& f, Varnode at) { f.store(f.call(kNested, {at}), f.constant(1)); }},
        {"one of two arguments is either", false, false, [&](Case& f) {
            const u32 yes = f.reserve(), no = f.reserve(), after = f.reserve(); const Varnode bit = f.temp(1); const Varnode a = f.parameter(0), b = f.parameter(1);
            f.op(MintOp::kNotEqual, bit, b, f.constant(0)); f.branch(bit, yes, no); f.enter(yes); result(f, a); f.jump(after); f.enter(no); result(f, b); f.jump(after); f.enter(after); },
            [](Case& f, Varnode at) { f.store(f.call(kNested, {at, f.constant(kGlobal)}), f.constant(1)); }},
        {"a wrapper of an allocator returns a new object", true, false, [&](Case& f) { result(f, f.call(kAllocate, {f.constant(16)})); }, [](Case& f, Varnode) { f.store(f.call(kNested, {f.constant(1)}), f.constant(1)); }, Object::kNew},
        {"a new object can hold a given address", false, false, [&](Case& f) { const Varnode given = f.parameter(0), box = f.call(kAllocate, {f.constant(16)}); f.store(box, given); result(f, box); },
            [](Case& f, Varnode at) { f.store(f.constant(kGlobal), f.call(kNested, {at})); f.op(MintOp::kMemoryFence); }},
        {"which stays private with the object", true, false, [&](Case& f) { const Varnode given = f.parameter(0), box = f.call(kAllocate, {f.constant(16)}); f.store(box, given); result(f, box); },
            [](Case& f, Varnode at) { f.call(kNested, {at}); f.op(MintOp::kMemoryFence); }},
    };
    for (const Callee& row : table) {
        const Bodies known{{kNested, body(abi, row.write)}};
        // The strict analysis has no private objects, and a fence ends its facts.
        check(abi, {row.label, row.object, {false, row.kept, row.proven}, row.event}, known);
    }

    // What the call itself reports.
    const auto callee = [&](const std::function<void(Case&)>& write, const std::vector<u64>& values, const std::function<void(const Result&)>& judge) {
        Case f(abi);
        std::vector<Varnode> given;
        for (u64 value : values) given.push_back(value == 1 ? f.parameter(0) : f.constant(value));
        f.call(kNested, given);
        const auto caller = f.finish();
        const Bodies known{{kNested, body(abi, write)}};
        judge(run(caller, options(abi, known)));
    };
    using Kind = MemoryCallResult::Kind;
    context = std::string(abi.name) + ", call effects";
    callee([&](Case& f) { result(f, f.plus(f.parameter(0), 24)); }, {1}, [&](const Result& r) {
        const auto& call = r.call(0);
        require(call.result.kind == Kind::kArgument && call.result.argument == 0 && call.result.offset == 24 && call.captured == 0, "the result is argument 0 plus 24");
        require(r.analysis.values.at(call.result.value).offset == 24, "the caller knows the address of the result");
    });
    callee([&](Case& f) { result(f, f.call(kAllocate, {f.constant(48)})); }, {1}, [&](const Result& r) {
        require(r.call(0).result.kind == Kind::kFresh && r.call(0).result.sized && r.call(0).result.size == 48, "a wrapper with a constant size returns an object of that size");
    });
    callee([&](Case& f) { result(f, f.call(kAllocate, {f.parameter(0)})); }, {48}, [&](const Result& r) {
        require(r.call(0).result.kind == Kind::kFresh && !r.call(0).result.sized, "a size that depends on the caller is not invented");
    });
    callee([&](Case& f) { const Varnode box = f.call(kAllocate, {f.constant(48)}); f.store(f.constant(kGlobal), box); result(f, box); }, {1}, [&](const Result& r) {
        require(r.call(0).result.kind == Kind::kUnknown, "an object others already know is not new");
    });
    callee([&](Case& f) { f.store(f.constant(kGlobal), f.parameter(0)); }, {1}, [&](const Result& r) { require(r.call(0).captured == 1 && r.call(0).complete(), "a stored argument is captured"); });
    callee([&](Case& f) { f.call(kNested, {f.parameter(0)}); }, {1}, [&](const Result& r) { require(r.call(0).complete() && r.call(0).captured == 0, "a recursion without another effect has none"); });
    callee([&](Case& f) { f.store(f.constant(kGlobal + 32), f.constant(1)); f.call(kNested, {f.plus(f.parameter(0), 8)}); }, {1}, [&](const Result& r) {
        require(r.call(0).complete() && std::any_of(r.call(0).writes.begin(), r.call(0).writes.end(), [](const auto& w) { return w.address.absolute == kGlobal + 32; }), "a recursion keeps the writes of every round");
    });
    callee([&](Case& f) { f.call(kOpaque, {f.parameter(0)}); }, {1}, [&](const Result& r) {
        require(r.call(0).state == MemorySummaryState::kReachable && !r.call(0).complete() && r.call(0).assumed && (r.call(0).captured & 1), "a wrapper around an unknown callee is as unknown");
    });
}

// ---- Cases written out in full ----

struct Story {
    const char* label; bool kept;
    std::function<void(Case&)> write;
    std::vector<std::pair<Address, std::function<void(Case&)>>> callees = {};
    bool opaque = false;                                       // Calls code without a body or contract.
    bool MemoryAnalysisOptions::*without = nullptr;            // A part of the model to do without.
    bool silent = false;                                       // The callees look only at what they name.
};
void tell(const Abi& abi, const Story& story, StackBehindCall behind) {
    context = std::string(abi.name) + (alignment ? ", rounded stack pointer, " : ", ") + story.label + named(behind);
    Bodies known;
    for (const auto& callee : story.callees) known[callee.first] = body(abi, callee.second, callee.first, story.silent);
    Case f(abi);
    f.behindUnknown = behind;
    story.write(f);
    const auto ssa = f.finish();
    auto with = options(abi, known);
    if (story.without) with.*story.without = false;
    const Result model = run(ssa, with);
    with.convention = false;
    require(!run(ssa, with).reads(f.asked, f.watched) || story.kept, "the strict analysis does not prove what does not hold");
    const bool stops = behind == StackBehindCall::kOpen;
    require(model.analysis.convention != stops, stops ? "a callee that may remove anything returns to the strict analysis" : "the model applies");
    require(model.reads(f.asked, f.watched) == (story.kept && !stops), story.kept && !stops ? "the model keeps the store" : "the model gives the store up");
}
void tell(const Abi& abi, const Story& story) {
    for (const StackBehindCall behind : behindCallees(abi, story.opaque)) tell(abi, story, behind);
}

// Pointers that travel inside objects.
void contents(const Abi& abi) {
    const i64 w = abi.width;
    const auto box = [](Case& f) { return f.call(kAllocate, {f.constant(4 * f.width())}); };
    const auto through = [](Case& f, Varnode pointer) { f.store(pointer, f.constant(6)); };
    const auto fence = [](Case& f) { f.op(MintOp::kMemoryFence); };
    // `at` inside a private box that is given to a callee.
    const auto boxed = [&](std::function<void(Case&, Varnode box)> then) {
        return [=](Case& f) { const Varnode at = box(f), outer = box(f); f.store(outer, at); f.watch(at); then(f, outer); f.ask(at); };
    };
    const auto handOn = [](Case& f) { f.call(kInner, {f.parameter(0), f.parameter(1)}); };
    const std::vector<Story> table{
        {"what a nested callee finds in an argument is out", false, boxed([&](Case& f, Varnode outer) { f.call(kNested, {outer}); fence(f); }),
            {{kNested, handOn}, {kInner, [](Case& f) { f.store(f.constant(kGlobal), f.load(f.parameter(0))); }}}},
        {"a nested callee that only looks gives nothing away", true, boxed([&](Case& f, Varnode outer) { f.call(kNested, {outer}); fence(f); }),
            {{kNested, handOn}, {kInner, [](Case& f) { f.load(f.load(f.parameter(0))); }}}},
        {"a nested callee writes behind a pointer it finds", false, boxed([&](Case& f, Varnode outer) { f.call(kNested, {outer}); }),
            {{kNested, handOn}, {kInner, [&](Case& f) { through(f, f.load(f.parameter(0))); }}}},
        {"a nested callee returns a pointer it finds", false, boxed([&](Case& f, Varnode outer) { through(f, f.call(kNested, {outer})); }),
            {{kNested, [](Case& f) { f.give(f.call(kInner, {f.parameter(0)})); }}, {kInner, [](Case& f) { f.give(f.load(f.parameter(0))); }}}},
        {"a callee leaves one argument in another", false, [&](Case& f) { const Varnode at = box(f), outer = box(f); f.call(kNested, {at, outer}); f.watch(at); through(f, f.load(outer)); f.ask(at); },
            {{kNested, [](Case& f) { f.store(f.parameter(1), f.parameter(0)); }}}},
        {"a nested callee leaves one argument in another", false, [&](Case& f) { const Varnode at = box(f), outer = box(f); f.store(f.plus(outer, w), f.constant(kGlobal)); f.call(kNested, {at, outer}); f.watch(at); through(f, f.load(outer)); f.ask(at); },
            {{kNested, handOn}, {kInner, [](Case& f) { f.store(f.parameter(1), f.parameter(0)); }}}},
        {"a callee leaves an argument behind a pointer it finds", false, [&](Case& f) {
            const Varnode at = box(f), inner = box(f), outer = box(f); f.store(outer, inner); f.store(f.plus(inner, w), f.constant(kGlobal)); f.call(kNested, {at, outer}); f.watch(at); through(f, f.load(inner)); f.ask(at); },
            {{kNested, [](Case& f) { f.store(f.load(f.parameter(1)), f.parameter(0)); }}}},
        {"a callee copies one argument into another", false, [&](Case& f) {
            const Varnode at = box(f), from = box(f), to = box(f); f.store(from, at); f.store(f.plus(to, 3 * w), f.constant(kGlobal)); f.watch(at); f.call(kNested, {from, to}); through(f, f.load(to)); f.ask(at); },
            {{kNested, [&](Case& f) { f.call(kCopyNode, {f.parameter(1), f.parameter(0), f.constant(2 * w)}); }}}},
        {"a copy between private objects", false, [&](Case& f) {
            const Varnode at = box(f), from = box(f), to = box(f); f.store(from, at); f.store(f.plus(to, 3 * w), f.constant(kGlobal)); f.watch(at); f.call(kCopyNode, {to, from, f.constant(2 * w)}); through(f, f.load(to)); f.ask(at); }},
        {"a copy between private objects hands on nothing else", true, [&](Case& f) {
            const Varnode at = box(f), from = box(f), to = box(f); f.store(from, f.constant(kGlobal)); f.watch(at); f.call(kCopyNode, {to, from, f.constant(2 * w)}); through(f, f.load(to)); f.ask(at); }},
        {"a callee keeps an argument inside an object that is out", false, [&](Case& f) { const Varnode at = box(f); f.watch(at); f.call(kNested, {at}); fence(f); f.ask(at); },
            {{kNested, [&](Case& f) { const Varnode given = f.parameter(0), outer = box(f); f.store(outer, given); f.store(f.constant(kGlobal), outer); }}}},
        {"a callee has the argument put into an object that is out", false, [&](Case& f) { const Varnode at = box(f); f.watch(at); f.call(kNested, {at}); fence(f); f.ask(at); },
            {{kNested, [&](Case& f) { const Varnode given = f.parameter(0), outer = box(f); f.store(f.constant(kGlobal), outer); f.call(kInner, {outer, given}); }}, {kInner, [](Case& f) { f.store(f.parameter(0), f.parameter(1)); }}}},
        {"a callee copies an object with the argument to a global", false, [&](Case& f) { const Varnode at = box(f); f.watch(at); f.call(kNested, {at}); fence(f); f.ask(at); },
            {{kNested, [&](Case& f) { const Varnode given = f.parameter(0), outer = box(f); f.store(outer, given); f.call(kCopyNode, {f.constant(kGlobal), outer, f.constant(2 * w)}); }}}},
        {"a callee shows the argument inside an object to one that keeps it", false, [&](Case& f) { const Varnode at = box(f); f.watch(at); f.call(kNested, {at}); fence(f); f.ask(at); },
            {{kNested, [&](Case& f) { const Varnode given = f.parameter(0), outer = box(f); f.store(outer, given); f.call(kInner, {outer}); }}, {kInner, [](Case& f) { f.store(f.constant(kGlobal), f.load(f.parameter(0))); }}}},
        {"a callee returns a private object with the argument inside", false, [&](Case& f) { const Varnode at = box(f); f.watch(at); through(f, f.load(f.call(kNested, {at}))); f.ask(at); },
            {{kNested, [&](Case& f) { const Varnode given = f.parameter(0), outer = box(f); f.store(outer, given); f.either([&] { f.give(outer); }, [&] { f.give(f.constant(kGlobal)); }); }}}},
        {"a callee gives away a new object with the argument inside", false, [&](Case& f) { const Varnode at = box(f); f.watch(at); f.call(kNested, {at}); fence(f); f.ask(at); },
            {{kNested, [](Case& f) { f.store(f.constant(kGlobal), f.call(kInner, {f.parameter(0)})); }}, {kInner, [&](Case& f) { const Varnode given = f.parameter(0), outer = box(f); f.store(outer, given); f.give(outer); }}}},
        {"more objects than identities", false, [&](Case& f) { const Varnode at = f.slot(0); for (unsigned n = 0; n < 64; ++n) box(f); f.watch(at); through(f, f.load(f.call(kNested, {at}))); f.ask(at); },
            {{kNested, [&](Case& f) { const Varnode given = f.parameter(0), outer = box(f); f.store(outer, given); f.give(outer); }}}},
        {"objects without an identity", false, [&](Case& f) { const Varnode at = f.slot(0); f.watch(at); through(f, f.load(f.call(kNested, {at}))); f.ask(at); },
            {{kNested, [&](Case& f) { const Varnode given = f.parameter(0), outer = box(f); f.store(outer, given); f.give(outer); }}}, false, &MemoryAnalysisOptions::allocations},
        {"others leave pointers in an object that is out", false, [&](Case& f) {
            const Varnode at = box(f), outer = box(f); f.store(f.plus(outer, w), f.constant(kGlobal)); f.store(f.constant(kGlobal), outer); f.store(f.constant(kGlobal + 64), at); f.watch(at); fence(f); f.watch(at); through(f, f.load(outer)); f.ask(at); }},
        {"a pointer at an unknown place of an object", false, [&](Case& f) {
            const Varnode at = box(f), outer = box(f), moved = f.temp(), index = f.temp(); f.store(outer, at); f.watch(at); f.op(MintOp::kShl, index, f.parameter(1), f.constant(3)); f.op(MintOp::kAdd, moved, outer, index); through(f, f.load(moved)); f.ask(at); }},
        {"an unknown callee remembers what it was shown", false, [&](Case& f) { const Varnode at = f.slot(0); f.call(kOpaque, {at}); f.watch(at); f.call(kOpaque, {}); f.ask(at); }, {}, true},
        {"an unknown callee leaves one argument in another", false, [&](Case& f) { const Varnode at = box(f), outer = box(f); f.call(kOpaque, {at, outer}); f.watch(at); through(f, f.load(outer)); f.ask(at); }, {}, true},
        {"a callee writes the error number itself", false, [&](Case& f) { const Varnode at = f.call(kErrno, {}); f.watch(at, 4); f.call(kNested, {f.constant(1)}); f.ask(at, 4); },
            {{kNested, [&](Case& f) { f.store(f.call(kErrno, {}), f.constant(6, 4)); }}}},
        {"a callee writes somewhere in an argument", false, [&](Case& f) { const Varnode at = f.slot(0); f.watch(at); f.call(kNested, {at, f.parameter(1)}); f.ask(at); },
            {{kNested, [&](Case& f) { const Varnode moved = f.temp(), index = f.temp(); f.op(MintOp::kShl, index, f.parameter(1), f.constant(3)); f.op(MintOp::kAdd, moved, f.parameter(0), index); through(f, moved); }}}},
        // With all arguments on the stack there is nothing to hand on: the inner callee finds a word nobody wrote.
        {"a callee hands its registers on without a look", abi.arguments.empty(), boxed([&](Case& f, Varnode outer) { f.call(kNested, {outer}); }),
            {{kNested, [](Case& f) { f.bare(kInner); }}, {kInner, [&](Case& f) { through(f, f.load(f.parameter(0))); }}}, false, nullptr, true},
        {"a nested callee fails", false, [&](Case& f) { const Varnode at = f.call(kErrno, {}); f.watch(at, 4); f.call(kNested, {f.constant(1)}); f.ask(at, 4); },
            {{kNested, handOn}, {kInner, [&](Case& f) { box(f); }}}},
    };
    for (const Story& story : table) tell(abi, story);
}

// What a call can return.
void results(const Abi& abi) {
    const i64 w = abi.width;
    const auto box = [](Case& f) { return f.call(kAllocate, {f.constant(4 * f.width())}); };
    // The watched object is an argument, and the result is written through.
    const auto given = [](i64 place) { return [=](Case& f) { const Varnode at = f.slot(0); f.watch(f.plus(at, place)); f.store(f.call(kNested, {at, f.constant(kGlobal + 64)}), f.constant(6)); f.ask(f.plus(at, place)); }; };
    // The watched object is a global the callee can return.
    const auto global = [](Case& f) { f.watch(f.constant(kGlobal)); f.store(f.call(kNested, {f.slot(0), f.constant(kGlobal)}), f.constant(6)); f.ask(f.constant(kGlobal)); };
    const auto one = [&](std::function<Varnode(Case&)> a, std::function<Varnode(Case&)> b) { return [=](Case& f) { f.either([&] { f.give(a(f)); }, [&] { f.give(b(f)); }); }; };
    const auto apart = [&](std::function<Varnode(Case&)> a, std::function<Varnode(Case&)> b) { return [=](Case& f) { f.split([&] { return a(f); }, [&] { return b(f); }); }; };
    const auto first = [](Case& f) { return f.parameter(0); };
    const auto moved = [&](i64 by) { return [by](Case& f) { return f.plus(f.parameter(0), by); }; };
    const auto fixed = [](Case& f) { return f.constant(kGlobal); };
    // Calls itself with its arguments exchanged.
    const auto exchange = [](Case& f) { const Varnode a = f.parameter(0), b = f.parameter(1); f.either([&] { f.give(a); }, [&] { f.give(f.call(kNested, {b, a})); }); };
    const std::vector<Story> table{
        {"one of two places in an argument, the first", false, given(0), {{kNested, one(first, moved(2 * w))}}},
        {"one of two places in an argument, the second", false, given(2 * w), {{kNested, one(first, moved(2 * w))}}},
        {"one of two places in an argument, in the other order", false, given(0), {{kNested, one(moved(2 * w), first)}}},
        {"one of two places at two returns, the first", false, given(0), {{kNested, apart(first, moved(2 * w))}}},
        {"one of two places at two returns, the second", false, given(2 * w), {{kNested, apart(first, moved(2 * w))}}},
        {"an argument or a global at two returns", false, global, {{kNested, apart(first, fixed)}}},
        {"a global or an argument at two returns", false, given(0), {{kNested, apart(fixed, first)}}},
        {"one of two places in an argument leaves another object", true, [](Case& f) { f.watch(f.slot(1)); f.store(f.call(kNested, {f.constant(kGlobal)}), f.constant(6)); f.ask(f.slot(1)); }, {{kNested, one(first, moved(2 * w))}}},
        {"an argument or a global", false, global, {{kNested, one(first, fixed)}}},
        {"a global or an argument", false, global, {{kNested, one(fixed, first)}}},
        {"a new object or an argument", false, given(0), {{kNested, one(box, first)}}},
        {"an argument or a new object", false, given(0), {{kNested, one(first, box)}}},
        {"a pointer read from memory", false, [&](Case& f) { const Varnode at = f.slot(0); f.store(f.constant(kGlobal), at); f.watch(at); f.store(f.call(kNested, {}), f.constant(6)); f.ask(at); }, {{kNested, [](Case& f) { f.give(f.load(f.constant(kGlobal))); }}}},
        {"a recursion with exchanged arguments, the first", false, given(0), {{kNested, exchange}}},
        {"a recursion with exchanged arguments, the second", false, global, {{kNested, exchange}}},
        {"a recursion with a write in its last round", false, [](Case& f) { f.watch(f.slot(0)); f.call(kNested, {f.constant(kGlobal), f.slot(0)}); f.ask(f.slot(0)); },
            {{kNested, [](Case& f) { const Varnode a = f.parameter(0), b = f.parameter(1); f.either([&] { f.store(a, f.constant(6)); }, [&] { f.call(kNested, {b, a}); }); }}}},
        {"the argument a contract keeps", false, [](Case& f) { const Varnode at = f.slot(0), same = f.call(kKeep, {at}); f.watch(at); f.store(same, f.constant(6)); f.ask(at); }},
        {"the argument a contract keeps, or a global", false, [](Case& f) { const Varnode at = f.slot(0), some = f.mixed(f.call(kKeep, {at})); f.watch(at); f.store(some, f.constant(6)); f.ask(at); }},
        {"the error number, asked for twice", false, [](Case& f) { const Varnode at = f.call(kErrno, {}); f.watch(at, 4); f.store(f.call(kErrno, {}), f.constant(6, 4)); f.ask(at, 4); }},
        {"what an unknown callee returns can be what it was shown", false, [](Case& f) { const Varnode at = f.slot(0), some = f.call(kOpaque, {at}); f.watch(at); f.store(some, f.constant(6)); f.ask(at); }, {}, true},
        {"what an unknown callee returns is not what it was not shown", true, [](Case& f) { const Varnode at = f.slot(0), some = f.call(kOpaque, {f.constant(1)}); f.watch(at); f.store(some, f.constant(6)); f.ask(at); }, {}, true},
    };
    for (const Story& story : table) tell(abi, story);

    context = std::string(abi.name) + ", sizes";
    const Bodies known{{kNested, body(abi, [](Case& f) { f.split([&] { return f.call(kAllocate, {f.constant(16)}); }, [&] { return f.call(kAllocate, {f.constant(32)}); }); })}};
    Case f(abi);
    f.call(kNested, {});
    const auto caller = f.finish();
    const Result r = run(caller, options(abi, known));
    require(r.call(0).result.kind == MemoryCallResult::Kind::kFresh && !r.call(0).result.sized, "one of two sizes is not a size");
}

// Words of the stack that belong to a call.
void words(const Abi& abi) {
    const i64 w = abi.width;
    const bool ia32 = abi.arch == Arch::kX86_32, owned = abi.shadow || ia32;
    const size_t position = std::max<size_t>(abi.arguments.size(), 1) + 1;  // On the stack, and not read before it is used.
    const auto box = [](Case& f) { return f.call(kAllocate, {f.constant(4 * f.width())}); };
    const auto through = [](Case& f, Varnode pointer) { f.store(pointer, f.constant(6)); };
    const auto fence = [](Case& f) { f.op(MintOp::kMemoryFence); };
    const auto last = [=](Case& f, Varnode value) { std::vector<Varnode> all(position, f.constant(1)); all.push_back(value); return all; };
    const auto scaled = [](Case& f, Varnode base) { const Varnode index = f.temp(), moved = f.temp(); f.op(MintOp::kShl, index, f.parameter(1), f.constant(3)); f.op(MintOp::kAdd, moved, base, index); return moved; };
    // The callee of a call at the entry stack pointer: x86 has the return address of the caller there.
    const size_t shifted = position + (abi.x86 ? 1 : 0);
    const auto passes = [=](Case& f) { f.give(f.through(kInner, {})); };
    const auto shown = [&](std::function<void(Case&, Varnode at)> then) { return [=](Case& f) { const Varnode at = box(f); f.watch(at); then(f, at); f.ask(at); }; };
    const std::vector<Story> table{
        {"below the stack pointer", false, [&](Case& f) { f.watch(f.local(-4 * w)); f.call(kFind, {f.constant(1), f.constant(1)}); f.ask(f.local(-4 * w)); }},
        {"the lowest words and a contract", !owned, [&](Case& f) { f.watch(f.local(0)); f.bare(kFind); f.ask(f.local(0)); }},
        {"the lowest words and a body that leaves them", true, [&](Case& f) { f.watch(f.local(0)); f.bare(kNested); f.ask(f.local(0)); }, {{kNested, [](Case& f) { f.load(f.constant(kGlobal)); }}}},
        {"the lowest words and a body that uses them", false, [&](Case& f) { f.watch(f.local(0)); f.bare(kNested); f.ask(f.local(0)); }, {{kNested, [&](Case& f) { through(f, f.incoming(abi.returnSlot())); }}}},
        {"the lowest words and a nested body that uses them", false, [&](Case& f) { f.watch(f.local(0)); f.bare(kNested); f.ask(f.local(0)); }, {{kNested, passes}, {kInner, [&](Case& f) { through(f, f.incoming(2 * abi.returnSlot())); }}}},
        // Nobody says how many arguments it takes. A word that is read again behind the call is none of them.
        {"the lowest words and an unknown callee", !abi.shadow, [&](Case& f) { f.watch(f.local(0)); f.bare(kOpaque); f.ask(f.local(0)); }, {}, true},
        {"an argument on the stack or a global comes back", false, shown([&](Case& f, Varnode at) { through(f, f.call(kNested, last(f, at))); }), {{kNested, [=](Case& f) { f.give(f.mixed(f.parameter(position))); }}}},
        {"an argument on the stack comes back", false, shown([&](Case& f, Varnode at) { through(f, f.call(kNested, last(f, at))); }), {{kNested, [=](Case& f) { f.give(f.parameter(position)); }}}},
        {"an argument on the stack goes on", false, shown([&](Case& f, Varnode at) { f.call(kNested, last(f, at)); fence(f); }), {{kNested, passes}, {kInner, [=](Case& f) { f.store(f.constant(kGlobal), f.parameter(shifted)); }}}},
        {"an argument on the stack goes on and comes back", false, shown([&](Case& f, Varnode at) { through(f, f.call(kNested, last(f, at))); }), {{kNested, passes}, {kInner, [=](Case& f) { f.give(f.parameter(shifted)); }}}},
        {"an argument on the stack goes on to be written through", false, shown([&](Case& f, Varnode at) { const Varnode outer = box(f); f.store(outer, at); f.call(kNested, last(f, outer)); }),
            {{kNested, passes}, {kInner, [=](Case& f) { through(f, f.load(f.parameter(shifted))); }}}},
        {"an argument on the stack goes on and nobody keeps it", true, shown([&](Case& f, Varnode at) { f.call(kNested, last(f, at)); fence(f); }), {{kNested, passes}, {kInner, [=](Case& f) { f.load(f.parameter(shifted)); }}}},
        {"an argument on the stack read behind a write with an index", false, shown([&](Case& f, Varnode at) { f.call(kNested, last(f, at)); fence(f); }),
            {{kNested, [=](Case& f) { through(f, scaled(f, f.slot(1))); f.store(f.constant(kGlobal), f.parameter(position)); }}}},
        {"an address stored with an index can be an argument", false, shown([&](Case& f, Varnode at) { f.store(scaled(f, f.slot(1)), at); f.call(kOpaque, {f.constant(1)}); }), {}, true},
        {"an argument of an unknown callee is one even when it is read back", false, shown([&](Case& f, Varnode at) { const i64 word = abi.stackArgument(position - 1); f.store(f.local(word), at); f.load(f.local(word)); f.bare(kOpaque); f.load(f.local(word)); }), {}, true},
        {"a pointer in a frame that is shown", false, shown([&](Case& f, Varnode at) { f.store(f.slot(1), at); f.call(kNested, {f.slot(1)}); }), {{kNested, [&](Case& f) { through(f, f.load(f.parameter(0))); }}}},
        // A word can be an argument of one call and a variable during another.
        {"a pointer in a word that is an argument at another time", false, shown([&](Case& f, Varnode at) {
            f.store(f.local(0), at); f.load(f.local(0)); const Varnode there = f.slot(1); const i64 below = static_cast<i64>(abi.shadow) + 8 * w;
            f.op(MintOp::kSub, f.sp(), f.sp(), f.constant(static_cast<u64>(below))); f.call(kNested, {there}); f.op(MintOp::kAdd, f.sp(), f.sp(), f.constant(static_cast<u64>(below)));
            f.call(kFind, {f.constant(1), f.constant(1)}); }), {{kNested, [&](Case& f) { through(f, f.load(scaled(f, f.parameter(0)))); }}}},
    };
    for (const Story& story : table) tell(abi, story);
    if (alignment) {
        // How far the two parts are apart is not known: 0 to 31 bytes less than the frame.
        const i64 frame = static_cast<i64>(abi.shadow) + 24 * w, there = static_cast<i64>(abi.shadow) + 12 * w;
        const std::vector<Story> rounded{
            {"a store from above into the lower part", false, [&](Case& f) { f.watch(f.slot(0)); f.store(f.incoming(there - frame - 2 * w), f.constant(6)); f.ask(f.slot(0)); }},
            {"a store from below into the upper part", false, [&](Case& f) { f.watch(f.incoming(-w)); f.store(f.local(frame + w), f.constant(6)); f.ask(f.incoming(-w)); }},
            {"a copy from below into the upper part", false, [&](Case& f) { f.watch(f.incoming(-w)); f.call(kCopyNode, {f.local(frame - 2 * w), f.constant(kGlobal), f.constant(4 * w)}); f.ask(f.incoming(-w)); }},
            {"a copy that ends below the upper part", true, [&](Case& f) { f.watch(f.incoming(-w)); f.call(kCopyNode, {f.local(frame - 2 * w), f.constant(kGlobal), f.constant(2 * w)}); f.ask(f.incoming(-w)); }},
            {"a copy from above into the lower part", false, [&](Case& f) { f.watch(f.slot(0)); f.call(kCopyNode, {f.incoming(there - frame - 3 * w), f.constant(kGlobal), f.constant(2 * w)}); f.ask(f.slot(0)); }},
        };
        for (const Story& story : rounded) tell(abi, story);
    }
    if (!ia32) return;
    // Every argument is a word on the stack, and not every word can be followed to one store.
    const auto halves = [](Case& f, Varnode at) {
        const Varnode low = f.temp(2), up = f.temp(), high = f.temp(2);
        f.op(MintOp::kTrunc, low, at); f.op(MintOp::kShrU, up, at, f.constant(16)); f.op(MintOp::kTrunc, high, up);
        f.store(f.local(0), low); f.store(f.local(2), high);
    };
    const auto writer = [&](Case& f) { through(f, f.parameter(0)); };
    // Every other word can hold a pointer to a global, so the origin that matters is not the only one.
    const auto global = [=](Case& f) { f.store(scaled(f, f.slot(2)), f.constant(kGlobal + 0x100)); };
    const std::vector<Story> untraced{
        {"an argument written in two halves", false, shown([&](Case& f, Varnode at) { global(f); halves(f, at); f.bare(kNested); }), {{kNested, writer}}},
        {"an argument written in two halves comes back", false, shown([&](Case& f, Varnode at) { global(f); halves(f, at); f.bare(kNested); through(f, f.copy(f.reg(abi.result))); }), {{kNested, [](Case& f) { f.give(f.parameter(0)); }}}},
        {"an argument stored with an index", false, shown([&](Case& f, Varnode at) { f.store(f.local(0), f.constant(kGlobal + 0x100)); f.store(scaled(f, f.slot(1)), at); f.bare(kNested); }), {{kNested, writer}}},
        {"an argument another callee left there", false, shown([&](Case& f, Varnode at) { const Varnode word = f.local(8 * w); f.store(word, f.constant(kGlobal + 0x100)); f.call(kInner, {word, at}); f.op(MintOp::kAdd, f.sp(), f.sp(), f.constant(8 * w)); f.bare(kNested); f.op(MintOp::kSub, f.sp(), f.sp(), f.constant(8 * w)); }),
            {{kNested, writer}, {kInner, [](Case& f) { f.store(f.parameter(0), f.parameter(1)); }}}},
        {"an argument in a frame that is out", false, [&](Case& f) {
            const Varnode at = box(f); f.store(f.constant(kGlobal), f.slot(1)); f.store(f.constant(kGlobal + 8), at); f.store(f.local(0), f.constant(kGlobal + 0x100)); fence(f); f.watch(at); f.bare(kNested); f.ask(at); }, {{kNested, writer}}},
    };
    for (const Story& story : untraced) tell(abi, story);
}

// ---- What a caller leaves on the stack for a callee ----

// "0:4=5 4:2=6|7": four bytes with the constant 5, and behind them two with 6 on one way to the call and 7 on another.
std::string handedText(const Result& r, size_t call) {
    std::string text;
    for (const MemoryHandedWord& word : r.call(call).handed) {
        text += (text.empty() ? "" : " ") + std::to_string(word.offset) + ":" + std::to_string(unsigned{word.width}) + "=";
        std::set<std::string> values;
        for (const SsaId id : word.values) {
            const auto& value = r.function->values.at(id);
            values.insert(value.def == SsaDef::kConstant ? std::to_string(value.storage.offset) : value.def == SsaDef::kEntry ? "entry" : "computed");
        }
        for (const std::string& value : values) text += (value == *values.begin() ? "" : "|") + value;
        require((word.value() != kNoValue) == (word.values.size() == 1), "a word has a value when every way stores the same");
    }
    return text;
}

void handedWords(const Abi& abi) {
    const i64 w = abi.width;
    const std::string width = std::to_string(w);
    const auto word = [&](i64 offset, const std::string& value) { return std::to_string(offset) + ":" + width + "=" + value; };
    const auto expected = [&](const char* label, const std::string& wanted, const std::function<void(Case&)>& code, const Bodies& known = kNoBodies, size_t call = 0) {
        context = std::string(abi.name) + (alignment ? ", rounded stack pointer, " : ", ") + label;
        Case f(abi);
        code(f);
        const Result r = run(f.finish(), options(abi, known));
        const std::string found = handedText(r, call);
        require(found == wanted, "the words of the call: " + found + ", expected " + wanted);
    };
    expected("nothing", "", [](Case& f) { f.bare(kLibrary); });
    expected("two words", word(0, "5") + " " + word(w, "6"), [&](Case& f) { f.store(f.local(w), f.constant(6)); f.store(f.local(0), f.constant(5)); f.bare(kLibrary); });
    expected("narrow words", "0:1=5 " + std::to_string(w) + ":2=6 " + std::to_string(2 * w) + ":4=7", [&](Case& f) {
        f.store(f.local(0), f.constant(5, 1)); f.store(f.local(w), f.constant(6, 2)); f.store(f.local(2 * w), f.constant(7, 4)); f.bare(kLibrary); });
    expected("a value that the function computes", word(0, "computed"), [&](Case& f) { const Varnode sum = f.temp(); f.op(MintOp::kAdd, sum, f.load(f.constant(kGlobal)), f.constant(1)); f.store(f.local(0), sum); f.bare(kLibrary); });
    expected("another value on each way", word(0, "5|6"), [&](Case& f) { f.either([&] { f.store(f.local(0), f.constant(5)); }, [&] { f.store(f.local(0), f.constant(6)); }); f.bare(kLibrary); });
    expected("the same value on each way", word(0, "5"), [&](Case& f) { f.either([&] { f.store(f.local(0), f.constant(5)); }, [&] { f.store(f.local(0), f.constant(5)); }); f.bare(kLibrary); });
    expected("a value on one way only", "", [&](Case& f) { f.either([&] { f.store(f.local(0), f.constant(5)); }, [] {}); f.bare(kLibrary); });
    expected("one word on each way", "", [&](Case& f) { f.either([&] { f.store(f.local(0), f.constant(5)); }, [&] { f.store(f.local(w), f.constant(6)); }); f.bare(kLibrary); });
    expected("another width on each way", "", [&](Case& f) { f.either([&] { f.store(f.local(0), f.constant(5)); }, [&] { f.store(f.local(0), f.constant(6, 2)); }); f.bare(kLibrary); });
    expected("a word that is written again", word(0, "6"), [&](Case& f) { f.store(f.local(0), f.constant(5)); f.store(f.local(0), f.constant(6)); f.bare(kLibrary); });
    expected("a part that is written again", "0:1=6", [&](Case& f) { f.store(f.local(0), f.constant(5)); f.store(f.local(0), f.constant(6, 1)); f.bare(kLibrary); });
    expected("a word behind another pointer", word(0, "5"), [&](Case& f) {
        f.store(f.local(0), f.constant(5)); f.store(f.plus(f.parameter(0), w), f.constant(6)); f.bare(kLibrary); });
    expected("a word below the stack pointer", word(0, "6"), [&](Case& f) { f.store(f.local(-w), f.constant(5)); f.store(f.local(0), f.constant(6)); f.bare(kLibrary); });
    // The place counts from the stack pointer at the call, not from where it was at the store.
    expected("a stack pointer that moves in front of the call", word(4 * w, "5"), [&](Case& f) { f.store(f.local(0), f.constant(5)); f.bare(kLibrary, 4 * w); });
    expected("a stack pointer that comes back", word(0, "5"), [&](Case& f) { f.store(f.local(0), f.constant(5)); f.bare(kLibrary, 4 * w); f.bare(kLibrary); }, kNoBodies, 1);
    expected("a word too far away", "", [&](Case& f) { f.store(f.local(0), f.constant(5)); f.bare(kLibrary, 256); });
    expected("the last word that is near enough", word(256 - w, "5"), [&](Case& f) { f.store(f.local(0), f.constant(5)); f.bare(kLibrary, 256 - w); });
    // A callee owns the words that it takes. A body says whether it leaves them alone.
    const auto writes = [&](Case& f) { f.store(f.incoming(abi.returnSlot()), f.constant(9)); };
    const auto reads = [&](Case& f) { f.load(f.constant(kGlobal)); };
    const auto twice = [&](Case& f) { f.store(f.local(0), f.constant(5)); f.bare(kNested); f.bare(kLibrary); };
    expected("a callee that changes its word", "", twice, {{kNested, body(abi, writes)}}, 1);
    expected("a callee that leaves it alone", word(0, "5"), twice, {{kNested, body(abi, reads)}}, 1);
    expected("a word that a callee gets the address of", "", [&](Case& f) { f.store(f.local(0), f.constant(5)); f.call(kOpaque, {f.local(0)}); f.bare(kLibrary); }, kNoBodies, 1);
    context = std::string(abi.name) + ", many words";
    Case f(abi);
    for (i64 n = 19; n >= 0; --n) f.store(f.local(4 * n), f.constant(static_cast<u64>(n) + 1, 4));
    f.bare(kLibrary);
    const Result r = run(f.finish(), options(abi, kNoBodies));
    std::string wanted;
    for (i64 n = 0; n < 20; ++n) wanted += (n ? " " : "") + std::to_string(4 * n) + ":4=" + std::to_string(n + 1);
    require(handedText(r, 0) == wanted, "every word is there, in order");
}

// ---- Sizes and the published text ----

void contracts(const Abi& abi) {
    context = std::string(abi.name) + ", contracts";
    using Kind = MemoryCallResult::Kind;
    Case f(abi);
    const Varnode text = f.slot(0);
    f.call(kAllocateMany, {f.constant(24), f.constant(3)});                          // 0
    f.call(kAllocateMany, {f.constant(abi.mask(abi.width) / 2), f.constant(1 << 20)});  // 1
    f.call(kUnsized, {f.constant(24)});                                               // 2
    f.call(kCopyNode, {text, f.constant(kGlobal), f.constant(abi.width)});            // 3
    f.call(kLibrary, {text, f.constant(1)});                                          // 4
    f.call(kErrno, {});                                                               // 5
    const auto ssa = f.finish();
    const Result r = run(ssa, options(abi, kNoBodies));
    require(r.analysis.contractCalls == 6 && r.analysis.callBarriers == 0, "every call has a contract");
    require(r.call(0).result.kind == Kind::kFresh && r.call(0).result.sized && r.call(0).result.size == 72, "size and count multiply");
    require(r.call(1).result.kind == Kind::kFresh && !r.call(1).result.sized, "an impossible size is not published");
    require(r.call(2).result.kind == Kind::kFresh && !r.call(2).result.sized, "an unknown size is not invented");
    require(r.call(3).result.kind == Kind::kArgument && r.call(3).state == MemorySummaryState::kWrites, "a copy returns its destination");
    require(std::any_of(r.call(3).writes.begin(), r.call(3).writes.end(), [&](const auto& w) { return w.address.kind == (alignment ? MemoryBaseKind::kSymbolic : MemoryBaseKind::kEntryStack) && w.width == abi.width; }), "a copy states its range");
    require(r.call(4).state == MemorySummaryState::kReachable && !r.call(4).complete(), "library state has no range");
    require(r.call(5).state == MemorySummaryState::kClean || abi.x86, "asking for the error number writes nothing");
    const std::string listing = r.analysis.toText(*ssa);
    require(listing.find("fixture r1") != std::string::npos && listing.find("convention model") != std::string::npos, "the listing names the contract set and the model");

    // Control can come back through the call: nothing behind it holds. Not so for a function
    // that made such a call and has returned since.
    for (bool nested : {false, true}) {
        Case g(abi);
        const Address store = g.stored(g.slot(0), g.constant(5));
        g.call(nested ? kNested : kTwice, {});
        const Address load = g.loaded(g.slot(0));
        const auto twice = g.finish();
        const Bodies known{{kNested, body(abi, [](Case& h) { h.call(kTwice, {}); })}};
        const Result second = run(twice, options(abi, known));
        if (nested) { require(second.analysis.convention && second.reads(load, store), "a finished function cannot return again"); continue; }
        require(!second.reads(load, store) && !second.analysis.convention && second.analysis.callBarriers == 1, "a call that can return twice ends the facts and the model");
    }
    // A callee that does not return leaves nothing to merge.
    Case g(abi);
    const Address store = g.stored(g.slot(0), g.constant(5));
    const u32 stops = g.reserve(), goes = g.reserve();
    const Varnode bit = g.temp(1);
    g.op(MintOp::kNotEqual, bit, g.parameter(0), g.constant(0));
    g.branch(bit, stops, goes);
    g.enter(stops); g.call(kStop, {g.slot(0)}); g.op(MintOp::kTrap);
    g.enter(goes);
    const Address load = g.loaded(g.slot(0));
    const auto ends = g.finish();
    const Result third = run(ends, options(abi, kNoBodies));
    require(third.analysis.convention && third.reads(load, store), "a path that stops does not reach the load");
}

// ---- Code that does not follow the convention ----

void contradictions(const Abi& abi) {
    struct Breaker { const char* label; bool follows; std::function<void(Case&)> write; bool close = true; };
    const auto saved = [](Case& f) { return f.reg(f.abi().saved[0]); };
    // What the end of a body takes its stack pointer from.
    const auto kept = [](Case& f) { return alignment ? f.reg(f.abi().saved.back()) : f.sp(); };
    // A scratch register no convention passes an argument in. 32-bit x86 has none, so a preserved one stands for it there.
    const bool ia32 = abi.arch == Arch::kX86_32;
    const u64 hidden = abi.arch == Arch::kAArch64 ? arm64::kXn(12) : abi.arch == Arch::kArm32 || abi.arch == Arch::kThumb ? arm32::kRn(12)
        : abi.arch == Arch::kRiscV32 || abi.arch == Arch::kRiscV64 ? riscv::kXn(6) : ia32 ? abi.saved[0] : x86::kGpr(11);
    const std::vector<Breaker> table{
        {"a callee that restores a preserved register", true, [&](Case& f) { f.store(f.slot(0), saved(f)); f.op(MintOp::kCopy, saved(f), f.constant(1)); f.op(MintOp::kCopy, saved(f), f.load(f.slot(0))); }},
        {"a callee that keeps its own value in a preserved register", false, [&](Case& f) { f.op(MintOp::kCopy, saved(f), f.constant(1)); }},
        {"a callee that leaves the stack pointer elsewhere", false, [&](Case& f) { f.op(MintOp::kAdd, kept(f), kept(f), f.constant(f.width())); }},
        {"a callee that leaves something on the stack", false, [&](Case& f) { f.op(MintOp::kSub, kept(f), kept(f), f.constant(f.width())); }},
        // Without a frame register the preserved ones are still in place.
        {"a callee that finds its stack pointer in memory", !alignment, [&](Case& f) { f.op(MintOp::kCopy, kept(f), f.load(f.constant(kGlobal))); }},
        // What a callee returns can come from the frame, where the register lies.
        {"a callee that puts a preserved register aside twice", true, [&](Case& f) {
            f.store(f.slot(0), saved(f)); f.op(MintOp::kCopy, saved(f), f.constant(1)); f.op(MintOp::kCopy, saved(f), f.load(f.slot(0)));
            f.store(f.slot(1), saved(f)); f.op(MintOp::kCopy, saved(f), f.constant(2)); f.load(f.call(kKeep, {f.slot(2)})); f.op(MintOp::kCopy, saved(f), f.load(f.slot(1))); }},
        {"a callee that puts something else aside the second time", false, [&](Case& f) {
            f.store(f.slot(0), saved(f)); f.op(MintOp::kCopy, saved(f), f.constant(1)); f.op(MintOp::kCopy, saved(f), f.plus(f.load(f.slot(0)), f.width()));
            f.store(f.slot(1), saved(f)); f.op(MintOp::kCopy, saved(f), f.constant(2)); f.op(MintOp::kCopy, saved(f), f.load(f.slot(1))); }},
        {"a callee that writes through a register of its caller", false, [&](Case& f) { f.store(f.reg(hidden), f.constant(1)); }},
        {"a callee that reads through a register of its caller", false, [&](Case& f) { f.load(f.reg(hidden)); }},
    };
    for (const Breaker& row : table) {
        context = std::string(abi.name) + ", " + row.label;
        Case f(abi);
        const Address store = f.stored(f.slot(0), f.constant(5));
        f.call(kNested, {f.constant(1)});
        const Address load = f.loaded(f.slot(0));
        const auto caller = f.finish();
        const Bodies known{{kNested, body(abi, row.write)}};
        const Result r = run(caller, options(abi, known));
        require(r.analysis.convention == row.follows, row.follows ? "is accepted" : "ends the model");
        require(!row.follows || r.reads(load, store), "the facts of the caller survive");
        require(row.follows || r.analysis.assumedDependencies == 0, "no assumption is left");
    }
    // A function in between that leaves the register alone hands it on.
    struct Middle { const char* label; bool own, scratch; std::function<void(Case&, Varnode)> write; };
    const std::vector<Middle> between{
        {"left alone", false, true, [](Case& f, Varnode) { f.call(kInner, {}); }},
        {"left alone and called back", false, true, [](Case& f, Varnode) { f.call(kInner, {}); f.call(kNested, {}); }},
        {"given another value", true, true, [](Case& f, Varnode at) { f.store(f.slot(0), at); f.op(MintOp::kCopy, at, f.constant(kGlobal)); f.call(kInner, {}); f.op(MintOp::kCopy, at, f.load(f.slot(0))); }},
        {"given another value on one path", false, true, [](Case& f, Varnode at) { f.store(f.slot(0), at); f.either([&] { f.op(MintOp::kCopy, at, f.constant(kGlobal)); }, [] {}); f.call(kInner, {}); f.op(MintOp::kCopy, at, f.load(f.slot(0))); }},
        {"restored before the call", false, false, [](Case& f, Varnode at) { f.store(f.slot(0), at); f.op(MintOp::kCopy, at, f.constant(1)); f.op(MintOp::kCopy, at, f.load(f.slot(0))); f.call(kInner, {}); }},
        {"restored behind another such call", false, false, [](Case& f, Varnode at) { f.store(f.slot(0), at); f.op(MintOp::kCopy, at, f.constant(kGlobal)); f.call(kInner, {}); f.op(MintOp::kCopy, at, f.load(f.slot(0))); f.call(kInner, {}); }},
        {"overwritten by a call before", true, true, [](Case& f, Varnode) { f.call(kFind, {f.constant(1), f.constant(1)}); f.call(kInner, {}); }},
    };
    for (const Middle& row : between) for (bool scratch : {false, true}) {
        if (scratch && (!row.scratch || ia32)) continue;
        const auto borrowed = [&](Case& f) { return f.reg(scratch ? hidden : f.abi().saved[0]); };
        const bool own = row.own && (scratch || std::string(row.label) != "overwritten by a call before");
        const std::vector<std::function<void(Case&)>> users{
            [&](Case& f) { f.store(borrowed(f), f.constant(1)); },
            // Part of a recursion.
            [&](Case& f) { f.store(borrowed(f), f.constant(1)); f.either([&] { f.call(kNested, {}); }, [] {}); },
            // Another register that is only put aside does not matter.
            [&](Case& f) { f.store(f.slot(1), f.reg(f.abi().saved[1])); f.store(borrowed(f), f.constant(1)); },
            // By way of an argument, next to one that is put aside.
            [&](Case& f) { f.store(f.slot(1), f.reg(f.abi().saved[1])); f.call(kInner + 0x10000, {borrowed(f)}); },
            // By way of a copy on the stack.
            [&](Case& f) { f.store(f.slot(1), borrowed(f)); f.store(f.load(f.slot(1)), f.constant(1)); },
        };
        for (size_t user = 0; user < users.size(); ++user) {
            const auto& use = users[user];
            context = std::string(abi.name) + ", " + (scratch ? "scratch" : "preserved") + " register of the caller " + row.label + ", use " + std::to_string(user);
            const Bodies bodies{{kNested, body(abi, [&](Case& f) { row.write(f, borrowed(f)); }, kNested, true)}, {kInner, body(abi, use, kInner, true)},
                                {kInner + 0x10000, body(abi, [](Case& f) { f.store(f.parameter(0), f.constant(1)); }, kInner + 0x10000)}};
            Case f(abi);
            const Address store = f.stored(f.slot(0), f.constant(5));
            f.call(kNested, {});
            const Address load = f.loaded(f.slot(0));
            const auto caller = f.finish();
            const Result r = run(caller, options(abi, bodies));
            require(r.analysis.convention == own, own ? "is the business of the function in between" : "ends the model");
            require(!own || (r.reads(load, store) && r.call(0).state == MemorySummaryState::kReachable), "a private frame survives");
        }
    }
    // The caller itself looks at a register behind a call that need not hold anything.
    context = std::string(abi.name) + ", register read back after a call";
    Case f(abi);
    const Address store = f.stored(f.slot(0), f.constant(5));
    f.call(kFind, {f.constant(1), f.constant(1)});
    f.store(f.constant(kGlobal), f.reg(ia32 ? x86::kRcx : hidden));
    const Address load = f.loaded(f.slot(0));
    const auto caller = f.finish();
    const Result r = run(caller, options(abi, kNoBodies));
    require(!r.reads(load, store) && r.analysis.callBarriers == 1 && r.call(0).state == MemorySummaryState::kUnknown, "such a call is a barrier");
    // A shift by an unknown amount keeps the old flags when the amount is zero.
    const u64 flag = abi.x86 ? x86::kFlagZf : abi.arch == Arch::kAArch64 ? arm64::kFlagZ : abi.arch == Arch::kArm32 || abi.arch == Arch::kThumb ? arm32::kFlagZ : 0;
    for (bool tested : {false, true}) {
        if (!flag) break;  // RISC-V.
        context = std::string(abi.name) + (tested ? ", flag of a callee tested" : ", flag of a callee kept and not tested");
        Case g(abi);
        const Address before = g.stored(g.slot(0), g.constant(5));
        g.call(kFind, {g.constant(1), g.constant(1)});
        const Varnode bit = g.temp(1), zero = Varnode::reg(flag, 1);
        g.op(MintOp::kNotEqual, bit, g.parameter(0), g.constant(0));
        for (unsigned times = 0; times < 2; ++times) g.choose(zero, bit, zero, g.constant(1, 1));
        if (tested) g.store(g.constant(kGlobal), zero);
        const Address after = g.loaded(g.slot(0));
        const auto keeper = g.finish();
        const Result s = run(keeper, options(abi, kNoBodies));
        require(s.reads(after, before) == !tested && s.analysis.callBarriers == unsigned(tested), tested ? "the call says nothing" : "the call keeps its effects");
    }
}

// ---- Callees that take their arguments off the stack ----

void cleanups(const Abi& abi) {
    const bool allowed = abi.arch == Arch::kX86_32;
    const auto removing = [&](u64 bytes, Address entry = kNested) { Case f(abi, entry); f.store(f.constant(kGlobal), f.constant(1)); return f.finish(true, bytes); };
    const u64 word = abi.width;
    struct Pair { u64 callee, caller; };
    for (const Pair pair : {Pair{0, 0}, Pair{2 * word, 2 * word}, Pair{0, word}, Pair{word, 0}, Pair{word, 2 * word}, Pair{2 * word, word}}) {
        // Directly, and out of sight of the caller. The function in between answers for its own frame.
        for (bool between : {false, true}) {
            const bool follows = between || pair.callee == (allowed ? pair.caller : 0);
            context = std::string(abi.name) + ", a callee that removes " + std::to_string(pair.callee) + " bytes for a caller that expects " + std::to_string(pair.caller) + (between ? ", one call further down" : "");
            const Bodies known{{kNested, removing(pair.callee)}, {kInner, body(abi, [&](Case& f) { f.call(kNested, {}, pair.caller); }, kInner)}};
            Case f(abi);
            const Address store = f.stored(f.slot(0), f.constant(5));
            if (between) f.call(kInner, {}); else f.call(kNested, {}, pair.caller);
            const Address load = f.loaded(f.slot(0));
            const auto caller = f.finish();
            const Result r = run(caller, options(abi, known));
            require(r.analysis.convention == follows, follows ? "is accepted" : "ends the model");
            require(!follows || r.reads(load, store), "the frame of the caller stays where it is");
        }
    }
    if (!allowed) return;
    const auto accepted = [&](const char* label, bool yes, u64 removed, const Bodies& known) {
        context = std::string(abi.name) + ", " + label;
        Case f(abi);
        const Address store = f.stored(f.slot(0), f.constant(5));
        f.call(kNested, {}, removed);
        const Address load = f.loaded(f.slot(0));
        const auto caller = f.finish();
        const Result r = run(caller, options(abi, known));
        require(r.analysis.convention == yes && r.reads(load, store) == yes, yes ? "is accepted" : "ends the model");
    };
    const auto twice = [&](u64 one, u64 other) {
        Case f(abi, kNested);
        const u32 yes = f.reserve(), no = f.reserve(); const Varnode bit = f.temp(1);
        f.op(MintOp::kNotEqual, bit, f.parameter(0), f.constant(0));
        f.branch(bit, yes, no);
        f.enter(yes); f.leaveFrame(one);
        f.enter(no);
        return f.finish(true, other);
    };
    accepted("returns that remove the same", true, 8, {{kNested, twice(8, 8)}});
    accepted("returns that remove different amounts", false, 8, {{kNested, twice(8, 4)}});
    accepted("returns that remove different amounts, the other one", false, 4, {{kNested, twice(8, 4)}});
    {
        Case f(abi, kNested);
        f.either([&] { f.call(kNested, {}, 8); }, [] {});
        accepted("a recursion of such a callee", true, 8, {{kNested, f.finish(true, 8)}});
    }
    {
        Case f(abi, kNested);
        f.either([&] { f.call(kNested, {}); }, [] {});
        // Like a function in between it answers for its own frame.
        accepted("a recursion that forgets it", true, 8, {{kNested, f.finish(true, 8)}});
    }
    {
        Case f(abi, kNested);
        const u32 again = f.reserve(); f.jump(again); f.enter(again); f.jump(again);
        accepted("a callee that never returns", true, 0, {{kNested, f.finish(false)}});
    }
    // A library function takes nothing.
    for (u64 removed : {0, 4}) {
        context = std::string(abi.name) + ", a library function for a caller that expects " + std::to_string(removed) + " bytes less";
        Case f(abi);
        f.call(kFind, {f.constant(1), f.constant(1)}, removed);
        const auto caller = f.finish();
        require(run(caller, options(abi, kNoBodies)).analysis.convention == (removed == 0), "the contract says how the stack is left");
    }
    // A protected call ends its block. The stack pointer moves in the next one, and not on the way to the pad.
    context = std::string(abi.name) + ", a protected call";
    const Bodies known{{kNested, removing(8)}};
    for (u64 removed : {8, 4, 0}) {
        Case f(abi);
        const Address store = f.stored(f.slot(0), f.constant(5));
        f.op(MintOp::kCall, {}, f.constant(kNested));
        const u32 after = f.reserve(), pad = f.reserve();
        f.pad(0, pad); f.falls(after);
        f.enter(after);
        if (removed) { f.cleanUp(removed); f.op(MintOp::kSub, f.sp(), f.sp(), f.constant(removed)); }
        const Address load = f.loaded(f.slot(0));
        f.leaveFrame();
        f.enter(pad); f.op(MintOp::kUndefined, f.reg(abi.result));
        const Address caught = f.loaded(f.slot(0));
        const auto caller = f.finish();
        const Result r = run(caller, options(abi, known));
        require(r.analysis.convention == (removed == 8), removed == 8 ? "is accepted" : "ends the model");
        require(removed != 8 || (r.reads(load, store) && r.reads(caught, store)), "both ways see the frame");
    }
}

// ---- 32-bit x86: arguments in registers, and what lies above the arguments ----

void registerArguments(const Abi& abi) {
    if (abi.further.empty()) return;
    const Varnode result = Varnode::reg(abi.result, abi.width);
    struct Callee { const char* label; bool kept; std::function<void(Case&, Varnode given)> write; bool returned = false; };
    const std::vector<Callee> table{
        {"a callee that reads it", true, [](Case& f, Varnode given) { f.load(given); }},
        {"a callee that keeps it", false, [](Case& f, Varnode given) { f.store(f.constant(kGlobal), given); }},
        {"a callee that writes through it", false, [](Case& f, Varnode given) { f.store(given, f.constant(6)); }},
        {"a callee that never looks at it", true, [](Case& f, Varnode) { f.store(f.constant(kGlobal), f.constant(6)); }},
        {"a callee that writes the register first", true, [](Case& f, Varnode given) { f.op(MintOp::kCopy, given, f.constant(kGlobal + 0x100)); f.store(f.constant(kGlobal), given); }},
        {"a callee that hands it on", false, [](Case& f, Varnode) { f.bare(kInner); }},
        {"a callee that hands it on and calls an unknown one", false, [=](Case& f, Varnode given) { const Varnode copy = f.copy(given); f.op(MintOp::kCopy, given, f.constant(1)); f.call(kOpaque, {f.constant(1)}); f.op(MintOp::kCopy, given, copy); f.bare(kInner); }},
        {"a callee that jumps on with it", false, [](Case& f, Varnode) { const u32 away = f.reserve(), on = f.reserve(); f.branch(f.unclear(), away, on); f.enter(away); f.op(MintOp::kBranch, {}, f.constant(kInner)); f.enter(on); }},
        {"a callee with an instruction without a model", false, [](Case& f, Varnode) { f.op(MintOp::kIntrinsic); }},
        {"a callee that calls an unknown one and does not look at it", true, [](Case& f, Varnode given) { f.op(MintOp::kCopy, given, f.constant(1)); f.call(kOpaque, {f.constant(1)}); }},
        {"a callee that returns it", false, [=](Case& f, Varnode given) { f.op(MintOp::kCopy, result, given); }, true},
    };
    // The address is in the register and nowhere else when the callee begins.
    const auto handed = [&](Case& f, Varnode given, Address target, bool returned = false) {
        const Varnode at = f.call(kAllocate, {f.constant(16)});
        const Address store = f.stored(at, f.constant(5));
        f.op(MintOp::kCopy, result, f.constant(1));
        f.op(MintOp::kCopy, given, at);
        f.bare(target);
        if (returned) f.store(f.copy(result), f.constant(6));
        f.op(MintOp::kMemoryFence);
        return std::make_pair(store, f.loaded(at));
    };
    const auto judge = [&](Case& f, const std::pair<Address, Address>& places, const Bodies& known, unsigned registers, bool kept) {
        const auto caller = f.finish();
        auto with = options(abi, known);
        with.registerArguments = static_cast<u8>(registers);
        const Result r = run(caller, with);
        require(r.analysis.convention, "the model applies");
        require(r.reads(places.second, places.first) == kept, kept ? "the object stays private" : "the object is out");
        return r;
    };
    for (const u64 name : abi.further) {
        const std::string where = std::string(abi.name) + ", an address in " + registerName(abi.arch, name, abi.width) + " and ";
        const auto taking = [&](const std::function<void(Case&, Varnode)>& write, Address entry) { return body(abi, [&](Case& f) { write(f, f.reg(name)); }, entry, true); };
        for (const Callee& row : table) {
            context = where + row.label;
            const Bodies known{{kNested, taking(row.write, kNested)}, {kInner, taking([](Case& f, Varnode given) { f.store(f.constant(kGlobal), given); }, kInner)}};
            Case f(abi);
            judge(f, handed(f, f.reg(name), kNested, row.returned), known, 0, row.kept);
        }
        // On Windows a function that nobody has seen can take ecx and edx, and one of the same file also eax.
        const size_t order = static_cast<size_t>(std::find(abi.further.begin(), abi.further.end(), name) - abi.further.begin());
        for (const unsigned registers : {0u, 2u, 3u}) {
            context = where + "an unknown callee that can have " + std::to_string(registers) + " arguments in registers";
            Case f(abi);
            judge(f, handed(f, f.reg(name), kOpaque), kNoBodies, registers, order >= registers);
        }
        for (const Address target : {Address{kLibrary}, Address{kScan}}) {
            context = where + "a library function";
            Case f(abi);
            judge(f, handed(f, f.reg(name), target), kNoBodies, 3, true);
        }
        context = where + "a callee that adds to it";
        const Bodies known{{kNested, taking([=](Case& f, Varnode given) { f.op(MintOp::kCopy, result, f.plus(given, 24)); }, kNested)}};
        Case f(abi);
        const Result r = judge(f, handed(f, f.reg(name), kNested), known, 0, true);
        require(r.call(1).result.kind == MemoryCallResult::Kind::kArgument && r.call(1).result.argument == 8 + order && r.call(1).result.offset == 24, "the result is that argument plus 24");
    }
    // A function puts a register of its caller aside in the word above the arguments of a call.
    struct Above { const char* label; bool follows; Address target; std::function<void(Case&)> write, further = [](Case&) {}; };
    const auto keep = [](Case& f, size_t n) { f.store(f.constant(kGlobal), f.parameter(n)); };
    const std::vector<Above> above{
        {"a callee that keeps the word below", true, kInner, [=](Case& f) { keep(f, 0); }},
        {"a callee that keeps that word", false, kInner, [=](Case& f) { keep(f, 1); }},
        // As functions with a variable number of arguments do.
        {"a callee that looks for more behind its first argument", true, kInner, [](Case& f) { f.call(kThird, {f.incoming(f.abi().returnSlot())}); },
            [](Case& f) { f.store(f.constant(kGlobal), f.load(f.plus(f.parameter(0), f.width()))); }},
        // Its own return address lies in front of them.
        {"a callee that hands both words on in place", false, kInner, [](Case& f) { f.through(kThird, {}); }, [=](Case& f) { keep(f, 2); }},
        {"an unknown callee", true, kOpaque, [](Case&) {}},
    };
    for (const Above& row : above) {
        context = std::string(abi.name) + ", a register of the caller above the arguments of " + row.label;
        const Bodies known{{kNested, body(abi, [&](Case& f) { f.store(f.local(f.width()), f.reg(abi.saved[0])); f.store(f.local(0), f.constant(kGlobal)); f.bare(row.target); }, kNested, true)},
                           {kInner, body(abi, row.write, kInner, true)}, {kThird, body(abi, row.further, kThird, true)}};
        Case f(abi);
        const Address store = f.stored(f.slot(0), f.constant(5));
        f.call(kNested, {});
        const Address load = f.loaded(f.slot(0));
        const auto caller = f.finish();
        const Result r = run(caller, options(abi, known));
        require(r.analysis.convention == row.follows && r.reads(load, store) == row.follows, row.follows ? "is no argument" : "is one");
    }
}

// ---- What rests on the convention alone ----

void marks(const Abi& abi) {
    const auto quiet = [](Case&) {};
    const auto frame = [](Case& f) { f.store(f.slot(0), f.constant(1)); f.load(f.slot(0)); };
    const auto again = [](Case& f) { f.either([&] { f.call(kNested, {}); }, [] {}); };
    struct Callee { const char* label; bool framed, recursive; std::function<void(Case&)> write; std::function<void(Case&)> inner = {}; };
    const std::vector<Callee> table{
        {"a callee that writes nothing", false, false, quiet},
        {"a callee with a frame of its own", true, false, frame},
        {"a callee of one with a frame", true, false, [](Case& f) { f.call(kInner, {}); }, frame},
        {"a recursion that writes nothing", false, true, again},
        {"a recursion with frames", true, true, [&](Case& f) { frame(f); again(f); }},
    };
    for (const Callee& row : table) {
        Bodies known{{kNested, body(abi, row.write, kNested, true)}};
        if (row.inner) known[kInner] = body(abi, row.inner, kInner, true);
        // On x86 the call itself writes a return address below the stack pointer, and a body
        // that rounds its stack pointer puts a register aside.
        const bool below = row.framed || abi.x86 || alignment;
        for (Object object : {Object::kGlobal, Object::kArgument}) check(abi, {row.label, object, {!below, true}, [](Case& f, Varnode) { f.call(kNested, {}); }}, known);
        // A frame lies below the bytes of its caller, whatever else the convention says. How
        // deep a recursion goes is something nobody shows.
        if (!alignment) check(abi, {row.label, Object::kFrame, {!below || !row.recursive, true}, [](Case& f, Varnode) { f.call(kNested, {}); }}, known);
        Case f(abi);
        f.call(kNested, {});
        const auto caller = f.finish();
        require(run(caller, options(abi, known)).call(0).assumed == below, below ? "the effect of the call is marked" : "the effect of the call is proven");
    }
    // Callees whose own code can only be read with the convention.
    const std::vector<std::pair<const char*, std::function<void(Case&)>>> leaning{
        {"a callee that writes through a pointer from memory", [](Case& f) { f.store(f.load(f.constant(kGlobal + 64)), f.constant(1)); }},
        {"a callee that writes at an index into its own frame", [](Case& f) { const Varnode moved = f.temp(); f.op(MintOp::kAdd, moved, f.slot(0), f.parameter(1)); f.store(moved, f.constant(1)); }},
        {"a callee that restores a register behind a write that could hit its frame", [](Case& f) {
            const Varnode saved = f.reg(f.abi().saved[0]); f.store(f.slot(0), saved); f.op(MintOp::kCopy, saved, f.constant(1)); f.store(f.parameter(0), f.constant(1)); f.op(MintOp::kCopy, saved, f.load(f.slot(0))); }},
    };
    for (const auto& row : leaning) {
        const Bodies known{{kNested, body(abi, row.second)}};
        check(abi, {row.first, Object::kFrame, {false, true}, [](Case& f, Varnode) { f.call(kNested, {f.slot(1), f.constant(8)}); }}, known);
    }
    // An address that is known only because a slot survived a call.
    context = std::string(abi.name) + ", a write at such an address";
    Case f(abi);
    f.store(f.slot(1), f.slot(2));
    f.call(kFind, {f.constant(1), f.constant(1)});
    const Address store = f.stored(f.slot(0), f.constant(5));
    f.store(f.load(f.slot(1)), f.constant(1));
    const Address load = f.loaded(f.slot(0));
    const auto ssa = f.finish();
    const Result r = run(ssa, options(abi, kNoBodies));
    require(r.reads(load, store) && r.access(load).assumed, "what it leaves alone is marked");
}

// ---- Arguments on the stack ----

void stackArguments(const Abi& abi) {
    const size_t position = std::max<size_t>(abi.arguments.size(), 1);  // The first one on the stack, and not the first of all.
    const auto values = [&](Case& f, Varnode last) { std::vector<Varnode> all(position, f.constant(1)); all.push_back(last); return all; };
    struct Callee { const char* label; bool kept; std::function<void(Case&)> write; };
    const std::vector<Callee> table{
        {"an address handed over on the stack and not kept", true, [&](Case& f) { f.load(f.parameter(position)); }},
        {"an address handed over on the stack and kept", false, [&](Case& f) { f.store(f.constant(kGlobal), f.parameter(position)); }},
        {"an address handed over on the stack and written through", false, [&](Case& f) { f.store(f.parameter(position), f.constant(1)); }},
        {"a callee that never looks at its stack arguments", true, [&](Case& f) { f.load(f.constant(kGlobal)); }},
    };
    for (const Callee& row : table) {
        const Bodies known{{kNested, body(abi, row.write)}};
        check(abi, {row.label, Object::kNew, {false, row.kept}, [&](Case& f, Varnode at) { f.call(kNested, values(f, at)); f.op(MintOp::kMemoryFence); }}, known);
    }
    check(abi, {"an unknown callee looks at the stack", Object::kNew, {false, false}, [&](Case& f, Varnode at) { f.call(kOpaque, values(f, at)); }, true});
    // An incoming address on the stack, read again after the call.
    context = std::string(abi.name) + ", stack arguments of the caller";
    for (bool writes : {false, true}) {
        const Bodies known{{kNested, body(abi, [&](Case& f) {
            if (writes) f.store(f.incoming(abi.returnSlot() + abi.stackArgument(position)), f.constant(7));
        })}};
        Case f(abi);
        const Address store = f.stored(f.local(abi.stackArgument(position)), f.constant(5));
        f.call(kNested, {});
        const Address load = f.loaded(f.local(abi.stackArgument(position)));
        const auto caller = f.finish();
        const Result r = run(caller, options(abi, known));
        require(r.analysis.convention && r.reads(load, store) == !writes, writes ? "a callee may use its argument words" : "a callee that does not leaves them");
    }
}

// ---- What nobody looks at ----

void unread(const Abi& abi) {
    // The same call each time, and something that names a register it leaves unknown.
    struct Row { const char* label; bool barrier; std::function<void(Case&)> event; };
    std::vector<Row> table;
    const u64 flag = abi.x86 ? x86::kFlagCf : abi.arch == Arch::kAArch64 ? arm64::kFlagC : abi.arch == Arch::kArm32 || abi.arch == Arch::kThumb ? arm32::kFlagC : 0;
    if (flag) {
        const Varnode carry = Varnode::reg(flag, 1);
        const auto shifted = [=](Case& f, u64 distance) { const Varnode value = f.temp(1); f.choose(value, f.constant(distance, 1), carry, f.constant(1, 1)); f.store(f.constant(kGlobal), value); };
        table.push_back({"a flag for a result nobody needs", false, [=](Case& f) { const Varnode one = f.temp(1), two = f.temp(1); f.op(MintOp::kXor, one, carry, f.constant(1, 1)); f.op(MintOp::kAnd, two, one, f.constant(1, 1)); }});
        table.push_back({"the same for a result that is stored", true, [=](Case& f) { const Varnode one = f.temp(1); f.op(MintOp::kXor, one, carry, f.constant(1, 1)); f.store(f.constant(kGlobal), one); }});
        table.push_back({"a flag that a known choice leaves out", false, [=](Case& f) { shifted(f, 0); }});
        table.push_back({"a flag that a known choice takes", true, [=](Case& f) { shifted(f, 1); }});
    }
    const bool riscv = abi.arch == Arch::kRiscV64 || abi.arch == Arch::kRiscV32;
    if (riscv) table.push_back({"the rounding mode", false, [](Case& f) { f.store(f.constant(kGlobal), Varnode::reg(riscv::kFrm, 8)); }});
    const Varnode second = abi.arch == Arch::kAArch64 ? Varnode::reg(arm64::kVn(1), 16) : abi.x86 ? Varnode::reg(x86::kXmmN(1), 16) : riscv ? Varnode::reg(riscv::kF0 + 8 * 11, 8) : Varnode::reg(arm32::kV0 + 16, 16);
    table.push_back({"a part of the result in the second vector register", false, [=](Case& f) { f.store(f.constant(kGlobal), second); }});
    // Of the wide registers only those as wide as a pointer are looked at.
    if (riscv && abi.width == 8) table.push_back({"the floating-point flags", true, [](Case& f) { f.store(f.constant(kGlobal), Varnode::reg(riscv::kFflags, 8)); }});
    for (const Row& row : table) {
        context = std::string(abi.name) + ", read behind a call: " + row.label;
        Case f(abi);
        const Address store = f.stored(f.slot(0), f.constant(5));
        f.call(kFind, {f.constant(1), f.constant(1)});
        row.event(f);
        const Address load = f.loaded(f.slot(0));
        const auto caller = f.finish();
        const Result r = run(caller, options(abi, kNoBodies));
        require(r.analysis.convention && r.reads(load, store) != row.barrier && r.analysis.callBarriers == unsigned(row.barrier), row.barrier ? "the call says nothing" : "the call keeps its effects");
    }
    if (riscv) {
        context = std::string(abi.name) + ", a callee that looks at the rounding mode";
        Case f(abi);
        const Address store = f.stored(f.slot(0), f.constant(5));
        f.call(kNested, {f.constant(1)});
        const Address load = f.loaded(f.slot(0));
        const auto caller = f.finish();
        const Bodies known{{kNested, body(abi, [](Case& g) { g.store(g.constant(kGlobal), Varnode::reg(riscv::kFrm, 8)); })}};
        const Result r = run(caller, options(abi, known));
        require(r.analysis.convention && r.reads(load, store), "takes nothing from its caller");
    }
    if (abi.arguments.empty()) {
        // The argument stays where it lies. The function looks at it only after the callee returned a place behind it.
        context = std::string(abi.name) + ", an argument that a callee returns before anybody loads it";
        const i64 behind = 2 * abi.width;
        const Bodies known{{kNested, body(abi, [&](Case& g) { g.give(g.plus(g.parameter(0), behind)); })}};
        Case f(abi, 0x1000, true);
        const Varnode held = f.copy(f.sp()), top = f.copy(f.incoming(abi.returnSlot()));
        f.op(MintOp::kCopy, f.sp(), top); f.op(MintOp::kCall, {}, f.constant(kNested));
        const Varnode result = f.copy(f.reg(abi.result)); f.op(MintOp::kCopy, f.sp(), held);
        const Address returned = f.stored(result, f.constant(5));
        const Varnode given = f.parameter(0);
        const Address named = f.last(), direct = f.loaded(f.plus(given, behind));
        const Result r = run(f.finish(), options(abi, known));
        for (const Address place : {returned, direct}) {
            const MemoryAddress& at = r.access(place).address;
            require(r.analysis.convention && at.kind == MemoryBaseKind::kSymbolic && at.base == r.function->insns.at(r.at(named)).dest && at.offset == behind, "the load names the argument, and both places lie behind it");
        }
        require(r.reads(direct, returned), "so the load has the store in front of it");
    }
    // Arguments that lie where they came, for a callee of the same convention.
    for (const bool named : {false, true}) {
        context = std::string(abi.name) + (named ? ", arguments that the function names" : ", arguments that the function only hands on");
        Case f(abi, 0x1000, true);
        const size_t positions = MemoryCallInputs().passed.size(), count = std::min<size_t>(abi.arguments.empty() ? 2 : abi.arguments.size(), positions);
        if (named) for (size_t n = 0; n < count; ++n) f.load(f.parameter(n));
        if (abi.arguments.size() > 1) f.op(MintOp::kCopy, f.reg(abi.arguments[1]), f.constant(7));
        // A jump leaves the stack as it was at entry. A call has an area of its own.
        if (abi.arguments.empty()) {
            const Varnode held = f.copy(f.sp()), top = f.copy(f.incoming(abi.returnSlot()));
            f.op(MintOp::kCopy, f.sp(), top); f.op(MintOp::kCall, {}, f.constant(kFind)); f.op(MintOp::kCopy, f.sp(), held);
        } else {
            f.bare(kFind);
        }
        f.bare(kFind);
        const auto caller = f.finish();
        const Result r = run(caller, options(abi, kNoBodies));
        require(r.analysis.convention && r.analysis.inputs.size() == 2, "both calls are described");
        for (size_t n = 0; n < positions; ++n) {
            const bool written = n == 1 && abi.arguments.size() > 1;
            const auto expected = !named && !written && n < count ? static_cast<u8>(n) : MemoryCallInputs::kNotPassed;
            if (abi.arguments.empty() ? n < count : n < abi.arguments.size()) require(r.analysis.inputs[0].passed[n] == expected, "argument " + std::to_string(n) + (expected == n ? " is named by its position" : " has a value or none that is known"));
            require(r.analysis.inputs[1].passed[n] == MemoryCallInputs::kNotPassed, "a call leaves nothing in its place");
        }
    }
}

// ---- Registers of the caller, put aside in the frame ----

void saves(const Abi& abi) {
    const u8 w = abi.width;
    const auto shown = [](Case& f, Varnode at) { f.store(f.constant(kGlobal), at); f.op(MintOp::kMemoryFence); };
    const auto kept = [&](Case& f) { return f.reg(abi.saved[0]); };
    struct Row { const char* label; bool stays; std::function<void(Case&, Varnode slot)> event; std::function<Varnode(Case&)> value; };
    // The slot is the second one, so that other objects lie on both sides.
    std::vector<Row> table{
        {"an address of another object does not reach the slot", true, [&](Case& f, Varnode) { shown(f, f.slot(0)); }, kept},
        {"neither does an unknown callee that has it", true, [&](Case& f, Varnode) { f.call(kOpaque, {f.slot(0)}); }, kept},
        {"nor a write of unknown length", true, [&](Case& f, Varnode) { f.call(kCopyNode, {f.slot(0), f.constant(kGlobal), f.parameter(0)}); }, kept},
        {"nor an unknown index", true, [&](Case& f, Varnode) { const Varnode moved = f.temp(); f.op(MintOp::kAdd, moved, f.slot(0), f.parameter(1)); f.store(moved, f.constant(1)); }, kept},
        {"a write of known length can", false, [&](Case& f, Varnode) { f.call(kCopyNode, {f.slot(0), f.constant(kGlobal), f.constant(4u * w)}); }, kept},
        {"an address of the slot itself makes it an object", false, [&](Case& f, Varnode at) { shown(f, at); }, kept},
        {"so does one inside the slot", false, [&](Case& f, Varnode at) { shown(f, f.plus(at, w / 2)); }, kept},
        {"and one that a callee reads", false, [&](Case& f, Varnode at) { f.store(f.constant(kGlobal), f.slot(0)); f.call(kOpaque, {at}); }, kept},
        {"one of two addresses", false, [&](Case& f, Varnode at) { const Varnode bit = f.temp(1), either = f.temp(); f.op(MintOp::kNotEqual, bit, f.parameter(1), f.constant(0)); f.choose(either, bit, at, f.slot(0)); shown(f, either); }, kept},
        {"one of two addresses behind a join", false, [&](Case& f, Varnode at) { const Varnode either = f.reg(abi.saved[2]), other = f.slot(0); f.either([&] { f.op(MintOp::kCopy, either, at); }, [&] { f.op(MintOp::kCopy, either, other); }); shown(f, either); }, kept},
        {"an address hidden in a number that a callee gets", false, [&](Case& f, Varnode at) { const Varnode hidden = f.temp(); f.op(MintOp::kXor, hidden, at, f.constant(0x55)); f.store(f.constant(kGlobal), f.slot(0)); f.call(kOpaque, {hidden}); }, kept},
        {"an address that is only compared shows nothing", true, [&](Case& f, Varnode at) { const Varnode bit = f.temp(1); f.op(MintOp::kNotEqual, bit, at, f.parameter(0)); f.store(f.slot(2), bit); shown(f, f.slot(0)); }, kept},
        {"nor does a result nobody uses", true, [&](Case& f, Varnode at) { const Varnode unused = f.temp(), rest = f.temp(); f.op(MintOp::kXor, unused, at, f.constant(0x48)); f.op(MintOp::kAnd, rest, unused, f.constant(8)); shown(f, f.slot(0)); }, kept},
        {"another value in the slot makes it a variable", false, [&](Case& f, Varnode at) { f.either([&] { f.store(at, f.constant(1)); f.store(at, f.reg(abi.saved[0])); }, [&] {}); shown(f, f.slot(0)); }, kept},
        {"so does a look at half of it", false, [&](Case& f, Varnode at) { f.load(at, w / 2); shown(f, f.slot(0)); }, kept},
        {"and an atomic access", false, [&](Case& f, Varnode at) { const Varnode old = f.temp(); f.op(MintOp::kAtomicLoad, old, at); shown(f, f.slot(0)); }, kept},
        {"registers above a shown one belong to the same copy", false, [&](Case& f, Varnode at) { f.store(f.plus(at, -w), f.reg(abi.saved[1])); shown(f, f.plus(at, -w)); }, kept},
        {"a register that came back from one slot and goes to another", true, [&](Case& f, Varnode) { shown(f, f.slot(0)); }, [&](Case& f) { f.store(f.slot(2), kept(f)); return f.load(f.slot(2)); }},
        {"a register further up does not", true, [&](Case& f, Varnode) { f.store(f.slot(0), f.reg(abi.saved[1])); f.store(f.plus(f.slot(0), -3 * w), f.constant(1)); shown(f, f.plus(f.slot(0), -3 * w)); }, kept},
        {"bytes below the stack pointer belong to a callee", false, [&](Case& f, Varnode) { f.op(MintOp::kAdd, f.sp(), f.sp(), f.constant(20u * w)); f.bare(kFind); f.op(MintOp::kSub, f.sp(), f.sp(), f.constant(20u * w)); }, kept},
        {"an unmodelled instruction ends this fact too", false, [&](Case& f, Varnode) { f.op(MintOp::kIntrinsic); }, kept},
        {"a return with another stack pointer installs registers", false, [&](Case& f, Varnode) { shown(f, f.slot(0)); f.leap(false); }, kept},
        {"a jump with another stack pointer as well", false, [&](Case& f, Varnode) { shown(f, f.slot(0)); f.leap(true); }, kept},
        {"a scratch register is nothing to come back for", false, [&](Case& f, Varnode) { shown(f, f.slot(0)); }, [&](Case& f) {
            return f.reg(abi.x86 ? x86::kRax : abi.arch == Arch::kAArch64 ? arm64::kXn(9) : abi.arch == Arch::kArm32 || abi.arch == Arch::kThumb ? arm32::kRn(12) : riscv::kXn(5)); }},
        {"nor is a value made here", false, [&](Case& f, Varnode) { shown(f, f.slot(0)); }, [&](Case& f) { return f.plus(f.reg(abi.saved[0]), 1); }},
    };
    // `call next; pop reg; add reg, distance`: the address of the tables in position-independent code for 32-bit x86.
    const bool based = abi.x86 && w == 4;
    const auto position = [](Case& f, int bytes, bool taken) {
        const Varnode at = f.slot(2), here = f.constant(f.last() + 2 + bytes);
        f.store(at, taken ? here : f.constant(kGlobal)); f.load(at); f.load(at);
        return here;
    };
    const auto distant = [=](Case& f) { return f.plus(position(f, 5, true), 0x2000); };
    const auto first = [&](Case& f, Varnode) { shown(f, f.slot(0)); };
    table.push_back({"the address of the tables is no object of the program", based, first, distant});
    table.push_back({"it is found through a copy", based, first, [=](Case& f) { return f.copy(distant(f)); }});
    table.push_back({"an address of its slot makes it one", false, [&](Case& f, Varnode at) { shown(f, at); }, distant});
    table.push_back({"so does another value there", false, [&](Case& f, Varnode at) { f.either([&] { f.store(at, f.constant(kGlobal)); f.store(at, f.constant(1)); }, [&] {}); shown(f, f.slot(0)); }, distant});
    table.push_back({"a sum with another constant is an address of the program", false, first, [=](Case& f) { return f.plus(position(f, 5, false), 0x2000); }});
    table.push_back({"so is one with an address that is not behind a call", false, first, [=](Case& f) { return f.plus(position(f, 4, true), 0x2000); }});
    table.push_back({"and the position itself", false, first, [=](Case& f) { return position(f, 5, true); }});
    if (!abi.arguments.empty()) {
        const Varnode first = Varnode::reg(abi.arguments[0], w);
        table.push_back({"one of two addresses in an argument register", false, [&](Case& f, Varnode at) {
            const Varnode other = f.slot(0), argument = f.reg(abi.arguments[0]); f.either([&] { f.op(MintOp::kCopy, argument, at); }, [&] { f.op(MintOp::kCopy, argument, other); }); f.bare(kOpaque); }, kept});
        table.push_back({"an address the callee does not read", true, [&](Case& f, Varnode at) { f.call(kKeep, {f.slot(0), at}); f.op(MintOp::kMemoryFence); }, kept});
        table.push_back({"nor is an argument", false, [&](Case& f, Varnode) { shown(f, f.slot(0)); }, [=](Case&) { return first; }});
        table.push_back({"argument registers below the slot are the start of a copy", false, [=](Case& f, Varnode at) { f.store(f.plus(at, -w), first); shown(f, f.plus(at, -w)); }, kept});
        table.push_back({"also behind a gap of one word", false, [=](Case& f, Varnode at) { f.store(f.plus(at, -2 * w), first); shown(f, f.plus(at, -2 * w)); }, kept});
        table.push_back({"but not further away", true, [=](Case& f, Varnode) { f.store(f.plus(f.slot(0), -w), first); shown(f, f.plus(f.slot(0), -w)); }, kept});
    }
    for (const Row& row : table) for (int part = 0; part < 3; ++part) {
        context = std::string(abi.name) + (alignment ? ", rounded stack pointer, " : ", ") + "saved register: " + row.label + (part == 1 ? ", without this part" : part == 2 ? ", without a frame of its own" : "");
        Case f(abi);
        const Varnode slot = f.slot(1);
        const Address store = f.stored(slot, row.value(f));
        row.event(f, slot);
        const Address load = f.loaded(slot);
        const auto ssa = f.finish();
        auto with = options(abi, kNoBodies);
        with.saves = part != 1; with.frame = part != 2;
        const Result r = run(ssa, with);
        require(r.analysis.convention, "the model applies");
        const bool found = r.reads(load, store);
        // Only what this part adds is in question; an event can leave the slot alone without it.
        if (part == 1) { require(!found || !row.stays || r.access(load).assumed, "nothing new is claimed"); if (row.stays && std::string(row.label).find("address of another") != std::string::npos) require(!found, "this fact depends on this part"); continue; }
        require(found == row.stays && (found || r.access(load).reachingPhi == kNoValue), row.stays ? "the slot keeps the register" : "the slot is given up");
        if (found) require(r.access(load).assumed, "the fact is marked as assumed");
    }
    // Registers of other kinds, and slots elsewhere.
    struct Kind { const char* label; Varnode whole; u8 size; bool upper, stays; };
    std::vector<Kind> kinds;
    if (abi.arch == Arch::kAArch64) kinds = {{"the low half of v8", Varnode::reg(arm64::kVn(8), 16), 8, false, true}, {"the high half of v8", Varnode::reg(arm64::kVn(8), 16), 8, true, false}, {"all of v8", Varnode::reg(arm64::kVn(8), 16), 16, false, false},
                                             {"the low half of v7", Varnode::reg(arm64::kVn(7), 16), 8, false, false}, {"the return address", Varnode::reg(arm64::kXn(30), 8), 8, false, true}, {"the platform register", Varnode::reg(arm64::kXn(18), 8), 8, false, false}};
    if (abi.arch == Arch::kArm32 || abi.arch == Arch::kThumb) kinds = {{"d8", Varnode::reg(arm32::kV0 + 4 * 16, 16), 8, false, true}, {"d9", Varnode::reg(arm32::kV0 + 4 * 16, 16), 8, true, true}, {"d7", Varnode::reg(arm32::kV0 + 3 * 16, 16), 8, true, false}, {"the return address", Varnode::reg(arm32::kLr, 4), 4, false, true}};
    if (abi.arch == Arch::kX86_64) kinds = {{"xmm6", Varnode::reg(x86::kXmmN(6), 16), 16, false, abi.windows}, {"xmm5", Varnode::reg(x86::kXmmN(5), 16), 16, false, false}, {"rsi", Varnode::reg(x86::kRsi, 8), 8, false, abi.windows}, {"rbp", Varnode::reg(x86::kRbp, 8), 8, false, true}};
    if (abi.arch == Arch::kX86_32) kinds = {{"esi", Varnode::reg(x86::kRsi, 4), 4, false, true}, {"edx", Varnode::reg(x86::kRdx, 4), 4, false, false}};
    if (abi.arch == Arch::kRiscV64 || abi.arch == Arch::kRiscV32) kinds = {{"fs0", Varnode::reg(riscv::kF0 + 8 * 8, 8), 8, false, true}, {"ft0", Varnode::reg(riscv::kF0, 8), 8, false, false}, {"ra", Varnode::reg(riscv::kXn(1), w), w, false, true}, {"gp", Varnode::reg(riscv::kXn(3), w), w, false, false}};
    for (const Kind& row : kinds) {
        context = std::string(abi.name) + (alignment ? ", rounded stack pointer, " : ", ") + "saved register: " + row.label;
        Case f(abi);
        Varnode value = row.whole;
        if (row.size < row.whole.size) {
            if (row.upper) { const Varnode moved = f.temp(16); f.op(MintOp::kShrU, moved, row.whole, f.constant(64, 1)); value = moved; }
            const Varnode part = f.temp(row.size); f.op(MintOp::kTrunc, part, value); value = part;
        }
        const Address store = f.stored(f.slot(1), value);
        shown(f, f.slot(0));
        const Address load = f.loaded(f.slot(1), row.size);
        const auto ssa = f.finish();
        const Result r = run(ssa, options(abi, kNoBodies));
        require(r.analysis.convention && r.reads(load, store) == row.stays, row.stays ? "comes back" : "is not put aside");
    }
    for (bool home : {false, true}) {
        if (home && !abi.shadow) continue;
        context = std::string(abi.name) + (home ? ", a register put aside in the home space" : ", a register put above the frame");
        Case f(abi);
        const i64 at = abi.returnSlot() + static_cast<i64>(abi.shadow) + (home ? -w : w);
        const Address store = f.stored(f.incoming(at), kept(f));
        shown(f, f.slot(0));
        const Address load = f.loaded(f.incoming(at));
        const auto ssa = f.finish();
        const Result r = run(ssa, options(abi, kNoBodies));
        require(r.reads(load, store) == home, home ? "belongs to this function" : "belongs to the caller");
    }
}

// ---- The parts of the model, each switched off ----

void parts(const Abi& abi) {
    struct Part { const char* label; Object object; bool MemoryAnalysisOptions::*part; Event event; Bodies known; };
    const std::vector<Part> table{
        {"frame", Object::kFrame, &MemoryAnalysisOptions::frame, [](Case& f, Varnode) { f.op(MintOp::kMemoryFence); }, {}},
        {"allocations", Object::kNew, &MemoryAnalysisOptions::allocations, [](Case& f, Varnode) { f.op(MintOp::kMemoryFence); }, {}},
        {"captures", Object::kFrame, &MemoryAnalysisOptions::captures, [](Case& f, Varnode at) { f.call(kNested, {at}); f.op(MintOp::kMemoryFence); }, {{kNested, body(abi, [](Case& f) { f.load(f.parameter(0)); })}}},
    };
    for (const Part& row : table) for (bool on : {true, false}) {
        context = std::string(abi.name) + ", " + row.label + (on ? " on" : " off");
        Case f(abi);
        const Varnode at = f.object(row.object);
        const Address store = f.stored(at, f.constant(5));
        row.event(f, at);
        const Address load = f.loaded(at);
        const auto ssa = f.finish();
        auto with = options(abi, row.known);
        with.*row.part = on;
        const Result r = run(ssa, with);
        require(r.analysis.convention && r.reads(load, store) == on, "this fact depends on this part");
    }
}

// ---- Joins, loops, landing pads and bounds ----

void paths(const Abi& abi) {
    for (bool exposes : {false, true}) {
        context = std::string(abi.name) + (exposes ? ", an address out on one path" : ", two stores");
        Case f(abi);
        const Address before = f.stored(f.slot(0), f.constant(5));
        const u32 yes = f.reserve(), no = f.reserve(), after = f.reserve();
        const Varnode bit = f.temp(1);
        f.op(MintOp::kNotEqual, bit, f.parameter(0), f.constant(0));
        f.branch(bit, yes, no);
        f.enter(yes);
        Address other = 0;
        if (exposes) f.store(f.constant(kGlobal), f.slot(0)); else other = f.stored(f.slot(0), f.constant(6));
        f.jump(after);
        f.enter(no); f.jump(after);
        f.enter(after);
        f.op(MintOp::kMemoryFence);
        const Address load = f.loaded(f.slot(0));
        const auto ssa = f.finish();
        const Result r = run(ssa, options(abi, kNoBodies));
        if (exposes) { require(!r.reads(load, before) && r.access(load).reachingPhi == kNoValue, "one path is enough"); continue; }
        const auto& access = r.access(load);
        require(access.reachingStore == kNoValue && access.reachingPhi != kNoValue && access.assumed, "a load behind a join has both stores");
        const auto& stores = r.analysis.phis.at(access.reachingPhi).stores;
        require(stores.size() == 2 && stores[0] == r.at(before) && stores[1] == r.at(other), "and no other");
    }
    // The address leaves in a later round of the loop than the store.
    for (bool exposes : {false, true}) {
        context = std::string(abi.name) + ", loop";
        Case f(abi);
        const u32 again = f.reserve(), after = f.reserve();
        const Address store = f.stored(f.slot(0), f.constant(5));
        f.jump(again);
        f.enter(again);
        const Address load = f.loaded(f.slot(0));
        f.op(MintOp::kMemoryFence);
        if (exposes) f.store(f.constant(kGlobal), f.slot(0));
        const Varnode bit = f.temp(1);
        f.op(MintOp::kNotEqual, bit, f.load(f.constant(kGlobal + 64)), f.constant(0));
        f.branch(bit, again, after);
        f.enter(after);
        const auto ssa = f.finish();
        const Result r = run(ssa, options(abi, kNoBodies));
        require(r.analysis.convention && r.reads(load, store) == !exposes, exposes ? "what the previous round gave away counts" : "a loop without a way out keeps the store");
    }
    // Ways that meet in a loop, and all of them carry the same pointer. Nothing is known about it
    // where the search looks first. The search ends, and it finds the pointer.
    for (bool convention : {false, true}) {
        context = std::string(abi.name) + ", a pointer written again on every way of a loop" + (convention ? "" : ", strict");
        Case f(abi);
        const Varnode kept = f.reg(abi.saved[0]);
        f.store(f.slot(0), kept);
        const Address direct = f.loaded(f.plus(f.parameter(0), abi.width));
        f.op(MintOp::kCopy, kept, f.parameter(0));
        const u32 again = f.reserve(), last = f.reserve(), middle = f.reserve(), after = f.reserve();
        const auto write = [&] { f.op(MintOp::kCopy, kept, f.plus(kept, 0)); };
        f.jump(again);
        f.enter(again); f.fork(write, write, middle);
        f.enter(middle); f.fork(write, write, last);
        f.enter(last); f.branch(f.unclear(), again, after);
        f.enter(after);
        const Address load = f.loaded(f.plus(kept, abi.width));
        f.op(MintOp::kCopy, kept, f.load(f.slot(0)));
        auto with = options(abi, kNoBodies);
        with.convention = convention;
        const Result r = run(f.finish(), with);
        const MemoryAddress &one = r.access(direct).address, &two = r.access(load).address;
        require(r.analysis.convention == convention, "the analysis that was asked for");
        require(two.kind == MemoryBaseKind::kSymbolic && two.base == one.base && two.offset == one.offset, "the pointer is the same after the loop");
    }
    {
        // Only the call behind the loop needs the register, and no value of the text says so.
        context = std::string(abi.name) + ", a pointer that stays in its register through a loop";
        Case f(abi);
        const bool argument = abi.arguments.size() > 1;
        const Varnode carried = f.reg(argument ? abi.arguments[1] : abi.saved[0]);
        f.store(f.slot(0), f.reg(abi.saved[0]));
        const Address direct = f.loaded(f.plus(f.parameter(0), abi.width));
        f.op(MintOp::kCopy, carried, f.parameter(0));
        const u32 again = f.reserve(), last = f.reserve(), quiet = f.reserve(), written = f.reserve(), met = f.reserve(), read = f.reserve(), behind = f.reserve(), after = f.reserve();
        f.jump(again);
        f.enter(again); f.branch(f.unclear(), quiet, written);
        f.enter(quiet); f.fork([] {}, [] {}, met);
        f.enter(met); f.jump(last);
        const auto write = [&] { f.op(MintOp::kCopy, carried, f.plus(f.parameter(0), 0)); };
        f.enter(written); f.fork(write, write, read);
        f.enter(read); f.load(f.plus(carried, abi.width)); f.fork([] {}, [] {}, behind);
        f.enter(behind); f.jump(last);
        f.enter(last); f.branch(f.unclear(), again, after);
        f.enter(after);
        f.bare(kLibrary);
        f.op(MintOp::kCopy, f.reg(abi.saved[0]), f.load(f.slot(0)));
        const Result r = run(f.finish(), options(abi, kNoBodies));
        require(r.analysis.convention, "the model applies");
        const MemoryAddress& given = r.analysis.inputs.at(0).arguments[argument ? 1 : 0];
        if (argument) require(given.kind == MemoryBaseKind::kSymbolic && given.base == r.access(direct).address.base && given.offset == 0, "the call gets the pointer");
    }
    {
        // At first the callee seems to return the pointer from before the loop. Later the result has only its own name.
        context = std::string(abi.name) + ", a place behind a result that gets its name late";
        Case f(abi);
        const Varnode carried = f.reg(abi.saved[0]);
        f.store(f.slot(0), carried);
        f.op(MintOp::kCopy, carried, f.parameter(0));
        const u32 again = f.reserve(), after = f.reserve();
        f.jump(again);
        f.enter(again);
        const Varnode field = f.plus(f.call(kNested, {carried}), abi.width);
        const Address store = f.stored(field, f.constant(5)), load = f.loaded(field);
        f.op(MintOp::kCopy, carried, f.plus(carried, 4 * abi.width));
        f.branch(f.unclear(), again, after);
        f.enter(after);
        f.op(MintOp::kCopy, carried, f.load(f.slot(0)));
        const Bodies known{{kNested, body(abi, [](Case& g) { g.give(g.parameter(0)); })}};
        const Result r = run(f.finish(), options(abi, known));
        require(r.analysis.convention && r.reads(load, store), "the load has the store in front of it");
    }
    // A callee that throws has done part of its work.
    for (bool shown : {false, true}) {
        context = std::string(abi.name) + ", landing pad";
        Case f(abi);
        const u32 next = f.reserve(), pad = f.reserve();
        const Address store = f.stored(f.slot(0), f.constant(5));
        // The protected call ends its block; its result copy moves to the next one.
        const Varnode value = shown ? f.copy(f.slot(0)) : f.constant(1);
        if (abi.arguments.empty()) f.store(f.local(0), value); else f.op(MintOp::kCopy, f.reg(abi.arguments[0]), value);
        f.op(MintOp::kCall, {}, f.constant(kLibrary));
        f.pad(0, pad); f.falls(next);
        f.enter(next); f.leaveFrame();
        f.enter(pad); f.op(MintOp::kUndefined, f.reg(abi.result));
        const Address load = f.loaded(f.slot(0));
        const auto ssa = f.finish();
        auto with = options(abi, kNoBodies);
        if (shown) with.contracts = [](Address, bool) -> std::shared_ptr<const MemoryContract> { MemoryContract c; c.set = "fixture"; c.arguments = 1; c.writes.push_back({0, MemoryContract::Extent::kObject}); static const auto one = std::make_shared<const MemoryContract>(c); return one; };
        const Result r = run(ssa, with);
        require(r.analysis.convention && r.reads(load, store) == !shown, shown ? "a handler sees what the callee wrote" : "a handler keeps what the callee could not name");
    }
    // More nested bodies than the model follows: the rest is unknown, not harmless.
    context = std::string(abi.name) + ", depth";
    Bodies chain;
    for (Address n = 0; n < 24; ++n) chain[kNested + n * 0x10000] = body(abi, [&](Case& f) { if (n < 23) f.call(kNested + (n + 1) * 0x10000, {f.parameter(0)}); }, kNested + n * 0x10000);
    Case f(abi);
    const Address store = f.stored(f.slot(0), f.constant(5));
    f.call(kNested, {f.slot(0)});
    const Address load = f.loaded(f.slot(0));
    const auto deep = f.finish();
    const Result r = run(deep, options(abi, chain));
    require(!r.reads(load, store), "a body behind the bound may write what it is shown");
}

}  // namespace

int main() {
    for (const Abi& abi : abis()) for (u64 rounded : {0, 32}) {
        alignment = rounded;
        rows(abi);
        bodies(abi);
        contents(abi);
        results(abi);
        words(abi);
        handedWords(abi);
        contracts(abi);
        contradictions(abi);
        cleanups(abi);
        registerArguments(abi);
        marks(abi);
        stackArguments(abi);
        unread(abi);
        saves(abi);
        parts(abi);
        paths(abi);
    }
    std::cout << "memory effect rules passed: " << checks << " checks\n";
}
