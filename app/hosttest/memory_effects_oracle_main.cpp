// Random programs that keep to their calling convention, run on an interpreter that shares
// no code with the analyses. Every fact the strict analysis and the convention model state
// about a program is compared with what the run did: the address of an access, the store a
// load reads from, the value it reads, the bytes a call wrote and the object it returned.
//
// Functions without a body do whatever the convention allows: they write every object they
// can reach through their arguments, through globals or through a pointer they kept before,
// store such pointers where they can, and leave garbage in scratch registers.
//
// Every program runs in a second world as well, where no convention holds for memory: frames
// lie on top of globals, arguments and allocations point anywhere, and code without a body
// writes anywhere. What the strict analysis states has to be true there too, and so does
// every fact of the model that is not marked as an assumption. Only the preserved registers
// survive a call: the SSA form itself takes that for granted.
//
// Usage: mint_memory_effects_oracle [programs per ABI] [seed]
#include "analysis_equality.h"
#include "memory_fixture.h"
#include "mint/ir/memory_analysis.h"
#include "mint/ir/normalize.h"
#include "mint/ssa/ssa_builder.h"
#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <functional>
#include <iostream>
#include <map>
#include <random>
#include <set>
#include <thread>
using namespace mint;
using namespace mint::fixture;
namespace {

// A pointer of a program points to a node, one integer word and then one node pointer, or
// to the error number.
enum class Kind : u8 { kInt, kPointer, kError };
struct Signature { std::vector<Kind> parameters; Kind result = Kind::kInt; };
constexpr Kind I = Kind::kInt, P = Kind::kPointer, E = Kind::kError;

constexpr u64 kGlobals = 0x40000000, kErrnoCell = 0x48000000, kHeap = 0x50000000, kForeign = 0x58000000, kStackLow = 0x6fff0000, kStackTop = 0x70000000;
constexpr unsigned kGlobalNodes = 3, kGlobalInts = 2, kGlobalPointers = 2, kHeapStride = 32;
struct Globals {
    u8 width;
    u64 node(unsigned n) const { return kGlobals + 64 + n * 2 * width; }
    u64 integer(unsigned n) const { return node(kGlobalNodes) + n * width; }
    u64 pointer(unsigned n) const { return integer(kGlobalInts) + n * width; }
    u64 end() const { return pointer(kGlobalPointers); }
};
// Functions nothing is known about.
const std::vector<Signature>& opaqueSignatures() {
    static const std::vector<Signature> all{{{P}, I}, {{P, I}, P}, {{I}, I}, {{}, P}, {{P, P}, I}, {{I, P, I, I, P, I, I, I, P, I}, P}, {{}, E}, {{E}, I}};
    return all;
}

struct Function {
    Address entry = 0;
    Signature signature;
    u64 removed = 0;  // Bytes of its arguments a 32-bit x86 function takes off the stack.
    unsigned held = 0;  // Arguments that it takes from registers, see Abi::inRegisters().
    IrFunction ir;
    std::shared_ptr<SsaFunction> ssa;
    std::vector<u32> position;  // IR instruction to SSA instruction.
    MemoryAnalysis analysis[2];  // Strict, then model.
    std::map<u32, const MemoryCallEffect*> effects[2];
};
struct Program { const Abi* abi = nullptr; std::vector<Function> functions; unsigned registers = 0; };

using Random = std::mt19937_64;
unsigned pick(Random& random, size_t count) { return static_cast<unsigned>(random() % count); }
// Every function leaves out most of what it could do. An address that escapes in one single
// way shows a mistake that a mixture of everything hides.
struct Choice {
    std::vector<unsigned> weights;
    void thin(Random& random) { for (unsigned& weight : weights) if (random() % 5 < 3) weight = 0; }
    unsigned operator()(Random& random) const {
        unsigned total = 0;
        for (unsigned weight : weights) total += weight;
        unsigned at = total ? pick(random, total) : 0, n = 0;
        for (; total && at >= weights[n]; ++n) at -= weights[n];
        return n;
    }
};

// ---- Program text ----

class Author : Writer {
public:
    Author(const Program& program, Function* out, Random* random) : Writer(*program.abi, out->entry), program_(program), out_(out), random_(*random), globals_{w_} { held_ = out->held; }
    enum class Shape { kProgram, kEscapes, kHelper };
    void write(Shape shape, unsigned statements) {
        if (shape == Shape::kHelper) return helper(statements);
        for (Choice* choice : {&statements_, &contracts_, &opaque_}) choice->thin(random_);
        for (Choice& choice : sources_) choice.thin(random_);
        watchful_ = pick(random_, 2);
        block();
        enterFrame(layout(), pick(random_, 5) ? 0 : 32);
        std::vector<Varnode> used;
        for (size_t n = 0; n < abi_.saved.size() - realigned_; ++n) { used.push_back(reg(abi_.saved[n])); store(local(keeps_[n]), used.back()); }
        // A copy of registers that somebody else is shown and may change. It begins with a preserved
        // register or with an argument register, and it is a node for whoever finds it.
        if (pick(random_, 3) == 0) {
            copy_ = copies_[0];
            Varnode next = constant(globals_.node(0));
            const size_t registers = abi_.inRegisters(held_);
            for (size_t n = 0; n < std::min(registers, out_->signature.parameters.size()); ++n) if (out_->signature.parameters[n] == P) next = reg(abi_.argumentRegister(n));
            store(local(copy_), registers && pick(random_, 2) ? reg(abi_.argumentRegister(0)) : used[0]);
            store(local(copy_ + w_), next);
            store(local(copy_ + 2 * w_), used[1]);
        }
        pointers_ = {used[0], used[1]};
        ints_ = {used[2]};
        // Windows gives a function room for its register arguments above the return address.
        if (abi_.shadow && pick(random_, 2)) for (size_t n = 0; n < abi_.arguments.size(); ++n) store(incoming(abi_.returnSlot() + static_cast<i64>(n) * w_), reg(abi_.arguments[n]));
        std::vector<Varnode> given[3];
        for (size_t n = 0; n < out_->signature.parameters.size(); ++n) given[static_cast<size_t>(out_->signature.parameters[n])].push_back(parameter(n));
        store(local(depth_), given[0][0]);
        errors_ = given[2];
        const auto initial = [&](Kind kind, size_t n) { const auto& values = given[static_cast<size_t>(kind)]; return values.empty() ? constant(kind == P ? globals_.node(static_cast<unsigned>(n) % kGlobalNodes) : n + 1) : values[n % values.size()]; };
        for (size_t n = 0; n < pointers_.size(); ++n) op(MintOp::kCopy, pointers_[n], initial(P, n));
        op(MintOp::kCopy, ints_[0], initial(I, 1));
        for (size_t n = 0; n < pointerSlots_.size(); ++n) store(local(pointerSlots_[n]), initial(P, n + 1));
        for (size_t n = 0; n < intSlots_.size(); ++n) store(local(intSlots_[n]), initial(I, n));
        for (size_t n = 0; n < nodes_.size(); ++n) { store(local(nodes_[n]), constant(n)); store(local(nodes_[n] + w_), constant(globals_.node(pick(random_, kGlobalNodes)))); }
        const u32 body = reserve(), done = reserve();
        const Varnode more = temp(1);
        op(MintOp::kNotEqual, more, given[0][0], constant(0));
        branch(more, body, done);
        enter(body);
        if (shape == Shape::kProgram) sequence(statements, 2);
        else for (unsigned n = 0; n < 1 + statements / 8; ++n) escape();
        if (copy_ && pick(random_, 2)) showCopy();
        observe();
        jump(done);
        enter(done);
        op(MintOp::kCopy, reg(abi_.result), out_->signature.result == P ? pointers_[0] : ints_[0]);
        copy(reg(abi_.result));
        for (size_t n = 0; n < used.size(); ++n) op(MintOp::kCopy, used[n], load(local(keeps_[n])));
        leaveFrame(out_->removed);
        out_->ir = Writer::write();
    }

private:
    const Program& program_; Function* out_; Random& random_; Globals globals_;
    i64 depth_ = 0, copy_ = 0;
    std::vector<i64> intSlots_, pointerSlots_, nodes_, keeps_, counters_, copies_;
    std::vector<Varnode> pointers_, ints_, errors_;
    unsigned loops_ = 0;
    bool watchful_ = false;
    enum Statement : unsigned { kSum, kKeepPointer, kKeepInteger, kStoreInteger, kStorePointer, kStoreHalf, kGlobalInteger, kGlobalPointer, kOpaqueCall, kKnownCall, kContractCall, kErrorNumber, kFence, kShowCopy, kControl };
    Choice statements_{{1, 2, 1, 2, 3, 1, 1, 2, 3, 3, 4, 2, 1, 1, 2}}, contracts_{{2, 1, 1, 1, 1, 1}}, opaque_{{1, 1, 1, 1, 1, 1, 1, 1}};
    // What a pointer is needed for. Each use has sources of its own.
    enum Use : unsigned { kKept, kWritten, kStored, kOpaqueArgument, kKnownArgument, kContractArgument, kUses };
    std::vector<Choice> sources_ = std::vector<Choice>(kUses, Choice{{1, 3, 2, 1, 2}});

    // Does one or two things to its parameters and returns something made from them.
    void helper(unsigned statements) {
        block();
        enterFrame((static_cast<i64>(abi_.shadow) + 14 * w_ + 15) & ~i64{15}, pick(random_, 5) ? 0 : 32);
        const i64 depth = static_cast<i64>(abi_.shadow) + 10 * w_, slot = depth + w_;
        std::vector<Varnode> given[3];
        for (size_t n = 0; n < out_->signature.parameters.size(); ++n) given[static_cast<size_t>(out_->signature.parameters[n])].push_back(parameter(n));
        store(local(depth), given[0][0]);
        const auto pointer = [&] { const auto& all = given[1]; return all.empty() ? constant(globals_.node(pick(random_, kGlobalNodes))) : all[pick(random_, all.size())]; };
        const auto cell = [&] { return constant(globals_.pointer(pick(random_, kGlobalPointers))); };
        const auto number = [&] { return constant(pick(random_, 64)); };
        const auto test = [&] { const Varnode bit = temp(), yes = temp(1); op(MintOp::kAnd, bit, given[0].back(), constant(1)); op(MintOp::kNotEqual, yes, bit, constant(0)); return yes; };
        const auto either = [&](const std::function<Varnode()>& one, const std::function<Varnode()>& other) {
            const u32 yes = reserve(), no = reserve(), after = reserve();
            branch(test(), yes, no);
            enter(yes); store(local(slot), one()); jump(after);
            enter(no); store(local(slot), other()); jump(after);
            enter(after);
            return load(local(slot));
        };
        const auto box = [&] { const Varnode node = call(kAllocate, {constant(2 * w_)}); store(node, number()); store(plus(node, w_), pointer()); return node; };
        const u32 body = reserve(), done = reserve();
        const Varnode more = temp(1);
        op(MintOp::kNotEqual, more, given[0][0], constant(0));
        store(local(slot), pointer());
        branch(more, body, done);
        enter(body);
        for (unsigned n = 0; n < statements; ++n) switch (pick(random_, 16)) {
            case 0: store(pointer(), number()); break;
            case 1: store(plus(pointer(), w_), pointer()); break;
            case 2: store(cell(), pointer()); break;
            case 3: store(load(plus(pointer(), w_)), number()); break;
            case 4: store(cell(), load(plus(pointer(), w_))); break;
            case 5: call(kCopyNode, {pointer(), pointer(), constant(2 * w_)}); break;
            case 6: call(kCopyNode, {constant(globals_.node(0)), pointer(), constant(2 * w_)}); break;
            case 7: call(kLibrary, {pointer(), number()}); break;
            case 8: call(kKeep, {pointer()}); break;
            case 9: store(either(pointer, pointer), number()); break;
            case 10: store(given[2].empty() ? call(kErrno, {}) : given[2][0], constant(3, 4)); break;
            case 11: store(plus(pointer(), w_), box()); break;
            case 12: case 13: {
                const Function& callee = program_.functions[pick(random_, program_.functions.size())];
                std::vector<Varnode> values;
                for (Kind kind : callee.signature.parameters) values.push_back(kind == P ? pointer() : kind == E ? call(kErrno, {}) : number());
                values[0] = temp();
                op(MintOp::kSub, values[0], load(local(depth)), constant(1));
                call(callee.entry, values, callee.removed, callee.held);
                break;
            }
            case 14: call(kOpaque, {pointer()}); break;
            default: call(kOpaque + 2 * 0x100, {number()}); break;
        }
        Varnode result = number();
        if (out_->signature.result == P) switch (pick(random_, 7)) {
            case 0: case 1: result = pointer(); break;
            case 2: result = load(plus(pointer(), w_)); break;
            case 3: case 4: result = box(); break;
            case 5: result = either(pointer, box); break;
            default: result = either(pointer, pointer); break;
        }
        store(local(slot), result);
        jump(done);
        enter(done);
        op(MintOp::kCopy, reg(abi_.result), load(local(slot)));
        leaveFrame(out_->removed);
        out_->ir = Writer::write();
    }
    // An object of this function, one way out for its address, somebody who writes through
    // it, and a look at what is left.
    void escape() {
        const auto allocated = [&] { const Varnode node = call(kAllocate, {constant(2 * w_)}); store(node, constant(7)); store(plus(node, w_), constant(globals_.node(0))); return node; };
        const auto own = [&](size_t n) { return pick(random_, 2) ? allocated() : local(nodes_[n]); };
        const auto cell = [&] { return constant(globals_.pointer(pick(random_, kGlobalPointers))); };
        const auto foreign = [&] { return pick(random_, 2) ? pointers_[pick(random_, pointers_.size())] : constant(globals_.node(pick(random_, kGlobalNodes))); };
        // A call of a known function that gets `values` among its pointers.
        const auto known = [&](const std::vector<Varnode>& values) {
            const Function& callee = program_.functions[pick(random_, program_.functions.size())];
            std::vector<Varnode> arguments;
            size_t next = pick(random_, 2);
            for (Kind kind : callee.signature.parameters) arguments.push_back(kind == P ? (values.empty() ? foreign() : values[next++ % values.size()]) : kind == E ? call(kErrno, {}) : constant(pick(random_, 8)));
            arguments[0] = temp();
            op(MintOp::kSub, arguments[0], load(local(depth_)), constant(1));
            const Varnode result = call(callee.entry, arguments, callee.removed, callee.held);
            return callee.signature.result == P ? result : Varnode{};
        };
        const Varnode hidden = own(0);
        store(hidden, constant(pick(random_, 64)));
        store(plus(hidden, w_), constant(globals_.node(1)));
        Varnode shown = hidden;
        for (unsigned n = pick(random_, 3); n > 0; --n) {  // Behind other objects.
            const Varnode box = own(1);
            switch (pick(random_, 4)) {
                case 0: { const Varnode other = allocated(); store(plus(other, w_), shown); call(kCopyNode, {box, other, constant(2 * w_)}); break; }
                case 1: known({box, shown}); break;
                case 2: { const Varnode result = known({shown}); if (result.valid()) { shown = result; continue; } break; }
                default: store(plus(box, w_), shown); break;
            }
            shown = box;
        }
        switch (pick(random_, 11)) {
            case 0: store(cell(), shown); break;
            case 1: store(plus(foreign(), w_), shown); break;
            case 2: call(kKeep, {shown}); break;
            case 3: call(kCopyNode, {constant(globals_.node(0)), shown, constant(2 * w_)}); break;
            case 4: store(cell(), load(plus(shown, w_))); break;
            case 5: store(cell(), call(kFind, {shown, constant(1)})); break;
            case 6: case 7: known({shown}); break;
            case 8: { const Varnode result = known({shown, foreign()}); if (result.valid()) store(plus(foreign(), w_), result); break; }
            case 9: call(kOpaque, {shown}); break;
            default: call(kOpaque + 5 * 0x100, {constant(1), foreign(), constant(1), constant(1), foreign(), constant(1), constant(1), constant(1), shown, constant(1)}); break;
        }
        const Varnode cached = load(cell());
        switch (pick(random_, 6)) {
            case 0: call(kLibrary, {foreign(), constant(1)}); break;
            case 1: op(MintOp::kMemoryFence); break;
            case 2: known({}); break;
            case 3: store(cached, constant(9)); break;
            case 4: store(load(plus(foreign(), w_)), constant(9)); break;
            default: call(kOpaque + 2 * 0x100, {constant(1)}); break;
        }
        for (const Varnode& at : {hidden, shown}) { load(at); load(plus(at, w_)); }
        observe();
    }

    // Outgoing arguments first, then everything else in a random order.
    i64 layout() {
        i64 at = static_cast<i64>(abi_.shadow) + 10 * w_;
        struct Area { std::vector<i64>* slots; unsigned count, words; };
        std::vector<i64> depth;
        std::vector<Area> areas{{&intSlots_, 2, 1}, {&pointerSlots_, 2, 1}, {&nodes_, 2, 2}, {&keeps_, static_cast<unsigned>(abi_.saved.size()), 1}, {&counters_, 2, 1}, {&copies_, 1, 3}, {&depth, 1, 1}};
        std::shuffle(areas.begin(), areas.end(), random_);
        for (const Area& area : areas) for (unsigned n = 0; n < area.count; ++n) { area.slots->push_back(at); at += area.words * w_; }
        depth_ = depth[0];
        return (at + 15) & ~i64{15};
    }
    Varnode integer() {
        switch (pick(random_, 4)) {
            case 0: return constant(pick(random_, 64));
            case 1: return load(local(intSlots_[pick(random_, intSlots_.size())]));
            case 2: return load(pointer(kKept));
            default: return ints_[0];
        }
    }
    Varnode pointer(Use use) {
        switch (sources_[use](random_)) {
            case 0: return constant(globals_.node(pick(random_, kGlobalNodes)));
            case 1: return local(nodes_[pick(random_, nodes_.size())]);
            case 2: return load(local(pointerSlots_[pick(random_, pointerSlots_.size())]));
            case 3: return load(plus(pointers_[pick(random_, pointers_.size())], w_));
            default: return pointers_[pick(random_, pointers_.size())];
        }
    }
    // Where the error number is: asked for, handed in, or found by a function nobody knows.
    Varnode error() {
        if (!errors_.empty() && pick(random_, 2)) return errors_[0];
        return pick(random_, 3) ? call(kErrno, {}) : call(kOpaque + 6 * 0x100, {});
    }
    Varnode any(Kind kind, Use use) { return kind == P ? pointer(use) : kind == E ? error() : integer(); }
    // Reads some of what this function can still see.
    void observe() {
        for (i64 slot : intSlots_) if (pick(random_, 2)) load(local(slot));
        for (i64 slot : pointerSlots_) if (pick(random_, 2)) load(local(slot));
        for (i64 node : nodes_) for (i64 at : {node, node + w_}) if (pick(random_, 2)) load(local(at));
        for (const Varnode& at : pointers_) if (pick(random_, 2)) { load(at); load(plus(at, w_)); }
        for (i64 word = 0; copy_ && word < 3; ++word) if (pick(random_, 2)) load(local(copy_ + word * w_));
        if (pick(random_, 2)) load(constant(globals_.integer(pick(random_, kGlobalInts))));
        if (pick(random_, 2)) load(constant(globals_.pointer(pick(random_, kGlobalPointers))));
    }
    void keep(Kind kind, Varnode value) {
        if (kind == E) return;
        if (kind == I) { if (pick(random_, 2)) op(MintOp::kCopy, ints_[0], value); else store(local(intSlots_[pick(random_, intSlots_.size())]), value); }
        else if (pick(random_, 2)) op(MintOp::kCopy, pointers_[pick(random_, pointers_.size())], value);
        else store(local(pointerSlots_[pick(random_, pointerSlots_.size())]), value);
    }
    void showCopy() {
        if (pick(random_, 2)) { call(kFill, {local(copy_)}); return; }
        call(kKeep, {local(copy_)});
        if (pick(random_, 2)) call(kLibrary, {pointer(kContractArgument), integer()}); else op(MintOp::kMemoryFence);
    }
    void callOpaque() {
        const auto& all = opaqueSignatures();
        const unsigned which = opaque_(random_);
        std::vector<Varnode> values;
        for (Kind kind : all[which].parameters) values.push_back(any(kind, kOpaqueArgument));
        keep(all[which].result, call(kOpaque + which * 0x100, values));
    }
    void callKnown() {
        const Function& callee = program_.functions[pick(random_, program_.functions.size())];
        std::vector<Varnode> values;
        for (Kind kind : callee.signature.parameters) values.push_back(any(kind, kKnownArgument));
        values[0] = temp();
        op(MintOp::kSub, values[0], load(local(depth_)), constant(1));
        const Varnode result = call(callee.entry, values, callee.removed, callee.held);
        if (pick(random_, 4)) keep(callee.signature.result, result);
    }
    void initialize(Varnode node) { store(node, constant(7)); store(plus(node, w_), pointer(kStored)); }
    void callContract() {
        const Use use = kContractArgument;
        switch (contracts_(random_)) {
            case 0: { const Varnode node = call(kAllocate, {constant(2 * w_)}); initialize(node); keep(P, node); break; }
            case 1: { const i64 slot = pointerSlots_[pick(random_, pointerSlots_.size())]; call(kAllocateInto, {local(slot), constant(2 * w_)}); initialize(load(local(slot))); break; }
            case 2: keep(P, call(kCopyNode, {pointer(kWritten), pointer(use), constant(pick(random_, 2) ? w_ : 2 * w_)})); break;
            case 3: keep(P, call(kFind, {pointer(use), integer()})); break;
            case 4: keep(I, call(kLibrary, {pointer(use), integer()})); break;
            default: call(kKeep, {pointer(use)}); break;
        }
    }
    void sequence(unsigned count, unsigned depth) {
        for (unsigned n = 0; n < count; ++n) {
            if (code_[current_].size() > 600) { const u32 next = reserve(); jump(next); enter(next); }
            statement(depth);
            if (watchful_ && pick(random_, 3) == 0) observe();
        }
    }
    void statement(unsigned depth) {
        switch (statements_(random_)) {
            case kSum: { const Varnode sum = temp(); op(MintOp::kAdd, sum, integer(), integer()); keep(I, sum); break; }
            case kKeepPointer: keep(P, pointer(kKept)); break;
            case kKeepInteger: keep(I, integer()); break;
            case kStoreInteger: store(pointer(kWritten), integer()); break;
            case kStorePointer: store(plus(pointer(kWritten), w_), pointer(kStored)); break;
            case kStoreHalf: {
                const u8 half = w_ / 2;
                const Varnode part = temp(half);
                op(MintOp::kTrunc, part, integer());
                const Varnode at = pointer(kWritten);
                store(at, part);
                const Varnode whole = temp();
                op(MintOp::kZeroExt, whole, load(at, half));
                keep(I, whole);
                break;
            }
            case kGlobalInteger: { const u64 cell = globals_.integer(pick(random_, kGlobalInts)); if (pick(random_, 2)) store(constant(cell), integer()); else keep(I, load(constant(cell))); break; }
            case kGlobalPointer: { const u64 cell = globals_.pointer(pick(random_, kGlobalPointers)); if (pick(random_, 2)) store(constant(cell), pointer(kStored)); else keep(P, load(constant(cell))); break; }
            case kOpaqueCall: callOpaque(); break;
            case kKnownCall: callKnown(); break;
            case kContractCall: callContract(); break;
            case kErrorNumber: {  // Written here, then perhaps by somebody else.
                const Varnode cell = error();
                store(cell, constant(pick(random_, 9), 4));
                switch (pick(random_, 4)) {
                    case 0: callContract(); break;
                    case 1: store(error(), constant(pick(random_, 9), 4)); break;
                    case 2: store(pointer(kWritten), integer()); break;
                    default: break;
                }
                const Varnode whole = temp();
                if (w_ == 4) op(MintOp::kCopy, whole, load(cell)); else op(MintOp::kZeroExt, whole, load(cell, 4));
                keep(I, whole);
                break;
            }
            case kFence: op(MintOp::kMemoryFence); break;
            case kShowCopy: if (copy_) showCopy(); else keep(P, pointer(kKept)); break;
            default: {
                if (depth == 0) { keep(P, pointer(kKept)); break; }
                if (pick(random_, 3) == 0 && loops_ < counters_.size()) {
                    const i64 counter = counters_[loops_++];
                    store(local(counter), constant(1 + pick(random_, 3)));
                    const u32 again = reserve(), after = reserve();
                    jump(again);
                    enter(again);
                    sequence(1 + pick(random_, 4), depth - 1);
                    const Varnode left = temp(), more = temp(1);
                    op(MintOp::kSub, left, load(local(counter)), constant(1));
                    store(local(counter), left);
                    op(MintOp::kNotEqual, more, left, constant(0));
                    branch(more, again, after);
                    enter(after);
                    --loops_;
                    break;
                }
                const u32 yes = reserve(), no = reserve(), after = reserve();
                const Varnode bit = temp(), test = temp(1);
                op(MintOp::kAnd, bit, integer(), constant(1));
                op(MintOp::kNotEqual, test, bit, constant(0));
                branch(test, yes, no);
                enter(yes); sequence(1 + pick(random_, 3), depth - 1); jump(after);
                enter(no); if (pick(random_, 2)) sequence(1 + pick(random_, 3), depth - 1); jump(after);
                enter(after);
            }
        }
    }
};

// ---- Execution ----

struct Statistics { size_t loads = 0, proven[2] = {0, 0}, assumed = 0, models = 0, functions = 0, checked = 0, calls = 0, lawless[2] = {0, 0}; };
struct Failure { std::string text; };

class Machine {
public:
    Machine(const Program& program, u64 seed, Statistics* statistics, bool lawless) : program_(program), abi_(*program.abi), random_(seed), globals_{abi_.width}, statistics_(statistics), w_(abi_.width), lawless_(lawless), registers_(1024, 0) {
        for (u64& value : registers_) value = junk();
        if (lawless_) {
            registers_[abi_.sp] = kGlobals + 0x40 + pick(random_, 0x60) * 16;
            regions_ = {{kGlobals - 0x4000, 0x5000}};
            for (u64 at = kGlobals - 0x4000; at < kGlobals + 0x1000; at += w_) write(at, pick(random_, 3) ? anywhere() : junk(), w_, {});
            return;
        }
        regions_ = {{kGlobals, globals_.end() - kGlobals}, {kErrnoCell, 8}, {kHeap, 0x4000}, {kForeign, 0x4000}, {kStackLow, kStackTop - kStackLow}};
        for (unsigned n = 0; n < kGlobalNodes; ++n) { write(globals_.node(n), junk(), w_, {}); write(globals_.node(n) + w_, globals_.node(pick(random_, kGlobalNodes)), w_, {}); }
        for (unsigned n = 0; n < kGlobalInts; ++n) write(globals_.integer(n), junk(), w_, {});
        for (unsigned n = 0; n < kGlobalPointers; ++n) write(globals_.pointer(n), globals_.node(pick(random_, kGlobalNodes)), w_, {});
        write(kErrnoCell, 0, 4, {});
        registers_[abi_.sp] = kStackTop - 0x400;
    }
    // Calls the first function the way an unknown caller does.
    void start() {
        const Function& f = program_.functions[0];
        std::vector<u64> nodes;
        if (lawless_) for (unsigned n = 0; n < 4; ++n) nodes.push_back(anywhere());
        else { nodes = {globals_.node(0), foreignNode(), foreignNode(), kStackTop - 0x100}; initialize(nodes[3]); }
        for (size_t n = 0; n < f.signature.parameters.size(); ++n) {
            const Kind kind = f.signature.parameters[n];
            const u64 value = kind == P || (lawless_ && kind == E) ? nodes[pick(random_, nodes.size())] : kind == E ? kErrnoCell : n == 0 ? 3 : junk();
            if (n < abi_.inRegisters(f.held)) registers_[abi_.argumentRegister(n)] = value;
            else write(registers_[abi_.sp] + static_cast<u64>(abi_.stackArgument(n, f.held)), value, w_, {});
        }
        call(f.entry);
    }

private:
    struct Writer { u32 activation = 0, instruction = 0; bool operator==(const Writer& o) const { return activation == o.activation && instruction == o.instruction; } };
    struct Cell { u8 value = 0; Writer writer; };
    struct Region { u64 base, size; std::vector<Cell> cells; Region(u64 b, u64 s) : base(b), size(s), cells(s) {} };
    struct Activation { u32 id; u64 sp; std::vector<u64> temps, values; };

    const Program& program_; const Abi& abi_; Random random_; Globals globals_; Statistics* statistics_; const u8 w_; const bool lawless_;
    std::vector<u64> registers_;
    std::vector<Region> regions_;
    std::vector<u64> captured_, written_;
    u32 activations_ = 0, depth_ = 0; size_t steps_ = 0; u64 heap_ = kHeap, foreign_ = kForeign;

    u64 mask(u8 width) const { return abi_.mask(width); }
    u64 junk() { return random_() & 0xffff; }
    u64 anywhere() { return registers_[abi_.sp] - 0x300 + pick(random_, 0x400 / w_) * w_; }  // Around the frames of this moment.
    void vandalize() { for (unsigned n = pick(random_, 12); n > 0; --n) write(anywhere(), pick(random_, 3) ? anywhere() : junk(), w_, {}); }
    Cell* cell(u64 address) { for (Region& region : regions_) if (address >= region.base && address - region.base < region.size) return &region.cells[address - region.base]; return nullptr; }
    void write(u64 address, u64 value, u8 width, Writer writer) {
        for (u8 n = 0; n < width; ++n) {
            Cell* to = cell(address + n);
            if (!to) throw Failure{lawless_ ? "" : "generated program writes outside its objects"};
            *to = {static_cast<u8>(value >> (n * 8)), writer};
            written_.push_back(address + n);
        }
    }
    u64 read(u64 address, u8 width) {
        u64 value = 0;
        for (u8 n = 0; n < width; ++n) { const Cell* from = cell(address + n); if (!from) throw Failure{lawless_ ? "" : "generated program reads outside its objects"}; value |= u64{from->value} << (n * 8); }
        return value;
    }
    bool node(u64 address) {
        if (address % w_ || (address >= kStackLow && address < registers_[abi_.sp])) return false;
        if (address >= kHeap && address < kHeap + 0x4000 && address >= heap_) return false;
        if (address >= kForeign && address < kForeign + 0x4000 && address >= foreign_) return false;
        return address >= 0x1000 && cell(address) && cell(address + 2 * w_ - 1);
    }
    void initialize(u64 at) { write(at, junk(), w_, {}); write(at + w_, globals_.node(pick(random_, kGlobalNodes)), w_, {}); }
    u64 foreignNode() { const u64 at = foreign_; foreign_ += kHeapStride; if (foreign_ > kForeign + 0x4000) throw Failure{""}; initialize(at); return at; }

    // Code nobody has seen: writes any node it can reach and keeps any pointer it was given.
    std::vector<u64> reach(std::vector<u64> roots) {
        for (unsigned n = 0; n < kGlobalNodes; ++n) roots.push_back(globals_.node(n));
        for (unsigned n = 0; n < kGlobalPointers; ++n) roots.push_back(read(globals_.pointer(n), w_));
        roots.insert(roots.end(), captured_.begin(), captured_.end());
        std::set<u64> seen;
        std::vector<u64> result;
        while (!roots.empty()) { const u64 at = roots.back(); roots.pop_back(); if (!node(at) || !seen.insert(at).second) continue; result.push_back(at); roots.push_back(read(at + w_, w_)); }
        return result;
    }
    u64 havoc(const std::vector<u64>& roots, bool keep) {
        const std::vector<u64> objects = reach(roots);
        const auto some = [&] { return objects[pick(random_, objects.size())]; };
        for (u64 at : objects) { if (random_() & 1) write(at, junk(), w_, {}); if (random_() & 1) write(at + w_, some(), w_, {}); }
        for (unsigned n = 0; n < kGlobalInts; ++n) if (random_() & 1) write(globals_.integer(n), junk(), w_, {});
        for (unsigned n = 0; n < kGlobalPointers; ++n) if (random_() & 1) write(globals_.pointer(n), some(), w_, {});
        write(kErrnoCell, junk(), 4, {});
        if (keep) captured_.insert(captured_.end(), roots.begin(), roots.end());
        return some();
    }
    // Everything below the stack pointer and every scratch register is the callee's.
    u64 external(Address target) {
        const u64 sp = registers_[abi_.sp];
        const auto argument = [&](size_t n) { return n < abi_.arguments.size() ? registers_[abi_.arguments[n]] : read(sp + static_cast<u64>(abi_.returnSlot() + abi_.stackArgument(n)), w_); };
        size_t count = 0; u64 result = junk();
        if (target >= kOpaque && target < kAllocate) {
            const Signature& signature = opaqueSignatures().at((target - kOpaque) / 0x100);
            count = signature.parameters.size();
            std::vector<u64> roots;
            for (size_t n = 0; n < count; ++n) if (signature.parameters[n] == P) roots.push_back(argument(n));
            for (unsigned n = 0; n < program_.registers; ++n) roots.push_back(registers_[abi_.further.at(n)]);
            const u64 found = havoc(roots, true);
            if (signature.result == P) result = random_() & 1 ? found : foreignNode();
            if (signature.result == E) result = kErrnoCell;
        } else switch (target) {
            case kAllocate:
                count = 1; result = heap_; heap_ += kHeapStride;
                if (random_() & 1) write(kErrnoCell, junk(), 4, {});
                break;
            case kAllocateInto: count = 2; write(argument(0), heap_, w_, {}); heap_ += kHeapStride; break;
            case kCopyNode: {
                count = 3; result = argument(0);
                std::vector<u8> bytes;
                for (u64 n = 0; n < argument(2); ++n) bytes.push_back(static_cast<u8>(read(argument(1) + n, 1)));
                for (size_t n = 0; n < bytes.size(); ++n) write(result + n, bytes[n], 1, {});
                break;
            }
            case kFind: count = 2; result = argument(0); break;
            case kLibrary: count = 2; havoc({}, false); break;
            case kKeep: count = 1; captured_.push_back(argument(0)); result = argument(0); break;
            case kErrno: result = kErrnoCell; break;
            case kFill: count = 1; for (unsigned n = 0; n < 3; n += 2) if (random_() & 1) write(argument(0) + n * w_, junk(), w_, {}); break;  // Knows the size of the object and spares its pointer.
            default: throw Failure{"unknown target"};
        }
        if (heap_ > kHeap + 0x4000) throw Failure{""};
        for (u64 at = sp - 8 * w_; at < sp; at += w_) write(at, junk(), w_, {});
        for (size_t n = 0; n < std::max(count, abi_.shadow ? abi_.arguments.size() : size_t{0}); ++n) {
            // Arguments on the stack and the home space are the callee's as well.
            const u64 at = sp + abi_.returnSlot() + (n < abi_.arguments.size() ? n : abi_.shadow / w_ + n - abi_.arguments.size()) * w_;
            if ((n >= abi_.arguments.size() || abi_.shadow) && (random_() & 1)) write(at, junk(), w_, {});
        }
        return result;
    }
    void call(Address target) {
        if (abi_.x86) { registers_[abi_.sp] -= w_; write(registers_[abi_.sp], junk(), w_, {}); }
        for (const Function& f : program_.functions) if (f.entry == target) {
            if (++depth_ > 128) throw Failure{""};  // The stack of a thread is small, and a sanitizer makes the frames large.
            execute(f); --depth_; return;
        }
        if (lawless_) vandalize();
        const u64 result = lawless_ ? anywhere() : external(target);
        for (u64 at : abi_.scratch) registers_[at] = lawless_ ? anywhere() : junk();
        registers_[abi_.result] = result;
        registers_[abi_.sp] += static_cast<u64>(abi_.returnSlot());
    }
    // A valid program leaves no pointer to a dead frame behind; the generated one is helped along.
    void retire(u64 low, u64 high) {
        const auto dead = [&](u64 value) { return value >= low && value < high; };
        const u64 safe = globals_.node(0);
        for (Region& region : regions_) {
            if (region.base == kErrnoCell) continue;
            const u64 end = region.base == kHeap ? heap_ : region.base == kForeign ? foreign_ : region.base + region.size;
            for (u64 at = region.base == kStackLow ? high : region.base; at + w_ <= end; at += w_)
                if (dead(read(at, w_))) for (u8 n = 0; n < w_; ++n) cell(at + n)->value = static_cast<u8>(safe >> (n * 8));
        }
        for (u64& value : captured_) if (dead(value)) value = safe;
        if (dead(registers_[abi_.result])) registers_[abi_.result] = safe;
    }

    u64 value(const Varnode& at, const Activation& a) const {
        if (at.isConstant()) return at.offset;
        return (at.isTemp() ? a.temps[at.offset] : registers_[at.offset]) & mask(at.size);
    }
    void assign(const Varnode& to, u64 bits, Activation* a) { (to.isTemp() ? a->temps[to.offset] : registers_[to.offset]) = bits & mask(to.size); }
    [[noreturn]] void refute(const Function& f, size_t analysis, u32 instruction, const std::string& claim) const {
        std::string text = std::string(analysis ? "model" : "strict") + ": " + claim + " at SSA instruction " + std::to_string(instruction);
        throw Failure{text + "\n" + f.ssa->toText() + f.analysis[analysis].toText(*f.ssa)};
    }
    // False when the fact has no meaning outside the analysis.
    bool locate(const MemoryAddress& fact, const Activation& a, u64* out) const {
        if (fact.kind == MemoryBaseKind::kAbsolute) *out = fact.absolute;
        else if (fact.kind == MemoryBaseKind::kEntryStack) *out = a.sp + static_cast<u64>(fact.offset);
        else if (fact.kind == MemoryBaseKind::kSymbolic && fact.base < a.values.size()) *out = a.values[fact.base] + static_cast<u64>(fact.offset);
        else return false;
        *out &= mask(w_);
        return true;
    }
    void checkValue(const Function& f, u32 instruction, SsaId id, const Activation& a) {
        if (id >= a.values.size() || f.ssa->values[id].storage.size != w_) return;
        for (size_t n = 0; n < (lawless_ ? 1 : 2); ++n) {  // Addresses of the model have no mark of their own.
            u64 expected = 0;
            if (id < f.analysis[n].values.size() && locate(f.analysis[n].values[id], a, &expected) && expected != (a.values[id] & mask(w_))) refute(f, n, instruction, "wrong address fact of v" + std::to_string(id));
        }
    }
    void checkAccess(const Function& f, u32 instruction, u64 address, u8 width, const u64* loaded, const Activation& a) {
        for (size_t n = 0; n < 2; ++n) {
            const MemoryAnalysis& m = f.analysis[n];
            const u32 index = m.accessByInstruction[instruction];
            if (index >= m.accesses.size()) continue;
            const MemoryAccess& access = m.accesses[index];
            u64 expected = 0;
            if (!(lawless_ && n) && locate(access.address, a, &expected) && expected != address) refute(f, n, instruction, "wrong access address");
            if (!loaded || (lawless_ && access.assumed)) continue;
            const auto from = [&](const std::vector<u32>& stores) {
                for (u8 byte = 0; byte < width; ++byte) {
                    const Writer writer = cell(address + byte)->writer;
                    if (writer.activation != a.id || std::find(stores.begin(), stores.end(), writer.instruction) == stores.end()) return false;
                }
                return true;
            };
            if (access.reachingStore != kNoValue && !from({access.reachingStore})) refute(f, n, instruction, "the load does not read from store " + std::to_string(access.reachingStore));
            if (access.reachingPhi < m.phis.size() && !from(m.phis[access.reachingPhi].stores)) refute(f, n, instruction, "the load reads from a store outside its merge");
            if (access.reachingValue < a.values.size() && (a.values[access.reachingValue] & mask(width)) != *loaded) refute(f, n, instruction, "wrong agreed value");
            ++statistics_->checked;
            if (lawless_) statistics_->lawless[n] += access.reachingStore != kNoValue || access.reachingPhi != kNoValue;
        }
    }
    void checkCall(const Function& f, u32 instruction, const Activation& a, u64 sp, size_t mark, u64 heap, u64 foreign, const std::vector<u64>& arguments) {
        for (size_t n = 0; n < 2; ++n) {
            const auto found = f.effects[n].find(instruction);
            if (found == f.effects[n].end()) continue;
            const MemoryCallEffect& effect = *found->second;
            if (lawless_ && effect.assumed) continue;
            ++statistics_->calls;
            if (effect.complete()) {
                bool everything = false;
                std::vector<std::pair<u64, u64>> ranges;
                for (const MemoryWriteEffect& write : effect.writes) { u64 at = 0; if (write.width && locate(write.address, a, &at)) ranges.push_back({at, write.width}); else everything = true; }
                for (size_t i = mark; i < written_.size() && !everything; ++i) {
                    const u64 at = written_[i];
                    // The callee's own stack, and objects that did not exist before.
                    if (!lawless_ && ((at >= kStackLow && at < sp) || (at >= heap && at < kHeap + 0x4000) || (at >= foreign && at < kForeign + 0x4000))) continue;
                    if (std::none_of(ranges.begin(), ranges.end(), [&](const auto& range) { return at - range.first < range.second; })) refute(f, n, instruction, "the call wrote outside its stated ranges");
                }
            }
            const u64 result = registers_[abi_.result] & mask(w_);
            if (effect.result.kind == MemoryCallResult::Kind::kArgument && ((arguments.at(effect.result.argument) + static_cast<u64>(effect.result.offset)) & mask(w_)) != result) refute(f, n, instruction, "the call does not return that argument");
            if (!lawless_ && effect.result.kind == MemoryCallResult::Kind::kFresh && (result < heap || result >= heap_)) refute(f, n, instruction, "the call does not return a new object");
            if (effect.result.sized && effect.result.size != 2u * w_) refute(f, n, instruction, "wrong size of the new object");
        }
    }
    void execute(const Function& f) {
        const SsaFunction& ssa = *f.ssa;
        Activation a{++activations_, registers_[abi_.sp], std::vector<u64>(f.ir.tempCount, 0), std::vector<u64>(ssa.values.size(), 0)};
        const auto shadow = [&](SsaId id) { if (id < ssa.values.size() && !ssa.values[id].storage.isConstant()) a.values[id] = value(ssa.values[id].storage, a); };
        for (SsaId id = 0; id < ssa.values.size(); ++id) {
            if (ssa.values[id].storage.isConstant()) a.values[id] = ssa.values[id].storage.offset;
            else if (ssa.values[id].def == SsaDef::kEntry) shadow(id);
        }
        if (a.sp < (lawless_ ? kGlobals - 0x3000 : kStackLow + 0x2000)) throw Failure{""};
        u32 current = 0;
        for (;;) {
            const IrBlock& block = f.ir.blocks[current];
            for (u32 phi : ssa.blocks[current].phis) shadow(ssa.phis[phi].dest);
            u32 next = block.successors.empty() ? kNoValue : block.successors.back();
            for (u32 i = block.firstInsn; i < block.firstInsn + block.insnCount; ++i) {
                if (++steps_ > 60000) throw Failure{""};
                const IrInsn& insn = f.ir.insns[i];
                const u32 at = f.position[i];
                const u64 x = insn.a.valid() ? value(insn.a, a) : 0, y = insn.b.valid() ? value(insn.b, a) : 0;
                switch (insn.op) {
                    case MintOp::kCopy: case MintOp::kTrunc: case MintOp::kZeroExt: assign(insn.dest, x, &a); break;
                    case MintOp::kAdd: assign(insn.dest, x + y, &a); break;
                    case MintOp::kSub: assign(insn.dest, x - y, &a); break;
                    case MintOp::kAnd: assign(insn.dest, x & y, &a); break;
                    case MintOp::kNotEqual: assign(insn.dest, x != y, &a); break;
                    case MintOp::kLoad: { const u64 bits = read(x, insn.dest.size); checkAccess(f, at, x, insn.dest.size, &bits, a); assign(insn.dest, bits, &a); break; }
                    case MintOp::kStore: checkAccess(f, at, x, insn.b.size, nullptr, a); write(x, y, insn.b.size, {a.id, at}); break;
                    case MintOp::kMemoryFence: if (lawless_) vandalize(); else havoc({}, false); break;  // Another thread.
                    case MintOp::kCondBranch: if (x) next = block.successors.front(); break;
                    case MintOp::kBranch: next = block.successors.front(); break;
                    case MintOp::kCall: {
                        const u64 sp = registers_[abi_.sp], heap = heap_, foreign = foreign_; const size_t mark = written_.size();
                        std::vector<u64> arguments;
                        for (u64 name : abi_.arguments) arguments.push_back(registers_[name]);
                        if (abi_.arguments.empty()) for (unsigned n = 0; n < 8; ++n) arguments.push_back(read(sp + n * w_, w_));
                        for (u64 name : abi_.further) arguments.push_back(registers_[name]);
                        std::vector<u64> kept;
                        for (u64 name : abi_.saved) kept.push_back(registers_[name]);
                        call(x);
                        if (lawless_) { registers_[abi_.sp] = sp; for (size_t n = 0; n < kept.size(); ++n) registers_[abi_.saved[n]] = kept[n]; }
                        // The caller has an instruction of its own for what the callee removed.
                        for (const Function& callee : program_.functions) if (callee.entry == x && !lawless_) registers_[abi_.sp] -= callee.removed;
                        if (registers_[abi_.sp] != sp) throw Failure{"unbalanced stack in a generated program"};
                        checkCall(f, at, a, sp, mark, heap, foreign, arguments);
                        for (SsaId id : ssa.insns[at].clobbers) { shadow(id); checkValue(f, at, id, a); }
                        break;
                    }
                    case MintOp::kReturn: if (!lawless_) retire(a.sp - 0x1000, a.sp); return;
                    default: throw Failure{"unexpected operation"};
                }
                if (insn.dest.valid()) { shadow(ssa.insns[at].dest); checkValue(f, at, ssa.insns[at].dest, a); }
            }
            if (next == kNoValue) throw Failure{"generated program runs off its end"};
            current = next;
        }
    }
};

std::string checkProgram(const Abi& abi, u64 seed, Statistics* statistics) {
    Random random(seed);
    Program program;
    program.abi = &abi;
    program.functions.resize(1 + pick(random, 4));
    for (size_t n = 0; n < program.functions.size(); ++n) {
        Function& f = program.functions[n];
        f.entry = 0x100000 * (n + 1);
        f.signature.parameters = {I};  // Calls left before the program has to return.
        const unsigned count = pick(random, 6) == 0 ? 9 : 1 + pick(random, 3);
        // Pointers on the stack, for conventions that begin with registers.
        if (pick(random, 4) == 0) f.signature.parameters.resize(std::max<size_t>(abi.arguments.size(), 1), I);
        for (unsigned k = 0; k < count; ++k) f.signature.parameters.push_back(pick(random, 3) ? P : pick(random, 3) ? I : E);
        f.signature.result = pick(random, 2) ? P : I;
        if (abi.arch == Arch::kX86_32 && pick(random, 3) == 0) f.removed = 4 * (pick(random, 2) ? f.signature.parameters.size() : 1);
        if (!abi.further.empty() && pick(random, 2)) f.held = std::min<unsigned>(1 + pick(random, abi.further.size()), static_cast<unsigned>(f.signature.parameters.size()));
    }
    for (size_t n = 0; n < program.functions.size(); ++n) {
        Function& f = program.functions[n];
        using Shape = Author::Shape;
        const Shape shape = pick(random, 3) == 0 ? Shape::kProgram : n == 0 ? Shape::kEscapes : Shape::kHelper;
        const unsigned statements = shape == Shape::kHelper ? 1 + pick(random, 2) : n == 0 ? 2 + pick(random, pick(random, 4) ? 8 : 24) : 1 + pick(random, pick(random, 4) ? 4 : 10);
        Author(program, &f, &random).write(shape, statements);
        const auto problems = f.ir.verify();
        if (!problems.empty()) return "generated IR: " + problems.front();
        const size_t before = f.ir.insns.size();
        normalizeRegisterAccesses(&f.ir);
        f.ssa = std::make_shared<SsaFunction>();
        if (f.ir.insns.size() != before || !buildSsa(f.ir, f.ssa.get()).ok() || !f.ssa->verify().empty() || f.ssa->insns.size() != before) return "generated SSA does not mirror its IR";
        f.position.resize(before);
        for (const IrBlock& block : f.ir.blocks) for (u32 k = 0; k < block.insnCount; ++k) f.position[block.firstInsn + k] = f.ssa->blocks[block.id].firstInsn + k;
    }
    const MemoryFunctionResolver bodies = [&](Address target) -> std::shared_ptr<const SsaFunction> {
        for (const Function& f : program.functions) if (f.entry == target) return f.ssa;
        return nullptr;
    };
    MemoryAnalysisOptions options;
    options.functions = bodies;
    // Which registers a function without a body can have arguments in: none, those of Windows, or all.
    if (!abi.further.empty()) program.registers = std::array{0u, 2u, 3u}[pick(random, 3)];
    options.registerArguments = static_cast<u8>(program.registers);
    std::map<Address, std::shared_ptr<const MemoryContract>> contracts;
    options.contracts = [&](Address target, bool slot) { auto& known = contracts[target]; if (!known && !slot) known = contractFor(target, abi.width); return known; };
    options.convention = true;
    // Each part of the model has to hold without the others.
    options.frame = pick(random, 5) != 0; options.allocations = pick(random, 5) != 0; options.captures = pick(random, 5) != 0; options.saves = pick(random, 5) != 0;
    for (Function& f : program.functions) {
        if (!analyzeMemory(*f.ssa, &f.analysis[0], bodies).ok() || !analyzeMemory(*f.ssa, &f.analysis[1], options).ok()) return "analysis failed";
        ++statistics->functions; statistics->models += f.analysis[1].convention;
        for (size_t n = 0; n < 2; ++n) {
            for (const MemoryCallEffect& effect : f.analysis[n].calls) f.effects[n][effect.instruction] = &effect;
            for (const MemoryAccess& access : f.analysis[n].accesses) if (!access.store) { statistics->loads += n; statistics->proven[n] += access.reachingStore != kNoValue || access.reachingPhi != kNoValue; statistics->assumed += n && access.assumed; }
        }
    }
    // What is kept from other questions changes no answer, in any order.
    CalleeCache cache;
    Random order(seed);
    for (size_t k = 0; k < 2 * program.functions.size(); ++k) {
        const Function& f = program.functions[pick(order, program.functions.size())];
        std::map<Address, MemoryBody> callees[2];
        MemoryAnalysis again[2];
        for (size_t n = 0; n < 2; ++n) { options.bodies = &callees[n]; options.cache = n ? &cache : nullptr; if (!analyzeMemory(*f.ssa, &again[n], options).ok()) return "analysis failed"; }
        if (testing::everything(again[0]) != testing::everything(f.analysis[1]) || testing::everything(again[1]) != testing::everything(again[0]) || testing::everything(callees[1]) != testing::everything(callees[0])) return "what is kept about callees changes the answer";
    }
    for (unsigned run = 0; run < 8; ++run) {
        try { Machine(program, seed * 31 + run, statistics, run >= 4).start(); }
        catch (const Failure& failure) { if (!failure.text.empty()) return (run >= 4 ? "without a convention, " : "") + failure.text; }  // Empty: out of steps or objects.
    }
    return {};
}
}  // namespace

int main(int argc, char** argv) {
    const size_t programs = argc > 1 ? std::strtoull(argv[1], nullptr, 0) : 400;
    const u64 seed = argc > 2 ? std::strtoull(argv[2], nullptr, 0) : 1;
    const auto all = abis();
    std::vector<Statistics> statistics(all.size());
    std::vector<std::string> failures(all.size());
    std::vector<std::thread> workers;
    std::atomic<bool> stop{false};
    for (size_t n = 0; n < all.size(); ++n) workers.emplace_back([&, n] {
        for (size_t k = 0; k < programs && !stop; ++k) {
            const u64 current = (seed + k) * 1000003 + n;
            const std::string failure = checkProgram(all[n], current, &statistics[n]);
            if (!failure.empty()) { failures[n] = "program " + std::to_string(seed + k) + ": " + failure; stop = true; }
        }
    });
    for (auto& worker : workers) worker.join();
    int status = 0;
    for (size_t n = 0; n < all.size(); ++n) {
        const Statistics& s = statistics[n];
        if (!failures[n].empty()) { std::cerr << all[n].name << ": " << failures[n] << '\n'; status = 1; continue; }
        std::cout << all[n].name << ": " << s.functions << " functions, model for " << s.models << "; " << s.loads << " loads, reaching stores strict " << s.proven[0] << ", model " << s.proven[1]
                  << " (" << s.assumed << " assumed); " << s.checked << " load checks, " << s.calls << " call checks; without a convention " << s.lawless[0] << " strict and " << s.lawless[1] << " unmarked facts\n";
        // The comparison means nothing when there is nothing to compare.
        const bool weak = programs >= 100 && !stop && (s.models * 2 < s.functions || s.proven[1] < s.proven[0] || s.assumed * 20 < s.loads || s.checked < programs || s.lawless[0] < programs || s.lawless[1] < programs);
        if (weak) { std::cerr << all[n].name << ": too few facts to test\n"; status = 1; }
    }
    if (status == 0) std::cout << "memory effect oracle passed\n";
    return status;
}
