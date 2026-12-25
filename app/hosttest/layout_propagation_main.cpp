// Rules for layouts that cross calls, one small program per case, for every described calling
// convention: what a callee shows about its arguments and about the object it returns, what the
// callers show about an argument, and which accesses contradict each other.
#include "layout_fixture.h"
#include <functional>
#include <iostream>
using namespace mint;
using namespace mint::fixture;
namespace {

unsigned checks = 0;
std::string context;
void require(bool yes, const std::string& label) {
    ++checks;
    if (!yes) { std::cerr << "layout propagation: " << context << ": " << label << '\n'; std::exit(1); }
}
using Write = std::function<void(Body&)>;

std::string at(std::initializer_list<std::pair<i64, unsigned>> fields) {
    std::string out;
    for (const auto& field : fields) out += (out.empty() ? "" : " ") + std::to_string(field.first) + ":" + std::to_string(field.second);
    return out;
}
void expect(const std::string& found, const std::string& expected, const std::string& label) { require(found == expected, label + " (expected \"" + expected + "\", found \"" + found + "\")"); }

// ---- Arguments ----

void arguments(const Abi& abi) {
    const int w = abi.width;
    const size_t registers = abi.arguments.empty() ? 8 : abi.arguments.size();  // 32-bit x86 passes all of them on the stack.
    for (size_t position = 0; position < std::min<size_t>(registers, 8); ++position) {
        context = std::string(abi.name) + ", argument " + std::to_string(position);
        Program p(abi);
        p.add(kCallee, position + 1, [&](Body& f) { f.read(f.given[position], 0); f.read(f.given[position], 2 * w, 2); });
        p.add(kRoot, 1, [&](Body& f) { std::vector<Varnode> values(position, f.constant(5)); values.push_back(f.plus(f.given[0], w)); f.call(kCallee, values); });
        const Answer root = recover(p);
        expect(root.fields(root.parameter(0)), at({{w, w}, {3 * w, 2}}), "a callee shows the fields behind its argument, moved by the offset between the pointers");
        require(root.types.structs.size() == 1, "the address of a field does not begin an object");
        require(root.types.values.at(root.parameter(0)).kind == RecoveredTypeKind::kPointer, "the argument is a pointer");
        require(root.types.callEvidence.size() == 1, "one call shows it");
        const TypeCallEvidence& item = root.types.callEvidence[0];
        require(item.kind == TypeCallEvidence::Kind::kArgument && item.target == kCallee && item.argument == position && item.displacement == w && item.base == root.parameter(0), "the evidence names the call, the argument and the offset");
        for (const auto& field : root.layout(root.parameter(0))->fields) require(field.origins.size() == 1 && field.origins[0].function == kCallee && field.origins[0].instruction > kCallee, "a field names the instruction that shows it");
    }

    const auto shows = [&](const char* label, const Write& callee, const Write& root, const std::string& expected) {
        context = std::string(abi.name) + ", " + label;
        Program p(abi);
        p.add(kCallee, 2, callee); p.add(kRoot, 2, root);
        p.add(kOther, 1, [&](Body& f) { f.read(f.given[0], w); f.call(kCallee, {f.plus(f.given[0], 2 * w)}); });
        const Answer answer = recover(p);
        expect(answer.parameter(0) == kNoValue ? "" : answer.fields(answer.parameter(0)), expected, "the layout behind the first argument");
        return answer;
    };
    const auto pair = [&](Body& f) { f.read(f.given[0], 0); f.read(f.given[0], w); };
    shows("offsets add up along a chain of calls", pair, [&](Body& f) { f.call(kOther, {f.plus(f.given[0], w)}); }, at({{2 * w, w}, {3 * w, w}, {4 * w, w}}));
    shows("own fields and those of a callee", pair, [&](Body& f) { f.read(f.given[0], 4 * w, 1); f.call(kCallee, {f.given[0]}); }, at({{0, w}, {w, w}, {4 * w, 1}}));
    shows("fields in front of the pointer", [&](Body& f) { f.read(f.given[0], -2 * w); f.read(f.given[0], 0); }, [&](Body& f) { f.call(kCallee, {f.given[0]}); }, at({{-2 * w, w}, {0, w}}));
    shows("a pointer into the middle of an object", [&](Body& f) { f.read(f.given[0], -2 * w); f.read(f.given[0], 0); }, [&](Body& f) { f.call(kCallee, {f.plus(f.given[0], 2 * w)}); }, at({{0, w}, {2 * w, w}}));
    shows("a pointer to a field and back", [&](Body& f) { const Varnode field = f.plus(f.given[0], 2 * w); f.read(field, 0); f.read(field, -w); }, [&](Body& f) { f.call(kCallee, {f.given[0]}); }, at({{w, w}, {2 * w, w}}));
    shows("a pointer that went through a stack slot", pair, [&](Body& f) { f.store(f.slot(0), f.given[0]); f.call(kCallee, {f.load(f.slot(0))}); }, at({{0, w}, {w, w}}));
    shows("two calls with the same object", pair, [&](Body& f) { f.call(kCallee, {f.given[0]}); f.call(kCallee, {f.plus(f.given[0], 3 * w)}); }, at({{0, w}, {w, w}, {3 * w, w}, {4 * w, w}}));
    shows("calls on two ways", pair, [&](Body& f) { f.either([&] { f.call(kCallee, {f.given[0]}); }, [&] { f.call(kCallee, {f.plus(f.given[0], 3 * w)}); }); }, at({{0, w}, {w, w}, {3 * w, w}, {4 * w, w}}));
    {
        const Answer answer = shows("two objects stay apart", pair, [&](Body& f) { f.call(kCallee, {f.given[0]}); f.read(f.given[1], 4 * w); f.read(f.given[1], 5 * w); }, at({{0, w}, {w, w}}));
        expect(answer.fields(answer.parameter(1)), at({{4 * w, w}, {5 * w, w}}), "the second argument has its own fields only");
    }
    shows("one of two objects gives neither its fields", pair, [&](Body& f) { const Varnode one = f.temp(); f.choose(one, f.given[0], f.given[1]); f.call(kCallee, {one}); }, "");
    shows("a scalar at the same place", [&](Body& f) { f.op(MintOp::kAdd, f.temp(), f.given[0], f.given[1]); }, [&](Body& f) { f.call(kCallee, {f.given[0]}); }, "");
    shows("one field is no layout", [&](Body& f) { f.read(f.given[0], w); }, [&](Body& f) { f.call(kCallee, {f.given[0]}); }, "");
    shows("an unknown function shows nothing", pair, [&](Body& f) { f.read(f.given[0], 0); f.call(kLibrary, {f.given[0], f.constant(1)}); }, "");
    for (const i64 far : {0xc0000, -0xc0000}) {
        const Answer answer = shows("distances that add up to more than a megabyte", [&](Body& f) { f.read(f.given[0], far); f.read(f.given[0], far + w); }, [&](Body& f) { f.call(kCallee, {f.plus(f.given[0], far)}); }, "");
        require(answer.types.interproceduralLimited, "are a limit");
    }
    // Every instruction that shows a field is named, up to a bound.
    const auto sources = [&](const char* label, const Write& callee, size_t count) {
        const Answer answer = shows(label, [&](Body& f) { callee(f); f.read(f.given[0], w); }, [&](Body& f) { f.call(kCallee, {f.given[0]}); }, at({{0, w}, {w, w}}));
        require(answer.layout(answer.parameter(0))->fields[0].origins.size() == count, "the field names what shows it");
    };
    const auto read = [](Body& f) { f.read(f.given[0], 0); };
    const auto copied = [&](Body& f) { f.copyField(f.given[0], 0, abi.width); };
    sources("a field that is read twice", [&](Body& f) { read(f); read(f); }, 2);
    sources("a field that is read and copied", [&](Body& f) { read(f); copied(f); }, 2);
    sources("a field that is copied and read", [&](Body& f) { copied(f); read(f); }, 2);
    sources("a field that is read ten times", [&](Body& f) { for (int n = 0; n < 10; ++n) read(f); }, 8);
    {
        const Answer answer = shows("a field that the function itself copies and reads", [&](Body& f) { f.read(f.given[0], w); }, [&](Body& f) { copied(f); read(f); f.call(kCallee, {f.given[0]}); }, at({{0, w}, {w, w}}));
        require(answer.layout(answer.parameter(0))->fields[0].origins.size() == 2, "the field names what shows it");
    }
    {
        const Answer answer = shows("a number here, a pointer in the callee", pair, [&](Body& f) { const Varnode less = f.temp(1); f.op(MintOp::kLessS, less, f.given[0], f.constant(100)); f.store(f.constant(kGlobal + 0x200), less); f.call(kCallee, {f.given[0]}); }, "");
        require(answer.conflict(answer.parameter(0)), "contradict each other");
    }
    // A declaration says what can be a pointer. What it says about this function needs no hints.
    struct Declared { const char* label; Address function; const char* text; bool counts; };
    const char* number32 = w == 8 ? "void(uint64_t object)" : "void(uint32_t object)";
    for (const Declared& row : {Declared{"a callee with a declared pointer", kCallee, "void(void* object)", true}, {"a callee with a declared number", kCallee, number32, false}, {"a declared function", kRoot, "void(void* object)", false}}) {
        context = std::string(abi.name) + ", " + row.label;
        Program p(abi);
        p.add(kCallee, 1, pair); p.add(kRoot, 1, [&](Body& f) { f.read(f.given[0], 4 * w); f.read(f.given[0], 5 * w); f.call(kCallee, {f.given[0]}); });
        p.declare(row.function, row.text);
        const Answer answer = recover(p);
        expect(answer.fields(answer.parameter(0)), row.counts ? at({{0, w}, {w, w}, {4 * w, w}, {5 * w, w}}) : at({{4 * w, w}, {5 * w, w}}), "the layout behind the argument");
        require(answer.types.callEvidence.size() == (row.counts ? 1 : 0), "the evidence names the call when it counts");
    }

    // An offset from a number does not name a field.
    const auto number = [&](const char* label, const std::function<Varnode(Body&)>& value) {
        const Answer answer = shows(label, pair, [&](Body& f) { f.call(kCallee, {value(f)}); }, "");
        require(answer.types.structs.empty() && answer.types.callEvidence.empty(), "a number has no layout");
    };
    number("a product", [&](Body& f) { return f.computed(static_cast<u8>(w)); });
    number("a small mask", [&](Body& f) { const Varnode value = f.temp(); f.op(MintOp::kAnd, value, f.given[0], f.constant(0xff)); return value; });
    number("a widened byte", [&](Body& f) { const Varnode value = f.temp(); f.op(MintOp::kZeroExt, value, f.unknown(1)); return value; });
    number("a widened comparison", [&](Body& f) { const Varnode value = f.temp(); f.op(MintOp::kZeroExt, value, f.condition()); return value; });
    number("a constant", [&](Body& f) { return f.constant(kGlobal + 0x300); });
    number("a constant that both ways choose", [&](Body& f) { const Varnode value = f.temp(); f.choose(value, f.constant(kGlobal + 0x300), f.constant(kGlobal + 0x300)); f.read(value, 0); f.read(value, w); return value; });
    number("a constant that two ways compute", [&](Body& f) { const Varnode value = f.temp(); f.choose(value, f.constant(kGlobal + 0x300), f.plus(f.copy(f.constant(kGlobal + 0x2f0)), 16)); f.read(value, 0); f.read(value, w); return value; });
    number("a stack slot", [&](Body& f) { return f.slot(1); });
    {
        const Answer aligned = shows("a pointer with its low bits cleared", pair, [&](Body& f) { const Varnode value = f.temp(); f.op(MintOp::kAnd, value, f.given[0], f.constant(~u64{7})); f.call(kCallee, {value}); }, "");
        require(aligned.types.structs.size() == 1, "is still a pointer");
    }
    {
        context = std::string(abi.name) + ", a rounded stack pointer";
        Program p(abi);
        p.add(kCallee, 1, pair);
        Body f(abi, kRoot, 32);
        f.read(f.slot(0), 0); f.read(f.slot(0), w); f.call(kCallee, {f.slot(0)});
        p.bodies[kRoot] = f.finish();
        const Answer answer = recover(p);
        require(answer.memory.roundedStack != kNoValue && answer.types.structs.empty(), "a variable of the function is no object behind a pointer");
    }
    if (abi.arguments.empty()) {
        // Two stores put the same address there, so no single value stands for the argument.
        for (const bool variable : {false, true}) {
            context = std::string(abi.name) + ", an argument that is written on two ways";
            Program p(abi);
            p.add(kCallee, 1, pair);
            Body f(abi, kRoot, 32);
            f.take(1);
            const auto put = [&] { f.store(f.local(0), variable ? f.slot(0) : f.given[0]); };
            f.either(put, put); f.invoke(kCallee, {});
            p.bodies[kRoot] = f.finish();
            const Answer answer = recover(p);
            expect(answer.fields(answer.parameter(0)), variable ? "" : at({{0, w}, {w, w}}), "the layout behind the argument");
            require(answer.types.structs.size() == (variable ? 0 : 1), "a variable of the function is no object behind a pointer");
        }
    }

    // A pointer that has several values is an object of its own. Nothing of it goes back to them.
    {
        context = std::string(abi.name) + ", a pointer that runs through a list";
        Program p(abi);
        p.add(kCallee, 1, pair);
        p.add(kRoot, 1, [&](Body& f) {
            const Varnode held = f.reg(abi.saved[0]);
            f.store(f.slot(1), held); f.op(MintOp::kCopy, held, f.given[0]);
            f.repeat([&] { f.call(kCallee, {held}); f.op(MintOp::kCopy, held, f.load(f.plus(held, 4 * w))); });
            f.op(MintOp::kCopy, held, f.load(f.slot(1)));
        });
        const Answer answer = recover(p);
        require(answer.types.structs.size() == 1 && answer.function->values.at(answer.types.structs[0].base).def == SsaDef::kPhi, "the running pointer has the layout");
        expect(text(answer.types.structs[0].fields), at({{0, w}, {w, w}, {4 * w, w}}), "with own fields and those of the callee");
    }
    // A pointer that runs through an array has the element before it in front.
    const auto running = [&](const char* label, i64 offset, const std::string& expected) {
        context = std::string(abi.name) + ", " + label;
        Program p(abi);
        p.add(kRoot, 1, [&](Body& f) {
            const Varnode held = f.reg(abi.saved[0]);
            f.store(f.slot(1), held); f.op(MintOp::kCopy, held, f.given[0]);
            f.repeat([&] { f.read(held, offset); f.read(held, offset + w); f.op(MintOp::kAdd, held, held, f.constant(static_cast<u64>(2 * w))); });
            f.op(MintOp::kCopy, held, f.load(f.slot(1)));
        });
        const Answer answer = recover(p);
        std::string found;
        for (const auto& layout : answer.types.structs) found += text(layout.fields);
        expect(found, expected, "the layout of the running pointer");
    };
    // The same for one of two pointers, wherever it is kept and however an access gets behind it.
    const auto chosen = [&](const char* label, const std::function<void(Body&, Varnode)>& use, const std::string& expected) {
        context = std::string(abi.name) + ", one of two pointers: " + label;
        Program p(abi);
        p.add(kCallee, 1, pair);
        p.add(kRoot, 2, [&](Body& f) { const Varnode one = f.temp(); f.choose(one, f.given[0], f.given[1]); use(f, one); });
        const Answer answer = recover(p);
        require(answer.types.structs.size() == 1, "there is one object");
        expect(text(answer.types.structs[0].fields), expected, "the layout of what was chosen");
        require(answer.types.values.at(answer.types.structs[0].base).kind == RecoveredTypeKind::kPointer, "what was chosen is a pointer");
    };
    chosen("handed on", [&](Body& f, Varnode one) { f.call(kCallee, {one}); }, at({{0, w}, {w, w}}));
    chosen("put aside", [&](Body& f, Varnode one) { f.store(f.slot(0), one); f.read(one, 0); f.read(f.load(f.slot(0)), 2 * w); }, at({{0, w}, {2 * w, w}}));
    chosen("a distance forth and back", [&](Body& f, Varnode one) { f.read(one, 0); f.read(f.plus(f.plus(one, 3 * w), -w), 0); }, at({{0, w}, {2 * w, w}}));
    chosen("a negative distance that is subtracted", [&](Body& f, Varnode one) { const Varnode behind = f.temp(); f.op(MintOp::kSub, behind, one, f.constant(static_cast<u64>(-2 * w))); f.read(one, 0); f.read(behind, 0); }, at({{0, w}, {2 * w, w}}));
    chosen("a place in front of it", [&](Body& f, Varnode one) { f.read(one, -w); f.read(one, 0); f.read(one, w); }, at({{0, w}, {w, w}}));
    running("an element begins at the running pointer", 0, at({{0, w}, {w, w}}));
    running("the element in front of the running pointer", -2 * w, "");
}

// ---- Returned objects ----

void results(const Abi& abi) {
    const int w = abi.width;
    const std::string own = at({{6 * w, w}, {7 * w, w}});
    const u8 half = static_cast<u8>(w / 2);
    // A body that `returns` writes its ways out itself. What an `unknown` one takes off the stack of
    // 32-bit x86 is unknown as well, so nothing is said about its callers there.
    struct Row { const char* label; Write callee; std::string expected; bool returns = false, unknown = false; };
    const auto pair = [](Body& f, Varnode object, i64 second) { f.read(object, 0); f.read(object, second); return object; };
    const auto next = [&](Body& f) { return f.call(kCallee, {f.plus(f.given[0], -1)}); };
    const auto copied = [&](Body& f) { const Varnode object = f.object(0); f.copyField(object, 0, abi.width); return object; };
    const auto held = [&](Body& f) { return f.keep(f.reg(abi.saved[0]), 1); };
    const auto set = [](Body& f, Varnode to, Varnode from) { f.op(MintOp::kCopy, to, from); };
    const auto used = [](Body& f) { f.invoke(kLibrary, {f.unknown(), f.constant(1)}); };  // Leaves nothing in the registers of arguments.
    const auto ways = [](Body& f, const Write& one, const Write& other) { const u32 a = f.reserve(), b = f.reserve(); f.branch(f.condition(), a, b); f.enter(a); one(f); f.leaveFrame(); f.enter(b); other(f); f.leaveFrame(); };
    const std::string all = at({{0, w}, {2 * w, w}, {6 * w, w}, {7 * w, w}}), first = at({{0, w}, {6 * w, w}, {7 * w, w}});
    const std::vector<Row> table{
        {"an object the callee found", [&](Body& f) { f.give(pair(f, f.object(), 2 * w)); }, at({{0, w}, {2 * w, w}, {6 * w, w}, {7 * w, w}})},
        {"a pointer into the object", [&](Body& f) { f.give(f.plus(pair(f, f.object(), 2 * w), w)); }, at({{-w, w}, {w, w}, {6 * w, w}, {7 * w, w}})},
        {"an object nobody looked at", [&](Body& f) { f.give(f.object()); }, own},
        {"a number", [&](Body& f) { f.give(f.computed(f.width())); }, own},
        {"two returns have the common fields", [&](Body& f) { f.leaveWith([&] { return pair(f, f.object(0), 2 * w); }); f.give(pair(f, f.object(1), 3 * w)); }, at({{0, w}, {6 * w, w}, {7 * w, w}})},
        {"no pointer on one way", [&](Body& f) { f.leaveWith([&] { return f.constant(0); }); f.give(pair(f, f.object(), 2 * w)); }, at({{0, w}, {2 * w, w}, {6 * w, w}, {7 * w, w}})},
        {"an unknown object on one way", [&](Body& f) { f.leaveWith([&] { return f.object(3); }); f.give(pair(f, f.object(), 2 * w)); }, own},
        {"the address of a global on one way", [&](Body& f) { f.leaveWith([&] { return f.constant(kGlobal + 0x400); }); f.give(pair(f, f.object(), 2 * w)); }, own},
        {"one of two objects", [&](Body& f) { const Varnode a = pair(f, f.object(0), 2 * w), b = pair(f, f.object(1), 3 * w), one = f.temp(); f.choose(one, a, b); f.give(one); }, at({{0, w}, {6 * w, w}, {7 * w, w}})},
        {"one of two objects, chosen by a branch", [&](Body& f) { const Varnode a = pair(f, f.object(0), 2 * w), b = pair(f, f.object(1), 3 * w); f.give(a, [&] { f.give(b); }); }, at({{0, w}, {6 * w, w}, {7 * w, w}})},
        {"one of two objects, kept in a stack slot", [&](Body& f) {
            const Varnode a = pair(f, f.object(0), 2 * w), b = pair(f, f.object(1), 3 * w); f.either([&] { f.store(f.slot(0), a); }, [&] { f.store(f.slot(0), b); }); f.give(f.load(f.slot(0))); }, at({{0, w}, {6 * w, w}, {7 * w, w}})},
        {"fields of what was chosen", [&](Body& f) { const Varnode one = f.temp(); f.choose(one, f.object(0), f.object(1)); f.give(pair(f, one, 2 * w)); }, at({{0, w}, {2 * w, w}, {6 * w, w}, {7 * w, w}})},
        {"a function that calls itself for the rest", [&](Body& f) { f.leaveWith([&] { return next(f); }); f.give(pair(f, f.object(), 2 * w)); }, at({{0, w}, {2 * w, w}, {6 * w, w}, {7 * w, w}})},
        {"a displaced result of itself", [&](Body& f) { f.leaveWith([&] { return f.plus(next(f), w); }); f.give(pair(f, f.object(), 2 * w)); }, own},
        {"a new object", [&](Body& f) { const Varnode made = f.call(kAllocate, {f.constant(static_cast<u64>(8 * w))}); f.zero(made, 0); f.zero(made, 2 * w); f.give(made); }, at({{0, w}, {2 * w, w}, {6 * w, w}, {7 * w, w}})},
        {"a way out nobody can follow", [&](Body& f) { f.escape(); f.give(pair(f, f.object(), 2 * w)); }, own, false, true},
        {"a copy of a field on one way, the field on the other", [&](Body& f) { f.leaveWith([&] { return copied(f); }); f.give(pair(f, f.object(1), 3 * w)); }, first},
        {"a field on one way, a copy of it on the other", [&](Body& f) { f.leaveWith([&] { return pair(f, f.object(1), 3 * w); }); f.give(copied(f)); }, first},
        {"a field on one way, a part of it on the other", [&](Body& f) {
            f.leaveWith([&] { const Varnode one = f.object(0); f.read(one, 0); f.read(one, 0, half); return one; }); const Varnode other = f.object(1); f.read(other, 0, half); f.read(other, 2 * w); f.give(other); }, own},
        {"sixteen bytes that are only copied", [&](Body& f) { const Varnode object = f.object(); f.copyField(object, 0, 16); f.give(object); }, own},
        // Each of two objects is looked at on the way that returns the other one.
        {"one of two objects, seen where the other one is chosen", [&](Body& f) {
            const Varnode a = f.object(0), b = f.object(1), one = held(f); f.read(a, 0); f.read(b, 0); f.either([&] { set(f, one, a); f.read(b, 2 * w); }, [&] { set(f, one, b); f.read(a, 2 * w); }); f.give(one); }, first},
        {"one of two objects in a stack slot, seen where the other one is chosen", [&](Body& f) {
            const Varnode a = f.object(0), b = f.object(1); f.read(a, 0); f.read(b, 0); f.either([&] { f.store(f.slot(0), a); f.read(b, 2 * w); }, [&] { f.store(f.slot(0), b); f.read(a, 2 * w); }); f.give(f.load(f.slot(0))); }, first},
        {"one of two objects, chosen again in a loop", [&](Body& f) {
            const Varnode a = pair(f, f.object(0), 2 * w), b = pair(f, f.object(1), 3 * w), one = held(f); set(f, one, a); f.repeat([&] { f.either([&] { set(f, one, b); }, [] {}); }); f.give(one); }, first},
        // A handler returns like any other code.
        {"an unknown object when a call throws", [&](Body& f) { const Varnode object = pair(f, f.object(), 2 * w); f.guard(kLibrary, {f.unknown(), f.constant(1)}, [&] { f.leave(f.object(3)); }); f.give(object); }, own},
        {"nothing when a call throws", [&](Body& f) { const Varnode object = pair(f, f.object(), 2 * w); f.guard(kLibrary, {f.unknown(), f.constant(1)}, [&] { f.leave(f.constant(0)); }); f.give(object); }, all},
        {"other fields when a call throws", [&](Body& f) { const Varnode object = f.object(); f.read(object, 0); f.guard(kLibrary, {f.unknown(), f.constant(1)}, [&] { f.read(object, 3 * w); f.leave(object); }); f.read(object, 2 * w); f.give(object); }, first},
        // What another function returned.
        {"by name, after a call that leaves no arguments", [&](Body& f) { used(f); f.give(f.call(kOther, {})); }, all},
        {"without a name, after a call that leaves no arguments", [&](Body& f) { used(f); f.invoke(kOther, {}); f.leaveFrame(); }, all, true},
        {"without a name, on one of two ways", [&](Body& f) { ways(f, [](Body& g) { g.invoke(kOther, {}); }, [](Body&) {}); }, own, true},
        {"without a name, by itself on the other way", [&](Body& f) { ways(f, [](Body& g) { g.invoke(kOther, {}); }, [](Body& g) { g.invoke(kCallee, {}); }); }, all, true},
        {"without a name, by an unknown function on the other way", [&](Body& f) { ways(f, [](Body& g) { g.invoke(kOther, {}); }, [](Body& g) { g.invoke(kOpaque, {}); }); }, own, true, true},
        {"without a name, but another call comes behind it", [&](Body& f) { f.invoke(kOther, {}); f.op(MintOp::kCallInd, {}, f.unknown()); f.leaveFrame(); }, own, true, true},
        {"by an unknown function on one way", [&](Body& f) { f.leaveWith([&] { return pair(f, f.object(1), 2 * w); }); f.tail(kOpaque); }, own, true, true},
    };
    const Write root = [&](Body& f) { const Varnode found = f.call(kCallee, {f.given[0]}); f.read(found, 6 * w); f.read(found, 7 * w); };
    for (const Row& row : table) {
        if (abi.arch == Arch::kX86_32 && row.unknown) continue;
        context = std::string(abi.name) + ", returned: " + row.label;
        Program p(abi);
        p.add(kCallee, 1, row.callee, !row.returns); p.add(kRoot, 1, root);
        p.add(kOther, 1, [&](Body& f) { f.give(pair(f, f.object(), 2 * w)); });
        const Answer answer = recover(p);
        expect(answer.fields(answer.result()), row.expected, "the layout of the returned object");
        require(answer.evidence(TypeCallEvidence::Kind::kResult) == (row.expected == own ? 0 : 1), "the evidence says that a result shows it");
    }
    const auto run = [&](const char* label, const std::function<void(Program&)>& write) { context = std::string(abi.name) + ", returned: " + label; Program p(abi); write(p); return recover(p); };
    {
        const Answer answer = run("the argument itself", [&](Program& p) {
            p.add(kCallee, 1, [&](Body& f) { f.read(f.given[0], w); f.give(f.plus(f.given[0], 2 * w)); });
            p.add(kRoot, 1, [&](Body& f) { f.read(f.call(kCallee, {f.given[0]}), w); }); });
        expect(answer.fields(answer.parameter(0)), at({{w, w}, {3 * w, w}}), "its fields lie behind the argument");
        require(answer.types.structs.size() == 1, "and it is no object of its own");
    }
    {
        const Answer answer = run("by a function that returns in place of the callee", [&](Program& p) {
            p.add(kOther, 1, [&](Body& f) { f.give(pair(f, f.object(), 2 * w)); });
            p.add(kCallee, 1, [&](Body& f) { f.tail(kOther); }, false);
            p.add(kRoot, 1, root); });
        expect(answer.fields(answer.result()), at({{0, w}, {2 * w, w}, {6 * w, w}, {7 * w, w}}), "the layout goes through the jump");
    }
    if (!abi.arguments.empty()) {
        // Nothing leads into the block in between. It only names registers as they were at entry.
        const Answer answer = run("by code that no way reaches", [&](Program& p) {
            p.add(kCallee, 1, [&](Body& f) {
                const Varnode object = pair(f, f.object(), 2 * w); f.read(f.given[0], w); f.read(f.given[0], 2 * w);
                const u32 lost = f.reserve(), on = f.reserve();
                f.jump(on);
                f.enter(lost); f.op(MintOp::kLoad, f.temp(half), f.reg(abi.arguments[0])); f.op(MintOp::kReturn, {}, f.constant(0x7000));
                f.enter(on); f.give(object); });
            p.add(kRoot, 1, root); });
        expect(answer.fields(answer.result()), all, "it returns nothing");
        expect(answer.fields(answer.parameter(0)), at({{w, w}, {2 * w, w}}), "it shows nothing");
    }
    if (abi.arch == Arch::kX86_64) {
        const Answer answer = run("by a function that is known to return in place of the callee", [&](Program& p) {
            p.add(kOther, 1, [&](Body& f) { f.give(pair(f, f.object(), 2 * w)); });
            p.add(kCallee, 1, [&](Body& f) { f.transfer(kOther); }, false);
            p.add(kRoot, 1, root); });
        expect(answer.fields(answer.result()), all, "the layout goes through the jump");
        const Answer unknown = run("on one way, by an unknown function that returns in place of the callee on the other", [&](Program& p) {
            p.add(kCallee, 1, [&](Body& f) { f.leaveWith([&] { return pair(f, f.object(), 2 * w); }); f.transfer(kOpaque); }, false);
            p.add(kRoot, 1, root); });
        expect(unknown.fields(unknown.result()), own, "that one could return anything");
    }
    {
        const Answer answer = run("declared as a number, by a function that returns in place of the callee", [&](Program& p) {
            p.add(kOther, 1, [&](Body& f) { f.give(pair(f, f.object(), 2 * w)); });
            p.add(kCallee, 1, [&](Body& f) { f.tail(kOther); }, false);
            p.add(kRoot, 1, root); p.declare(kCallee, w == 8 ? "uint64_t(void* key)" : "uint32_t(void* key)"); });
        expect(answer.fields(answer.result()), own, "the declaration wins");
    }
    // One of two returned objects says nothing useful. That does not go away behind the other one.
    for (const bool early : {true, false}) {
        const auto either = [&](const char* label, const std::function<Varnode(Body&)>& bad, size_t most = 256) {
            return run(label, [&](Program& p) {
                const auto good = [&](Body& f) { return pair(f, f.object(1), 2 * w); };
                p.add(kCallee, 1, [&](Body& f) { f.leaveWith([&] { return early ? bad(f) : good(f); }); f.give(early ? good(f) : bad(f)); });
                p.add(kRoot, 1, root); p.limits.maxFields = most; });
        };
        const Answer torn = either("fields that overlap", [&](Body& f) { const Varnode one = f.object(0); f.read(one, 0); f.read(one, half); f.read(one, 2 * w); return one; });
        require(torn.conflict(torn.result()), "a contradiction stays one");
        const Answer apart = either("two ways that see the bytes differently", [&](Body& f) { const Varnode one = f.object(0); f.either([&] { f.read(one, 0); }, [&] { f.read(one, 0, half); }); f.read(one, 2 * w); return one; });
        require(apart.conflict(apart.result()), "a contradiction stays one");
        const Answer many = either("too many fields", [&](Body& f) { const Varnode one = f.object(0); for (int n = 0; n < 5; ++n) f.read(one, n * w); return one; }, 4);
        require(!many.conflict(many.result()) && many.types.interproceduralLimited, "a limit is reported");
        for (const Answer* answer : {&torn, &apart, &many}) expect(answer->fields(answer->result()), own, "the fields of the function itself stay");
    }
    {
        // Copies can cover neighbours. They stay copies when both objects have them.
        const Answer answer = run("a copy of the same bytes on both ways", [&](Program& p) {
            p.add(kCallee, 1, [&](Body& f) { f.leaveWith([&] { return copied(f); }); const Varnode other = f.object(1); f.copyField(other, 0, abi.width); f.give(other); });
            p.add(kRoot, 1, [&](Body& f) { const Varnode found = f.call(kCallee, {f.given[0]}); f.read(found, 0, half); f.read(found, 6 * w); }); });
        expect(answer.fields(answer.result()), at({{0, half}, {6 * w, w}}), "a field wins over them");
    }
    {
        const Answer answer = run("by either of two functions", [&](Program& p) {
            p.add(kOther, 1, [&](Body& f) { f.give(pair(f, f.object(), 2 * w)); });
            p.add(kCallee, 1, [&](Body& f) { f.leaveWith([&] { return pair(f, f.object(1), 3 * w); }); f.tail(kOther); }, false);
            p.add(kRoot, 1, root); });
        expect(answer.fields(answer.result()), at({{0, w}, {6 * w, w}, {7 * w, w}}), "only common fields remain");
    }
    {
        const Answer answer = run("but not used", [&](Program& p) {
            p.add(kCallee, 1, [&](Body& f) { f.give(pair(f, f.object(), 2 * w)); });
            p.add(kRoot, 1, [&](Body& f) { f.invoke(kCallee, {f.given[0]}); }); });
        require(answer.types.structs.empty() && answer.types.callEvidence.empty(), "nothing is said about a value nobody uses");
    }
    {
        const Answer answer = run("and handed on", [&](Program& p) {
            p.add(kOther, 1, [&](Body& f) { f.read(f.given[0], 4 * w); });
            p.add(kCallee, 1, [&](Body& f) { f.give(pair(f, f.object(), 2 * w)); });
            p.add(kRoot, 1, [&](Body& f) { const Varnode found = f.call(kCallee, {f.given[0]}); f.call(kOther, {found}); f.give(found); }); });
        expect(answer.fields(answer.result()), at({{0, w}, {2 * w, w}, {4 * w, w}}), "the object has what both functions show");
    }
    // Declarations decide what can be a pointer.
    for (const bool pointer : {false, true}) {
        const Answer answer = run(pointer ? "declared as a pointer" : "declared as a number", [&](Program& p) {
            p.add(kCallee, 1, [&](Body& f) { f.give(pair(f, f.object(), 2 * w)); }); p.add(kRoot, 1, root);
            p.declare(kCallee, pointer ? "void*(void* key)" : (w == 8 ? "uint64_t(void* key)" : "uint32_t(void* key)")); });
        expect(answer.fields(answer.result()), pointer ? at({{0, w}, {2 * w, w}, {6 * w, w}, {7 * w, w}}) : own, "the layout of the returned object");
    }
    // The size of a new object.
    for (const int place : {3, 4, -1}) {
        const bool outside = place != 3;
        const Answer answer = run(outside ? "a field outside of the allocation" : "the size of the allocation", [&](Program& p) {
            p.add(kRoot, 1, [&](Body& f) { const Varnode made = f.call(kAllocate, {f.constant(static_cast<u64>(4 * w))}); f.write(made, 0); f.write(made, place * w); }); });
        const auto* layout = answer.layout(answer.result());
        require(answer.conflict(answer.result()) == outside && (layout == nullptr) == outside, "no field lies outside of an object");
        if (layout) require(layout->size == static_cast<u64>(4 * w), "the layout has the size of the object");
    }
}

// ---- What the callers show ----

void caller(Program& p, const Write& write) {
    auto& all = p.callers[kRoot];
    all.push_back(kCallers + all.size() * kStep);
    p.add(all.back(), 1, write);
}

void callers(const Abi& abi) {
    const int w = abi.width;
    const std::string own = at({{6 * w, w}, {7 * w, w}});
    const u8 half = static_cast<u8>(w / 2);
    const auto site = [](Body& f, Varnode object, i64 field) { f.read(object, 0); f.read(object, field); f.call(kRoot, {object}); };
    const auto held = [&](Body& f) { return f.keep(f.reg(abi.saved[0]), 1); };
    const auto set = [](Body& f, Varnode to, Varnode from) { f.op(MintOp::kCopy, to, from); };
    struct Row { const char* label; std::vector<Write> callers; std::string expected; };
    const Write plain = [&](Body& f) { site(f, f.object(), 2 * w); };
    const std::vector<Row> table{
        {"one caller", {plain}, at({{0, w}, {2 * w, w}, {6 * w, w}, {7 * w, w}})},
        {"two callers have the common fields", {plain, [&](Body& f) { site(f, f.object(), 3 * w); }}, at({{0, w}, {6 * w, w}, {7 * w, w}})},
        {"two sites of one caller", {[&](Body& f) { site(f, f.object(0), 2 * w); site(f, f.object(1), 3 * w); }}, at({{0, w}, {6 * w, w}, {7 * w, w}})},
        {"a site that shows nothing", {plain, [&](Body& f) { f.call(kRoot, {f.object()}); }}, own},
        {"a site without a pointer", {plain, [&](Body& f) { f.call(kRoot, {f.constant(0)}); }}, at({{0, w}, {2 * w, w}, {6 * w, w}, {7 * w, w}})},
        {"no site with a pointer", {[&](Body& f) { f.call(kRoot, {f.constant(0)}); }}, own},
        {"a variable of the caller", {plain, [&](Body& f) { f.write(f.slot(0), 0); f.write(f.slot(0), w); f.call(kRoot, {f.slot(0)}); }}, own},
        {"the address of a global", {plain, [&](Body& f) { f.read(f.constant(kGlobal + 0x400), 0); f.call(kRoot, {f.constant(kGlobal + 0x400)}); }}, own},
        {"a number", {plain, [&](Body& f) { f.call(kRoot, {f.computed(f.width())}); }}, own},
        {"a pointer into the object of the caller", {[&](Body& f) { const Varnode object = f.object(); f.read(object, 0); f.read(object, 2 * w); f.call(kRoot, {f.plus(object, w)}); }}, at({{-w, w}, {w, w}, {6 * w, w}, {7 * w, w}})},
        {"an argument that the caller got itself", {[&](Body& f) { site(f, f.given[0], 2 * w); }}, at({{0, w}, {2 * w, w}, {6 * w, w}, {7 * w, w}})},
        {"a field on the way that does not call", {[&](Body& f) { const Varnode object = f.object(); f.read(object, 0); f.either([&] { f.read(object, 2 * w); }, [&] { f.call(kRoot, {object}); }); }}, at({{0, w}, {6 * w, w}, {7 * w, w}})},
        {"fields after the call", {[&](Body& f) { const Varnode object = f.object(); f.call(kRoot, {object}); f.read(object, 0); f.read(object, 2 * w); }}, at({{0, w}, {2 * w, w}, {6 * w, w}, {7 * w, w}})},
        {"a field after the loop that calls", {[&](Body& f) { const Varnode object = f.object(); f.read(object, 0); f.repeat([&] { f.call(kRoot, {object}); }); f.read(object, 2 * w); }}, at({{0, w}, {2 * w, w}, {6 * w, w}, {7 * w, w}})},
        {"a field that another round sees", {[&](Body& f) { const Varnode object = f.object(); f.read(object, 0); f.repeat([&] { f.either([&] { f.read(object, 2 * w); }, [&] { f.call(kRoot, {object}); }); }); }}, at({{0, w}, {2 * w, w}, {6 * w, w}, {7 * w, w}})},
        {"a field of the pointer that another round loads", {[&](Body& f) { f.repeat([&] { const Varnode object = f.object(); f.read(object, 0); f.either([&] { f.read(object, 2 * w); }, [&] { f.call(kRoot, {object}); }); }); }}, at({{0, w}, {6 * w, w}, {7 * w, w}})},
        {"ways of its own for each caller", {
            [&](Body& f) { const Varnode object = f.object(); f.read(object, 0); f.read(object, 2 * w); f.either([&] { f.read(object, 3 * w); }, [&] { f.call(kRoot, {object}); }); },
            [&](Body& f) { const Varnode object = f.object(); f.read(object, 0); const u32 one = f.reserve(), two = f.reserve(); f.jump(one); f.enter(one); f.read(object, 2 * w); f.jump(two); f.enter(two); f.call(kRoot, {object}); }},
            at({{0, w}, {2 * w, w}, {6 * w, w}, {7 * w, w}})},
        {"another view of the same bytes", {[&](Body& f) { const Varnode object = f.object(); f.read(object, 0); f.read(object, 6 * w + w / 2); f.call(kRoot, {object}); }}, own},
        {"a caller that contradicts itself", {[&](Body& f) { const Varnode object = f.object(); f.read(object, 0); f.read(object, w / 2); f.read(object, 2 * w); f.call(kRoot, {object}); }}, own},
        {"callers that see different objects", {plain, [&](Body& f) { const Varnode object = f.object(); f.read(object, 4 * w); f.read(object, 5 * w); f.call(kRoot, {object}); }}, own},
        {"a caller without the call", {plain, [&](Body& f) { f.read(f.object(), 0); }}, own},
        {"fields that only another callee of the caller shows", {[&](Body& f) { const Varnode object = f.object(); f.call(kOther, {object}); f.call(kRoot, {object}); }}, own},
        {"a caller that sees the bytes differently on two ways", {[&](Body& f) { const Varnode object = f.object(); f.either([&] { f.read(object, 0); }, [&] { f.read(object, 0, half); }); f.read(object, 2 * w); f.call(kRoot, {object}); }}, own},
        {"sixteen bytes that the caller copies", {[&](Body& f) { const Varnode object = f.object(); f.copyField(object, 0, 16); f.call(kRoot, {object}); }}, own},
        {"a field that a handler of the call looks at", {[&](Body& f) { const Varnode object = f.object(); f.read(object, 0); f.guard(kRoot, {object}, [&] { f.read(object, 2 * w); f.leave(f.constant(0)); }); }}, at({{0, w}, {2 * w, w}, {6 * w, w}, {7 * w, w}})},
        // The rounds of a loop matter for what contradicts, not for what an object has.
        {"fields that other rounds see, next to parts of them", {[&](Body& f) { const Varnode object = f.object(); f.repeat([&] {
            f.read(object, 0); f.read(object, 2 * w); f.either([&] { f.read(object, 0, half); f.read(object, 4 * w); }, [&] { f.read(object, 2 * w, half); f.call(kRoot, {object}); }); }); }}, at({{0, w}, {2 * w, w}, {4 * w, w}, {6 * w, w}, {7 * w, w}})},
        {"a field of another element of a list", {[&](Body& f) { const Varnode element = held(f); set(f, element, f.object()); f.repeat([&] {
            f.read(element, 0); f.either([&] { f.read(element, 2 * w); }, [&] { f.call(kRoot, {element}); }); set(f, element, f.load(f.plus(element, 4 * w))); }); }}, at({{0, w}, {4 * w, w}, {6 * w, w}, {7 * w, w}})},
        // A pointer that is null on one way was not looked at there.
        {"a field behind a pointer that came another way", {[&](Body& f) { const Varnode object = f.object(), one = held(f); f.read(object, 0);
            f.either([&] { set(f, one, object); }, [&] { set(f, one, f.constant(0)); f.call(kRoot, {object}); }); f.read(one, 2 * w); }}, at({{0, w}, {6 * w, w}, {7 * w, w}})},
        {"a field on the way that passes null", {[&](Body& f) { const Varnode object = f.object(), one = held(f); f.read(object, 0);
            f.either([&] { set(f, one, object); }, [&] { set(f, one, f.constant(0)); f.read(object, 2 * w); }); f.call(kRoot, {one}); }}, at({{0, w}, {6 * w, w}, {7 * w, w}})},
    };
    const Write root = [&](Body& f) { f.read(f.given[0], 6 * w); f.read(f.given[0], 7 * w); };
    const auto run = [&](const std::string& label, const std::function<void(Program&)>& write) {
        context = std::string(abi.name) + ", callers: " + label;
        Program p(abi);
        p.add(kRoot, 2, root); p.add(kOther, 1, [&](Body& f) { f.read(f.given[0], 0); f.read(f.given[0], 2 * w); });
        write(p);
        const Answer answer = recover(p);
        require(!answer.conflict(answer.parameter(0)) && !answer.types.interproceduralLimited, "a caller never takes away what the function shows itself");
        return answer;
    };
    for (const Row& row : table) {
        const Answer answer = run(row.label, [&](Program& p) { for (const Write& write : row.callers) caller(p, write); });
        expect(answer.fields(answer.parameter(0)), row.expected, "the layout behind the argument");
        require((answer.evidence(TypeCallEvidence::Kind::kCaller) != 0) == (row.expected != own), "the evidence names the sites that count");
    }
    for (const unsigned count : {8u, 9u}) {
        const Answer answer = run(std::to_string(count) + " callers", [&](Program& p) { for (unsigned n = 0; n < count; ++n) caller(p, plain); });
        expect(answer.fields(answer.parameter(0)), count == 8 ? at({{0, w}, {2 * w, w}, {6 * w, w}, {7 * w, w}}) : own, "more callers than the bound say nothing");
        require(answer.evidence(TypeCallEvidence::Kind::kCaller) == (count == 8 ? 8 : 0), "every site is named");
    }
    {
        const Answer answer = run("a caller that contradicts itself, next to a function that could explain it", [&](Program& p) {
            caller(p, [&](Body& f) { const Varnode object = f.object(); f.read(object, 0); f.write(object, 0, half); f.read(object, 2 * w); f.call(kRoot, {object}); });
            p.add(kRoot, 1, [&](Body& f) { root(f); f.read(f.given[0], half, half); }); });
        expect(answer.fields(answer.parameter(0)), at({{half, half}, {6 * w, w}, {7 * w, w}}), "that caller says nothing");
        require(answer.evidence(TypeCallEvidence::Kind::kCaller) == 0, "and the evidence does not name it");
    }
    if (abi.arch == Arch::kAArch64) {
        const Answer answer = run("more calls than the model lists", [&](Program& p) {
            caller(p, [&](Body& f) { site(f, f.object(), 2 * w); for (int n = 0; n < 4096; ++n) f.invoke(kKeep, {}); f.call(kRoot, {f.object(1)}); }); });
        expect(answer.fields(answer.parameter(0)), own, "a site behind them could pass anything");
    }
    {
        const Answer answer = run("a caller without a body", [&](Program& p) { caller(p, plain); p.callers[kRoot].push_back(0x700000); });
        expect(answer.fields(answer.parameter(0)), own, "a caller nobody can read could pass anything");
    }
    // The types a declaration gives to the parameters of a caller: they win over what its code does.
    struct Declared { const char* label; const char* text; bool counts; };
    for (const Declared& row : {Declared{"a declared pointer", "void(void* object)", true}, {"a declared number", w == 8 ? "void(uint64_t object)" : "void(uint32_t object)", false}, {"a declared number at another position", "void(void* object, uint32_t other)", true}}) {
        const Answer answer = run(row.label, [&](Program& p) { caller(p, [&](Body& f) { site(f, f.given[0], 2 * w); }); p.declare(p.callers[kRoot].back(), row.text); });
        expect(answer.fields(answer.parameter(0)), row.counts ? at({{0, w}, {2 * w, w}, {6 * w, w}, {7 * w, w}}) : own, "the layout behind the argument");
    }
    for (const bool same : {true, false}) {
        const Answer answer = run(same ? "itself with the same object" : "itself with another object", [&](Program& p) {
            caller(p, plain); p.callers[kRoot].push_back(kRoot);
            p.add(kRoot, 2, [&](Body& f) { root(f); f.either([&] { f.call(kRoot, {same ? f.given[0] : f.object(4)}); }, [] {}); }); });
        expect(answer.fields(answer.parameter(0)), same ? at({{0, w}, {2 * w, w}, {6 * w, w}, {7 * w, w}}) : own, "the layout behind the argument");
    }
    {
        const Answer answer = run("only itself", [&](Program& p) {
            p.callers[kRoot].push_back(kRoot);
            p.add(kRoot, 2, [&](Body& f) { root(f); f.either([&] { site(f, f.object(4), 2 * w); }, [] {}); }); });
        expect(answer.fields(answer.parameter(0)), own, "somebody else has to call it first");
    }
    {
        const Answer answer = run("a function that only hands its argument on", [&](Program& p) {
            caller(p, [&](Body& f) { site(f, f.object(), 2 * w); }); p.add(kRoot, 2, [&](Body& f) { f.invoke(kLibrary, {f.given[0], f.constant(1)}); }); });
        expect(answer.fields(answer.parameter(0)), at({{0, w}, {2 * w, w}}), "the layout behind the argument");
    }
    {
        const Answer answer = run("a function that hands another part of its argument to itself", [&](Program& p) {
            caller(p, plain); p.callers[kRoot].push_back(kRoot);
            p.add(kRoot, 1, [&](Body& f) { f.invoke(kLibrary, {f.given[0], f.constant(1)}); f.either([&] { f.call(kRoot, {f.plus(f.given[0], 2 * w)}); }, [] {}); }); });
        require(answer.types.structs.empty(), "nothing is known about the object behind that part");
    }
    {
        const Answer answer = run("an argument that the function takes for nothing", [&](Program& p) {
            caller(p, [&](Body& f) { const Varnode one = f.object(0), other = f.object(1); f.read(other, 0); f.read(other, 2 * w); f.read(one, 0); f.read(one, 2 * w); f.call(kRoot, {one, other}); }); });
        require(answer.types.structs.size() == 1 && answer.evidence(TypeCallEvidence::Kind::kCaller) == 1, "has no layout");
    }
    if (abi.arguments.empty()) {
        // When nothing shows what an unknown function takes off the stack, all that follows is unknown as well.
        const Answer answer = run("a caller that the model does not cover", [&](Program& p) { caller(p, [&](Body& f) { f.behindUnknown = StackBehindCall::kOpen; f.call(kOpaque, {f.constant(1)}); site(f, f.object(), 2 * w); }); });
        expect(answer.fields(answer.parameter(0)), own, "says nothing, and is no limit");
    }
    {
        // Code without optimization loads an argument from the stack each time, some of them for nothing.
        const Answer answer = run("an argument that is loaded twice", [&](Program& p) {
            caller(p, plain); p.add(kRoot, 1, [&](Body& f) { const Varnode again = f.parameter(0); f.read(again, 6 * w); f.read(again, 7 * w); }); });
        expect(answer.fields(answer.parameter(0)), at({{0, w}, {2 * w, w}, {6 * w, w}, {7 * w, w}}), "the layout behind the argument");
    }
    if (!abi.arguments.empty()) {
        const Answer answer = run("something that was left in a register", [&](Program& p) {
            p.add(kOther, 2, [&](Body& f) { f.read(f.given[1], 0); });
            p.add(kRoot, 1, [&](Body& f) { root(f); f.repeat([&] { f.invoke(kLibrary, {f.given[0], f.constant(1)}); }); f.invoke(kFill, {f.given[0]}); });
            caller(p, [&](Body& f) { const Varnode object = f.object(); f.read(object, 0); f.read(object, 2 * w); f.op(MintOp::kCopy, f.reg(f.abi().arguments[1]), object); f.call(kRoot, {f.object(1)}); }); });
        require(answer.types.structs.size() == 1 && answer.types.callEvidence.empty(), "is no argument of a function that never looks at it");
    }
    {
        const Answer answer = run("a declared function", [&](Program& p) { caller(p, plain); p.declare(kRoot, "void(void* object, void* other)"); });
        expect(answer.fields(answer.parameter(0)), own, "a declaration takes no hints from the callers");
    }
    for (const bool both : {false, true}) {
        const Answer answer = run(both ? "a pointer in the objects of both callers" : "a pointer in the object of one caller", [&](Program& p) {
            caller(p, [&](Body& f) { const Varnode object = f.object(); f.follow(object, 0); f.call(kRoot, {object}); });
            caller(p, [&](Body& f) { const Varnode object = f.object(1); if (both) f.follow(object, 0); else f.read(object, 0); f.call(kRoot, {object}); }); });
        expect(answer.fields(answer.parameter(0)), at({{0, w}, {6 * w, w}, {7 * w, w}}), "the layout behind the argument");
        require(answer.layout(answer.parameter(0))->fields[0].type.kind == (both ? RecoveredTypeKind::kPointer : RecoveredTypeKind::kUnknown), "a kind has to be shown for every object");
    }
    {
        const Answer answer = run("arguments one by one", [&](Program& p) {
            p.add(kRoot, 2, [&](Body& f) { root(f); f.read(f.given[1], 4 * w); f.read(f.given[1], 5 * w); });
            caller(p, [&](Body& f) { const Varnode one = f.object(0), two = f.object(1); f.read(one, 0); f.read(two, w); f.call(kRoot, {one, two}); }); });
        expect(answer.fields(answer.parameter(0)), at({{0, w}, {6 * w, w}, {7 * w, w}}), "the first argument");
        expect(answer.fields(answer.parameter(1)), at({{w, w}, {4 * w, w}, {5 * w, w}}), "the second argument");
    }
}

// ---- Arguments that a function only hands on ----

void handedOn(const Abi& abi) {
    const int w = abi.width;
    const auto run = [&](const char* label, const std::function<void(Program&)>& write) { context = std::string(abi.name) + ", handed on: " + label; Program p(abi); write(p); return recover(p); };
    const auto pair = [&](Body& f, Varnode object) { f.read(object, 0); f.read(object, 2 * w); };
    // None of these bodies names the argument: it stays in its register, or in its slot below a jump.
    for (const size_t position : {0u, 1u}) {
        const Answer answer = run("by a jump", [&](Program& p) {
            p.add(kOther, position + 1, [&](Body& f) { pair(f, f.given[position]); });
            p.add(kCallee, 0, [&](Body& f) { f.tail(kOther); }, false);
            p.add(kRoot, 1, [&](Body& f) { std::vector<Varnode> values(position, f.constant(5)); values.push_back(f.plus(f.given[0], w)); f.call(kCallee, values); }); });
        expect(answer.fields(answer.parameter(0)), at({{w, w}, {3 * w, w}}), "the layout behind the argument");
        require(answer.types.structs.size() == 1 && answer.types.callEvidence.size() == 1 && answer.types.callEvidence[0].target == kCallee, "the call of the function in between shows it");
    }
    {
        const Answer answer = run("by the function itself", [&](Program& p) {
            // What comes back is not the argument, but a place behind it.
            p.add(kCallee, 1, [&](Body& f) { pair(f, f.given[0]); f.give(f.plus(f.given[0], w)); });
            p.add(kRoot, 0, [&](Body& f) { f.tail(kCallee); }, false); });
        require(answer.types.structs.empty() && answer.parameter(0) == kNoValue, "there is no value to show a layout for");
        for (const auto& item : answer.types.callEvidence) require(item.base < answer.function->values.size(), "nothing names a value that does not exist");
    }
    if (abi.arguments.empty()) return;  // A call on 32-bit x86 writes its arguments again.
    {
        const Answer answer = run("to a call", [&](Program& p) {
            p.add(kOther, 2, [&](Body& f) { pair(f, f.given[1]); });
            p.add(kCallee, 0, [&](Body& f) { f.invoke(kOther, {}); });
            p.add(kRoot, 1, [&](Body& f) { f.call(kCallee, {f.constant(5), f.given[0]}); }); });
        expect(answer.fields(answer.parameter(0)), at({{0, w}, {2 * w, w}}), "the layout behind the argument");
    }
    {
        const Answer answer = run("to a call that gives it back", [&](Program& p) {
            p.add(kOther, 1, [&](Body& f) { f.read(f.given[0], 0); f.give(f.plus(f.given[0], w)); });
            p.add(kCallee, 0, [&](Body& f) { f.read(f.call(kOther, {}), 3 * w); });
            p.add(kRoot, 1, [&](Body& f) { f.call(kCallee, {f.given[0]}); }); });
        expect(answer.fields(answer.parameter(0)), at({{0, w}, {4 * w, w}}), "the layout behind the argument");
    }
    {
        const Answer answer = run("to a call that gives it back, and on to the caller", [&](Program& p) {
            p.add(kOther, 1, [&](Body& f) { f.read(f.given[0], 0); f.give(f.plus(f.given[0], w)); });
            p.add(kCallee, 0, [&](Body& f) { f.give(f.call(kOther, {})); });
            p.add(kRoot, 1, [&](Body& f) { f.read(f.call(kCallee, {f.given[0]}), 2 * w); }); });
        expect(answer.fields(answer.parameter(0)), at({{0, w}, {3 * w, w}}), "the layout behind the argument");
    }
    {
        const Answer answer = run("to a call that gives it back, by the function itself", [&](Program& p) {
            p.add(kOther, 1, [&](Body& f) { f.read(f.given[0], 0); f.give(f.plus(f.given[0], w)); });
            p.add(kRoot, 0, [&](Body& f) { const Varnode found = f.call(kOther, {}); f.read(found, 0); f.read(found, 3 * w); }); });
        expect(answer.fields(answer.memory.inputs.at(0).result), at({{-w, w}, {0, w}, {3 * w, w}}), "the layout of what comes back");
    }
    {
        const Answer answer = run("to a call behind another one", [&](Program& p) {
            p.add(kOther, 1, [&](Body& f) { pair(f, f.given[0]); });
            p.add(kCallee, 0, [&](Body& f) { f.invoke(kLibrary, {f.unknown(), f.constant(1)}); f.invoke(kOther, {}); });
            p.add(kRoot, 1, [&](Body& f) { f.call(kCallee, {f.given[0]}); }); });
        require(answer.types.structs.empty(), "a call leaves nothing in the registers of arguments");
    }
    {
        const Answer answer = run("to itself", [&](Program& p) {
            p.add(kOther, 1, [&](Body& f) { pair(f, f.given[0]); });
            p.add(kCallee, 0, [&](Body& f) { f.either([&] { f.invoke(kCallee, {}); }, [&] { f.invoke(kOther, {}); }); });
            p.add(kRoot, 1, [&](Body& f) { f.call(kCallee, {f.given[0]}); }); });
        expect(answer.fields(answer.parameter(0)), at({{0, w}, {2 * w, w}}), "the layout behind the argument");
    }
}

// ---- A pointer or nothing ----

void nulls(const Abi& abi) {
    const int w = abi.width;
    const u8 half = static_cast<u8>(w / 2);
    const std::string own = at({{6 * w, w}, {7 * w, w}});
    const auto run = [&](const std::string& label, const Write& write) {
        context = std::string(abi.name) + ", null: " + label;
        Program p(abi);
        p.add(kCallee, 1, [&](Body& f) { f.read(f.given[0], 0); f.read(f.given[0], 2 * w); });
        p.add(kRoot, 2, [&](Body& f) { f.read(f.given[0], 6 * w); f.read(f.given[0], 7 * w); write(f); });
        return recover(p);
    };
    const auto both = at({{0, w}, {2 * w, w}, {6 * w, w}, {7 * w, w}});
    const auto held = [&](Body& f) { return f.keep(f.reg(abi.saved[0]), 1); };
    const auto set = [](Body& f, Varnode to, Varnode from) { f.op(MintOp::kCopy, to, from); };
    for (const bool first : {false, true}) {
        const Answer chosen = run(first ? "chosen first" : "chosen last", [&](Body& f) { const Varnode one = f.temp(), null = f.constant(0); f.choose(one, first ? null : f.given[0], first ? f.given[0] : null); f.call(kCallee, {one}); });
        expect(chosen.fields(chosen.parameter(0)), both, "a pointer or nothing is the pointer");
        const Answer joined = run(first ? "on the way that jumps" : "on the way that goes on", [&](Body& f) {
            const Varnode one = held(f);
            const std::function<void()> null = [&] { set(f, one, f.constant(0)); }, given = [&] { set(f, one, f.given[0]); };
            f.either(first ? null : given, first ? given : null); f.call(kCallee, {one}); });
        expect(joined.fields(joined.parameter(0)), both, "a pointer or nothing is the pointer");
        require(joined.types.structs.size() == 1, "and no object of its own");
    }
    {
        const Answer answer = run("a field of what was chosen", [&](Body& f) { const Varnode one = f.temp(); f.choose(one, f.plus(f.given[0], w), f.constant(0)); f.read(one, 2 * w); });
        expect(answer.fields(answer.parameter(0)), at({{3 * w, w}, {6 * w, w}, {7 * w, w}}), "the offset of the pointer counts");
    }
    {
        const Answer answer = run("or one of two objects", [&](Body& f) { const Varnode one = f.temp(), two = f.temp(); f.choose(one, f.given[0], f.given[1]); f.choose(two, one, f.constant(0)); f.call(kCallee, {two}); });
        expect(answer.fields(answer.parameter(0)), own, "neither of two objects gets fields");
        require(answer.types.structs.size() == 2, "what was chosen is an object of its own");
    }
    {
        const Answer answer = run("another number than zero", [&](Body& f) { const Varnode one = f.temp(); f.choose(one, f.given[0], f.constant(16)); f.call(kCallee, {one}); });
        expect(answer.fields(answer.parameter(0)), own, "only zero says that there is no object");
    }
    // The way that the pointer came decides what was seen together with it.
    for (const bool same : {true, false}) {
        const Answer answer = run(same ? "a part is read where the pointer comes from" : "a part is read where null comes from", [&](Body& f) {
            const Varnode one = held(f);
            f.either([&] { set(f, one, f.given[0]); if (same) f.read(f.given[0], 0, half); }, [&] { set(f, one, f.constant(0)); if (!same) f.read(f.given[0], 0, half); });
            f.call(kCallee, {one}); });
        require(answer.conflict(answer.parameter(0)) == !same, same ? "one way sees the field and a part of it" : "no way sees both");
    }
    for (const bool same : {true, false}) {
        const Answer answer = run(same ? "the whole is seen where the pointer comes from" : "the whole is seen where null comes from", [&](Body& f) {
            const Varnode one = held(f);
            f.either([&] { set(f, one, f.given[0]); if (same) f.call(kCallee, {f.given[0]}); }, [&] { set(f, one, f.constant(0)); if (!same) f.call(kCallee, {f.given[0]}); });
            f.read(one, 0, half); });
        require(answer.conflict(answer.parameter(0)) == !same, same ? "one way sees the field and a part of it" : "no way sees both");
    }
    {
        const Answer answer = run("two names, null on different ways", [&](Body& f) {
            const Varnode one = held(f), two = f.keep(f.reg(abi.saved[1]), 2);
            f.either([&] { set(f, one, f.given[0]); set(f, two, f.constant(0)); }, [&] { set(f, one, f.constant(0)); set(f, two, f.given[0]); });
            f.call(kCallee, {one}); f.read(two, 0, half); });
        require(answer.conflict(answer.parameter(0)), "no way sees both");
    }
    const auto three = [&](Body& f, const std::function<void()>& a, const std::function<void()>& b, const std::function<void()>& c) {
        const u32 one = f.reserve(), rest = f.reserve(), two = f.reserve(), last = f.reserve(), after = f.reserve();
        f.branch(f.condition(), one, rest);
        f.enter(one); a(); f.jump(after);
        f.enter(rest); f.branch(f.condition(), two, last);
        f.enter(two); b(); f.jump(after);
        f.enter(last); c(); f.jump(after);
        f.enter(after);
    };
    {
        const Answer answer = run("or one of two objects, on three ways", [&](Body& f) {
            const Varnode one = held(f);
            three(f, [&] { set(f, one, f.given[0]); }, [&] { set(f, one, f.given[1]); }, [&] { set(f, one, f.constant(0)); }); f.call(kCallee, {one}); });
        expect(answer.fields(answer.parameter(0)) + answer.fields(answer.parameter(1)), own, "neither of two objects gets fields");
        require(answer.types.structs.size() == 2, "what was chosen is an object of its own");
    }
    {
        const Answer answer = run("the pointer on two of three ways", [&](Body& f) {
            const Varnode one = held(f);
            three(f, [&] { set(f, one, f.given[0]); }, [&] { set(f, one, f.given[0]); f.read(f.given[0], 0, half); }, [&] { set(f, one, f.constant(0)); }); f.call(kCallee, {one}); });
        expect(answer.fields(answer.parameter(0)), both, "a part that one of them sees contradicts nothing");
    }
    {
        const Answer answer = run("in a loop", [&](Body& f) {
            const Varnode one = held(f);
            set(f, one, f.constant(0));
            f.repeat([&] { f.call(kCallee, {one}); set(f, one, f.given[1]); }); });
        expect(answer.fields(answer.parameter(0)), own, "the pointer of another object keeps out");
        expect(answer.fields(answer.parameter(1)), "", "the value of the round before is no other name of this one");
        require(answer.types.structs.size() == 2, "it is an object of its own");
    }
    // Callers get nothing from a way that returns null.
    struct Row { const char* label; Write callee; std::string expected; };
    const auto found = [&](Body& f) { const Varnode object = f.object(); f.read(object, 0); return object; };
    const std::vector<Row> table{
        {"returned, with a field on that way", [&](Body& f) { const Varnode object = found(f); f.leaveWith([&] { f.read(object, 3 * w); return f.constant(0); }); f.read(object, 2 * w); f.give(object); }, both},
        {"returned through one register, with a field on that way", [&](Body& f) { const Varnode object = found(f), one = held(f); f.either([&] { f.read(object, 3 * w); set(f, one, f.constant(0)); }, [&] { f.read(object, 2 * w); set(f, one, object); }); f.give(one); }, both},
        {"returned by a choice", [&](Body& f) { const Varnode object = found(f), one = f.temp(); f.read(object, 2 * w); f.choose(one, f.constant(0), object); f.give(one); }, both},
        {"returned always", [&](Body& f) { found(f); f.give(f.constant(0)); }, own},
    };
    for (const Row& row : table) {
        context = std::string(abi.name) + ", null: " + row.label;
        Program p(abi);
        p.add(kCallee, 1, row.callee);
        p.add(kRoot, 1, [&](Body& f) { const Varnode object = f.call(kCallee, {f.given[0]}); f.read(object, 6 * w); f.read(object, 7 * w); });
        const Answer answer = recover(p);
        expect(answer.fields(answer.result()), row.expected, "the layout of the returned object");
    }
}

// ---- Accesses that meet at the same bytes ----

void contradictions(const Abi& abi) {
    const int w = abi.width;
    const u8 whole = abi.width, half = static_cast<u8>(w / 2);
    const std::string conflict = "conflict", own = at({{6 * w, w}, {7 * w, w}});
    const auto with = [&](std::initializer_list<std::pair<i64, unsigned>> fields) { return at(fields) + " " + own; };
    struct Row { const char* label; Write callee; std::string expected; RecoveredTypeKind kind; };
    using K = RecoveredTypeKind;
    const auto object = [](Body& f) { return f.given[0]; };
    // A value that lies across the end of the first field, and a place to copy it to.
    const auto across = [&](Body& f) { f.read(f.given[0], 0); return f.load(f.plus(f.given[0], half)); };
    const auto keep = [](Body& f, Varnode value) { f.store(f.constant(kGlobal + 0x200), value); };
    const std::vector<Row> table{
        {"a part of a field is read", [&](Body& f) { f.read(object(f), 0); f.read(object(f), half, half); }, with({{0, w}}), K::kUnknown},
        {"a part of a part", [&](Body& f) { f.read(object(f), 0); f.read(object(f), 0, half); f.read(object(f), 1, 1); }, with({{0, w}}), K::kUnknown},
        {"all parts are read, and all of them at once", [&](Body& f) { f.read(object(f), 0); f.read(object(f), 0, half); f.read(object(f), half, half); }, with({{0, half}, {half, half}}), K::kUnknown},
        {"what is written as a whole is read in parts", [&](Body& f) { f.write(object(f), 0); f.read(object(f), 0, half); f.read(object(f), half, half); }, with({{0, w}}), K::kUnknown},
        {"both parts and the whole are written", [&](Body& f) { f.write(object(f), 0); f.write(object(f), 0, half); f.write(object(f), half, half); }, with({{0, half}, {half, half}}), K::kUnknown},
        {"a pointer is one field", [&](Body& f) { f.follow(object(f), 0); f.read(object(f), 0, half); f.read(object(f), half, half); }, with({{0, w}}), K::kPointer},
        {"a fraction is one field", [&](Body& f) { f.real(object(f), 0, whole); f.write(object(f), 0, half); f.write(object(f), half, half); }, conflict, K::kUnknown},
        {"a part of a field is written", [&](Body& f) { f.read(object(f), 0); f.write(object(f), 0, half); }, conflict, K::kUnknown},
        {"a part of a field is read and written", [&](Body& f) { f.read(object(f), 0); f.read(object(f), 0, half); f.write(object(f), 0, half); }, conflict, K::kUnknown},
        {"fields that overlap", [&](Body& f) { f.read(object(f), 0); f.read(object(f), half); }, conflict, K::kUnknown},
        {"fields that touch", [&](Body& f) { f.read(object(f), 0); f.read(object(f), w); }, with({{0, w}, {w, w}}), K::kUnknown},
        {"two ways see the bytes differently", [&](Body& f) { f.either([&] { f.read(object(f), 0); }, [&] { f.read(object(f), 0, half); }); }, conflict, K::kUnknown},
        {"in a loop as well", [&](Body& f) { f.repeat([&] { f.either([&] { f.read(object(f), 0); }, [&] { f.read(object(f), 0, half); }); }); }, conflict, K::kUnknown},
        {"in a loop and after it", [&](Body& f) { f.repeat([&] { f.read(object(f), 0); }); f.read(object(f), 0, half); }, with({{0, w}}), K::kUnknown},
        {"in a loop and in the loop around it", [&](Body& f) { f.repeat([&] { f.repeat([&] { f.read(object(f), 0); }); f.read(object(f), 0, half); }); }, with({{0, w}}), K::kUnknown},
        {"in rounds of the loop around", [&](Body& f) { f.repeat([&] { f.either([&] { f.repeat([&] { f.read(object(f), 0); }); }, [&] { f.read(object(f), 0, half); }); }); }, conflict, K::kUnknown},
        {"in a loop that two ways enter", [&](Body& f) {
            const u32 one = f.reserve(), two = f.reserve(), left = f.reserve(), right = f.reserve(), after = f.reserve();
            f.branch(f.condition(), one, two);
            f.enter(one); f.jump(two);
            f.enter(two); f.branch(f.condition(), left, right);
            f.enter(left); f.read(object(f), 0); f.branch(f.condition(), one, after);
            f.enter(right); f.read(object(f), 0, half); f.branch(f.condition(), one, after);
            f.enter(after); }, conflict, K::kUnknown},
        {"two ways see the same field", [&](Body& f) { f.either([&] { f.read(object(f), 0); }, [&] { f.write(object(f), 0); }); }, with({{0, w}}), K::kUnknown},
        {"a way that sees both explains the other", [&](Body& f) { f.read(object(f), 0); f.either([&] { f.read(object(f), 0, half); }, [&] { f.read(object(f), 0); }); }, with({{0, w}}), K::kUnknown},
        {"a number with and without a sign", [&](Body& f) { f.either([&] { f.ratio(object(f), 0, whole); }, [&] { f.share(object(f), 0, whole); }); }, with({{0, w}}), K::kUnsignedInteger},
        {"a number without and with a sign", [&](Body& f) { f.either([&] { f.share(object(f), 0, whole); }, [&] { f.ratio(object(f), 0, whole); }); }, with({{0, w}}), K::kUnsignedInteger},
        {"a pointer or a fraction", [&](Body& f) { f.either([&] { f.follow(object(f), 0); }, [&] { f.real(object(f), 0, whole); }); }, conflict, K::kUnknown},
        {"a pointer and a fraction on one way", [&](Body& f) { f.follow(object(f), 0); f.real(object(f), 0, whole); }, with({{0, w}}), K::kUnknown},
        {"a pointer or a value nobody uses", [&](Body& f) { f.either([&] { f.follow(object(f), 0); }, [&] { f.read(object(f), 0); }); }, with({{0, w}}), K::kPointer},
        // Fields that are only copied or cleared.
        {"both parts are cleared at once", [&](Body& f) { f.zero(object(f), 0); f.read(object(f), 0, half); f.read(object(f), half, half); }, with({{0, half}, {half, half}}), K::kUnknown},
        {"one part is cleared with its neighbour", [&](Body& f) { f.zero(object(f), 0); f.write(object(f), 0, half); }, with({{0, half}}), K::kUnknown},
        {"a field is cleared in parts", [&](Body& f) { f.zero(object(f), 0, half); f.zero(object(f), half, half); f.read(object(f), 0); }, with({{0, w}}), K::kUnknown},
        {"one part is cleared alone, the other is written", [&](Body& f) { f.zero(object(f), 0, half); f.write(object(f), half, half); f.read(object(f), 0); }, with({{0, half}, {half, half}}), K::kUnknown},
        {"parts are set to numbers at once", [&](Body& f) { f.preset(object(f), 0, whole); f.write(object(f), 0, half); }, with({{0, half}}), K::kUnknown},
        {"a bit of a field is set in one of its parts", [&](Body& f) { f.read(object(f), 0); f.mark(object(f), half, half, half); }, with({{0, w}}), K::kUnknown},
        {"a bit of one part goes into another", [&](Body& f) { f.read(object(f), 0); f.mark(object(f), half, half, 0); }, with({{0, half}, {half, half}}), K::kUnknown},
        {"an unknown bit is set in one part", [&](Body& f) { f.read(object(f), 0); f.change(object(f), half, half); }, conflict, K::kUnknown},
        {"a bit of another field goes into a part", [&](Body& f) { f.read(object(f), 0); f.mark(object(f), half, half, 2 * w); }, conflict, K::kUnknown},
        {"a bit is set in a field of its own", [&](Body& f) { f.mark(object(f), 0, half, 0); }, with({{0, half}}), K::kUnknown},
        {"a cleared field", [&](Body& f) { f.zero(object(f), 0); }, with({{0, w}}), K::kUnknown},
        {"the address of a global", [&](Body& f) { f.load(f.constant(kGlobal + 0x300)); f.store(object(f), f.constant(kGlobal + 0x300)); }, with({{0, w}}), K::kUnknown},
        {"a copied field", [&](Body& f) { f.copyField(object(f), 0, whole); }, with({{0, w}}), K::kUnknown},
        {"two copied fields", [&](Body& f) { f.copyField(object(f), 0, whole); f.read(object(f), 0, half); }, with({{0, half}}), K::kUnknown},
        {"the smaller of two copies", [&](Body& f) { f.copyField(object(f), 0, whole); f.copyField(object(f), half, half); }, with({{half, half}}), K::kUnknown},
        {"a block of sixteen bytes", [&](Body& f) { f.copyField(object(f), 0, 16); }, own, K::kUnknown},
        {"a block over a field", [&](Body& f) { f.copyField(object(f), 0, 16); f.read(object(f), half, half); }, with({{half, half}}), K::kUnknown},
        {"sixteen bytes that are more than a copy", [&](Body& f) { f.read(object(f), 0, 16); }, own, K::kUnknown},
        // Only a copy can lie across the end of a field. A value that anybody looks at is none.
        {"a copy across the end of a field", [&](Body& f) { keep(f, across(f)); }, with({{0, w}}), K::kUnknown},
        {"a value that is cut on the way", [&](Body& f) { const Varnode low = f.temp(half); f.op(MintOp::kTrunc, low, across(f)); keep(f, low); }, conflict, K::kUnknown},
        {"a value that is used after it was cut", [&](Body& f) { const Varnode value = across(f), low = f.temp(half); f.op(MintOp::kTrunc, low, value); f.op(MintOp::kMul, f.temp(half), low, f.constant(3, half)); keep(f, value); }, conflict, K::kUnknown},
        {"a value that meets another one", [&](Body& f) { const Varnode one = f.keep(f.reg(abi.saved[0]), 1); f.either([&] { f.op(MintOp::kCopy, one, across(f)); }, [&] { f.op(MintOp::kCopy, one, f.constant(0)); }); keep(f, one); }, conflict, K::kUnknown},
        {"a value that is returned", [&](Body& f) { const Varnode value = across(f); keep(f, value); f.give(value); }, conflict, K::kUnknown},
        {"a value for a function that looks at it", [&](Body& f) { const Varnode value = across(f); keep(f, value); f.call(kOther, {value}); }, conflict, K::kUnknown},
        {"a value for a function that looks at it, through the stack", [&](Body& f) { f.store(f.slot(0), across(f)); f.call(kOther, {f.load(f.slot(0))}); }, conflict, K::kUnknown},
        {"a value for a function that does not look at it", [&](Body& f) { const Varnode value = across(f); keep(f, value); f.call(kOther, {f.constant(1), value}); }, with({{0, w}}), K::kUnknown},
    };
    for (const Row& row : table) {
        context = std::string(abi.name) + ", " + row.label;
        Program p(abi);
        p.add(kCallee, 1, row.callee);
        p.add(kOther, 1, [&](Body& f) { f.store(f.constant(kGlobal + 0x300), f.given[0]); });
        p.add(kRoot, 1, [&](Body& f) { f.read(f.given[0], 6 * w); f.read(f.given[0], 7 * w); f.call(kCallee, {f.given[0]}); });
        const Answer answer = recover(p);
        const SsaId base = answer.parameter(0);
        require(answer.conflict(base) == (row.expected == conflict), row.expected == conflict ? "the layout is contradicted" : "nothing contradicts the layout");
        expect(answer.fields(base), row.expected == conflict ? own : row.expected, "the layout behind the argument");
        if (row.expected != conflict && row.expected != own) require(answer.layout(base)->fields[0].type.kind == row.kind, "the kind of the first field");
    }
    const auto both = [&](const char* label, const Write& callee, const Write& root) { context = std::string(abi.name) + ", " + label; Program p(abi); p.add(kCallee, 1, callee); p.add(kRoot, 1, root); return recover(p); };
    {
        const Answer answer = both("two calls contradict each other", [&](Body& f) { f.read(f.given[0], 0); f.read(f.given[0], w); }, [&](Body& f) { f.call(kCallee, {f.given[0]}); f.call(kCallee, {f.plus(f.given[0], half)}); });
        require(answer.conflict(answer.parameter(0)) && answer.fields(answer.parameter(0)).empty(), "no layout is made up from both");
        require(answer.evidence(TypeCallEvidence::Kind::kArgument) == 2, "both calls are named");
    }
    {
        const Answer answer = both("two calls on two ways see the bytes differently", [&](Body& f) { f.read(f.given[0], 0); f.read(f.given[0], half + w, half); },
            [&](Body& f) { f.either([&] { f.call(kCallee, {f.given[0]}); }, [&] { f.call(kCallee, {f.plus(f.given[0], w)}); }); });
        require(answer.conflict(answer.parameter(0)), "one of them takes the object for another one");
    }
    {
        const Answer answer = both("a pointer and a fraction in the callee, a pointer here", [&](Body& f) { f.follow(f.given[0], 0); f.real(f.given[0], 0, whole); }, [&](Body& f) { f.follow(f.given[0], 0); f.read(f.given[0], w); f.call(kCallee, {f.given[0]}); });
        expect(answer.fields(answer.parameter(0)), at({{0, w}, {w, w}}), "the layout behind the argument");
        require(answer.layout(answer.parameter(0))->fields[0].type.kind == K::kUnknown, "a field of several kinds has none, wherever they were seen");
    }
    if (abi.arch == Arch::kAArch64 || abi.arch == Arch::kX86_64) {
        // Two neighbours can move through one half of a vector register.
        const auto move = [&](Body& f) { keep(f, f.vector(f.load(f.given[0], 8))); };
        const auto copy = [&](Body& f) { f.copyField(f.given[0], 0, 8); };
        struct Moved { const char* label; Write callee; std::string expected; };
        for (const Moved& row : {Moved{"a copy in a vector register", move, own}, {"a copy into the object in a vector register", [&](Body& f) { f.store(f.given[0], f.vector(f.unknown())); }, own},
                {"a copy in a vector register and one in a normal one", [&](Body& f) { move(f); copy(f); }, with({{0, 8}})}, {"a copy in a normal register and one in a vector one", [&](Body& f) { copy(f); move(f); }, with({{0, 8}})}}) {
            const Answer moved = both(row.label, row.callee, [&](Body& f) { f.read(f.given[0], 6 * w); f.read(f.given[0], 7 * w); f.call(kCallee, {f.given[0]}); });
            expect(moved.fields(moved.parameter(0)), row.expected, "only a copy in a normal register says where a field begins");
        }
        const Answer widened = both("a number that is widened before it is stored", [&](Body& f) { const Varnode wide = f.temp(8); f.op(MintOp::kZeroExt, wide, f.load(f.given[0], 1)); f.store(f.constant(kGlobal + 0x200), wide); f.copyField(f.given[0], 0, 2); },
            [&](Body& f) { f.read(f.given[0], 6 * w); f.read(f.given[0], 7 * w); f.call(kCallee, {f.given[0]}); });
        expect(widened.fields(widened.parameter(0)), with({{0, 1}}), "is a field, unlike a copy over it");
    }
}

// ---- Recursion and bounds ----

void bounds(const Abi& abi) {
    const int w = abi.width;
    const std::string own = at({{6 * w, w}, {7 * w, w}});
    const Write root = [&](Body& f) { f.read(f.given[0], 6 * w); f.read(f.given[0], 7 * w); f.call(kCallee, {f.given[0]}); };
    const auto run = [&](const char* label, const std::function<void(Program&)>& write) { context = std::string(abi.name) + ", " + label; Program p(abi); p.add(kRoot, 1, root); write(p); return recover(p); };
    const auto again = [&](Body& f, i64 offset, Address target = kCallee) { f.either([&] { f.call(target, {f.plus(f.given[0], offset)}); }, [] {}); };
    {
        const Answer answer = run("a function that calls itself with the same object", [&](Program& p) { p.add(kCallee, 1, [&](Body& f) { f.read(f.given[0], 0); again(f, 0); }); });
        expect(answer.fields(answer.parameter(0)), at({{0, w}, {6 * w, w}, {7 * w, w}}), "the fixed point has its field");
        require(!answer.types.interproceduralLimited, "and is no limit");
    }
    {
        const Answer answer = run("two functions that call each other", [&](Program& p) { p.add(kCallee, 1, [&](Body& f) { f.read(f.given[0], 0); again(f, 0, kOther); }); p.add(kOther, 1, [&](Body& f) { f.read(f.given[0], 2 * w); again(f, 0); }); });
        expect(answer.fields(answer.parameter(0)), at({{0, w}, {2 * w, w}, {6 * w, w}, {7 * w, w}}), "the fixed point has the fields of both");
    }
    {
        const Answer answer = run("two functions that call each other, both called from here", [&](Program& p) {
            p.add(kCallee, 1, [&](Body& f) { f.read(f.given[0], 0); again(f, 0, kOther); }); p.add(kOther, 1, [&](Body& f) { f.read(f.given[0], 2 * w); again(f, 0); });
            p.add(kRoot, 2, [&](Body& f) { f.call(kCallee, {f.given[0]}); f.call(kOther, {f.given[1]}); }); });
        for (const size_t n : {0u, 1u}) expect(answer.fields(answer.parameter(n)), at({{0, w}, {2 * w, w}}), "both of them show all fields");
    }
    {
        const Answer answer = run("two functions that see the same bytes differently and call each other", [&](Program& p) {
            p.add(kCallee, 1, [&](Body& f) { f.either([&] { f.read(f.given[0], 0); }, [&] { again(f, 0, kOther); }); });
            p.add(kOther, 1, [&](Body& f) { f.read(f.given[0], 0, static_cast<u8>(w / 2)); again(f, 0); }); });
        require(answer.conflict(answer.parameter(0)) && !answer.types.interproceduralLimited, "the contradiction does not go away");
        expect(answer.fields(answer.parameter(0)), own, "only the fields of the function itself are left");
    }
    {
        const Answer answer = run("a function that walks through an array of any length", [&](Program& p) { p.add(kCallee, 1, [&](Body& f) { f.read(f.given[0], 0); again(f, 3 * w); }); });
        expect(answer.fields(answer.parameter(0)), own, "no part of it is exported");
        require(answer.types.interproceduralLimited && !answer.conflict(answer.parameter(0)), "and that is a limit, not a contradiction");
    }
    const auto wide = [&](Program& p) { p.add(kCallee, 1, [&](Body& f) { for (int n = 0; n < 5; ++n) f.read(f.given[0], n * w); }); };
    for (const size_t fields : {4u, 16u}) {
        const Answer answer = run("the number of fields", [&](Program& p) { wide(p); p.limits.maxFields = fields; });
        expect(answer.fields(answer.parameter(0)), fields == 4 ? own : at({{0, w}, {w, w}, {2 * w, w}, {3 * w, w}, {4 * w, w}, {6 * w, w}, {7 * w, w}}), "too many fields export none");
        require(answer.types.interproceduralLimited == (fields == 4), "the limit is reported");
    }
    {
        const Answer answer = run("the number of fields that others show", [&](Program& p) { wide(p); p.add(kRoot, 1, [&](Body& f) { f.call(kCallee, {f.given[0]}); }); p.limits.maxFields = 4; });
        require(answer.types.structs.empty() && answer.types.interproceduralLimited, "a part of a list is not shown");
    }
    {
        const Answer answer = run("an array of any length next to another object", [&](Program& p) {
            p.add(kCallee, 1, [&](Body& f) { f.read(f.given[0], 0); again(f, 3 * w); });
            p.add(kOther, 1, [&](Body& f) { f.read(f.given[0], 0); f.read(f.given[0], w); });
            p.add(kRoot, 2, [&](Body& f) { f.call(kCallee, {f.given[0]}); f.call(kOther, {f.given[1]}); }); });
        expect(answer.fields(answer.parameter(0)), "", "the array has no layout");
        expect(answer.fields(answer.parameter(1)), at({{0, w}, {w, w}}), "the other object keeps its own");
        require(answer.types.interproceduralLimited, "the limit is reported");
    }
    {
        const Answer answer = run("the amount of work", [&](Program& p) { wide(p); p.limits.maxWork = 8; });
        expect(answer.fields(answer.parameter(0)), own, "own fields stay");
        require(answer.types.interproceduralLimited && answer.types.callEvidence.empty(), "nothing else is claimed");
    }
    {
        // Every round one more argument gets the fields of the first one.
        const unsigned count = abi.arguments.empty() ? 8 : static_cast<unsigned>(std::min<size_t>(abi.arguments.size(), 8));
        const Answer answer = run("arguments that move on to the next position", [&](Program& p) {
            p.add(kCallee, count, [&](Body& f) {
                f.read(f.given[0], 0); f.read(f.given[0], w);
                f.either([&] { std::vector<Varnode> next(f.given.begin() + 1, f.given.end()); next.push_back(f.constant(5)); f.call(kCallee, next); }, [] {});
                f.give(f.given.back()); });
            p.add(kRoot, 1, [&](Body& f) { std::vector<Varnode> values; for (unsigned n = 0; n < count; ++n) values.push_back(f.object(n)); f.call(kCallee, values); });
            p.limits.maxIterations = std::max(count + 1, (4 * (count - 1) + 2) / 3); });
        for (unsigned n = 0; n < count; ++n) expect(answer.fields(answer.memory.inputs.at(0).arguments[n].base), n + 1 < count ? at({{0, w}, {w, w}}) : "", "only what changes after three quarters of the rounds is lost");
        require(answer.types.interproceduralLimited, "the limit is reported");
    }
    {
        const Answer answer = run("the number of rounds", [&](Program& p) { p.add(kCallee, 1, [&](Body& f) { f.read(f.given[0], 0); again(f, 0); }); p.limits.maxIterations = 1; });
        expect(answer.fields(answer.parameter(0)), own, "a fixed point that was not reached exports nothing");
        require(answer.types.interproceduralLimited, "the limit is reported");
    }
}

}  // namespace

int main() try {
    const std::vector<Abi> all = abis();
    for (const Abi& abi : all) { arguments(abi); results(abi); callers(abi); handedOn(abi); nulls(abi); contradictions(abi); bounds(abi); }
    std::cout << checks << " layout propagation checks passed for " << all.size() << " calling conventions\n";
} catch (const std::exception& error) {
    std::cerr << "layout propagation: " << context << ": " << error.what() << '\n';
    return 1;
}
