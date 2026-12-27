// What is kept about callees between two questions has to be what every question would find by itself. Random
// programs are asked about with a cache and without one, in any order: functions that call each other, bodies
// that are withheld or built anew, and questions that end at a bound.
//
// Usage: mint_callee_cache_test [programs per ABI] [seed]
#include "analysis_equality.h"
#include "layout_fixture.h"
#include <array>
#include <atomic>
#include <cstdlib>
#include <iostream>
#include <mutex>
#include <random>
#include <set>
#include <thread>
using namespace mint;
using namespace mint::fixture;
namespace {

std::atomic<unsigned> checks{0};
void require(bool yes, const std::string& what) { ++checks; need(yes, what); }

using Random = std::mt19937_64;
size_t pick(Random& random, size_t count) { return static_cast<size_t>(random() % count); }
// Away from the functions with a contract and from the globals. Every function has room for 256 blocks.
Address entryOf(size_t n) { return 0x10000000 + 0x100000 * n; }

// A program, and what a question about it can see of it.
struct Graph : Program {
    explicit Graph(const Abi& a) : Program(a) {}
    std::set<Address> withheld;
    std::shared_ptr<const SsaFunction> body(Address at) const { const auto found = bodies.find(at); return found == bodies.end() || withheld.count(at) != 0 ? nullptr : found->second; }
    void calls(Address from, Address to) { auto& known = callers[to]; if (std::count(known.begin(), known.end(), from) == 0) known.push_back(from); }
};
struct Reply {
    std::string memory, bodies, types;
    bool modeled = false, stopped = false, limited = false;
    bool operator==(const Reply& other) const { return memory == other.memory && bodies == other.bodies && types == other.types; }
};
// One function: first what happens to memory, then what the objects look like.
class Question {
public:
    Question(Graph& graph, Address entry, CalleeCache* cache) : function_(graph.bodies.at(entry)), options_(graph.limits) {
        options_.model.convention = true;
        options_.model.functions = [&graph](Address at) { return graph.body(at); };
        options_.model.contracts = [&graph](Address target, bool slot) { return slot ? nullptr : graph.contract(target); };
        options_.model.cache = cache;
        MemoryAnalysisOptions model = options_.model;
        model.bodies = &bodies_;
        status_ = analyzeMemory(*function_, &memory_, model);
        options_.bodies = &bodies_;
        options_.callers = [&graph](Address at) { const auto found = graph.callers.find(at); return found == graph.callers.end() ? std::vector<Address>{} : found->second; };
    }
    // The analysis of a callee that another question has.
    void take(Address callee, const Question& other) { bodies_[callee] = other.bodies_.at(callee); }
    std::string types() const { bool limited = false; return types(options_.maxWork, &limited); }
    std::string types(size_t work, bool* limited) const {
        auto options = options_;
        options.maxWork = work;
        TypeRecovery types;
        const Status status = recoverInterproceduralTypes(*function_, &types, &memory_, options.model.functions, options);
        *limited = types.interproceduralLimited;
        return status.toString() + testing::everything(types);
    }
    Reply reply() const {
        Reply reply;
        reply.memory = status_.toString() + testing::everything(memory_);
        reply.bodies = testing::everything(bodies_);
        reply.modeled = memory_.convention;
        for (const auto& call : memory_.calls) reply.stopped |= call.reason == MemorySummaryReason::kBudget;
        if (status_.ok()) reply.types = types(options_.maxWork, &reply.limited);
        return reply;
    }

private:
    const std::shared_ptr<const SsaFunction> function_;
    InterproceduralTypeOptions options_;
    MemoryAnalysis memory_;
    std::map<Address, MemoryBody> bodies_;
    Status status_ = Status::success();
};
Reply ask(Graph& graph, Address entry, CalleeCache* cache) { return Question(graph, entry, cache).reply(); }
void same(Graph& graph, Address entry, CalleeCache* cache, const std::string& what, Reply* reply = nullptr) {
    const Reply kept = ask(graph, entry, cache), alone = ask(graph, entry, nullptr);
    require(kept.memory == alone.memory, what + ": the memory of the function is the same");
    require(kept.bodies == alone.bodies, what + ": the memory of its callees is the same");
    require(kept.types == alone.types, what + ": the types are the same");
    if (reply != nullptr) *reply = alone;
}

// Functions that look behind their arguments, keep things in their frame and call each other.
class Author {
public:
    Author(Graph* graph, Random* random, size_t count) : graph_(*graph), random_(*random), count_(count) {}
    void write(size_t n, const Abi& abi) {
        const Address entry = entryOf(n);
        Body body(abi, entry);
        body.take(1 + chance(3));
        const bool tail = !abi.arguments.empty() && chance(6) == 0;
        if (tail) body.keepLink();
        self_ = n; budget_ = 14;
        const size_t statements = 1 + chance(6);
        for (size_t k = 0; k < statements; ++k) statement(body, 2);
        if (tail) {
            Address next = target();
            if (next == entry) next = entryOf(count_);  // To the own beginning would be a loop.
            graph_.calls(entry, next); body.tail(next);
        }
        else if (chance(3)) body.give(value(body));
        graph_.bodies[entry] = body.finish(!tail);
    }

private:
    Graph& graph_; Random& random_;
    const size_t count_;
    size_t self_ = 0, budget_ = 0;
    size_t chance(size_t count) { return pick(random_, count); }
    // Mostly a function further on, sometimes one that leads back here, and sometimes none at all.
    Address target() {
        const size_t kind = chance(12);
        if (kind == 0) return entryOf(count_ + chance(3));
        if (kind == 1) return entryOf(self_);
        if (kind == 2) return entryOf(chance(count_));
        return entryOf(std::min(count_ - 1, self_ + 1 + chance(4)));
    }
    Varnode value(Body& body) {
        switch (chance(7)) {
            case 0: return body.slot(static_cast<unsigned>(chance(4)));
            case 1: return body.object(static_cast<unsigned>(chance(3)));
            case 2: return body.constant(chance(64));
            case 3: return body.plus(body.given[chance(body.given.size())], static_cast<i64>(chance(5) * body.width()));
            case 4: return body.constant(kGlobal + 0x400 + 8 * chance(4));
            default: return body.given[chance(body.given.size())];
        }
    }
    i64 offset(const Body& body) { return static_cast<i64>(chance(6) * body.width()); }
    u8 size(const Body& body) { return std::array<u8, 4>{1, 2, 4, body.width()}[chance(4)]; }
    void statement(Body& body, unsigned depth) {
        if (budget_ == 0) return;
        --budget_;
        const Address entry = entryOf(self_);
        switch (chance(depth ? 14 : 12)) {
            case 0: body.read(value(body), offset(body), size(body)); break;
            case 1: body.write(value(body), offset(body), size(body)); break;
            case 2: body.store(body.slot(static_cast<unsigned>(chance(4))), value(body)); break;
            case 3: body.given.push_back(body.load(body.slot(static_cast<unsigned>(chance(4))))); break;
            case 4: body.follow(value(body), offset(body)); break;
            case 5: body.copyField(value(body), offset(body), size(body)); break;
            case 6: case 7: case 8: {
                const Address to = target();
                std::vector<Varnode> values;
                for (size_t n = 1 + chance(3); n > 0; --n) values.push_back(value(body));
                graph_.calls(entry, to);
                if (chance(2)) body.given.push_back(body.call(to, values)); else body.invoke(to, values);
                break;
            }
            case 9: body.given.push_back(body.call(kAllocate, {body.constant(8 * body.width())})); break;
            case 10:
                switch (chance(5)) {
                    case 0: body.invoke(kCopyNode, {value(body), value(body), body.constant(2u * body.width())}); break;
                    case 1: body.given.push_back(body.call(kFind, {value(body), body.constant(1)})); break;
                    case 2: body.invoke(kLibrary, {value(body), value(body)}); break;
                    case 3: body.invoke(kKeep, {value(body)}); break;
                    default: body.invoke(kAllocateInto, {body.slot(1), body.constant(16)}); break;
                }
                break;
            case 11: if (chance(3) == 0) body.invoke(kOpaque, {value(body)}); else body.invoke(kFill, {value(body)}); break;
            case 12: body.either([&] { nested(body, depth); }, [&] { nested(body, depth); }); break;
            default: body.repeat([&] { nested(body, depth); }); break;
        }
    }
    // What is computed on one way does not exist behind it.
    void nested(Body& body, unsigned depth) {
        const size_t held = body.given.size();
        for (size_t n = 1 + chance(2); n > 0; --n) statement(body, depth - 1);
        body.given.resize(held);
    }
};

// The least work with which the types come out whole is the same, whatever is known already. Work is counted to
// the unit, so this shows any that is left out.
void boundOfTypes(Graph& graph, Address entry, CalleeCache* cache, const std::string& what) {
    const Question alone(graph, entry, nullptr), kept(graph, entry, cache);
    const auto whole = [&](size_t work) { bool limited = false; alone.types(work, &limited); return !limited; };
    size_t enough = graph.limits.maxWork;
    if (!whole(enough)) return;
    for (size_t step = size_t{1} << 20; step > 0; step /= 2) if (step < enough && whole(enough - step)) enough -= step;
    for (const size_t work : {enough, enough - 1, enough}) {
        bool limited[2] = {};
        const std::string one = kept.types(work, &limited[0]), other = alone.types(work, &limited[1]);
        require(one == other && limited[0] == limited[1], what + ": the types end at the same work, " + std::to_string(enough));
    }
}

struct Totals { size_t programs = 0, questions = 0, modeled = 0, limited = 0, again = 0; u64 effects[2] = {0, 0}, types[2] = {0, 0}; };

// `other`: ARM and Thumb functions of one program. The convention is that of the function in question.
void anyOrder(const Abi& abi, const Abi& other, u64 seed, Totals* totals) {
    Random random(seed);
    const std::string name = std::string(abi.name) + " program " + std::to_string(seed);
    const size_t count = pick(random, 4) == 0 ? 70 + pick(random, 60) : 2 + pick(random, 24);  // More than one question looks into.
    Graph graph(abi);
    // The bounds of the types belong to the program as well.
    if (pick(random, 3) == 0) graph.limits.maxWork = 200 + pick(random, 6000);
    if (pick(random, 4) == 0) graph.limits.maxFunctions = 2 + pick(random, 12);
    if (pick(random, 4) == 0) graph.limits.maxDepth = 1 + pick(random, 6);
    if (pick(random, 6) == 0) graph.limits.maxFields = 2 + pick(random, 6);
    Author author(&graph, &random, count);
    for (size_t n = 0; n < count; ++n) author.write(n, pick(random, 2) ? abi : other);
    CalleeCache cache;
    const size_t questions = std::min<size_t>(3 * count, 60);
    for (size_t n = 0; n < questions; ++n) {
        if (pick(random, 6) == 0) {
            graph.withheld.clear();
            for (size_t k = pick(random, 4); k > 0; --k) graph.withheld.insert(entryOf(pick(random, count)));
        }
        // Whoever keeps the bodies has forgotten some of them.
        if (pick(random, 6) == 0) for (size_t k = 1 + pick(random, 4); k > 0; --k) { auto& body = graph.bodies[entryOf(pick(random, count))]; body = std::make_shared<SsaFunction>(*body); }
        const Address entry = entryOf(pick(random, count));
        const std::string what = name + ", question " + std::to_string(n);
        Reply reply;
        same(graph, entry, &cache, what, &reply);
        ++totals->questions; totals->modeled += reply.modeled; totals->limited += reply.limited;
        if (n % 16 == 15) boundOfTypes(graph, entry, &cache, what);
        if (pick(random, 3)) continue;
        const auto effects = cache.effectStatistics(), types = cache.typeStatistics();
        same(graph, entry, &cache, what + " once more");
        if (reply.limited) continue;  // What was cut short is not kept.
        ++totals->again;
        require(cache.effectStatistics().solved == effects.solved && cache.effectStatistics().results == effects.results, what + ": nothing about memory is found out twice");
        require(cache.typeStatistics().solved == types.solved && cache.typeStatistics().results == types.results, what + ": nothing about types is found out twice");
    }
    const auto effects = cache.effectStatistics(), types = cache.typeStatistics();
    ++totals->programs;
    totals->effects[0] += effects.solved; totals->effects[1] += effects.reused; totals->types[0] += types.solved; totals->types[1] += types.reused;
}

// Calls every one of `targets` with its own argument.
void addCaller(Graph* graph, Address entry, const std::vector<Address>& targets) {
    graph->add(entry, 1, [&](Body& body) { body.keepLink(); for (const Address target : targets) { graph->calls(entry, target); body.invoke(target, {body.given[0]}); } });
}

// The work that a known result took counts as if it was done again: a question still ends where it ended before.
void boundOfWork(const Abi& abi) {
    constexpr size_t kHeavy = 14, kLight = 48;
    const std::string name = std::string(abi.name) + ", bound of work";
    Graph graph(abi);
    const auto add = [&](Address entry, i64 stores, size_t ways) {
        graph.add(entry, 1, [&](Body& body) {
            for (i64 k = 0; k < stores; ++k) body.store(body.plus(body.given[0], k * abi.width), body.constant(1));
            for (size_t k = 0; k < ways; ++k) body.either([&] { body.read(body.given[0], abi.width); }, [] {});
        });
    };
    // They are looked at in the order of their addresses.
    for (size_t n = 0; n < kHeavy; ++n) add(entryOf(n), 700 + static_cast<i64>(n) * 7, 75);
    for (size_t n = 0; n < kLight; ++n) add(entryOf(20 + n), 100, 15);
    const Address last = entryOf(90);
    add(last, 700, 75);
    size_t callers = 0;
    const auto question = [&](size_t heavy, size_t light) {
        std::vector<Address> targets{last};
        for (size_t n = 0; n < heavy; ++n) targets.push_back(entryOf(n));
        for (size_t n = 0; n < light; ++n) targets.push_back(entryOf(20 + n));
        const Address entry = entryOf(100 + callers++);
        addCaller(&graph, entry, targets);
        return entry;
    };
    const auto stopped = [&](Address entry) { const Reply reply = ask(graph, entry, nullptr); require(reply.modeled, name + ": the model applies"); return reply.stopped; };
    size_t heavy = 7, light = 0;
    while (heavy < kHeavy && !stopped(question(heavy + 1, 0))) ++heavy;
    for (size_t step = 32; step > 0; step /= 2) if (light + step < kLight && !stopped(question(heavy, light + step))) light += step;
    const Address within = question(heavy, light), beyond = question(heavy, light + 1), alone = question(0, 0);
    require(!stopped(within) && stopped(beyond), name + ": one more callee makes the difference");
    CalleeCache cache;
    same(graph, beyond, &cache, name + ", for the first time");
    same(graph, alone, &cache, name + ", what was stopped");
    const auto known = cache.effectStatistics();
    same(graph, beyond, &cache, name + ", with all callees known");
    same(graph, within, &cache, name + ", one callee less");
    const auto after = cache.effectStatistics();
    // The last work counts twice at the end, when nothing can stop it any more.
    require(after.solved > known.solved && after.results == known.results, name + ": what is worked out again next to the bound is not kept twice");
}

// Bodies with many values: what was not used for the longest time is forgotten first, and nobody is kept alive.
void boundOfValues(const Abi& abi) {
    constexpr size_t kLarge = 60, kCallers = 12, kBound = 200000;
    Graph graph(abi);
    std::vector<Address> callers;
    for (size_t n = 0; n < kLarge; ++n) graph.add(entryOf(n), 1, [&](Body& body) { Varnode sum = body.given[0]; for (size_t k = 0; k < 7800; ++k) sum = body.plus(sum, 8); body.load(sum); });
    for (size_t n = 0; n < kCallers; ++n) {
        std::vector<Address> targets;
        for (size_t k = 0; k < kLarge / kCallers; ++k) targets.push_back(entryOf(n * (kLarge / kCallers) + k));
        callers.push_back(entryOf(100 + n)); addCaller(&graph, callers.back(), targets);
    }
    const Address small = entryOf(200);
    addCaller(&graph, small, {});
    CalleeCache cache;
    const std::string name = std::string(abi.name) + ", bound of values";
    bool reached = false;
    for (const Address entry : callers) {
        same(graph, entry, &cache, name);
        reached |= cache.effectStatistics().values > kBound;
        same(graph, small, &cache, name);  // The next question makes room.
        require(cache.effectStatistics().values <= kBound, name + ": it holds");
    }
    require(reached, name + ": the program is larger than that");
    auto before = cache.effectStatistics();
    same(graph, callers.back(), &cache, name);
    require(cache.effectStatistics().solved == before.solved, name + ": the last question is still known");
    before = cache.effectStatistics();
    same(graph, callers.front(), &cache, name);
    require(cache.effectStatistics().solved == before.solved + kLarge / kCallers, name + ": the first one is not");

    std::vector<std::weak_ptr<const SsaFunction>> all;
    for (const auto& body : graph.bodies) if (body.first != small) all.push_back(body.second);
    const auto held = graph.bodies.at(small);
    graph.bodies.clear(); graph.bodies[small] = held;
    require(std::all_of(all.begin(), all.end(), [](const auto& body) { return body.expired(); }), name + ": no function is kept alive");
    same(graph, small, &cache, name);
    const auto left = cache.effectStatistics();
    require(left.functions == 0 && left.results == 0 && left.values == 0 && cache.typeStatistics().functions <= 1, name + ": nothing is left of functions that are gone");
}

// One callee with many different callees of its own keeps a few results only.
void boundOfResults(const Abi& abi) {
    Graph graph(abi);
    std::vector<Address> leaves;
    for (size_t n = 0; n < 6; ++n) { leaves.push_back(entryOf(10 + n)); graph.add(leaves.back(), 1, [&](Body& body) { body.write(body.given[0], static_cast<i64>(n) * abi.width); }); }
    addCaller(&graph, entryOf(1), leaves);
    addCaller(&graph, entryOf(0), {entryOf(1)});
    CalleeCache cache;
    const std::string name = std::string(abi.name) + ", bound of results";
    for (unsigned round = 0; round < 2; ++round) for (unsigned mask = 0; mask < 64; ++mask) {
        graph.withheld.clear();
        for (size_t n = 0; n < leaves.size(); ++n) if (mask >> n & 1) graph.withheld.insert(leaves[n]);
        same(graph, entryOf(0), &cache, name);
    }
    require(cache.effectStatistics().results == leaves.size() + 8, name + ": eight of one callee, " + std::to_string(cache.effectStatistics().results));
    require(cache.typeStatistics().results <= leaves.size() + 8 * 8, name + ": and of its types");
}

// Calls something unknown as well, so its own callees change nothing about memory. What they show about objects counts.
void boundOfTypeResults(const Abi& abi) {
    constexpr size_t kLeaves = 5;
    Graph graph(abi);
    std::vector<Address> leaves;
    for (size_t n = 0; n < kLeaves; ++n) { leaves.push_back(entryOf(10 + n)); graph.add(leaves.back(), 1, [&](Body& body) { body.read(body.given[0], static_cast<i64>(n) * abi.width); }); }
    // It looks at the same fields itself: only where a field was seen is new.
    graph.add(entryOf(2), 1, [&](Body& body) {
        body.keepLink();
        for (size_t n = 0; n < kLeaves; ++n) body.read(body.given[0], static_cast<i64>(n) * abi.width);
        body.invoke(kOpaque, {body.given[0]});
        for (const Address leaf : leaves) { graph.calls(entryOf(2), leaf); body.invoke(leaf, {body.given[0]}); }
    });
    addCaller(&graph, entryOf(1), {entryOf(2)});
    addCaller(&graph, entryOf(0), {entryOf(1)});
    CalleeCache cache;
    const std::string name = std::string(abi.name) + ", bound of the results for types";
    std::set<std::string> different;
    for (unsigned mask = 0; mask < 1u << kLeaves; ++mask) {
        graph.withheld.clear();
        for (size_t n = 0; n < kLeaves; ++n) if (mask >> n & 1) graph.withheld.insert(leaves[n]);
        Reply reply;
        same(graph, entryOf(0), &cache, name, &reply);
        different.insert(reply.types);
    }
    require(different.size() == 1u << kLeaves, name + ": every callee makes a difference, " + std::to_string(different.size()));
    require(cache.typeStatistics().results <= kLeaves + 2 * 8 + 1, name + ": eight of one callee, " + std::to_string(cache.typeStatistics().results));
}

// Results that differ in one detail only are told apart.
void details(const Abi& abi) {
    const std::string name = std::string(abi.name) + ", details";
    {
        // Two functions work through registers of whoever calls them. The one above sets the first of these registers.
        Graph graph(abi);
        const Varnode first = Varnode::reg(abi.saved[0], abi.width), second = Varnode::reg(abi.saved[1], abi.width);
        graph.add(entryOf(3), 1, [&](Body& body) { body.load(second); });
        graph.add(entryOf(2), 1, [&](Body& body) { body.keepLink(); body.load(first); body.invoke(entryOf(3), {body.given[0]}); });
        graph.add(entryOf(1), 1, [&](Body& body) { body.keepLink(); body.keep(first, 2); body.op(MintOp::kCopy, first, body.given[0]); body.invoke(entryOf(2), {body.given[0]}); });
        addCaller(&graph, entryOf(0), {entryOf(1)});
        CalleeCache cache;
        Reply one, both;
        graph.withheld = {entryOf(3)};
        same(graph, entryOf(0), &cache, name + ", one register", &one);
        graph.withheld.clear();
        same(graph, entryOf(0), &cache, name + ", two registers", &both);
        require(one.modeled && !both.modeled, name + ": the second register is not that of the function between them");
    }
    if (abi.arch == Arch::kX86_64) {
        // More calls than the analysis lists. The function that returns in place of this one is not among them.
        Graph graph(abi);
        const Address fields = entryOf(4), result = entryOf(3), nothing = entryOf(2), many = entryOf(1);
        graph.add(fields, 1, [&](Body& body) { body.read(body.given[0], 0); body.read(body.given[0], abi.width); });
        graph.add(result, 0, [&](Body& body) { body.keepLink(); const Varnode object = body.object(); body.invoke(kOpaque, {object}); body.invoke(fields, {object}); body.give(object); });
        graph.add(nothing, 0, [&](Body&) {});
        graph.add(many, 0, [&](Body& body) { body.keepLink(); for (size_t n = 0; n < 4100; ++n) body.invoke(nothing, {}); body.transfer(result); }, false);
        graph.add(entryOf(0), 0, [&](Body& body) { body.keepLink(); body.give(body.call(result, {})); body.read(body.call(many, {}), 0); });
        CalleeCache cache;
        Reply without, with;
        graph.withheld = {fields};
        same(graph, entryOf(0), &cache, name + ", a result without fields", &without);
        graph.withheld.clear();
        same(graph, entryOf(0), &cache, name + ", a result with fields", &with);
        require(without.types != with.types, name + ": the fields of the result make a difference");
    }
    {
        // Two functions that call each other. Another analysis of the first one shows more fields.
        Graph graph(abi);
        const Address first = entryOf(1), second = entryOf(2), unchanged = entryOf(3);
        graph.add(unchanged, 1, [&](Body& body) { body.give(body.given[0]); });
        graph.add(second, 1, [&](Body& body) { body.keepLink(); body.read(body.given[0], 0); body.read(body.given[0], abi.width); body.invoke(first, {body.given[0]}); });
        graph.add(first, 1, [&](Body& body) { body.keepLink(); body.read(body.call(unchanged, {body.given[0]}), 2 * abi.width); body.invoke(second, {body.given[0]}); });
        addCaller(&graph, entryOf(0), {first});
        CalleeCache cache;
        graph.withheld = {unchanged};
        Question kept(graph, entryOf(0), &cache), alone(graph, entryOf(0), nullptr);
        const std::string less = kept.types();
        require(less == alone.types(), name + ": two functions that call each other");
        graph.withheld.clear();
        const Question whole(graph, entryOf(0), nullptr);
        kept.take(first, whole); alone.take(first, whole);
        require(kept.types() == alone.types(), name + ": another analysis of the first one");
        require(less != alone.types(), name + ": it makes a difference");
    }
}
}  // namespace

int main(int argc, char** argv) {
    const size_t programs = argc > 1 ? std::strtoull(argv[1], nullptr, 0) : 60;
    const u64 seed = argc > 2 ? std::strtoull(argv[2], nullptr, 0) : 1;
    const auto all = abis();
    std::vector<Totals> totals(all.size());
    std::vector<std::string> failures(all.size());
    std::vector<std::thread> workers;
    for (size_t n = 0; n < all.size(); ++n) workers.emplace_back([&, n] {
        try {
            const Abi& abi = all[n];
            const auto pair = std::find_if(all.begin(), all.end(), [&](const Abi& other) { return other.arch == (abi.arch == Arch::kArm32 ? Arch::kThumb : abi.arch == Arch::kThumb ? Arch::kArm32 : abi.arch) && other.windows == abi.windows; });
            for (size_t k = 0; k < programs; ++k) anyOrder(abi, *pair, (seed + k) * 1000003 + n, &totals[n]);
            boundOfWork(abi); boundOfValues(abi); boundOfResults(abi); boundOfTypeResults(abi); details(abi);
        } catch (const std::exception& failure) { failures[n] = failure.what(); }
    });
    for (auto& worker : workers) worker.join();
    int status = 0;
    for (size_t n = 0; n < all.size(); ++n) {
        const Totals& t = totals[n];
        if (!failures[n].empty()) { std::cerr << "callee cache: " << failures[n] << '\n'; status = 1; continue; }
        std::cout << all[n].name << ": " << t.programs << " programs, " << t.questions << " questions, model for " << t.modeled << ", types limited in " << t.limited << "; asked again " << t.again
                  << "; memory solved " << t.effects[0] << " and reused " << t.effects[1] << ", types " << t.types[0] << " and " << t.types[1] << '\n';
        // The comparison means nothing when there is nothing to compare.
        if (programs >= 40 && (t.modeled * 2 < t.questions || t.effects[1] < t.effects[0] || t.types[1] * 4 < t.types[0] || t.again < programs || t.limited < programs / 10)) { std::cerr << all[n].name << ": too little to test\n"; status = 1; }
    }
    if (status == 0) std::cout << checks << " checks of kept results passed\n";
    return status;
}
