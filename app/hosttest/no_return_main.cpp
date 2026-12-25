// The proof that a function never returns, on small bodies written by hand. no_return_test.py looks at compiled ones.
#include <cstdio>
#include <cstdlib>
#include <initializer_list>
#include <map>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

#include "mint/analysis/cfg.h"
#include "mint/analysis/no_return.h"

namespace {
using namespace mint;

size_t checks = 0, failures = 0;
void expect(bool condition, const char* what) {
    ++checks;
    if (condition) return;
    ++failures;
    std::fprintf(stderr, "no_return: %s\n", what);
}

struct Step { FlowKind flow; Address target = kNoAddress; bool conditional = false; };

/// Functions of instructions with four bytes, one behind the other.
struct Program {
    CodeMap code;
    std::vector<Function> functions;
    std::set<Address> breakpoints;
    std::unordered_map<Address, Address> definitions;

    Function& add(Address entry, std::initializer_list<Step> steps, std::vector<ResolvedIndirectJump> jumps = {}, bool incomplete = false) {
        Function function;
        function.entry = entry;
        function.incomplete = incomplete;
        Address at = entry;
        for (const Step& step : steps) {
            InsnRecord insn;
            insn.address = at;
            insn.size = 4;
            insn.flow = step.flow;
            insn.target = step.target;
            insn.conditional = step.conditional;
            code.insert(insn);
            function.instructions.push_back(at);
            if (step.flow == FlowKind::kCall) function.callees.push_back(step.target);
            function.undecodableSites += step.flow == FlowKind::kInvalid;
            at += 4;
        }
        for (const ResolvedIndirectJump& jump : jumps) function.callees.insert(function.callees.end(), jump.targets.begin(), jump.targets.end());
        function.resolvedIndirectJumps = std::move(jumps);
        functions.push_back(std::move(function));
        return functions.back();
    }
    std::set<Address> never() {
        code.finalize();
        for (Function& function : functions) function.cfg = ControlFlowGraph::build(code, function.instructions, function.entry, function.resolvedIndirectJumps);
        deriveNoReturn(code, &functions, {}, [&](const Function&, const InsnRecord& insn) { return breakpoints.count(insn.address) != 0; }, definitions);
        std::set<Address> result;
        for (const Function& function : functions) if (function.noReturn) result.insert(function.entry);
        return result;
    }
};

constexpr FlowKind kStep = FlowKind::kNormal, kCall = FlowKind::kCall, kJump = FlowKind::kJump, kIf = FlowKind::kCondJump, kTable = FlowKind::kIndirectJump, kRow = FlowKind::kCondIndirectJump,
    kReturn = FlowKind::kReturn, kTrap = FlowKind::kTrap, kBad = FlowKind::kInvalid;
constexpr Address kEnds = 0x9000;

ResolvedIndirectJump table(Address branch, std::vector<Address> targets, bool openEnded = false) {
    ResolvedIndirectJump jump;
    jump.branch = branch;
    jump.targets = std::move(targets);
    jump.openEnded = openEnded;
    jump.targetsProven = !openEnded;
    return jump;
}

// Only what a path leads to says something about the function.
void unreadableCode() {
    Program p;
    p.add(kEnds, {{kStep}, {kTrap}});
    p.add(0x1000, {{kStep}, {kCall, kEnds}, {kBad}}, {}, true);
    p.add(0x1100, {{kCall, 0x1000}, {kStep}, {kBad}}, {}, true);
    p.add(0x1200, {{kIf, 0x120c}, {kStep}, {kCall, kEnds}, {kBad}}, {}, true);
    p.add(0x1300, {{kCall, 0x1200}, {kBad}}, {}, true);
    // The two ways meet behind the call that ends.
    p.add(0x1400, {{kIf, 0x1408}, {kCall, kEnds}, {kReturn}});
    // Neither comes back from the other one, and nothing else is in them.
    p.add(0x1500, {{kStep}, {kCall, 0x1600}, {kBad}}, {}, true);
    p.add(0x1600, {{kCall, 0x1500}, {kReturn}});
    // A jump to an address that was never read.
    p.add(0x1700, {{kJump, 0x5000}}, {}, true);
    expect(p.never() == std::set<Address>{0x1000, 0x1100, 0x1500, 0x1600, kEnds}, "bytes that are no instruction count where a path reaches them");
}

void computedJumps() {
    Program p;
    p.add(kEnds, {{kTrap}});
    p.add(0x8000, {{kReturn}});
    const auto cases = [&](Address entry, bool open, Address outside, FlowKind last) {
        std::vector<Address> targets{entry + 4, entry + 8};
        if (outside != kNoAddress) targets.push_back(outside);
        p.add(entry, {{kTable}, {kCall, kEnds}, {last}}, {table(entry, targets, open)}, open);
    };
    cases(0x1000, false, kNoAddress, kTrap);
    cases(0x1100, true, kNoAddress, kTrap);
    cases(0x1200, false, kNoAddress, kReturn);
    cases(0x1300, false, kEnds, kTrap);
    cases(0x1400, false, 0x8000, kTrap);
    p.add(0x1500, {{kTable}}, {table(0x1500, {kEnds})});
    p.add(0x1600, {{kTable}}, {table(0x1600, {0x8000})});
    p.add(0x1700, {{kTable}}, {}, true);
    // Under a condition the next instruction can follow as well, and the last one goes on with something that nobody has read.
    p.add(0x1800, {{kRow}, {kCall, kEnds}, {kTrap}}, {table(0x1800, {kEnds})});
    p.add(0x1900, {{kRow}, {kReturn}}, {table(0x1900, {kEnds})});
    p.add(0x1a00, {{kRow}}, {table(0x1a00, {kEnds})}, true);
    p.add(0x1b00, {{kRow}, {kCall, kEnds}, {kTrap}}, {table(0x1b00, {0x8000})});
    expect(p.never() == std::set<Address>{0x1000, 0x1300, 0x1500, 0x1800, kEnds}, "every target of a computed jump counts, and an open list counts as a return");
}

void breakpoints() {
    Program p;
    p.breakpoints = {0x1004, 0x1108, 0x1204};
    p.add(kEnds, {{kTrap}});
    p.add(0x8000, {{kReturn}});
    p.add(0x1000, {{kStep}, {kTrap}});
    // Compilers put one behind a call that does not come back.
    p.add(0x1100, {{kStep}, {kCall, 0x8000}, {kTrap}});
    p.add(0x1200, {{kCall, kEnds}, {kTrap}});
    p.add(0x1300, {{kCall, 0x1000}, {kReturn}});
    expect(p.never() == std::set<Address>{0x1100, 0x1200, kEnds}, "a break point is no end, except behind a call");
}
// `blne` calls only when its condition holds. The next instruction runs otherwise.
void conditionalCalls() {
    Program p;
    p.add(kEnds, {{kTrap}});
    p.add(0x1000, {{kStep}, {kCall, kEnds, true}, {kReturn}});
    p.add(0x1100, {{kStep}, {kCall, kEnds, true}, {kCall, kEnds}, {kReturn}});
    p.add(0x1200, {{kCall, 0x1000}, {kBad}}, {}, true);
    p.add(0x1300, {{kCall, 0x1100}, {kBad}}, {}, true);
    expect(p.never() == std::set<Address>{0x1100, 0x1300, kEnds}, "a call that depends on a condition ends no path");
}

// A stub of the linkage table does what the function of the same file behind it does. The proof can look at the stub first.
void stubs() {
    Program p;
    p.add(0x1000, {{kStep}, {kReturn}});
    p.add(0x1100, {{kStep}, {kTrap}});
    p.add(0x1200, {{kCall, 0x2000}, {kBad}}, {}, true);
    p.add(0x1300, {{kCall, 0x2010}, {kBad}}, {}, true);
    p.add(0x1400, {{kCall, 0x2020}, {kBad}}, {}, true);
    for (Address stub : {0x2000, 0x2010, 0x2020}) p.add(stub, {{kTable}}).origin = FunctionOrigin::kPltStub;
    p.definitions = {{0x2000, 0x1000}, {0x2010, 0x1100}};
    expect(p.never() == std::set<Address>{0x1100, 0x1300, 0x2010}, "a stub returns when its function does, and when nobody knows that function");
}
}  // namespace

int main() {
    unreadableCode();
    computedJumps();
    breakpoints();
    conditionalCalls();
    stubs();
    std::printf("no-return proof: %zu checks, %zu failures\n", checks, failures);
    return failures ? 1 : 0;
}
