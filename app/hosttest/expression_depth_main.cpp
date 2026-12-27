// Long chains of operations, each of which reads the one before it. An operation inside another one needs stack in the
// C emitter and in a compiler, so the text has to cut such an expression into several statements. Nothing else may change
// by that. It runs on a thread with as much stack as the application analyzes on, see ssa_depth_main.cpp.
#include <pthread.h>

#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <functional>
#include <map>
#include <regex>
#include <sstream>
#include <string>
#include <vector>

#include "mint/decompile/decompiler.h"
#include "mint/decompile/expr_builder.h"
#include "mint/ir/registers.h"
#include "mint/ssa/ssa_builder.h"

using namespace mint;
namespace {

constexpr size_t kStack = 1024 * 1024;
constexpr u32 kLong = 5000;
constexpr size_t kNested = 32;  // As in expr_builder.cpp.

unsigned checks = 0;
void require(bool condition, const std::string& message, const std::string& text = {}) {
    ++checks;
    if (condition) return;
    std::fprintf(stderr, "expression depth: %s\n%s\n", message.c_str(), text.substr(0, 4000).c_str());
    std::exit(1);
}

size_t count(const std::string& text, const std::string& part) {
    size_t total = 0;
    for (size_t at = text.find(part); at != std::string::npos; at = text.find(part, at + part.size())) ++total;
    return total;
}

const Varnode rax = Varnode::reg(x86::kRax, 8), rcx = Varnode::reg(x86::kRcx, 8), rdi = Varnode::reg(x86::kRdi, 8), kNothing = Varnode::invalid();
Varnode number(u64 value, u8 width = 8) { return Varnode::constant(value, width); }

struct Program {
    IrFunction ir;
    Address address = 0x1000;
    bool oneInstruction = false;  ///< Everything is done by the same instruction of the machine.

    Program() {
        ir.entry = address;
        ir.name = "chain";
        ir.arch = Arch::kX86_64;
        ir.blocks.emplace_back();
        ir.blocks[0].start = address;
    }
    void emit(MintOp op, const Varnode& dest, const Varnode& a, const Varnode& b = kNothing, const Varnode& c = kNothing) {
        IrInsn insn;
        insn.op = op; insn.dest = dest; insn.a = a; insn.b = b; insn.c = c; insn.address = address;
        ir.insns.push_back(insn);
        if (!oneInstruction) address += 4;
    }
    Varnode temporary(u8 width) {
        const u32 at = ir.tempCount;
        ir.tempCount += width;
        return Varnode::temp(at, width);
    }
    const IrFunction& finish() {
        address += 4;
        emit(MintOp::kReturn, kNothing, number(0x8000));
        ir.blocks[0].insnCount = ir.machineInsnCount = static_cast<u32>(ir.insns.size());
        ir.blocks[0].end = address;
        return ir;
    }
    std::string text(const std::string& label) {
        DecompileResult result;
        const Status status = decompileIr(finish(), &result);
        require(status.ok() && result.report.status == DecompileStatus::kComplete && result.report.diagnostics.empty(), label + " is complete", result.cSource);
        return result.cSource;
    }
};

/// How many variables the text has. Each of them is declared once, and gets its value once and before it is read.
size_t variables(const std::string& label, const std::string& text) {
    static const std::regex variable("\\bv[0-9a-f]+(_[a-z0-9]+)*\\b");
    std::map<std::string, int> state;  // 1 is declared, 2 has a value.
    std::istringstream lines(text);
    size_t deepest = 0;
    for (std::string line; std::getline(lines, line);) {
        if (line.compare(0, 6, "    /*") == 0) continue;
        size_t open = 0;
        for (const char at : line) { open += at == '(' ? 1 : at == ')' ? -1 : 0; deepest = std::max(deepest, open); }
        std::string assigned;
        for (std::sregex_iterator found(line.begin(), line.end(), variable), end; found != end; ++found) {
            const std::string name = found->str(), behind = found->suffix().str();
            int& known = state[name];
            if (behind.compare(0, 1, ";") == 0 && line.compare(0, 8, "    uint") == 0) { require(known == 0, label + ": " + name + " is declared once"); known = 1; }
            else if (found->position() == 4 && behind.compare(0, 3, " = ") == 0) { require(known == 1, label + ": " + name + " gets one value"); assigned = name; }
            else require(known == 2, label + ": " + name + " has a value before it is read", line);
        }
        if (!assigned.empty()) state[assigned] = 2;
    }
    for (const auto& [name, known] : state) require(known == 2, label + ": " + name + " gets a value");
    require(deepest < 100, label + ": a compiler can read the brackets");
    return state.size();
}

struct Kind {
    const char* name;
    size_t operations;    ///< In one step, inside each other.
    const char* written;  ///< Stands in the text once for each step.
    std::function<void(Program&, u32)> step;
    size_t most = kNested;  ///< So many operations of the chain fit into one statement.
};
const std::vector<Kind> kinds = {
    {"sum", 2, " ^ ", [](Program& p, u32 n) { p.emit(MintOp::kAdd, rax, rax, rdi); p.emit(MintOp::kXor, rax, rax, number(0x100 + n)); }},
    {"complement", 2, "(~", [](Program& p, u32) { p.emit(MintOp::kNot, rax, rax); p.emit(MintOp::kAdd, rax, rax, rdi); }},
    {"quotient", 2, " / ", [](Program& p, u32) { p.emit(MintOp::kDivU, rax, rax, number(3)); p.emit(MintOp::kAdd, rax, rax, rdi); }},
    {"byte order", 2, "bswap64(", [](Program& p, u32) { p.emit(MintOp::kByteSwap, rax, rax); p.emit(MintOp::kAdd, rax, rax, rdi); }},
    {"helper", 1, "op_fadd64(", [](Program& p, u32) { p.emit(MintOp::kFloatAdd, rax, rax, rdi); }},
    // The innermost choice has its test inside it.
    {"choice", 1, " ? ", [](Program& p, u32 n) { const Varnode bit = p.temporary(1); p.emit(MintOp::kEqual, bit, rcx, number(n + 1)); p.emit(MintOp::kSelect, rax, bit, number(n * 7), rax); }, kNested - 1},
    // These read their operand as signed, which must not write it a second time.
    {"signed shift", 2, " >> 1)", [](Program& p, u32) { p.emit(MintOp::kShrS, rax, rax, number(1)); p.emit(MintOp::kAdd, rax, rax, rdi); }},
    {"signed quotient", 2, " / ", [](Program& p, u32) { p.emit(MintOp::kDivS, rax, rax, number(3)); p.emit(MintOp::kAdd, rax, rax, rdi); }},
    {"signed extension", 3, "(uint32_t)", [](Program& p, u32) { const Varnode half = p.temporary(4); p.emit(MintOp::kTrunc, half, rax); p.emit(MintOp::kSignExt, rax, half); p.emit(MintOp::kAdd, rax, rax, rdi); }},
    {"signed upper half", 2, " >> 64)", [](Program& p, u32 n) { p.emit(MintOp::kMulHiS, rax, rax, rdi); p.emit(MintOp::kXor, rax, rax, number(0x100 + n)); }},
    {"upper half", 2, " >> 64)", [](Program& p, u32 n) { p.emit(MintOp::kMulHiU, rax, rax, rdi); p.emit(MintOp::kXor, rax, rax, number(0x100 + n)); }},
    {"signed overflow", 2, " >> 64)", [](Program& p, u32) { const Varnode bit = p.temporary(1); p.emit(MintOp::kOverflowAdd, bit, rax, rdi); p.emit(MintOp::kZeroExt, rax, bit); }},
};

void longChains() {
    std::clock_t usual = 0;
    for (const Kind& kind : kinds) {
        std::string text;
        std::clock_t spent = 0;
        // An operand that is rendered twice doubles the time with each operation inside it, and the text stays the same.
        for (int attempt = 0; attempt == 0 || (attempt < 3 && spent > 10 * usual); ++attempt) {
            Program program;
            for (u32 n = 0; n < kLong; ++n) kind.step(program, n);
            const std::clock_t start = std::clock();
            text = program.text(kind.name);
            spent = std::clock() - start;
            if (usual == 0) usual = spent;
        }
        require(spent <= 10 * usual, std::string(kind.name) + ": takes about as long as the first kind");
        require(variables(kind.name, text) == (kLong * kind.operations - 1) / kind.most, std::string(kind.name) + ": the text is cut and only where it has to be", text);
        require(count(text, kind.written) == kLong, std::string(kind.name) + ": each operation is written once", text);
    }
}

/// As many operations may stand in one expression, and one more may not. What one instruction does is only cut far behind that.
void limits() {
    const auto cuts = [](size_t operations, bool oneInstruction) {
        Program program;
        program.oneInstruction = oneInstruction;
        for (size_t n = 0; n < operations; ++n) program.emit(n % 2 ? MintOp::kXor : MintOp::kAdd, rax, rax, n % 2 ? number(0x100 + n) : rdi);
        const std::string label = std::to_string(operations) + (oneInstruction ? " operations of one instruction" : " operations");
        return variables(label, program.text(label));
    };
    require(cuts(kNested, false) == 0, "a short chain stays one expression");
    require(cuts(kNested + 1, false) == 1, "a longer one is cut");
    require(cuts(2 * kNested, true) == 0, "one instruction stays one expression");
    require(cuts(2 * kNested + 1, true) == 1 && cuts(kLong, true) > 0, "unless it does very much");
}

/// Where the machine has a result for a division by zero, a choice around the division tests for that. The division must stay
/// in its arm wherever the cut falls: C would end the program.
void guardedDivisions() {
    for (size_t before = 0; before < 2 * kNested; ++before) {
        Program program;
        for (size_t n = 0; n < before; ++n) program.emit(n % 2 ? MintOp::kXor : MintOp::kAdd, rax, rax, n % 2 ? number(0x100 + n) : rdi);
        const Varnode quotient = program.temporary(8), most = program.temporary(1), inner = program.temporary(8), zero = program.temporary(1);
        program.oneInstruction = true;
        program.emit(MintOp::kDivU, quotient, rax, rcx);
        program.emit(MintOp::kEqual, most, rcx, number(~u64{0}));
        program.emit(MintOp::kSelect, inner, most, number(5), quotient);
        program.emit(MintOp::kEqual, zero, rcx, number(0));
        program.emit(MintOp::kSelect, rax, zero, number(~u64{0}), inner);
        program.oneInstruction = false;
        program.address += 4;
        for (size_t n = 0; n < kNested; ++n) program.emit(n % 2 ? MintOp::kXor : MintOp::kAdd, rax, rax, n % 2 ? number(0x100 + n) : rdi);
        const std::string label = "a division behind " + std::to_string(before) + " operations", text = program.text(label);
        variables(label, text);
        const size_t division = text.find(" / a_rcx"), line = text.rfind('\n', division);
        require(division != std::string::npos && count(text, " / a_rcx") == 1 && count(text.substr(line, division - line), " ? ") == 2, label + " stays behind its tests", text);
    }
}

/// The text of these has the dividend twice, which must not double it with each step. A short chain shows that before the
/// text of a long one fills the memory.
void repeatedOperands() {
    const Varnode eax = Varnode::reg(x86::kRax, 4);
    for (const MintOp op : {MintOp::kDivWideS, MintOp::kRemWideS}) {
        for (const u32 length : {16u, 1000u}) {
            Program program;
            for (u32 n = 0; n < length; ++n) program.emit(op, eax, eax, number(3, 4), Varnode::reg(x86::kRdi, 4));
            const std::string label = std::string(op == MintOp::kDivWideS ? "a wide division, " : "a wide remainder, ") + std::to_string(length);
            const std::string text = program.text(label);
            require(text.size() < size_t{length} * 2000, label + ": the text grows with the code, not faster");
            variables(label, text);
        }
    }
}

/// Nothing reads the flags in the end, however long their history is.
void unread() {
    Program program;
    const Varnode flag = Varnode::reg(x86::kFlagOf, 1), moved = program.temporary(1);
    program.emit(MintOp::kUndefined, flag, kNothing);
    program.emit(MintOp::kNotEqual, moved, rcx, number(0));
    for (u32 n = 0; n < kLong; ++n) program.emit(MintOp::kSelect, flag, moved, number(n & 1, 1), flag);
    const std::string text = program.text("a flag that nobody reads");
    require(variables("a flag that nobody reads", text) == 0 && count(text, "op_undefined") == 0, "a flag that nobody reads is not in the text", text);
}

/// Without limitDepth() such an expression ends at a name, and the builder tells that nothing computes it.
void withoutLimit() {
    Program program;
    for (u32 n = 0; n < kLong; ++n) kinds[0].step(program, n);
    SsaFunction ssa;
    require(buildSsa(program.finish(), &ssa).ok() && !ssa.returnValues.empty(), "the chain has a result");
    ExprBuilder expression(ssa);
    const std::string text = expression.value(ssa.returnValues[0].second);
    require(text.size() < 10000 && !expression.uncounted().empty(), "an expression that is not cut ends at a name", text);
}

void* everything(void*) {
    longChains();
    limits();
    guardedDivisions();
    repeatedOperands();
    unread();
    withoutLimit();
    return nullptr;
}

}  // namespace

int main() {
    pthread_attr_t attributes;
    pthread_t thread;
    require(pthread_attr_init(&attributes) == 0 && pthread_attr_setstacksize(&attributes, kStack) == 0 &&
            pthread_create(&thread, &attributes, everything, nullptr) == 0 && pthread_join(thread, nullptr) == 0, "a thread with 1 MB of stack");
    std::printf("expression depth: %u checks passed\n", checks);
    return 0;
}
