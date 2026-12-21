// Differential and negative checks for every optimization Mint applies to IR.
//
// Two things are under test, and they need different oracles:
//
//  1. The passes themselves (normalization, constant folding, dead-write removal,
//     SSA copy propagation and the C emitter). The oracle is the same machine
//     code before those passes, executed by the interpreter, plus an expected
//     value computed here with explicit masking. A second run of the same pass is
//     not an oracle; running the *untransformed* IR is.
//  2. The claims the memory/type evidence makes about unknown call, store, alias,
//     atomic and fence barriers. The oracle is a hand-built function whose facts
//     are known by construction, so "the stale fact is gone" and "the independent
//     fact is still there" are both checkable.
//
// Undefined and implementation-defined corners are pinned to machine semantics
// rather than left to the host: the shift count is reduced modulo the destination
// width in the folder, the interpreter and the emitted C, and a division that
// faults on the target must not produce a confident host value. Cases that trap
// therefore assert "unknown" and stay out of the compiled-C equivalence run.
//
// The emitted C is compiled with -fsanitize=undefined -fno-sanitize-recover, so a
// host shift or division that the emitter left undefined fails the test instead of
// silently differing from the target.

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <limits>
#include <sstream>
#include <string>
#include <vector>

#include "mint/decompile/decompiler.h"
#include "mint/interp/executor.h"
#include "mint/ir/ir_simplify.h"
#include "mint/ir/memory_analysis.h"
#include "mint/ir/normalize.h"
#include "mint/ir/registers.h"
#include "mint/ir/type_recovery.h"
#include "mint/ssa/ssa_builder.h"

namespace {
using namespace mint;
int checks = 0;
int failures = 0;
bool expect(bool condition, const std::string& label) {
    ++checks;
    if (!condition) {
        ++failures;
        std::cerr << "FAIL " << label << '\n';
    }
    return condition;
}
u64 maskFor(u8 size) { return size >= 8 ? ~u64(0) : (u64(1) << (unsigned(size) * 8)) - 1; }
u64 signExtend(u64 value, u8 size) {
    const u64 mask = maskFor(size);
    const u64 sign = u64(1) << (unsigned(size) * 8 - 1);
    value &= mask;
    return (value & sign) ? value | ~mask : value;
}
u64 masked(u64 value, u8 size) { return value & maskFor(size); }
std::string opLabel(MintOp op) { return opName(op); }

// Emitted C is collected here and written once; see the C output section.
std::string recordC(const std::string& source, const std::string& label, u64 expected,
                    std::initializer_list<u64> byRegister);
void writeC(const std::string& path);

/// The value the target produces, computed without relying on host UB: every
/// count is reduced first and every sign extension is explicit.
struct Expected {
    bool known = true;
    u64 bits = 0;
};

/// destination x0, operands x1 and x2. Nothing else varies between cases, so one
/// reader is enough for both the interpreter and the emitted C.
struct Case {
    std::string label;
    MintOp op;
    u8 width;
    u8 aWidth;
    u8 bWidth;
    bool aConstant;
    bool bConstant;
    u64 a;
    u64 b;
    Expected expected;
};

Expected machineResult(MintOp op, u8 width, u8 aWidth, u8 bWidth, u64 a, u64 b) {
    const u64 m = maskFor(width);
    const u64 operandMask = maskFor(std::max(aWidth, bWidth));
    const u64 av = a & operandMask;
    const u64 bv = b & operandMask;
    const unsigned count = static_cast<unsigned>(b & (unsigned(width) * 8 - 1));
    Expected out;
    const bool isComparison = op == MintOp::kEqual || op == MintOp::kNotEqual ||
        op == MintOp::kLessU || op == MintOp::kLessS || op == MintOp::kLessEqU ||
        op == MintOp::kLessEqS;
    const u64 compareMask = maskFor(aWidth);
    const u64 ca = a & compareMask;
    const u64 cb = b & compareMask;
    switch (op) {
        case MintOp::kAdd: out.bits = (av + bv) & m; return out;
        case MintOp::kSub: out.bits = (av - bv) & m; return out;
        case MintOp::kMul: out.bits = (av * bv) & m; return out;
        case MintOp::kAnd: out.bits = av & bv; return out;
        case MintOp::kOr: out.bits = av | bv; return out;
        case MintOp::kXor: out.bits = av ^ bv; return out;
        case MintOp::kNeg: out.bits = (0 - av) & m; return out;
        case MintOp::kNot: out.bits = ~av & m; return out;
        case MintOp::kShl: out.bits = (av << count) & m; return out;
        case MintOp::kShrU: out.bits = (av >> count) & m; return out;
        case MintOp::kShrS: out.bits = static_cast<u64>(static_cast<i64>(signExtend(av, width)) >> count) & m; return out;
        case MintOp::kZeroExt: out.bits = av & m; return out;
        case MintOp::kSignExt: out.bits = signExtend(a & maskFor(aWidth), aWidth) & m; return out;
        case MintOp::kTrunc: out.bits = a & m; return out;
        case MintOp::kEqual: out.bits = ca == cb; return out;
        case MintOp::kNotEqual: out.bits = ca != cb; return out;
        case MintOp::kLessU: out.bits = ca < cb; return out;
        case MintOp::kLessS: out.bits = static_cast<i64>(signExtend(ca, aWidth)) < static_cast<i64>(signExtend(cb, aWidth)); return out;
        case MintOp::kLessEqU: out.bits = ca <= cb; return out;
        case MintOp::kLessEqS: out.bits = static_cast<i64>(signExtend(ca, aWidth)) <= static_cast<i64>(signExtend(cb, aWidth)); return out;
        case MintOp::kDivU: if (bv == 0) { out.known = false; return out; } out.bits = av / bv; return out;
        case MintOp::kRemU: if (bv == 0) { out.known = false; return out; } out.bits = av % bv; return out;
        case MintOp::kDivS:
        case MintOp::kRemS: {
            const i64 sa = static_cast<i64>(signExtend(a & maskFor(aWidth), aWidth));
            const i64 sb = static_cast<i64>(signExtend(b & maskFor(bWidth), bWidth));
            if (sb == 0) { out.known = false; return out; }
            const i64 minimum = std::numeric_limits<i64>::min();
            if (sa == minimum && sb == -1 && width == 8) { out.known = false; return out; }
            out.bits = static_cast<u64>(op == MintOp::kDivS ? sa / sb : sa % sb) & m;
            return out;
        }
        default: out.known = false; return out;
    }
    (void)isComparison;
}

struct Fixture {
    IrFunction ir;
    Fixture(const std::string& name) {
        ir.arch = Arch::kAArch64;
        ir.entry = 0x1000;
        ir.name = name;
        ir.blocks.resize(1);
        ir.blocks[0].id = 0;
        ir.blocks[0].start = 0x1000;
        ir.blocks[0].end = 0x1100;
    }
    Varnode reg(u64 offset, u8 width) const { return Varnode::reg(offset, width); }
    Varnode constant(u64 value, u8 width) const { return Varnode::constant(masked(value, width), width); }
    void emit(MintOp op, Varnode dest, Varnode a, Varnode b, Varnode c = {}) {
        IrInsn insn;
        insn.op = op;
        insn.dest = dest;
        insn.a = a;
        insn.b = b;
        insn.c = c;
        insn.address = ir.blocks[0].start + 4 * ir.blocks[0].insnCount;
        ir.insns.push_back(insn);
        ++ir.blocks[0].insnCount;
    }
    void ret() { emit(MintOp::kReturn, Varnode::invalid(), constant(0x7000, 8), Varnode::invalid()); }
    IrFunction finish() const { return ir; }
};

IrFunction build(const Case& test) {
    Fixture fixture(test.label);
    const Varnode a = test.aConstant ? fixture.constant(test.a, test.aWidth)
                                     : fixture.reg(arm64::kXn(1), test.aWidth);
    const Varnode b = test.bConstant ? fixture.constant(test.b, test.bWidth)
                                     : fixture.reg(arm64::kXn(2), test.bWidth);
    fixture.emit(test.op, fixture.reg(arm64::kXn(0), test.width), a,
                 opInfo(test.op).sources >= 2 ? b : Varnode::invalid());
    fixture.ret();
    return fixture.finish();
}

/// A narrow register read inside a lifted function is an explicit truncation of a
/// whole unit; the entry value itself is whole. Seed the unit, not the field, or
/// normalization would read unknown upper bytes that a real caller supplies.
void seed(InterpState* state, const Case& test) {
    // A narrow write is normalized into read-modify-write, so the destination unit
    // needs a known incoming value. A distinctive pattern also proves the upper
    // bytes survive a narrow write.
    state->setRegister(arm64::kXn(0), 0xA5A5A5A5A5A5A5A5ull, 8);
    if (!test.aConstant) state->setRegister(arm64::kXn(1), test.a, 8);
    if (!test.bConstant) state->setRegister(arm64::kXn(2), test.b, 8);
}

bool execute(const IrFunction& function, const Case& test, InterpValue* value) {
    InterpState state(Arch::kAArch64);
    seed(&state, test);
    InterpOptions options;
    InterpResult result;
    if (!expect(executeIr(function, &state, options, &result).ok() && result.returned,
                test.label + ": fixture executes")) return false;
    *value = state.registerValue(arm64::kXn(0), test.width);
    return true;
}

bool same(const InterpValue& left, const InterpValue& right) {
    if (left.isUnknown() || right.isUnknown()) return left.isUnknown() && right.isUnknown();
    return left.bits == right.bits;
}

std::vector<Case> cases() {
    std::vector<Case> out;
    const auto add = [&](const std::string& label, MintOp op, u8 width, u8 aWidth, u8 bWidth,
                         u64 a, u64 b, bool aConstant = false, bool bConstant = false) {
        Case test;
        test.label = label;
        test.op = op;
        test.width = width;
        test.aWidth = aWidth;
        test.bWidth = bWidth;
        test.a = a;
        test.b = b;
        test.aConstant = aConstant;
        test.bConstant = bConstant;
        test.expected = machineResult(op, width, aWidth, bWidth, a, b);
        out.push_back(test);
    };
    // Widths: every destination width gets an operand that overflows it and one
    // that uses its top bit. A wrong masking shows up as a truncated result.
    for (u8 width : {u8(1), u8(2), u8(4), u8(8)}) {
        const u64 mask = maskFor(width);
        const u64 top = u64(1) << (unsigned(width) * 8 - 1);
        for (MintOp op : {MintOp::kAdd, MintOp::kSub, MintOp::kMul, MintOp::kAnd, MintOp::kOr,
                          MintOp::kXor}) {
            for (auto pair : {std::pair<u64, u64>{mask, 1}, {top, top}, {mask - 1, 3},
                              {std::numeric_limits<u64>::max(), 7}}) {
                add("width " + std::to_string(width) + " " + opLabel(op), op, width, width, width,
                    pair.first, pair.second);
            }
        }
        for (auto pair : {std::pair<u64, u64>{top, 0}, {1, 1}, {mask, 0}}) {
            add("neg/not " + std::to_string(width), MintOp::kNeg, width, width, width,
                pair.first, pair.second);
            add("not " + std::to_string(width), MintOp::kNot, width, width, width,
                pair.first, pair.second);
        }
        // Shift counts: below, at and above the width, plus the 32/63 boundary
        // that an unmasked C shift would make undefined.
        for (u64 count : {u64(0), u64(1), u64(2), u64(width) * 8 - 1, u64(width) * 8,
                          u64(width) * 8 + 1, u64(31), u64(32), u64(63), u64(64), u64(255)}) {
            for (MintOp op : {MintOp::kShl, MintOp::kShrU, MintOp::kShrS}) {
                add("shift " + opLabel(op) + " " + std::to_string(width) + "/" +
                        std::to_string(count), op, width, width, width, top | (mask >> 1), count);
            }
        }
        for (MintOp op : {MintOp::kEqual, MintOp::kNotEqual, MintOp::kLessU, MintOp::kLessS,
                          MintOp::kLessEqU, MintOp::kLessEqS}) {
            add("compare " + opLabel(op), op, 1, width, width, top, static_cast<u64>(-1));
            add("compare equal " + opLabel(op), op, 1, width, width, 7, 7);
        }
    }
    // Sign and zero extension from every narrower width, and truncation back.
    for (u8 width : {u8(2), u8(4), u8(8)}) {
        for (u8 source : {u8(1), u8(2), u8(4)}) {
            if (source >= width) continue;
            add("ext " + std::to_string(source) + "->" + std::to_string(width),
                MintOp::kSignExt, width, source, source, maskFor(source), 0);
            add("zext " + std::to_string(source) + "->" + std::to_string(width),
                MintOp::kZeroExt, width, source, source, maskFor(source), 0);
        }
    }
    for (u8 width : {u8(1), u8(2), u8(4)}) {
        add("trunc 8->" + std::to_string(width), MintOp::kTrunc, width, 8, 8,
            std::numeric_limits<u64>::max(), 0);
    }
    // Division and remainder: ordinary, sign-sensitive, and both trap shapes.
    for (u8 width : {u8(1), u8(2), u8(4), u8(8)}) {
        const u64 top = u64(1) << (unsigned(width) * 8 - 1);
        for (MintOp op : {MintOp::kDivU, MintOp::kRemU, MintOp::kDivS, MintOp::kRemS}) {
            add("div " + opLabel(op) + " " + std::to_string(width), op, width, width, width, 100, 7);
            add("div sign " + opLabel(op) + " " + std::to_string(width), op, width, width, width,
                top | 5, maskFor(width));
            add("div zero " + opLabel(op) + " " + std::to_string(width), op, width, width, width,
                42, 0);
        }
    }
    // INT_MIN / -1: no representable quotient, unknown in the interpreter, and
    // undefined for the host unless the emitter guards it.
    add("divs overflow", MintOp::kDivS, 8, 8, 8, u64(1) << 63, ~u64(0));
    add("rems overflow", MintOp::kRemS, 8, 8, 8, u64(1) << 63, ~u64(0));
    // Constant operands: this is the folding path, not the runtime path.
    add("fold add", MintOp::kAdd, 8, 8, 8, 0x1234, 0x4321, true, true);
    add("fold sub underflow", MintOp::kSub, 4, 4, 4, 1, 2, true, true);
    add("fold shl over width", MintOp::kShl, 1, 1, 1, 1, 33, true, true);
    add("fold shr over width", MintOp::kShrU, 4, 4, 4, 0x80000000, 33, true, true);
    add("fold shrs over width", MintOp::kShrS, 1, 1, 1, 0x80, 33, true, true);
    add("fold signext", MintOp::kSignExt, 8, 1, 1, 0x80, 0, true, true);
    add("fold mul wrap", MintOp::kMul, 2, 2, 2, 0x1000, 0x1001, true, true);
    return out;
}

// ---------------------------------------------------------------- wide divide

void wideDivide() {
    // (high:low) dividend, twice the destination width. The quotient is truncated
    // to the destination width; a zero divisor and INT_MIN / -1 are unknown.
    struct Wide {
        MintOp op;
        u8 width;
        u64 low;
        u64 high;
        u64 divisor;
        bool known;
        u64 expected;
    };
    const std::vector<Wide> fixtures = {
        {MintOp::kDivWideU, 4, 100, 0, 7, true, 14},
        {MintOp::kRemWideU, 4, 100, 0, 7, true, 2},
        {MintOp::kDivWideU, 4, 0, 1, 2, true, 0x80000000u},
        // INT64_MIN / -1 as a 64-bit dividend: the quotient is truncated to the
        // destination width instead of faulted.
        {MintOp::kDivWideS, 4, 0, u64(1) << 63, ~u64(0), true, 0},
        // INT128_MIN / -1 cannot be represented at all: unknown, like the target's #DE.
        {MintOp::kDivWideS, 8, 0, u64(1) << 63, ~u64(0), false, 0},
        {MintOp::kDivWideS, 4, u64(0) - 128, std::numeric_limits<u64>::max(), ~u64(0), true, 128},
        {MintOp::kRemWideS, 4, u64(0) - 128, std::numeric_limits<u64>::max(), 7, true, 0xfffffffeu},
        {MintOp::kDivWideU, 4, 7, 0, 0, false, 0},
    };
    for (const auto& fixture : fixtures) {
        const std::string label = "wide " + opLabel(fixture.op) + " " +
            std::to_string(fixture.low) + "/" + std::to_string(fixture.high) + "/" +
            std::to_string(fixture.divisor);
        Fixture f(label);
        f.emit(fixture.op, f.reg(arm64::kXn(0), fixture.width), f.reg(arm64::kXn(1), fixture.width),
               f.reg(arm64::kXn(2), fixture.width), f.reg(arm64::kXn(3), fixture.width));
        f.ret();
        IrFunction raw = f.finish();
        if (!expect(raw.verify().empty(), label + ": fixture verifies")) continue;
        InterpState state(Arch::kAArch64);
        state.setRegister(arm64::kXn(1), fixture.low, 8);
        state.setRegister(arm64::kXn(2), fixture.high, 8);
        state.setRegister(arm64::kXn(3), fixture.divisor, 8);
        InterpOptions options;
        InterpResult result;
        if (!expect(executeIr(raw, &state, options, &result).ok() && result.returned,
                    label + ": fixture executes")) continue;
        const InterpValue value = state.registerValue(arm64::kXn(0), fixture.width);
        if (fixture.known) {
            expect(value.concreteLike() && value.bits == fixture.expected,
                   label + ": machine value, got " + value.toString());
            DecompileResult decompiled;
            if (expect(decompileIr(raw, &decompiled).ok() &&
                       decompiled.report.status == DecompileStatus::kComplete,
                       label + ": decompiles")) {
                recordC(decompiled.cSource, label, fixture.expected,
                        {0, fixture.low, fixture.high, fixture.divisor});
            }
        } else {
            expect(value.isUnknown(), label + ": trapping divide stays unknown");
        }
    }
}

// ------------------------------------------------------------------ C output
//
// One translation unit collects every total case so a single compiler run covers
// the whole corpus under UBSan. Each emitted function is renamed to a stable name
// and paired with the expected value the oracle computed here.

struct CUnit {
    std::string name;
    std::string label;
    std::vector<u64> arguments;
    u64 expected;
};
std::ostringstream cSources;
std::vector<CUnit> cUnits;

/// Renames the emitted function and records one argument per *declared* parameter.
/// The parameter names are the entry registers (`a_x0`, …), so a case that reads
/// no x2 still gets a matching call instead of a stray argument.
std::string recordC(const std::string& source, const std::string& label, u64 expected,
                    std::initializer_list<u64> byRegister) {
    const std::vector<u64> registers(byRegister);
    expect(registers.size() >= 4, label + ": register arguments supplied");
    const std::string name = "case_" + std::to_string(cUnits.size());
    const size_t open = source.find('(');
    const size_t close = source.find(')', open == std::string::npos ? 0 : open);
    expect(open != std::string::npos && close != std::string::npos,
           label + ": emitted function has a signature");
    if (open == std::string::npos || close == std::string::npos) return name;

    // Read the parameter list from the original text: the rename below changes the
    // function name, and therefore every offset after it.
    CUnit unit{name, label, {}, expected};
    size_t cursor = open + 1;
    while (cursor <= close) {
        const size_t comma = source.find(',', cursor);
        const size_t end = comma == std::string::npos || comma > close ? close : comma;
        const std::string parameter = source.substr(cursor, end - cursor);
        // `void` is the whole parameter list of a body that reads no register.
        if (parameter.find("void") != std::string::npos) { cursor = end + 1; continue; }
        const size_t suffix = parameter.rfind("_x");
        unsigned index = 0;
        if (suffix != std::string::npos && suffix + 2 < parameter.size())
            index = static_cast<unsigned>(parameter[suffix + 2] - '0');
        unit.arguments.push_back(index < registers.size() ? registers[index] : 0);
        cursor = end + 1;
    }
    std::string renamed = source;
    const size_t space = renamed.rfind(' ', open);
    if (space != std::string::npos) renamed.replace(space + 1, open - space - 1, name);
    cSources << renamed << '\n';
    cUnits.push_back(unit);
    return name;
}

void writeC(const std::string& path) {
    std::ofstream output(path);
    output << "#include <stdint.h>\n#include <stdio.h>\n\n" << cSources.str();
    for (const CUnit& unit : cUnits) {
        output << "/* " << unit.label << " */\n";
        output << "static void check_" << unit.name << "(unsigned* fails) {\n"
               << "    const uint64_t got = (uint64_t)" << unit.name << "(";
        for (size_t index = 0; index < unit.arguments.size(); ++index)
            output << (index ? ", " : "") << "UINT64_C(" << unit.arguments[index] << ")";
        output << ");\n"
               << "    if (got != UINT64_C(" << unit.expected
               << ")) { ++*fails; printf(\"" << unit.label << ": got %llu\\n\","
               << " (unsigned long long)got); }\n}\n";
    }
    output << "\nint main(void) {\n    unsigned fails = 0;\n";
    for (const CUnit& unit : cUnits) output << "    check_" << unit.name << "(&fails);\n";
    output << "    printf(\"%u cases\\n\", fails);\n    return fails != 0;\n}\n";
    output.close();
}

// ------------------------------------------------------------- memory facts

const MemoryAccess* absoluteLoad(const MemoryAnalysis& memory, u64 address) {
    for (const auto& access : memory.accesses)
        if (!access.store && access.address.kind == MemoryBaseKind::kAbsolute &&
            access.address.absolute == address) return &access;
    return nullptr;
}

/// One function that stores two known globals, applies one barrier, then re-reads
/// them. The two reads after the barrier are stale candidates: a barrier that may
/// reach anywhere (an unknown-address store, an indirect call, an intrinsic, an
/// atomic store) drops both, because a pointer with no proven range may alias
/// either. The store of 0x4000 *after* the barrier must still prove its own range,
/// so the pair shows the loss is of stale facts only, not of memory evidence.
SsaFunction barrierFixture(MintOp barrier, bool absoluteOverlap = false) {
    Fixture f("barrier");
    f.emit(MintOp::kStore, Varnode::invalid(), f.constant(0x4000, 8), f.reg(arm64::kXn(1), 8));
    f.emit(MintOp::kStore, Varnode::invalid(), f.constant(0x5000, 8), f.reg(arm64::kXn(1), 8));
    switch (barrier) {
        case MintOp::kIntrinsic:
            f.emit(MintOp::kIntrinsic, Varnode::invalid(), Varnode::invalid(), Varnode::invalid());
            break;
        case MintOp::kCallInd:
            f.emit(MintOp::kCallInd, Varnode::invalid(), f.reg(arm64::kXn(3), 8), Varnode::invalid());
            break;
        case MintOp::kAtomicStore:
            f.emit(MintOp::kAtomicStore, Varnode::invalid(), f.reg(arm64::kXn(4), 8),
                   f.reg(arm64::kXn(1), 8));
            break;
        default:
            // A second store overlapping only the first global: an alias the
            // analysis can see is partial, so that fact is dropped rather than
            // silently kept, while the disjoint global is untouched.
            f.emit(barrier, Varnode::invalid(),
                   absoluteOverlap ? f.constant(0x4004, 8) : f.reg(arm64::kXn(4), 8),
                   f.reg(arm64::kXn(1), 4));
            break;
    }
    f.emit(MintOp::kLoad, f.reg(arm64::kXn(0), 8), f.constant(0x4000, 8), Varnode::invalid());
    f.emit(MintOp::kLoad, f.reg(arm64::kXn(5), 8), f.constant(0x5000, 8), Varnode::invalid());
    f.emit(MintOp::kStore, Varnode::invalid(), f.constant(0x4000, 8), f.reg(arm64::kXn(1), 8));
    f.emit(MintOp::kLoad, f.reg(arm64::kXn(6), 8), f.constant(0x4000, 8), Varnode::invalid());
    f.ret();
    IrFunction ir = f.finish();
    for (const auto& problem : ir.verify()) std::cerr << problem << '\n';
    expect(ir.verify().empty(), "barrier fixture verifies");
    normalizeRegisterAccesses(&ir);
    SsaFunction out;
    expect(buildSsa(ir, &out).ok() && out.verify().empty(), "barrier fixture builds valid SSA");
    return out;
}

/// The loads at one address, in program order.
std::vector<const MemoryAccess*> absoluteLoads(const MemoryAnalysis& memory, u64 address) {
    std::vector<const MemoryAccess*> found;
    for (const auto& access : memory.accesses)
        if (!access.store && access.address.kind == MemoryBaseKind::kAbsolute &&
            access.address.absolute == address) found.push_back(&access);
    return found;
}

void barriers() {
    struct Barrier { MintOp op; const char* label; };
    for (const auto& barrier : {Barrier{MintOp::kCallInd, "unknown indirect call"},
                                {MintOp::kIntrinsic, "opaque intrinsic"},
                                {MintOp::kAtomicStore, "atomic store"}}) {
        SsaFunction function = barrierFixture(barrier.op);
        MemoryAnalysis memory;
        expect(analyzeMemory(function, &memory).ok(), std::string(barrier.label) + ": analysis runs");
        expect(memory.matches(function), std::string(barrier.label) + ": sidecar binds to the function");
        const auto stale = absoluteLoads(memory, 0x4000);
        const auto other = absoluteLoads(memory, 0x5000);
        expect(stale.size() == 2 && other.size() == 1,
               std::string(barrier.label) + ": three post-barrier loads observed");
        if (stale.size() != 2 || other.size() != 1) continue;
        for (const MemoryAccess* load : {stale[0], other[0]}) {
            expect(load->reachingValue == kNoValue && load->reachingStore == kNoValue &&
                       load->reachingPhi == kNoValue,
                   std::string(barrier.label) + ": potentially stale fact is dropped");
        }
        expect(stale[1]->reachingStore != kNoValue && stale[1]->reachingValue != kNoValue,
               std::string(barrier.label) + ": a store after the barrier proves its own range");
    }
}

void narrowOverlap() {
    // The same shape with a visible partial overlap: a 4-byte store at 0x4004
    // overlaps the 8-byte 0x4000 fact but not 0x5000.
    const SsaFunction function = barrierFixture(MintOp::kStore, true);
    MemoryAnalysis memory;
    expect(analyzeMemory(function, &memory).ok(), "overlap analysis runs");
    const auto stale = absoluteLoads(memory, 0x4000);
    const auto independent = absoluteLoads(memory, 0x5000);
    expect(stale.size() == 2 && independent.size() == 1, "overlap loads observed");
    if (stale.size() != 2 || independent.size() != 1) return;
    expect(stale[0]->reachingValue == kNoValue, "overwritten range loses its proof");
    expect(independent[0]->reachingStore != kNoValue, "disjoint range keeps its proof");
}

void repeatedLoads() {
    // Two identical loads stay two loads: nothing folds a load, so a volatile
    // read or a value the target rewrites between reads is still seen twice.
    Fixture f("reload");
    f.emit(MintOp::kLoad, f.reg(arm64::kXn(0), 8), f.constant(0x4000, 8), Varnode::invalid());
    f.emit(MintOp::kLoad, f.reg(arm64::kXn(1), 8), f.constant(0x4000, 8), Varnode::invalid());
    f.ret();
    IrFunction ir = f.finish();
    normalizeRegisterAccesses(&ir);
    IrSimplifyStats stats;
    expect(simplifyIr(&ir, &stats).ok(), "reload fixture simplifies");
    DecompileResult decompiled;
    expect(decompileIr(ir, &decompiled).ok(), "reload fixture decompiles");
    const size_t occurrences = static_cast<size_t>(std::count(decompiled.cSource.begin(),
        decompiled.cSource.end(), '*'));
    expect(occurrences >= 2, "both loads survive emission");
    // Uninitialized global: never stored, so nothing may be claimed for it.
    MemoryAnalysis memory;
    SsaFunction ssa;
    expect(buildSsa(ir, &ssa).ok(), "reload fixture builds SSA");
    expect(analyzeMemory(ssa, &memory).ok() &&
               absoluteLoad(memory, 0x4000)->reachingStore == kNoValue,
           "uninitialized global has no reaching store");
}

// ---------------------------------------------------------------- driver

void differential() {
    unsigned known = 0, unknown = 0, compiled = 0;
    for (const Case& test : cases()) {
        const IrFunction raw = build(test);
        expect(raw.verify().empty(), test.label + ": raw IR verifies");
        InterpValue rawValue, transformedValue;
        if (!execute(raw, test, &rawValue)) continue;
        // The oracle: the untransformed machine code against the expected value.
        if (test.expected.known) {
            ++known;
            const bool matches = rawValue.concreteLike() && rawValue.bits == test.expected.bits;
            if (!expect(matches, test.label + ": raw execution matches the oracle")) {
                std::cerr << "  expected " << test.expected.bits << " got "
                          << rawValue.toString() << '\n';
            }
        } else {
            ++unknown;
            expect(rawValue.isUnknown(), test.label + ": trapping case is unknown, not a value");
        }

        // The same fixture after every optimization the production pipeline runs.
        IrFunction transformed = raw;
        normalizeRegisterAccesses(&transformed);
        IrSimplifyStats simplify;
        expect(simplifyIr(&transformed, &simplify).ok(), test.label + ": simplification succeeds");
        expect(transformed.verify().empty(), test.label + ": optimized IR verifies");
        if (!execute(transformed, test, &transformedValue)) continue;
        expect(same(rawValue, transformedValue), test.label + ": optimized IR agrees with raw IR");

        // The emitted C executes to the same value, and only the cases with a
        // total machine result can be executed at all.
        DecompileResult decompiled;
        if (!expect(decompileIr(raw, &decompiled).ok() &&
                        decompiled.report.status == DecompileStatus::kComplete,
                    test.label + ": raw IR decompiles completely")) continue;
        if (!test.expected.known) {
            expect(decompiled.cSource.find("op_") == std::string::npos,
                   test.label + ": total operations emit no unnamed helper");
            continue;
        }
        ++compiled;
        // x0 is the destination (an unused input here), x1/x2 are the operands.
        recordC(decompiled.cSource, test.label, test.expected.bits,
                {0, masked(test.a, test.aWidth), masked(test.b, test.bWidth), 0});
    }
    std::cout << checks << " checks, " << known << " oracle cases, " << unknown
              << " trapping cases, " << compiled << " compiled cases\n";
}

}  // namespace

int main(int argc, char** argv) {
    differential();
    wideDivide();
    barriers();
    narrowOverlap();
    repeatedLoads();
    writeC(argc > 1 ? argv[1] : "optimization-soundness-cases.c");
    if (checks == 0) {
        std::cerr << "no checks ran\n";
        return 1;
    }
    if (failures != 0) {
        std::cerr << failures << " of " << checks << " checks failed\n";
        return 1;
    }
    return 0;
}
