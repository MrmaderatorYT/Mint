// Methods of a DEX file: how each instruction is read, listed and lifted, and what its operations compute.
// The code units are written by hand, and the expected numbers follow the rules of Java.
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <functional>
#include <iostream>
#include <limits>
#include <string>
#include <unistd.h>
#include <vector>

#include <zlib.h>

#include "mint/decompile/decompiler.h"
#include "mint/interp/executor.h"
#include "mint/ir/lifter_dalvik.h"
#include "mint/loader/dex_code.h"
#include "mint/session.h"

using namespace mint;
namespace {

using Code = std::vector<u16>;

unsigned checks = 0, failures = 0;
void check(bool yes, const std::string& label) {
    ++checks;
    if (!yes && ++failures <= 40) std::cerr << "FAIL " << label << '\n';
}
void same(const std::string& have, const std::string& want, const std::string& label) {
    check(have == want, label + ": " + have + " instead of " + want);
}

/// The length of the instruction with every opcode, from the description of the format.
unsigned lengthOf(unsigned op) {
    const auto in = [op](std::initializer_list<std::pair<unsigned, unsigned>> ranges) {
        for (const auto& [first, last] : ranges) if (op >= first && op <= last) return true;
        return false;
    };
    if (in({{0x18, 0x18}})) return 5;
    if (in({{0xfa, 0xfb}})) return 4;
    if (in({{0x03, 0x03}, {0x06, 0x06}, {0x09, 0x09}, {0x14, 0x14}, {0x17, 0x17}, {0x1b, 0x1b}, {0x24, 0x26}, {0x2a, 0x2c}, {0x6e, 0x72}, {0x74, 0x78}, {0xfc, 0xfd}})) return 3;
    if (in({{0x02, 0x02}, {0x05, 0x05}, {0x08, 0x08}, {0x13, 0x13}, {0x15, 0x16}, {0x19, 0x1a}, {0x1c, 0x1c}, {0x1f, 0x20}, {0x22, 0x23},
            {0x29, 0x29}, {0x2d, 0x3d}, {0x44, 0x6d}, {0x90, 0xaf}, {0xd0, 0xe2}, {0xfe, 0xff}})) return 2;
    return 1;
}

void lengths() {
    for (unsigned op = 0; op < 256; ++op) {
        const unsigned want = lengthOf(op);
        const std::string label = "opcode " + std::to_string(op);
        Code code(want, 0);
        code[0] = static_cast<u16>(op);
        DexInstruction found;
        check(dexInstructionAt(code, 0, &found) && found.units == want && found.opcode == op, label + " has its length");
        check(dexInstructionCount(code) == 1, label + " counts once");
        for (unsigned less = 1; less < want; ++less) {
            check(!dexInstructionAt(Code(code.begin(), code.begin() + less), 0, &found), label + " does not fit into " + std::to_string(less));
            check(dexInstructionCount(Code(code.begin(), code.begin() + less)) == 1, label + " counts once when it is cut");
        }
        check(!dexInstructionAt(code, want, &found), label + " is the last one");
    }
}

/// One instruction of every layout, behind three units that do nothing.
void texts() {
    const struct { Code code; const char* text; } rows[] = {
        {{0x000e}, "return-void"},
        {{0x2101}, "move v1, v2"},
        {{0xf012}, "const/4 v0, #-1"},
        {{0x7312}, "const/4 v3, #7"},
        {{0x050a}, "move-result v5"},
        {{0xfd28}, "goto 0xd0300000"},
        {{0x0029, 0xfffe}, "goto/16 0xd0300002"},
        {{0x002a, 0x0001, 0x0000}, "goto/32 0xd0300008"},
        {{0x002a, 0xfffb, 0xffff}, "goto/32 ?"},
        {{0x0902, 0x0134}, "move/from16 v9, v308"},
        {{0x0003, 0x0134, 0xffff}, "move/16 v308, v65535"},
        {{0x043a, 0x0010}, "if-ltz v4, 0xd0300026"},
        {{0x5435, 0xffff}, "if-ge v4, v5, 0xd0300004"},
        {{0x0213, 0x8000}, "const/16 v2, #-32768"},
        {{0x0215, 0x8000}, "const/high16 v2, #-2147483648"},
        {{0x0219, 0x3ff0}, "const-wide/high16 v2, #4607182418800017408"},
        {{0x0214, 0x5678, 0x1234}, "const v2, #305419896"},
        {{0x0217, 0xffff, 0xffff}, "const-wide/32 v2, #-1"},
        {{0x0218, 0xdef0, 0x9abc, 0x5678, 0x1234}, "const-wide v2, #1311768467463790320"},
        {{0x021a, 0x0011}, "const-string v2, string@17"},
        {{0x021b, 0x0011, 0x0001}, "const-string/jumbo v2, string@65553"},
        {{0x3223, 0x0007}, "new-array v2, v3, type@7"},
        {{0x0290, 0x0403}, "add-int v2, v3, v4"},
        {{0x32d1, 0xff9c}, "rsub-int v2, v3, #-100"},
        {{0x02e2, 0x1f03}, "ushr-int/lit8 v2, v3, #31"},
        {{0x3252, 0x0007}, "iget v2, v3, field@7"},
        {{0x306e, 0x0005, 0x0321}, "invoke-virtual {v1, v2, v3}, method@5"},
        {{0x5471, 0x0005, 0x3210}, "invoke-static {v0, v1, v2, v3, v4}, method@5"},
        {{0x0070, 0x0005, 0x0000}, "invoke-direct {}, method@5"},
        {{0x0377, 0x0005, 0x0100}, "invoke-static/range {v256, v257, v258}, method@5"},
        {{0x20fa, 0x0005, 0x0021, 0x0009}, "invoke-polymorphic {v1, v2}, method@5"},
        {{0x02fb, 0x0005, 0x0010, 0x0009}, "invoke-polymorphic/range {v16, v17}, method@5"},
        {{0x10fc, 0x0005, 0x0001}, "invoke-custom {v1}, call_site@5"},
        {{0x01fe, 0x0005}, "const-method-handle v1, method_handle@5"},
        {{0x01ff, 0x0005}, "const-method-type v1, proto@5"},
        {{0x003e}, "op_3e"},
        {{0x0200, 0x0001, 7, 0, 3, 0}, "sparse-switch-data, 6 units"},
        {{0x0300, 0x0001, 0x0003, 0x0000, 0x0201, 0x0003}, "array-data, 6 units"},
    };
    for (const auto& row : rows) {
        Code code{0, 0, 0};
        code.insert(code.end(), row.code.begin(), row.code.end());
        DexInstruction found;
        check(dexInstructionAt(code, 3, &found), std::string("there is ") + row.text);
        same(dexInstructionText(found, 3), row.text, "text");
        check(found.units == row.code.size(), std::string("length of ") + row.text);
    }
}

Status liftedBy(const Code& code, IrFunction* ir) {
    DexMethod method;
    method.index = 3;
    method.classDescriptor = "LTest;";
    method.name = "run";
    method.registersSize = 8;
    method.code = code;
    return liftDalvik(method, ir);
}

/// The IR of code that is right in every way.
IrFunction lifted(const Code& code, const std::string& label) {
    IrFunction ir;
    const Status status = liftedBy(code, &ir);
    check(status.ok(), label + " is lifted: " + status.message());
    const auto problems = ir.verify();
    check(problems.empty(), label + " is right" + (problems.empty() ? "" : ": " + problems.front()));
    return ir;
}

std::string text(const Code& code, const std::string& label) {
    IrFunction ir = lifted(code, label);
    DecompileResult result;
    const Status status = decompileIr(ir, &result, [](Address at) { return "method_" + std::to_string((at - 0xd0000000) >> 20); });
    check(status.ok(), label + " has a text: " + status.message());
    return result.cSource;
}
void has(const std::string& where, const std::string& what, const std::string& label) { check(where.find(what) != std::string::npos, label + " has `" + what + "` in\n" + where); }
void hasNot(const std::string& where, const std::string& what, const std::string& label) { check(where.find(what) == std::string::npos, label + " has no `" + what + "` in\n" + where); }

/// Every opcode in front of `return-void`. Branches lead to the instruction behind them.
void everyOpcode() {
    for (unsigned op = 0; op < 256; ++op) {
        Code code(lengthOf(op), 0);
        code[0] = static_cast<u16>(op | 0x2100);
        if (op == 0) code[0] = 0;
        const bool branch = (op >= 0x28 && op <= 0x2a) || (op >= 0x32 && op <= 0x3d);
        if (branch && op == 0x28) code[0] = static_cast<u16>(op | 0x0100);
        else if (branch) code[1] = static_cast<u16>(code.size());
        code.push_back(0x000e);
        const std::string label = "opcode " + std::to_string(op);
        const IrFunction ir = lifted(code, label);
        check(!ir.insns.empty() && (ir.insns.back().op == MintOp::kReturn || ir.insns.back().op == MintOp::kTrap), label + " comes to an end");
        check(ir.machineInsnCount == (ir.insns.back().op == MintOp::kTrap || (op >= 0x0e && op <= 0x11) ? 1u : 2u), label + " is counted");
        check(!text(code, label).empty(), label + " has a text");
    }
}

/// The registers of a method after it has run.
struct Run {
    bool returned = false;
    std::vector<u64> registers;
};
Run run(const Code& code, const std::vector<u64>& before, const std::string& label) {
    IrFunction ir = lifted(code, label);
    InterpState state(Arch::kDalvik);
    for (size_t n = 0; n < before.size(); ++n) state.setRegister(n * 8, before[n], 8);
    InterpOptions options;
    options.assumeDefaultFloatingPoint = true;
    InterpResult result;
    check(executeIr(ir, &state, options, &result).ok(), label + " runs");
    Run after{result.returned, {}};
    for (size_t n = 0; n < 8; ++n) {
        const InterpValue value = state.registerValue(n * 8, 8);
        after.registers.push_back(value.concreteLike() ? value.bits : 0xbad0bad0bad0bad0ull);
    }
    return after;
}

u64 low(i64 value) { return static_cast<u32>(value); }
template <class T, class Bits> Bits bitsOf(T value) { Bits bits; std::memcpy(&bits, &value, sizeof(bits)); return bits; }

i64 whole(unsigned kind, i64 x, i64 y, bool isLong) {
    const unsigned count = static_cast<unsigned>(y) & (isLong ? 63 : 31);
    const u64 a = static_cast<u64>(x), b = static_cast<u64>(y);
    switch (kind) {
        case 0: return static_cast<i64>(a + b);
        case 1: return static_cast<i64>(a - b);
        case 2: return static_cast<i64>(a * b);
        case 3: return y == -1 ? static_cast<i64>(0 - a) : x / y;
        case 4: return y == -1 ? 0 : x % y;
        case 5: return x & y;
        case 6: return x | y;
        case 7: return x ^ y;
        case 8: return static_cast<i64>(a << count);
        case 9: return x >> count;
        default: return isLong ? static_cast<i64>(a >> count) : static_cast<i64>(static_cast<u32>(x) >> count);
    }
}

void arithmetic() {
    const std::vector<i64> numbers{0, 1, -1, 7, -9, 31, 100, 0x7fffffff, -0x80000000ll, 0x12345678};
    const std::vector<i64> longs{0, 1, -1, 7, -9, 63, 0x123456789abcdefll, std::numeric_limits<i64>::max(), std::numeric_limits<i64>::min()};
    for (unsigned kind = 0; kind < 11; ++kind) {
        const std::string label = "operation " + std::to_string(kind);
        for (i64 x : numbers) for (i64 y : numbers) {
            if ((kind == 3 || kind == 4) && y == 0) continue;
            const u64 want = low(whole(kind, x, y, false));
            check(run({static_cast<u16>(0x0090 + kind), 0x0201, 0x000e}, {9, low(x), low(y)}, label).registers[0] == want, label + " on three registers");
            check(run({static_cast<u16>(0x21b0 + kind), 0x000e}, {9, low(x), low(y)}, label).registers[1] == want, label + " on two registers");
            if (y == static_cast<i16>(y) && kind < 8) {
                const i64 number = kind == 1 ? whole(1, y, x, false) : whole(kind, x, y, false);
                check(run({static_cast<u16>(0x10d0 + kind), static_cast<u16>(y), 0x000e}, {9, low(x)}, label).registers[0] == low(number), label + " with a number of 16 bits");
            }
            if (y == static_cast<i8>(y)) {
                const i64 number = kind == 1 ? whole(1, y, x, false) : whole(kind, x, y, false);
                check(run({static_cast<u16>(0x00d8 + kind), static_cast<u16>((y & 255) << 8 | 1), 0x000e}, {9, low(x)}, label).registers[0] == low(number), label + " with a number of 8 bits");
            }
        }
        // A `long` lies in two registers, and the first one names it. The count of a shift is an `int`.
        for (i64 x : longs) for (i64 y : longs) {
            if ((kind == 3 || kind == 4) && (y == 0 || (y == -1 && x == std::numeric_limits<i64>::min()))) continue;  // The IR leaves an overflow open.
            const u64 right = kind < 8 ? static_cast<u64>(y) : low(y), want = static_cast<u64>(whole(kind, x, y, true));
            check(run({static_cast<u16>(0x009b + kind), 0x0402, 0x000e}, {9, 9, static_cast<u64>(x), 9, right}, label).registers[0] == want, label + " on longs");
            check(run({static_cast<u16>(0x42bb + kind), 0x000e}, {9, 9, static_cast<u64>(x), 9, right}, label).registers[2] == want, label + " on two longs");
        }
    }
    for (i64 x : longs) {
        const u64 bits = static_cast<u64>(x), word = low(x);
        const i32 number = static_cast<i32>(x);
        const auto one = [&](u16 op, u64 from) { return run({static_cast<u16>(0x1000 | op), 0x000e}, {9, from}, "opcode " + std::to_string(op)).registers[0]; };
        check(one(0x7b, word) == low(static_cast<i64>(0 - bits)), "neg-int");
        check(one(0x7c, word) == low(~x), "not-int");
        check(one(0x7d, bits) == 0 - bits, "neg-long");
        check(one(0x7e, bits) == ~bits, "not-long");
        check(one(0x81, word) == static_cast<u64>(static_cast<i64>(number)), "int-to-long");
        check(one(0x84, bits) == word, "long-to-int");
        check(one(0x8d, word) == low(static_cast<i8>(x)), "int-to-byte");
        check(one(0x8e, word) == static_cast<u16>(x), "int-to-char");
        check(one(0x8f, word) == low(static_cast<i16>(x)), "int-to-short");
        for (i64 y : longs) check(run({0x0031, 0x0402, 0x000e}, {9, 9, bits, 9, static_cast<u64>(y)}, "cmp-long").registers[0] == low(x < y ? -1 : x > y), "cmp-long");
    }
    const std::vector<double> reals{0.0, 1.5, -2.25, 1e30, std::numeric_limits<double>::quiet_NaN()};
    for (double x : reals) for (double y : reals) {
        const float s = static_cast<float>(x), t = static_cast<float>(y);
        const std::vector<u64> wide{9, 9, bitsOf<double, u64>(x), 9, bitsOf<double, u64>(y)}, narrow{9, 9, bitsOf<float, u32>(s), 9, bitsOf<float, u32>(t)};
        const bool none = std::isnan(x) || std::isnan(y);
        const auto order = [&](i64 otherwise) { return low(none ? otherwise : x < y ? -1 : x > y); };
        check(run({0x002d, 0x0402, 0x000e}, narrow, "cmpl-float").registers[0] == order(-1), "cmpl-float");
        check(run({0x002e, 0x0402, 0x000e}, narrow, "cmpg-float").registers[0] == order(1), "cmpg-float");
        check(run({0x002f, 0x0402, 0x000e}, wide, "cmpl-double").registers[0] == order(-1), "cmpl-double");
        check(run({0x0030, 0x0402, 0x000e}, wide, "cmpg-double").registers[0] == order(1), "cmpg-double");
        const double results[] = {x + y, x - y, x * y, x / y};
        const float small[] = {s + t, s - t, s * t, s / t};
        for (u16 kind = 0; kind < 4; ++kind) {
            if (std::isnan(results[kind])) continue;  // Which of the numbers that are none comes out is open.
            const std::string label = "real operation " + std::to_string(kind);
            check(run({static_cast<u16>(0x00ab + kind), 0x0402, 0x000e}, wide, label).registers[0] == bitsOf<double, u64>(results[kind]), label + " on doubles");
            check(run({static_cast<u16>(0x42cb + kind), 0x000e}, wide, label).registers[2] == bitsOf<double, u64>(results[kind]), label + " on two doubles");
            check(run({static_cast<u16>(0x00a6 + kind), 0x0402, 0x000e}, narrow, label).registers[0] == bitsOf<float, u32>(small[kind]), label + " on floats");
            check(run({static_cast<u16>(0x42c6 + kind), 0x000e}, narrow, label).registers[2] == bitsOf<float, u32>(small[kind]), label + " on two floats");
        }
    }
    const struct { Code code; u64 want; } constants[] = {
        {{0xf012}, 0xffffffff}, {{0x7012}, 7}, {{0x0013, 0x8000}, 0xffff8000}, {{0x0014, 0x5678, 0x9234}, 0x92345678}, {{0x0015, 0x4040}, 0x40400000},
        {{0x0016, 0x8000}, 0xffffffffffff8000}, {{0x0017, 0x0000, 0x8000}, 0xffffffff80000000}, {{0x0018, 1, 2, 3, 4}, 0x0004000300020001}, {{0x0019, 0x3ff0}, 0x3ff0000000000000},
        {{0x1001}, 5}, {{0x0002, 1}, 5}, {{0x0003, 0, 1}, 5}, {{0x1004}, 5}, {{0x0005, 1}, 5}, {{0x0006, 0, 1}, 5}, {{0x1007}, 5}, {{0x0008, 1}, 5}, {{0x0009, 0, 1}, 5},
    };
    for (const auto& row : constants) {
        Code code = row.code;
        code.push_back(0x000e);
        check(run(code, {9, 5}, "constant").registers[0] == row.want, "opcode " + std::to_string(row.code[0] & 255) + " sets its register");
    }
}

void flow() {
    // if-xx v0, v1 (or v0 against zero): v2 becomes 1 when it does not branch and 2 when it does.
    const std::vector<i64> numbers{0, 1, -1, 0x7fffffff, -0x80000000ll};
    const std::function<bool(i64, i64)> tests[] = {[](i64 x, i64 y) { return x == y; }, [](i64 x, i64 y) { return x != y; }, [](i64 x, i64 y) { return x < y; },
                                                   [](i64 x, i64 y) { return x >= y; }, [](i64 x, i64 y) { return x > y; }, [](i64 x, i64 y) { return x <= y; }};
    for (u16 kind = 0; kind < 6; ++kind) for (i64 x : numbers) for (i64 y : numbers) {
        const std::string label = "test " + std::to_string(kind);
        const Run two = run({static_cast<u16>(0x1032 + kind), 4, 0x1212, 0x000e, 0x2212, 0x000e}, {low(x), low(y)}, label);
        check(two.returned && two.registers[2] == (tests[kind](x, y) ? 2 : 1), label + " of two registers");
        if (y != 0) continue;
        const Run zero = run({static_cast<u16>(0x0038 + kind), 4, 0x1212, 0x000e, 0x2212, 0x000e}, {low(x)}, label);
        check(zero.returned && zero.registers[2] == (tests[kind](x, 0) ? 2 : 1), label + " of a register and zero");
    }
    // for (v2 = 0; v0 > 0; --v0) v2 += v0;
    check(run({0x0212, 0x003d, 6, 0x02b0, 0x00d8, 0xff00, 0xfb28, 0x000e}, {10}, "loop").registers[2] == 55, "a loop is followed");
    check(run({0x0029, 4, 0x1012, 0x000e, 0x002a, 0xfffe, 0xffff}, {9}, "far branches").registers[0] == 1, "the long branches are followed");

    // packed-switch v0: 5, 6 and 7. sparse-switch v0: -3 and 70000.
    const Code packed{0x002b, 14, 0, 0xf112, 0x000e, 0x1112, 0x000e, 0x2112, 0x000e, 0x3112, 0x000e, 0, 0, 0, 0x0100, 3, 5, 0, 5, 0, 7, 0, 9, 0};
    const Code sparse{0x002c, 10, 0, 0xf112, 0x000e, 0x1112, 0x000e, 0x2112, 0x000e, 0, 0x0200, 2, 0xfffd, 0xffff, 0x1170, 1, 5, 0, 7, 0};
    for (i64 n : {-1, 4, 5, 6, 7, 8}) check(run(packed, {low(n)}, "packed-switch").registers[1] == low(n >= 5 && n <= 7 ? n - 4 : -1), "packed-switch of " + std::to_string(n));
    for (i64 n : {-4, -3, 0, 70000, 70001}) check(run(sparse, {low(n)}, "sparse-switch").registers[1] == low(n == -3 ? 1 : n == 70000 ? 2 : -1), "sparse-switch of " + std::to_string(n));
    const std::string ways = text(packed, "packed-switch");
    has(ways, "0x5", "packed-switch");
    has(ways, "0x7", "packed-switch");
    hasNot(ways, "unmodelled", "packed-switch");

    // A table that is cut, one of the other kind, and one with a way out of the code stay instructions without a model.
    Code cut = packed;
    cut.resize(cut.size() - 1);
    Code other = packed;
    other[14] = 0x0200;
    for (const Code& code : {cut, other}) has(text(code, "damaged switch"), "(packed-switch)", "damaged switch");
    other = sparse;
    other[10] = 0x0100;
    has(text(other, "damaged switch"), "(sparse-switch)", "damaged switch");
    Code outside = packed;
    outside[18] = 100;
    has(text(outside, "switch that leaves"), "(packed-switch)", "switch that leaves");
    // A switch can have more ways than there is room for in a text.
    Code large{0x002b, 5, 0, 0x000e, 0, 0x0100, 300, 0, 0};
    for (unsigned n = 0; n < 300; ++n) large.insert(large.end(), {3, 0});
    check(lifted(large, "large switch").insns.size() == 2, "a switch with 300 ways stays an instruction");

    // Branches that lead nowhere are an error.
    IrFunction ir;
    for (const Code& code : std::initializer_list<Code>{{0x0028 | 0x0700, 0x000e}, {0xff28}, {0x0029, 0x8000}, {0x0029}, {0x002a, 1}, {0x0038, 1, 0x000e}, {0x0032}})
        check(!liftedBy(code, &ir).ok(), "opcode " + std::to_string(code[0] & 255) + " without a target is refused");
    check(!liftedBy({0x0018, 1, 2}, &ir).ok(), "an instruction that is cut is refused");
    check(liftedBy({}, &ir).ok() && ir.insns.empty(), "a method without code has no IR");
    // The code can end without a return. Then nobody knows what comes next.
    const IrFunction open = lifted({0x1012, 0x0018, 1, 2}, "open end");
    check(open.blocks.back().successors.empty() && open.machineInsnCount == 1, "code that is cut ends there");
    // The same in front of data, although a branch leads to the code behind it.
    const auto exits = [](const IrFunction& of, u32 unit) {
        for (const IrBlock& block : of.blocks) if (block.start == dexCodeAddress(3, unit) && block.insnCount != 0) return block.successors.size();
        return size_t{99};
    };
    const IrFunction gap = lifted({0x0038, 7, 0x1112, 0x0300, 1, 0, 0, 0x000e}, "data behind code");
    check(exits(gap, 0) == 2 && exits(gap, 2) == 0, "code does not go on into data");
    check(exits(lifted({0x0038, 2, 0x000e}, "one place"), 0) == 1, "a test with one place for both ways has one way");

    // A handler of exceptions is not reached by a branch. The rest of the method stays.
    const std::string handled = text({0x1071, 5, 0, 0x000a, 0x000f, 0x000d, 0xf012, 0x000f}, "handler");
    has(handled, "such as an exception handler", "handler");
    has(handled, "method_5", "handler");
    hasNot(handled, "0xffffffff", "handler");
    hasNot(text({0x000e, 0x0000}, "padding"), "such as an exception handler", "padding");
}

void results() {
    IrFunction native = lifted({0x000e}, "return-void");
    native.arch = Arch::kAArch64;
    check(!native.verify().empty(), "native code returns to an address");
    const std::string nothing = text({0x000e}, "return-void");
    has(nothing, "void LTest___run(void)", "return-void");
    has(nothing, "    return;\n", "return-void");
    const std::string number = text({0x5012, 0x000f}, "return");
    hasNot(number, "void LTest___run", "return");
    has(number, "return 0x5;", "return");
    has(text({0x0018, 1, 2, 3, 4, 0x0010}, "return-wide"), "return 0x4000300020001;", "return-wide");
    has(text({0x0011}, "return-object"), "return in_v0;", "return-object");
    has(text({0x000f}, "return"), "(uint32_t)in_v0;", "return");  // An `int` is the lower half of its register.
    has(text({0x0014, 0x0001, 0x8000, 0x000f}, "a negative number"), "return 0x80000001;", "a negative number");
    // What a call leaves is the result only where the code says so.
    const std::string last = text({0x0071, 7, 0, 0x000e}, "a call at the end");
    has(last, "void LTest___run(void)", "a call at the end");
    has(last, "method_7", "a call at the end");
    const std::string passed = text({0x0071, 7, 0, 0x010a, 0x0113, 9, 0x0071, 8, 0, 0x000a, 0x000f}, "two calls");
    hasNot(passed, "void LTest___run", "two calls");
    check(passed.find("method_7") < passed.find("method_8"), "calls keep their order");
    const std::string sum = text({0x0071, 7, 0, 0x010a, 0x0071, 8, 0, 0x000a, 0x0090, 0x0001, 0x000f}, "a sum of two results");
    has(sum, "(uint32_t)v0_result + (uint32_t)v8_result;", "a sum of two results");
    hasNot(sum, "in_result", "a sum of two results");
    // The registers of a method are its own: a call and an instruction without a model leave them alone.
    const std::string kept = text({0x5012, 0x0071, 7, 0, 0x011a, 3, 0x1159, 4, 0x000f}, "kept register");
    has(kept, "return 0x5;", "kept register");
    has(kept, "(const-string)", "kept register");
    // So does what only reads its register: stores, locks, the check of a type and the filling of an array.
    const auto five = [&](unsigned op, u16 unit) {
        Code code{0x5012, static_cast<u16>(op)};
        code.resize(1 + lengthOf(op), unit);
        code.push_back(0x000f);
        return text(code, "opcode " + std::to_string(op)).find("return 0x5;") != std::string::npos;
    };
    for (unsigned op = 0x1c; op < 0x6e; ++op) {
        if (op > 0x26 && op < 0x44) continue;
        const bool reads = (op >= 0x1d && op <= 0x1f) || (op >= 0x24 && op <= 0x26) || (op >= 0x4b && op <= 0x51) || (op >= 0x59 && op <= 0x5f) || op >= 0x67;
        check(five(op, 1) == reads, "opcode " + std::to_string(op) + (reads ? " leaves its register alone" : " writes its register"));
    }
    // The rest of a division of numbers with a point has no operation in the IR.
    for (const auto& [op, name] : {std::pair<u16, const char*>{0xaa, "(rem-float)"}, {0xaf, "(rem-double)"}, {0xca, "(rem-float/2addr)"}, {0xcf, "(rem-double/2addr)"}}) {
        Code code{op};
        if (op < 0xb0) code.push_back(0x0201);
        code.push_back(0x000f);
        has(text(code, name), name, name);
    }
    has(text({0x001a, 3, 0x0011}, "a text"), "op_undefined()", "a text");
    const std::string array = text({0x1024, 3, 1, 0x000c, 0x0011}, "filled-new-array");
    has(array, "op_undefined()", "filled-new-array");
    hasNot(array, "in_result", "filled-new-array");
    has(text({0x0027}, "throw"), "op_trap()", "throw");
    has(text({0x003e, 0x5012, 0x000f}, "an opcode without a meaning"), "op_trap()", "an opcode without a meaning");
    // Registers behind the first 256.
    has(text({0x0214, 9, 0, 0x0003, 0xffff, 0x0002, 0x0502, 0xffff, 0x050f}, "far register"), "return 0x9;", "far register");
}

/// Any code can stand in a file. It is read inside of its bounds, and what is lifted is right.
void anyCode() {
    u64 state = 0x9e3779b97f4a7c15ull;
    const auto next = [&](u64 below) { state ^= state << 13; state ^= state >> 7; state ^= state << 17; return state % below; };
    unsigned liftedOnes = 0;
    for (unsigned round = 0; round < 20000; ++round) {
        Code code;
        while (code.size() < 2 + round % 23) {
            const unsigned op = static_cast<unsigned>(next(8) == 0 ? 0x2b + next(2) : next(256));
            code.push_back(static_cast<u16>(op | next(256) << 8));
            // Small numbers lead to places inside of the method, and some of them start the data of a switch.
            for (unsigned n = 1; n < lengthOf(op); ++n) code.push_back(static_cast<u16>(next(4) == 0 ? next(65536) : n == 1 ? next(24) - 8 : 0));
            if (next(16) == 0) for (u64 unit : {(1 + next(3)) << 8, next(4), next(3), u64{0}, next(12), u64{0}}) code.push_back(static_cast<u16>(unit));
        }
        const std::string label = "code " + std::to_string(round);
        u64 units = 0;
        size_t count = 0;
        DexInstruction found;
        for (; units < code.size() && dexInstructionAt(code, static_cast<u32>(units), &found); units += found.units, ++count) {
            if (found.units == 0) break;
            std::vector<std::pair<i32, u32>> ways;
            if (dexSwitchCases(code, static_cast<u32>(units), found, &ways)) for (const auto& [value, target] : ways) if (target >= code.size()) units = ~u64{0} >> 1;
            if (dexInstructionText(found, 3).empty()) units = ~u64{0} >> 1;
        }
        check(units <= code.size() && dexInstructionCount(code) == count + (units < code.size()), label + " is read to its end");
        IrFunction ir;
        if (!liftedBy(code, &ir).ok()) continue;
        ++liftedOnes;
        const auto problems = ir.verify();
        check(problems.empty(), label + " is right" + (problems.empty() ? "" : ": " + problems.front()));
        if (round % 8 != 0) continue;
        DecompileResult result;
        const Status status = decompileIr(ir, &result);
        check(status.ok(), label + " has a text: " + status.message());
    }
    check(liftedOnes > 4000, "enough of the code is lifted: " + std::to_string(liftedOnes));
}

// --- A file ---------------------------------------------------------------------------------------------------------

struct Bytes {
    std::vector<u8> data;
    void put(u64 value, unsigned size) { for (unsigned n = 0; n < size; ++n) data.push_back(static_cast<u8>(value >> 8 * n)); }
    void set(size_t at, u32 value) { for (unsigned n = 0; n < 4; ++n) data[at + n] = static_cast<u8>(value >> 8 * n); }
    void uleb(u32 value) { for (; value > 127; value >>= 7) data.push_back(static_cast<u8>(value | 128)); data.push_back(static_cast<u8>(value)); }
    void align() { while (data.size() % 4 != 0) data.push_back(0); }
    u32 size() const { return static_cast<u32>(data.size()); }
};

/// A file with one class and one method for each piece of code. Method n is called `names[n]`.
std::vector<u8> dexFile(const std::vector<std::string>& texts, const std::vector<std::string>& names, const std::vector<Code>& code) {
    std::vector<std::string> strings{"LTest;", "V"};
    strings.insert(strings.end(), names.begin(), names.end());
    strings.insert(strings.end(), texts.begin(), texts.end());
    Bytes file;
    file.data.assign(112, 0);
    std::memcpy(file.data.data(), "dex\n035", 8);
    const auto table = [&](size_t header, size_t count, unsigned size) {
        file.set(header, static_cast<u32>(count));
        file.set(header + 4, count ? file.size() : 0);
        const u32 at = file.size();
        file.data.resize(file.data.size() + count * size, 0);
        return at;
    };
    const u32 stringIds = table(56, strings.size(), 4), typeIds = table(64, 2, 4), protoIds = table(72, 1, 12);
    table(80, 0, 8);
    const u32 methodIds = table(88, names.size(), 8), classes = table(96, 1, 32);
    file.set(typeIds, 0);
    file.set(typeIds + 4, 1);
    file.set(protoIds, 1);
    file.set(protoIds + 4, 1);
    for (u32 n = 0; n < names.size(); ++n) file.set(methodIds + n * 8 + 4, 2 + n);
    for (u32 n = 0; n < strings.size(); ++n) {
        file.set(stringIds + n * 4, file.size());
        file.uleb(static_cast<u32>(strings[n].size()));
        file.data.insert(file.data.end(), strings[n].begin(), strings[n].end());
        file.data.push_back(0);
    }
    std::vector<u32> at;
    for (const Code& units : code) {
        if (units.empty()) { at.push_back(0); continue; }  // An abstract method.
        file.align();
        at.push_back(file.size());
        file.put(8, 2); file.put(0, 2); file.put(0, 2); file.put(0, 2); file.put(0, 4); file.put(units.size(), 4);
        for (u16 unit : units) file.put(unit, 2);
    }
    file.set(classes, 0);
    file.set(classes + 24, file.size());
    file.uleb(0); file.uleb(0); file.uleb(static_cast<u32>(code.size())); file.uleb(0);
    for (u32 n = 0; n < code.size(); ++n) { file.uleb(n != 0); file.uleb(9); file.uleb(at[n]); }
    file.set(32, file.size());
    file.set(36, 112);
    file.set(40, 0x12345678);
    file.set(8, static_cast<u32>(adler32(1, file.data.data() + 12, static_cast<uInt>(file.data.size() - 12))));
    return file.data;
}

void listing() {
    const std::vector<std::string> names{"first", "second", "empty", "choice"};
    // Strings 0 and 1 are the class and `V`, then come the names of the methods.
    const std::vector<std::string> texts{"a \"text\"\nin two lines", "Привіт", "\xed\xa0\xbd\xed\xb0\x88\x01"};
    const Code first{0x001a, 6, 0x0038, 6, 0x1071, 1, 0, 0x0128, 0x000e, 0x0018, 1};
    const Code second{0x001a, 7, 0x0013, 0x0100, 0x001b, 99, 0, 0x0070, 2, 0, 0x001a, 8, 0x000e};
    // A switch, and a handler that no branch leads to.
    const Code choice{0x002b, 6, 0, 0x000e, 0x000d, 0x000e, 0x0100, 1, 5, 0, 3, 0};
    const std::vector<u8> bytes = dexFile(texts, names, {first, second, {}, choice});
    std::string path = (std::filesystem::temp_directory_path() / "mint-dalvik-XXXXXX").string();
    const int file = mkstemp(path.data());
    check(file >= 0 && write(file, bytes.data(), bytes.size()) == static_cast<ssize_t>(bytes.size()), "the file is written");
    close(file);
    Session session;
    const Status opened = session.openPath(path), analyzed = session.analyze();
    unlink(path.c_str());
    check(opened.ok() && analyzed.ok(), "the file is opened: " + opened.message());
    check(session.dex().methods().size() == 4 && session.dex().methods()[0].code == first, "the code is found");

    const auto shown = [](const std::vector<Session::ListingRow>& rows) {
        std::string all;
        for (const auto& row : rows) {
            char head[64];
            std::snprintf(head, sizeof(head), "%llx+%u f%u ", static_cast<unsigned long long>(row.address), row.size, static_cast<unsigned>(row.flow));
            all += head + row.text + (row.comment.empty() ? "" : " ; " + row.comment);
            if (row.target != kNoAddress) { std::snprintf(head, sizeof(head), " -> %llx", static_cast<unsigned long long>(row.target)); all += head; }
            all += '\n';
        }
        return all;
    };
    same(shown(session.programListing(0xd0000000, 100)),
         "d0000000+4 f0 const-string v0, string@6 ; \"a \\\"text\\\"\\nin two lines\"\n"
         "d0000004+4 f2 if-eqz v0, 0xd0000010 -> d0000010\n"
         "d0000008+6 f3 invoke-static {v0}, method@1 ; LTest;->second -> d0100000\n"
         "d000000e+2 f1 goto 0xd0000010 -> d0000010\n"
         "d0000010+2 f6 return-void\n"
         "d0000012+2 f8 .short 0x18\n"
         "d0000014+2 f0 move v0, v0\n", "listing");
    same(shown(session.programListing(0xd0100000, 100)),
         "d0100000+4 f0 const-string v0, string@7 ; \"Привіт\"\n"
         "d0100004+4 f0 const/16 v0, #256\n"
         "d0100008+6 f0 const-string/jumbo v0, string@99\n"
         "d010000e+6 f3 invoke-direct {}, method@2 ; LTest;->empty\n"
         "d0100014+4 f0 const-string v0, string@8 ; \"\\U0001f408\\u0001\"\n"
         "d0100018+2 f6 return-void\n", "listing of the second method");
    same(shown(session.programListing(0xd0300000, 100)),
         "d0300000+6 f10 packed-switch v0, 0xd030000c -> d030000c\n"
         "d0300006+2 f6 return-void\n"
         "d0300008+2 f0 move-exception v0\n"
         "d030000a+2 f6 return-void\n"
         "d030000c+12 f0 packed-switch-data, 6 units\n", "listing of a switch");
    // The app asks for one page after the other.
    std::string pages;
    for (Address at = 0xd0000000; at < 0xd0100000;) {
        const auto page = session.programListing(at, 2);
        if (page.empty()) break;
        pages += shown(page);
        at = page.back().address + page.back().size;
    }
    same(pages, shown(session.programListing(0xd0000000, 100)), "pages of the listing");
    // An address inside of an instruction shows that one.
    same(shown(session.programListing(0xd000000a, 1)), "d0000008+6 f3 invoke-static {v0}, method@1 ; LTest;->second -> d0100000\n", "inside of an instruction");
    check(session.programListing(0xd0200000, 10).empty() && session.programListing(0xd0400000, 10).empty() && session.programListing(0x1000, 10).empty(),
          "a method without code and addresses outside have no rows");
    const DecompileReport report = session.decompileReportFor(0xd0000000);
    has(report.cSource, "LTest___second", "a call in a file");
    has(report.cSource, "(const-string)", "a call in a file");
    const auto handlers = [](const DecompileReport& of) {
        return of.status == DecompileStatus::kPartial &&
            std::any_of(of.diagnostics.begin(), of.diagnostics.end(), [](const auto& note) { return note.reason == "Exception handlers are not shown"; });
    };
    check(handlers(session.decompileReportFor(0xd0300000)) && !handlers(session.decompileReportFor(0xd0100000)), "a method with a handler says that it is not shown");
}

}  // namespace

int main() {
    lengths();
    texts();
    everyOpcode();
    arithmetic();
    flow();
    results();
    anyCode();
    listing();
    std::cout << checks << " checks, " << failures << " failures\n";
    return failures == 0 ? 0 : 1;
}
