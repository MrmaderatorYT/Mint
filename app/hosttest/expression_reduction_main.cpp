// TYPE-02: the shorter pseudo-C computes what the machine code computes.
//
// Random pure computations are evaluated here, by code that shares nothing with the
// decompiler. Every value has to keep its bits through reduceForDisplay(), and the C
// written to the file named on the command line has to return the evaluated result.
#include <cstring>
#include <fstream>
#include <iostream>
#include <random>
#include <set>
#include <sstream>

#include "mint/decompile/decompiler.h"
#include "mint/ir/ir_simplify.h"
#include "mint/ir/registers.h"
#include "mint/ssa/ssa_builder.h"
#include "mint/ssa/ssa_reduce.h"

using namespace mint;
namespace {
unsigned checks = 0, failures = 0;
void require(bool value, const std::string& label, const std::string& detail = {}) {
    ++checks;
    if (!value && ++failures < 12) std::cerr << "FAIL: " << label << '\n' << detail << '\n';
}
u64 mask(unsigned bytes) { return bytes >= 8 ? ~u64{0} : (u64{1} << (bytes * 8)) - 1; }
i64 extend(u64 value, unsigned bytes) {
    const unsigned shift = 64 - bytes * 8;
    return static_cast<i64>(value << shift) >> shift;
}
using Wide = __int128;
double number(u64 bits, unsigned size) {
    if (size == 8) { double value; std::memcpy(&value, &bits, 8); return value; }
    float value; std::memcpy(&value, &bits, 4); return value;
}

/// Memory that the program cannot write, with a number of its own at every address.
constexpr u64 kFixed = 0x100000, kFixedSize = 0x1000;
u64 word(u64 address) { return (address ^ 0x5bd1e995) * 0x9e3779b97f4a7c15ull; }
bool fixedWord(u64 address, u8 size, u64* value) {
    if (address < kFixed || address >= kFixed + kFixedSize) return false;
    *value = word(address) & mask(size);
    return true;
}

bool evaluate(MintOp op, unsigned size, unsigned from, u64 a, u64 b, u64 c, u64* out) {
    const unsigned bits = size * 8;
    const Wide low = -(Wide(1) << (from * 8 - 1)), high = -low - 1;
    const Wide sum = Wide(extend(a, from)) + extend(b, from), difference = Wide(extend(a, from)) - extend(b, from);
    switch (op) {
        case MintOp::kCopy: case MintOp::kZeroExt: case MintOp::kTrunc: *out = a; break;
        case MintOp::kSignExt: *out = static_cast<u64>(extend(a, from)); break;
        case MintOp::kAdd: *out = a + b; break;
        case MintOp::kSub: *out = a - b; break;
        case MintOp::kMul: *out = a * b; break;
        case MintOp::kAnd: *out = a & b; break;
        case MintOp::kOr: *out = a | b; break;
        case MintOp::kXor: *out = a ^ b; break;
        case MintOp::kNot: *out = ~a; break;
        case MintOp::kNeg: *out = ~a + 1; break;
        case MintOp::kShl: *out = a << (b % bits); break;
        case MintOp::kShrU: *out = a >> (b % bits); break;
        case MintOp::kShrS: *out = static_cast<u64>(extend(a, size) >> (b % bits)); break;
        case MintOp::kEqual: *out = a == b; break;
        case MintOp::kNotEqual: *out = a != b; break;
        case MintOp::kLessU: case MintOp::kBorrowSub: *out = a < b; break;
        case MintOp::kLessEqU: *out = a <= b; break;
        case MintOp::kLessS: *out = extend(a, from) < extend(b, from); break;
        case MintOp::kLessEqS: *out = extend(a, from) <= extend(b, from); break;
        case MintOp::kCarryAdd: *out = ((a + b) & mask(from)) < a; break;
        case MintOp::kOverflowAdd: *out = sum < low || sum > high; break;
        case MintOp::kOverflowSub: *out = difference < low || difference > high; break;
        case MintOp::kSelect: *out = a ? b : c; break;
        case MintOp::kLoad: *out = word(a); break;
        case MintOp::kPopCount: *out = static_cast<u64>(__builtin_popcountll(a)); break;
        case MintOp::kFloatEqual: *out = number(a, from) == number(b, from); break;
        case MintOp::kFloatLess: *out = number(a, from) < number(b, from); break;
        case MintOp::kFloatUnordered: *out = number(a, from) != number(a, from) || number(b, from) != number(b, from); break;
        case MintOp::kIntToFloat: {
            const double wide = static_cast<double>(extend(a, from)); const float single = static_cast<float>(extend(a, from));
            if (size == 8) std::memcpy(out, &wide, 8); else { *out = 0; std::memcpy(out, &single, 4); }
            break;
        }
        default: return false;
    }
    *out &= mask(size);
    return true;
}

/// One run through the blocks: every value in the order in which it is computed, and the result.
struct Run {
    std::vector<std::pair<SsaId, u64>> values;
    u64 result = 0;
    bool complete = false;  // Without it a use precedes its definition, or there is no end.
};
Run run(const SsaFunction& f, u64 x, u64 y) {
    Run out;
    std::vector<u64> value(f.values.size());
    std::vector<bool> known(f.values.size());
    for (SsaId id = 0; id < f.values.size(); ++id) {
        const auto& at = f.values[id];
        if (at.def == SsaDef::kConstant) value[id] = at.storage.offset & mask(at.storage.size);
        else if (at.def == SsaDef::kEntry) value[id] = at.storage.offset == arm64::kXn(0) ? x : at.storage.offset == arm64::kXn(1) ? y : 0;
        else continue;
        known[id] = true;
    }
    const auto readable = [&](SsaId id) { return id < value.size() && known[id]; };
    const auto define = [&](SsaId id, u64 bits) { value[id] = bits; known[id] = true; out.values.push_back({id, bits}); };
    for (u32 at = 0, from = kNoValue, steps = 0; steps < 2000; ++steps) {
        const SsaBlock& block = f.blocks[at];
        std::vector<std::pair<SsaId, u64>> joined;  // All phis read before any of them is written.
        for (u32 index : block.phis) {
            const SsaPhi& phi = f.phis[index];
            const size_t edge = std::find(block.predecessors.begin(), block.predecessors.end(), from) - block.predecessors.begin();
            if (phi.dead) continue;
            if (edge >= phi.args.size() || !readable(phi.args[edge])) return out;
            joined.push_back({phi.dest, value[phi.args[edge]]});
        }
        for (const auto& [id, bits] : joined) define(id, bits);
        from = at;
        if (!block.successors.empty()) at = block.successors[0];
        for (u32 index = block.firstInsn; index < block.firstInsn + block.insnCount; ++index) {
            const SsaInsn& insn = f.insns[index];
            if (insn.op == MintOp::kReturn) {
                const auto returned = std::find_if(f.returnValues.begin(), f.returnValues.end(), [&](const auto& entry) { return entry.first == index; });
                if (returned == f.returnValues.end() || !readable(returned->second)) return out;
                out.result = value[returned->second];
                out.complete = true;
                return out;
            }
            u64 operand[3] = {};
            for (unsigned slot = 0; slot < 3; ++slot) {
                if (insn.use[slot] == kNoValue) continue;
                if (!readable(insn.use[slot])) return out;
                operand[slot] = value[insn.use[slot]];
            }
            if (insn.op == MintOp::kCondBranch) at = block.successors.at(operand[0] || block.successors.size() == 1 ? 0 : 1);
            if (insn.dest == kNoValue) continue;
            const unsigned size = insn.use[0] == kNoValue ? 8 : f.values[insn.use[0]].storage.size;
            u64 bits = 0;
            if (!evaluate(insn.op, f.values[insn.dest].storage.size, size, operand[0], operand[1], operand[2], &bits)) return out;
            define(insn.dest, bits);
        }
    }
    return out;
}

struct Generator {
    std::mt19937_64 random;
    IrFunction ir;
    std::map<unsigned, std::vector<Varnode>> values;  // By width.
    bool executed;  // The text runs in this process, so it can read fixed memory only.

    explicit Generator(u64 seed, bool executed = false) : random(seed), executed(executed) {
        ir.arch = Arch::kAArch64; ir.entry = 0x1000; ir.name = "reduced_" + std::to_string(seed);
        IrBlock block; block.start = 0x1000; block.end = 0x4000; ir.blocks.push_back(block);
        values[8] = {Varnode::reg(arm64::kXn(0), 8), Varnode::reg(arm64::kXn(1), 8)};
    }
    unsigned pick(unsigned count) { return static_cast<unsigned>(random() % count); }
    Varnode emit(MintOp op, unsigned size, Varnode a, Varnode b = Varnode::invalid(), Varnode c = Varnode::invalid(), bool keep = true) {
        IrInsn insn; insn.op = op; insn.dest = Varnode::temp(ir.tempCount++, static_cast<u8>(size)); insn.a = a; insn.b = b; insn.c = c;
        insn.address = ir.blocks.back().start + ir.blocks.back().insnCount * 4;
        ir.insns.push_back(insn); ++ir.blocks.back().insnCount;
        if (keep) values[size].push_back(insn.dest);
        return insn.dest;
    }
    Varnode constant(unsigned size) {
        const u64 top = u64{1} << (size * 8 - 1);
        const u64 choices[] = {0, 1, 2, size * 8 - 1, 0x7f, 0x80, 0xff, 0xff00, 0xffff, 0xffffff00, 0xffffffff, ~u64{0}, ~u64{0xff}, top, top - 1, top + 1, ~u64{0xf}, random()};
        return Varnode::constant(choices[pick(18)] & mask(size), static_cast<u8>(size));
    }
    Varnode any(unsigned size, bool literals = true) {
        auto& known = values[size];
        if (literals && pick(4) == 0) return constant(size);
        if (known.empty()) return emit(MintOp::kTrunc, size, values[8][pick(static_cast<unsigned>(values[8].size()))]);
        return known[known.size() - 1 - pick(static_cast<unsigned>(std::min<size_t>(known.size(), 6)))];
    }
    unsigned width() { const unsigned sizes[] = {1, 2, 4, 4, 8, 8}; return sizes[pick(6)]; }

    /// The flags of a comparison, as the lifters build them, and a condition over them.
    void condition() {
        const unsigned size = width();
        const Varnode a = any(size, false), b = any(size), zero = Varnode::constant(0, static_cast<u8>(size)), off = Varnode::constant(0, 1);
        const bool add = pick(4) == 0;
        const Varnode result = emit(add ? MintOp::kAdd : MintOp::kSub, size, a, b);
        const Varnode shifted = emit(MintOp::kShrU, size, result, Varnode::constant(size * 8 - 1, static_cast<u8>(size)), {}, false);
        const Varnode sign = size == 1 ? shifted : emit(MintOp::kTrunc, 1, shifted);
        const Varnode overflow = emit(add ? MintOp::kOverflowAdd : MintOp::kOverflowSub, 1, a, b);
        const Varnode equal = emit(MintOp::kEqual, 1, result, zero);
        const Varnode carry = emit(add ? MintOp::kCarryAdd : pick(2) ? MintOp::kBorrowSub : MintOp::kLessU, 1, a, b);
        const Varnode less = emit(MintOp::kNotEqual, 1, sign, overflow), same = emit(MintOp::kEqual, 1, sign, overflow);
        const Varnode above = emit(MintOp::kEqual, 1, carry, off), differs = emit(MintOp::kEqual, 1, equal, off);
        emit(MintOp::kAnd, 1, pick(2) ? same : above, differs);
        emit(MintOp::kOr, 1, pick(2) ? less : carry, equal);
        if (pick(2)) emit(MintOp::kEqual, 1, values[1].back(), off);
    }
    /// A number: a small one, so that two of them are equal now and then, a special one, or any bits.
    Varnode real(unsigned size) {
        const unsigned kind = pick(5);
        if (kind < 2) return emit(MintOp::kIntToFloat, size, emit(MintOp::kAnd, 4, any(4, false), Varnode::constant(3, 4), {}, false), {}, {}, false);
        if (kind == 2) return any(size, false);
        const u64 wide[] = {0, u64{1} << 63, 0x3ff0000000000000, 0x7ff0000000000000, 0x7ff8000000000000}, single[] = {0, 0x80000000, 0x3f800000, 0x7f800000, 0x7fc00000};
        const Varnode special = Varnode::constant(size == 8 ? wide[pick(5)] : single[pick(5)], static_cast<u8>(size));
        return kind == 3 ? special : emit(MintOp::kSelect, size, any(1, false), special, emit(MintOp::kIntToFloat, size, any(4, false), {}, {}, false), false);
    }
    /// The codes of a comparison of two numbers, as the flags or the status word of the x87 hold them, and tests of them.
    void numbers() {
        const unsigned size = pick(2) ? 8 : 4;
        const Varnode x = real(size), y = pick(6) ? real(size) : x;
        const auto part = [&](MintOp op) { return pick(5) ? emit(op, 1, x, y) : emit(op, 1, y, x); };
        const Varnode unordered = part(MintOp::kFloatUnordered), equal = part(MintOp::kFloatEqual), less = emit(MintOp::kFloatLess, 1, x, y);
        const Varnode carry = emit(MintOp::kOr, 1, unordered, less), zero = emit(MintOp::kOr, 1, equal, unordered), off = Varnode::constant(0, 1);
        const Varnode codes[] = {carry, zero, unordered, less, equal};
        if (pick(2)) {
            static const MintOp joins[] = {MintOp::kAnd, MintOp::kOr, MintOp::kXor, MintOp::kEqual, MintOp::kNotEqual};
            Varnode now = codes[pick(5)];
            for (unsigned n = 1 + pick(3); n > 0; --n) {
                if (pick(3) == 0) now = emit(MintOp::kEqual, 1, now, off);
                now = emit(joins[pick(5)], 1, now, pick(3) ? codes[pick(5)] : emit(MintOp::kEqual, 1, codes[pick(5)], off));
            }
            return;
        }
        const auto code = [&](Varnode bit, u64 place) { return emit(MintOp::kShl, 2, emit(MintOp::kZeroExt, 2, bit, {}, {}, false), Varnode::constant(place, 1), {}, false); };
        const Varnode rest = emit(MintOp::kAnd, 2, any(2, false), Varnode::constant(pick(4) ? 0xb8ff : 0xffff, 2), {}, false);  // Sometimes nothing is known.
        const Varnode word = emit(MintOp::kOr, 2, emit(MintOp::kOr, 2, emit(MintOp::kOr, 2, code(carry, 8), code(unordered, 10), {}, false), code(zero, 14), {}, false), rest);
        const Varnode high = emit(MintOp::kTrunc, 1, emit(MintOp::kShrU, 2, word, Varnode::constant(8, 1), {}, false));
        const u64 masks[] = {0x45, 0x05, 0x41, 0x44, 0x01, 0x04, 0x40, 0xff}, wanted[] = {0, 0x40, 0x01, 0x45, 0x05};
        const Varnode kept = emit(MintOp::kAnd, 1, high, Varnode::constant(masks[pick(8)], 1));
        switch (pick(4)) {
            case 0: emit(MintOp::kEqual, 1, kept, Varnode::constant(wanted[pick(5)], 1)); break;
            case 1: emit(MintOp::kNotEqual, 1, emit(MintOp::kXor, 1, kept, Varnode::constant(wanted[pick(5)], 1)), off); break;
            case 2: emit(MintOp::kEqual, 1, emit(MintOp::kAnd, 1, emit(MintOp::kPopCount, 1, kept), Varnode::constant(1, 1)), off); break;
            default: emit(MintOp::kNotEqual, 1, emit(MintOp::kAnd, 2, word, Varnode::constant(masks[pick(8)] << 8, 2)), Varnode::constant(0, 2)); break;
        }
    }
    /// A write to the low part of a wider register.
    void insertion() {
        const unsigned size = pick(2) ? 1 : 2;
        const Varnode whole = any(8, false);
        const Varnode kept = emit(MintOp::kAnd, 8, whole, Varnode::constant(~mask(size), 8));
        const Varnode part = emit(MintOp::kZeroExt, 8, any(size));
        const Varnode joined = pick(2) ? emit(MintOp::kOr, 8, kept, part) : emit(MintOp::kOr, 8, part, kept);
        emit(MintOp::kTrunc, pick(2) ? size : 4, joined);
    }
    /// A read of fixed memory, whose address the code can put together, or of any other place.
    void read(unsigned size) {
        if (!executed && pick(3) == 0) { emit(MintOp::kLoad, size, any(8)); return; }
        const u64 at = kFixed + pick(kFixedSize), part = pick(kFixedSize);
        emit(MintOp::kLoad, size, pick(2) ? Varnode::constant(at, 8) : emit(MintOp::kAdd, 8, Varnode::constant(at - part, 8), Varnode::constant(part, 8)));
    }
    void step() {
        const unsigned kind = pick(19), size = width();
        static const MintOp binary[] = {MintOp::kAdd, MintOp::kSub, MintOp::kMul, MintOp::kAnd, MintOp::kOr, MintOp::kXor, MintOp::kShl, MintOp::kShrU, MintOp::kShrS};
        static const MintOp compare[] = {MintOp::kEqual, MintOp::kNotEqual, MintOp::kLessU, MintOp::kLessEqU, MintOp::kLessS, MintOp::kLessEqS,
                                         MintOp::kCarryAdd, MintOp::kBorrowSub, MintOp::kOverflowAdd, MintOp::kOverflowSub};
        if (kind < 5) emit(binary[pick(9)], size, any(size), any(size));
        else if (kind < 7) emit(compare[pick(10)], 1, any(size), any(size));
        else if (kind < 9) condition();
        else if (kind == 9) insertion();
        else if (kind < 12 && size > 1) {
            const unsigned from = size == 2 ? 1 : size == 4 ? 1u << pick(2) : 1u << pick(3);
            emit(pick(3) ? MintOp::kZeroExt : MintOp::kSignExt, size, any(from));
        } else if (kind < 14 && size < 8) emit(MintOp::kTrunc, size, any(size == 4 || pick(2) ? 8 : 4));
        else if (kind == 14) emit(pick(2) ? MintOp::kNot : MintOp::kNeg, size, any(size));
        else if (kind == 15) read(size);
        else if (kind > 16) numbers();
        else emit(MintOp::kSelect, size, any(1), any(size), any(size));
    }
    /// Returns something that depends on the last values of every width.
    IrFunction finish(unsigned steps) {
        for (unsigned n = 0; n < steps; ++n) step();
        Varnode total = any(8, false);
        for (unsigned size : {1u, 2u, 4u, 8u}) for (unsigned n = 0; n < 2 && !values[size].empty(); ++n) {
            const Varnode at = any(size, false);
            total = emit(MintOp::kAdd, 8, emit(MintOp::kMul, 8, total, Varnode::constant(31, 8)), size == 8 ? at : emit(MintOp::kZeroExt, 8, at));
        }
        finish(total);
        return ir;
    }
    void append(MintOp op, Varnode dest, Varnode a, Varnode b = Varnode::invalid()) {
        IrInsn insn; insn.op = op; insn.dest = dest; insn.a = a; insn.b = b; insn.address = ir.blocks.back().start + ir.blocks.back().insnCount * 4;
        ir.insns.push_back(insn); ++ir.blocks.back().insnCount;
    }
    void finish(Varnode result) {
        append(MintOp::kCopy, Varnode::reg(arm64::kXn(0), 8), result);
        append(MintOp::kReturn, Varnode::invalid(), Varnode::reg(arm64::kXn(30), 8));
    }
};

/// The same with branches and loops. Its variables are registers, so that they meet in phis.
struct Flow : Generator {
    static constexpr Address kBlock = 0x400;
    std::vector<Varnode> variables;
    std::map<u32, u32> taken;  // Where the branch at the end of a block goes. Otherwise it is the next block.
    std::set<u32> always;      // Blocks without a condition at the end.
    unsigned loops = 0;

    Flow(u64 seed, bool executed) : Generator(seed, executed) {
        ir.name = "flow_" + std::to_string(seed);
        ir.blocks.clear();
        for (unsigned n = 0; n < 4; ++n) variables.push_back(Varnode::reg(arm64::kXn(n), 8));
        open();
        for (unsigned n : {2, 3}) assign(n, constant(8));
        assign(3, emit(MintOp::kZeroExt, 8, any(4)));
    }
    void open() {
        IrBlock block;
        block.id = static_cast<u32>(ir.blocks.size());
        block.start = 0x1000 + block.id * kBlock;
        block.end = block.start + kBlock;
        block.firstInsn = static_cast<u32>(ir.insns.size());
        ir.blocks.push_back(block);
        values.clear();
        values[8] = variables;
    }
    u32 here() const { return ir.blocks.back().id; }
    void assign(unsigned variable, Varnode value) { append(MintOp::kCopy, variables[variable], value); }
    /// Ends the block. Where the branch goes can be told later.
    u32 leave(Varnode condition = Varnode::invalid()) {
        const u32 from = here();
        append(condition.valid() ? MintOp::kCondBranch : MintOp::kBranch, Varnode::invalid(), condition.valid() ? condition : Varnode::constant(0, 8),
               condition.valid() ? Varnode::constant(0, 8) : Varnode::invalid());
        if (!condition.valid()) always.insert(from);
        open();
        return from;
    }
    void aim(u32 from, u32 to) {
        taken[from] = to;
        IrInsn& branch = ir.insns[ir.blocks[from].firstInsn + ir.blocks[from].insnCount - 1];
        (branch.op == MintOp::kBranch ? branch.a : branch.b) = Varnode::constant(0x1000 + to * kBlock, 8);
    }
    /// A byte that is 0 or 1.
    Varnode bit() { return emit(MintOp::kAnd, 1, any(1, false), Varnode::constant(1, 1), {}, false); }
    Varnode test() { return emit(pick(2) ? MintOp::kNotEqual : MintOp::kLessU, 1, any(4), any(4)); }
    /// A compare and exchange with half of a register. The register is left alone when both are equal. Returns a
    /// condition that tells it, or its opposite.
    Varnode exchange(bool* opposite) {
        const unsigned variable = pick(4);
        const Varnode whole = variables[variable], expected = emit(MintOp::kTrunc, 4, whole);
        const Varnode found = pick(5) == 0 ? constant(4) : emit(MintOp::kAdd, 4, expected, emit(MintOp::kZeroExt, 4, bit(), {}, {}, false));
        const Varnode equal = pick(2) ? emit(MintOp::kEqual, 1, expected, found) : emit(MintOp::kEqual, 1, found, expected);
        const Varnode wide = emit(MintOp::kZeroExt, 8, found), kept = pick(6) ? whole : any(8);
        const Varnode chosen = pick(4) ? emit(MintOp::kSelect, 8, equal, kept, wide) : emit(MintOp::kSelect, 8, emit(MintOp::kNotEqual, 1, expected, found), wide, kept);
        if (pick(3) == 0) emit(MintOp::kTrunc, 4, chosen);
        assign(variable, chosen);
        *opposite = pick(2);
        switch (pick(3)) {
            case 0: return *opposite ? emit(MintOp::kEqual, 1, equal, Varnode::constant(0, 1)) : equal;
            case 1: return emit(*opposite ? MintOp::kNotEqual : MintOp::kEqual, 1, emit(MintOp::kSub, 4, expected, found), Varnode::constant(0, 4));
            default: return emit(*opposite ? MintOp::kNotEqual : MintOp::kEqual, 1, found, expected);
        }
    }
    void work() {
        for (unsigned n = 1 + pick(4); n > 0; --n) step();
        for (unsigned n = 1 + pick(2); n > 0; --n) assign(pick(4), any(8, false));
    }
    void part(unsigned depth) {
        const unsigned kind = pick(depth < 2 ? 5 : 2);
        bool opposite = false;
        work();
        if (kind < 2) return;
        if (kind < 4) {
            const u32 split = leave(kind == 2 ? exchange(&opposite) : test());
            part(depth + 1);
            if (pick(2)) { aim(split, here() + (ir.blocks.back().insnCount != 0)); if (ir.blocks.back().insnCount != 0) next(); return; }
            const u32 end = leave();
            aim(split, here());
            part(depth + 1);
            if (pick(4)) next(); else aim(leave(exchange(&opposite)), here());  // Both ways lead to the block that `end` goes to.
            aim(end, here());
            return;
        }
        // A loop that tries an exchange a few times. Every loop has a counter of its own.
        const Varnode counter = Varnode::reg(arm64::kXn(9 + loops++), 8);
        append(MintOp::kCopy, counter, Varnode::constant(1 + pick(4), 8));
        next();
        const u32 head = here();
        part(depth + 1);
        const u32 done = leave(exchange(&opposite));
        work();
        append(MintOp::kSub, counter, counter, Varnode::constant(1, 8));
        aim(leave(emit(MintOp::kNotEqual, 1, counter, Varnode::constant(0, 8))), head);
        aim(done, here());
    }
    /// Goes on in a new block without a branch.
    void next() { open(); }
    IrFunction build() {
        for (unsigned n = 1 + pick(3); n > 0; --n) part(0);
        Varnode total = variables[0];
        for (unsigned n = 1; n < 4; ++n) total = emit(MintOp::kAdd, 8, emit(MintOp::kMul, 8, total, Varnode::constant(31, 8)), variables[n]);
        finish(total);
        return linked();
    }
    IrFunction linked() {
        for (IrBlock& block : ir.blocks) {
            const auto to = taken.find(block.id);
            if (to != taken.end()) block.successors.push_back(to->second);
            // A lifted branch whose ways both lead to one block names it once. The reducer can take it twice as well.
            const bool once = executed && to != taken.end() && to->second == block.id + 1;
            if (block.id + 1 < ir.blocks.size() && always.count(block.id) == 0 && !once) block.successors.push_back(block.id + 1);
            for (u32 next : block.successors) ir.blocks[next].predecessors.push_back(block.id);
        }
        return ir;
    }
};

const std::pair<u64, u64> kInputs[] = {{0, 0}, {1, 0}, {0, 1}, {~u64{0}, 1}, {0x80, 0x7f}, {0x8000000080008080, 0x7fffffff7fff7f7f}, {0x123456789abcdef0, 0x123456789abcdef0}, {0xfffffffffffffff9, 3}};

unsigned written = 0;
std::ostringstream bodies, calls;

void one(const IrFunction& ir, u64 seed, bool emit) {
    SsaFunction original;
    const Status built = buildSsa(ir, &original);
    require(built.ok(), "SSA for " + ir.name, built.toString());
    if (!built.ok()) return;
    std::vector<bool> pinned(original.values.size());
    if (seed % 3 == 0) for (size_t id = 0; id < pinned.size(); id += 1 + seed % 5) pinned[id] = true;
    SsaFunction reduced = original;
    reduceForDisplay(&reduced, pinned, fixedWord);
    std::vector<u64> results;
    for (const auto& [x, y] : kInputs) {
        const Run before = run(original, x, y), after = run(reduced, x, y);
        if (!before.complete || !after.complete) { require(false, "evaluation for " + ir.name, original.toText() + reduced.toText()); return; }
        if (before.values != after.values || before.result != after.result) {
            size_t n = 0;
            while (n < before.values.size() && n < after.values.size() && before.values[n] == after.values[n]) ++n;
            require(false, ir.name + (n < before.values.size() ? " value " + std::to_string(before.values[n].first) : " result"), original.toText() + reduced.toText());
            return;
        }
        results.push_back(before.result);
    }
    ++checks;
    // What constants alone decide is a constant for the reader too.
    const auto constant = [&](SsaId id) {
        id = copySource(reduced, id, pinned);
        return id < reduced.values.size() && reduced.values[id].def == SsaDef::kConstant;
    };
    for (const auto& insn : reduced.insns) {
        const unsigned sources = opInfo(insn.op).sources;
        u64 value = 0;
        if (insn.op == MintOp::kCopy || insn.dest == kNoValue || sources < 1 || sources > 2 || !constant(insn.use[0]) || (sources == 2 && !constant(insn.use[1]))) continue;
        const u8 size = reduced.values[insn.dest].storage.size;
        if (foldConstants(insn.op, size, reduced.values[insn.use[0]].storage.size, 1, 1, &value) ||
            (insn.op == MintOp::kLoad && fixedWord(reduced.values[copySource(reduced, insn.use[0], pinned)].storage.offset, size, &value)))
            require(false, "constants left for " + ir.name, reduced.toText());
    }
    for (size_t index = 0; index < original.insns.size(); ++index)
        if (hasSideEffect(original.insns[index].op) && original.insns[index].op != MintOp::kLoad && (reduced.insns[index].op != original.insns[index].op || reduced.insns[index].use[0] != original.insns[index].use[0]))
            require(false, "effect changed for " + ir.name);
    if (!emit) return;
    DecompileResult out;
    MemoryAnalysisOptions memory;
    memory.fixedWord = fixedWord;
    const Status status = decompileIr(ir, &out, {}, {}, {}, [&](Address) {
        UserPrototype prototype;
        require(parseUserPrototype("uint64_t(uint64_t a, uint64_t b)", &prototype).ok(), "prototype");
        return prototype;
    }, {}, {}, {}, {}, memory);
    require(status.ok() && out.report.status == DecompileStatus::kComplete, "complete text for " + ir.name, out.cSource);
    bodies << out.cSource << '\n';
    for (size_t n = 0; n < results.size(); ++n)
        calls << "    bad += check(" << seed << ", " << ir.name << "(" << kInputs[n].first << "ull, " << kInputs[n].second << "ull), " << results[n] << "ull);\n";
    ++written;
}

/// What is known about the bits of values that go around a loop, and of one that the user named.
void knownBits() {
    struct Written : Flow {
        explicit Written(const char* name) : Flow(0, false) { ir.name = name; ir.insns.clear(); ir.blocks.clear(); open(); }
        static Varnode x(unsigned n) { return Varnode::reg(arm64::kXn(n), 8); }
        void set(unsigned n, Varnode value) { append(MintOp::kCopy, x(n), value); }
        Varnode low(Varnode value) { return emit(MintOp::kZeroExt, 8, emit(MintOp::kTrunc, 4, value)); }
        Address last() const { return ir.insns.back().address; }
        void repeat(u32 head) { set(30, emit(MintOp::kSub, 8, x(30), Varnode::constant(1, 8))); aim(leave(emit(MintOp::kNotEqual, 1, x(30), Varnode::constant(0, 8))), head); }
    };
    // Reduces the function and tells whether the instruction at `watched` became a copy.
    const auto copied = [](Written& code, Varnode result, Address watched, Address named = kNoAddress) {
        code.finish(result);
        SsaFunction original;
        require(buildSsa(code.linked(), &original).ok(), "SSA for " + code.ir.name);
        std::vector<bool> pinned(original.values.size());
        for (const SsaInsn& insn : original.insns) if (insn.address == named) pinned[insn.dest] = true;
        SsaFunction reduced = original;
        reduceForDisplay(&reduced, pinned, fixedWord);
        for (const auto& [x, y] : kInputs) require(run(original, x, y).complete && run(original, x, y).values == run(reduced, x, y).values, "values of " + code.ir.name, original.toText() + reduced.toText());
        const auto found = std::find_if(reduced.insns.begin(), reduced.insns.end(), [&](const SsaInsn& insn) { return insn.address == watched; });
        return found != reduced.insns.end() && found->op == MintOp::kCopy;
    };
    // A bit that moves up with every step says nothing about the others in the loop.
    {
        Written code("moving_bit");
        code.set(2, Varnode::constant(1, 8)); code.set(3, code.low(code.x(0))); code.set(4, code.x(1)); code.set(30, Varnode::constant(40, 8));
        code.next();
        const u32 head = code.here();
        const Varnode same = code.low(code.x(3));
        const Address watched = code.last();
        code.set(3, code.low(code.emit(MintOp::kAdd, 8, same, code.x(2))));
        code.set(2, code.emit(MintOp::kShl, 8, code.x(2), Varnode::constant(1, 1)));
        code.set(4, code.emit(MintOp::kXor, 8, code.x(4), same));
        code.repeat(head);
        require(copied(code, code.x(4), watched), "a value of 32 bits next to a moving bit");
    }
    // Each register takes the value of its neighbour, so what comes in at one end needs many steps to the other.
    for (const bool up : {false, true}) {
        Written code(up ? "handed_up" : "handed_down");
        const auto place = [&](unsigned n) { return up ? 24 - n : 2 + n; };
        for (unsigned n = 0; n < 22; ++n) code.set(place(n), Varnode::constant(0, 8));
        code.set(25, Varnode::constant(0, 8)); code.set(30, Varnode::constant(30, 8));
        code.next();
        const u32 head = code.here();
        const Varnode half = code.low(code.x(place(0)));
        const Address watched = code.last();
        code.set(25, code.emit(MintOp::kXor, 8, code.x(25), half));
        for (unsigned n = 0; n < 21; ++n) code.set(place(n), code.x(place(n + 1)));
        code.set(place(21), code.x(1));
        code.repeat(head);
        require(!copied(code, code.x(25), watched), "a value that arrives after many steps");
    }
    for (const bool named : {false, true}) {
        Written code(named ? "named" : "not_named");
        const Varnode part = code.emit(MintOp::kZeroExt, 8, code.emit(MintOp::kTrunc, 1, code.x(0)));
        const Address definition = code.last();
        const Varnode masked = code.emit(MintOp::kAnd, 8, part, Varnode::constant(0xff, 8));
        const Address watched = code.last();
        require(copied(code, masked, watched, named ? definition : kNoAddress) != named, "a mask on a value the user named stays");
    }
}

/// The shapes a compiler produces have the spelling a reader expects.
void spelling() {
    const auto text = [](const std::function<Varnode(Generator&, Varnode, Varnode)>& build) {
        Generator g(0);
        const Varnode x = g.emit(MintOp::kTrunc, 4, g.values[8][0]), y = g.emit(MintOp::kTrunc, 4, g.values[8][1]);
        const Varnode total = g.emit(MintOp::kZeroExt, 8, build(g, x, y));
        IrInsn insn; insn.op = MintOp::kCopy; insn.dest = Varnode::reg(arm64::kXn(0), 8); insn.a = total; insn.address = 0x3000; g.ir.insns.push_back(insn);
        insn = {}; insn.op = MintOp::kReturn; insn.a = Varnode::reg(arm64::kXn(30), 8); insn.address = 0x3004; g.ir.insns.push_back(insn);
        g.ir.blocks[0].insnCount += 2;
        DecompileResult out;
        UserPrototype prototype;
        require(parseUserPrototype("uint32_t(uint32_t a, uint32_t b)", &prototype).ok(), "prototype");
        require(decompileIr(g.ir, &out, {}, {}, {}, [&](Address) { return prototype; }).ok(), "decompile");
        const auto at = out.cSource.find("    return ") + 4;
        return out.cSource.substr(at, out.cSource.find('\n', at) - at);
    };
    const auto expect = [&](const std::string& wanted, const std::function<Varnode(Generator&, Varnode, Varnode)>& build) {
        const std::string got = text(build);
        require(got == wanted, "spelling: " + wanted, got);
    };
    const auto flags = [](Generator& g, Varnode a, Varnode b, Varnode* sign, Varnode* overflow, Varnode* zero) {
        const Varnode difference = g.emit(MintOp::kSub, 4, a, b);
        *sign = g.emit(MintOp::kTrunc, 1, g.emit(MintOp::kShrU, 4, difference, Varnode::constant(31, 4)));
        *overflow = g.emit(MintOp::kOverflowSub, 1, a, b);
        *zero = g.emit(MintOp::kEqual, 1, difference, Varnode::constant(0, 4));
    };
    expect("return (uint32_t)(a + b);", [](Generator& g, Varnode a, Varnode b) { return g.emit(MintOp::kAdd, 4, a, b); });
    expect("return (uint32_t)(a - 0x10);", [](Generator& g, Varnode a, Varnode) { return g.emit(MintOp::kAdd, 4, a, Varnode::constant(0xfffffff0, 4)); });
    expect("return (uint32_t)((int32_t)a < (int32_t)b);", [&](Generator& g, Varnode a, Varnode b) {
        Varnode sign, overflow, zero; flags(g, a, b, &sign, &overflow, &zero); return g.emit(MintOp::kNotEqual, 1, sign, overflow); });
    expect("return (uint32_t)((int32_t)b < (int32_t)a);", [&](Generator& g, Varnode a, Varnode b) {
        Varnode sign, overflow, zero; flags(g, a, b, &sign, &overflow, &zero);
        return g.emit(MintOp::kAnd, 1, g.emit(MintOp::kEqual, 1, sign, overflow), g.emit(MintOp::kEqual, 1, zero, Varnode::constant(0, 1))); });
    expect("return (uint32_t)((int32_t)a < -0x5);", [&](Generator& g, Varnode a, Varnode) {
        Varnode sign, overflow, zero; flags(g, a, Varnode::constant(0xfffffffb, 4), &sign, &overflow, &zero); return g.emit(MintOp::kNotEqual, 1, sign, overflow); });
}

/// A pointer that the text shows as a fixed address has no local, so nobody can give it a suggested layout.
void fixedPointer() {
    for (const bool fixed : {false, true}) {
        Generator g(0);
        const Varnode place = g.emit(MintOp::kLoad, 8, Varnode::constant(kFixed, 8));
        const Varnode first = g.emit(MintOp::kLoad, 8, place), second = g.emit(MintOp::kLoad, 8, g.emit(MintOp::kAdd, 8, place, Varnode::constant(16, 8)));
        IrInsn insn; insn.op = MintOp::kAdd; insn.dest = Varnode::reg(arm64::kXn(0), 8); insn.a = first; insn.b = second; insn.address = 0x3000; g.ir.insns.push_back(insn);
        insn = {}; insn.op = MintOp::kReturn; insn.a = Varnode::reg(arm64::kXn(30), 8); insn.address = 0x3004; g.ir.insns.push_back(insn);
        g.ir.blocks[0].insnCount += 2;
        MemoryAnalysisOptions memory;
        if (fixed) memory.fixedWord = fixedWord;
        DecompileResult out;
        require(decompileIr(g.ir, &out, {}, {}, {}, {}, [](const std::string&, DataTypeLayout*) { return Status::error(ErrorCode::kNotFound, "no types"); }, {}, {}, {}, memory).ok(), "decompile");
        require(out.report.layouts.empty() == fixed && (out.cSource.find("layout via") == std::string::npos) == fixed, "layout of a fixed address", out.cSource);
    }
}

/// A result returned outside the integer register is written once, however often it is read.
void sharedResult() {
    Generator g(0);
    const Varnode low = g.emit(MintOp::kVectorExtract, 8, Varnode::reg(arm64::kVn(0), 16), Varnode::constant(0, 1));
    Varnode total = g.emit(MintOp::kFloatAdd, 8, low, g.emit(MintOp::kIntToFloat, 8, g.values[8][0]));
    for (unsigned n = 0; n < 6; ++n) total = g.emit(MintOp::kFloatMul, 8, total, total);
    const auto add = [&](MintOp op, Varnode dest, Varnode a, Address at) {
        IrInsn insn; insn.op = op; insn.dest = dest; insn.a = a; insn.address = at; g.ir.insns.push_back(insn); ++g.ir.blocks[0].insnCount;
    };
    add(MintOp::kZeroExt, Varnode::reg(arm64::kVn(0), 16), total, 0x3000);
    add(MintOp::kReturn, Varnode::invalid(), Varnode::reg(arm64::kXn(30), 8), 0x3004);
    DecompileResult out;
    UserPrototype prototype;
    require(parseUserPrototype("double(double a, int64_t b)", &prototype).ok(), "prototype");
    require(decompileIr(g.ir, &out, {}, {}, {}, [&](Address) { return prototype; }).ok(), "decompile");
    size_t products = 0;
    for (size_t at = 0; (at = out.cSource.find("op_fmul64(", at)) != std::string::npos; ++at) ++products;
    require(products == 6, "each product is written once", std::to_string(products) + '\n' + out.cSource);
}
}  // namespace

/// Values that are written as they are needed.
struct Code {
    SsaFunction f;
    explicit Code(Arch arch = Arch::kAArch64) { f.arch = arch; f.blocks.resize(1); }
    SsaId add(SsaDef def, u32 index, Varnode storage) {
        SsaValue value; value.def = def; value.defIndex = index; value.storage = storage;
        f.values.push_back(value);
        return static_cast<SsaId>(f.values.size() - 1);
    }
    SsaId number(u64 value, u8 size = 8) { return add(SsaDef::kConstant, kNoValue, Varnode::constant(value, size)); }
    SsaId unknown() { return add(SsaDef::kEntry, kNoValue, Varnode::constant(0, 8)); }
    SsaId entry(u64 offset, u8 size) { return add(SsaDef::kEntry, kNoValue, Varnode::reg(offset, size)); }
    SsaId op(MintOp op, u8 size, SsaId a, SsaId b = kNoValue, SsaId c = kNoValue, u8 lane = 0) {
        const SsaId id = add(SsaDef::kInsn, static_cast<u32>(f.insns.size()), Varnode::constant(0, size));
        SsaInsn insn; insn.op = op; insn.dest = id; insn.use[0] = a; insn.use[1] = b; insn.use[2] = c; insn.laneWidth = lane;
        f.insns.push_back(insn);
        f.blocks[0].insnCount = static_cast<u32>(f.insns.size());
        return id;
    }
    SsaId phi(std::vector<SsaId> from) {
        const SsaId id = add(SsaDef::kPhi, static_cast<u32>(f.phis.size()), Varnode::constant(0, 8));
        SsaPhi join; join.dest = id; join.args = std::move(from);
        f.phis.push_back(join);
        return id;
    }
    /// A call, and what is in these registers behind it.
    std::vector<SsaId> call(const std::vector<Varnode>& registers, std::vector<SsaId> inputs = {}) {
        SsaInsn insn; insn.op = MintOp::kCall; insn.use[0] = number(0x4000); insn.callInputs = std::move(inputs);
        for (const Varnode& storage : registers) insn.clobbers.push_back(add(SsaDef::kInsn, static_cast<u32>(f.insns.size()), storage));
        f.insns.push_back(insn);
        f.blocks[0].insnCount = static_cast<u32>(f.insns.size());
        return f.insns.back().clobbers;
    }
    void store(SsaId address, SsaId value) {
        SsaInsn insn; insn.op = MintOp::kStore; insn.use[0] = address; insn.use[1] = value;
        f.insns.push_back(insn);
        f.blocks[0].insnCount = static_cast<u32>(f.insns.size());
    }
    /// Lane `n` of a register gets `value`, and the others stay.
    SsaId insert(SsaId whole, SsaId value, unsigned n) { const u8 size = f.values[value].storage.size; return op(MintOp::kVectorInsert, 16, whole, value, number(n, 1), size); }
    SsaId extract(SsaId whole, u8 size, unsigned n) { return op(MintOp::kVectorExtract, size, whole, number(n, 1), kNoValue, size); }
    /// What the reduction makes of a value: the operation and its operands.
    std::string reduced(SsaId id, const std::vector<bool>& floats = {}) const {
        SsaFunction out = f;
        reduceForDisplay(&out, std::vector<bool>(f.values.size()), {}, {}, floats);
        const SsaInsn& insn = out.insns[f.values[id].defIndex];
        std::string text = opName(insn.op);
        for (const SsaId use : insn.use) if (use != kNoValue)
            text += out.values[use].def == SsaDef::kConstant ? " #" + std::to_string(out.values[use].storage.offset) : " v" + std::to_string(use);
        return text;
    }
};

/// Numbers in registers of sixteen bytes. They are put there one by one and read again in other parts.
void vectorParts() {
    using Wide = unsigned __int128;
    const auto low = [](unsigned bytes) { return bytes >= 16 ? ~Wide{0} : (Wide{1} << (bytes * 8)) - 1; };
    const auto values = [&](const SsaFunction& f) {
        std::vector<Wide> out(f.values.size());
        for (SsaId id = 0; id < f.values.size(); ++id) {
            const Varnode& storage = f.values[id].storage;
            if (f.values[id].def == SsaDef::kConstant) out[id] = storage.offset & low(storage.size);
            if (f.values[id].def == SsaDef::kEntry) out[id] = (Wide{word(storage.offset + 1)} << 64 | word(storage.offset)) & low(storage.size);
        }
        for (const SsaInsn& insn : f.insns) {
            const auto of = [&](unsigned n) { return insn.use[n] == kNoValue ? Wide{0} : out[insn.use[n]]; };
            const auto size = [&](unsigned n) { return unsigned(f.values[insn.use[n]].storage.size); };
            Wide value = 0;
            switch (insn.op) {
                case MintOp::kCopy: case MintOp::kZeroExt: case MintOp::kTrunc: value = of(0); break;
                case MintOp::kShrU: value = of(1) < 128 ? of(0) >> static_cast<unsigned>(of(1)) : 0; break;
                case MintOp::kXor: value = of(0) ^ of(1); break;
                case MintOp::kVectorCmpEq: case MintOp::kVectorSplat: {
                    const Wide lane = low(insn.laneWidth);
                    for (unsigned at = 0; at < 128; at += insn.laneWidth * 8)
                        value |= (insn.op == MintOp::kVectorSplat ? of(0) & lane : (of(0) >> at & lane) == (of(1) >> at & lane) ? lane : 0) << at;
                    break;
                }
                case MintOp::kVectorExtract: value = of(0) >> static_cast<unsigned>(of(1)) * insn.laneWidth * 8; break;
                case MintOp::kVectorInsert: {
                    const unsigned at = static_cast<unsigned>(of(2)) * size(1) * 8;
                    value = (of(0) & ~(low(size(1)) << at)) | of(1) << at;
                    break;
                }
                default: require(false, "an operation this test does not know", opName(insn.op));
            }
            out[insn.dest] = value & low(f.values[insn.dest].storage.size);
        }
        return out;
    };
    std::mt19937_64 random(7);
    const auto pick = [&](size_t count) { return static_cast<unsigned>(random() % count); };
    unsigned shorter = 0;
    for (unsigned round = 0; round < 6000; ++round) {
        Code c;
        std::vector<SsaId> wide = {c.entry(arm64::kVn(0), 16), c.entry(arm64::kVn(1), 16)};
        std::map<u8, std::vector<SsaId>> narrow;
        for (const u8 size : {1, 2, 4, 8}) narrow[size] = {c.entry(arm64::kXn(size), size), c.number(random() & mask(size), size)};
        for (unsigned step = 0; step < 14; ++step) {
            const u8 size = static_cast<u8>(1u << pick(4));
            const SsaId from = wide[wide.size() - 1 - pick(std::min<size_t>(wide.size(), 3))], number = narrow[size][pick(narrow[size].size())];
            switch (pick(10)) {
                case 0: case 1: case 2: case 3: wide.push_back(c.insert(from, number, pick(16 / size))); break;
                case 4: wide.push_back(c.op(MintOp::kZeroExt, 16, number)); break;
                case 5: wide.push_back(pick(3) ? c.op(MintOp::kCopy, 16, from) : c.op(MintOp::kXor, 16, from, from)); break;
                case 6: narrow[size].push_back(c.op(MintOp::kTrunc, size, from)); break;
                case 7: narrow[size].push_back(c.extract(from, size, pick(16 / size))); break;
                case 8: narrow[size].push_back(c.op(MintOp::kTrunc, size, c.op(MintOp::kShrU, 16, from, c.number(pick(3) ? 8 * pick(16) : pick(128), 1)))); break;
                case 9: wide.push_back(c.op(MintOp::kVectorCmpEq, 16, from, pick(3) ? from : wide[pick(wide.size())], kNoValue, size)); break;
            }
        }
        SsaFunction reduced = c.f;
        reduceForDisplay(&reduced, std::vector<bool>(c.f.values.size()), {});
        const std::vector<Wide> before = values(c.f), after = values(reduced);
        require(std::equal(before.begin(), before.end(), after.begin()), "the parts of vector registers in round " + std::to_string(round), c.f.toText() + reduced.toText());
        for (size_t n = 0; n < c.f.insns.size(); ++n) shorter += reduced.insns[n].op != c.f.insns[n].op;
    }
    require(shorter > 10000, "parts of registers become simpler", std::to_string(shorter));

    const auto expect = [](const std::string& found, const std::string& wanted, const char* what) { require(found == wanted, what, found + ", expected " + wanted); };
    Code c;
    const SsaId q0 = c.entry(arm64::kVn(0), 16), eight = c.entry(arm64::kXn(0), 8), four = c.entry(arm64::kXn(1), 4);  // v0, v1, v2
    const SsaId first = c.insert(q0, eight, 0), second = c.insert(q0, eight, 1), alone = c.op(MintOp::kZeroExt, 16, eight);
    expect(c.reduced(c.extract(first, 8, 0)), "copy v1", "a number that was put there");
    expect(c.reduced(c.extract(first, 4, 0)), "trunc v1", "its lower half");
    expect(c.reduced(c.extract(first, 4, 1)), "vextract v" + std::to_string(first) + " #1", "its upper half has no shorter form");
    expect(c.reduced(c.extract(first, 8, 1)), "vextract v0 #1", "what lies beside it");
    expect(c.reduced(c.op(MintOp::kTrunc, 8, second)), "trunc v0", "at the lower end");
    expect(c.reduced(c.op(MintOp::kTrunc, 8, c.op(MintOp::kShrU, 16, second, c.number(64, 1)))), "copy v1", "a part that is shifted down");
    expect(c.reduced(c.extract(alone, 8, 1)), "copy #0", "nothing above a number that is alone");
    expect(c.reduced(c.extract(alone, 8, 0)), "copy v1", "and itself");
    expect(c.reduced(c.extract(c.insert(c.insert(q0, eight, 0), four, 2), 8, 0)), "copy v1", "under another one that lies apart from it");
    const SsaId covered = c.insert(first, four, 1);
    expect(c.reduced(c.extract(covered, 8, 0)), "vextract v" + std::to_string(covered) + " #0", "a number of which one half was replaced");
    expect(c.reduced(c.op(MintOp::kTrunc, 4, c.op(MintOp::kShrU, 16, second, c.number(24, 1)))).substr(0, 6), "trunc ", "a part between two lanes");
    const SsaId unknown = c.op(MintOp::kVectorInsert, 16, q0, eight, c.entry(arm64::kXn(2), 1), 8);
    expect(c.reduced(c.extract(unknown, 8, 0)), "vextract v" + std::to_string(unknown) + " #0", "a lane that nobody knows");
    expect(c.reduced(c.op(MintOp::kXor, 16, first, first)), "zext #0", "a register that is cleared");
    expect(c.reduced(c.op(MintOp::kXor, 16, first, second)), "xor v" + std::to_string(first) + " v" + std::to_string(second), "two different ones");
    expect(c.reduced(c.op(MintOp::kVectorCmpEq, 16, first, c.op(MintOp::kCopy, 16, first), kNoValue, 4)), "vsplat #18446744073709551615", "one that is filled with ones");
    expect(c.reduced(c.op(MintOp::kVectorCmpEq, 16, first, second, kNoValue, 4)), "vcmpeq v" + std::to_string(first) + " v" + std::to_string(second), "a comparison");
}

/// RISC-V keeps a `float` under 32 ones in its registers and looks at them before each use.
void boxedNumbers() {
    const auto expect = [](const std::string& found, const std::string& wanted, const char* what) { require(found == wanted, what, found + ", expected " + wanted); };
    const u64 ones = 0xffffffff00000000;
    Code c(Arch::kRiscV64);
    const SsaId real = c.entry(riscv::kF0 + 80, 8), other = c.entry(riscv::kF0 + 88, 8), narrow = c.op(MintOp::kZeroExt, 8, c.op(MintOp::kTrunc, 4, other));
    const SsaId boxed = c.op(MintOp::kOr, 8, narrow, c.number(ones)), either = c.phi({real, boxed, c.number(ones | 5)}), unknown = c.phi({real, other});
    const auto above = [&](SsaId id, u64 count = 32) { return c.op(MintOp::kShrU, 8, id, c.number(count)); };
    std::vector<SsaId> asked = {above(real), above(boxed), above(either), above(unknown), above(real, 31), above(boxed, 40)};
    std::vector<bool> floats(c.f.values.size());
    floats[real] = true;
    expect(c.reduced(asked[0], floats), "copy #4294967295", "a parameter that is a float");
    expect(c.reduced(asked[0]), "shru v0 #32", "one that nobody knows");
    expect(c.reduced(asked[1], floats), "copy #4294967295", "a float that was put in a register");
    expect(c.reduced(asked[1]), "copy #4294967295", "its form alone says so");
    expect(c.reduced(asked[2], floats), "copy #4294967295", "floats on every way");
    expect(c.reduced(asked[3], floats), "shru v" + std::to_string(unknown) + " #32", "another number on one way");
    expect(c.reduced(asked[4], floats), "shru v0 #31", "a bit of the float itself");
    expect(c.reduced(asked[5]), "copy #16777215", "fewer of the ones");
    // A loop hands a float on to itself.
    const SsaId loop = c.phi({real});
    c.f.phis.back().args.push_back(loop);
    expect(c.reduced(above(loop), floats), "copy #4294967295", "a float that stays what it is in a loop");
    // A choice that is known, and the sign of a number next to the rest of it.
    const SsaId yes = c.number(1, 1), no = c.number(0, 1), sign = c.number(u64{1} << 63), rest = c.number(~(u64{1} << 63));
    expect(c.reduced(c.op(MintOp::kSelect, 8, yes, real, other)), "copy v0", "the first of two");
    expect(c.reduced(c.op(MintOp::kSelect, 8, no, real, other)), "copy v1", "the second one");
    const auto parts = [&](SsaId a, SsaId b, SsaId left, SsaId right) { return c.op(MintOp::kOr, 8, c.op(MintOp::kAnd, 8, a, left), c.op(MintOp::kAnd, 8, b, right)); };
    expect(c.reduced(parts(real, real, sign, rest)), "copy v0", "both parts of one number");
    expect(c.reduced(parts(real, other, sign, rest)).substr(0, 3), "or ", "the sign of another number");
    expect(c.reduced(parts(real, real, sign, c.number(1))).substr(0, 3), "or ", "parts that are not all of it");
    // How the program rounds. It starts with the usual way.
    const auto rounds = [&](Arch arch, u64 offset, u64 value, MintOp op) {
        Code code(arch);
        return code.reduced(code.op(op, 1, code.entry(offset, 8), code.number(value)));
    };
    expect(rounds(Arch::kRiscV64, riscv::kFrm, 0, MintOp::kEqual), "copy #1", "the usual way at the entry");
    expect(rounds(Arch::kRiscV32, riscv::kFrm, 0, MintOp::kNotEqual), "copy #0", "on 32 bits, too");
    expect(rounds(Arch::kRiscV64, riscv::kFrm, 1, MintOp::kEqual), "eq v0 #1", "another one is still asked for");
    expect(rounds(Arch::kRiscV64, riscv::kXn(10), 0, MintOp::kEqual), "eq v0 #0", "another register");
    expect(rounds(Arch::kAArch64, riscv::kFrm, 0, MintOp::kEqual), "eq v0 #0", "another machine");
    // A call leaves it as it was, says the C standard. A function that changes it itself has to be asked.
    const Varnode mode = Varnode::reg(riscv::kFrm, 8);
    for (const bool sets : {false, true}) {
        Code code(Arch::kRiscV64);
        const SsaId entry = code.entry(riscv::kFrm, 8), behind = code.call({mode, Varnode::reg(riscv::kXn(10), 8)})[0], loop = code.phi({entry, behind});
        const SsaId word = behind + 1, zero = code.number(0);
        code.f.values[loop].storage = mode;
        if (sets) code.f.values[code.op(MintOp::kCopy, 8, word)].storage = mode;
        const auto asked = [&](SsaId id) { return code.reduced(code.op(MintOp::kEqual, 1, id, zero)); };
        expect(asked(entry), "copy #1", "the usual way at the entry, whatever follows");
        expect(asked(behind), sets ? "eq v" + std::to_string(behind) + " #0" : "copy #1", "behind a call");
        expect(asked(loop), sets ? "eq v" + std::to_string(loop) + " #0" : "copy #1", "in a loop with a call");
        expect(asked(word), "eq v" + std::to_string(word) + " #0", "what the call returns");
    }
}

/// Which bits of a value somebody reads. A compiler moves and saves whole registers for the number in one half of them.
void bitsThatAreRead() {
    using Wide = unsigned __int128;
    const Wide all = ~Wide{0}, low = ~u64{0}, high = all << 64;
    const auto expect = [](const Code& code, SsaId id, Wide wanted, const char* what, const std::vector<ReadValue>& values = {}) {
        const Wide found = readBits(code.f, values)[id];
        std::ostringstream text;
        text << std::hex << u64(found >> 64) << ':' << u64(found) << ", expected " << u64(wanted >> 64) << ':' << u64(wanted);
        require(found == wanted, what, text.str());
    };
    Code c;
    const SsaId sp = c.entry(arm64::kSp, 8), q0 = c.entry(arm64::kVn(0), 16), q1 = c.entry(arm64::kVn(1), 16), x0 = c.entry(arm64::kXn(0), 8);
    expect(c, q0, 0, "nobody reads it");
    expect(c, q0, all, "something that no instruction shows", {{q0}});
    expect(c, q0, 0xffffffff, "four bytes of it", {{q0, 0xffffffff}});
    expect(c, x0, low, "never more than there are", {{x0}});
    const SsaId either = c.phi({q0, q1});
    c.f.values[either].storage = Varnode::reg(arm64::kVn(0), 16);
    expect(c, q1, high, "through a join", {{either, high}});
    const auto place = [&](Code& code, u64 below) { return code.op(MintOp::kSub, 8, sp, code.number(below)); };
    Code passes = c;
    passes.call({}, {q0, x0});
    expect(passes, q0, low, "a call reads eight bytes of a number");
    expect(passes, x0, low, "and all of a word");
    // The frame. `at`: the place that is read, counted from the register.
    const auto kept = [&](std::vector<std::pair<int, u8>> loads, SsaId stored) {
        Code code = c;
        code.store(place(code, 64), stored);
        std::vector<ReadValue> read;
        for (const auto& [at, size] : loads) read.push_back({code.op(MintOp::kLoad, size, place(code, static_cast<u64>(64 - at)))});
        return readBits(code.f, read)[stored];
    };
    const auto same = [&](Wide found, Wide wanted, const char* what) { require(found == wanted, what, std::to_string(u64(found >> 64)) + ":" + std::to_string(u64(found))); };
    same(kept({}, q0), all, "a register that waits for somebody else");
    same(kept({{0, 8}}, q0), low, "its lower half is read again");
    same(kept({{8, 8}}, q0), high, "the upper half");
    same(kept({{0, 4}, {12, 4}}, q0), Wide{0xffffffff} << 96 | 0xffffffff, "the first and the last quarter");
    same(kept({{0, 16}}, q0), all, "all of it");
    same(kept({{-4, 8}}, q0), 0xffffffff, "a word that starts in front of it");
    same(kept({{12, 8}}, q0), Wide{0xffffffff} << 96, "one that ends behind it");
    same(kept({{-8, 8}, {16, 8}}, q0), all, "what lies beside it");
    same(kept({{0, 4}}, x0), low, "a word counts as a whole");
    Code unread = c;
    unread.store(place(unread, 64), q0);
    unread.op(MintOp::kLoad, 16, place(unread, 64));
    expect(unread, q0, 0, "read again, and then by nobody");
    Code elsewhere = c;
    elsewhere.store(x0, q0);
    expect(elsewhere, q0, all, "memory that is not the frame");
    elsewhere.f.insns.back().dead = true;
    expect(elsewhere, q0, 0, "a store that is gone");
    // A register that is filled with itself.
    for (const MintOp op : {MintOp::kXor, MintOp::kVectorCmpEq}) {
        Code fill = c;
        const SsaId same = fill.op(op, 16, q0, fill.op(MintOp::kCopy, 16, q0), kNoValue, 4), mixed = fill.op(op, 16, q1, q0, kNoValue, 4);
        expect(fill, q0, 0, "a register that is filled with itself", {{same}});
        expect(fill, q1, all, "two that are mixed", {{mixed}});
    }
}

/// What a value can be when the function only chooses between numbers.
void possible() {
    const auto shown = [](const Code& code, SsaId id, const StoredValues& stored = {}, size_t most = 4) {
        std::string text;
        for (const u64 value : possibleNumbers(code.f, id, fixedWord, stored, most)) text += (text.empty() ? "" : " ") + std::to_string(value);
        return text;
    };
    const auto expect = [](const std::string& found, const std::string& wanted, const char* what) { require(found == wanted, what, found + ", expected " + wanted); };
    Code c;
    const SsaId five = c.number(5), seven = c.number(7), entry = c.unknown();
    expect(shown(c, five), "5", "a number is itself");
    expect(shown(c, entry) + shown(c, kNoValue), "", "nobody knows what the caller passes");
    expect(shown(c, c.op(MintOp::kCopy, 8, five)), "5", "a copy");
    expect(shown(c, c.op(MintOp::kTrunc, 1, c.number(0x1234))), std::to_string(0x34), "a narrow part");
    expect(shown(c, c.op(MintOp::kZeroExt, 8, c.number(0x1ff, 1))), "255", "a wider value");
    expect(shown(c, c.op(MintOp::kSignExt, 8, five)), "", "another operation");
    const SsaId either = c.op(MintOp::kSelect, 8, entry, five, seven);
    expect(shown(c, either), "5 7", "one of two");
    expect(shown(c, c.op(MintOp::kSelect, 8, entry, five, entry)), "", "one of two that is not known");
    expect(shown(c, c.op(MintOp::kAdd, 8, either, either)), "10 12 14", "every sum");
    expect(shown(c, c.op(MintOp::kSub, 4, five, seven)), "4294967294", "a difference in its width");
    expect(shown(c, c.op(MintOp::kAdd, 8, five, entry)), "", "a sum with something unknown");
    expect(shown(c, c.phi({five, seven, five})), "5 7", "values of several ways");
    expect(shown(c, c.phi({five, entry})), "", "an unknown value on one way");
    expect(shown(c, c.phi({c.number(1), c.number(2), c.number(3), c.number(4)})), "1 2 3 4", "as many as are wanted");
    expect(shown(c, c.phi({c.number(1), c.number(2), c.number(3), c.number(4), c.number(9)})), "", "more than are wanted");
    const SsaId loop = c.phi({five});
    c.f.phis.back().args.push_back(c.op(MintOp::kAdd, 8, loop, five));
    expect(shown(c, loop), "", "a number that a loop changes");
    // Loads: from memory that nobody writes, from what the function stored, and from both.
    const SsaId fixed = c.op(MintOp::kLoad, 8, c.number(kFixed + 16)), other = c.op(MintOp::kLoad, 4, c.number(0x5000));
    expect(shown(c, fixed), std::to_string(word(kFixed + 16)), "a word that never changes");
    expect(shown(c, other), "", "a word that can change");
    expect(shown(c, c.op(MintOp::kLoad, 8, entry)), "", "a word at an unknown address");
    expect(shown(c, c.op(MintOp::kLoad, 8, c.phi({c.number(kFixed + 16), c.number(0x5000)}))), "", "one of two words, and one of them can change");
    const StoredValues stored = [&](u32 index) { return index == c.f.values[other].defIndex ? std::vector<SsaId>{five, seven} : std::vector<SsaId>{}; };
    expect(shown(c, other, stored), "5 7", "every value that was stored there");
    expect(shown(c, fixed, stored), std::to_string(word(kFixed + 16)), "nothing was stored there");
    require(possibleNumbers(c.f, fixed, {}, {}, 4).empty(), "without a memory nothing is read");
    // A net of choices has more ways through it than anybody wants to walk.
    SsaId net = c.phi({five, seven});
    for (unsigned n = 0; n < 11; ++n) net = c.phi(std::vector<SsaId>(40, net));
    expect(shown(c, net), "", "the work has a bound");
    SsaId chain = five;
    for (unsigned n = 0; n < 12; ++n) chain = c.op(MintOp::kCopy, 8, chain);
    expect(shown(c, chain), "5", "twelve steps");
    expect(shown(c, c.op(MintOp::kCopy, 8, chain)), "", "and no more");
}

int main(int count, char** arguments) {
    spelling();
    knownBits();
    fixedPointer();
    sharedResult();
    possible();
    vectorParts();
    boxedNumbers();
    bitsThatAreRead();
    for (u64 seed = 1; seed <= 12000; ++seed) {
        const bool written = count == 2 && seed <= 400;
        one(Generator(seed, written).finish(6 + static_cast<unsigned>(seed % 20)), seed, written);
        if (seed <= 6000) one(Flow(seed, written).build(), seed, written);
    }
    if (count == 2) {
        std::ofstream file(arguments[1]);
        file << "#include <stdbool.h>\n#include <stdint.h>\n#include <stdio.h>\n#include \"mint_pseudo_c.h\"\n" << bodies.str()
             << "static int check(int seed, uint64_t got, uint64_t want) {\n    if (got != want) printf(\"seed %d: %llx, expected %llx\\n\", seed, (unsigned long long)got, (unsigned long long)want);\n    return got != want;\n}\n"
             << "int main(void) {\n    int bad = 0;\n" << calls.str() << "    printf(\"%d wrong\\n\", bad);\n    return bad != 0;\n}\n";
        require(static_cast<bool>(file), "write C");
    }
    std::cout << checks << " checks, " << written << " C functions, " << failures << " failures\n";
    return failures != 0;
}
