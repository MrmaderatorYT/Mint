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

/// Bits of every value for one input, or an empty vector when a use precedes its definition.
std::vector<u64> run(const SsaFunction& f, u64 x, u64 y) {
    std::vector<u64> value(f.values.size());
    std::vector<bool> known(f.values.size());
    for (SsaId id = 0; id < f.values.size(); ++id) {
        const auto& at = f.values[id];
        if (at.def == SsaDef::kConstant) value[id] = at.storage.offset & mask(at.storage.size);
        else if (at.def == SsaDef::kEntry) value[id] = at.storage.offset == arm64::kXn(0) ? x : at.storage.offset == arm64::kXn(1) ? y : 0;
        else continue;
        known[id] = true;
    }
    for (const auto& insn : f.insns) {
        if (insn.dest == kNoValue) continue;
        u64 operand[3] = {};
        for (unsigned slot = 0; slot < 3; ++slot) {
            if (insn.use[slot] == kNoValue) continue;
            if (insn.use[slot] >= value.size() || !known[insn.use[slot]]) return {};
            operand[slot] = value[insn.use[slot]];
        }
        const unsigned from = insn.use[0] == kNoValue ? 8 : f.values[insn.use[0]].storage.size;
        if (!evaluate(insn.op, f.values[insn.dest].storage.size, from, operand[0], operand[1], operand[2], &value[insn.dest])) return {};
        known[insn.dest] = true;
    }
    return value;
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
        insn.address = 0x1000 + ir.insns.size() * 4;
        ir.insns.push_back(insn); ++ir.blocks[0].insnCount;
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
    IrFunction finish(unsigned steps) {
        for (unsigned n = 0; n < steps; ++n) step();
        // The result depends on the last values of every width.
        Varnode total = any(8, false);
        for (unsigned size : {1u, 2u, 4u, 8u}) for (unsigned n = 0; n < 2 && !values[size].empty(); ++n) {
            const Varnode at = any(size, false);
            total = emit(MintOp::kAdd, 8, emit(MintOp::kMul, 8, total, Varnode::constant(31, 8)), size == 8 ? at : emit(MintOp::kZeroExt, 8, at));
        }
        IrInsn insn; insn.op = MintOp::kCopy; insn.dest = Varnode::reg(arm64::kXn(0), 8); insn.a = total; insn.address = 0x3ff8; ir.insns.push_back(insn);
        insn = {}; insn.op = MintOp::kReturn; insn.a = Varnode::reg(arm64::kXn(30), 8); insn.address = 0x3ffc; ir.insns.push_back(insn);
        ir.blocks[0].insnCount += 2;
        return ir;
    }
};

const std::pair<u64, u64> kInputs[] = {{0, 0}, {1, 0}, {0, 1}, {~u64{0}, 1}, {0x80, 0x7f}, {0x8000000080008080, 0x7fffffff7fff7f7f}, {0x123456789abcdef0, 0x123456789abcdef0}, {0xfffffffffffffff9, 3}};

unsigned written = 0;
std::ostringstream bodies, calls;

void one(u64 seed, bool emit) {
    Generator generator(seed, emit);
    const IrFunction ir = generator.finish(6 + static_cast<unsigned>(seed % 20));
    SsaFunction original;
    const Status built = buildSsa(ir, &original);
    require(built.ok(), "SSA for seed " + std::to_string(seed), built.toString());
    if (!built.ok()) return;
    std::vector<bool> pinned(original.values.size());
    if (seed % 3 == 0) for (size_t id = 0; id < pinned.size(); id += 1 + seed % 5) pinned[id] = true;
    SsaFunction reduced = original;
    reduceForDisplay(&reduced, pinned, fixedWord);
    std::vector<u64> results;
    for (const auto& [x, y] : kInputs) {
        const auto before = run(original, x, y), after = run(reduced, x, y);
        if (before.empty() || after.empty()) { require(false, "evaluation for seed " + std::to_string(seed), reduced.toText()); return; }
        bool same = true;
        for (size_t id = 0; id < before.size(); ++id) if (before[id] != after[id]) {
            same = false;
            require(false, "seed " + std::to_string(seed) + " value " + std::to_string(id), original.toText() + reduced.toText());
            break;
        }
        if (!same) return;
        results.push_back(before[original.returnValues.at(0).second]);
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
            require(false, "constants left for seed " + std::to_string(seed), reduced.toText());
    }
    for (size_t index = 0; index < original.insns.size(); ++index)
        if (hasSideEffect(original.insns[index].op) && original.insns[index].op != MintOp::kLoad && (reduced.insns[index].op != original.insns[index].op || reduced.insns[index].use[0] != original.insns[index].use[0]))
            require(false, "effect changed for seed " + std::to_string(seed));
    if (!emit) return;
    DecompileResult out;
    MemoryAnalysisOptions memory;
    memory.fixedWord = fixedWord;
    const Status status = decompileIr(ir, &out, {}, {}, {}, [&](Address) {
        UserPrototype prototype;
        require(parseUserPrototype("uint64_t(uint64_t a, uint64_t b)", &prototype).ok(), "prototype");
        return prototype;
    }, {}, {}, {}, {}, memory);
    require(status.ok() && out.report.status == DecompileStatus::kComplete, "complete text for seed " + std::to_string(seed), out.cSource);
    bodies << out.cSource << '\n';
    for (size_t n = 0; n < results.size(); ++n)
        calls << "    bad += check(" << seed << ", " << ir.name << "(" << kInputs[n].first << "ull, " << kInputs[n].second << "ull), " << results[n] << "ull);\n";
    ++written;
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

int main(int count, char** arguments) {
    spelling();
    fixedPointer();
    sharedResult();
    for (u64 seed = 1; seed <= 12000; ++seed) one(seed, count == 2 && seed <= 400);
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
