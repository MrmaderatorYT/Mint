// The x86 instructions that are neither plain arithmetic nor vectors: string operations, bit strings, flags as a word,
// rotates through the carry, counted jumps, frames, BMI and the wide compare-and-exchange.
//
// Version 0.9 had no model for any of them, so liftX86() asks this file only for the current form of the IR.

#include <capstone/x86.h>

#include <algorithm>
#include <initializer_list>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "mint/ir/lifter_x86_internal.h"

namespace mint {
namespace {

using namespace x86lift;

struct FlagBit {
    u64 offset;
    unsigned bit;
};
/// Where the flags stand in the word that `pushf` stores. `lahf` and `sahf` know the first five.
constexpr FlagBit kFlagBits[] = {{x86::kFlagCf, 0}, {x86::kFlagPf, 2}, {x86::kFlagAf, 4}, {x86::kFlagZf, 6},
                                 {x86::kFlagSf, 7}, {x86::kFlagDf, 10}, {x86::kFlagOf, 11}};
/// The bits of that word that belong to the system. Nothing in the program says what they are.
constexpr u64 kSystemFlags = 0x3c7300;

unsigned bitsOf(const Varnode& value) { return unsigned{value.size} * 8; }

class RestLifter {
public:
    RestLifter(const cs_insn& insn, IrBuilder& builder)
        : i_(insn), b_(builder), x86_(insn.detail->x86), ops_(x86_.operands), word_(wordSize(builder)) {}

    bool lift();

private:
    bool prefixed(u8 value) const { return std::find(std::begin(x86_.prefix), std::end(x86_.prefix), value) != std::end(x86_.prefix); }
    bool small() const { return x86_.prefix[2] == X86_PREFIX_OPSIZE; }
    bool operands(std::initializer_list<x86_op_type> kinds) const {
        size_t n = 0;
        for (const x86_op_type kind : kinds) if (n >= x86_.op_count || ops_[n++].type != kind) return false;
        return n == x86_.op_count;
    }

    Varnode gpr(u64 offset) const { return Varnode::reg(offset, word_); }
    Varnode constant(u64 value) const { return number(value, word_); }
    static Varnode number(u64 value, u8 size) { return Varnode::constant(size >= 8 ? value : value & ((u64{1} << (size * 8)) - 1), size); }
    /// Its value now. A register would give what it holds later.
    Varnode held(const Varnode& value) {
        const Varnode copy = b_.newTemp(value.size);
        b_.assign(copy, value);
        return copy;
    }
    Varnode select(const Varnode& condition, const Varnode& yes, const Varnode& no) {
        const Varnode result = b_.newTemp(yes.size);
        b_.emit(MintOp::kSelect, result, condition, yes, no);
        return result;
    }
    Varnode load(const Varnode& address, u8 size) { return b_.unary(MintOp::kLoad, address, size); }
    void store(const Varnode& address, const Varnode& value) { b_.emit(MintOp::kStore, Varnode::invalid(), address, value); }
    void setFlag(u64 offset, const Varnode& value) { b_.assign(flag(offset), value); }
    void unknownFlags(std::initializer_list<u64> offsets) { for (const u64 offset : offsets) b_.emit(MintOp::kUndefined, flag(offset)); }
    void resultFlags(const Varnode& result) {
        setFlag(x86::kFlagZf, b_.binary(MintOp::kEqual, result, zero(result.size)));
        setFlag(x86::kFlagSf, topBit(b_, result));
    }
    void write(const cs_x86_op& operand, const Varnode& value) { writeOperand(operand, writeTarget(i_, operand, b_), value, b_); }

    void push(const Varnode& value) {
        const Varnode stack = gpr(x86::kRsp), next = b_.binary(MintOp::kSub, stack, constant(value.size));
        b_.assign(stack, next);
        store(next, value);
    }
    Varnode pop(u8 size) {
        const Varnode stack = gpr(x86::kRsp), value = load(stack, size);
        b_.assign(stack, b_.binary(MintOp::kAdd, stack, constant(size)));
        return value;
    }

    bool frames();
    bool flags();
    bool counted();
    bool throughCarry();
    bool bitString();
    bool wideExchange();
    bool bits();
    bool strings();

    Varnode flagWord(u8 size);
    void readFlagWord(const Varnode& value, unsigned most);
    std::optional<u64> literal(const Varnode& value, u32 before) const;

    const cs_insn& i_;
    IrBuilder& b_;
    const cs_x86& x86_;
    const cs_x86_op* ops_;
    const u8 word_;
};

bool RestLifter::lift() { return frames() || flags() || counted() || throughCarry() || bitString() || wideExchange() || bits() || strings(); }

// ------------------------------------------------------------------ frames

bool RestLifter::frames() {
    const Varnode stack = gpr(x86::kRsp), frame = gpr(x86::kRbp);
    switch (i_.id) {
        case X86_INS_LEAVE:
            if (small()) return false;
            b_.assign(stack, frame);
            b_.assign(frame, pop(word_));
            return true;
        case X86_INS_ENTER:
            // With a level it also copies the frames around it. No compiler asks for that.
            if (small() || !operands({X86_OP_IMM, X86_OP_IMM}) || (ops_[1].imm & 31) != 0) return false;
            push(frame);
            b_.assign(frame, stack);
            if ((ops_[0].imm & 0xffff) != 0) b_.assign(stack, b_.binary(MintOp::kSub, stack, constant(static_cast<u64>(ops_[0].imm) & 0xffff)));
            return true;
        case X86_INS_PUSHAL: {
            const Varnode before = held(stack);
            for (const unsigned n : {0, 1, 2, 3, 4, 5, 6, 7}) push(n == 4 ? before : gpr(x86::kGpr(n)));
            return true;
        }
        case X86_INS_POPAL:
            for (const unsigned n : {7, 6, 5, 4, 3, 2, 1, 0}) {
                const Varnode value = pop(word_);
                if (n != 4) b_.assign(gpr(x86::kGpr(n)), value);
            }
            return true;
        case X86_INS_XLATB:
            if (x86_.prefix[1] == X86_PREFIX_FS || x86_.prefix[1] == X86_PREFIX_GS || x86_.addr_size != word_) return false;
            b_.assign(Varnode::reg(x86::kRax, 1),
                      load(b_.binary(MintOp::kAdd, gpr(x86::kRbx), b_.resize(Varnode::reg(x86::kRax, 1), word_, false)), 1));
            return true;
        default: return false;
    }
}

// ------------------------------------------------------------------- flags

/// The flags as a number. Bit 1 is always set.
Varnode RestLifter::flagWord(u8 size) {
    Varnode value = number(2, size);
    for (const FlagBit& item : kFlagBits) {
        if (item.bit >= bitsOf(value)) continue;
        const Varnode wide = b_.resize(flag(item.offset), size, false);
        value = b_.binary(MintOp::kOr, value, item.bit == 0 ? wide : b_.binary(MintOp::kShl, wide, Varnode::constant(item.bit, 1)));
    }
    return value;
}

void RestLifter::readFlagWord(const Varnode& value, unsigned most) {
    for (const FlagBit& item : kFlagBits) if (item.bit < most) setFlag(item.offset, bitAt(b_, value, Varnode::constant(item.bit, 1)));
}

bool RestLifter::flags() {
    const Varnode ah = Varnode::reg(x86::kRax + 1, 1);
    const auto slot = [&]() -> u8 { return small() ? 2 : word_; };
    switch (i_.id) {
        case X86_INS_CLC: setFlag(x86::kFlagCf, zero(1)); return true;
        case X86_INS_STC: setFlag(x86::kFlagCf, Varnode::constant(1, 1)); return true;
        case X86_INS_CMC: setFlag(x86::kFlagCf, logicalNot(b_, flag(x86::kFlagCf))); return true;
        case X86_INS_CLD: setFlag(x86::kFlagDf, zero(1)); return true;
        case X86_INS_STD: setFlag(x86::kFlagDf, Varnode::constant(1, 1)); return true;
        case X86_INS_LAHF: b_.assign(ah, flagWord(1)); return true;
        case X86_INS_SAHF: readFlagWord(ah, 8); return true;
        case X86_INS_PUSHF: case X86_INS_PUSHFD: case X86_INS_PUSHFQ: {
            const u8 size = slot();
            const Varnode system = b_.newTemp(size);
            b_.emit(MintOp::kUndefined, system);
            push(b_.binary(MintOp::kOr, flagWord(size), b_.binary(MintOp::kAnd, system, number(kSystemFlags, size))));
            return true;
        }
        case X86_INS_POPF: case X86_INS_POPFD: case X86_INS_POPFQ: {
            const u8 size = slot();
            readFlagWord(pop(size), size * 8);
            return true;
        }
        default: return false;
    }
}

// ----------------------------------------------------------- counted jumps

bool RestLifter::counted() {
    const bool loops = i_.id == X86_INS_LOOP || i_.id == X86_INS_LOOPE || i_.id == X86_INS_LOOPNE;
    if ((!loops && i_.id != X86_INS_JCXZ && i_.id != X86_INS_JECXZ && i_.id != X86_INS_JRCXZ) || !operands({X86_OP_IMM})) return false;
    const u8 width = loops ? x86_.addr_size : i_.id == X86_INS_JCXZ ? 2 : i_.id == X86_INS_JECXZ ? 4 : 8;
    if ((width != 2 && width != 4 && width != 8) || width > word_) return false;
    const Varnode counter = Varnode::reg(x86::kRcx, width);
    Varnode taken;
    if (loops) {
        // The flags stay as they are.
        const Varnode left = b_.binary(MintOp::kSub, counter, Varnode::constant(1, width));
        writeGpr(x86::kRcx, left, b_);
        taken = b_.binary(MintOp::kNotEqual, left, zero(width));
        if (i_.id == X86_INS_LOOPE) taken = b_.binary(MintOp::kAnd, taken, flag(x86::kFlagZf));
        if (i_.id == X86_INS_LOOPNE) taken = b_.binary(MintOp::kAnd, taken, logicalNot(b_, flag(x86::kFlagZf)));
    } else {
        taken = b_.binary(MintOp::kEqual, counter, zero(width));
    }
    b_.emit(MintOp::kCondBranch, Varnode::invalid(), taken, constant(static_cast<u64>(ops_[0].imm)));
    return true;
}

// ----------------------------------------------- rotates through the carry

/// The value and the carry together are one ring of n + 1 bits.
bool RestLifter::throughCarry() {
    const bool left = i_.id == X86_INS_RCL;
    if ((!left && i_.id != X86_INS_RCR) || x86_.op_count < 1 || prefixed(X86_PREFIX_LOCK)) return false;
    const Operand target = readOperand(i_, ops_[0], b_);
    if (!target.value.valid()) return false;
    const u8 width = target.value.size;
    const unsigned bits = width * 8, limit = width == 8 ? 63 : 31;
    // The form that shifts by one can come without the count.
    const Varnode given = x86_.op_count > 1 ? readOperand(i_, ops_[1], b_).value : Varnode::constant(1, 1);
    if (!given.valid() || (!given.isConstant() && width < 4)) return false;
    const Varnode value = target.value, carry = b_.resize(flag(x86::kFlagCf), width, false);
    const auto shift = [&](bool up, const Varnode& what, const Varnode& by) {
        return by.isConstant() && by.offset == 0 ? what : b_.binary(up ? MintOp::kShl : MintOp::kShrU, what, by);
    };
    const auto less = [&](const Varnode& a, const Varnode& b) {
        return a.isConstant() && b.isConstant() ? number(a.offset - b.offset, 1) : b_.binary(MintOp::kSub, a, b);
    };
    Varnode count, preserve;
    if (given.isConstant()) {
        count = Varnode::constant((given.offset & limit) % (bits + 1), 1);
        if (count.offset == 0) return true;
    } else {
        count = b_.binary(MintOp::kAnd, b_.resize(given, 1, false), Varnode::constant(limit, 1));
        preserve = b_.binary(MintOp::kEqual, count, zero(1));
    }
    const Varnode one = Varnode::constant(1, 1), all = Varnode::constant(bits, 1);
    const bool byOne = count.isConstant() && count.offset == 1, whole = count.isConstant() && count.offset == bits;
    // Three parts: what is moved, the carry next to it, and what comes around. A count of all bits moves everything out.
    Varnode result = shift(true, carry, left ? less(count, one) : less(all, count));
    if (!whole) result = b_.binary(MintOp::kOr, shift(left, value, count), result);
    if (!byOne) result = b_.binary(MintOp::kOr, result, shift(!left, shift(!left, value, one), less(all, count)));
    const Varnode out = bitAt(b_, value, left ? less(all, count) : less(count, one));
    Varnode overflow;
    if (byOne) overflow = b_.binary(MintOp::kXor, topBit(b_, result), left ? out : topBit(b_, value));
    if (preserve.valid()) result = select(preserve, value, result);
    // Both flags come from what is there before the write.
    const Varnode before = held(out);
    if (overflow.valid()) overflow = held(overflow);
    writeOperand(ops_[0], target, result, b_);
    writeCountedFlag(b_, x86::kFlagCf, preserve, before);
    writeCountedFlag(b_, x86::kFlagOf, preserve, overflow);
    return true;
}

// ------------------------------------------------------------- bit strings

bool RestLifter::bitString() {
    const bool test = i_.id == X86_INS_BT, set = i_.id == X86_INS_BTS, clear = i_.id == X86_INS_BTR, turn = i_.id == X86_INS_BTC;
    if ((!test && !set && !clear && !turn) || x86_.op_count != 2 || ops_[0].type != X86_OP_MEM) return false;
    const bool locked = prefixed(X86_PREFIX_LOCK), named = ops_[1].type == X86_OP_REG;
    if ((!named && !locked) || (test && locked)) return false;  // With a constant the bit lies in the operand itself.
    const u8 width = ops_[0].size;
    if (width != 2 && width != 4 && width != 8) return false;
    const Varnode index = readOperand(i_, ops_[1], b_).value;
    Varnode address = effectiveAddress(i_, ops_[0], b_), bit;
    if (named) {
        // The index has a sign and counts from the first bit of the string, however far away that is.
        const Varnode unit = b_.binary(MintOp::kShrS, b_.resize(index, word_, true), Varnode::constant(width == 8 ? 6 : width == 4 ? 5 : 4, 1));
        address = b_.binary(MintOp::kAdd, address, b_.binary(MintOp::kMul, unit, constant(width)));
        bit = b_.binary(MintOp::kAnd, b_.resize(index, 1, false), Varnode::constant(width * 8 - 1, 1));
    } else {
        bit = Varnode::constant(index.offset & (width * 8u - 1), 1);
    }
    Varnode before;
    if (test) before = load(address, width);
    else {
        const Varnode one = bit.isConstant() ? number(u64{1} << bit.offset, width) : b_.binary(MintOp::kShl, Varnode::constant(1, width), bit);
        const Varnode mask = !clear ? one : one.isConstant() ? number(~one.offset, width) : b_.unary(MintOp::kNot, one, width);
        if (locked) {
            before = b_.newTemp(width);
            b_.emit(set ? MintOp::kAtomicOr : clear ? MintOp::kAtomicAnd : MintOp::kAtomicXor, before, address, mask);
        } else {
            before = load(address, width);
            store(address, b_.binary(set ? MintOp::kOr : clear ? MintOp::kAnd : MintOp::kXor, before, mask));
        }
    }
    setFlag(x86::kFlagCf, bitAt(b_, before, bit));
    unknownFlags({x86::kFlagOf, x86::kFlagSf, x86::kFlagAf, x86::kFlagPf});
    return true;
}

// ------------------------------------------------- wide compare-and-exchange

bool RestLifter::wideExchange() {
    const bool wide = i_.id == X86_INS_CMPXCHG16B;
    if ((!wide && i_.id != X86_INS_CMPXCHG8B) || !operands({X86_OP_MEM})) return false;
    const bool locked = prefixed(X86_PREFIX_LOCK);
    const u8 half = wide ? 8 : 4;
    if (locked && wide) return false;  // No atomic operation of the IR has 16 bytes.
    const Varnode low = Varnode::reg(x86::kRax, half), high = Varnode::reg(x86::kRdx, half);
    const Varnode newLow = Varnode::reg(x86::kRbx, half), newHigh = Varnode::reg(x86::kRcx, half);
    const Varnode address = effectiveAddress(i_, ops_[0], b_);
    Varnode foundLow, foundHigh, same;
    if (locked) {
        const auto joined = [&](const Varnode& lower, const Varnode& upper) {
            return b_.binary(MintOp::kOr, b_.resize(lower, 8, false), b_.binary(MintOp::kShl, b_.resize(upper, 8, false), Varnode::constant(32, 1)));
        };
        const Varnode expected = joined(low, high), found = b_.newTemp(8);
        b_.emit(MintOp::kAtomicCompareExchange, found, address, expected, joined(newLow, newHigh));
        same = b_.binary(MintOp::kEqual, found, expected);
        foundLow = b_.resize(found, 4, false);
        foundHigh = b_.resize(b_.binary(MintOp::kShrU, found, Varnode::constant(32, 1)), 4, false);
    } else {
        const Varnode upper = b_.binary(MintOp::kAdd, address, constant(half));
        foundLow = load(address, half);
        foundHigh = load(upper, half);
        same = b_.binary(MintOp::kAnd, b_.binary(MintOp::kEqual, foundLow, low), b_.binary(MintOp::kEqual, foundHigh, high));
        // It always writes. Without a match that is what was there.
        store(address, select(same, newLow, foundLow));
        store(upper, select(same, newHigh, foundHigh));
    }
    setFlag(x86::kFlagZf, same);
    for (const auto& [place, found] : {std::make_pair(x86::kRax, foundLow), std::make_pair(x86::kRdx, foundHigh)}) {
        if (half == word_) { b_.assign(Varnode::reg(place, half), found); continue; }
        // Two halves of 32 bits in 64-bit code: the upper halves of the registers only change when the registers do.
        const Varnode whole = Varnode::reg(place, 8);
        b_.assign(whole, select(same, whole, b_.resize(found, 8, false)));
    }
    return true;
}

// ---------------------------------------------- BMI, MOVBE and the two carries

bool RestLifter::bits() {
    const auto value = [&](unsigned n) { return readOperand(i_, ops_[n], b_).value; };
    const auto below = [&](const Varnode& count, u8 width) {  // As many ones as `count` says, which is less than the width.
        return b_.binary(MintOp::kSub, b_.binary(MintOp::kShl, Varnode::constant(1, width), count), Varnode::constant(1, width));
    };
    if (x86_.op_count < 2 || x86_.op_count > 3 || prefixed(X86_PREFIX_LOCK)) return false;
    const u8 width = ops_[0].size;
    if (i_.id == X86_INS_MOVBE) {
        if (x86_.op_count != 2 || (width != 2 && width != 4 && width != 8)) return false;
        write(ops_[0], b_.unary(MintOp::kByteSwap, value(1), width));
        return true;
    }
    if (width != 4 && width != 8) return false;
    const Varnode one = Varnode::constant(1, width);
    const unsigned last = width * 8 - 1;
    switch (i_.id) {
        case X86_INS_ADCX: case X86_INS_ADOX: {
            // Each has a carry of its own, and no other flag changes.
            const u64 place = i_.id == X86_INS_ADCX ? x86::kFlagCf : x86::kFlagOf;
            const Varnode left = value(0), right = value(1), in = b_.resize(flag(place), width, false);
            const Varnode sum = b_.binary(MintOp::kAdd, left, right), result = b_.binary(MintOp::kAdd, sum, in);
            const Varnode carry = b_.binary(MintOp::kOr, b_.binary(MintOp::kCarryAdd, left, right), b_.binary(MintOp::kCarryAdd, sum, in));
            setFlag(place, carry);
            write(ops_[0], result);
            return true;
        }
        case X86_INS_BLSI: case X86_INS_BLSR: case X86_INS_BLSMSK: {
            const Varnode source = held(value(1));
            const Varnode result = i_.id == X86_INS_BLSI ? b_.binary(MintOp::kAnd, source, b_.unary(MintOp::kNeg, source, width))
                : b_.binary(i_.id == X86_INS_BLSR ? MintOp::kAnd : MintOp::kXor, source, b_.binary(MintOp::kSub, source, one));
            resultFlags(result);
            setFlag(x86::kFlagCf, b_.binary(i_.id == X86_INS_BLSI ? MintOp::kNotEqual : MintOp::kEqual, source, zero(width)));
            setFlag(x86::kFlagOf, zero(1));
            unknownFlags({x86::kFlagAf, x86::kFlagPf});
            write(ops_[0], result);
            return true;
        }
        case X86_INS_ANDN: {
            const Varnode result = b_.binary(MintOp::kAnd, b_.unary(MintOp::kNot, value(1), width), value(2));
            resultFlags(result);
            setFlag(x86::kFlagCf, zero(1));
            setFlag(x86::kFlagOf, zero(1));
            unknownFlags({x86::kFlagAf, x86::kFlagPf});
            write(ops_[0], result);
            return true;
        }
        case X86_INS_BZHI: {
            const Varnode source = held(value(1)), count = held(b_.resize(value(2), 1, false));
            const Varnode inside = b_.binary(MintOp::kLessU, count, Varnode::constant(last + 1, 1));
            const Varnode result = select(inside, b_.binary(MintOp::kAnd, source, below(count, width)), source);
            resultFlags(result);
            setFlag(x86::kFlagCf, logicalNot(b_, inside));
            setFlag(x86::kFlagOf, zero(1));
            unknownFlags({x86::kFlagAf, x86::kFlagPf});
            write(ops_[0], result);
            return true;
        }
        case X86_INS_BEXTR: {
            const Varnode source = held(value(1)), control = held(value(2));
            const Varnode start = b_.resize(control, 1, false);
            const Varnode length = b_.resize(b_.binary(MintOp::kShrU, control, Varnode::constant(8, 1)), 1, false);
            const auto inside = [&](const Varnode& count) { return b_.binary(MintOp::kLessU, count, Varnode::constant(last + 1, 1)); };
            const Varnode moved = select(inside(start), b_.binary(MintOp::kShrU, source, start), zero(width));
            const Varnode result = select(inside(length), b_.binary(MintOp::kAnd, moved, below(length, width)), moved);
            setFlag(x86::kFlagZf, b_.binary(MintOp::kEqual, result, zero(width)));
            setFlag(x86::kFlagCf, zero(1));
            setFlag(x86::kFlagOf, zero(1));
            unknownFlags({x86::kFlagSf, x86::kFlagAf, x86::kFlagPf});
            write(ops_[0], result);
            return true;
        }
        case X86_INS_MULX: {
            const Varnode left = Varnode::reg(x86::kRdx, width), right = value(2);
            const Varnode low = b_.binary(MintOp::kMul, left, right), high = b_.binary(MintOp::kMulHiU, left, right);
            write(ops_[1], low);  // When both name one register, it gets the upper half.
            write(ops_[0], high);
            return true;
        }
        case X86_INS_RORX:
            write(ops_[0], b_.binary(MintOp::kRotR, value(1), Varnode::constant(static_cast<u64>(ops_[2].imm) & last, 1)));
            return true;
        case X86_INS_SARX: case X86_INS_SHLX: case X86_INS_SHRX: {
            const Varnode source = value(1), count = b_.binary(MintOp::kAnd, b_.resize(value(2), 1, false), Varnode::constant(last, 1));
            write(ops_[0], b_.binary(i_.id == X86_INS_SARX ? MintOp::kShrS : i_.id == X86_INS_SHLX ? MintOp::kShl : MintOp::kShrU, source, count));
            return true;
        }
        default: return false;
    }
}

// ----------------------------------------------------------------- strings

/// The number that `value` holds in front of operation `before`, when the same block put it there.
std::optional<u64> RestLifter::literal(const Varnode& value, u32 before) const {
    if (value.isConstant()) return value.offset;
    const auto& insns = b_.function()->insns;
    for (u32 n = before; n-- > b_.blockFirst();) {
        const IrInsn& insn = insns[n];
        if (insn.op == MintOp::kCall || insn.op == MintOp::kCallInd || insn.op == MintOp::kIntrinsic) return std::nullopt;
        if (!insn.dest.valid() || !insn.dest.overlaps(value)) continue;
        if (insn.dest.offset != value.offset || insn.dest.size < value.size || (insn.op != MintOp::kCopy && insn.op != MintOp::kZeroExt)) return std::nullopt;
        const auto found = literal(insn.a, n);
        return found ? std::optional<u64>(number(*found, value.size).offset) : std::nullopt;
    }
    return std::nullopt;
}

bool RestLifter::strings() {
    enum class Kind { kMove, kCompare, kScan, kStore, kLoad } kind = Kind::kMove;
    u8 width = 0;
    const auto is = [&](Kind what, u16 b, u16 w, u16 d, u16 q) {
        width = i_.id == b ? 1 : i_.id == w ? 2 : i_.id == d ? 4 : i_.id == q ? 8 : 0;
        kind = what;
        return width != 0;
    };
    if (!is(Kind::kMove, X86_INS_MOVSB, X86_INS_MOVSW, X86_INS_MOVSD, X86_INS_MOVSQ) &&
        !is(Kind::kCompare, X86_INS_CMPSB, X86_INS_CMPSW, X86_INS_CMPSD, X86_INS_CMPSQ) &&
        !is(Kind::kScan, X86_INS_SCASB, X86_INS_SCASW, X86_INS_SCASD, X86_INS_SCASQ) &&
        !is(Kind::kStore, X86_INS_STOSB, X86_INS_STOSW, X86_INS_STOSD, X86_INS_STOSQ) &&
        !is(Kind::kLoad, X86_INS_LODSB, X86_INS_LODSW, X86_INS_LODSD, X86_INS_LODSQ)) return false;
    // `movsd` and `cmpsd` are also the names of vector instructions, which have other operands.
    if ((kind == Kind::kMove || kind == Kind::kCompare) && !operands({X86_OP_MEM, X86_OP_MEM})) return false;
    const bool whileEqual = prefixed(X86_PREFIX_REPE), whileOther = prefixed(X86_PREFIX_REPNE), repeats = whileEqual || whileOther;
    const bool compares = kind == Kind::kCompare || kind == Kind::kScan;
    if (x86_.addr_size != word_ || (whileOther && !compares) || (repeats && !b_.guardsAllowed())) return false;

    // One step, and then it runs again from the start. That is also what the processor does after an interrupt.
    const Varnode counter = gpr(x86::kRcx), from = gpr(x86::kRsi), to = gpr(x86::kRdi), accumulator = Varnode::reg(x86::kRax, width);
    IrBuilder::Guard guard;
    guard.repeats = true;
    guard.next = i_.address + i_.size;
    if (repeats) {
        const auto known = literal(counter, b_.insnCount());
        guard.always = known && *known != 0;
        if (!guard.always) b_.emit(MintOp::kCondBranch, Varnode::invalid(), b_.binary(MintOp::kEqual, counter, zero(word_)), constant(guard.next));
        guard.body = b_.insnCount();
    }
    const Varnode step = select(flag(x86::kFlagDf), number(~u64{0} * width, word_), constant(width));
    const auto source = [&]() -> Varnode {
        for (u8 n = 0; n < x86_.op_count; ++n)
            if (ops_[n].type == X86_OP_MEM && (ops_[n].mem.base == X86_REG_RSI || ops_[n].mem.base == X86_REG_ESI)) return effectiveAddress(i_, ops_[n], b_);
        return from;
    };
    const auto advance = [&](const Varnode& pointer) { b_.assign(pointer, b_.binary(MintOp::kAdd, pointer, step)); };
    switch (kind) {
        case Kind::kMove: store(to, load(source(), width)); advance(from); advance(to); break;
        case Kind::kStore: store(to, accumulator); advance(to); break;
        case Kind::kLoad: writeGpr(x86::kRax, load(source(), width), b_); advance(from); break;
        case Kind::kCompare: case Kind::kScan: {
            const Varnode left = kind == Kind::kScan ? accumulator : load(source(), width), right = load(to, width);
            setArithmeticFlags(b_, MintOp::kSub, left, right, b_.binary(MintOp::kSub, left, right));
            if (kind == Kind::kCompare) advance(from);
            advance(to);
            break;
        }
    }
    if (!repeats) return true;
    const Varnode left = b_.binary(MintOp::kSub, counter, constant(1));
    b_.assign(counter, left);
    Varnode again = b_.binary(MintOp::kNotEqual, left, zero(word_));
    if (compares) again = b_.binary(MintOp::kAnd, again, whileEqual ? flag(x86::kFlagZf) : logicalNot(b_, flag(x86::kFlagZf)));
    b_.emit(MintOp::kCondBranch, Varnode::invalid(), again, constant(i_.address));
    guard.otherwise = guard.end = b_.insnCount();
    b_.guards().push_back(guard);
    return true;
}

}  // namespace

bool liftX86Rest(const cs_insn& insn, IrBuilder& builder) { return RestLifter(insn, builder).lift(); }

void settleDirection(IrFunction* function) {
    const Varnode direction = Varnode::reg(x86::kFlagDf, 1);
    const auto reads = [&](const IrInsn& insn) { return insn.a == direction || insn.b == direction || insn.c == direction; };
    if (std::none_of(function->insns.begin(), function->insns.end(), reads)) return;
    enum : u8 { kClear = 0, kSet = 1, kUnknown = 2, kNotReached = 3 };
    std::vector<u8> entered(function->blocks.size(), kNotReached);
    std::vector<u32> pending;
    const auto enter = [&](u32 block, u8 state) {
        const u8 both = entered[block] == kNotReached || entered[block] == state ? state : u8{kUnknown};
        if (both == entered[block]) return;
        entered[block] = both;
        pending.push_back(block);
    };
    const auto after = [&](const IrInsn& insn, u8 state) -> u8 {
        if (insn.op == MintOp::kCall || insn.op == MintOp::kCallInd) return kClear;
        if (!insn.dest.valid() || !insn.dest.overlaps(direction)) return state;
        return insn.op != MintOp::kCopy || !insn.a.isConstant() ? u8{kUnknown} : insn.a.offset != 0 ? u8{kSet} : u8{kClear};
    };
    for (const IrBlock& block : function->blocks) {
        if (block.predecessors.empty()) enter(block.id, kClear);
        for (const ExceptionCfgEdge& edge : block.exceptionSuccessors) if (edge.target < function->blocks.size()) enter(edge.target, kClear);
    }
    while (!pending.empty()) {
        const IrBlock& block = function->blocks[pending.back()];
        pending.pop_back();
        u8 state = entered[block.id];
        for (u32 n = 0; n < block.insnCount; ++n) state = after(function->insns[block.firstInsn + n], state);
        for (const u32 next : block.successors) if (next < function->blocks.size()) enter(next, state);
    }
    for (const IrBlock& block : function->blocks) {
        u8 state = entered[block.id];
        for (u32 n = 0; n < block.insnCount; ++n) {
            IrInsn& insn = function->insns[block.firstInsn + n];
            if (state <= kSet && reads(insn)) {
                if (insn.op == MintOp::kSelect && insn.a == direction) {
                    insn.op = MintOp::kCopy;
                    insn.a = state == kSet ? insn.b : insn.c;
                    insn.b = insn.c = Varnode::invalid();
                }
                for (Varnode* value : {&insn.a, &insn.b, &insn.c}) if (*value == direction) *value = Varnode::constant(state, 1);
            }
            state = after(insn, state);
        }
    }
}

}  // namespace mint
