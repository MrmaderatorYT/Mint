// The x87 floating-point unit -> MintIR.
//
// Its eight registers form a stack, and st(0) is the top. The IR names them in the same way: a push
// gives every value the next name, a pop the previous one. SSA makes those copies vanish. Which of the
// eight registers is the top is not modelled. Code can only see that in the status word, and there
// these bits are unknown.
//
// Decoded from the opcode, because Capstone names some operations after their direction and leaves out
// one operand of others.

#include "mint/ir/lifter_internal.h"

#include <algorithm>
#include <initializer_list>
#include <utility>

#include "mint/ir/registers.h"

namespace mint {
namespace {

constexpr u8 kReal = x86::kStSize;

Varnode st(unsigned n) { return Varnode::reg(x86::kStN(n), kReal); }

/// The first byte of the opcode, behind the prefixes.
u8 opcodeByte(const cs_insn& insn, bool wide) {
    for (unsigned at = 0; at < insn.size && at < sizeof(insn.bytes); ++at) {
        const u8 byte = insn.bytes[at];
        const bool prefix = byte == 0x66 || byte == 0x67 || byte == 0xf0 || byte == 0xf2 || byte == 0xf3 || byte == 0x2e ||
                            byte == 0x36 || byte == 0x3e || byte == 0x26 || byte == 0x64 || byte == 0x65;
        if (!prefix && !(wide && (byte & 0xf0) == 0x40)) return byte;
    }
    return 0;
}

class X87 {
public:
    X87(const cs_insn& insn, IrBuilder& builder) : insn_(insn), b_(builder) {}

    /// False, and nothing is written, when the instruction has no model.
    bool lift(u8 opcode) {
        if (opcode == 0x9b) return true;  // Waits for exceptions, and nothing here raises one.
        const cs_x86& x86 = insn_.detail->x86;
        const unsigned operation = x86.modrm >> 3 & 7;
        if (x86.modrm >= 0xc0) return registers(opcode, operation, x86.modrm & 7);
        return x86.op_count == 1 && x86.operands[0].type == X86_OP_MEM && memory(opcode, operation, x86.operands[0]);
    }

private:
    // ------------------------------------------------------------ the stack
    Varnode undefined(u8 size = kReal) {
        const Varnode value = b_.newTemp(size);
        b_.emit(MintOp::kUndefined, value);
        return value;
    }
    Varnode snapshot(const Varnode& value) {
        const Varnode copy = b_.newTemp(value.size);
        b_.assign(copy, value);
        return copy;
    }
    /// `value` must not be one of the registers.
    void push(const Varnode& value) {
        for (unsigned n = 7; n > 0; --n) b_.assign(st(n), st(n - 1));
        b_.assign(st(0), value);
    }
    void pop() {
        for (unsigned n = 0; n < 7; ++n) b_.assign(st(n), st(n + 1));
        b_.emit(MintOp::kUndefined, st(7));
    }

    // ------------------------------------------------------------ the control and status words
    static Varnode control() { return Varnode::reg(x86::kFpuControl, 2); }
    /// Two bits of the control word, which count the modes as kFloatRound does.
    Varnode rounding() {
        const Varnode mode = b_.binary(MintOp::kShrU, control(), Varnode::constant(10, 1));
        return b_.resize(b_.binary(MintOp::kAnd, mode, Varnode::constant(3, 2)), 1, false);
    }
    Varnode status() {
        const auto code = [&](u64 at, u64 place) { return b_.binary(MintOp::kShl, b_.resize(Varnode::reg(at, 1), 2, false), Varnode::constant(place, 1)); };
        const Varnode codes = b_.binary(MintOp::kOr, b_.binary(MintOp::kOr, code(x86::kFpuC0, 8), code(x86::kFpuC2, 10)), code(x86::kFpuC3, 14));
        // C1, the number of the top register and the exception flags.
        return b_.binary(MintOp::kOr, codes, b_.binary(MintOp::kAnd, undefined(2), Varnode::constant(0xb8ff, 2)));
    }
    void forgetCodes() {
        for (u64 code : {x86::kFpuC0, x86::kFpuC2, x86::kFpuC3}) b_.emit(MintOp::kUndefined, Varnode::reg(code, 1));
    }

    // ------------------------------------------------------------ operations
    Varnode convert(const Varnode& value, u8 size) {
        return value.size == size ? value : b_.unary(MintOp::kFloatConvert, value, size);
    }
    Varnode constant(u64 number) { return convert(Varnode::constant(number, 8), kReal); }
    /// A constant with more bits than a double has, as the sum of two.
    Varnode constant(u64 number, u64 rest) { return b_.binary(MintOp::kFloatAdd, constant(number), constant(rest)); }

    /// The arithmetic behind the number in the middle of ModRM. It is the same one for every form.
    Varnode compute(unsigned operation, const Varnode& other) {
        switch (operation) {
            case 0: return b_.binary(MintOp::kFloatAdd, st(0), other);
            case 1: return b_.binary(MintOp::kFloatMul, st(0), other);
            case 4: return b_.binary(MintOp::kFloatSub, st(0), other);
            case 5: return b_.binary(MintOp::kFloatSub, other, st(0));
            case 6: return b_.binary(MintOp::kFloatDiv, st(0), other);
            default: return b_.binary(MintOp::kFloatDiv, other, st(0));
        }
    }
    /// Compares st(0) with `other` into the condition codes, or into the flags of the processor. Both
    /// lie at the same places of a byte: C0 and CF, C2 and PF, C3 and ZF.
    void compare(const Varnode& other, bool flags = false) {
        const Varnode unordered = b_.binary(MintOp::kFloatUnordered, st(0), other);
        const Varnode equal = b_.binary(MintOp::kFloatEqual, st(0), other);
        const Varnode less = b_.binary(MintOp::kFloatLess, st(0), other);
        b_.assign(Varnode::reg(flags ? x86::kFlagCf : x86::kFpuC0, 1), b_.binary(MintOp::kOr, unordered, less));
        b_.assign(Varnode::reg(flags ? x86::kFlagPf : x86::kFpuC2, 1), unordered);
        b_.assign(Varnode::reg(flags ? x86::kFlagZf : x86::kFpuC3, 1), b_.binary(MintOp::kOr, unordered, equal));
        if (flags) for (u64 other : {x86::kFlagOf, x86::kFlagSf, x86::kFlagAf}) b_.emit(MintOp::kUndefined, Varnode::reg(other, 1));
    }
    Varnode condition(unsigned number) {
        const Varnode carry = Varnode::reg(x86::kFlagCf, 1), zero = Varnode::reg(x86::kFlagZf, 1);
        return number == 0 ? carry : number == 1 ? zero : number == 2 ? b_.binary(MintOp::kOr, carry, zero) : Varnode::reg(x86::kFlagPf, 1);
    }

    // ------------------------------------------------------------ memory
    Varnode read(const cs_x86_op& operand, u8 size, bool integer = false) {
        const Varnode value = b_.newTemp(size), address = effectiveAddress(insn_, operand, b_);
        b_.emit(MintOp::kLoad, value, address);
        return integer ? b_.unary(MintOp::kIntToFloat, value, kReal) : convert(value, kReal);
    }
    void write(const cs_x86_op& operand, const Varnode& value) {
        const Varnode address = effectiveAddress(insn_, operand, b_);
        b_.emit(MintOp::kStore, Varnode::invalid(), address, value);
    }
    void writeInteger(const cs_x86_op& operand, u8 size, bool truncates) {
        const Varnode whole = truncates ? st(0) : b_.binary(MintOp::kFloatRound, st(0), rounding());
        Varnode value = b_.unary(MintOp::kFloatToInt, whole, std::max<u8>(size, 4));
        if (size == 2) {
            // A number that does not fit gives the lowest one of its own width.
            const Varnode low = b_.resize(value, 2, false);
            const Varnode fits = b_.binary(MintOp::kEqual, b_.resize(low, 4, true), value);
            value = b_.newTemp(2);
            b_.emit(MintOp::kSelect, value, fits, low, Varnode::constant(0x8000, 2));
        }
        write(operand, value);
    }

    bool memory(u8 opcode, unsigned operation, const cs_x86_op& operand) {
        if (opcode == 0xd8 || opcode == 0xda || opcode == 0xdc || opcode == 0xde) {
            const Varnode other = read(operand, opcode == 0xdc ? 8 : opcode == 0xde ? 2 : 4, opcode == 0xda || opcode == 0xde);
            if (operation != 2 && operation != 3) {
                b_.assign(st(0), compute(operation, other));
                return true;
            }
            compare(other);
            if (operation == 3) pop();
            return true;
        }
        if (opcode == 0xd9 && operation >= 4) {
            if (operation == 5) b_.emit(MintOp::kLoad, control(), effectiveAddress(insn_, operand, b_));
            else if (operation == 7) write(operand, control());
            else return false;  // fldenv and fnstenv
            return true;
        }
        if (opcode == 0xdd && operation == 7) {
            write(operand, status());
            return true;
        }
        // The rest loads and stores st(0): as an integer behind DB and DF, but for the ten bytes of the
        // register itself, and as a number behind D9 and DD.
        const bool integer = opcode == 0xdb || opcode == 0xdf;
        if (operation >= 4) {
            if (opcode == 0xdb && operation == 5) push(snapshot(read(operand, kReal)));
            else if (opcode == 0xdb && operation == 7) { write(operand, st(0)); pop(); }
            else if (opcode == 0xdf && operation == 5) push(read(operand, 8, true));
            else if (opcode == 0xdf && operation == 7) { writeInteger(operand, 8, false); pop(); }
            else return false;  // fbld, fbstp, frstor and fnsave
            return true;
        }
        const u8 size = opcode == 0xdd ? 8 : opcode == 0xdf ? 2 : 4;
        if (operation == 0) {
            push(read(operand, size, integer));
        } else if (operation == 1) {
            if (opcode == 0xd9) return false;
            writeInteger(operand, opcode == 0xdd ? 8 : size, true);
            pop();
        } else {
            if (integer) writeInteger(operand, size, false);
            else write(operand, convert(st(0), size));
            if (operation == 3) pop();
        }
        return true;
    }

    // ------------------------------------------------------------ registers
    bool registers(u8 opcode, unsigned operation, unsigned i) {
        const bool both = operation == 3 && i == 1;  // st(0) and st(1) are compared, and both go.
        switch (opcode) {
            case 0xd8:
                if (operation == 2 || operation == 3) compare(st(i));
                else b_.assign(st(0), compute(operation, st(i)));
                if (operation == 3) pop();
                return true;
            case 0xd9: return operation < 4 ? moves(operation, i) : functions(operation, i);
            case 0xda: case 0xdb:
                if (operation < 4) {
                    Varnode moved = condition(operation);
                    if (opcode == 0xdb) moved = b_.binary(MintOp::kEqual, moved, Varnode::constant(0, 1));
                    b_.emit(MintOp::kSelect, st(0), moved, st(i), st(0));
                    return true;
                }
                if (opcode == 0xda) {
                    if (operation != 5 || i != 1) return false;
                    compare(st(1));
                    pop();
                    pop();
                    return true;
                }
                if (operation == 4) return environment(i);
                if (operation == 7) return false;
                compare(st(i), true);
                return true;
            case 0xdc: case 0xde:
                if (operation == 2 || operation == 3) {
                    if (opcode == 0xdc || !both) return false;
                    compare(st(1));
                    pop();
                } else {
                    b_.assign(st(i), compute(operation, st(i)));
                }
                if (opcode == 0xde) pop();
                return true;
            case 0xdd:
                if (operation == 0) b_.emit(MintOp::kUndefined, st(i));
                else if (operation == 2 || operation == 3) { if (i != 0) b_.assign(st(i), st(0)); }
                else if (operation == 4 || operation == 5) compare(st(i));
                else return false;
                if (operation == 3 || operation == 5) pop();
                return true;
            case 0xdf:
                if (operation == 4) {
                    if (i != 0) return false;
                    b_.assign(Varnode::reg(x86::kRax, 2), status());
                    return true;
                }
                if (operation == 0) b_.emit(MintOp::kUndefined, st(i));
                else if (operation == 5 || operation == 6) compare(st(i), true);
                else return false;
                pop();
                return true;
            default: return false;
        }
    }

    bool moves(unsigned operation, unsigned i) {
        if (operation == 0) {
            push(snapshot(st(i)));
        } else if (operation == 1) {
            const Varnode top = snapshot(st(0));
            b_.assign(st(0), st(i));
            b_.assign(st(i), top);
        } else if (operation != 2 || i != 0) {
            return false;
        }
        return true;
    }

    bool environment(unsigned i) {
        if (i > 4) return false;
        if (i == 2) forgetCodes();
        if (i == 3) {
            // The registers only count as empty then. A program that reads one has pushed a number before.
            b_.assign(control(), Varnode::constant(0x37f, 2));
            for (u64 code : {x86::kFpuC0, x86::kFpuC2, x86::kFpuC3}) b_.assign(Varnode::reg(code, 1), Varnode::constant(0, 1));
        }
        return true;
    }

    /// D9 E0 to FF. What the unit computes there with a series has no operation in the IR. Its result
    /// is unknown, and the stack is not.
    bool functions(unsigned operation, unsigned i) {
        const auto unknown = [&] { b_.emit(MintOp::kUndefined, st(0)); };
        switch (operation << 4 | i) {
            case 0x40: b_.assign(st(0), b_.unary(MintOp::kFloatNeg, st(0), kReal)); return true;
            case 0x41: b_.assign(st(0), b_.unary(MintOp::kFloatAbs, st(0), kReal)); return true;
            case 0x44: compare(constant(0)); return true;
            case 0x45: forgetCodes(); return true;

            case 0x50: push(constant(0x3ff0000000000000)); return true;                      // 1
            case 0x51: push(constant(0x400a934f0979a371, 0x3ca7f00000000000)); return true;  // log2(10)
            case 0x52: push(constant(0x3ff71547652b82fe, 0x3c77800000000000)); return true;  // log2(e)
            case 0x53: push(constant(0x400921fb54442d18, 0x3ca1a80000000000)); return true;  // pi
            case 0x54: push(constant(0x3fd34413509f79ff, 0xbc49c00000000000)); return true;  // log10(2)
            case 0x55: push(constant(0x3fe62e42fefa39ef, 0x3c7ac00000000000)); return true;  // ln(2)
            case 0x56: push(constant(0)); return true;

            case 0x60: unknown(); return true;                                               // f2xm1
            case 0x61: case 0x63: case 0x71: pop(); unknown(); return true;                  // fyl2x, fpatan, fyl2xp1
            case 0x62: unknown(); push(constant(0x3ff0000000000000)); forgetCodes(); return true;  // fptan
            case 0x64: unknown(); push(undefined()); return true;                            // fxtract
            case 0x65: case 0x70: unknown(); forgetCodes(); return true;                     // fprem1, fprem
            case 0x66: case 0x67: {                                                          // fdecstp, fincstp
                const bool up = i == 6;
                const Varnode last = snapshot(st(up ? 7 : 0));
                for (unsigned n = 0; n < 7; ++n) up ? b_.assign(st(7 - n), st(6 - n)) : b_.assign(st(n), st(n + 1));
                b_.assign(st(up ? 0 : 7), last);
                return true;
            }
            case 0x72: b_.assign(st(0), b_.unary(MintOp::kFloatSqrt, st(0), kReal)); return true;
            case 0x73: unknown(); push(undefined()); forgetCodes(); return true;             // fsincos
            case 0x74: b_.assign(st(0), b_.binary(MintOp::kFloatRound, st(0), rounding())); return true;
            case 0x75: unknown(); return true;                                               // fscale
            case 0x76: case 0x77: unknown(); forgetCodes(); return true;                     // fsin, fcos
            default: return false;
        }
    }

    const cs_insn& insn_;
    IrBuilder& b_;
};

}  // namespace

bool isX87(const cs_insn& insn, Arch arch) {
    const u8 opcode = opcodeByte(insn, arch == Arch::kX86_64);
    return opcode == 0x9b || (opcode >= 0xd8 && opcode <= 0xdf);
}

void liftX87(const cs_insn& insn, IrBuilder& builder) {
    if (!X87(insn, builder).lift(opcodeByte(insn, builder.function()->arch == Arch::kX86_64)))
        builder.emitIntrinsic(static_cast<u16>(insn.id));
}

}  // namespace mint
