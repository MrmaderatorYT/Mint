// x86-64 -> MintIR.
//
// This front-end intentionally starts with the scalar instructions that make
// ordinary compiler output readable: moves, arithmetic, compares, calls and
// conditional branches. Unsupported SIMD/string/privileged instructions remain
// explicit intrinsics, so a partial lift is visible rather than silently wrong.

#include "mint/ir/lifter_x86_internal.h"

#include <algorithm>
#include <array>
#include <string>
#include <capstone/x86.h>

namespace mint {
namespace x86lift {

Varnode zero(u8 size) { return Varnode::constant(0, size); }

Varnode logicalNot(IrBuilder& builder, const Varnode& value) {
    // kNot is a bitwise complement: for a one-byte boolean ~1 is 0xfe, which is
    // still true to kCondBranch. Boolean negation must produce exactly 0 or 1.
    return builder.binary(MintOp::kEqual, value, zero(value.size));
}

u8 wordSize(IrBuilder& builder) {return builder.function()->arch==Arch::kX86_32?4:8;}

}  // namespace x86lift

using namespace x86lift;

namespace {

u64 truncateToWidth(u64 value, u8 size) {
    if (size == 0 || size >= 8) return value;
    return value & ((u64(1) << (unsigned(size) * 8)) - 1);
}

Varnode registerView(unsigned capstoneRegister, u8 operandSize,IrBuilder& builder) {
    Varnode value = registerFromCapstone(builder.function()->arch, capstoneRegister);
    // Capstone names scalar XMM operands with XMM registers, whose architectural
    // storage is 16 bytes, while the instruction may touch only the low 4 or 8.
    // Keep the operand's view instead of widening a movss/movsd into a full write.
    if (value.valid() && operandSize != 0 && operandSize < value.size) {
        value.size = operandSize;
    }
    return value;
}

}  // namespace

/// It wraps at the address size of the instruction, which the prefix 67h makes smaller than a
/// pointer, and the base of FS or GS is added after that. The other segments start at 0 in 64-bit
/// code and in every 32-bit system Mint reads.
Varnode effectiveAddress(const cs_insn& insn, const cs_x86_op& operand,
                         IrBuilder& builder, bool segmentBase) {
    const x86_op_mem& mem = operand.mem;
    const u8 word = wordSize(builder), size = insn.detail->x86.addr_size;
    const u8 width = size == 2 || size == 4 ? std::min(size, word) : word;
    const auto constant = [&](u64 value) { return Varnode::constant(truncateToWidth(value, width), width); };
    const bool relative = mem.base == X86_REG_RIP || mem.base == X86_REG_EIP;
    // Without a base the displacement is the whole address, not an additional one.
    Varnode address = relative ? constant(static_cast<u64>(insn.address + insn.size + mem.disp))
        : mem.base == X86_REG_INVALID ? constant(static_cast<u64>(mem.disp))
        : registerFromCapstone(builder.function()->arch, mem.base);
    // RIZ and EIZ are the names of an index byte that adds no register.
    if (mem.index != X86_REG_INVALID && mem.index != X86_REG_RIZ && mem.index != X86_REG_EIZ) {
        Varnode index = registerFromCapstone(builder.function()->arch, mem.index);
        if (mem.scale != 1) index = builder.binary(MintOp::kMul, index,
                                                     Varnode::constant(mem.scale, index.size));
        address = builder.binary(MintOp::kAdd, address, index);
    }
    if (mem.base != X86_REG_INVALID && !relative && mem.disp != 0) {
        address = builder.binary(MintOp::kAdd, address, constant(static_cast<u64>(mem.disp)));
    }
    if (address.size < word) {
        address = address.isConstant() ? Varnode::constant(address.offset, word) : builder.resize(address, word, false);
    }
    if (segmentBase && !builder.asRelease09() && (mem.segment == X86_REG_FS || mem.segment == X86_REG_GS)) {
        const Varnode base = Varnode::reg(mem.segment == X86_REG_FS ? x86::kFsBase : x86::kGsBase, word);
        address = address.isConstant() && address.offset == 0 ? base : builder.binary(MintOp::kAdd, base, address);
    }
    return address;
}

namespace x86lift {

Operand readOperand(const cs_insn& insn, const cs_x86_op& operand, IrBuilder& builder) {
    Operand result;
    if (operand.type == X86_OP_REG) {
        result.value = registerView(operand.reg, operand.size,builder);
    } else if (operand.type == X86_OP_IMM) {
        const u8 width = operand.size ? operand.size : wordSize(builder);
        // Capstone exposes signed immediates as i64. The IR constant is an
        // unsigned bit pattern, so -48 in an 8-bit add must become 0xd0 rather
        // than 0xffffffffffffffd0 tagged as one byte.
        result.value = Varnode::constant(
            truncateToWidth(static_cast<u64>(operand.imm), width), width);
    } else if (operand.type == X86_OP_MEM) {
        result.memory = true;
        result.address = effectiveAddress(insn, operand, builder);
        result.value = builder.newTemp(operand.size ? operand.size : wordSize(builder));
        builder.emit(MintOp::kLoad, result.value, result.address);
    }
    return result;
}

Operand writeTarget(const cs_insn& insn, const cs_x86_op& operand,
                    IrBuilder& builder) {
    Operand result;
    if (operand.type == X86_OP_REG) {
        result.value = registerView(operand.reg, operand.size,builder);
    } else if (operand.type == X86_OP_MEM) {
        result.memory = true;
        result.address = effectiveAddress(insn, operand, builder);
    }
    return result;
}

void writeOperand(const cs_x86_op& operand, const Operand& destination,
                  Varnode value, IrBuilder& builder) {
    if (!value.valid()) return;
    if (operand.type == X86_OP_MEM) {
        if (value.size != operand.size) value = builder.resize(value, operand.size, false);
        builder.emit(MintOp::kStore, Varnode::invalid(), destination.address, value);
    } else if (operand.type == X86_OP_REG) {
        const Varnode target = registerView(operand.reg, operand.size,builder);
        if (!target.valid()) return;
        if (value.size != target.size) value = builder.resize(value, target.size, false);
        // Every 32-bit GPR write in 64-bit mode clears the upper half. Treating
        // eax as an ordinary four-byte window would preserve stale rax[63:32].
        if (wordSize(builder)==8 && target.size == 4 && target.offset < x86::kRip &&
            target.offset % 8 == 0) {
            builder.assign(Varnode::reg(target.offset, 8),
                           builder.resize(value, 8, false));
            return;
        }
        builder.assign(target, value);
    }
}

/// Writes an implicit general-purpose destination with the same upper-half rule.
void writeGpr(u64 offset, const Varnode& value, IrBuilder& builder) {
    if (wordSize(builder) == 8 && value.size == 4 && !builder.asRelease09()) {
        builder.assign(Varnode::reg(offset, 8), builder.resize(value, 8, false));
    } else {
        builder.assign(Varnode::reg(offset, value.size), value);
    }
}

Varnode flag(u64 offset) { return Varnode::reg(offset, 1); }

}  // namespace x86lift

namespace {

Varnode conditionForId(u16 id, IrBuilder& builder) {
    if (id == X86_INS_JE) return flag(x86::kFlagZf);
    if (id == X86_INS_JNE) return logicalNot(builder, flag(x86::kFlagZf));
    if (id == X86_INS_JB) return flag(x86::kFlagCf);
    if (id == X86_INS_JAE) return logicalNot(builder, flag(x86::kFlagCf));
    if (id == X86_INS_JBE) return builder.binary(MintOp::kOr, flag(x86::kFlagCf), flag(x86::kFlagZf));
    if (id == X86_INS_JA) return builder.binary(
        MintOp::kAnd, logicalNot(builder, flag(x86::kFlagCf)),
        logicalNot(builder, flag(x86::kFlagZf)));
    if (id == X86_INS_JO) return flag(x86::kFlagOf);
    if (id == X86_INS_JNO) return logicalNot(builder, flag(x86::kFlagOf));
    if (id == X86_INS_JS) return flag(x86::kFlagSf);
    if (id == X86_INS_JNS) return logicalNot(builder, flag(x86::kFlagSf));
    if (id == X86_INS_JP) return flag(x86::kFlagPf);
    if (id == X86_INS_JNP) return logicalNot(builder, flag(x86::kFlagPf));
    if (id == X86_INS_JL) return builder.binary(MintOp::kNotEqual, flag(x86::kFlagSf), flag(x86::kFlagOf));
    if (id == X86_INS_JGE) return logicalNot(
        builder,
        builder.binary(MintOp::kNotEqual, flag(x86::kFlagSf), flag(x86::kFlagOf)));
    if (id == X86_INS_JLE) {
        const Varnode signedLess = builder.binary(MintOp::kNotEqual, flag(x86::kFlagSf), flag(x86::kFlagOf));
        return builder.binary(MintOp::kOr, flag(x86::kFlagZf), signedLess);
    }
    if (id == X86_INS_JG) {
        const Varnode signedGreater = logicalNot(
            builder,
            builder.binary(MintOp::kNotEqual, flag(x86::kFlagSf), flag(x86::kFlagOf)));
        return builder.binary(
            MintOp::kAnd, logicalNot(builder, flag(x86::kFlagZf)), signedGreater);
    }
    return {};
}

Varnode conditionFor(const cs_insn& insn, IrBuilder& builder) {
    return conditionForId(insn.id, builder);
}

Varnode cmovConditionFor(u16 id, IrBuilder& builder) {
    switch (id) {
        case X86_INS_CMOVAE: return conditionForId(X86_INS_JAE, builder);
        case X86_INS_CMOVA: return conditionForId(X86_INS_JA, builder);
        case X86_INS_CMOVBE: return conditionForId(X86_INS_JBE, builder);
        case X86_INS_CMOVB: return conditionForId(X86_INS_JB, builder);
        case X86_INS_CMOVE: return conditionForId(X86_INS_JE, builder);
        case X86_INS_CMOVGE: return conditionForId(X86_INS_JGE, builder);
        case X86_INS_CMOVG: return conditionForId(X86_INS_JG, builder);
        case X86_INS_CMOVLE: return conditionForId(X86_INS_JLE, builder);
        case X86_INS_CMOVL: return conditionForId(X86_INS_JL, builder);
        case X86_INS_CMOVNE: return conditionForId(X86_INS_JNE, builder);
        case X86_INS_CMOVNO: return conditionForId(X86_INS_JNO, builder);
        case X86_INS_CMOVNP: return conditionForId(X86_INS_JNP, builder);
        case X86_INS_CMOVNS: return conditionForId(X86_INS_JNS, builder);
        case X86_INS_CMOVO: return conditionForId(X86_INS_JO, builder);
        case X86_INS_CMOVP: return conditionForId(X86_INS_JP, builder);
        case X86_INS_CMOVS: return conditionForId(X86_INS_JS, builder);
        default: return {};
    }
}

Varnode setConditionFor(const cs_insn& insn, IrBuilder& builder) {
    const u16 id = insn.id;
    if (id == X86_INS_SETAE) return logicalNot(builder, flag(x86::kFlagCf));
    if (id == X86_INS_SETA) return conditionForId(X86_INS_JA, builder);
    if (id == X86_INS_SETBE) return conditionForId(X86_INS_JBE, builder);
    if (id == X86_INS_SETB) return flag(x86::kFlagCf);
    if (id == X86_INS_SETE) return flag(x86::kFlagZf);
    if (id == X86_INS_SETGE) return conditionForId(X86_INS_JGE, builder);
    if (id == X86_INS_SETG) return conditionForId(X86_INS_JG, builder);
    if (id == X86_INS_SETLE) return conditionForId(X86_INS_JLE, builder);
    if (id == X86_INS_SETL) return conditionForId(X86_INS_JL, builder);
    if (id == X86_INS_SETNE) return logicalNot(builder, flag(x86::kFlagZf));
    if (id == X86_INS_SETNO) return logicalNot(builder, flag(x86::kFlagOf));
    if (id == X86_INS_SETNP) return logicalNot(builder, flag(x86::kFlagPf));
    if (id == X86_INS_SETO) return flag(x86::kFlagOf);
    if (id == X86_INS_SETP) return flag(x86::kFlagPf);
    if (id == X86_INS_SETNS) return logicalNot(builder, flag(x86::kFlagSf));
    if (id == X86_INS_SETS) return flag(x86::kFlagSf);
    (void)insn;
    return {};
}

bool isConditionalJump(u16 id) {
    switch (id) {
        case X86_INS_JAE: case X86_INS_JA: case X86_INS_JBE: case X86_INS_JB:
        case X86_INS_JE: case X86_INS_JGE: case X86_INS_JG: case X86_INS_JLE:
        case X86_INS_JL: case X86_INS_JNE: case X86_INS_JNO: case X86_INS_JNP:
        case X86_INS_JNS: case X86_INS_JO: case X86_INS_JP: case X86_INS_JS:
            return true;
        default: return false;
    }
}

}  // namespace

namespace x86lift {

void setCommonFlags(IrBuilder& builder, const Varnode& result, const Varnode& preserve) {
    const auto write = [&](u64 offset, const Varnode& value) {
        const Varnode destination = flag(offset);
        if (preserve.valid()) builder.emit(MintOp::kSelect, destination, preserve, destination, value);
        else builder.assign(destination, value);
    };
    write(x86::kFlagZf, builder.binary(MintOp::kEqual, result, zero(result.size)));
    const Varnode sign = builder.binary(
        MintOp::kShrU, result,
        Varnode::constant(unsigned(result.size) * 8 - 1, 1));
    write(x86::kFlagSf, builder.resize(sign, 1, false));

    const Varnode lowByte = builder.resize(result, 1, false);
    const Varnode bitCount = builder.unary(MintOp::kPopCount, lowByte, 1);
    const Varnode odd = builder.binary(MintOp::kAnd, bitCount,
                                       Varnode::constant(1, 1));
    write(x86::kFlagPf, logicalNot(builder, odd));
}

/// Writes a flag that a zero count leaves alone. `preserve` is invalid for a constant count.
void writeCountedFlag(IrBuilder& builder, u64 offset, const Varnode& preserve, Varnode value) {
    const Varnode destination = flag(offset);
    if (!value.valid()) {
        value = preserve.valid() ? builder.newTemp(1) : destination;
        builder.emit(MintOp::kUndefined, value);
        if (!preserve.valid()) return;
    }
    if (preserve.valid()) builder.emit(MintOp::kSelect, destination, preserve, destination, value);
    else builder.assign(destination, value);
}

Varnode bitAt(IrBuilder& builder, const Varnode& value, const Varnode& index) {
    return builder.resize(builder.binary(MintOp::kAnd, builder.binary(MintOp::kShrU, value, index),
                                         Varnode::constant(1, value.size)), 1, false);
}

Varnode topBit(IrBuilder& builder, const Varnode& value, unsigned below) {
    return bitAt(builder, value, Varnode::constant(unsigned(value.size) * 8 - 1 - below, 1));
}

}  // namespace x86lift

namespace {

/// `carry` is the last bit shifted out, `overflow` is defined for a count of one only.
/// Either may be invalid, which records an unknown value.
void setShiftFlags(IrBuilder& builder, const Varnode& result, const Varnode& count,
                   const Varnode& carry = Varnode::invalid(),
                   const Varnode& overflow = Varnode::invalid()) {
    if (count.isConstant() && count.offset == 0) return;
    const Varnode preserve = count.isConstant() ? Varnode::invalid()
        : builder.binary(MintOp::kEqual, count, zero(count.size));
    setCommonFlags(builder, result, preserve);
    writeCountedFlag(builder, x86::kFlagAf, preserve, Varnode::invalid());
    writeCountedFlag(builder, x86::kFlagCf, preserve, carry);
    writeCountedFlag(builder, x86::kFlagOf, preserve,
                     count.isConstant() && count.offset == 1 ? overflow : Varnode::invalid());
}

/// A compare and exchange writes only one of its two places. That is no write of the old value to the other one:
/// a 32-bit register of 64-bit code loses its upper half with every write.
bool staysWhole(const cs_x86_op& operand, IrBuilder& builder) {
    return operand.type == X86_OP_REG && operand.size == 4 && wordSize(builder) == 8 && !builder.asRelease09();
}
void keepWhole(const cs_x86_op& operand, const Varnode& kept, const Varnode& value, IrBuilder& builder) {
    const Varnode whole = Varnode::reg(registerView(operand.reg, 4, builder).offset, 8);
    builder.emit(MintOp::kSelect, whole, kept, whole, builder.resize(value, 8, false));
}

/// CF and OF after a multiply say whether the full product needs its upper half. The
/// other arithmetic flags are undefined.
void setMultiplyFlags(IrBuilder& builder, const Varnode& significant) {
    builder.assign(flag(x86::kFlagCf), significant);
    builder.assign(flag(x86::kFlagOf), significant);
    for (u64 offset : {x86::kFlagSf, x86::kFlagZf, x86::kFlagAf, x86::kFlagPf})
        builder.emit(MintOp::kUndefined, flag(offset));
}

/// True when a signed product does not fit: its upper half is not the sign of the lower.
Varnode signedProductOverflows(IrBuilder& builder, const Varnode& a, const Varnode& b, const Varnode& low) {
    return builder.binary(MintOp::kNotEqual, builder.binary(MintOp::kMulHiS, a, b),
                          builder.binary(MintOp::kShrS, low, Varnode::constant(unsigned(low.size) * 8 - 1, 1)));
}

}  // namespace

void x86lift::setArithmeticFlags(IrBuilder& builder, MintOp operation,
                                 const Varnode& left, const Varnode& right,
                                 const Varnode& result) {
    setCommonFlags(builder, result);
    const auto auxiliary=builder.binary(MintOp::kXor,builder.binary(MintOp::kXor,left,right),result);
    builder.assign(flag(x86::kFlagAf),builder.resize(builder.binary(MintOp::kAnd,
        builder.binary(MintOp::kShrU,auxiliary,Varnode::constant(4,1)),Varnode::constant(1,result.size)),1,false));
    if (operation == MintOp::kAdd) {
        builder.assign(flag(x86::kFlagCf),
                       builder.binary(MintOp::kCarryAdd, left, right));
        builder.assign(flag(x86::kFlagOf),
                       builder.binary(MintOp::kOverflowAdd, left, right));
    } else if (operation == MintOp::kSub) {
        builder.assign(flag(x86::kFlagCf),
                       builder.binary(MintOp::kBorrowSub, left, right));
        builder.assign(flag(x86::kFlagOf),
                       builder.binary(MintOp::kOverflowSub, left, right));
    }
}

namespace {

void setLogicalFlags(IrBuilder& builder, const Varnode& result) {
    setCommonFlags(builder, result);
    builder.assign(flag(x86::kFlagCf), Varnode::constant(0, 1));
    builder.assign(flag(x86::kFlagOf), Varnode::constant(0, 1));
    builder.emit(MintOp::kUndefined,flag(x86::kFlagAf));
}

bool isMoveInstruction(u16 id) {
    switch (id) {
        case X86_INS_MOV:
        case X86_INS_MOVABS:
        case X86_INS_MOVAPS:
        case X86_INS_MOVUPS:
        case X86_INS_MOVAPD:
        case X86_INS_MOVUPD:
        case X86_INS_MOVDQA:
        case X86_INS_MOVDQU:
        case X86_INS_MOVD:
        case X86_INS_MOVQ:
        case X86_INS_MOVSS:
        case X86_INS_MOVSD:
        // How a move treats the cache changes no value.
        case X86_INS_MOVNTI:
        case X86_INS_MOVNTPS:
        case X86_INS_MOVNTPD:
        case X86_INS_MOVNTDQ:
        case X86_INS_MOVNTDQA:
        case X86_INS_LDDQU:
            return true;
        default:
            return false;
    }
}

/// The packed integer instructions that are a lane-wise operation on two vectors.
///
/// A table rather than a switch because every entry is the same shape — operation
/// plus lane width — and the lane width is the only thing that distinguishes
/// members of a family. PADDB and PADDQ differ in nothing else, and writing them as
/// separate code paths invites one of them to drift.
struct PackedOp {
    unsigned id;
    MintOp op;
    u8 lane;
};

const PackedOp kPackedOps[] = {
    {X86_INS_PADDB, MintOp::kVectorAdd, 1},
    {X86_INS_PADDW, MintOp::kVectorAdd, 2},
    {X86_INS_PADDD, MintOp::kVectorAdd, 4},
    {X86_INS_PADDQ, MintOp::kVectorAdd, 8},
    {X86_INS_PSUBB, MintOp::kVectorSub, 1},
    {X86_INS_PSUBW, MintOp::kVectorSub, 2},
    {X86_INS_PSUBD, MintOp::kVectorSub, 4},
    {X86_INS_PSUBQ, MintOp::kVectorSub, 8},
    {X86_INS_PMULLW, MintOp::kVectorMul, 2},
    {X86_INS_PMULLD, MintOp::kVectorMul, 4},
    {X86_INS_PMULUDQ, MintOp::kVectorMulWideU, 4},
    {X86_INS_PMULDQ, MintOp::kVectorMulWideS, 4},
    {X86_INS_PCMPEQB, MintOp::kVectorCmpEq, 1},
    {X86_INS_PCMPEQW, MintOp::kVectorCmpEq, 2},
    {X86_INS_PCMPEQD, MintOp::kVectorCmpEq, 4},
    {X86_INS_PCMPEQQ, MintOp::kVectorCmpEq, 8},
    {X86_INS_PCMPGTB, MintOp::kVectorCmpGtS, 1},
    {X86_INS_PCMPGTW, MintOp::kVectorCmpGtS, 2},
    {X86_INS_PCMPGTD, MintOp::kVectorCmpGtS, 4},
    {X86_INS_PCMPGTQ, MintOp::kVectorCmpGtS, 8},
    {X86_INS_PMINUB, MintOp::kVectorMinU, 1},
    {X86_INS_PMINUW, MintOp::kVectorMinU, 2},
    {X86_INS_PMINUD, MintOp::kVectorMinU, 4},
    {X86_INS_PMINSB, MintOp::kVectorMinS, 1},
    {X86_INS_PMINSW, MintOp::kVectorMinS, 2},
    {X86_INS_PMINSD, MintOp::kVectorMinS, 4},
    {X86_INS_PMAXUB, MintOp::kVectorMaxU, 1},
    {X86_INS_PMAXUD, MintOp::kVectorMaxU, 4},
    {X86_INS_PMAXSW, MintOp::kVectorMaxS, 2},
    {X86_INS_PMAXSB, MintOp::kVectorMaxS, 1},
    {X86_INS_PMAXSD, MintOp::kVectorMaxS, 4},
    {X86_INS_PMAXUW, MintOp::kVectorMaxU, 2},
    {X86_INS_PSLLW, MintOp::kVectorShl, 2},
    {X86_INS_PSLLD, MintOp::kVectorShl, 4},
    {X86_INS_PSLLQ, MintOp::kVectorShl, 8},
    {X86_INS_PSRLW, MintOp::kVectorShrU, 2},
    {X86_INS_PSRLD, MintOp::kVectorShrU, 4},
    {X86_INS_PSRLQ, MintOp::kVectorShrU, 8},
    {X86_INS_PSRAW, MintOp::kVectorShrS, 2},
    {X86_INS_PSRAD, MintOp::kVectorShrS, 4},
    // Pack narrows two vectors into one; the lane width recorded is the source's,
    // since that is what the saturation range is taken from.
    {X86_INS_PACKSSWB, MintOp::kVectorPackS, 2},
    {X86_INS_PACKSSDW, MintOp::kVectorPackS, 4},
    {X86_INS_PACKUSWB, MintOp::kVectorPackU, 2},
    {X86_INS_PACKUSDW, MintOp::kVectorPackU, 4},
};

/// Widening lane extends. Lane width here is the source lane — the destination's
/// follows from how many lanes survive, which the mnemonic already fixes.
/// PMOVSX and PMOVZX: the source lane and how many times it doubles.
struct ExtendOp { unsigned id; MintOp op; u8 lane; u8 doublings; };
const ExtendOp kExtendOps[] = {
    {X86_INS_PMOVSXBW, MintOp::kVectorExtendS, 1, 1}, {X86_INS_PMOVZXBW, MintOp::kVectorExtendU, 1, 1},
    {X86_INS_PMOVSXBD, MintOp::kVectorExtendS, 1, 2}, {X86_INS_PMOVZXBD, MintOp::kVectorExtendU, 1, 2},
    {X86_INS_PMOVSXBQ, MintOp::kVectorExtendS, 1, 3}, {X86_INS_PMOVZXBQ, MintOp::kVectorExtendU, 1, 3},
    {X86_INS_PMOVSXWD, MintOp::kVectorExtendS, 2, 1}, {X86_INS_PMOVZXWD, MintOp::kVectorExtendU, 2, 1},
    {X86_INS_PMOVSXWQ, MintOp::kVectorExtendS, 2, 2}, {X86_INS_PMOVZXWQ, MintOp::kVectorExtendU, 2, 2},
    {X86_INS_PMOVSXDQ, MintOp::kVectorExtendS, 4, 1}, {X86_INS_PMOVZXDQ, MintOp::kVectorExtendU, 4, 1},
};

/// The packed floating-point operations that compute each lane on its own.
struct PackedFloatOp { unsigned id; MintOp op; u8 lane; };
const PackedFloatOp kPackedFloatOps[] = {
    {X86_INS_ADDPS, MintOp::kFloatAdd, 4}, {X86_INS_ADDPD, MintOp::kFloatAdd, 8},
    {X86_INS_SUBPS, MintOp::kFloatSub, 4}, {X86_INS_SUBPD, MintOp::kFloatSub, 8},
    {X86_INS_MULPS, MintOp::kFloatMul, 4}, {X86_INS_MULPD, MintOp::kFloatMul, 8},
    {X86_INS_DIVPS, MintOp::kFloatDiv, 4}, {X86_INS_DIVPD, MintOp::kFloatDiv, 8},
    {X86_INS_SQRTPS, MintOp::kFloatSqrt, 4}, {X86_INS_SQRTPD, MintOp::kFloatSqrt, 8},
};

Varnode extractLane(IrBuilder& builder, const Varnode& vector, u8 lane, unsigned index) {
    return builder.vector(MintOp::kVectorExtract, lane, vector, Varnode::constant(index, 1), Varnode::invalid(), lane);
}
Varnode insertLane(IrBuilder& builder, const Varnode& vector, u8 lane, unsigned index, const Varnode& value) {
    return builder.vector(MintOp::kVectorInsert, lane, vector, value, Varnode::constant(index, 1), 16);
}
Varnode splat(IrBuilder& builder, u64 value, u8 lane) {
    return builder.vector(MintOp::kVectorSplat, lane, Varnode::constant(value, lane), Varnode::invalid(), Varnode::invalid(), 16);
}

/// Bytes of b:a picked by index; 32 and above give zero.
template <typename Pick>
Varnode shuffleBytes(IrBuilder& builder, const Varnode& a, const Varnode& b, Pick pick) {
    u64 half[2] = {0, 0};
    for (unsigned n = 0; n < 16; ++n) half[n / 8] |= u64(pick(n) & 0xffu) << (n % 8 * 8);
    const Varnode low = builder.resize(Varnode::constant(half[0], 8), 16, false);
    return builder.vector(MintOp::kVectorShuffle, 1, a, b,
                          insertLane(builder, low, 8, 1, Varnode::constant(half[1], 8)), 16);
}

/// MINSS and friends answer with the second operand for a NaN and for equal numbers.
Varnode floatMinMax(IrBuilder& builder, bool maximum, const Varnode& a, const Varnode& b) {
    const Varnode result = builder.newTemp(a.size);
    builder.emit(MintOp::kSelect, result, maximum ? builder.binary(MintOp::kFloatLess, b, a)
                                                  : builder.binary(MintOp::kFloatLess, a, b), a, b);
    return result;
}

/// CMPxx: all ones where the predicate (the instruction's last byte) holds.
Varnode floatMask(IrBuilder& builder, unsigned predicate, const Varnode& a, const Varnode& b) {
    Varnode holds;
    switch (predicate & 3) {
        case 0: holds = builder.binary(MintOp::kFloatEqual, a, b); break;
        case 1: holds = builder.binary(MintOp::kFloatLess, a, b); break;
        case 2: holds = builder.binary(MintOp::kOr, builder.binary(MintOp::kFloatLess, a, b),
                                       builder.binary(MintOp::kFloatEqual, a, b)); break;
        default: holds = builder.binary(MintOp::kFloatUnordered, a, b); break;
    }
    const Varnode ones = Varnode::constant(a.size == 4 ? 0xffffffffull : ~u64(0), a.size), none = zero(a.size);
    const Varnode result = builder.newTemp(a.size);
    builder.emit(MintOp::kSelect, result, holds, predicate & 4 ? none : ones, predicate & 4 ? ones : none);
    return result;
}

/// The kFloatRound mode of an SSE4.1 rounding immediate. Bit 2 selects the mode in
/// MXCSR, which is taken to be the default one, as the SSE conversions also do.
Varnode roundingControl(i64 immediate) {
    return Varnode::constant(immediate & 4 ? 0 : u64(immediate & 3), 1);
}

/// CMPccPS, CMPccPD, CMPccSS and CMPccSD. Capstone folds the predicate into the
/// mnemonic and reports an unrelated instruction id for these, so the bytes and the
/// spelling decide. The string compares share the prefix but have no XMM operand.
bool liftFloatMask(const cs_insn& insn, const cs_x86_op* ops, unsigned count, IrBuilder& builder) {
    const std::string mnemonic(insn.mnemonic);
    if (count < 2 || mnemonic.size() < 5 || mnemonic.compare(0, 3, "cmp") != 0 || ops[0].type != X86_OP_REG) return false;
    const std::string form = mnemonic.substr(mnemonic.size() - 2);
    if (form != "ps" && form != "pd" && form != "ss" && form != "sd") return false;
    const Varnode whole = registerFromCapstone(builder.function()->arch, ops[0].reg);
    if (!whole.valid() || whole.size != 16) return false;
    const unsigned predicate = insn.bytes[insn.size - 1];
    const u8 lane = form[1] == 's' ? 4 : 8;
    Operand right = predicate < 8 ? readOperand(insn, ops[1], builder) : Operand{};
    if (!right.value.valid()) {
        builder.emitIntrinsic(u16(insn.id));
        return true;
    }
    if (form[0] == 's') {
        const Varnode target = registerView(ops[0].reg, lane, builder);
        builder.assign(target, floatMask(builder, predicate, target, builder.resize(right.value, lane, false)));
        return true;
    }
    const Varnode b = builder.resize(right.value, 16, false);
    std::array<Varnode, 4> masks;
    for (unsigned n = 0; n < 16u / lane; ++n)
        masks[n] = floatMask(builder, predicate, extractLane(builder, whole, lane, n), extractLane(builder, b, lane, n));
    Varnode result = splat(builder, 0, lane);
    for (unsigned n = 0; n < 16u / lane; ++n) result = insertLane(builder, result, lane, n, masks[n]);
    builder.assign(whole, result);
    return true;
}

const PackedOp* findIn(const PackedOp* table, size_t count, unsigned id) {
    for (size_t i = 0; i < count; ++i) {
        if (table[i].id == id) return &table[i];
    }
    return nullptr;
}

/// True when the instruction was a packed-integer form this lifter models.
///
/// Kept in one place so the two-operand and three-operand SIMD shapes cannot
/// disagree about which register view an XMM operand has.
bool liftPacked(const cs_insn& insn, const cs_x86_op* ops, u8 count,
                IrBuilder& builder) {
    if (count < 2 || ops[0].type != X86_OP_REG) return false;
    const Varnode target = registerView(ops[0].reg, ops[0].size,builder);
    if (!target.valid() || target.size != 16) return false;

    if (const PackedOp* packed =
            findIn(kPackedOps, sizeof(kPackedOps) / sizeof(kPackedOps[0]), insn.id)) {
        Operand left = readOperand(insn, ops[0], builder);
        Operand right = readOperand(insn, ops[1], builder);
        if (!left.value.valid() || !right.value.valid()) return false;
        // A register count is its low 64 bits.
        if (!builder.asRelease09() && right.value.size == 16 && (packed->op == MintOp::kVectorShl || packed->op == MintOp::kVectorShrU ||
                                       packed->op == MintOp::kVectorShrS))
            right.value = builder.resize(right.value, 8, false);
        builder.assign(target, builder.vector(packed->op, packed->lane, left.value,
                                              right.value, Varnode::invalid(), 16));
        return true;
    }

    for (const ExtendOp& extend : kExtendOps) {
        if (extend.id != insn.id) continue;
        Varnode value = readOperand(insn, ops[1], builder).value;
        if (!value.valid()) return false;
        if (!builder.asRelease09()) value = builder.resize(value, 16, false);
        for (u8 lane = extend.lane, n = 0; n < (builder.asRelease09() ? 1 : extend.doublings); ++n, lane *= 2)
            value = builder.vector(extend.op, lane, value, Varnode::invalid(), Varnode::invalid(), 16);
        builder.assign(target, value);
        return true;
    }

    const auto second = [&] {
        const Varnode value = readOperand(insn, ops[1], builder).value;
        return value.valid() ? builder.resize(value, 16, false) : value;
    };
    const auto eachLane = [&](u8 lane, auto compute) {
        std::array<Varnode, 4> values;
        const unsigned lanes = 16u / lane;
        for (unsigned n = 0; n < lanes; ++n) values[n] = compute(n);
        Varnode result = splat(builder, 0, lane);
        for (unsigned n = 0; n < lanes; ++n) result = insertLane(builder, result, lane, n, values[n]);
        builder.assign(target, result);
        return true;
    };
    for (const PackedFloatOp& packed : kPackedFloatOps) {
        if (packed.id != insn.id) continue;
        const Varnode b = second();
        if (!b.valid()) return false;
        return eachLane(packed.lane, [&](unsigned n) {
            const Varnode y = extractLane(builder, b, packed.lane, n);
            return packed.op == MintOp::kFloatSqrt ? builder.unary(packed.op, y, packed.lane)
                                                   : builder.binary(packed.op, extractLane(builder, target, packed.lane, n), y);
        });
    }
    const u64 control = count >= 3 && ops[2].type == X86_OP_IMM ? static_cast<u64>(ops[2].imm) & 0xff : 0;
    const bool immediate3 = count >= 3 && ops[2].type == X86_OP_IMM;
    // Interleaving forms: lane size and whether they read the upper halves.
    u8 unpack = 0;
    bool high = false;
    switch (insn.id) {
        case X86_INS_PUNPCKLBW: unpack = 1; break;
        case X86_INS_PUNPCKHBW: unpack = 1; high = true; break;
        case X86_INS_PUNPCKLWD: unpack = 2; break;
        case X86_INS_PUNPCKHWD: unpack = 2; high = true; break;
        case X86_INS_PUNPCKLDQ: case X86_INS_UNPCKLPS: unpack = 4; break;
        case X86_INS_PUNPCKHDQ: case X86_INS_UNPCKHPS: unpack = 4; high = true; break;
        case X86_INS_PUNPCKLQDQ: case X86_INS_UNPCKLPD: case X86_INS_MOVLHPS: unpack = 8; break;
        case X86_INS_PUNPCKHQDQ: case X86_INS_UNPCKHPD: unpack = 8; high = true; break;
        default: break;
    }
    if (unpack) {
        const Varnode b = second();
        if (!b.valid()) return false;
        builder.assign(target, shuffleBytes(builder, target, b, [&](unsigned n) {
            const unsigned lane = n / unpack;
            return (lane & 1) * 16 + lane / 2 * unpack + n % unpack + (high ? 8 : 0);
        }));
        return true;
    }
    const auto lanewise = [&](MintOp op, u8 lane, const Varnode& a, const Varnode& b = Varnode::invalid()) {
        return builder.vector(op, lane, a, b, Varnode::invalid(), 16);
    };
    const auto byCount = [&](MintOp op, u8 lane, const Varnode& a, unsigned by) {
        return lanewise(op, lane, a, Varnode::constant(by, 1));
    };
    const auto upper = [&](const Varnode& v) { return builder.binary(MintOp::kShrU, v, Varnode::constant(64, 1)); };
    // The pairs of 16-bit numbers in 32-bit lanes, one half each.
    const auto evenWords = [&](const Varnode& v) { return byCount(MintOp::kVectorShrS, 4, byCount(MintOp::kVectorShl, 4, v, 16), 16); };
    const auto oddWords = [&](const Varnode& v) { return byCount(MintOp::kVectorShrS, 4, v, 16); };
    /// Calculated in lanes of twice the width. Packing these cuts the results to the range.
    const auto saturated = [&](MintOp op, u8 lane, const Varnode& a, const Varnode& b) {
        const auto half = [&](bool high) {
            const auto wide = [&](const Varnode& v) { return lanewise(MintOp::kVectorExtendS, lane, high ? upper(v) : v); };
            return lanewise(op, u8(lane * 2), wide(a), wide(b));
        };
        const Varnode low = half(false);
        return lanewise(MintOp::kVectorPackS, u8(lane * 2), low, half(true));
    };
    switch (insn.id) {
        case X86_INS_PMADDWD: {
            const Varnode b = second();
            if (!b.valid()) return false;
            builder.assign(target, lanewise(MintOp::kVectorAdd, 4, lanewise(MintOp::kVectorMul, 4, evenWords(target), evenWords(b)),
                                            lanewise(MintOp::kVectorMul, 4, oddWords(target), oddWords(b))));
            return true;
        }
        case X86_INS_PMADDUBSW: {
            // Unsigned bytes times signed ones. The sum of two products is cut to 16 bits.
            const Varnode b = second();
            if (!b.valid()) return false;
            const auto sums = [&](bool high) {
                const Varnode products = lanewise(MintOp::kVectorMul, 2, lanewise(MintOp::kVectorExtendU, 1, high ? upper(target) : target),
                                                  lanewise(MintOp::kVectorExtendS, 1, high ? upper(b) : b));
                return lanewise(MintOp::kVectorAdd, 4, evenWords(products), oddWords(products));
            };
            const Varnode low = sums(false);
            builder.assign(target, lanewise(MintOp::kVectorPackS, 4, low, sums(true)));
            return true;
        }
        case X86_INS_PMULHRSW: {
            // The upper bits of the product, rounded at the last one.
            const Varnode b = second();
            if (!b.valid()) return false;
            const auto half = [&](bool high) {
                const auto wide = [&](const Varnode& v) { return lanewise(MintOp::kVectorExtendS, 2, high ? upper(v) : v); };
                const Varnode product = byCount(MintOp::kVectorShrS, 4, lanewise(MintOp::kVectorMul, 4, wide(target), wide(b)), 14);
                return byCount(MintOp::kVectorShrS, 4, lanewise(MintOp::kVectorAdd, 4, product, splat(builder, 1, 4)), 1);
            };
            const Varnode low = half(false);
            builder.assign(target, shuffleBytes(builder, low, half(true), [](unsigned n) { return n / 8 * 16 + n % 8 / 2 * 4 + n % 2; }));
            return true;
        }
        case X86_INS_PSIGNB: case X86_INS_PSIGNW: case X86_INS_PSIGND: {
            // The other way round below zero, and zero for zero.
            const u8 lane = insn.id == X86_INS_PSIGNB ? 1 : insn.id == X86_INS_PSIGNW ? 2 : 4;
            const Varnode b = second();
            if (!b.valid()) return false;
            const Varnode none = splat(builder, 0, lane), below = lanewise(MintOp::kVectorCmpGtS, lane, none, b);
            const Varnode turned = lanewise(MintOp::kVectorSub, lane, builder.binary(MintOp::kXor, target, below), below);
            builder.assign(target, builder.binary(MintOp::kAnd, turned, builder.unary(MintOp::kNot, lanewise(MintOp::kVectorCmpEq, lane, b, none), 16)));
            return true;
        }
        case X86_INS_PMULHW: case X86_INS_PMULHUW: {
            const Varnode b = second();
            if (!b.valid()) return false;
            const MintOp widen = insn.id == X86_INS_PMULHW ? MintOp::kVectorExtendS : MintOp::kVectorExtendU;
            const Varnode low = lanewise(MintOp::kVectorMul, 4, lanewise(widen, 2, target), lanewise(widen, 2, b));
            const Varnode top = lanewise(MintOp::kVectorMul, 4, lanewise(widen, 2, upper(target)), lanewise(widen, 2, upper(b)));
            builder.assign(target, shuffleBytes(builder, low, top, [](unsigned n) { return n / 8 * 16 + n % 8 / 2 * 4 + 2 + n % 2; }));
            return true;
        }
        case X86_INS_PSADBW: {
            const Varnode b = second();
            if (!b.valid()) return false;
            Varnode sum = lanewise(MintOp::kVectorSub, 1, lanewise(MintOp::kVectorMaxU, 1, target, b),
                                   lanewise(MintOp::kVectorMinU, 1, target, b));
            for (const u8 lane : {u8(2), u8(4), u8(8)}) {
                const unsigned half = lane * 4;
                const Varnode even = byCount(MintOp::kVectorShrU, lane, byCount(MintOp::kVectorShl, lane, sum, half), half);
                sum = lanewise(MintOp::kVectorAdd, lane, even, byCount(MintOp::kVectorShrU, lane, sum, half));
            }
            builder.assign(target, sum);
            return true;
        }
        case X86_INS_PAVGB: case X86_INS_PAVGW: {
            const u8 lane = insn.id == X86_INS_PAVGB ? 1 : 2;
            const Varnode b = second();
            if (!b.valid()) return false;
            // (a + b + 1) >> 1 without the carry out of the lane.
            builder.assign(target, lanewise(MintOp::kVectorSub, lane, builder.binary(MintOp::kOr, target, b),
                                            byCount(MintOp::kVectorShrU, lane, builder.binary(MintOp::kXor, target, b), 1)));
            return true;
        }
        case X86_INS_PSUBUSB: case X86_INS_PSUBUSW: case X86_INS_PADDUSB: case X86_INS_PADDUSW: {
            const u8 lane = insn.id == X86_INS_PSUBUSB || insn.id == X86_INS_PADDUSB ? 1 : 2;
            const bool subtract = insn.id == X86_INS_PSUBUSB || insn.id == X86_INS_PSUBUSW;
            const Varnode b = second();
            if (!b.valid()) return false;
            builder.assign(target, subtract
                ? lanewise(MintOp::kVectorSub, lane, lanewise(MintOp::kVectorMaxU, lane, target, b), b)
                : lanewise(MintOp::kVectorAdd, lane, lanewise(MintOp::kVectorMinU, lane, target, builder.unary(MintOp::kNot, b, 16)), b));
            return true;
        }
        case X86_INS_PSUBSB: case X86_INS_PSUBSW: case X86_INS_PADDSB: case X86_INS_PADDSW: {
            const Varnode b = second();
            if (!b.valid()) return false;
            builder.assign(target, saturated(insn.id == X86_INS_PSUBSB || insn.id == X86_INS_PSUBSW ? MintOp::kVectorSub : MintOp::kVectorAdd,
                                             insn.id == X86_INS_PSUBSB || insn.id == X86_INS_PADDSB ? 1 : 2, target, b));
            return true;
        }
        case X86_INS_INSERTPS: {
            if (!immediate3) return false;
            // The control names the number, its place and the lanes to clear. In memory there is only one number.
            const u64 from = ops[1].type == X86_OP_MEM ? 0 : control >> 6, to = control >> 4 & 3;
            const Varnode b = second();
            if (!b.valid()) return false;
            builder.assign(target, shuffleBytes(builder, target, b, [&](unsigned n) -> unsigned {
                return (control >> (n / 4) & 1) != 0 ? 0xffu : n / 4 == to ? unsigned(16 + from * 4 + n % 4) : n;
            }));
            return true;
        }
        case X86_INS_DPPS: case X86_INS_DPPD: {
            if (!immediate3) return false;
            // The upper half of the control says which products count, and the lower one which lanes get the sum.
            const u8 lane = insn.id == X86_INS_DPPS ? 4 : 8;
            const Varnode b = second();
            if (!b.valid()) return false;
            const auto product = [&](unsigned n) {
                return (control >> (n + 4) & 1) == 0 ? zero(lane) : builder.binary(MintOp::kFloatMul, extractLane(builder, target, lane, n), extractLane(builder, b, lane, n));
            };
            const auto both = [&](unsigned n) {
                const Varnode first = product(n);
                return builder.binary(MintOp::kFloatAdd, first, product(n + 1));
            };
            Varnode sum = both(0);
            if (lane == 4) sum = builder.binary(MintOp::kFloatAdd, sum, both(2));
            return eachLane(lane, [&](unsigned n) { return (control >> n & 1) != 0 ? sum : zero(lane); });
        }
        case X86_INS_MOVSHDUP: case X86_INS_MOVSLDUP: {
            const Varnode b = second();
            if (!b.valid()) return false;
            const unsigned odd = insn.id == X86_INS_MOVSHDUP ? 4 : 0;
            builder.assign(target, shuffleBytes(builder, b, b, [&](unsigned n) { return n / 8 * 8 + odd + n % 4; }));
            return true;
        }
        case X86_INS_PBLENDW: case X86_INS_BLENDPS: case X86_INS_BLENDPD: {
            if (!immediate3) return false;
            const unsigned lane = insn.id == X86_INS_PBLENDW ? 2 : insn.id == X86_INS_BLENDPS ? 4 : 8;
            const Varnode b = second();
            if (!b.valid()) return false;
            builder.assign(target, shuffleBytes(builder, target, b, [&](unsigned n) { return n + ((control >> (n / lane)) & 1) * 16; }));
            return true;
        }
        case X86_INS_PHADDW: case X86_INS_PHADDD: case X86_INS_PHADDSW: case X86_INS_HADDPS: case X86_INS_HADDPD:
        case X86_INS_PHSUBW: case X86_INS_PHSUBD: case X86_INS_PHSUBSW: case X86_INS_HSUBPS: case X86_INS_HSUBPD: {
            const bool cut = insn.id == X86_INS_PHADDSW || insn.id == X86_INS_PHSUBSW, words = cut || insn.id == X86_INS_PHADDW || insn.id == X86_INS_PHSUBW;
            const bool numbers = insn.id == X86_INS_HADDPS || insn.id == X86_INS_HADDPD || insn.id == X86_INS_HSUBPS || insn.id == X86_INS_HSUBPD;
            const bool subtract = insn.id == X86_INS_PHSUBW || insn.id == X86_INS_PHSUBD || insn.id == X86_INS_PHSUBSW || insn.id == X86_INS_HSUBPS || insn.id == X86_INS_HSUBPD;
            const u8 lane = words ? 2 : insn.id == X86_INS_HADDPD || insn.id == X86_INS_HSUBPD ? 8 : 4;
            const Varnode b = second();
            if (!b.valid()) return false;
            const auto picked = [&](unsigned odd) {
                return shuffleBytes(builder, target, b, [&](unsigned n) { return n / lane * 2 * lane + odd * lane + n % lane; });
            };
            const Varnode even = picked(0), odd = picked(1);
            const MintOp op = subtract ? MintOp::kVectorSub : MintOp::kVectorAdd;
            if (!numbers) {
                builder.assign(target, cut ? saturated(op, lane, even, odd) : lanewise(op, lane, even, odd));
                return true;
            }
            return eachLane(lane, [&](unsigned n) {
                return builder.binary(subtract ? MintOp::kFloatSub : MintOp::kFloatAdd, extractLane(builder, even, lane, n), extractLane(builder, odd, lane, n));
            });
        }
        case X86_INS_ADDSUBPS: case X86_INS_ADDSUBPD: {
            const u8 lane = insn.id == X86_INS_ADDSUBPS ? 4 : 8;
            const Varnode b = second();
            if (!b.valid()) return false;
            return eachLane(lane, [&](unsigned n) {
                return builder.binary(n % 2 == 0 ? MintOp::kFloatSub : MintOp::kFloatAdd, extractLane(builder, target, lane, n), extractLane(builder, b, lane, n));
            });
        }
        case X86_INS_MOVHLPS: {
            const Varnode b = second();
            builder.assign(target, shuffleBytes(builder, target, b, [](unsigned n) { return n < 8 ? 24 + n : n; }));
            return true;
        }
        case X86_INS_MOVHPS: case X86_INS_MOVHPD: case X86_INS_MOVLPS: case X86_INS_MOVLPD: {
            if (ops[1].type != X86_OP_MEM) return false;
            const Varnode b = readOperand(insn, ops[1], builder).value;
            builder.assign(target, insertLane(builder, target, 8, insn.id == X86_INS_MOVHPS || insn.id == X86_INS_MOVHPD,
                                              builder.resize(b, 8, false)));
            return true;
        }
        case X86_INS_MOVDDUP: {
            const Varnode b = second();
            builder.assign(target, builder.vector(MintOp::kVectorSplat, 8, extractLane(builder, b, 8, 0),
                                                  Varnode::invalid(), Varnode::invalid(), 16));
            return true;
        }
        case X86_INS_SHUFPS: case X86_INS_SHUFPD: case X86_INS_PSHUFLW: case X86_INS_PSHUFHW: {
            if (!immediate3) return false;
            const Varnode b = second();
            if (!b.valid()) return false;
            const bool words = insn.id == X86_INS_PSHUFLW || insn.id == X86_INS_PSHUFHW;
            builder.assign(target, shuffleBytes(builder, words ? b : target, b, [&](unsigned n) -> unsigned {
                if (insn.id == X86_INS_SHUFPS)
                    return (n < 8 ? 0 : 16) + ((control >> (n / 4 * 2)) & 3) * 4 + n % 4;
                if (insn.id == X86_INS_SHUFPD) return (n < 8 ? 0 : 16) + ((control >> (n / 8)) & 1) * 8 + n % 8;
                const unsigned base = insn.id == X86_INS_PSHUFLW ? 0 : 8;
                return n / 8 * 8 == base ? base + ((control >> (n % 8 / 2 * 2)) & 3) * 2 + n % 2 : n;
            }));
            return true;
        }
        case X86_INS_PALIGNR: {
            if (!immediate3) return false;
            const Varnode b = second();
            if (!b.valid()) return false;
            builder.assign(target, shuffleBytes(builder, b, target, [&](unsigned n) {
                return n + control < 32 ? unsigned(n + control) : 0xffu;
            }));
            return true;
        }
        case X86_INS_PSLLDQ: case X86_INS_PSRLDQ: {
            const u64 by = static_cast<u64>(ops[1].imm) & 0xff;
            builder.assign(target, by >= 16 ? splat(builder, 0, 8)
                : builder.binary(insn.id == X86_INS_PSLLDQ ? MintOp::kShl : MintOp::kShrU, target, Varnode::constant(by * 8, 1)));
            return true;
        }
        case X86_INS_PSHUFB: {
            const Varnode b = second();
            if (!b.valid()) return false;
            // A set top bit gives zero, and otherwise only four index bits count.
            builder.assign(target, builder.vector(MintOp::kVectorShuffle, 1, target, target,
                                                  builder.binary(MintOp::kAnd, b, splat(builder, 0x8f, 1)), 16));
            return true;
        }
        case X86_INS_PANDN: case X86_INS_ANDNPS: case X86_INS_ANDNPD: {
            const Varnode b = second();
            if (!b.valid()) return false;
            builder.assign(target, builder.binary(MintOp::kAnd, builder.unary(MintOp::kNot, target, 16), b));
            return true;
        }
        case X86_INS_PABSB: case X86_INS_PABSW: case X86_INS_PABSD: {
            const u8 lane = insn.id == X86_INS_PABSB ? 1 : insn.id == X86_INS_PABSW ? 2 : 4;
            const Varnode b = second();
            if (!b.valid()) return false;
            const Varnode negative = builder.vector(MintOp::kVectorSub, lane, splat(builder, 0, lane), b, Varnode::invalid(), 16);
            builder.assign(target, builder.vector(MintOp::kVectorMaxS, lane, b, negative, Varnode::invalid(), 16));
            return true;
        }
        case X86_INS_ROUNDPS: case X86_INS_ROUNDPD: {
            const u8 lane = insn.id == X86_INS_ROUNDPS ? 4 : 8;
            const Varnode b = second();
            if (!b.valid() || count != 3 || ops[2].type != X86_OP_IMM) return false;
            return eachLane(lane, [&](unsigned n) {
                return builder.binary(MintOp::kFloatRound, extractLane(builder, b, lane, n), roundingControl(ops[2].imm));
            });
        }
        case X86_INS_CVTPS2DQ: case X86_INS_CVTPD2DQ: {
            const u8 lane = insn.id == X86_INS_CVTPS2DQ ? 4 : 8;
            const Varnode b = second();
            if (!b.valid()) return false;
            return eachLane(4, [&](unsigned n) {
                if (n >= 16u / lane) return zero(4);
                return builder.unary(MintOp::kFloatToInt, builder.binary(MintOp::kFloatRound, extractLane(builder, b, lane, n), roundingControl(4)), 4);
            });
        }
        case X86_INS_CVTDQ2PS: case X86_INS_CVTTPS2DQ: {
            const Varnode b = second();
            if (!b.valid()) return false;
            return eachLane(4, [&](unsigned n) {
                return builder.unary(insn.id == X86_INS_CVTDQ2PS ? MintOp::kIntToFloat : MintOp::kFloatToInt,
                                     extractLane(builder, b, 4, n), 4);
            });
        }
        case X86_INS_CVTDQ2PD: case X86_INS_CVTPS2PD: {
            const Varnode b = second();
            if (!b.valid()) return false;
            return eachLane(8, [&](unsigned n) {
                return builder.unary(insn.id == X86_INS_CVTDQ2PD ? MintOp::kIntToFloat : MintOp::kFloatConvert,
                                     extractLane(builder, b, 4, n), 8);
            });
        }
        case X86_INS_CVTPD2PS: case X86_INS_CVTTPD2DQ: {
            const Varnode b = second();
            if (!b.valid()) return false;
            return eachLane(4, [&](unsigned n) {
                return n >= 2 ? zero(4) : builder.unary(insn.id == X86_INS_CVTPD2PS ? MintOp::kFloatConvert : MintOp::kFloatToInt,
                                                        extractLane(builder, b, 8, n), 4);
            });
        }
        case X86_INS_MINPS: case X86_INS_MAXPS: case X86_INS_MINPD: case X86_INS_MAXPD: {
            const u8 lane = insn.id == X86_INS_MINPS || insn.id == X86_INS_MAXPS ? 4 : 8;
            const bool maximum = insn.id == X86_INS_MAXPS || insn.id == X86_INS_MAXPD;
            const Varnode b = second();
            if (!b.valid()) return false;
            return eachLane(lane, [&](unsigned n) {
                return floatMinMax(builder, maximum, extractLane(builder, target, lane, n), extractLane(builder, b, lane, n));
            });
        }
        default: break;
    }

    if (insn.id == X86_INS_PSHUFD && count >= 3) {
        Operand source = readOperand(insn, ops[1], builder);
        Operand control = readOperand(insn, ops[2], builder);
        if (!source.value.valid() || !control.value.valid()) return false;
        builder.assign(target, builder.vector(MintOp::kVectorPermute, 4, source.value,
                                              control.value, Varnode::invalid(), 16));
        return true;
    }

    if (insn.id == X86_INS_PBLENDVB || insn.id == X86_INS_BLENDVPS || insn.id == X86_INS_BLENDVPD) {
        // The mask is architecturally XMM0 and the non-VEX encoding leaves it
        // implicit. Whether Capstone materialises it as a third operand is a
        // decoder detail, so take it when it is there and name XMM0 directly when
        // it is not, rather than depending on which way it goes.
        Operand base = readOperand(insn, ops[0], builder);
        Operand other = readOperand(insn, ops[1], builder);
        const Varnode mask = count >= 3 ? readOperand(insn, ops[2], builder).value
                                        : Varnode::reg(x86::kXmm0, 16);
        if (!base.value.valid() || !other.value.valid() || !mask.valid()) {
            return false;
        }
        builder.assign(target, builder.vector(MintOp::kVectorSelect, insn.id == X86_INS_PBLENDVB ? 1 : insn.id == X86_INS_BLENDVPS ? 4 : 8,
                                              base.value, other.value, mask, 16));
        return true;
    }

    if ((insn.id == X86_INS_PINSRB || insn.id == X86_INS_PINSRW || insn.id == X86_INS_PINSRD ||
         insn.id == X86_INS_PINSRQ) && immediate3) {
        Operand base = readOperand(insn, ops[0], builder);
        Operand value = readOperand(insn, ops[1], builder);
        Operand index = readOperand(insn, ops[2], builder);
        if (!base.value.valid() || !value.value.valid() || !index.value.valid()) {
            return false;
        }
        const u8 lane = insn.id == X86_INS_PINSRB ? 1 : insn.id == X86_INS_PINSRW ? 2 : insn.id == X86_INS_PINSRD ? 4 : 8;
        // Bits above the lane count take no part.
        index.value = Varnode::constant(control & (16 / lane - 1), 1);
        builder.assign(target, builder.vector(MintOp::kVectorInsert, lane, base.value,
                                              value.value, index.value, 16));
        return true;
    }
    return false;
}

/// The instructions that 0.9 had no model for.
bool unmodelledInRelease09(const cs_insn& insn, Arch arch) {
    if (isX87(insn, arch)) return true;
    switch (insn.id) {
        case X86_INS_ADDPD: case X86_INS_ADDPS: case X86_INS_ADDSUBPD: case X86_INS_ADDSUBPS: case X86_INS_ANDNPD: case X86_INS_ANDNPS:
        case X86_INS_BLENDPD: case X86_INS_BLENDVPD: case X86_INS_BLENDVPS: case X86_INS_DPPD: case X86_INS_DPPS: case X86_INS_HSUBPD:
        case X86_INS_HSUBPS: case X86_INS_INSERTPS: case X86_INS_LDDQU: case X86_INS_MOVNTDQ: case X86_INS_MOVNTDQA: case X86_INS_MOVNTI:
        case X86_INS_MOVNTPD: case X86_INS_MOVNTPS: case X86_INS_PADDSB: case X86_INS_PADDSW: case X86_INS_PHADDSW: case X86_INS_PHSUBD:
        case X86_INS_PHSUBSW: case X86_INS_PHSUBW: case X86_INS_PMADDUBSW: case X86_INS_PMULHRSW: case X86_INS_PREFETCH: case X86_INS_PREFETCHNTA:
        case X86_INS_PREFETCHT0: case X86_INS_PREFETCHT1: case X86_INS_PREFETCHT2: case X86_INS_PREFETCHW: case X86_INS_PREFETCHWT1:
        case X86_INS_PSIGNB: case X86_INS_PSIGND: case X86_INS_PSIGNW: case X86_INS_PSUBSB: case X86_INS_PSUBSW:
        case X86_INS_BLENDPS: case X86_INS_BSWAP: case X86_INS_BT: case X86_INS_BTC: case X86_INS_BTR: case X86_INS_BTS:
        case X86_INS_CBW: case X86_INS_CDQ: case X86_INS_CDQE: case X86_INS_CMPXCHG: case X86_INS_CQO: case X86_INS_CVTDQ2PD: case X86_INS_CVTDQ2PS:
        case X86_INS_CVTPD2DQ: case X86_INS_CVTPD2PS: case X86_INS_CVTPS2DQ: case X86_INS_CVTPS2PD: case X86_INS_CVTSD2SI:
        case X86_INS_CVTSS2SI: case X86_INS_CVTTPD2DQ: case X86_INS_CVTTPS2DQ: case X86_INS_CWD: case X86_INS_CWDE:
        case X86_INS_DIVPD: case X86_INS_DIVPS: case X86_INS_EXTRACTPS: case X86_INS_HADDPD: case X86_INS_HADDPS:
        case X86_INS_LZCNT: case X86_INS_MAXPD: case X86_INS_MAXPS: case X86_INS_MAXSD: case X86_INS_MAXSS: case X86_INS_MINPD:
        case X86_INS_MINPS: case X86_INS_MINSD: case X86_INS_MINSS: case X86_INS_MOVDDUP: case X86_INS_MOVHLPS: case X86_INS_MOVHPD:
        case X86_INS_MOVHPS: case X86_INS_MOVLHPS: case X86_INS_MOVLPD: case X86_INS_MOVLPS: case X86_INS_MOVMSKPD:
        case X86_INS_MOVMSKPS: case X86_INS_MOVSHDUP: case X86_INS_MOVSLDUP: case X86_INS_MULPD: case X86_INS_MULPS:
        case X86_INS_PABSB: case X86_INS_PABSD: case X86_INS_PABSW: case X86_INS_PADDUSB: case X86_INS_PADDUSW:
        case X86_INS_PALIGNR: case X86_INS_PANDN: case X86_INS_PAUSE: case X86_INS_PAVGB: case X86_INS_PAVGW: case X86_INS_PBLENDW:
        case X86_INS_PCMPEQQ: case X86_INS_PCMPGTQ: case X86_INS_PEXTRB: case X86_INS_PEXTRD: case X86_INS_PEXTRQ:
        case X86_INS_PEXTRW: case X86_INS_PHADDD: case X86_INS_PHADDW: case X86_INS_PINSRQ: case X86_INS_PINSRW:
        case X86_INS_PMADDWD: case X86_INS_PMAXSB: case X86_INS_PMAXSD: case X86_INS_PMAXUW: case X86_INS_PMOVMSKB:
        case X86_INS_PMOVSXBQ: case X86_INS_PMOVSXDQ: case X86_INS_PMOVSXWQ: case X86_INS_PMOVZXBQ: case X86_INS_PMOVZXDQ:
        case X86_INS_PMOVZXWQ: case X86_INS_PMULHUW: case X86_INS_PMULHW: case X86_INS_POPCNT: case X86_INS_PSADBW:
        case X86_INS_PSHUFB: case X86_INS_PSHUFHW: case X86_INS_PSHUFLW: case X86_INS_PSLLDQ: case X86_INS_PSRLDQ:
        case X86_INS_PSUBUSB: case X86_INS_PSUBUSW: case X86_INS_PTEST: case X86_INS_PUNPCKHBW: case X86_INS_PUNPCKHDQ:
        case X86_INS_PUNPCKHQDQ: case X86_INS_PUNPCKHWD: case X86_INS_PUNPCKLBW: case X86_INS_PUNPCKLDQ: case X86_INS_PUNPCKLQDQ:
        case X86_INS_PUNPCKLWD: case X86_INS_ROUNDPD: case X86_INS_ROUNDPS: case X86_INS_ROUNDSD: case X86_INS_ROUNDSS:
        case X86_INS_SHLD: case X86_INS_SHRD: case X86_INS_SHUFPD: case X86_INS_SHUFPS: case X86_INS_SQRTPD: case X86_INS_SQRTPS:
        case X86_INS_SUBPD: case X86_INS_SUBPS: case X86_INS_TZCNT: case X86_INS_UD0: case X86_INS_UD1: case X86_INS_UNPCKHPD:
        case X86_INS_UNPCKHPS: case X86_INS_UNPCKLPD: case X86_INS_UNPCKLPS:
        case X86_INS_XCHG:  // Of two registers. The one with memory has its own path.
            return true;
        default: break;
    }
    // Compares that leave a mask share the id of the string instruction.
    const std::string name(insn.mnemonic);
    return name.size() > 5 && name.compare(0, 3, "cmp") == 0 &&
           (name.compare(name.size() - 2, 2, "ss") == 0 || name.compare(name.size() - 2, 2, "sd") == 0 ||
            name.compare(name.size() - 2, 2, "ps") == 0 || name.compare(name.size() - 2, 2, "pd") == 0);
}

}  // namespace

void liftX86(const cs_insn& insn, IrBuilder& builder) {
    builder.setAddress(insn.address);
    if (insn.detail == nullptr) {
        builder.emitIntrinsic(static_cast<u16>(insn.id));
        return;
    }
    const cs_x86& x86Insn = insn.detail->x86;
    const auto& ops = x86Insn.operands;
    const u8 count = x86Insn.op_count;

    const bool unmodelled = builder.asRelease09() && unmodelledInRelease09(insn, builder.function()->arch);
    if (!unmodelled && liftFloatMask(insn, ops, count, builder)) return;  // before anything trusts the id
    if (insn.id == X86_INS_NOP || (!unmodelled && insn.id == X86_INS_PAUSE) || insn.id == X86_INS_ENDBR64 || insn.id==X86_INS_ENDBR32) return;
    // A hint for the cache. It does not even fault.
    if (!unmodelled && (insn.id == X86_INS_PREFETCH || insn.id == X86_INS_PREFETCHNTA || insn.id == X86_INS_PREFETCHT0 || insn.id == X86_INS_PREFETCHT1 ||
                        insn.id == X86_INS_PREFETCHT2 || insn.id == X86_INS_PREFETCHW || insn.id == X86_INS_PREFETCHWT1)) return;
    if(insn.id==X86_INS_MFENCE||insn.id==X86_INS_LFENCE||insn.id==X86_INS_SFENCE){builder.emit(MintOp::kMemoryFence,Varnode::invalid());return;}
    // No value of the IR is as wide as the state `fldenv` reads or as a 32-byte vector. 0.9 read the
    // other operand even so.
    for (u8 n = 0; n < count; ++n) {
        if (ops[n].size > 16 && !builder.asRelease09()) { builder.emitIntrinsic(static_cast<u16>(insn.id)); return; }
    }
    // Legacy prefixes may follow one another in any order (`66 f0 83 ...` is as
    // valid as `f0 66 83 ...`), so scan all four slots instead of trusting the
    // first one. Missing a LOCK here silently degrades the RMW below.
    bool locked=false;
    for(const auto prefix:x86Insn.prefix) locked|=prefix==X86_PREFIX_LOCK;
    // Capstone keeps the written operand order, so a memory RMW can present its
    // memory operand in either slot; XCHG does that routinely.
    const unsigned memorySlot=count==2&&ops[0].type==X86_OP_MEM&&ops[1].type==X86_OP_REG?0u:
                             count==2&&ops[1].type==X86_OP_MEM&&ops[0].type==X86_OP_REG?1u:2u;
    if(memorySlot!=2u && (insn.id==X86_INS_XCHG || (locked&&(insn.id==X86_INS_XADD||insn.id==X86_INS_CMPXCHG)))) {
        const auto& memory=ops[memorySlot];
        const auto& holder=ops[1-memorySlot];
        const u8 width=memory.size;
        if((width!=1&&width!=2&&width!=4&&width!=8)||holder.size!=width){builder.emitIntrinsic(u16(insn.id));return;}
        const auto address=effectiveAddress(insn,memory,builder),source=registerView(holder.reg,width,builder);
        const auto previous=builder.newTemp(width),snapshot=builder.newTemp(width);builder.assign(snapshot,source);
        if(insn.id==X86_INS_CMPXCHG) {
            const auto expected=builder.newTemp(width);builder.assign(expected,Varnode::reg(x86::kRax,width));
            builder.emit(MintOp::kAtomicCompareExchange,previous,address,expected,snapshot);
            setArithmeticFlags(builder,MintOp::kSub,expected,previous,builder.binary(MintOp::kSub,expected,previous));
            auto accumulator=holder;accumulator.reg=width==8?X86_REG_RAX:width==4?X86_REG_EAX:width==2?X86_REG_AX:X86_REG_AL;
            if(staysWhole(accumulator,builder))keepWhole(accumulator,builder.binary(MintOp::kEqual,expected,previous),previous,builder);
            else writeOperand(accumulator,{},previous,builder);
        } else {
            builder.emit(insn.id==X86_INS_XADD?MintOp::kAtomicAdd:MintOp::kAtomicExchange,previous,address,snapshot);
            if(insn.id==X86_INS_XADD)setArithmeticFlags(builder,MintOp::kAdd,previous,snapshot,builder.binary(MintOp::kAdd,previous,snapshot));
            writeOperand(holder,{},previous,builder);
        }
        return;
    }
    if(locked && count>=1 && ops[0].type==X86_OP_MEM) {
        const bool increment=insn.id==X86_INS_INC, decrement=insn.id==X86_INS_DEC, complement=insn.id==X86_INS_NOT;
        const bool unary=increment||decrement||complement;
        MintOp atomic=MintOp::kInvalid,operation=MintOp::kInvalid;
        if(insn.id==X86_INS_ADD||increment){atomic=MintOp::kAtomicAdd;operation=MintOp::kAdd;}
        if(insn.id==X86_INS_SUB||decrement){atomic=MintOp::kAtomicAdd;operation=MintOp::kSub;}
        if(insn.id==X86_INS_AND){atomic=MintOp::kAtomicAnd;operation=MintOp::kAnd;}
        if(insn.id==X86_INS_OR){atomic=MintOp::kAtomicOr;operation=MintOp::kOr;}
        if(insn.id==X86_INS_XOR||complement){atomic=MintOp::kAtomicXor;operation=MintOp::kXor;}
        const u8 width=ops[0].size;
        if(atomic!=MintOp::kInvalid && (width==1||width==2||width==4||width==8) &&
           ((unary&&count==1)||(!unary&&count==2&&(ops[1].type==X86_OP_REG||ops[1].type==X86_OP_IMM)))) {
            const auto address=effectiveAddress(insn,ops[0],builder);
            const u64 mask=width==8?~u64{0}:(u64{1}<<(width*8))-1;
            auto source=unary?Varnode::constant(complement?mask:1,width):readOperand(insn,ops[1],builder).value;
            if(!source.valid()){builder.emitIntrinsic(u16(insn.id));return;}
            source=builder.resize(source,width,true);
            const auto snapshot=builder.newTemp(width);builder.assign(snapshot,source);
            const auto argument=operation==MintOp::kSub?builder.unary(MintOp::kNeg,snapshot,width):snapshot;
            const auto previous=builder.newTemp(width);
            builder.emit(atomic,previous,address,argument);
            if(!complement) {
                const auto result=builder.binary(operation,previous,snapshot);
                if(increment||decrement) {
                    const auto carry=builder.newTemp(1);builder.assign(carry,flag(x86::kFlagCf));
                    setArithmeticFlags(builder,operation,previous,snapshot,result);
                    builder.assign(flag(x86::kFlagCf),carry);
                } else if(operation==MintOp::kAdd||operation==MintOp::kSub)setArithmeticFlags(builder,operation,previous,snapshot,result);
                else setLogicalFlags(builder,result);
            }
            return;
        }
    }
    if (!builder.asRelease09() && liftX86Rest(insn, builder)) return;
    // Remaining LOCK families (ADC/SBB, NEG, a CMPXCHG of 16 bytes) need
    // additional atomic semantics; never lower them into nonatomic stores. The
    // intrinsic keeps the memory barrier but carries no operands, so the
    // registers the machine form would write are marked unknown here instead of
    // being left at a stale value a reader would trust.
    if(locked){
        builder.emitIntrinsic(u16(insn.id));
        const bool accumulatorPair=insn.id==X86_INS_CMPXCHG8B||insn.id==X86_INS_CMPXCHG16B;
        for(auto offset:{x86::kFlagCf,x86::kFlagOf,x86::kFlagSf,x86::kFlagZf,x86::kFlagAf,x86::kFlagPf})builder.emit(MintOp::kUndefined,flag(offset));
        if(accumulatorPair)for(const auto reg:{X86_REG_RAX,X86_REG_RDX,X86_REG_RBX,X86_REG_RCX})builder.emit(MintOp::kUndefined,registerView(reg,builder.function()->arch==Arch::kX86_32?4:8,builder));
        return;
    }
    if (unmodelled) {
        // 0.9 looked for it among the instructions with two operands and then among those with one.
        for (u8 operand = 0; count > 1 && operand < 2; ++operand) (void)readOperand(insn, ops[operand], builder);
        if (count > 0) (void)readOperand(insn, ops[0], builder);
        builder.emitIntrinsic(static_cast<u16>(insn.id));
        return;
    }
    if (isX87(insn, builder.function()->arch)) { liftX87(insn, builder); return; }
    // String MOVSD shares its Capstone id with scalar SSE MOVSD. It updates
    // RSI/RDI according to DF and possibly repeats; ordinary move is unsound.
    if(insn.id==X86_INS_MOVSD && count==2 && ops[0].type==X86_OP_MEM && ops[1].type==X86_OP_MEM){builder.emitIntrinsic(u16(insn.id));return;}
    MintOp scalarFp=MintOp::kInvalid;u8 fpWidth=0;bool fpUnary=false,integerSource=false,integerDestination=false;int round=-1;
    switch(insn.id) {
        case X86_INS_ADDSS:scalarFp=MintOp::kFloatAdd;fpWidth=4;break;case X86_INS_ADDSD:scalarFp=MintOp::kFloatAdd;fpWidth=8;break;
        case X86_INS_SUBSS:scalarFp=MintOp::kFloatSub;fpWidth=4;break;case X86_INS_SUBSD:scalarFp=MintOp::kFloatSub;fpWidth=8;break;
        case X86_INS_MULSS:scalarFp=MintOp::kFloatMul;fpWidth=4;break;case X86_INS_MULSD:scalarFp=MintOp::kFloatMul;fpWidth=8;break;
        case X86_INS_DIVSS:scalarFp=MintOp::kFloatDiv;fpWidth=4;break;case X86_INS_DIVSD:scalarFp=MintOp::kFloatDiv;fpWidth=8;break;
        case X86_INS_SQRTSS:scalarFp=MintOp::kFloatSqrt;fpWidth=4;fpUnary=true;break;case X86_INS_SQRTSD:scalarFp=MintOp::kFloatSqrt;fpWidth=8;fpUnary=true;break;
        case X86_INS_CVTSI2SS:scalarFp=MintOp::kIntToFloat;fpWidth=4;fpUnary=true;integerSource=true;break;
        case X86_INS_CVTSI2SD:scalarFp=MintOp::kIntToFloat;fpWidth=8;fpUnary=true;integerSource=true;break;
        case X86_INS_CVTSS2SI:scalarFp=MintOp::kFloatToInt;fpWidth=4;fpUnary=true;integerDestination=true;round=4;break;
        case X86_INS_CVTSD2SI:scalarFp=MintOp::kFloatToInt;fpWidth=8;fpUnary=true;integerDestination=true;round=4;break;
        case X86_INS_ROUNDSS:case X86_INS_ROUNDSD:
            if(count!=3||ops[2].type!=X86_OP_IMM)break;
            scalarFp=MintOp::kFloatRound;fpWidth=insn.id==X86_INS_ROUNDSS?4:8;fpUnary=true;round=int(ops[2].imm&15);break;
        case X86_INS_CVTTSS2SI:scalarFp=MintOp::kFloatToInt;fpWidth=4;fpUnary=true;integerDestination=true;break;
        case X86_INS_CVTTSD2SI:scalarFp=MintOp::kFloatToInt;fpWidth=8;fpUnary=true;integerDestination=true;break;
        case X86_INS_CVTSS2SD:scalarFp=MintOp::kFloatConvert;fpWidth=8;fpUnary=true;break;
        case X86_INS_CVTSD2SS:scalarFp=MintOp::kFloatConvert;fpWidth=4;fpUnary=true;break;
        default:break;
    }
    if(scalarFp!=MintOp::kInvalid) {
        if((count!=2 && scalarFp!=MintOp::kFloatRound) || ops[0].type!=X86_OP_REG){builder.emitIntrinsic(u16(insn.id));return;}
        auto source=readOperand(insn,ops[1],builder).value;
        const u8 sourceWidth=integerSource ? ops[1].size : scalarFp==MintOp::kFloatConvert ? (fpWidth==4?8:4) : fpWidth;
        if(!source.valid() || (sourceWidth!=4&&sourceWidth!=8)){builder.emitIntrinsic(u16(insn.id));return;}
        source=builder.resize(source,sourceWidth,false);
        if(round>=0)source=builder.binary(MintOp::kFloatRound,source,roundingControl(round));
        const u8 destinationWidth=integerDestination ? ops[0].size : fpWidth;
        const auto destination=registerView(ops[0].reg,destinationWidth,builder);
        if(!destination.valid() || (destinationWidth!=4&&destinationWidth!=8)){builder.emitIntrinsic(u16(insn.id));return;}
        const auto value=scalarFp==MintOp::kFloatRound ? source : fpUnary ? builder.unary(scalarFp,source,destinationWidth) : builder.binary(scalarFp,destination,source);
        Operand target;target.value=destination;auto destinationOperand=ops[0];destinationOperand.size=destinationWidth;writeOperand(destinationOperand,target,value,builder);return;
    }
    if((insn.id==X86_INS_MOVSS||insn.id==X86_INS_MOVSD) && count==2 && (ops[0].type==X86_OP_MEM || ops[0].type==X86_OP_REG) && ((ops[0].type==X86_OP_REG&&registerFromCapstone(builder.function()->arch,ops[0].reg).size==16)||(ops[1].type==X86_OP_REG&&registerFromCapstone(builder.function()->arch,ops[1].reg).size==16))) {
        const u8 width=insn.id==X86_INS_MOVSS ? 4 : 8;
        const auto source=readOperand(insn,ops[1],builder).value;
        if(!source.valid()){builder.emitIntrinsic(u16(insn.id));return;}
        const auto value=builder.resize(source,width,false);
        if(ops[0].type==X86_OP_REG && ops[1].type==X86_OP_MEM) {
            const auto whole=registerFromCapstone(builder.function()->arch,ops[0].reg);
            if(!whole.valid() || whole.size!=16){builder.emitIntrinsic(u16(insn.id));return;}
            builder.assign(whole,builder.resize(value,16,false));
        } else {
            auto destination=ops[0];destination.size=width;const auto target=writeTarget(insn,destination,builder);writeOperand(destination,target,value,builder);
        }
        return;
    }
    if (insn.id == X86_INS_UCOMISS || insn.id == X86_INS_UCOMISD ||
        insn.id == X86_INS_COMISS || insn.id == X86_INS_COMISD) {
        // Scalar floating-point compare. The three flags encode a four-way result,
        // and the fourth case is the reason the instruction exists: with a NaN
        // operand nothing is equal, less or greater, and x86 signals that by setting
        // all three at once. Written out from the three predicates rather than from
        // a single compare, so unordered stays distinguishable from equal.
        //
        //   unordered : ZF=1 PF=1 CF=1        equal : ZF=1 PF=0 CF=0
        //   less      : ZF=0 PF=0 CF=1      greater : ZF=0 PF=0 CF=0
        //
        // COMIS* differs from UCOMIS* only in which NaN raises an exception, which
        // is not modelled here, so both lift the same way.
        if (count < 2) {
            builder.emitIntrinsic(u16(insn.id));
            return;
        }
        const u8 width = (insn.id == X86_INS_UCOMISD || insn.id == X86_INS_COMISD) ? 8 : 4;
        Operand left = readOperand(insn, ops[0], builder);
        Operand right = readOperand(insn, ops[1], builder);
        if (!left.value.valid() || !right.value.valid()) {
            builder.emitIntrinsic(u16(insn.id));
            return;
        }
        // Only the low element takes part; the rest of the register is untouched.
        const Varnode a = builder.resize(left.value, width, false);
        const Varnode b = builder.resize(right.value, width, false);

        const Varnode unordered = builder.binary(MintOp::kFloatUnordered, a, b);
        const Varnode equal = builder.binary(MintOp::kFloatEqual, a, b);
        const Varnode less = builder.binary(MintOp::kFloatLess, a, b);
        builder.assign(flag(x86::kFlagPf), unordered);
        builder.assign(flag(x86::kFlagZf),
                       builder.binary(MintOp::kOr, unordered, equal));
        builder.assign(flag(x86::kFlagCf),
                       builder.binary(MintOp::kOr, unordered, less));
        builder.assign(flag(x86::kFlagOf), Varnode::constant(0, 1));
        builder.assign(flag(x86::kFlagSf), Varnode::constant(0, 1));
        builder.assign(flag(x86::kFlagAf), Varnode::constant(0, 1));
        return;
    }
    // Sign extension of the accumulator. The operands are implicit, and no flag changes.
    const auto widenAccumulator = [&](u8 from) {
        writeGpr(x86::kRax, builder.resize(Varnode::reg(x86::kRax, from), from * 2, true), builder);
    };
    const auto spreadSign = [&](u8 width) {
        writeGpr(x86::kRdx, builder.binary(MintOp::kShrS, Varnode::reg(x86::kRax, width),
                                           Varnode::constant(width * 8 - 1, 1)), builder);
    };
    switch (insn.id) {
        case X86_INS_CBW: widenAccumulator(1); return;
        case X86_INS_CWDE: widenAccumulator(2); return;
        case X86_INS_CDQE: widenAccumulator(4); return;
        case X86_INS_CWD: spreadSign(2); return;
        case X86_INS_CDQ: spreadSign(4); return;
        case X86_INS_CQO: spreadSign(8); return;
        default: break;
    }
    if ((insn.id == X86_INS_SHLD || insn.id == X86_INS_SHRD) && count == 3 &&
        (ops[0].size >= 4 || (ops[2].type == X86_OP_IMM && (ops[2].imm & 31) < 16))) {
        // The 16-bit form is undefined for counts above 16. One that is not known stays without a model.
        const Operand target = readOperand(insn, ops[0], builder);
        const Varnode filler = readOperand(insn, ops[1], builder).value;
        const Varnode raw = readOperand(insn, ops[2], builder).value;
        if (target.value.valid() && filler.valid() && raw.valid()) {
            const u8 width = target.value.size;
            const u64 last = u64(width) * 8 - 1;
            const Varnode shiftCount = raw.isConstant()
                ? Varnode::constant(raw.offset & last, 1)
                : builder.binary(MintOp::kAnd, builder.resize(raw, 1, false), Varnode::constant(last, 1));
            const bool left = insn.id == X86_INS_SHLD;
            const MintOp out = left ? MintOp::kShl : MintOp::kShrU, in = left ? MintOp::kShrU : MintOp::kShl;
            // Two steps, so that a zero count shifts the filler out completely.
            const Varnode complement = shiftCount.isConstant()
                ? Varnode::constant(last - shiftCount.offset, 1)
                : builder.binary(MintOp::kSub, Varnode::constant(last, 1), shiftCount);
            const Varnode entering = builder.binary(
                in, builder.binary(in, filler, Varnode::constant(1, 1)), complement);
            const Varnode result = builder.binary(
                MintOp::kOr, builder.binary(out, target.value, shiftCount), entering);
            Varnode carry, overflow;
            if (!shiftCount.isConstant() || shiftCount.offset != 0) {
                // The last bit that goes out: the one below the count, seen from the end where it leaves.
                const Varnode bits = Varnode::constant(last + 1, 1), one = Varnode::constant(1, 1);
                const Varnode most = left ? bits : shiftCount, less = left ? shiftCount : one;
                carry = bitAt(builder, target.value, shiftCount.isConstant() ? Varnode::constant(most.offset - less.offset, 1) : builder.binary(MintOp::kSub, most, less));
                overflow = builder.binary(MintOp::kXor, topBit(builder, result), topBit(builder, target.value));
            }
            setShiftFlags(builder, result, shiftCount, carry, overflow);
            writeOperand(ops[0], target, result, builder);
            return;
        }
    }
    if (insn.id == X86_INS_INT3 || insn.id == X86_INS_HLT || insn.id == X86_INS_UD0 || insn.id == X86_INS_UD1 || insn.id == X86_INS_UD2) {
        builder.emit(MintOp::kTrap, Varnode::invalid());
        return;
    }
    if (insn.id == X86_INS_RET) {
        // x86 has no link register: `ret` reads the return address from the top of
        // the stack and pops it. Modelling that is not optional — kReturn declares a
        // source, so emitting none produced structurally invalid IR for every
        // function in the image, and the stack adjustment is real state the caller
        // observes. `ret imm16` pops that many extra bytes.
        const auto word=wordSize(builder);
        const Varnode stack = Varnode::reg(x86::kRsp, word);
        const Varnode target = builder.unary(MintOp::kLoad, stack, word);
        u64 popped = word;
        if (count > 0 && ops[0].type == X86_OP_IMM) {
            popped += static_cast<u64>(ops[0].imm);
        }
        builder.assign(stack,
                       builder.binary(MintOp::kAdd, stack, Varnode::constant(popped, word)));
        builder.emit(MintOp::kReturn, Varnode::invalid(), target);
        return;
    }
    if (insn.id == X86_INS_JMP && count > 0) {
        Operand target = readOperand(insn, ops[0], builder);
        builder.emit(target.value.isConstant() ? MintOp::kBranch : MintOp::kBranchInd,
                     Varnode::invalid(), target.value);
        return;
    }
    if (isConditionalJump(insn.id) && count > 0) {
        const Varnode condition = conditionFor(insn, builder);
        Operand target = readOperand(insn, ops[0], builder);
        if (condition.valid()) {
            if (target.value.isConstant()) {
                builder.emit(MintOp::kCondBranch, Varnode::invalid(), condition, target.value);
            } else {
                builder.emitIntrinsic(static_cast<u16>(insn.id));
            }
            return;
        }
    }
    if (insn.id == X86_INS_CALL && count > 0) {
        Operand target = readOperand(insn, ops[0], builder);
        builder.emit(target.value.isConstant() ? MintOp::kCall : MintOp::kCallInd,
                     Varnode::invalid(), target.value);
        return;
    }

    if (insn.id == X86_INS_PUSH && count > 0) {
        Operand source = readOperand(insn, ops[0], builder);
        if (source.value.valid()) {
            const auto word=wordSize(builder);const u8 slot = ops[0].size == 2 ? 2 : word;
            const Varnode stack = Varnode::reg(x86::kRsp, word);
            const Varnode next = builder.binary(
                MintOp::kSub, stack, Varnode::constant(slot, word));
            builder.assign(stack, next);
            Varnode value = source.value;
            if (value.size != slot) {
                value = builder.resize(value, slot, ops[0].type == X86_OP_IMM);
            }
            builder.emit(MintOp::kStore, Varnode::invalid(), next, value);
            return;
        }
    }
    if (insn.id == X86_INS_POP && count > 0) {
        Operand destination = writeTarget(insn, ops[0], builder);
        if (destination.value.valid() || destination.address.valid()) {
            const auto word=wordSize(builder);const u8 slot = ops[0].size == 2 ? 2 : word;
            const Varnode stack = Varnode::reg(x86::kRsp, word);
            const Varnode value = builder.unary(MintOp::kLoad, stack, slot);
            builder.assign(stack, builder.binary(
                MintOp::kAdd, stack, Varnode::constant(slot, word)));
            writeOperand(ops[0], destination, value, builder);
            return;
        }
    }

    if ((insn.id == X86_INS_MINSS || insn.id == X86_INS_MAXSS || insn.id == X86_INS_MINSD ||
         insn.id == X86_INS_MAXSD) && count == 2 && ops[0].type == X86_OP_REG) {
        const u8 lane = insn.id == X86_INS_MINSS || insn.id == X86_INS_MAXSS ? 4 : 8;
        const Varnode target = registerView(ops[0].reg, lane, builder);
        const Varnode source = readOperand(insn, ops[1], builder).value;
        if (target.valid() && source.valid()) {
            builder.assign(target, floatMinMax(builder, insn.id == X86_INS_MAXSS || insn.id == X86_INS_MAXSD, target,
                                               builder.resize(source, lane, false)));
            return;
        }
    }
    if ((insn.id == X86_INS_PEXTRB || insn.id == X86_INS_PEXTRW || insn.id == X86_INS_PEXTRD ||
         insn.id == X86_INS_PEXTRQ || insn.id == X86_INS_EXTRACTPS) && count == 3 && ops[2].type == X86_OP_IMM) {
        const u8 lane = insn.id == X86_INS_PEXTRB ? 1 : insn.id == X86_INS_PEXTRW ? 2 : insn.id == X86_INS_PEXTRQ ? 8 : 4;
        const Varnode source = readOperand(insn, ops[1], builder).value;
        if (source.valid() && source.size == 16) {
            const Operand target = writeTarget(insn, ops[0], builder);
            writeOperand(ops[0], target, extractLane(builder, source, lane, unsigned(ops[2].imm) & (16u / lane - 1)), builder);
            return;
        }
    }
    if ((insn.id == X86_INS_PMOVMSKB || insn.id == X86_INS_MOVMSKPS || insn.id == X86_INS_MOVMSKPD) && count == 2) {
        const u8 lane = insn.id == X86_INS_PMOVMSKB ? 1 : insn.id == X86_INS_MOVMSKPS ? 4 : 8;
        const Varnode source = readOperand(insn, ops[1], builder).value;
        if (source.valid() && source.size == 16) {
            Varnode mask = zero(4);
            for (unsigned n = 0; n < 16u / lane; ++n) {
                const Varnode bit = builder.resize(topBit(builder, extractLane(builder, source, lane, n)), 4, false);
                mask = n == 0 ? bit : builder.binary(MintOp::kOr, mask, builder.binary(MintOp::kShl, bit, Varnode::constant(n, 1)));
            }
            writeOperand(ops[0], writeTarget(insn, ops[0], builder), mask, builder);
            return;
        }
    }
    if ((insn.id == X86_INS_MOVHPS || insn.id == X86_INS_MOVHPD || insn.id == X86_INS_MOVLPS ||
         insn.id == X86_INS_MOVLPD) && count == 2 && ops[0].type == X86_OP_MEM) {
        const Varnode source = registerView(ops[1].reg, 16, builder);
        writeOperand(ops[0], writeTarget(insn, ops[0], builder),
                     extractLane(builder, source, 8, insn.id == X86_INS_MOVHPS || insn.id == X86_INS_MOVHPD), builder);
        return;
    }
    if (liftPacked(insn, ops, count, builder)) return;

    if (count >= 2) {
        if (isMoveInstruction(insn.id)) {
            Operand destination = writeTarget(insn, ops[0], builder);
            Operand src = readOperand(insn, ops[1], builder);
            if (src.value.valid() &&
                (destination.value.valid() || destination.address.valid())) {
                writeOperand(ops[0], destination, src.value, builder);
                return;
            }
        }
        if (insn.id == X86_INS_LEA) {
            if (ops[1].type == X86_OP_MEM) {
                Operand destination = writeTarget(insn, ops[0], builder);
                writeOperand(ops[0], destination,
                             effectiveAddress(insn, ops[1], builder, false), builder);
            }
            return;
        }
        Operand dst = readOperand(insn, ops[0], builder);
        Operand src = readOperand(insn, ops[1], builder);
        const Varnode cmovCondition = cmovConditionFor(insn.id, builder);
        if (cmovCondition.valid() && dst.value.valid() && src.value.valid()) {
            Varnode source = src.value;
            if (source.size != dst.value.size) {
                source = builder.resize(source, dst.value.size, false);
            }
            const Varnode selected = builder.newTemp(dst.value.size);
            builder.emit(MintOp::kSelect, selected, cmovCondition, source, dst.value);
            writeOperand(ops[0], dst, selected, builder);
            return;
        }
        if (insn.id == X86_INS_IMUL) {
            Operand left = count >= 3 ? readOperand(insn, ops[1], builder) : dst;
            Operand right = count >= 3 ? readOperand(insn, ops[2], builder) : src;
            if (dst.value.valid() && left.value.valid() && right.value.valid()) {
                Varnode a = left.value;
                Varnode b = right.value;
                if (a.size != dst.value.size) a = builder.resize(a, dst.value.size, true);
                if (b.size != dst.value.size) b = builder.resize(b, dst.value.size, true);
                const Varnode product = builder.binary(MintOp::kMul, a, b);
                if (!builder.asRelease09()) setMultiplyFlags(builder, signedProductOverflows(builder, a, b, product));
                writeOperand(ops[0], dst, product, builder);
                return;
            }
        }
        if (insn.id == X86_INS_XCHG && dst.value.valid() && src.value.size == dst.value.size) {
            const Varnode first = builder.newTemp(dst.value.size), second = builder.newTemp(dst.value.size);
            builder.assign(first, dst.value);
            builder.assign(second, src.value);
            writeOperand(ops[0], dst, second, builder);
            writeOperand(ops[1], src, first, builder);
            return;
        }
        if (insn.id == X86_INS_XADD && dst.value.valid() && src.value.valid()) {
            Varnode source = src.value;
            if (source.size != dst.value.size) {
                source = builder.resize(source, dst.value.size, false);
            }
            const Varnode result = builder.binary(
                MintOp::kAdd, dst.value, source);
            const Varnode oldDestination=builder.newTemp(dst.value.size);
            builder.assign(oldDestination,dst.value);
            setArithmeticFlags(builder, MintOp::kAdd, dst.value, source, result);
            writeOperand(ops[0], dst, result, builder);
            writeOperand(ops[1], src, oldDestination, builder);
            if(ops[0].type==X86_OP_REG && ops[1].type==X86_OP_REG && ops[0].reg==ops[1].reg)
                writeOperand(ops[0],dst,result,builder);
            return;
        }
        if (insn.id == X86_INS_CMPXCHG && dst.value.valid() && src.value.size == dst.value.size) {
            // Without the prefix it is a load, a comparison and a store. The C library jumps
            // behind the prefix while the program has one thread.
            const u8 width = dst.value.size;
            const Varnode previous = builder.newTemp(width), expected = builder.newTemp(width), stored = builder.newTemp(width);
            builder.assign(previous, dst.value);
            builder.assign(expected, Varnode::reg(x86::kRax, width));
            const Varnode equal = builder.binary(MintOp::kEqual, expected, previous);
            builder.emit(MintOp::kSelect, stored, equal, src.value, previous);
            setArithmeticFlags(builder, MintOp::kSub, expected, previous, builder.binary(MintOp::kSub, expected, previous));
            auto accumulator = ops[1];
            accumulator.reg = width == 8 ? X86_REG_RAX : width == 4 ? X86_REG_EAX : width == 2 ? X86_REG_AX : X86_REG_AL;
            // Compared with itself it is always equal, and then only the destination changes.
            if (ops[0].type == X86_OP_REG && ops[0].reg == accumulator.reg) { writeOperand(ops[0], dst, stored, builder); return; }
            if (staysWhole(ops[0], builder)) keepWhole(ops[0], logicalNot(builder, equal), stored, builder);
            else writeOperand(ops[0], dst, stored, builder);
            if (staysWhole(accumulator, builder)) keepWhole(accumulator, equal, previous, builder);
            else writeOperand(accumulator, {}, previous, builder);
            return;
        }
        if ((insn.id == X86_INS_ADC || insn.id == X86_INS_SBB) &&
            dst.value.valid() && src.value.valid()) {
            // Add or subtract with the carry flag folded in. The flags are computed
            // from the two-step carry rather than from the single-operation opcodes,
            // because those cannot see an incoming carry — and this is how
            // multi-word arithmetic and 128-bit comparisons are built, so a wrong
            // carry or overflow bit here turns a correct wide comparison into a
            // plausible wrong one. On x86 the carry flag means borrow for
            // subtraction, so unlike AArch64 it is used directly rather than
            // complemented.
            const bool subtract = insn.id == X86_INS_SBB;
            Varnode source = src.value;
            if (source.size != dst.value.size) {
                source = builder.resize(source, dst.value.size, false);
            }
            const Varnode carryIn =
                builder.resize(flag(x86::kFlagCf), dst.value.size, false);
            const MintOp step = subtract ? MintOp::kSub : MintOp::kAdd;
            const Varnode partial = builder.binary(step, dst.value, source);
            const Varnode result = builder.binary(step, partial, carryIn);
            setCommonFlags(builder, result);

            const MintOp carryOp = subtract ? MintOp::kBorrowSub : MintOp::kCarryAdd;
            const Varnode firstStep = builder.binary(carryOp, dst.value, source);
            const Varnode secondStep = builder.binary(carryOp, partial, carryIn);
            builder.assign(flag(x86::kFlagCf),
                           builder.binary(MintOp::kOr, firstStep, secondStep));

            // Signed overflow stated from the operand signs: an addition needs both
            // inputs to share a sign and the result to differ; a subtraction needs
            // the inputs to differ and the result to differ from the first.
            const Varnode signLeft =
                builder.binary(MintOp::kLessS, dst.value, zero(dst.value.size));
            const Varnode signRight =
                builder.binary(MintOp::kLessS, source, zero(source.size));
            const Varnode signResult =
                builder.binary(MintOp::kLessS, result, zero(result.size));
            const Varnode related = builder.binary(
                subtract ? MintOp::kNotEqual : MintOp::kEqual, signLeft, signRight);
            const Varnode turned =
                builder.binary(MintOp::kNotEqual, signResult, signLeft);
            builder.assign(flag(x86::kFlagOf),
                           builder.binary(MintOp::kAnd, related, turned));
            writeOperand(ops[0], dst, result, builder);
            return;
        }
        if ((insn.id == X86_INS_BSR || insn.id == X86_INS_BSF) &&
            dst.value.valid() && src.value.valid()) {
            // Bit scan: the index of the highest or lowest set bit. Expressible
            // exactly from the count-leading and count-trailing-zeros opcodes, so
            // there is no reason for these to stay unmodelled. The zero flag is set
            // from the source.
            const unsigned bits = unsigned(src.value.size) * 8;
            const Varnode empty = builder.asRelease09() ? Varnode::invalid() : builder.binary(MintOp::kEqual, src.value, zero(src.value.size));
            Varnode result;
            if (insn.id == X86_INS_BSF) {
                result = builder.unary(MintOp::kCtz, src.value, src.value.size);
            } else {
                const Varnode leading =
                    builder.unary(MintOp::kClz, src.value, src.value.size);
                result = builder.binary(MintOp::kSub,
                                        Varnode::constant(bits - 1, src.value.size),
                                        leading);
            }
            if (builder.asRelease09()) {
                writeOperand(ops[0], dst, result, builder);
                builder.assign(flag(x86::kFlagZf), builder.binary(MintOp::kEqual, src.value, zero(src.value.size)));
                return;
            }
            // Processors leave the destination alone for a zero source.
            const Varnode kept = builder.newTemp(result.size);
            builder.emit(MintOp::kSelect, kept, empty, dst.value, result);
            for (u64 other : {x86::kFlagCf, x86::kFlagOf, x86::kFlagSf, x86::kFlagAf, x86::kFlagPf})
                builder.emit(MintOp::kUndefined, flag(other));
            builder.assign(flag(x86::kFlagZf), empty);
            writeOperand(ops[0], dst, kept, builder);
            return;
        }
        if ((insn.id == X86_INS_TZCNT || insn.id == X86_INS_LZCNT || insn.id == X86_INS_POPCNT) &&
            dst.value.valid() && src.value.valid()) {
            // Defined for a zero source, unlike BSF and BSR: the count is then the width.
            const Varnode source = builder.newTemp(src.value.size);
            builder.assign(source, src.value);
            const bool population = insn.id == X86_INS_POPCNT;
            const Varnode result = builder.unary(population ? MintOp::kPopCount
                : insn.id == X86_INS_TZCNT ? MintOp::kCtz : MintOp::kClz, source, source.size);
            const Varnode empty = builder.binary(MintOp::kEqual, source, zero(source.size));
            builder.assign(flag(x86::kFlagZf), population ? empty
                : builder.binary(MintOp::kEqual, result, zero(result.size)));
            builder.assign(flag(x86::kFlagCf), population ? zero(1) : empty);
            for (u64 other : {x86::kFlagOf, x86::kFlagSf, x86::kFlagAf, x86::kFlagPf}) {
                if (population) builder.assign(flag(other), zero(1));
                else builder.emit(MintOp::kUndefined, flag(other));
            }
            writeOperand(ops[0], dst, result, builder);
            return;
        }
        if ((insn.id == X86_INS_BT || insn.id == X86_INS_BTS || insn.id == X86_INS_BTR ||
             insn.id == X86_INS_BTC) && dst.value.valid() && src.value.valid() &&
            // A register index into memory addresses a bit string beyond the operand.
            (ops[0].type == X86_OP_REG || ops[1].type == X86_OP_IMM)) {
            const u8 width = dst.value.size;
            const u64 last = u64(width) * 8 - 1;
            const Varnode index = src.value.isConstant()
                ? Varnode::constant(src.value.offset & last, 1)
                : builder.binary(MintOp::kAnd, builder.resize(src.value, 1, false), Varnode::constant(last, 1));
            const Varnode carry = bitAt(builder, dst.value, index);
            if (insn.id != X86_INS_BT) {
                const Varnode mask = builder.binary(MintOp::kShl, Varnode::constant(1, width), index);
                const Varnode result = insn.id == X86_INS_BTS ? builder.binary(MintOp::kOr, dst.value, mask)
                    : insn.id == X86_INS_BTC ? builder.binary(MintOp::kXor, dst.value, mask)
                    : builder.binary(MintOp::kAnd, dst.value, builder.unary(MintOp::kNot, mask, width));
                writeOperand(ops[0], dst, result, builder);
            }
            builder.assign(flag(x86::kFlagCf), carry);
            for (u64 other : {x86::kFlagOf, x86::kFlagSf, x86::kFlagAf, x86::kFlagPf})
                builder.emit(MintOp::kUndefined, flag(other));
            return;
        }
        if (insn.id == X86_INS_PTEST && dst.value.valid() && src.value.valid() &&
            dst.value.size == 16 && src.value.size == 16) {
            const auto noBits = [&](const Varnode& bits) {
                const auto lane = [&](u64 index) {
                    return builder.vector(MintOp::kVectorExtract, 8, bits, Varnode::constant(index, 1),
                                          Varnode::invalid(), 8);
                };
                return builder.binary(MintOp::kEqual, builder.binary(MintOp::kOr, lane(0), lane(1)), zero(8));
            };
            const Varnode inverted = builder.unary(MintOp::kNot, dst.value, 16);
            const Varnode none = noBits(builder.binary(MintOp::kAnd, dst.value, src.value));
            const Varnode covered = noBits(builder.binary(MintOp::kAnd, inverted, src.value));
            builder.assign(flag(x86::kFlagZf), none);
            builder.assign(flag(x86::kFlagCf), covered);
            for (u64 other : {x86::kFlagOf, x86::kFlagSf, x86::kFlagAf, x86::kFlagPf})
                builder.assign(flag(other), zero(1));
            return;
        }
        MintOp op = MintOp::kInvalid;
        if (insn.id == X86_INS_ADD) op = MintOp::kAdd;
        else if (insn.id == X86_INS_SUB) op = MintOp::kSub;
        else if (insn.id == X86_INS_AND) op = MintOp::kAnd;
        else if (insn.id == X86_INS_OR) op = MintOp::kOr;
        else if (insn.id == X86_INS_XOR) op = MintOp::kXor;
        else if (insn.id == X86_INS_ANDPS || insn.id == X86_INS_ANDPD ||
                 insn.id == X86_INS_PAND) op = MintOp::kAnd;
        else if (insn.id == X86_INS_ORPS || insn.id == X86_INS_ORPD ||
                 insn.id == X86_INS_POR) op = MintOp::kOr;
        else if (insn.id == X86_INS_XORPS || insn.id == X86_INS_XORPD ||
                 insn.id == X86_INS_PXOR) op = MintOp::kXor;
        else if (insn.id == X86_INS_SHL || insn.id == X86_INS_SAL) op = MintOp::kShl;
        else if (insn.id == X86_INS_SHR) op = MintOp::kShrU;
        else if (insn.id == X86_INS_SAR) op = MintOp::kShrS;
        else if (insn.id == X86_INS_ROL) op = MintOp::kRotL;
        else if (insn.id == X86_INS_ROR) op = MintOp::kRotR;
        if (op != MintOp::kInvalid && dst.value.valid() && src.value.valid()) {
            const bool shift = op == MintOp::kShl || op == MintOp::kShrU || op == MintOp::kShrS;
            Varnode source = src.value;
            if (source.size != dst.value.size && !shift) {
                source = builder.resize(source, dst.value.size, false);
            }
            if (shift) {
                const u8 countMask = dst.value.size == 8 ? 63 : 31;
                source = source.isConstant()
                    ? Varnode::constant(source.offset & countMask, source.size)
                    : builder.binary(MintOp::kAnd, source, Varnode::constant(countMask, source.size));
            }
            // x86 keeps five count bits even for byte and word operands.
            // MintIR shifts reduce counts modulo their result width, so use
            // a 32-bit shift and truncate to preserve the x86 count. SAR must
            // extend the original sign before shifting.
            const Varnode operand = shift && dst.value.size < 4
                ? builder.resize(dst.value, 4, op == MintOp::kShrS)
                : dst.value;
            const Varnode result =
                builder.resize(builder.binary(op, operand, source), dst.value.size, false);
            if (insn.id == X86_INS_ADD || insn.id == X86_INS_SUB) {
                setArithmeticFlags(builder, op, dst.value, source, result);
            } else if (insn.id == X86_INS_AND || insn.id == X86_INS_OR ||
                       insn.id == X86_INS_XOR) {
                setLogicalFlags(builder, result);
            } else if (shift) {
                // The last bit out: just past the result for a left shift, just below
                // it for a right shift. Architecturally undefined beyond the width.
                const Varnode width8 = Varnode::constant(unsigned(dst.value.size) * 8, source.size);
                const Varnode one = Varnode::constant(1, source.size);
                const auto minus = [&](const Varnode& a, const Varnode& b) {
                    return a.isConstant() && b.isConstant() ? Varnode::constant(a.offset - b.offset, a.size)
                                                            : builder.binary(MintOp::kSub, a, b);
                };
                const u64 limit = u64(dst.value.size) * 8 + (op == MintOp::kShrS ? 32 : 0);
                Varnode carry, overflow;
                if (builder.asRelease09()) {
                    // Both flags were unknown then.
                } else if (!source.isConstant() || (source.offset != 0 && source.offset <= limit)) {
                    if (op != MintOp::kShl) carry = bitAt(builder, operand, minus(source, one));
                    else if (dst.value.size < 4)
                        carry = bitAt(builder, builder.binary(op, operand, source), width8);
                    else carry = bitAt(builder, operand, minus(width8, source));
                }
                if (source.isConstant() && source.offset == 1 && !builder.asRelease09()) {
                    overflow = op == MintOp::kShrS ? zero(1)
                        : op == MintOp::kShrU ? topBit(builder, dst.value)
                        : builder.binary(MintOp::kXor, topBit(builder, result), carry);
                }
                setShiftFlags(builder, result, source, carry, overflow);
            } else if ((op == MintOp::kRotL || op == MintOp::kRotR) && !builder.asRelease09()) {
                // Rotates change CF and OF only, and nothing for a zero masked count.
                const Varnode masked = source.isConstant()
                    ? Varnode::constant(source.offset & (dst.value.size == 8 ? 63 : 31), source.size)
                    : builder.binary(MintOp::kAnd, source,
                                     Varnode::constant(dst.value.size == 8 ? 63 : 31, source.size));
                if (!masked.isConstant() || masked.offset != 0) {
                    const Varnode preserve = masked.isConstant() ? Varnode::invalid()
                        : builder.binary(MintOp::kEqual, masked, zero(masked.size));
                    const bool left = op == MintOp::kRotL;
                    const Varnode carry = left ? bitAt(builder, result, zero(1)) : topBit(builder, result);
                    const Varnode overflow = masked.isConstant() && masked.offset == 1
                        ? builder.binary(MintOp::kXor, topBit(builder, result), left ? carry : topBit(builder, result, 1))
                        : Varnode::invalid();
                    writeCountedFlag(builder, x86::kFlagCf, preserve, carry);
                    writeCountedFlag(builder, x86::kFlagOf, preserve, overflow);
                }
            }
            writeOperand(ops[0], dst, result, builder);
            return;
        }
        if (insn.id == X86_INS_CMP || insn.id == X86_INS_TEST) {
            const Varnode result = builder.newTemp(dst.value.size);
            Varnode source = src.value;
            if (source.size != dst.value.size) {
                source = builder.resize(source, dst.value.size, false);
            }
            const MintOp compareOp =
                insn.id == X86_INS_CMP ? MintOp::kSub : MintOp::kAnd;
            builder.emit(compareOp, result, dst.value, source);
            if (insn.id == X86_INS_CMP) {
                setArithmeticFlags(builder, compareOp, dst.value, source, result);
            } else {
                setLogicalFlags(builder, result);
            }
            return;
        }
        if (insn.id == X86_INS_MOVZX || insn.id == X86_INS_MOVSX || insn.id == X86_INS_MOVSXD) {
            const bool sign = insn.id == X86_INS_MOVSX || insn.id == X86_INS_MOVSXD;
            Operand destination = writeTarget(insn, ops[0], builder);
            writeOperand(ops[0], destination,
                         builder.resize(src.value, destination.value.size, sign), builder);
            return;
        }
    }

    if (count >= 1) {
        Operand dst = readOperand(insn, ops[0], builder);
        if ((insn.id == X86_INS_MUL || insn.id == X86_INS_IMUL) &&
            count == 1 && dst.value.valid()) {
            const bool signedMultiply = insn.id == X86_INS_IMUL;
            const u8 width = dst.value.size;
            if (width == 1) {
                const Varnode accumulator = Varnode::reg(x86::kRax, 1);
                const Varnode left = builder.resize(accumulator, 2, signedMultiply);
                const Varnode right = builder.resize(dst.value, 2, signedMultiply);
                const Varnode product = builder.binary(MintOp::kMul, left, right);
                if (!builder.asRelease09())
                    setMultiplyFlags(builder, builder.binary(MintOp::kNotEqual, product,
                        builder.resize(builder.resize(product, 1, false), 2, signedMultiply)));
                builder.assign(Varnode::reg(x86::kRax, 2), product);
            } else {
                const Varnode accumulator = Varnode::reg(x86::kRax, width);
                const Varnode low = builder.binary(
                    MintOp::kMul, accumulator, dst.value);
                const Varnode high = builder.binary(
                    signedMultiply ? MintOp::kMulHiS : MintOp::kMulHiU,
                    accumulator, dst.value);
                if (!builder.asRelease09())
                    setMultiplyFlags(builder, signedMultiply
                        ? signedProductOverflows(builder, accumulator, dst.value, low)
                        : builder.binary(MintOp::kNotEqual, high, zero(width)));
                writeGpr(x86::kRax, low, builder);
                writeGpr(x86::kRdx, high, builder);
            }
            if (builder.asRelease09())
                for (u64 offset : {x86::kFlagCf, x86::kFlagOf}) builder.emit(MintOp::kUndefined, flag(offset));
            return;
        }
        if ((insn.id == X86_INS_DIV || insn.id == X86_INS_IDIV) &&
            count == 1 && dst.value.valid()) {
            // The mirror of the one-operand multiply above: that one writes RDX:RAX,
            // this one reads it. The dividend is twice the operand width, which is
            // why these need the wide opcodes rather than kDivU — a 64-bit DIV
            // divides 128 bits, and expressing it as a 64-bit divide would quietly
            // drop RDX and compute a different number.
            const bool signedDivide = insn.id == X86_INS_IDIV;
            const u8 width = dst.value.size;
            if (width == 1) {
                // Byte form is the odd one out: the dividend is AX, a single
                // register rather than a pair, and the results land in AL and AH.
                const Varnode dividend = Varnode::reg(x86::kRax, 2);
                const Varnode divisor = builder.resize(dst.value, 2, signedDivide);
                const Varnode quotient = builder.binary(
                    signedDivide ? MintOp::kDivS : MintOp::kDivU, dividend, divisor);
                const Varnode remainder = builder.binary(
                    signedDivide ? MintOp::kRemS : MintOp::kRemU, dividend, divisor);
                builder.assign(Varnode::reg(x86::kRax, 1),
                               builder.resize(quotient, 1, false));
                builder.assign(Varnode::reg(x86::kRax + 1, 1),
                               builder.resize(remainder, 1, false));
            } else {
                const Varnode low = Varnode::reg(x86::kRax, width);
                const Varnode high = Varnode::reg(x86::kRdx, width);
                const Varnode quotient = builder.ternary(
                    signedDivide ? MintOp::kDivWideS : MintOp::kDivWideU,
                    low, high, dst.value);
                const Varnode remainder = builder.ternary(
                    signedDivide ? MintOp::kRemWideS : MintOp::kRemWideU,
                    low, high, dst.value);
                // Both reads happen before either write, so the temporaries above
                // must be produced first — assigning RAX before building the
                // remainder would feed it the quotient.
                writeGpr(x86::kRax, quotient, builder);
                writeGpr(x86::kRdx, remainder, builder);
            }
            // Every arithmetic flag is architecturally undefined after a divide.
            builder.emit(MintOp::kUndefined, flag(x86::kFlagCf));
            builder.emit(MintOp::kUndefined, flag(x86::kFlagOf));
            builder.emit(MintOp::kUndefined, flag(x86::kFlagSf));
            builder.emit(MintOp::kUndefined, flag(x86::kFlagZf));
            builder.emit(MintOp::kUndefined, flag(x86::kFlagAf));
            builder.emit(MintOp::kUndefined, flag(x86::kFlagPf));
            return;
        }
        if (insn.id == X86_INS_BSWAP && dst.value.valid() && dst.value.size >= 4) {
            writeOperand(ops[0], dst, builder.unary(MintOp::kByteSwap, dst.value, dst.value.size), builder);
            return;
        }
        if (insn.id == X86_INS_NOT && dst.value.valid()) {
            writeOperand(ops[0], dst,
                         builder.unary(MintOp::kNot, dst.value, dst.value.size),
                         builder);
            return;
        }
        if (insn.id == X86_INS_INC || insn.id == X86_INS_DEC) {
            const MintOp operation =
                insn.id == X86_INS_INC ? MintOp::kAdd : MintOp::kSub;
            const Varnode one = Varnode::constant(1, dst.value.size);
            const Varnode result = builder.binary(operation, dst.value, one);
            // INC/DEC preserve CF, but update the remaining arithmetic flags.
            setCommonFlags(builder, result);
            builder.assign(flag(x86::kFlagOf), builder.binary(
                operation == MintOp::kAdd ? MintOp::kOverflowAdd
                                          : MintOp::kOverflowSub,
                dst.value, one));
            writeOperand(ops[0], dst, result, builder);
            return;
        }
        if (insn.id == X86_INS_NEG) {
            const Varnode result=builder.unary(MintOp::kNeg,dst.value,dst.value.size);
            setArithmeticFlags(builder,MintOp::kSub,zero(dst.value.size),dst.value,result);
            writeOperand(ops[0],dst,result,builder);
            return;
        }
        if (insn.id >= X86_INS_SETAE && insn.id <= X86_INS_SETS) {
            const Varnode condition = setConditionFor(insn, builder);
            if (condition.valid()) { writeOperand(ops[0], dst, condition, builder); return; }
        }
    }

    builder.emitIntrinsic(static_cast<u16>(insn.id));
}

}  // namespace mint
