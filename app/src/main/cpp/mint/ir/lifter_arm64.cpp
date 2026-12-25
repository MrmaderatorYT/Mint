// AArch64 -> MintIR.
//
// The guiding rule is that flag effects are always explicit. AArch64 code decides
// almost everything through NZCV, and a lifter that summarised "this instruction
// sets the flags" would push the hard part onto every consumer. Writing the four
// flags as ordinary values means recovering `if (a < b)` from a `cmp` plus a
// `b.lt` later is a dataflow query and nothing more.
//
// Anything not modelled becomes kIntrinsic rather than nothing, and the count is
// reported, so lifter coverage is a number we measure rather than a claim.

#include "mint/ir/lifter_internal.h"

#include <algorithm>
#include <cstring>
#include <initializer_list>
#include <string>
#include <unordered_map>

#include "mint/ir/registers.h"

namespace mint {
namespace {

/// Bytes per lane from a Capstone arrangement specifier.
///
/// The low byte holds the element width in bits — B is 8, H 16, S 32, D 64 — and
/// the high byte the lane count. Zero means the operand carried no arrangement,
/// which is not the same as a byte arrangement and must not be defaulted to one.
u8 laneBytesFrom(unsigned arrangement) {
    const unsigned bits = arrangement & 0xff;
    return bits == 0 ? 0 : static_cast<u8>(bits / 8);
}


class Arm64Lifter {
public:
    Arm64Lifter(const cs_insn& insn, IrBuilder& builder)
        : insn_(insn), detail_(insn.detail->aarch64), b_(builder) {}

    void lift();

private:
    const cs_insn& insn_;
    const cs_aarch64& detail_;
    IrBuilder& b_;

    const cs_aarch64_op& op(unsigned index) const { return detail_.operands[index]; }
    unsigned opCount() const { return detail_.op_count; }
    Address nextAddress() const { return insn_.address + insn_.size; }

    static Varnode zero(u8 size) { return Varnode::constant(0, size); }
    static Varnode trueValue() { return Varnode::constant(1, 1); }
    static Varnode flag(u64 offset) { return Varnode::reg(offset, 1); }
    static Varnode flagN() { return flag(arm64::kFlagN); }
    static Varnode flagZ() { return flag(arm64::kFlagZ); }
    static Varnode flagC() { return flag(arm64::kFlagC); }
    static Varnode flagV() { return flag(arm64::kFlagV); }

    /// Width of the destination register, which is what sets the operation width
    /// for nearly every AArch64 data-processing instruction.
    u8 operationWidth() const {
        if (opCount() == 0) return 8;
        // The zero registers are not storage, but their name still states the width:
        // `str wzr, [x0]` writes four bytes.
        for (unsigned i = 0; i < opCount() && i < 2 && op(i).type == AARCH64_OP_REG && !b_.asRelease09(); ++i) {
            if (op(i).reg == AARCH64_REG_WZR) return 4;
            if (op(i).reg == AARCH64_REG_XZR) return 8;
            if (registerFromCapstone(Arch::kAArch64, op(i).reg).valid()) break;
        }
        const Varnode dest = op(0).type == AARCH64_OP_REG
                                 ? registerFromCapstone(Arch::kAArch64, op(0).reg)
                                 : Varnode::invalid();
        if (op(0).type == AARCH64_OP_REG && dest.valid()) return dest.size;
        // `cmp wN, ...` discards into wzr, so the width has to come from the
        // second operand instead.
        if (opCount() > 1 && op(1).type == AARCH64_OP_REG) {
            const Varnode other = registerFromCapstone(Arch::kAArch64, op(1).reg);
            if (other.valid()) return other.size;
        }
        return 8;
    }

    Varnode readReg(unsigned reg, u8 fallbackSize) {
        const Varnode node = registerFromCapstone(Arch::kAArch64, reg);
        // xzr and wzr are not storage; reading one yields zero.
        if (!node.valid()) return zero(fallbackSize);
        return node;
    }

    void writeReg(unsigned reg, const Varnode& value) {
        const Varnode dest = registerFromCapstone(Arch::kAArch64, reg);
        if (!dest.valid()) return;  // A write to the zero register is discarded.
        const Varnode sized = b_.resize(value, dest.size, false);

        // Writing a W register zeroes the upper half of the X register. Modelling
        // this is not optional: without it, dataflow believes the top 32 bits
        // survive, and a value built in x0 and then partly rewritten through w0
        // decompiles to nonsense. Only general-purpose registers behave this way,
        // hence the range check rather than a bare width test.
        const bool isGpr = dest.offset <= arm64::kSp;
        if (isGpr && dest.size == 4) {
            b_.emit(MintOp::kZeroExt, Varnode::reg(dest.offset, 8), sized);
        } else if(dest.offset>=arm64::kV0 && dest.offset<arm64::kFpsr && dest.size<16) {
            // Scalar SIMD/FP writes clear the rest of their architectural V
            // register (unlike legacy SSE scalar writes, which preserve it).
            b_.emit(MintOp::kZeroExt,Varnode::reg(arm64::kV0+((dest.offset-arm64::kV0)/16)*16,16),sized);
        } else {
            b_.assign(dest, sized);
        }
    }

    Varnode applyShift(const Varnode& value, aarch64_shifter type, unsigned amount) {
        // For the register-shift forms Capstone stores a *register id* in the shift
        // value rather than a count. The header says so in passing and it is very
        // easy to miss: read as a literal, a register id becomes a shift of some
        // hundreds of bits, which is not an error anything downstream can detect.
        bool amountIsRegister = false;
        switch (type) {
            case AARCH64_SFT_LSL_REG:
            case AARCH64_SFT_LSR_REG:
            case AARCH64_SFT_ASR_REG:
            case AARCH64_SFT_ROR_REG:
            case AARCH64_SFT_MSL_REG:
                amountIsRegister = true;
                break;
            default:
                break;
        }
        Varnode count = amountIsRegister ? readReg(amount, value.size)
                                         : Varnode::constant(amount, 1);
        if (!count.valid()) return Varnode::invalid();
        if (amountIsRegister && type != AARCH64_SFT_MSL_REG) {
            count = b_.binary(MintOp::kAnd, count, Varnode::constant(value.size * 8 - 1, count.size));
        }

        switch (type) {
            case AARCH64_SFT_LSL:
            case AARCH64_SFT_LSL_REG: return b_.binary(MintOp::kShl, value, count);
            case AARCH64_SFT_LSR:
            case AARCH64_SFT_LSR_REG: return b_.binary(MintOp::kShrU, value, count);
            case AARCH64_SFT_ASR:
            case AARCH64_SFT_ASR_REG: return b_.binary(MintOp::kShrS, value, count);
            case AARCH64_SFT_ROR:
            case AARCH64_SFT_ROR_REG: return b_.binary(MintOp::kRotR, value, count);
            case AARCH64_SFT_MSL:
            case AARCH64_SFT_MSL_REG:
                // Only used by SIMD immediate forms, which are not modelled yet.
                return Varnode::invalid();
            default:
                return value;
        }
    }

    /// All-ones mask for the low `bits` bits, at `width` bytes.
    static u64 lowMask(unsigned bits, u8 width) {
        const u64 widthMask =
            width >= 8 ? ~u64(0) : ((u64(1) << (unsigned(width) * 8)) - 1);
        if (bits == 0) return 0;
        if (bits >= 64) return widthMask;
        return ((u64(1) << bits) - 1) & widthMask;
    }

    Varnode applyExtend(const Varnode& value, aarch64_extender ext, u8 destSize) {
        u8 fromBytes = destSize;
        bool signExtend = false;
        switch (ext) {
            case AARCH64_EXT_UXTB: fromBytes = 1; break;
            case AARCH64_EXT_UXTH: fromBytes = 2; break;
            case AARCH64_EXT_UXTW: fromBytes = 4; break;
            case AARCH64_EXT_UXTX: fromBytes = 8; break;
            case AARCH64_EXT_SXTB: fromBytes = 1; signExtend = true; break;
            case AARCH64_EXT_SXTH: fromBytes = 2; signExtend = true; break;
            case AARCH64_EXT_SXTW: fromBytes = 4; signExtend = true; break;
            case AARCH64_EXT_SXTX: fromBytes = 8; signExtend = true; break;
            default: return b_.resize(value, destSize, false);
        }
        const Varnode narrowed =
            b_.resize(value, std::min<u8>(fromBytes, value.size), false);
        return b_.resize(narrowed, destSize, signExtend);
    }

    /// Reads a register or immediate operand at `size`, applying any extend and
    /// shift the encoding carries.
    Varnode readOperand(unsigned index, u8 size) {
        const cs_aarch64_op& o = op(index);
        Varnode value;
        switch (o.type) {
            case AARCH64_OP_REG:
                value = readReg(o.reg, size);
                break;
            case AARCH64_OP_IMM:
                value = Varnode::constant(static_cast<u64>(o.imm), 8);
                break;
            default:
                return Varnode::invalid();
        }

        // Extension comes before shift: that is the order the extended-register
        // encoding applies them, and `add x0, x1, w2, sxtw #2` means shift the
        // sign-extended value, not sign-extend the shifted one.
        if (o.ext != AARCH64_EXT_INVALID) {
            value = applyExtend(value, o.ext, size);
        } else {
            value = b_.resize(value, size, false);
        }
        if (!value.valid()) return value;
        if (o.shift.type != AARCH64_SFT_INVALID) {
            value = applyShift(value, o.shift.type, o.shift.value);
        }
        return value;
    }

    /// Computes the effective address of a memory operand.
    Varnode memoryAddress(const cs_aarch64_op& o, bool includeDisplacement) {
        const aarch64_op_mem& mem = o.mem;
        Varnode address = readReg(mem.base, 8);
        address = b_.resize(address, 8, false);

        if (mem.index != AARCH64_REG_INVALID) {
            Varnode index = readReg(mem.index, 8);
            if (o.ext != AARCH64_EXT_INVALID) {
                index = applyExtend(index, o.ext, 8);
            } else {
                index = b_.resize(index, 8, false);
            }
            if (o.shift.type != AARCH64_SFT_INVALID) {
                index = applyShift(index, o.shift.type, o.shift.value);
            }
            address = b_.binary(MintOp::kAdd, address, index);
        }
        if (includeDisplacement && mem.disp != 0) {
            address = b_.binary(MintOp::kAdd, address,
                                Varnode::constant(static_cast<u64>(mem.disp), 8));
        }
        return address;
    }

    /// Lifts one exclusive (reservation) access: LDXR/LDAXR/STXR/STLXR.
    ///
    /// The exclusive monitor is not part of the IR. Dropping an exclusive access
    /// to a plain load or store loses the only ordering the pair had, so the
    /// memory effect itself stays explicit (kAtomicLoad/kAtomicStore) and the
    /// reservation remains a barrier for every pass that treats atomic memory as
    /// one. What deliberately stays unmodelled:
    ///
    /// - the monitor, so a following plain access is not tied to a preceding
    ///   exclusive one;
    /// - the STXR result, written as unknown instead of the constant 0 a
    ///   sequential run would observe. A constant would let a retry loop fold to
    ///   a single iteration, which is true on one thread and false in general;
    /// - ordering strength. kAtomicLoad/kAtomicStore carry none, and the C
    ///   emission picks acquire/release, which is never weaker than the
    ///   machine instruction. A relaxed LDXR is therefore displayed as a
    ///   stronger one; the sequence is proven sequentially, not across threads.
    ///
    /// Both exclusive pairs (LDXP/STXP) and any encoding this does not
    /// understand fall back to the intrinsic, which is the same barrier plus an
    /// admitted coverage gap.
    void liftExclusive(const std::string& mnemonic) {
        const bool store = mnemonic.rfind("stxr", 0) == 0 || mnemonic.rfind("stlxr", 0) == 0;
        const unsigned memoryOperand = store ? 2u : 1u;
        if (opCount() != memoryOperand + 1) { b_.emitIntrinsic(u16(insn_.id)); return; }
        for (unsigned i = 0; i < memoryOperand; ++i) {
            if (op(i).type != AARCH64_OP_REG) { b_.emitIntrinsic(u16(insn_.id)); return; }
        }
        const cs_aarch64_op& memory = op(memoryOperand);
        // Exclusive accesses have a bare [Xn] address; a post-index form would
        // also rewrite the base register, which is not modelled here.
        if (memory.type != AARCH64_OP_MEM || memory.mem.disp != 0 ||
            memory.mem.index != AARCH64_REG_INVALID) {
            b_.emitIntrinsic(u16(insn_.id));
            return;
        }
        // The data register is the value operand; only the byte and halfword
        // forms carry their own access width, everything else takes the register
        // width (`wN` 4, `xN` 8).
        const Varnode data = registerFromCapstone(
            Arch::kAArch64, op(store ? 1 : 0).reg);
        if (!data.valid()) { b_.emitIntrinsic(u16(insn_.id)); return; }
        const u8 width = mnemonic.back() == 'b' ? 1 : mnemonic.back() == 'h' ? 2 : data.size;
        if (width != 1 && width != 2 && width != 4 && width != 8) {
            b_.emitIntrinsic(u16(insn_.id));
            return;
        }
        if (store) {
            // STXR's status is an encoded 32-bit W register holding 0 or 1.
            const Varnode status = registerFromCapstone(Arch::kAArch64, op(0).reg);
            if (status.valid() && status.size != 4) { b_.emitIntrinsic(u16(insn_.id)); return; }
            const Varnode value = readReg(op(1).reg, width);
            if (!value.valid()) { b_.emitIntrinsic(u16(insn_.id)); return; }
            b_.emit(MintOp::kAtomicStore, Varnode::invalid(), memoryAddress(memory, true),
                    b_.resize(value, width, false));
            const Varnode result = b_.newTemp(4);
            b_.emit(MintOp::kUndefined, result);
            writeReg(op(0).reg, result);
            return;
        }
        const Varnode loaded = b_.newTemp(width);
        b_.emit(MintOp::kAtomicLoad, loaded, memoryAddress(memory, true));
        writeReg(op(0).reg, loaded);
    }

    bool hasVectorOperand() const {
        for (unsigned i = 0; i < opCount(); ++i) {
            const cs_aarch64_op& operand = op(i);
            const Varnode node = operand.type == AARCH64_OP_REG
                                     ? registerFromCapstone(Arch::kAArch64, operand.reg)
                                     : Varnode::invalid();
            // See laneBytesFrom: the low byte of an arrangement is the element
            // width in bits.
            // Capstone uses a 16-byte Q register for both `vN.4s` and `qN`.
            // Arrangement values with a lane count have bits above the scalar
            // element width, so they are vector operands even when the register
            // view itself is narrower.
            if ((node.valid() && node.size == 16) ||
                (static_cast<unsigned>(operand.vas) >> 8) != 0) {
                return true;
            }
        }
        return false;
    }

    bool hasScalarFpOperand() const {
        for (unsigned i = 0; i < opCount(); ++i) {
            if (op(i).type != AARCH64_OP_REG) continue;
            const Varnode node = registerFromCapstone(Arch::kAArch64, op(i).reg);
            if (node.valid() && node.offset >= arm64::kV0 && node.offset < arm64::kFpsr &&
                node.size < 16) {
                return true;
            }
        }
        return false;
    }

    /// The instructions that 0.9 had no model for.
    bool unmodelledInRelease09() const {
        const std::string name(insn_.mnemonic);
        const auto oneOf = [&](std::initializer_list<const char*> names) {
            return std::any_of(names.begin(), names.end(), [&](const char* other) { return name == other; });
        };
        if (hasVectorOperand()) {
            if (oneOf({"ldr", "ldur", "str", "stur", "ldp", "stp"})) return insn_.detail->writeback;
            // Whole registers only: a 64-bit arrangement was not modelled.
            const unsigned bytes = laneBytesFrom(op(0).vas) * laneCount(0);
            if (oneOf({"dup", "movi"})) return bytes != 16 || op(0).vector_index >= 0;
            if (oneOf({"orr", "bic"}) && opCount() < 3) return true;  // With a constant.
            return (bytes != 16 && op(0).vas != AARCH64LAYOUT_INVALID) ||
                   !oneOf({"add", "sub", "mul", "bit", "bif", "and", "orr", "eor", "bic", "mov"});
        }
        if (isFloatingMnemonic() || hasScalarFpOperand()) {
            for (unsigned n = 0; n < opCount(); ++n)
                if (op(n).type == AARCH64_OP_REG && op(n).vector_index >= 0) return true;
            if (oneOf({"scvtf", "ucvtf", "fcvtzs", "fcvtzu"})) return opCount() != 2;
            return oneOf({"fccmp", "fccmpe", "fmla", "fmls", "fnmul", "fmadd", "fmsub", "fnmadd", "fnmsub", "fmin", "fmax",
                          "fminnm", "fmaxnm", "fcsel", "add", "sub"}) ||
                   roundingMode(name, "frint") >= 0 || roundingMode(name, "fcvt") >= 0;
        }
        return oneOf({"smsubl", "umsubl", "smnegl", "umnegl", "extr", "mrs", "rbit", "rev", "rev16", "rev32", "paciaz", "autiaz", "pacibz", "autibz", "pacia1716", "autia1716",
                      "pacib1716", "autib1716", "xpaclri", "yield", "wfe", "wfi", "sev", "sevl", "csdb", "brk", "hlt", "udf"});
    }

    bool isFloatingMnemonic() const {
        const std::string mnemonic(insn_.mnemonic);
        return mnemonic.rfind("f", 0) == 0 || mnemonic.rfind("scvtf", 0) == 0 ||
               mnemonic.rfind("ucvtf", 0) == 0;
    }

    Varnode readFpOperand(unsigned index, u8 size) {
        if (index >= opCount()) return Varnode::invalid();
        const cs_aarch64_op& operand = op(index);
        if (operand.type == AARCH64_OP_FP) {
            if (size == 4) {
                const float value = static_cast<float>(operand.fp);
                u32 bits = 0;
                std::memcpy(&bits, &value, sizeof(bits));
                return Varnode::constant(bits, 4);
            }
            if (size == 8) {
                u64 bits = 0;
                std::memcpy(&bits, &operand.fp, sizeof(bits));
                return Varnode::constant(bits, 8);
            }
            return Varnode::invalid();
        }
        if (operand.type != AARCH64_OP_REG) return Varnode::invalid();
        if (operand.vector_index >= 0) {
            // One element of a vector, as in `fmul s0, s1, v2.s[1]`.
            const Varnode whole = vectorRegister(operand.reg);
            if (!whole.valid() || (size != 4 && size != 8) || unsigned(operand.vector_index) >= 16u / size) return Varnode::invalid();
            return extractLane(whole, size, unsigned(operand.vector_index));
        }
        return b_.resize(readReg(operand.reg, size), size, false);
    }

    Varnode vectorRegister(unsigned reg) const {
        const Varnode view = registerFromCapstone(Arch::kAArch64, reg);
        if (!view.valid() || view.offset < arm64::kV0 || view.offset >= arm64::kFpsr) {
            return Varnode::invalid();
        }
        const u64 base = arm64::kV0 + ((view.offset - arm64::kV0) / 16) * 16;
        return Varnode::reg(base, 16);
    }

    void writeVectorReg(unsigned reg, const Varnode& value) {
        const Varnode dest = vectorRegister(reg);
        if (!dest.valid()) return b_.emitIntrinsic(u16(insn_.id));
        b_.assign(dest, b_.resize(value, 16, false));
    }

    void setFloatCompareFlags(const Varnode& packed) {
        auto bit = [&](unsigned shift) {
            const Varnode shifted = shift == 0
                                        ? packed
                                        : b_.binary(MintOp::kShrU, packed,
                                                    Varnode::constant(shift, 1));
            const Varnode masked = b_.binary(MintOp::kAnd, shifted,
                                             Varnode::constant(1, 4));
            return b_.unary(MintOp::kTrunc, masked, 1);
        };
        b_.assign(flagN(), bit(31));
        b_.assign(flagZ(), bit(30));
        b_.assign(flagC(), bit(29));
        b_.assign(flagV(), bit(28));
    }

    void liftFloating() {
        const std::string mnemonic(insn_.mnemonic);
        const u8 width = operationWidth();

        if ((mnemonic == "ldr" || mnemonic == "ldur" || mnemonic == "ldp") &&
            opCount() >= 2) {
            loadStore(true, width, false);
            return;
        }
        if ((mnemonic == "str" || mnemonic == "stur" || mnemonic == "stp") &&
            opCount() >= 2) {
            loadStore(false, width, false);
            return;
        }
        if (mnemonic == "fcmp" || mnemonic == "fcmpe") {
            if (opCount() < 2) return b_.emitIntrinsic(u16(insn_.id));
            const Varnode a = readFpOperand(0, width);
            const Varnode c = readFpOperand(1, width);
            if (!a.valid() || !c.valid()) return b_.emitIntrinsic(u16(insn_.id));
            const Varnode packed = b_.newTemp(4);
            b_.emit(MintOp::kFloatCmp, packed, a, c);
            setFloatCompareFlags(packed);
            return;
        }
        if ((mnemonic == "fccmp" || mnemonic == "fccmpe") && opCount() >= 3 && op(2).type == AARCH64_OP_IMM) {
            const Varnode compared = b_.newTemp(4), chosen = b_.newTemp(4);
            const Varnode holds = condition(detail_.cc);
            b_.emit(MintOp::kFloatCmp, compared, readFpOperand(0, width), readFpOperand(1, width));
            b_.emit(MintOp::kSelect, chosen, holds, compared, Varnode::constant((u64(op(2).imm) & 15) << 28, 4));
            setFloatCompareFlags(chosen);
            return;
        }
        if ((mnemonic == "fmla" || mnemonic == "fmls") && opCount() == 3 && (width == 4 || width == 8)) {
            Varnode n = readFpOperand(1, width);
            const Varnode m = readFpOperand(2, width);
            if (!n.valid() || !m.valid()) return b_.emitIntrinsic(u16(insn_.id));
            if (mnemonic == "fmls") n = b_.unary(MintOp::kFloatNeg, n, width);
            writeReg(op(0).reg, b_.ternary(MintOp::kFloatFma, n, m, readFpOperand(0, width)));
            return;
        }
        if (mnemonic == "fmov") {
            if (opCount() < 2) return b_.emitIntrinsic(u16(insn_.id));
            const Varnode value = readFpOperand(1, width);
            if (!value.valid()) return b_.emitIntrinsic(u16(insn_.id));
            writeReg(op(0).reg, value);
            return;
        }
        if (mnemonic == "movi" && opCount() >= 2 && op(1).type == AARCH64_OP_IMM) {
            writeReg(op(0).reg, Varnode::constant(static_cast<u64>(op(1).imm), width));
            return;
        }

        MintOp binaryOp = MintOp::kInvalid;
        if (mnemonic == "fadd") binaryOp = MintOp::kFloatAdd;
        if (mnemonic == "fsub") binaryOp = MintOp::kFloatSub;
        if (mnemonic == "fmul") binaryOp = MintOp::kFloatMul;
        if (mnemonic == "fdiv") binaryOp = MintOp::kFloatDiv;
        if (binaryOp != MintOp::kInvalid && opCount() >= 3) {
            const Varnode a = readFpOperand(1, width);
            const Varnode c = readFpOperand(2, width);
            if (!a.valid() || !c.valid()) return b_.emitIntrinsic(u16(insn_.id));
            writeReg(op(0).reg, b_.binary(binaryOp, a, c));
            return;
        }

        if (mnemonic == "fnmul" && opCount() == 3) {
            const Varnode product = b_.binary(MintOp::kFloatMul, readFpOperand(1, width), readFpOperand(2, width));
            writeReg(op(0).reg, b_.unary(MintOp::kFloatNeg, product, width));
            return;
        }
        if ((mnemonic == "fmadd" || mnemonic == "fmsub" || mnemonic == "fnmadd" || mnemonic == "fnmsub") &&
            opCount() == 4 && (width == 4 || width == 8)) {
            // One rounding: +-(n * m) +- a, with the signs applied to the operands.
            Varnode n = readFpOperand(1, width), addend = readFpOperand(3, width);
            const Varnode m = readFpOperand(2, width);
            if (mnemonic == "fmsub" || mnemonic == "fnmadd") n = b_.unary(MintOp::kFloatNeg, n, width);
            if (mnemonic[1] == 'n') addend = b_.unary(MintOp::kFloatNeg, addend, width);
            writeReg(op(0).reg, b_.ternary(MintOp::kFloatFma, n, m, addend));
            return;
        }
        if ((mnemonic == "fmin" || mnemonic == "fmax" || mnemonic == "fminnm" || mnemonic == "fmaxnm") &&
            opCount() == 3 && (width == 4 || width == 8)) {
            writeReg(op(0).reg, floatMinMax(mnemonic, readFpOperand(1, width), readFpOperand(2, width)));
            return;
        }
        if (mnemonic == "fcsel" && opCount() >= 3) {
            const Varnode chosen = b_.newTemp(width);
            b_.emit(MintOp::kSelect, chosen, condition(detail_.cc), readFpOperand(1, width), readFpOperand(2, width));
            writeReg(op(0).reg, chosen);
            return;
        }
        if ((mnemonic == "add" || mnemonic == "sub") && opCount() == 3 && width == 8) {
            writeReg(op(0).reg, b_.binary(mnemonic == "add" ? MintOp::kAdd : MintOp::kSub,
                                          readFpOperand(1, width), readFpOperand(2, width)));
            return;
        }

        MintOp unaryOpCode = MintOp::kInvalid;
        if (mnemonic == "fsqrt") unaryOpCode = MintOp::kFloatSqrt;
        if (mnemonic == "fabs") unaryOpCode = MintOp::kFloatAbs;
        if (mnemonic == "fneg") unaryOpCode = MintOp::kFloatNeg;
        if (unaryOpCode != MintOp::kInvalid && opCount() >= 2) {
            const Varnode value = readFpOperand(1, width);
            if (!value.valid()) return b_.emitIntrinsic(u16(insn_.id));
            writeReg(op(0).reg, b_.unary(unaryOpCode, value, width));
            return;
        }

        if (const int mode = roundingMode(mnemonic, "frint"); mode >= 0 && opCount() == 2) {
            const Varnode value = readFpOperand(1, width);
            if (!value.valid() || (width != 4 && width != 8)) return b_.emitIntrinsic(u16(insn_.id));
            writeReg(op(0).reg, b_.binary(MintOp::kFloatRound, value, Varnode::constant(u64(mode), 1)));
            return;
        }
        if (const int mode = roundingMode(mnemonic, "fcvt"); mode >= 0 && opCount() == 2 && op(1).type == AARCH64_OP_REG) {
            const u8 size = registerFromCapstone(Arch::kAArch64, op(1).reg).size;
            const Varnode value = size == 4 || size == 8 ? readFpOperand(1, size) : Varnode::invalid();
            if (!value.valid() || (width != 4 && width != 8)) return b_.emitIntrinsic(u16(insn_.id));
            const Varnode rounded = b_.binary(MintOp::kFloatRound, value, Varnode::constant(u64(mode), 1));
            writeReg(op(0).reg, b_.unary(mnemonic.back() == 'u' ? MintOp::kFloatToIntU : MintOp::kFloatToInt, rounded, width));
            return;
        }

        MintOp conversion = MintOp::kInvalid;
        if (mnemonic == "scvtf") conversion = MintOp::kIntToFloat;
        if (mnemonic == "ucvtf") conversion = MintOp::kIntToFloatU;
        if (mnemonic == "fcvtzs") conversion = MintOp::kFloatToInt;
        if (mnemonic == "fcvtzu") conversion = MintOp::kFloatToIntU;
        if (conversion != MintOp::kInvalid && opCount() == 2 && op(1).type==AARCH64_OP_REG) {
            const auto sourceView=registerFromCapstone(Arch::kAArch64,op(1).reg);
            if(sourceView.size!=4 && sourceView.size!=8)return b_.emitIntrinsic(u16(insn_.id));
            const Varnode source = readFpOperand(1, sourceView.size);
            if (!source.valid()) return b_.emitIntrinsic(u16(insn_.id));
            writeReg(op(0).reg, b_.unary(conversion, source, width));
            return;
        }
        // Fixed point: the integer counts units of 2^-bits. Scaling by a power of two is
        // exact, so the conversion stays the only rounding step.
        if (conversion != MintOp::kInvalid && opCount() == 3 && op(1).type == AARCH64_OP_REG && op(2).type == AARCH64_OP_IMM) {
            const u8 size = registerFromCapstone(Arch::kAArch64, op(1).reg).size;
            const bool toFloat = conversion == MintOp::kIntToFloat || conversion == MintOp::kIntToFloatU;
            const u8 floatSize = toFloat ? width : size;
            const u64 bits = u64(op(2).imm);
            const Varnode source = size == 4 || size == 8 ? readFpOperand(1, size) : Varnode::invalid();
            if (!source.valid() || (width != 4 && width != 8) || bits == 0 || bits > 64) return b_.emitIntrinsic(u16(insn_.id));
            const u64 exponent = (floatSize == 4 ? 127 : 1023) + (toFloat ? u64(0) - bits : bits);
            const Varnode scale = Varnode::constant(exponent << (floatSize == 4 ? 23 : 52), floatSize);
            writeReg(op(0).reg, toFloat ? b_.binary(MintOp::kFloatMul, b_.unary(conversion, source, width), scale)
                                        : b_.unary(conversion, b_.binary(MintOp::kFloatMul, source, scale), width));
            return;
        }
        if (mnemonic == "fcvt" && opCount() == 2 && op(1).type==AARCH64_OP_REG) {
            const auto sourceView=registerFromCapstone(Arch::kAArch64,op(1).reg);
            if((width!=4&&width!=8)||(sourceView.size!=4&&sourceView.size!=8))return b_.emitIntrinsic(u16(insn_.id));
            const Varnode source = readFpOperand(1, sourceView.size);
            if (!source.valid()) return b_.emitIntrinsic(u16(insn_.id));
            writeReg(op(0).reg, b_.unary(MintOp::kFloatConvert,source,width));
            return;
        }
        b_.emitIntrinsic(u16(insn_.id));
    }

    /// The kFloatRound mode of FRINT<r> and FCVT<r>S/U, or -1. FRINTI and FRINTX use the
    /// current mode, which is taken to be the default one.
    static int roundingMode(const std::string& mnemonic, const std::string& family) {
        const bool converts = family == "fcvt";
        if (mnemonic.size() != family.size() + (converts ? 2 : 1) || mnemonic.compare(0, family.size(), family) != 0 ||
            (converts && mnemonic.back() != 's' && mnemonic.back() != 'u')) return -1;
        switch (mnemonic[family.size()]) {
            case 'n': return 0;
            case 'm': return 1;
            case 'p': return 2;
            case 'a': return 4;
            case 'z': return converts ? -1 : 3;  // FCVTZ* needs no separate rounding.
            case 'i': case 'x': return converts ? -1 : 0;
            default: return -1;
        }
    }

    /// The base register update of a pre- or post-indexed access.
    void updateBase(const cs_aarch64_op& memOperand, bool postIndex, const Varnode& address) {
        if (memOperand.mem.base == AARCH64_REG_INVALID) return;
        if (!postIndex) {
            // Pre-indexed: the updated base is exactly the address already
            // computed, so reusing it saves recomputing base+disp.
            writeReg(memOperand.mem.base, address);
            return;
        }
        // Post-indexed: the address was the unmodified base, so the update has to be
        // computed.
        const Varnode base = readReg(memOperand.mem.base, 8);
        writeReg(memOperand.mem.base, b_.binary(MintOp::kAdd, base,
            Varnode::constant(static_cast<u64>(memOperand.mem.disp), 8)));
    }

    void vectorMemory(bool isLoad) {
        unsigned memIndex = opCount();
        for (unsigned i = 0; i < opCount(); ++i) {
            if (op(i).type == AARCH64_OP_MEM) {
                memIndex = i;
                break;
            }
        }
        if (memIndex >= opCount()) return b_.emitIntrinsic(u16(insn_.id));
        const bool writeback = insn_.detail->writeback;
        const bool postIndex = writeback && detail_.post_index;
        const Varnode address = memoryAddress(op(memIndex), !postIndex);
        // LDR Q moves one 128-bit value; LD1 and ST1 move elements, lane 0 at the lowest
        // address. The two differ on a big-endian target.
        const bool elements = insn_.id == AARCH64_INS_LD1 || insn_.id == AARCH64_INS_ST1;
        const auto ordered = [&](const Varnode& value, unsigned i) {
            const u8 lane = elements && b_.function()->byteOrder == ByteOrder::kBig ? laneBytesFrom(op(i).vas) : 0;
            if (lane == 0) return value;
            std::vector<unsigned> indices;
            for (unsigned n = 0; n < 16; ++n) indices.push_back(16 - lane - n / lane * lane + n % lane);
            return shuffle(value, value, indices);
        };
        for (unsigned i = 0; i < memIndex; ++i) {
            const Varnode reg = vectorRegister(op(i).reg);
            if (!reg.valid()) return b_.emitIntrinsic(u16(insn_.id));
            Varnode slotAddress = address;
            if (i != 0) {
                slotAddress = b_.binary(MintOp::kAdd, address,
                                        Varnode::constant(u64(i) * 16, 8));
            }
            if (isLoad) {
                const Varnode value = b_.newTemp(16);
                b_.emit(MintOp::kVectorLoad, value, slotAddress);
                writeVectorReg(op(i).reg, ordered(value, i));
            } else {
                b_.emit(MintOp::kVectorStore, Varnode::invalid(), slotAddress,
                        ordered(reg, i));
            }
        }
        if (writeback) updateBase(op(memIndex), postIndex, address);
    }

    // ------------------------------------------------------------------ lanes

    Varnode lane128(MintOp operation, u8 lane, const Varnode& a, const Varnode& c = Varnode::invalid()) {
        return b_.vector(operation, lane, a, c);
    }
    Varnode extractLane(const Varnode& vector, u8 lane, unsigned index) {
        return b_.vector(MintOp::kVectorExtract, lane, vector, Varnode::constant(index, 1), Varnode::invalid(), lane);
    }
    Varnode insertLane(const Varnode& vector, u8 lane, unsigned index, const Varnode& value) {
        return b_.vector(MintOp::kVectorInsert, lane, vector, value, Varnode::constant(index, 1));
    }
    Varnode splat(u64 value, u8 lane) {
        if (lane < 8) value &= (u64(1) << (lane * 8)) - 1;
        return b_.vector(MintOp::kVectorSplat, lane, Varnode::constant(value, lane));
    }
    Varnode invert(const Varnode& value) { return b_.unary(MintOp::kNot, value, 16); }
    /// The upper 64 bits moved down, which is what the "2" forms read.
    Varnode upperHalf(const Varnode& value) { return b_.binary(MintOp::kShrU, value, Varnode::constant(64, 1)); }

    /// Bytes of b:a picked by index; 32 and above give zero.
    Varnode shuffle(const Varnode& a, const Varnode& c, const std::vector<unsigned>& indices) {
        u64 half[2] = {0, 0};
        for (unsigned n = 0; n < 16; ++n) {
            const u64 index = n < indices.size() ? indices[n] : 0xff;
            half[n / 8] |= index << (n % 8 * 8);
        }
        const Varnode low = b_.resize(Varnode::constant(half[0], 8), 16, false);
        return b_.vector(MintOp::kVectorShuffle, 1, a, c, insertLane(low, 8, 1, Varnode::constant(half[1], 8)));
    }
    /// Whole lanes of b:a. Lane numbers from `perRegister` on select from `c`.
    Varnode shuffleLanes(const Varnode& a, const Varnode& c, u8 lane, unsigned perRegister,
                         const std::vector<unsigned>& picks) {
        std::vector<unsigned> bytes;
        for (unsigned pick : picks)
            for (unsigned n = 0; n < lane; ++n)
                bytes.push_back(pick < perRegister ? pick * lane + n : 16 + (pick - perRegister) * lane + n);
        return shuffle(a, c, bytes);
    }

    /// Writes a vector result. A 64-bit arrangement clears the upper half.
    void writeArrangement(const Varnode& value, unsigned bytes) {
        writeVectorReg(op(0).reg, bytes == 16 ? value : b_.resize(b_.resize(value, 8, false), 16, false));
    }

    unsigned laneCount(unsigned index) const { return static_cast<unsigned>(op(index).vas) >> 8; }

    /// A vector source: a register, one element repeated, or an immediate repeated.
    Varnode laneOperand(unsigned index, u8 lane) {
        if (index >= opCount()) return Varnode::invalid();
        const cs_aarch64_op& operand = op(index);
        if (operand.type == AARCH64_OP_IMM) return splat(static_cast<u64>(operand.imm), lane);
        if (operand.type == AARCH64_OP_FP) return operand.fp == 0 ? splat(0, lane) : Varnode::invalid();
        if (operand.type != AARCH64_OP_REG) return Varnode::invalid();
        const Varnode whole = vectorRegister(operand.reg);
        if (!whole.valid() || operand.vector_index < 0) return whole;
        if (static_cast<unsigned>(operand.vector_index) >= 16u / lane) return Varnode::invalid();
        return b_.vector(MintOp::kVectorSplat, lane, extractLane(whole, lane, unsigned(operand.vector_index)));
    }

    /// fmin, fmax and their "nm" forms on the bits of one pair of numbers.
    Varnode floatMinMax(const std::string& mnemonic, const Varnode& a, const Varnode& c) {
        const bool maximum = mnemonic.rfind("fmax", 0) == 0;
        const Varnode less = b_.binary(MintOp::kFloatLess, a, c), equal = b_.binary(MintOp::kFloatEqual, a, c);
        const auto choose = [&](const Varnode& condition, const Varnode& yes, const Varnode& no) {
            const Varnode result = b_.newTemp(a.size);
            b_.emit(MintOp::kSelect, result, condition, yes, no);
            return result;
        };
        // Equal numbers differ in the sign of zero at most: +0 is the larger.
        const Varnode same = b_.binary(maximum ? MintOp::kAnd : MintOp::kOr, a, c);
        const Varnode ordered = choose(equal, same, maximum ? choose(less, c, a) : choose(less, a, c));
        // Adding propagates a NaN from either side.
        Varnode unordered = b_.binary(MintOp::kFloatAdd, a, c);
        if (mnemonic.rfind("fmaxnm", 0) == 0 || mnemonic.rfind("fminnm", 0) == 0) {
            // A quiet NaN on one side only gives the number on the other side.
            const Varnode quiet = Varnode::constant(a.size == 4 ? 0x00400000ull : 0x0008000000000000ull, a.size);
            const auto quietNan = [&](const Varnode& value) {
                return b_.binary(MintOp::kAnd, b_.binary(MintOp::kFloatUnordered, value, value),
                                 b_.binary(MintOp::kNotEqual, b_.binary(MintOp::kAnd, value, quiet), zero(a.size)));
            };
            const auto number = [&](const Varnode& value) { return b_.binary(MintOp::kFloatEqual, value, value); };
            unordered = choose(b_.binary(MintOp::kAnd, quietNan(a), number(c)), c,
                               choose(b_.binary(MintOp::kAnd, quietNan(c), number(a)), a, unordered));
        }
        return choose(b_.binary(MintOp::kFloatUnordered, a, c), unordered, ordered);
    }

    /// Every arrangement of the common integer and floating-point lane instructions.
    /// Returns false, having emitted nothing, for one it does not know.
    bool liftLanes(std::string mnemonic) {
        if (opCount() < 2 || op(0).type != AARCH64_OP_REG || op(1).type == AARCH64_OP_MEM) return false;
        for (unsigned n = 0; n < opCount(); ++n)
            if (op(n).type != AARCH64_OP_REG && op(n).type != AARCH64_OP_IMM && op(n).type != AARCH64_OP_FP) return false;
        const bool shifted = op(1).shift.type != AARCH64_SFT_INVALID;
        const u8 sourceLane = op(1).type == AARCH64_OP_REG ? laneBytesFrom(op(1).vas) : 0;
        const bool element1 = op(1).type == AARCH64_OP_REG && op(1).vector_index >= 0;

        // Moves of one element.
        if (mnemonic == "mov" || mnemonic == "ins" || mnemonic == "fmov" || mnemonic == "umov" || mnemonic == "smov") {
            if (opCount() != 2 || op(1).type != AARCH64_OP_REG) return false;
            if (element1 && (!sourceLane || sourceLane > 8 || unsigned(op(1).vector_index) >= 16u / sourceLane)) return false;
            if (op(0).vector_index >= 0) {
                const u8 lane = laneBytesFrom(op(0).vas);
                if (!lane || lane > 8 || unsigned(op(0).vector_index) >= 16u / lane) return false;
                if (element1 && sourceLane != lane) return false;
                const Varnode value = element1 ? extractLane(vectorRegister(op(1).reg), lane, unsigned(op(1).vector_index))
                                               : b_.resize(readReg(op(1).reg, lane), lane, false);
                writeVectorReg(op(0).reg, insertLane(vectorRegister(op(0).reg), lane, unsigned(op(0).vector_index), value));
                return true;
            }
            if (!element1) return false;
            const Varnode target = registerFromCapstone(Arch::kAArch64, op(0).reg);
            if (!target.valid() || target.size > 8) return false;
            const Varnode value = extractLane(vectorRegister(op(1).reg), sourceLane, unsigned(op(1).vector_index));
            writeReg(op(0).reg, b_.resize(value, target.size, mnemonic == "smov"));
            return true;
        }

        // Reductions to a scalar register.
        const Varnode target = registerFromCapstone(Arch::kAArch64, op(0).reg);
        const unsigned count1 = laneCount(1);
        if (laneCount(0) == 0) {
            if (opCount() != 2 || !target.valid() || target.size > 8 || !sourceLane || !count1 || element1) return false;
            Varnode value = vectorRegister(op(1).reg);
            if (mnemonic == "faddp" || mnemonic == "addp") {
                if (count1 != 2) return false;
                writeReg(op(0).reg, b_.binary(mnemonic == "addp" ? MintOp::kAdd : MintOp::kFloatAdd,
                                              extractLane(value, sourceLane, 0), extractLane(value, sourceLane, 1)));
                return true;
            }
            static const std::unordered_map<std::string, MintOp> kReductions = {
                {"addv", MintOp::kVectorAdd}, {"uaddlv", MintOp::kVectorAdd}, {"saddlv", MintOp::kVectorAdd},
                {"umaxv", MintOp::kVectorMaxU}, {"uminv", MintOp::kVectorMinU},
                {"smaxv", MintOp::kVectorMaxS}, {"sminv", MintOp::kVectorMinS}};
            const auto found = kReductions.find(mnemonic);
            if (found == kReductions.end()) return false;
            u8 lane = sourceLane;
            unsigned bytes = lane * count1;
            if (mnemonic[1] == 'a' && mnemonic != "addv") {  // uaddlv, saddlv
                if (lane > 4) return false;
                const MintOp extend = mnemonic[0] == 's' ? MintOp::kVectorExtendS : MintOp::kVectorExtendU;
                const Varnode low = lane128(extend, lane, value);
                value = bytes == 16 ? lane128(MintOp::kVectorAdd, lane * 2, low, lane128(extend, lane, upperHalf(value))) : low;
                lane *= 2;
                bytes = 16;
            }
            for (unsigned width = bytes / 2; width >= lane; width /= 2)
                value = lane128(found->second, lane, value, b_.binary(MintOp::kShrU, value, Varnode::constant(width * 8, 1)));
            writeReg(op(0).reg, extractLane(value, lane, 0));
            return true;
        }

        const u8 lane = laneBytesFrom(op(0).vas);
        const unsigned count = laneCount(0), bytes = lane * count;
        if (!lane || lane > 8 || (bytes != 8 && bytes != 16) || op(0).vector_index >= 0) return false;

        // Constants.
        if (mnemonic == "movi" || mnemonic == "mvni" || mnemonic == "dup" ||
            ((mnemonic == "orr" || mnemonic == "bic") && opCount() == 2 && op(1).type == AARCH64_OP_IMM)) {
            Varnode value;
            if (op(1).type == AARCH64_OP_IMM) {
                if (shifted && (op(1).shift.type != AARCH64_SFT_LSL || op(1).shift.value >= lane * 8u)) return false;
                value = splat(static_cast<u64>(op(1).imm) << (shifted ? op(1).shift.value : 0), lane);
            } else if (element1) {
                value = laneOperand(1, lane);
            } else {
                value = b_.vector(MintOp::kVectorSplat, lane, b_.resize(readReg(op(1).reg, lane), lane, false));
            }
            if (!value.valid()) return false;
            if (mnemonic == "mvni") value = invert(value);
            if (mnemonic == "orr") value = b_.binary(MintOp::kOr, vectorRegister(op(0).reg), value);
            if (mnemonic == "bic") value = b_.binary(MintOp::kAnd, vectorRegister(op(0).reg), invert(value));
            writeArrangement(value, bytes);
            return true;
        }
        if (shifted || op(1).type != AARCH64_OP_REG) return false;

        const Varnode destination = vectorRegister(op(0).reg);
        const bool three = opCount() == 3;
        const auto finish = [&](const Varnode& value) { writeArrangement(value, bytes); return true; };

        // Bitwise forms, whatever the arrangement says.
        if (three && op(2).type == AARCH64_OP_REG) {
            const Varnode a = vectorRegister(op(1).reg), c = vectorRegister(op(2).reg);
            if (mnemonic == "and") return finish(b_.binary(MintOp::kAnd, a, c));
            if (mnemonic == "orr") return finish(b_.binary(MintOp::kOr, a, c));
            if (mnemonic == "eor") return finish(b_.binary(MintOp::kXor, a, c));
            if (mnemonic == "bic") return finish(b_.binary(MintOp::kAnd, a, invert(c)));
            if (mnemonic == "orn") return finish(b_.binary(MintOp::kOr, a, invert(c)));
            const auto mix = [&](const Varnode& mask, const Varnode& ones, const Varnode& zeros) {
                return finish(b_.binary(MintOp::kOr, b_.binary(MintOp::kAnd, ones, mask),
                                        b_.binary(MintOp::kAnd, zeros, invert(mask))));
            };
            if (b_.asRelease09() && (mnemonic == "bit" || mnemonic == "bif")) {
                b_.emit(mnemonic == "bit" ? MintOp::kVectorBit : MintOp::kVectorBif, destination, destination, a, c);
                return true;
            }
            if (mnemonic == "bsl") return mix(destination, a, c);
            if (mnemonic == "bit") return mix(c, a, destination);
            if (mnemonic == "bif") return mix(c, destination, a);
        }
        if (opCount() == 2 && (mnemonic == "not" || mnemonic == "mvn")) return finish(invert(vectorRegister(op(1).reg)));

        // Lane-wise integer forms with operands of the destination arrangement.
        static const std::unordered_map<std::string, MintOp> kLaneOps = {
            {"add", MintOp::kVectorAdd}, {"sub", MintOp::kVectorSub}, {"mul", MintOp::kVectorMul},
            {"mla", MintOp::kVectorMul}, {"mls", MintOp::kVectorMul}, {"cmeq", MintOp::kVectorCmpEq},
            {"cmgt", MintOp::kVectorCmpGtS}, {"smin", MintOp::kVectorMinS}, {"smax", MintOp::kVectorMaxS},
            {"umin", MintOp::kVectorMinU}, {"umax", MintOp::kVectorMaxU}};
        const auto laneOp = kLaneOps.find(mnemonic);
        const bool compares = mnemonic.rfind("cm", 0) == 0;
        if (three && (laneOp != kLaneOps.end() || compares)) {
            const Varnode a = laneOperand(1, lane), c = laneOperand(2, lane);
            if (!a.valid() || !c.valid() || sourceLane != lane) return false;
            if (mnemonic == "mla") return finish(lane128(MintOp::kVectorAdd, lane, destination, lane128(MintOp::kVectorMul, lane, a, c)));
            if (mnemonic == "mls") return finish(lane128(MintOp::kVectorSub, lane, destination, lane128(MintOp::kVectorMul, lane, a, c)));
            if (laneOp != kLaneOps.end()) return finish(lane128(laneOp->second, lane, a, c));
            if (mnemonic == "cmlt") return finish(lane128(MintOp::kVectorCmpGtS, lane, c, a));
            if (mnemonic == "cmge") return finish(invert(lane128(MintOp::kVectorCmpGtS, lane, c, a)));
            if (mnemonic == "cmle") return finish(invert(lane128(MintOp::kVectorCmpGtS, lane, a, c)));
            if (mnemonic == "cmhs") return finish(lane128(MintOp::kVectorCmpEq, lane, lane128(MintOp::kVectorMaxU, lane, a, c), a));
            if (mnemonic == "cmhi") return finish(invert(lane128(MintOp::kVectorCmpEq, lane, lane128(MintOp::kVectorMinU, lane, a, c), a)));
            if (mnemonic == "cmtst") return finish(invert(lane128(MintOp::kVectorCmpEq, lane, b_.binary(MintOp::kAnd, a, c), splat(0, lane))));
            return false;
        }
        if (opCount() == 2 && sourceLane == lane && (mnemonic == "neg" || mnemonic == "abs")) {
            const Varnode a = vectorRegister(op(1).reg);
            const Varnode negative = lane128(MintOp::kVectorSub, lane, splat(0, lane), a);
            return finish(mnemonic == "neg" ? negative : lane128(MintOp::kVectorMaxS, lane, a, negative));
        }
        if (opCount() == 2 && mnemonic == "cnt" && lane == 1) {
            const auto down = [&](const Varnode& value, unsigned by) {
                return lane128(MintOp::kVectorShrU, 1, value, Varnode::constant(by, 1));
            };
            const auto masked = [&](const Varnode& value, u64 mask) { return b_.binary(MintOp::kAnd, value, splat(mask, 1)); };
            const Varnode a = vectorRegister(op(1).reg);
            const Varnode pairs = lane128(MintOp::kVectorSub, 1, a, masked(down(a, 1), 0x55));
            const Varnode nibbles = lane128(MintOp::kVectorAdd, 1, masked(pairs, 0x33), masked(down(pairs, 2), 0x33));
            return finish(masked(lane128(MintOp::kVectorAdd, 1, nibbles, down(nibbles, 4)), 0x0f));
        }
        if (three && op(2).type == AARCH64_OP_IMM && sourceLane == lane &&
            (mnemonic == "shl" || mnemonic == "ushr" || mnemonic == "sshr" || mnemonic == "usra" || mnemonic == "ssra")) {
            const MintOp shift = mnemonic == "shl" ? MintOp::kVectorShl : mnemonic[0] == 'u' ? MintOp::kVectorShrU : MintOp::kVectorShrS;
            const Varnode value = lane128(shift, lane, vectorRegister(op(1).reg), Varnode::constant(u64(op(2).imm), 1));
            return finish(mnemonic.substr(2) == "ra" ? lane128(MintOp::kVectorAdd, lane, destination, value) : value);
        }

        // Permutations.
        const auto everyLane = [&](auto pick) {
            std::vector<unsigned> picks;
            for (unsigned n = 0; n < count; ++n) picks.push_back(pick(n));
            return picks;
        };
        if (three && op(2).type == AARCH64_OP_REG && sourceLane == lane && op(2).vector_index < 0) {
            const Varnode a = vectorRegister(op(1).reg), c = vectorRegister(op(2).reg);
            const unsigned second = !mnemonic.empty() && mnemonic.back() == '2';
            const std::string family = mnemonic.substr(0, 3);
            const auto permuted = [&](auto pick) { return finish(shuffleLanes(a, c, lane, count, everyLane(pick))); };
            if (mnemonic == "zip1" || mnemonic == "zip2")
                return permuted([&](unsigned n) { return n / 2 + second * (count / 2) + (n & 1) * count; });
            if (mnemonic == "uzp1" || mnemonic == "uzp2") return permuted([&](unsigned n) { return n * 2 + second; });
            if (mnemonic == "trn1" || mnemonic == "trn2")
                return permuted([&](unsigned n) { return (n & ~1u) + second + (n & 1) * count; });
            static const std::unordered_map<std::string, MintOp> kPairwise = {
                {"addp", MintOp::kVectorAdd}, {"smaxp", MintOp::kVectorMaxS}, {"sminp", MintOp::kVectorMinS},
                {"umaxp", MintOp::kVectorMaxU}, {"uminp", MintOp::kVectorMinU}};
            const auto pairwise = kPairwise.find(mnemonic);
            if (pairwise != kPairwise.end()) {
                const Varnode even = shuffleLanes(a, c, lane, count, everyLane([](unsigned n) { return n * 2; }));
                const Varnode odd = shuffleLanes(a, c, lane, count, everyLane([](unsigned n) { return n * 2 + 1; }));
                return finish(lane128(pairwise->second, lane, even, odd));
            }
        }
        if (mnemonic == "ext" && opCount() == 4 && lane == 1 && op(3).type == AARCH64_OP_IMM && u64(op(3).imm) < bytes)
            return finish(shuffleLanes(vectorRegister(op(1).reg), vectorRegister(op(2).reg), 1, bytes,
                                       everyLane([&](unsigned n) { return n + unsigned(op(3).imm); })));
        if (opCount() == 2 && (mnemonic == "rev16" || mnemonic == "rev32" || mnemonic == "rev64")) {
            const unsigned group = (mnemonic == "rev16" ? 2 : mnemonic == "rev32" ? 4 : 8) / lane;
            if (group < 2) return false;
            const Varnode a = vectorRegister(op(1).reg);
            return finish(shuffleLanes(a, a, lane, 16, everyLane([&](unsigned n) { return n / group * group + group - 1 - n % group; })));
        }
        if (mnemonic == "tbl" && lane == 1 && (three || opCount() == 4)) {
            const unsigned last = opCount() - 1;
            if (op(last).type != AARCH64_OP_REG || (!three && op(2).type != AARCH64_OP_REG)) return false;
            return finish(b_.vector(MintOp::kVectorShuffle, 1, vectorRegister(op(1).reg),
                                    three ? splat(0, 1) : vectorRegister(op(2).reg), vectorRegister(op(last).reg)));
        }

        // Forms that change the lane width. The "2" forms use the upper half of the
        // narrow register.
        const bool upper = !mnemonic.empty() && mnemonic.back() == '2';
        if (upper) mnemonic.pop_back();
        if ((mnemonic == "xtn" || mnemonic == "shrn") && lane < 8 && (upper ? bytes == 16 : bytes == 8)) {
            Varnode wide = vectorRegister(op(1).reg);
            if (mnemonic == "shrn") {
                if (!three || op(2).type != AARCH64_OP_IMM) return false;
                wide = lane128(MintOp::kVectorShrU, lane * 2, wide, Varnode::constant(u64(op(2).imm), 1));
            } else if (opCount() != 2) {
                return false;
            }
            const unsigned perRegister = 16 / lane;
            std::vector<unsigned> picks;
            for (unsigned n = 0; upper && n < perRegister / 2; ++n) picks.push_back(n);
            for (unsigned n = 0; n < perRegister / 2; ++n) picks.push_back(perRegister + n * 2);
            writeVectorReg(op(0).reg, shuffleLanes(destination, wide, lane, perRegister, picks));
            return true;
        }
        if (lane >= 2 && bytes == 16) {
            const u8 narrow = lane / 2;
            const auto widened = [&](unsigned index, bool isSigned) {
                Varnode value = laneOperand(index, narrow);
                if (value.valid() && upper && op(index).vector_index < 0) value = upperHalf(value);
                return value.valid() ? lane128(isSigned ? MintOp::kVectorExtendS : MintOp::kVectorExtendU, narrow, value) : value;
            };
            const bool isSigned = !mnemonic.empty() && mnemonic[0] == 's';
            if ((mnemonic == "ushll" || mnemonic == "sshll" || mnemonic == "uxtl" || mnemonic == "sxtl" || mnemonic == "shll") &&
                sourceLane == narrow) {
                const Varnode value = widened(1, isSigned && mnemonic != "shll");
                const u64 by = three ? u64(op(2).imm) : 0;
                return finish(by ? lane128(MintOp::kVectorShl, lane, value, Varnode::constant(by, 1)) : value);
            }
            if (three && op(2).type == AARCH64_OP_REG && (mnemonic[0] == 's' || mnemonic[0] == 'u')) {
                const std::string kind = mnemonic.substr(1);
                if (kind == "addw" || kind == "subw") {
                    if (sourceLane != lane) return false;
                    return finish(lane128(kind == "addw" ? MintOp::kVectorAdd : MintOp::kVectorSub, lane,
                                          vectorRegister(op(1).reg), widened(2, isSigned)));
                }
                const bool product = kind == "mull" || kind == "mlal" || kind == "mlsl";
                if ((product || kind == "addl" || kind == "subl") && sourceLane == narrow) {
                    const Varnode a = widened(1, isSigned), c = widened(2, isSigned);
                    if (!a.valid() || !c.valid()) return false;
                    const Varnode value = lane128(product ? MintOp::kVectorMul : kind == "addl" ? MintOp::kVectorAdd : MintOp::kVectorSub,
                                                  lane, a, c);
                    if (kind == "mlal") return finish(lane128(MintOp::kVectorAdd, lane, destination, value));
                    if (kind == "mlsl") return finish(lane128(MintOp::kVectorSub, lane, destination, value));
                    return finish(value);
                }
            }
        }
        if (upper) mnemonic.push_back('2');

        // Floating point, one lane at a time.
        if (lane != 4 && lane != 8) return false;
        const auto eachLane = [&](auto compute) {
            std::vector<Varnode> values;
            for (unsigned n = 0; n < count; ++n) values.push_back(compute(n));
            Varnode result = splat(0, lane);
            for (unsigned n = 0; n < count; ++n) result = insertLane(result, lane, n, values[n]);
            writeVectorReg(op(0).reg, result);
            return true;
        };
        static const std::unordered_map<std::string, MintOp> kUnaryFp = {
            {"fneg", MintOp::kFloatNeg}, {"fabs", MintOp::kFloatAbs}, {"fsqrt", MintOp::kFloatSqrt},
            {"scvtf", MintOp::kIntToFloat}, {"ucvtf", MintOp::kIntToFloatU},
            {"fcvtzs", MintOp::kFloatToInt}, {"fcvtzu", MintOp::kFloatToIntU}};
        const auto unaryFp = kUnaryFp.find(mnemonic);
        if (opCount() == 2 && unaryFp != kUnaryFp.end() && sourceLane == lane) {
            const Varnode a = vectorRegister(op(1).reg);
            return eachLane([&](unsigned n) { return b_.unary(unaryFp->second, extractLane(a, lane, n), lane); });
        }
        const int frint = roundingMode(mnemonic, "frint"), fcvt = roundingMode(mnemonic, "fcvt");
        if (opCount() == 2 && (frint >= 0 || fcvt >= 0) && sourceLane == lane) {
            const Varnode a = vectorRegister(op(1).reg);
            return eachLane([&](unsigned n) {
                const Varnode rounded = b_.binary(MintOp::kFloatRound, extractLane(a, lane, n), Varnode::constant(u64(frint >= 0 ? frint : fcvt), 1));
                return frint >= 0 ? rounded : b_.unary(mnemonic.back() == 'u' ? MintOp::kFloatToIntU : MintOp::kFloatToInt, rounded, lane);
            });
        }
        if (opCount() == 2 && (mnemonic == "fcvtl" || mnemonic == "fcvtl2") && lane == 8) {
            const Varnode a = vectorRegister(op(1).reg);
            return eachLane([&](unsigned n) { return b_.unary(MintOp::kFloatConvert, extractLane(a, 4, n + (upper ? 2 : 0)), 8); });
        }
        if (opCount() == 2 && (mnemonic == "fcvtn" || mnemonic == "fcvtn2") && lane == 4) {
            const Varnode a = vectorRegister(op(1).reg);
            const Varnode low = b_.unary(MintOp::kFloatConvert, extractLane(a, 8, 0), 4);
            const Varnode high = b_.unary(MintOp::kFloatConvert, extractLane(a, 8, 1), 4);
            const unsigned at = upper ? 2 : 0;
            writeVectorReg(op(0).reg, insertLane(insertLane(upper ? destination : splat(0, 4), 4, at, low), 4, at + 1, high));
            return true;
        }
        static const std::unordered_map<std::string, MintOp> kBinaryFp = {
            {"fadd", MintOp::kFloatAdd}, {"fsub", MintOp::kFloatSub}, {"fmul", MintOp::kFloatMul}, {"fdiv", MintOp::kFloatDiv}};
        const auto binaryFp = kBinaryFp.find(mnemonic);
        const bool minMax = mnemonic == "fmin" || mnemonic == "fmax" || mnemonic == "fminnm" || mnemonic == "fmaxnm";
        const bool fused = mnemonic == "fmla" || mnemonic == "fmls";
        const bool fpCompare = mnemonic == "fcmeq" || mnemonic == "fcmgt" || mnemonic == "fcmge" || mnemonic == "fcmlt" || mnemonic == "fcmle";
        if (three && sourceLane == lane && (binaryFp != kBinaryFp.end() || minMax || fused || fpCompare || mnemonic == "faddp")) {
            const Varnode a = laneOperand(1, lane), c = laneOperand(2, lane);
            if (!a.valid() || !c.valid()) return false;
            return eachLane([&](unsigned n) {
                if (mnemonic == "faddp") {
                    const Varnode source = n < count / 2 ? a : c;
                    const unsigned first = n % (count / 2) * 2;
                    return b_.binary(MintOp::kFloatAdd, extractLane(source, lane, first), extractLane(source, lane, first + 1));
                }
                Varnode x = extractLane(a, lane, n), y = extractLane(c, lane, n);
                if (binaryFp != kBinaryFp.end()) return b_.binary(binaryFp->second, x, y);
                if (minMax) return floatMinMax(mnemonic, x, y);
                if (fused) {
                    if (mnemonic == "fmls") x = b_.unary(MintOp::kFloatNeg, x, lane);
                    return b_.ternary(MintOp::kFloatFma, x, y, extractLane(destination, lane, n));
                }
                if (mnemonic == "fcmgt" || mnemonic == "fcmge") std::swap(x, y);
                Varnode holds = b_.binary(mnemonic == "fcmeq" ? MintOp::kFloatEqual : MintOp::kFloatLess, x, y);
                if (mnemonic == "fcmge" || mnemonic == "fcmle") holds = b_.binary(MintOp::kOr, holds, b_.binary(MintOp::kFloatEqual, x, y));
                const Varnode mask = b_.newTemp(lane);
                b_.emit(MintOp::kSelect, mask, holds, Varnode::constant(lane == 4 ? 0xffffffffull : ~u64(0), lane), zero(lane));
                return mask;
            });
        }
        return false;
    }

    void liftVector() {
        const std::string mnemonic(insn_.mnemonic);
        // `fmul s0, s1, v2.s[1]`: a scalar operation that reads one element.
        if ((mnemonic == "fmul" || mnemonic == "fmla" || mnemonic == "fmls") && laneCount(0) == 0 &&
            op(0).vector_index < 0 && opCount() == 3 && op(2).vector_index >= 0) return liftFloating();
        if (mnemonic == "ld1r" && opCount() == 2 && !insn_.detail->writeback) {
            const u8 lane = laneBytesFrom(op(0).vas);
            const unsigned bytes = lane * laneCount(0);
            if (lane && lane <= 8 && (bytes == 8 || bytes == 16)) {
                const Varnode loaded = b_.newTemp(lane);
                b_.emit(MintOp::kLoad, loaded, memoryAddress(op(1), true));
                writeArrangement(b_.vector(MintOp::kVectorSplat, lane, loaded), bytes);
                return;
            }
        }
        const auto whole = [&] {
            for (unsigned i = 0; i < opCount(); ++i)
                if (op(i).type == AARCH64_OP_REG && (op(i).vector_index >= 0 || laneBytesFrom(op(i).vas) * laneCount(i) != 16)) return false;
            return true;
        };
        const bool plainMemory = mnemonic == "ldr" || mnemonic == "ldur" || mnemonic == "ldp" ||
                                 mnemonic == "str" || mnemonic == "stur" || mnemonic == "stp" ||
                                 ((mnemonic == "ld1" || mnemonic == "st1") && !insn_.detail->writeback && whole());
        // Interleaved, single-element and post-indexed structure accesses stay unmodelled.
        if (plainMemory) return vectorMemory(mnemonic[0] == 'l');
        // 0.9 took the whole register, whichever element was named.
        if (b_.asRelease09() && mnemonic == "mov" && opCount() == 2 && vectorRegister(op(1).reg).valid())
            return writeVectorReg(op(0).reg, vectorRegister(op(1).reg));
        if (b_.asRelease09() && mnemonic == "mul" && opCount() == 3 && op(2).vector_index >= 0)
            return writeVectorReg(op(0).reg, b_.vector(MintOp::kVectorMul, laneBytesFrom(op(0).vas), vectorRegister(op(1).reg), vectorRegister(op(2).reg)));
        if (mnemonic == "mov" && opCount() == 2 && op(1).type == AARCH64_OP_REG && op(0).vector_index < 0 &&
            op(1).vector_index < 0 && vectorRegister(op(1).reg).valid() && laneCount(0)) {
            return writeArrangement(vectorRegister(op(1).reg), laneBytesFrom(op(0).vas) * laneCount(0));
        }
        if (!liftLanes(mnemonic)) b_.emitIntrinsic(u16(insn_.id));
    }

    Varnode notBool(const Varnode& value) {
        // Bitwise not is wrong here: these are 0-or-1 bytes, and ~1 is 0xfe.
        return b_.binary(MintOp::kEqual, value, zero(1));
    }

    Varnode condition(AArch64CC_CondCode cc) {
        switch (cc) {
            case AArch64CC_EQ: return flagZ();
            case AArch64CC_NE: return notBool(flagZ());
            case AArch64CC_HS: return flagC();
            case AArch64CC_LO: return notBool(flagC());
            case AArch64CC_MI: return flagN();
            case AArch64CC_PL: return notBool(flagN());
            case AArch64CC_VS: return flagV();
            case AArch64CC_VC: return notBool(flagV());
            case AArch64CC_HI:
                return b_.binary(MintOp::kAnd, flagC(), notBool(flagZ()));
            case AArch64CC_LS:
                return notBool(b_.binary(MintOp::kAnd, flagC(), notBool(flagZ())));
            case AArch64CC_GE: return b_.binary(MintOp::kEqual, flagN(), flagV());
            case AArch64CC_LT: return b_.binary(MintOp::kNotEqual, flagN(), flagV());
            case AArch64CC_GT: {
                const Varnode sameSign = b_.binary(MintOp::kEqual, flagN(), flagV());
                return b_.binary(MintOp::kAnd, notBool(flagZ()), sameSign);
            }
            case AArch64CC_LE: {
                const Varnode sameSign = b_.binary(MintOp::kEqual, flagN(), flagV());
                return notBool(b_.binary(MintOp::kAnd, notBool(flagZ()), sameSign));
            }
            default:
                return trueValue();
        }
    }

    void setNZ(const Varnode& result) {
        b_.emit(MintOp::kEqual, flagZ(), result, zero(result.size));
        b_.emit(MintOp::kLessS, flagN(), result, zero(result.size));
    }

    void setFlagsLogical(const Varnode& result) {
        setNZ(result);
        b_.assign(flagC(), zero(1));
        b_.assign(flagV(), zero(1));
    }

    void setFlagsAdd(const Varnode& a, const Varnode& c, const Varnode& result) {
        setNZ(result);
        b_.emit(MintOp::kCarryAdd, flagC(), a, c);
        b_.emit(MintOp::kOverflowAdd, flagV(), a, c);
    }

    void setFlagsSub(const Varnode& a, const Varnode& c, const Varnode& result) {
        setNZ(result);
        // On AArch64 the carry flag after a subtraction means "no borrow", so it is
        // the negation of the borrow rather than the borrow itself.
        b_.assign(flagC(), notBool(b_.binary(MintOp::kBorrowSub, a, c)));
        b_.emit(MintOp::kOverflowSub, flagV(), a, c);
    }

    // ---------------------------------------------------------------- handlers

    /// dest = a <op> b, optionally setting flags. `discardResult` covers cmp, cmn
    /// and tst, which compute into the zero register purely for their flags.
    void arithmetic(MintOp irOp, bool setsFlags, bool discardResult) {
        const u8 width = operationWidth();
        const unsigned firstSource = discardResult ? 0 : 1;
        if (opCount() <= firstSource) return b_.emitIntrinsic(u16(insn_.id));

        const Varnode a = readOperand(firstSource, width);
        const Varnode c = opCount() > firstSource + 1
                              ? readOperand(firstSource + 1, width)
                              : zero(width);
        if (!a.valid() || !c.valid()) return b_.emitIntrinsic(u16(insn_.id));

        const Varnode result = b_.binary(irOp, a, c);
        if (setsFlags) {
            switch (irOp) {
                case MintOp::kAdd: setFlagsAdd(a, c, result); break;
                case MintOp::kSub: setFlagsSub(a, c, result); break;
                default: setFlagsLogical(result); break;
            }
        }
        if (!discardResult) writeReg(op(0).reg, result);
    }

    void unaryOp(MintOp irOp, bool setsFlags) {
        const u8 width = operationWidth();
        if (opCount() < 2) return b_.emitIntrinsic(u16(insn_.id));
        const Varnode a = readOperand(1, width);
        if (!a.valid()) return b_.emitIntrinsic(u16(insn_.id));
        const Varnode result = b_.unary(irOp, a, width);
        if (setsFlags) {
            if (irOp == MintOp::kNeg) {
                setFlagsSub(zero(width), a, result);
            } else {
                setFlagsLogical(result);
            }
        }
        writeReg(op(0).reg, result);
    }

    /// mul, madd, msub and mneg, which all reduce to a multiply plus an optional
    /// accumulate.
    void multiplyAccumulate(bool subtract, bool negate) {
        const u8 width = operationWidth();
        if (opCount() < 3) return b_.emitIntrinsic(u16(insn_.id));
        const Varnode a = readOperand(1, width);
        const Varnode c = readOperand(2, width);
        if (!a.valid() || !c.valid()) return b_.emitIntrinsic(u16(insn_.id));

        Varnode result = b_.binary(MintOp::kMul, a, c);
        if (opCount() >= 4) {
            const Varnode addend = readOperand(3, width);
            if (!addend.valid()) return b_.emitIntrinsic(u16(insn_.id));
            result = subtract ? b_.binary(MintOp::kSub, addend, result)
                              : b_.binary(MintOp::kAdd, addend, result);
        } else if (negate) {
            result = b_.unary(MintOp::kNeg, result, width);
        }
        writeReg(op(0).reg, result);
    }

    /// The widening multiplies: operands are 32-bit, the result 64-bit. The product can be added to or
    /// `subtract`ed from a third operand, and without one it can change its sign.
    void multiplyLong(bool signedOperands, bool subtract) {
        if (opCount() < 3) return b_.emitIntrinsic(u16(insn_.id));
        const Varnode a = b_.resize(readOperand(1, 4), 8, signedOperands);
        const Varnode c = b_.resize(readOperand(2, 4), 8, signedOperands);
        if (!a.valid() || !c.valid()) return b_.emitIntrinsic(u16(insn_.id));
        Varnode result = b_.binary(MintOp::kMul, a, c);
        if (opCount() >= 4) {
            const Varnode addend = readOperand(3, 8);
            result = b_.binary(subtract ? MintOp::kSub : MintOp::kAdd, addend, result);
        } else if (subtract) {
            result = b_.unary(MintOp::kNeg, result, 8);
        }
        writeReg(op(0).reg, result);
    }

    void extend(u8 fromBytes, bool signExtend) {
        if (opCount() < 2) return b_.emitIntrinsic(u16(insn_.id));
        const Varnode dest = registerFromCapstone(Arch::kAArch64, op(0).reg);
        const u8 width = dest.valid() ? dest.size : 8;
        const Varnode source = readReg(op(1).reg, width);
        const Varnode narrowed =
            b_.resize(source, std::min<u8>(fromBytes, source.size), false);
        writeReg(op(0).reg, b_.resize(narrowed, width, signExtend));
    }

    void shift(MintOp irOp) {
        const u8 width = operationWidth();
        if (opCount() < 2) return b_.emitIntrinsic(u16(insn_.id));

        if (opCount() >= 3) {
            const Varnode a = readOperand(1, width);
            Varnode amount = readOperand(2, width);
            if (!a.valid() || !amount.valid()) return b_.emitIntrinsic(u16(insn_.id));
            if (!amount.isConstant()) {
                amount = b_.binary(MintOp::kAnd, amount, Varnode::constant(width * 8 - 1, amount.size));
            }
            writeReg(op(0).reg, b_.binary(irOp, a, amount));
            return;
        }

        // The two-operand form. `lsr x12, x9, #2` reaches us as two operands with
        // the count folded into the source operand's shift field — which readOperand
        // already applies — so there is nothing further to do here. Requiring three
        // operands is what previously turned every immediate shift in the library
        // into an intrinsic.
        const Varnode value = readOperand(1, width);
        if (!value.valid()) return b_.emitIntrinsic(u16(insn_.id));
        writeReg(op(0).reg, value);
    }

    /// The bitfield instructions: ubfx, sbfx, ubfiz, sbfiz, bfi and bfxil.
    ///
    /// All six are "take `fieldWidth` bits and put them somewhere else", differing
    /// only in which end they come from, whether the result is sign-extended, and
    /// whether the untouched bits of the destination survive.
    void bitfield(bool insertForm, bool signExtend, bool preserveDestination) {
        if (opCount() < 4) return b_.emitIntrinsic(u16(insn_.id));
        const u8 width = operationWidth();
        const unsigned registerBits = unsigned(width) * 8;
        const Varnode source = readOperand(1, width);
        if (!source.valid()) return b_.emitIntrinsic(u16(insn_.id));

        const unsigned position = unsigned(op(2).imm);
        const unsigned fieldWidth = unsigned(op(3).imm);
        if (fieldWidth == 0 || position >= registerBits ||
            fieldWidth > registerBits) {
            return b_.emitIntrinsic(u16(insn_.id));
        }

        Varnode field;
        if (insertForm) {
            // ubfiz / sbfiz / bfi: the low bits of the source move up to `position`.
            const Varnode masked =
                b_.binary(MintOp::kAnd, source,
                          Varnode::constant(lowMask(fieldWidth, width), width));
            field = position == 0
                        ? masked
                        : b_.binary(MintOp::kShl, masked,
                                    Varnode::constant(position, 1));
        } else {
            // ubfx / sbfx / bfxil: the field is extracted down to bit zero.
            const Varnode shifted =
                position == 0 ? source
                              : b_.binary(MintOp::kShrU, source,
                                          Varnode::constant(position, 1));
            field = b_.binary(MintOp::kAnd, shifted,
                              Varnode::constant(lowMask(fieldWidth, width), width));
        }

        // sbfiz has already moved the field, so its sign bit sits above `position`.
        const unsigned signedBits = fieldWidth + (insertForm && !b_.asRelease09() ? position : 0);
        if (signExtend && signedBits < registerBits) {
            // Sign-extending an arbitrary bit width means shifting the field's top
            // bit up to the register's top bit and back down arithmetically; there
            // is no byte-aligned extension that would do it.
            const unsigned slack = registerBits - signedBits;
            const Varnode up = b_.binary(MintOp::kShl, field,
                                         Varnode::constant(slack, 1));
            field = b_.binary(MintOp::kShrS, up, Varnode::constant(slack, 1));
        }

        if (preserveDestination) {
            const u64 keepMask =
                insertForm ? ~(lowMask(fieldWidth, width) << position)
                           : ~lowMask(fieldWidth, width);
            const Varnode current = readReg(op(0).reg, width);
            const Varnode kept =
                b_.binary(MintOp::kAnd, current,
                          Varnode::constant(keepMask & lowMask(registerBits, width),
                                            width));
            field = b_.binary(MintOp::kOr, kept, field);
        }
        writeReg(op(0).reg, field);
    }

    /// adc, adcs, sbc and sbcs — add or subtract with the carry flag folded in.
    ///
    /// These are how multi-word arithmetic and 128-bit comparisons are built, so the
    /// flags have to come out exactly right rather than approximately: a wrong
    /// overflow bit here turns a correct 128-bit comparison into a plausible wrong
    /// one. Both flags are therefore computed from the two-step carry rather than
    /// reusing the single-operation opcodes, which cannot see the incoming carry.
    void addWithCarry(bool subtract, bool setsFlags) {
        if (opCount() < 3) return b_.emitIntrinsic(u16(insn_.id));
        const u8 width = operationWidth();
        const Varnode a = readOperand(1, width);
        const Varnode c = readOperand(2, width);
        if (!a.valid() || !c.valid()) return b_.emitIntrinsic(u16(insn_.id));

        // On AArch64 the carry flag means "no borrow" for subtraction, so what gets
        // subtracted is its complement.
        const Varnode carryIn =
            subtract ? notBool(flagC()) : Varnode(flagC());
        const Varnode carryWide = b_.resize(carryIn, width, false);

        const MintOp step = subtract ? MintOp::kSub : MintOp::kAdd;
        const Varnode partial = b_.binary(step, a, c);
        const Varnode result = b_.binary(step, partial, carryWide);
        if (!setsFlags) {writeReg(op(0).reg, result);return;}

        setNZ(result);

        // Carry out of the whole operation is carry out of either step.
        const MintOp carryOp = subtract ? MintOp::kBorrowSub : MintOp::kCarryAdd;
        const Varnode first = b_.binary(carryOp, a, c);
        const Varnode second = b_.binary(carryOp, partial, carryWide);
        const Varnode combined = b_.binary(MintOp::kOr, first, second);
        b_.assign(flagC(), subtract ? notBool(combined) : combined);

        // Signed overflow, stated directly from the operand signs: for an addition
        // it needs both inputs to share a sign and the result to differ; for a
        // subtraction, the inputs to differ and the result to differ from the first.
        const Varnode signA = b_.binary(MintOp::kLessS, a, zero(width));
        const Varnode signB = b_.binary(MintOp::kLessS, c, zero(width));
        const Varnode signR = b_.binary(MintOp::kLessS, result, zero(width));
        const Varnode inputsRelated =
            b_.binary(subtract ? MintOp::kNotEqual : MintOp::kEqual, signA, signB);
        const Varnode resultTurned = b_.binary(MintOp::kNotEqual, signR, signA);
        b_.emit(MintOp::kAnd, flagV(), inputsRelated, resultTurned);
        writeReg(op(0).reg, result);
    }

    /// umulh and smulh: the high half of a full-width product.
    void multiplyHigh(bool signedOperands) {
        if (opCount() < 3) return b_.emitIntrinsic(u16(insn_.id));
        const u8 width = operationWidth();
        const Varnode a = readOperand(1, width);
        const Varnode c = readOperand(2, width);
        if (!a.valid() || !c.valid()) return b_.emitIntrinsic(u16(insn_.id));
        writeReg(op(0).reg,
                 b_.binary(signedOperands ? MintOp::kMulHiS : MintOp::kMulHiU, a, c));
    }

    /// One load or store. `accessBytes` is the width touched in memory, which for
    /// the signed and zero-extending forms is narrower than the register.
    void loadStore(bool isLoad, u8 accessBytes, bool signExtend) {
        // The memory operand is last; the value registers come first, which is what
        // makes ldp and stp fall out of the same code.
        unsigned memIndex = opCount();
        for (unsigned i = 0; i < opCount(); ++i) {
            if (op(i).type == AARCH64_OP_MEM) {
                memIndex = i;
                break;
            }
        }
        if (memIndex >= opCount()) return b_.emitIntrinsic(u16(insn_.id));

        const cs_aarch64_op& memOperand = op(memIndex);
        const bool writeback = insn_.detail->writeback;
        const bool postIndex = writeback && detail_.post_index;

        // Post-indexed forms use the base register as the address and update it
        // afterwards; pre-indexed forms use base+displacement for both.
        Varnode address = memoryAddress(memOperand, !postIndex);

        // `ldp x0, x1, [x0]` may name its own base: every read comes before any write.
        std::vector<Varnode> loadedValues;
        for (unsigned i = 0; i < memIndex; ++i) {
            Varnode slotAddress = address;
            if (i != 0) {
                slotAddress = b_.binary(MintOp::kAdd, address,
                                        Varnode::constant(u64(i) * accessBytes, 8));
            }
            if (isLoad) {
                const Varnode dest = registerFromCapstone(Arch::kAArch64, op(i).reg);
                const u8 registerWidth = dest.valid() ? dest.size : accessBytes;
                const Varnode loaded = b_.newTemp(accessBytes);
                b_.emit(MintOp::kLoad, loaded, slotAddress);
                loadedValues.push_back(b_.resize(loaded, registerWidth, signExtend));
                if (b_.asRelease09()) writeReg(op(i).reg, loadedValues.back());
            } else {
                Varnode value = readReg(op(i).reg, accessBytes);
                value = b_.resize(value, accessBytes, false);
                b_.emit(MintOp::kStore, Varnode::invalid(), slotAddress, value);
            }
        }
        for (unsigned i = 0; i < loadedValues.size() && !b_.asRelease09(); ++i) writeReg(op(i).reg, loadedValues[i]);

        if (writeback) updateBase(memOperand, postIndex, address);
    }

    /// csel, csinc, csinv, csneg and the cset family, all of which are a select.
    void conditionalSelect(MintOp transform, bool allOnesWhenTrue) {
        const u8 width = operationWidth();
        const Varnode cond = condition(detail_.cc);

        Varnode whenTrue;
        Varnode whenFalse;
        if (opCount() >= 3) {
            whenTrue = readOperand(1, width);
            Varnode other = readOperand(2, width);
            whenFalse = transform == MintOp::kInvalid
                            ? other
                            : (transform == MintOp::kAdd
                                   ? b_.binary(MintOp::kAdd, other,
                                               Varnode::constant(1, width))
                                   : b_.unary(transform, other, width));
        } else {
            // cset / csetm: the arms are constants rather than registers.
            whenTrue = Varnode::constant(1, width);
            whenFalse = zero(width);
            if (allOnesWhenTrue) {
                // csetm writes all-ones rather than one.
                whenTrue = Varnode::constant(~u64(0) >> ((8 - width) * 8), width);
            }
        }
        if (!whenTrue.valid() || !whenFalse.valid()) {
            return b_.emitIntrinsic(u16(insn_.id));
        }
        const Varnode result = b_.newTemp(width);
        b_.emit(MintOp::kSelect, result, cond, whenTrue, whenFalse);
        writeReg(op(0).reg, result);
    }

    /// ccmp and ccmn: compare when the condition holds, otherwise load NZCV from
    /// an immediate. clang emits these constantly for short-circuit `&&` and `||`,
    /// so leaving them unmodelled would put a hole in the middle of most real
    /// conditionals.
    void conditionalCompare(bool isNegated) {
        if (opCount() < 3) return b_.emitIntrinsic(u16(insn_.id));
        const u8 width = operationWidth();
        const Varnode a = readOperand(0, width);
        const Varnode c = readOperand(1, width);
        if (!a.valid() || !c.valid()) return b_.emitIntrinsic(u16(insn_.id));

        const u64 immediateFlags = static_cast<u64>(op(2).imm);
        const Varnode cond = condition(detail_.cc);

        // Compute both the comparison flags and the immediate ones, then select.
        const Varnode result = isNegated ? b_.binary(MintOp::kAdd, a, c)
                                         : b_.binary(MintOp::kSub, a, c);
        const Varnode computedZ = b_.binary(MintOp::kEqual, result, zero(width));
        const Varnode computedN = b_.binary(MintOp::kLessS, result, zero(width));
        const Varnode computedC =
            isNegated ? b_.binary(MintOp::kCarryAdd, a, c)
                      : notBool(b_.binary(MintOp::kBorrowSub, a, c));
        const Varnode computedV = isNegated ? b_.binary(MintOp::kOverflowAdd, a, c)
                                            : b_.binary(MintOp::kOverflowSub, a, c);

        struct FlagSlot {
            Varnode target;
            Varnode computed;
            unsigned bit;
        };
        const FlagSlot slots[4] = {
            {flagN(), computedN, 3},
            {flagZ(), computedZ, 2},
            {flagC(), computedC, 1},
            {flagV(), computedV, 0},
        };
        for (const FlagSlot& slot : slots) {
            const Varnode fallback =
                Varnode::constant((immediateFlags >> slot.bit) & 1, 1);
            b_.emit(MintOp::kSelect, slot.target, cond, slot.computed, fallback);
        }
    }

    void compareAndBranch(bool branchIfZero) {
        if (opCount() < 2) return b_.emitIntrinsic(u16(insn_.id));
        const Varnode value = readOperand(0, operationWidth());
        if (!value.valid()) return b_.emitIntrinsic(u16(insn_.id));
        const Varnode isZero =
            b_.binary(MintOp::kEqual, value, zero(value.size));
        const Varnode cond = branchIfZero ? isZero : notBool(isZero);
        b_.emit(MintOp::kCondBranch, Varnode::invalid(), cond,
                Varnode::constant(static_cast<u64>(op(1).imm), 8));
    }

    void testAndBranch(bool branchIfZero) {
        if (opCount() < 3) return b_.emitIntrinsic(u16(insn_.id));
        const u8 width = operationWidth();
        const Varnode value = readOperand(0, width);
        if (!value.valid()) return b_.emitIntrinsic(u16(insn_.id));
        const Varnode shifted =
            b_.binary(MintOp::kShrU, value,
                      Varnode::constant(static_cast<u64>(op(1).imm), 1));
        const Varnode bit =
            b_.binary(MintOp::kAnd, shifted, Varnode::constant(1, width));
        const Varnode isZero = b_.binary(MintOp::kEqual, bit, zero(width));
        const Varnode cond = branchIfZero ? isZero : notBool(isZero);
        b_.emit(MintOp::kCondBranch, Varnode::invalid(), cond,
                Varnode::constant(static_cast<u64>(op(2).imm), 8));
    }

    void branch() {
        if (opCount() < 1) return b_.emitIntrinsic(u16(insn_.id));
        const Varnode target = Varnode::constant(static_cast<u64>(op(0).imm), 8);
        const bool conditional = detail_.cc != AArch64CC_Invalid &&
                                 detail_.cc != AArch64CC_AL &&
                                 detail_.cc != AArch64CC_NV;
        if (conditional) {
            b_.emit(MintOp::kCondBranch, Varnode::invalid(), condition(detail_.cc),
                    target);
        } else {
            b_.emit(MintOp::kBranch, Varnode::invalid(), target);
        }
    }

    /// cinc, cinv and cneg: two operands plus a condition, where the false arm is
    /// the source unchanged. Distinct from the cs* forms, which name both arms.
    void conditionalUnary(MintOp transform) {
        if (opCount() < 2) return b_.emitIntrinsic(u16(insn_.id));
        const u8 width = operationWidth();
        const Varnode source = readOperand(1, width);
        if (!source.valid()) return b_.emitIntrinsic(u16(insn_.id));
        const Varnode transformed =
            transform == MintOp::kAdd
                ? b_.binary(MintOp::kAdd, source, Varnode::constant(1, width))
                : b_.unary(transform, source, width);
        const Varnode result = b_.newTemp(width);
        b_.emit(MintOp::kSelect, result, condition(detail_.cc), transformed, source);
        writeReg(op(0).reg, result);
    }

    void call(bool indirect) {
        // bl and blr set the link register to the return address. Emitting that is
        // what lets the return site be recognised later without special-casing.
        b_.assign(Varnode::reg(arm64::kXn(30), 8),
                  Varnode::constant(nextAddress(), 8));
        if (indirect) {
            const Varnode target = opCount() > 0 ? readReg(op(0).reg, 8) : zero(8);
            b_.emit(MintOp::kCallInd, Varnode::invalid(), target);
        } else {
            b_.emit(MintOp::kCall, Varnode::invalid(),
                    Varnode::constant(static_cast<u64>(op(0).imm), 8));
        }
    }
};

/// The mnemonics this front-end models.
///
/// Dispatch is by mnemonic rather than by Capstone instruction id, and that is a
/// deliberate correction rather than a shortcut. Capstone v6 reports a *real*
/// instruction id plus an *alias* id, and hands over the alias's operand list
/// whenever an alias applies — which is almost always, because even `add x0, x1, x2`
/// is recorded as an alias of the shifted form. Switching on ids therefore means
/// enumerating both a real id and one or more alias ids for every instruction, and
/// getting a pair wrong reads the wrong operand slots and silently produces IR that
/// verifies but computes something else.
///
/// The mnemonic has the property the ids lack: it and the operand list always come
/// from the same level, so `cmp` is two operands and `subs` is three, every time.
enum class A64Mnemonic {
    kUnknown = 0,
    kMov, kMovz, kMovk, kMovn, kMvn,
    kAdd, kAdds, kSub, kSubs, kCmp, kCmn, kNeg, kNegs,
    kAnd, kAnds, kOrr, kEor, kTst, kBic, kBics, kOrn, kEon,
    kLsl, kLsr, kAsr, kRor, kExtr,
    kMul, kMadd, kMsub, kMneg, kSmull, kUmull, kSmaddl, kUmaddl, kSmsubl, kUmsubl, kSdiv, kUdiv,
    kUmulh, kSmulh, kAdc, kAdcs, kSbc, kSbcs,
    kUbfx, kSbfx, kUbfiz, kSbfiz, kBfi, kBfxil,
    kSxtb, kSxth, kSxtw, kUxtb, kUxth, kClz, kMrs, kRbit, kRev, kRev16, kRev32,
    kAdr, kAdrp,
    kLdr, kLdrb, kLdrh, kLdrsb, kLdrsh, kLdrsw, kLdp,
    kStr, kStrb, kStrh, kStp,
    kCsel, kCsinc, kCsinv, kCsneg, kCset, kCsetm, kCinc, kCinv, kCneg, kCcmp, kCcmn,
    kB, kBl, kBr, kBlr, kRet, kCbz, kCbnz, kTbz, kTbnz,
    kNoEffect,
};

A64Mnemonic lookupMnemonic(const char* text) {
    // Conditional branches carry the condition in the mnemonic ("b.eq"), while the
    // condition itself is already available in the detail, so only the part before
    // the dot is meaningful for dispatch.
    std::string key;
    for (const char* c = text; *c != '\0' && *c != '.'; ++c) key.push_back(*c);

    static const std::unordered_map<std::string, A64Mnemonic> kTable = {
        {"mov", A64Mnemonic::kMov},     {"movz", A64Mnemonic::kMovz},
        {"movk", A64Mnemonic::kMovk},   {"movn", A64Mnemonic::kMovn},
        {"mvn", A64Mnemonic::kMvn},
        {"add", A64Mnemonic::kAdd},     {"adds", A64Mnemonic::kAdds},
        {"sub", A64Mnemonic::kSub},     {"subs", A64Mnemonic::kSubs},
        {"cmp", A64Mnemonic::kCmp},     {"cmn", A64Mnemonic::kCmn},
        {"neg", A64Mnemonic::kNeg},     {"negs", A64Mnemonic::kNegs},
        {"and", A64Mnemonic::kAnd},     {"ands", A64Mnemonic::kAnds},
        {"orr", A64Mnemonic::kOrr},     {"eor", A64Mnemonic::kEor},
        {"tst", A64Mnemonic::kTst},     {"bic", A64Mnemonic::kBic},
        {"bics", A64Mnemonic::kBics},   {"orn", A64Mnemonic::kOrn},
        {"eon", A64Mnemonic::kEon},
        {"lsl", A64Mnemonic::kLsl},     {"lsr", A64Mnemonic::kLsr},
        {"asr", A64Mnemonic::kAsr},     {"ror", A64Mnemonic::kRor},
        {"extr", A64Mnemonic::kExtr},
        {"mul", A64Mnemonic::kMul},     {"madd", A64Mnemonic::kMadd},
        {"msub", A64Mnemonic::kMsub},   {"mneg", A64Mnemonic::kMneg},
        {"smull", A64Mnemonic::kSmull}, {"umull", A64Mnemonic::kUmull},
        {"smaddl", A64Mnemonic::kSmaddl}, {"umaddl", A64Mnemonic::kUmaddl},
        {"smsubl", A64Mnemonic::kSmsubl}, {"umsubl", A64Mnemonic::kUmsubl},
        {"smnegl", A64Mnemonic::kSmsubl}, {"umnegl", A64Mnemonic::kUmsubl},
        {"sdiv", A64Mnemonic::kSdiv},   {"udiv", A64Mnemonic::kUdiv},
        {"umulh", A64Mnemonic::kUmulh}, {"smulh", A64Mnemonic::kSmulh},
        {"adc", A64Mnemonic::kAdc},     {"adcs", A64Mnemonic::kAdcs},
        {"sbc", A64Mnemonic::kSbc},     {"sbcs", A64Mnemonic::kSbcs},
        {"ubfx", A64Mnemonic::kUbfx},   {"sbfx", A64Mnemonic::kSbfx},
        {"ubfiz", A64Mnemonic::kUbfiz}, {"sbfiz", A64Mnemonic::kSbfiz},
        {"bfi", A64Mnemonic::kBfi},     {"bfxil", A64Mnemonic::kBfxil},
        {"sxtb", A64Mnemonic::kSxtb},   {"sxth", A64Mnemonic::kSxth},
        {"sxtw", A64Mnemonic::kSxtw},   {"uxtb", A64Mnemonic::kUxtb},
        {"uxth", A64Mnemonic::kUxth},   {"clz", A64Mnemonic::kClz},
        {"mrs", A64Mnemonic::kMrs},
        {"rbit", A64Mnemonic::kRbit},   {"rev", A64Mnemonic::kRev},
        {"rev16", A64Mnemonic::kRev16}, {"rev32", A64Mnemonic::kRev32},
        {"adr", A64Mnemonic::kAdr},     {"adrp", A64Mnemonic::kAdrp},
        // The unscaled (ldur/stur) forms differ only in encoding, so they share a
        // handler with the scaled ones.
        {"ldr", A64Mnemonic::kLdr},     {"ldur", A64Mnemonic::kLdr},
        {"ldrb", A64Mnemonic::kLdrb},   {"ldurb", A64Mnemonic::kLdrb},
        {"ldrh", A64Mnemonic::kLdrh},   {"ldurh", A64Mnemonic::kLdrh},
        {"ldrsb", A64Mnemonic::kLdrsb}, {"ldursb", A64Mnemonic::kLdrsb},
        {"ldrsh", A64Mnemonic::kLdrsh}, {"ldursh", A64Mnemonic::kLdrsh},
        {"ldrsw", A64Mnemonic::kLdrsw}, {"ldursw", A64Mnemonic::kLdrsw},
        {"ldp", A64Mnemonic::kLdp},
        // The acquire and exclusive-load forms differ from a plain load only in
        // memory ordering, which the IR does not model and which does not change
        // any value a decompilation would show. The store-exclusive forms are
        // deliberately left unmodelled instead: they write a success flag that
        // retry loops branch on, so treating them as plain stores would silently
        // change control flow.
        {"ldar", A64Mnemonic::kLdr},    {"ldaxr", A64Mnemonic::kLdr},
        {"ldxr", A64Mnemonic::kLdr},    {"ldarb", A64Mnemonic::kLdrb},
        {"ldaxrb", A64Mnemonic::kLdrb}, {"ldxrb", A64Mnemonic::kLdrb},
        {"ldarh", A64Mnemonic::kLdrh},  {"ldaxrh", A64Mnemonic::kLdrh},
        {"ldxrh", A64Mnemonic::kLdrh},
        {"str", A64Mnemonic::kStr},     {"stur", A64Mnemonic::kStr},
        {"strb", A64Mnemonic::kStrb},   {"sturb", A64Mnemonic::kStrb},
        {"strh", A64Mnemonic::kStrh},   {"sturh", A64Mnemonic::kStrh},
        {"stp", A64Mnemonic::kStp},
        {"stlr", A64Mnemonic::kStr},    {"stlrb", A64Mnemonic::kStrb},
        {"stlrh", A64Mnemonic::kStrh},
        {"csel", A64Mnemonic::kCsel},   {"csinc", A64Mnemonic::kCsinc},
        {"csinv", A64Mnemonic::kCsinv}, {"csneg", A64Mnemonic::kCsneg},
        {"cset", A64Mnemonic::kCset},   {"csetm", A64Mnemonic::kCsetm},
        {"cinc", A64Mnemonic::kCinc},   {"cinv", A64Mnemonic::kCinv},
        {"cneg", A64Mnemonic::kCneg},   {"ccmp", A64Mnemonic::kCcmp},
        {"ccmn", A64Mnemonic::kCcmn},
        {"b", A64Mnemonic::kB},         {"bl", A64Mnemonic::kBl},
        {"br", A64Mnemonic::kBr},       {"braa", A64Mnemonic::kBr},
        {"brab", A64Mnemonic::kBr},     {"blr", A64Mnemonic::kBlr},
        {"blraa", A64Mnemonic::kBlr},   {"blrab", A64Mnemonic::kBlr},
        {"ret", A64Mnemonic::kRet},     {"retaa", A64Mnemonic::kRet},
        {"retab", A64Mnemonic::kRet},
        {"cbz", A64Mnemonic::kCbz},     {"cbnz", A64Mnemonic::kCbnz},
        {"tbz", A64Mnemonic::kTbz},     {"tbnz", A64Mnemonic::kTbnz},
        // Instructions with no effect on any value the IR tracks. Pointer
        // authentication is modelled as identity: for well-formed code the
        // signature is invisible to program semantics, and treating paciasp and
        // autiasp as opaque would sever the link register's dataflow through the
        // prologue of every function in a modern Android library.
        {"nop", A64Mnemonic::kNoEffect},     {"hint", A64Mnemonic::kNoEffect},
        {"bti", A64Mnemonic::kNoEffect},     {"paciasp", A64Mnemonic::kNoEffect},
        {"pacibsp", A64Mnemonic::kNoEffect}, {"autiasp", A64Mnemonic::kNoEffect},
        {"autibsp", A64Mnemonic::kNoEffect}, {"dmb", A64Mnemonic::kNoEffect},
        {"dsb", A64Mnemonic::kNoEffect},     {"isb", A64Mnemonic::kNoEffect},
        {"paciaz", A64Mnemonic::kNoEffect},  {"autiaz", A64Mnemonic::kNoEffect},
        {"pacibz", A64Mnemonic::kNoEffect},  {"autibz", A64Mnemonic::kNoEffect},
        {"pacia1716", A64Mnemonic::kNoEffect}, {"autia1716", A64Mnemonic::kNoEffect},
        {"pacib1716", A64Mnemonic::kNoEffect}, {"autib1716", A64Mnemonic::kNoEffect},
        {"xpaclri", A64Mnemonic::kNoEffect}, {"yield", A64Mnemonic::kNoEffect},
        {"wfe", A64Mnemonic::kNoEffect},     {"wfi", A64Mnemonic::kNoEffect},
        {"sev", A64Mnemonic::kNoEffect},     {"sevl", A64Mnemonic::kNoEffect},
        {"csdb", A64Mnemonic::kNoEffect},
    };

    const auto found = kTable.find(key);
    return found == kTable.end() ? A64Mnemonic::kUnknown : found->second;
}

void Arm64Lifter::lift() {
    b_.setAddress(insn_.address);
    if (b_.asRelease09() && unmodelledInRelease09()) return b_.emitIntrinsic(u16(insn_.id));
    const std::string atomic(insn_.mnemonic);
    if(atomic=="dmb" || atomic=="dsb" || atomic=="isb") {b_.emit(MintOp::kMemoryFence,Varnode::invalid());return;}
    if(atomic=="brk" || atomic=="hlt" || atomic=="udf") {b_.emit(MintOp::kTrap,Varnode::invalid());return;}
    if(atomic.rfind("ldxr",0)==0 || atomic.rfind("ldaxr",0)==0 || atomic.rfind("stxr",0)==0 || atomic.rfind("stlxr",0)==0) { liftExclusive(atomic); return; }
    const bool acquire=atomic=="ldar"||atomic=="ldarb"||atomic=="ldarh";
    const bool release=atomic=="stlr"||atomic=="stlrb"||atomic=="stlrh";
    const bool exchange=atomic.rfind("swp",0)==0;
    const bool add=atomic.rfind("ldadd",0)==0;
    MintOp rmw=MintOp::kInvalid;
    if(atomic.rfind("ldclr",0)==0)rmw=MintOp::kAtomicAnd;
    else if(atomic.rfind("ldset",0)==0)rmw=MintOp::kAtomicOr;
    else if(atomic.rfind("ldeor",0)==0)rmw=MintOp::kAtomicXor;
    else if(atomic.rfind("ldsmin",0)==0)rmw=MintOp::kAtomicMinS;
    else if(atomic.rfind("ldsmax",0)==0)rmw=MintOp::kAtomicMaxS;
    else if(atomic.rfind("ldumin",0)==0)rmw=MintOp::kAtomicMinU;
    else if(atomic.rfind("ldumax",0)==0)rmw=MintOp::kAtomicMaxU;
    const bool compare=atomic.rfind("cas",0)==0 && atomic.rfind("casp",0)!=0;
    if(acquire||release||exchange||add||compare||rmw!=MintOp::kInvalid) {
        const unsigned mem=(acquire||release)?1:2;
        // Capstone marks CAS as writeback because Rs is read/write, not because
        // the memory base is updated. Atomic addressing has no post-index form.
        if(opCount()!=mem+1 || op(0).type!=AARCH64_OP_REG || op(mem).type!=AARCH64_OP_MEM || (mem==2&&op(1).type!=AARCH64_OP_REG) || op(mem).mem.disp!=0 || op(mem).mem.index!=AARCH64_REG_INVALID) {b_.emitIntrinsic(u16(insn_.id));return;}
        const u8 width=atomic.back()=='b'?1:atomic.back()=='h'?2:operationWidth();
        if(width!=1&&width!=2&&width!=4&&width!=8){b_.emitIntrinsic(u16(insn_.id));return;}
        const auto address=memoryAddress(op(mem),true);
        if(release){b_.emit(MintOp::kAtomicStore,Varnode::invalid(),address,b_.resize(readReg(op(0).reg,width),width,false));return;}
        const auto previous=b_.newTemp(width);
        if(acquire)b_.emit(MintOp::kAtomicLoad,previous,address);
        else if(compare)b_.emit(MintOp::kAtomicCompareExchange,previous,address,b_.resize(readReg(op(0).reg,width),width,false),b_.resize(readReg(op(1).reg,width),width,false));
        else {
            auto operand=b_.resize(readReg(op(0).reg,width),width,false);
            if(rmw==MintOp::kAtomicAnd)operand=b_.unary(MintOp::kNot,operand,width); // LDCLR stores old & ~Rs.
            b_.emit(rmw!=MintOp::kInvalid?rmw:exchange?MintOp::kAtomicExchange:MintOp::kAtomicAdd,previous,address,operand);
        }
        writeReg(op(compare||acquire?0:1).reg,previous);return;
    }

    // SIMD and scalar floating point share several mnemonics with the integer
    // forms. Route them before the integer switch so `add v0.4s, ...` cannot be
    // mistaken for a scalar add, while `fadd s0, ...` still gets its FP opcode.
    if (hasVectorOperand()) {
        liftVector();
        return;
    }
    if (isFloatingMnemonic() || hasScalarFpOperand()) {
        liftFloating();
        return;
    }

    const u8 width = operationWidth();

    switch (lookupMnemonic(insn_.mnemonic)) {
        // -- moves ---------------------------------------------------------
        case A64Mnemonic::kMov:
        case A64Mnemonic::kMovz:
            if (opCount() >= 2) {
                const Varnode value = readOperand(1, width);
                if (value.valid()) {
                    writeReg(op(0).reg, value);
                    break;
                }
            }
            b_.emitIntrinsic(u16(insn_.id));
            break;

        case A64Mnemonic::kMovn:
            if (opCount() >= 2) {
                const Varnode value = readOperand(1, width);
                if (value.valid()) {
                    writeReg(op(0).reg, b_.unary(MintOp::kNot, value, width));
                    break;
                }
            }
            b_.emitIntrinsic(u16(insn_.id));
            break;

        case A64Mnemonic::kMovk: {
            // Inserts a 16-bit field and leaves the rest of the register alone —
            // the one move that reads its own destination.
            if (opCount() < 2) {
                b_.emitIntrinsic(u16(insn_.id));
                break;
            }
            const unsigned shiftAmount =
                op(1).shift.type != AARCH64_SFT_INVALID ? op(1).shift.value : 0;
            // Both masks have to be narrowed to the operation width, or a 32-bit
            // movk would build a constant wider than the register it goes into.
            const u64 widthMask =
                width >= 8 ? ~u64(0) : ((u64(1) << (unsigned(width) * 8)) - 1);
            const u64 immediate =
                (static_cast<u64>(op(1).imm) << shiftAmount) & widthMask;
            const u64 clearMask = ~(u64(0xffff) << shiftAmount) & widthMask;
            const Varnode current = readReg(op(0).reg, width);
            const Varnode cleared =
                b_.binary(MintOp::kAnd, current, Varnode::constant(clearMask, width));
            writeReg(op(0).reg,
                     b_.binary(MintOp::kOr, cleared,
                               Varnode::constant(immediate & ~clearMask & widthMask,
                                                 width)));
            break;
        }

        case A64Mnemonic::kMvn: unaryOp(MintOp::kNot, false); break;

        // -- arithmetic ----------------------------------------------------
        case A64Mnemonic::kAdd: arithmetic(MintOp::kAdd, false, false); break;
        case A64Mnemonic::kAdds: arithmetic(MintOp::kAdd, true, false); break;
        case A64Mnemonic::kSub: arithmetic(MintOp::kSub, false, false); break;
        case A64Mnemonic::kSubs: arithmetic(MintOp::kSub, true, false); break;
        // The compare forms discard their result and exist purely for the flags.
        case A64Mnemonic::kCmp: arithmetic(MintOp::kSub, true, true); break;
        case A64Mnemonic::kCmn: arithmetic(MintOp::kAdd, true, true); break;
        case A64Mnemonic::kNeg: unaryOp(MintOp::kNeg, false); break;
        case A64Mnemonic::kNegs: unaryOp(MintOp::kNeg, true); break;

        // -- logic ---------------------------------------------------------
        case A64Mnemonic::kAnd: arithmetic(MintOp::kAnd, false, false); break;
        case A64Mnemonic::kAnds: arithmetic(MintOp::kAnd, true, false); break;
        case A64Mnemonic::kOrr: arithmetic(MintOp::kOr, false, false); break;
        case A64Mnemonic::kEor: arithmetic(MintOp::kXor, false, false); break;
        case A64Mnemonic::kTst: arithmetic(MintOp::kAnd, true, true); break;

        case A64Mnemonic::kBic:
        case A64Mnemonic::kBics:
        case A64Mnemonic::kOrn:
        case A64Mnemonic::kEon: {
            // The inverted-operand forms: the second source is complemented first.
            if (opCount() < 3) {
                b_.emitIntrinsic(u16(insn_.id));
                break;
            }
            const Varnode a = readOperand(1, width);
            const Varnode raw = readOperand(2, width);
            if (!a.valid() || !raw.valid()) {
                b_.emitIntrinsic(u16(insn_.id));
                break;
            }
            const A64Mnemonic which = lookupMnemonic(insn_.mnemonic);
            const Varnode inverted = b_.unary(MintOp::kNot, raw, width);
            const MintOp irOp = which == A64Mnemonic::kOrn
                                    ? MintOp::kOr
                                    : (which == A64Mnemonic::kEon ? MintOp::kXor
                                                                  : MintOp::kAnd);
            const Varnode result = b_.binary(irOp, a, inverted);
            writeReg(op(0).reg, result);
            if (which == A64Mnemonic::kBics) setFlagsLogical(result);
            break;
        }

        // -- shifts --------------------------------------------------------
        case A64Mnemonic::kLsl: shift(MintOp::kShl); break;
        case A64Mnemonic::kLsr: shift(MintOp::kShrU); break;
        case A64Mnemonic::kAsr: shift(MintOp::kShrS); break;
        case A64Mnemonic::kRor: shift(MintOp::kRotR); break;
        case A64Mnemonic::kExtr: {
            // Bits lsb and up of Rn:Rm. With lsb 0 nothing of Rn takes part.
            const Varnode high = opCount() == 4 ? readOperand(1, width) : Varnode::invalid();
            const Varnode low = opCount() == 4 ? readOperand(2, width) : Varnode::invalid();
            const u64 lsb = opCount() == 4 ? static_cast<u64>(op(3).imm) : 64;
            if (!high.valid() || !low.valid() || op(3).type != AARCH64_OP_IMM || lsb >= u64(width) * 8) {
                b_.emitIntrinsic(u16(insn_.id));
                break;
            }
            writeReg(op(0).reg, lsb == 0 ? low : b_.binary(MintOp::kOr,
                b_.binary(MintOp::kShrU, low, Varnode::constant(lsb, 1)),
                b_.binary(MintOp::kShl, high, Varnode::constant(u64(width) * 8 - lsb, 1))));
            break;
        }

        // -- multiply and divide -------------------------------------------
        case A64Mnemonic::kMul: multiplyAccumulate(false, false); break;
        case A64Mnemonic::kMadd: multiplyAccumulate(false, false); break;
        case A64Mnemonic::kMsub: multiplyAccumulate(true, false); break;
        case A64Mnemonic::kMneg: multiplyAccumulate(false, true); break;
        case A64Mnemonic::kSmull:
        case A64Mnemonic::kSmaddl: multiplyLong(true, false); break;
        case A64Mnemonic::kSmsubl: multiplyLong(true, true); break;
        case A64Mnemonic::kUmull:
        case A64Mnemonic::kUmaddl: multiplyLong(false, false); break;
        case A64Mnemonic::kUmsubl: multiplyLong(false, true); break;
        case A64Mnemonic::kSdiv: arithmetic(MintOp::kDivS, false, false); break;
        case A64Mnemonic::kUdiv: arithmetic(MintOp::kDivU, false, false); break;
        case A64Mnemonic::kAdc:  addWithCarry(false, false); break;
        case A64Mnemonic::kAdcs: addWithCarry(false, true);  break;
        case A64Mnemonic::kSbc:  addWithCarry(true,  false); break;
        case A64Mnemonic::kSbcs: addWithCarry(true,  true);  break;
        case A64Mnemonic::kUmulh: multiplyHigh(false); break;
        case A64Mnemonic::kSmulh: multiplyHigh(true); break;

        // -- bitfields -----------------------------------------------------
        //                     insert  signExtend  preserveDest
        case A64Mnemonic::kUbfx:  bitfield(false, false, false); break;
        case A64Mnemonic::kSbfx:  bitfield(false, true,  false); break;
        case A64Mnemonic::kUbfiz: bitfield(true,  false, false); break;
        case A64Mnemonic::kSbfiz: bitfield(true,  true,  false); break;
        case A64Mnemonic::kBfi:   bitfield(true,  false, true);  break;
        case A64Mnemonic::kBfxil: bitfield(false, false, true);  break;

        // -- extends and bit counting --------------------------------------
        case A64Mnemonic::kSxtb: extend(1, true); break;
        case A64Mnemonic::kSxth: extend(2, true); break;
        case A64Mnemonic::kSxtw: extend(4, true); break;
        case A64Mnemonic::kUxtb: extend(1, false); break;
        case A64Mnemonic::kUxth: extend(2, false); break;
        case A64Mnemonic::kClz: unaryOp(MintOp::kClz, false); break;
        case A64Mnemonic::kMrs:
            if (opCount() != 2 || op(1).type != AARCH64_OP_SYSREG || op(1).sysop.reg.sysreg != AARCH64_SYSREG_TPIDR_EL0) return b_.emitIntrinsic(u16(insn_.id));
            writeReg(op(0).reg, Varnode::reg(arm64::kTpidr, 8));
            break;
        case A64Mnemonic::kRbit: unaryOp(MintOp::kBitReverse, false); break;
        case A64Mnemonic::kRev: unaryOp(MintOp::kByteSwap, false); break;
        case A64Mnemonic::kRev16:
        case A64Mnemonic::kRev32: {
            // Bytes are reversed inside each halfword or word, not across the register.
            const Varnode source = opCount() == 2 ? readOperand(1, width) : Varnode::invalid();
            const bool words = lookupMnemonic(insn_.mnemonic) == A64Mnemonic::kRev32;
            if (!source.valid() || (words && width != 8)) {
                b_.emitIntrinsic(u16(insn_.id));
                break;
            }
            if (words) {
                writeReg(op(0).reg, b_.binary(MintOp::kRotR, b_.unary(MintOp::kByteSwap, source, 8),
                                              Varnode::constant(32, 1)));
                break;
            }
            const Varnode low = Varnode::constant(width == 8 ? 0x00ff00ff00ff00ffull : 0x00ff00ffull, width);
            const Varnode eight = Varnode::constant(8, 1);
            writeReg(op(0).reg, b_.binary(MintOp::kOr,
                b_.binary(MintOp::kAnd, b_.binary(MintOp::kShrU, source, eight), low),
                b_.binary(MintOp::kShl, b_.binary(MintOp::kAnd, source, low), eight)));
            break;
        }

        // -- addresses -----------------------------------------------------
        case A64Mnemonic::kAdr:
        case A64Mnemonic::kAdrp:
            // Capstone has already folded the program counter and the page shift
            // into the immediate, so this is just a constant move.
            if (opCount() >= 2) {
                writeReg(op(0).reg, Varnode::constant(static_cast<u64>(op(1).imm), 8));
            } else {
                b_.emitIntrinsic(u16(insn_.id));
            }
            break;

        // -- memory --------------------------------------------------------
        case A64Mnemonic::kLdr: loadStore(true, width, false); break;
        case A64Mnemonic::kLdrb: loadStore(true, 1, false); break;
        case A64Mnemonic::kLdrh: loadStore(true, 2, false); break;
        case A64Mnemonic::kLdrsb: loadStore(true, 1, true); break;
        case A64Mnemonic::kLdrsh: loadStore(true, 2, true); break;
        case A64Mnemonic::kLdrsw: loadStore(true, 4, true); break;
        case A64Mnemonic::kLdp: loadStore(true, width, false); break;
        case A64Mnemonic::kStr: loadStore(false, width, false); break;
        case A64Mnemonic::kStrb: loadStore(false, 1, false); break;
        case A64Mnemonic::kStrh: loadStore(false, 2, false); break;
        case A64Mnemonic::kStp: loadStore(false, width, false); break;

        // -- conditional selects -------------------------------------------
        case A64Mnemonic::kCsel: conditionalSelect(MintOp::kInvalid, false); break;
        case A64Mnemonic::kCsinc: conditionalSelect(MintOp::kAdd, false); break;
        case A64Mnemonic::kCsinv: conditionalSelect(MintOp::kNot, false); break;
        case A64Mnemonic::kCsneg: conditionalSelect(MintOp::kNeg, false); break;
        case A64Mnemonic::kCset: conditionalSelect(MintOp::kInvalid, false); break;
        case A64Mnemonic::kCsetm: conditionalSelect(MintOp::kInvalid, true); break;
        case A64Mnemonic::kCinc: conditionalUnary(MintOp::kAdd); break;
        case A64Mnemonic::kCinv: conditionalUnary(MintOp::kNot); break;
        case A64Mnemonic::kCneg: conditionalUnary(MintOp::kNeg); break;
        case A64Mnemonic::kCcmp: conditionalCompare(false); break;
        case A64Mnemonic::kCcmn: conditionalCompare(true); break;

        // -- control flow --------------------------------------------------
        case A64Mnemonic::kB: branch(); break;
        case A64Mnemonic::kBl: call(false); break;
        case A64Mnemonic::kBlr: call(true); break;
        case A64Mnemonic::kBr:
            b_.emit(MintOp::kBranchInd, Varnode::invalid(),
                    opCount() > 0 ? readReg(op(0).reg, 8) : zero(8));
            break;
        case A64Mnemonic::kRet:
            b_.emit(MintOp::kReturn, Varnode::invalid(),
                    opCount() > 0 ? readReg(op(0).reg, 8)
                                  : Varnode::reg(arm64::kXn(30), 8));
            break;
        case A64Mnemonic::kCbz: compareAndBranch(true); break;
        case A64Mnemonic::kCbnz: compareAndBranch(false); break;
        case A64Mnemonic::kTbz: testAndBranch(true); break;
        case A64Mnemonic::kTbnz: testAndBranch(false); break;

        case A64Mnemonic::kNoEffect:
            break;

        case A64Mnemonic::kUnknown:
        default:
            b_.emitIntrinsic(u16(insn_.id));
            break;
    }
}

}  // namespace

void liftAArch64(const cs_insn& insn, IrBuilder& builder) {
    if (insn.detail == nullptr) {
        builder.setAddress(insn.address);
        builder.emitIntrinsic(static_cast<u16>(insn.id));
        return;
    }
    Arm64Lifter lifter(insn, builder);
    lifter.lift();
}

}  // namespace mint
