#pragma once

// What the parts of the x86 front-end share. Includes Capstone, as lifter_internal.h does.

#include "mint/ir/lifter_internal.h"
#include "mint/ir/registers.h"

namespace mint::x86lift {

struct Operand {
    Varnode value;
    Varnode address;
    bool memory = false;
};

u8 wordSize(IrBuilder& builder);
Varnode zero(u8 size);
Varnode flag(u64 offset);
/// A boolean the other way round.
Varnode logicalNot(IrBuilder& builder, const Varnode& value);
/// A register gives a view of itself, no copy.
Operand readOperand(const cs_insn& insn, const cs_x86_op& operand, IrBuilder& builder);
Operand writeTarget(const cs_insn& insn, const cs_x86_op& operand, IrBuilder& builder);
void writeOperand(const cs_x86_op& operand, const Operand& destination, Varnode value, IrBuilder& builder);
/// Writes an implicit general-purpose destination. In 64-bit code four bytes clear the upper half.
void writeGpr(u64 offset, const Varnode& value, IrBuilder& builder);
/// ZF, SF and PF. When `preserve` is given and holds, they keep what they had.
void setCommonFlags(IrBuilder& builder, const Varnode& result, const Varnode& preserve = Varnode::invalid());
void setArithmeticFlags(IrBuilder& builder, MintOp operation, const Varnode& left, const Varnode& right, const Varnode& result);
/// Writes a flag that a zero count leaves alone. `preserve` is invalid for a constant count, `value` for an unknown flag.
void writeCountedFlag(IrBuilder& builder, u64 offset, const Varnode& preserve, Varnode value);
Varnode bitAt(IrBuilder& builder, const Varnode& value, const Varnode& index);
Varnode topBit(IrBuilder& builder, const Varnode& value, unsigned below = 0);

}  // namespace mint::x86lift

namespace mint {

/// The instructions that lifter_x86_rest.cpp has a model for. Returns false for all others and emits nothing then.
bool liftX86Rest(const cs_insn& insn, IrBuilder& builder);

/// Puts the known value of the direction flag into the instructions that read it. Every function starts with a clear one
/// and gets it back clear from a call.
void settleDirection(IrFunction* function);

}  // namespace mint
