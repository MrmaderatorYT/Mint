#include "mint/decompile/expr_builder.h"

#include <algorithm>
#include <cstdio>

#include "mint/ir/ir_op.h"
#include "mint/ir/registers.h"

namespace {
/// C has no `uint128_t`; the compiler builtin is the only spelling for the width a
/// vector register occupies.
std::string unsignedType(unsigned bytes) {
    return bytes == 16 ? "__uint128_t" : "uint" + std::to_string(bytes * 8) + "_t";
}

std::string signedType(unsigned bytes) {
    return bytes == 16 ? "__int128_t" : "int" + std::to_string(bytes * 8) + "_t";
}

std::string unsignedCast(unsigned bytes, const std::string& expression) {
    return "((" + unsignedType(bytes) + ")" + expression + ")";
}
}  // namespace

namespace mint {
namespace {

const char* symbol(MintOp op) {
    switch (op) {
        case MintOp::kAdd: return "+"; case MintOp::kSub: return "-"; case MintOp::kMul: return "*";
        case MintOp::kAnd: return "&"; case MintOp::kOr: return "|"; case MintOp::kXor: return "^";
        case MintOp::kShl: return "<<"; case MintOp::kShrU: return ">>";
        case MintOp::kEqual: return "=="; case MintOp::kNotEqual: return "!=";
        case MintOp::kLessU: case MintOp::kLessS: return "<";
        case MintOp::kLessEqU: case MintOp::kLessEqS: return "<=";
        default: return nullptr;
    }
}

bool isComparison(MintOp op) {
    return op == MintOp::kEqual || op == MintOp::kNotEqual ||
           op == MintOp::kLessU || op == MintOp::kLessS ||
           op == MintOp::kLessEqU || op == MintOp::kLessEqS;
}

/// Operations whose value depends only on their operands, and which can therefore be
/// moved to the point of use without changing what the program computes.
bool isPure(MintOp op) {
    if (isAtomicMemory(op)) return false;
    switch (op) {
        case MintOp::kLoad:
        case MintOp::kStore:
        case MintOp::kCall:
        case MintOp::kCallInd:
        case MintOp::kIntrinsic:
        case MintOp::kUndefined:
        case MintOp::kAtomicLoad:case MintOp::kAtomicStore:case MintOp::kAtomicExchange:case MintOp::kAtomicAdd:case MintOp::kAtomicCompareExchange:
        case MintOp::kVectorLoad:case MintOp::kVectorStore:
            return false;
        default:
            return !isTerminator(op);
    }
}

bool writesX86Flag(const SsaFunction& function, const SsaInsn& insn) {
    if (insn.op != MintOp::kSelect || insn.dest >= function.values.size()) return false;
    const auto& storage = function.values[insn.dest].storage;
    if (!storage.isRegister()) return false;
    switch (storage.offset) {
        case x86::kFlagAf: case x86::kFlagCf: case x86::kFlagOf:
        case x86::kFlagPf: case x86::kFlagSf: case x86::kFlagZf:
            return true;
        default: return false;
    }
}

}  // namespace

ExprBuilder::ExprBuilder(const SsaFunction& function) : function_(function) {
    if (function.arch != Arch::kX86_64 && function.arch != Arch::kX86_32) return;
    if (std::none_of(function.insns.begin(), function.insns.end(),
                     [&](const SsaInsn& insn) { return writesX86Flag(function, insn); })) return;

    // A shift preserves the prior flags on a zero count, which can create
    // chains of conditional flag defs. Syntactic use counts alone can emit an
    // earlier member of a chain whose final value is never observed.
    liveFlagInputs_.resize(function.values.size());
    std::vector<SsaId> pending;
    const auto mark = [&](SsaId id) {
        if (id >= liveFlagInputs_.size() || liveFlagInputs_[id]) return;
        liveFlagInputs_[id] = true;
        pending.push_back(id);
    };
    const auto markOperands = [&](const SsaInsn& insn) {
        for (SsaId id : insn.use) mark(id);
        for (SsaId id : insn.tailInputs) mark(id);
    };
    for (const SsaInsn& insn : function.insns) {
        if (!insn.dead && insn.op != MintOp::kUndefined && !isPure(insn.op))
            markOperands(insn);
    }
    for (const auto& returned : function.returnValues) mark(returned.second);
    for (const auto& returned : function.abiReturnValues) mark(returned.value);
    while (!pending.empty()) {
        const SsaValue& value = function.values[pending.back()];
        pending.pop_back();
        if (value.def == SsaDef::kInsn && value.defIndex < function.insns.size()) {
            markOperands(function.insns[value.defIndex]);
        } else if (value.def == SsaDef::kPhi && value.defIndex < function.phis.size()) {
            for (SsaId id : function.phis[value.defIndex].args) mark(id);
        }
    }
}

std::string ExprBuilder::name(SsaId id) const {
    if (id == kNoValue || id >= function_.values.size()) return "?";
    const auto override = names_.find(id);
    if (override != names_.end()) return override->second;
    const SsaValue& v = function_.values[id];
    if (v.def == SsaDef::kConstant) {
        char buffer[32];
        std::snprintf(buffer, sizeof(buffer), "0x%llx",
                      static_cast<unsigned long long>(v.storage.offset));
        return buffer;
    }
    if (v.def == SsaDef::kEntry) {
        // An incoming value is worth naming after the register it arrived in: `in_x30`
        // says "the caller's link register", where a bare offset says nothing.
        if (v.storage.space == Space::kRegister) {
            return "in_" + registerName(function_.arch, v.storage.offset, v.storage.size);
        }
        return "in_" + std::to_string(v.storage.offset);
    }
    return "v" + std::to_string(id);
}

bool ExprBuilder::needsStatement(SsaId id) const {
    if (id == kNoValue || id >= function_.values.size()) return false;
    const SsaValue& v = function_.values[id];
    if (v.def != SsaDef::kInsn) return false;
    if (v.uses == 0) return false;
    if (v.defIndex >= function_.insns.size()) return false;
    const SsaInsn& definition = function_.insns[v.defIndex];
    const MintOp op = definition.op;
    if (!liveFlagInputs_.empty() && !liveFlagInputs_[id] && writesX86Flag(function_, definition)) {
        return false;
    }
    // One use can inline its unknown value. This also avoids printing an
    // unknown input to a pure expression whose result is never rendered.
    return materialized_.count(id) || v.uses > 1 || (op != MintOp::kUndefined && !isPure(op));
}

std::string ExprBuilder::value(SsaId id) {
    if (id == kNoValue || id >= function_.values.size()) return "/*invalid*/0";
    const SsaValue& v = function_.values[id];
    if (v.def == SsaDef::kConstant || v.def == SsaDef::kEntry || v.def == SsaDef::kPhi) {
        // Machine address arithmetic counts bytes, not C pointed-to elements.
        if(numericPointers_.count(id))return "((uintptr_t)"+name(id)+")";
        return name(id);
    }
    if (needsStatement(id)) return numericPointers_.count(id) ? "((uintptr_t)"+name(id)+")" : name(id);
    // A cycle can only be reached through a phi, which is handled above, but the guard
    // stays: emitting an expression that contains itself would hang rather than fail.
    if (!visiting_.insert(id).second) return name(id);
    std::string result = name(id);
    if (v.def == SsaDef::kInsn && v.defIndex < function_.insns.size()) {
        result = operation(function_.insns[v.defIndex]);
    }
    visiting_.erase(id);
    return result;
}

std::string ExprBuilder::operation(const SsaInsn& insn) {
    if (insn.op == MintOp::kUndefined) {
        renderedUndefinedValues_.push_back(insn.address);
        return "op_undefined()";
    }
    const std::string a = value(insn.use[0]);
    const std::string b = value(insn.use[1]);
    const std::string c = value(insn.use[2]);
    if (insn.op == MintOp::kCopy) return a;
    const u8 width = valueWidth(insn.dest);
    // Integer promotions otherwise evaluate an inlined 8/16-bit result as
    // signed int. Evaluate in an unsigned type and retain the machine width at
    // the result, even when no declaration stands between this op and its use.
    const u8 evalWidth = std::max<u8>(width, 4);
    const auto integerResult = [&](const std::string& expression) {
        return width == evalWidth ? expression : unsignedCast(width, expression);
    };
    if (insn.op == MintOp::kNeg || insn.op == MintOp::kNot) {
        const char operation = insn.op == MintOp::kNeg ? '-' : '~';
        return integerResult("(" + std::string(1, operation) + unsignedCast(evalWidth, a) + ")");
    }
    if (insn.op == MintOp::kLoad) {
        // A recovered field reads as itself; the cast and the arithmetic are what
        // the field name replaces.
        const std::string field = fieldAccess(insn.use[0]);
        if (!field.empty()) return field;
        return "*(" + unsignedType(width) + "*)" + a;
    }
    if(insn.op==MintOp::kAtomicLoad)return "__atomic_load_n(("+unsignedType(valueWidth(insn.dest))+"*)(uintptr_t)("+a+"), __ATOMIC_ACQUIRE)";
    if(insn.op==MintOp::kAtomicAnd || insn.op==MintOp::kAtomicOr || insn.op==MintOp::kAtomicXor) {
        const auto operation=insn.op==MintOp::kAtomicAnd?"and":insn.op==MintOp::kAtomicOr?"or":"xor";
        return std::string("__atomic_fetch_")+operation+"(("+unsignedType(valueWidth(insn.dest))+"*)(uintptr_t)("+a+"), "+b+", __ATOMIC_SEQ_CST)";
    }
    if(insn.op==MintOp::kAtomicExchange || insn.op==MintOp::kAtomicAdd)return std::string(insn.op==MintOp::kAtomicExchange?"__atomic_exchange_n((":"__atomic_fetch_add((")+unsignedType(valueWidth(insn.dest))+"*)(uintptr_t)("+a+"), "+b+", __ATOMIC_SEQ_CST)";
    if (insn.op == MintOp::kSelect) {
        return "(" + a + " ? " + unsignedCast(width, b) + " : " + unsignedCast(width, c) + ")";
    }
    // Shift counts are reduced modulo the destination bit width before the C
    // shift. Every lifter already masks, but raw IR and plugin-built IR do not
    // have to, and a C shift with an unreduced count is undefined for the host.
    const std::string maskedCount = "(" + b + " & " + std::to_string(width * 8 - 1) + ")";
    if (insn.op == MintOp::kShrS) {
        // The opcode interprets these bits as signed even if the ABI argument
        // or temporary is unsigned. The result returns to the same bit width.
        return "((" + unsignedType(width) + ")((" + signedType(width) + ")" + a + " >> " +
               maskedCount + "))";
    }
    if (insn.op == MintOp::kLessS || insn.op == MintOp::kLessEqS) {
        const std::string cast = "(" + signedType(valueWidth(insn.use[0])) + ")";
        return "(" + cast + a + " " + symbol(insn.op) + " " + cast + b + ")";
    }
    // Division and remainder are written in C rather than kept as helpers: the
    // helper name alone made the emitted unit fail to compile. The host traps
    // where the machine traps — a zero divisor, and INT_MIN / -1 for the signed
    // forms — and nothing here invents a result for those.
    if (insn.op == MintOp::kDivU || insn.op == MintOp::kRemU) {
        return integerResult("(" + unsignedCast(evalWidth, a) + " " +
                             (insn.op == MintOp::kDivU ? "/" : "%") + " " +
                             unsignedCast(evalWidth, b) + ")");
    }
    if (insn.op == MintOp::kDivS || insn.op == MintOp::kRemS) {
        // Sign-extend each operand from its own width first: the operand type is
        // unsigned, so a plain cast would read 0xFF as 255, not -1.
        const auto signedOperand = [&](const std::string& text, SsaId id) {
            return "((" + signedType(evalWidth) + ")(" + signedType(valueWidth(id)) + ")" +
                   text + ")";
        };
        return integerResult("(" + signedOperand(a, insn.use[0]) + " " +
                             (insn.op == MintOp::kDivS ? "/" : "%") + " " +
                             signedOperand(b, insn.use[1]) + ")");
    }
    if (insn.op == MintOp::kDivWideU || insn.op == MintOp::kRemWideU ||
        insn.op == MintOp::kDivWideS || insn.op == MintOp::kRemWideS) {
        // Wide divide: the dividend is the (high:low) pair, twice the destination
        // width, so only a doubled host type holds it. The quotient keeps the
        // destination width; a target that raises #DE when it does not fit is
        // still a host truncation here, never a silently widened value.
        const bool signedWide = insn.op == MintOp::kDivWideS || insn.op == MintOp::kRemWideS;
        const bool remainder = insn.op == MintOp::kRemWideU || insn.op == MintOp::kRemWideS;
        const std::string wide = signedWide ? "__int128" : "unsigned __int128";
        const std::string narrow = signedWide ? signedType(width) : unsignedType(width);
        // Concatenate in the unsigned doubled type first: shifting a negative
        // signed value is implementation-defined in C. A signed dividend is then
        // sign-extended from twice the width by subtracting 2^bits where the sign
        // bit is set, which keeps the conversion value-preserving.
        const std::string concatenated = "((((unsigned __int128)" + unsignedCast(width, b) +
            " << " + std::to_string(unsigned(width) * 8) + ") | (unsigned __int128)" +
            unsignedCast(width, a) + "))";
        const unsigned bits = unsigned(width) * 16;
        const std::string dividend = !signedWide || bits == 128
            ? (signedWide ? "((__int128)" + concatenated + ")" : concatenated)
            : "((__int128)" + concatenated + " - (__int128)(((unsigned __int128)" + concatenated +
              " >> " + std::to_string(bits - 1) + ") & 1) * (__int128)(((unsigned __int128)1) << " +
              std::to_string(bits) + "))";
        const std::string quotient = "(" + dividend + (remainder ? " % " : " / ") + "(" + wide +
            ")(" + narrow + ")" + unsignedCast(width, c) + ")";
        return unsignedCast(width, quotient);
    }
    if (insn.op == MintOp::kSignExt) {
        // SSA stores bits. Only the conversion reads the source as signed.
        return unsignedCast(width, "(" + signedType(valueWidth(insn.use[0])) + ")" + a);
    }
    if (insn.op == MintOp::kZeroExt || insn.op == MintOp::kTrunc) {
        return unsignedCast(width, a);
    }
    if (const char* op = symbol(insn.op)) {
        if (isComparison(insn.op)) {
            const u8 operandWidth = valueWidth(insn.use[0]);
            return "(" + unsignedCast(operandWidth, a) + " " + op + " " +
                   unsignedCast(operandWidth, b) + ")";
        }
        if (insn.op == MintOp::kShl || insn.op == MintOp::kShrU) {
            return integerResult("(" + unsignedCast(evalWidth, a) + " " + op + " " +
                                 maskedCount + ")");
        }
        return integerResult("(" + unsignedCast(evalWidth, a) + " " + op + " " +
                             unsignedCast(evalWidth, b) + ")");
    }
    if (insn.op == MintOp::kCall || insn.op == MintOp::kCallInd) return "call(" + a + ")";

    // Everything with no operator spelling — carry and overflow tests, rotates,
    // count-leading-zeros, the multiply-high pair — becomes a named helper rather
    // than a bare identifier. Returning the destination's name here was silently
    // producing C that referenced a variable nothing declared or assigned.
    std::string call = "op_" + std::string(opName(insn.op)) + "(";
    const unsigned arity = opInfo(insn.op).sources;
    for (unsigned slot = 0; slot < arity; ++slot) {
        if (slot != 0) call += ", ";
        call += slot == 0 ? a : (slot == 1 ? b : c);
    }
    return call + ")";
}

u8 ExprBuilder::valueWidth(SsaId id) const {
    if (id == kNoValue || id >= function_.values.size()) return 8;
    return function_.values[id].storage.size;
}

std::string ExprBuilder::instruction(const SsaInsn& insn) { return operation(insn); }

}  // namespace mint
