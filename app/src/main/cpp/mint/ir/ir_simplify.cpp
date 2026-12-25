#include "mint/ir/ir_simplify.h"

#include <algorithm>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "mint/ir/registers.h"

namespace mint {
namespace {

u64 maskFor(u8 size) {
    if (size >= 8) return ~u64(0);
    return (u64(1) << (unsigned(size) * 8)) - 1;
}

u64 signExtend(u64 value, u8 size) {
    if (size >= 8) return value;
    const u64 mask = maskFor(size);
    const u64 sign = u64(1) << (unsigned(size) * 8 - 1);
    value &= mask;
    return (value & sign) != 0 ? value | ~mask : value;
}

bool fold(const IrInsn& input, Varnode* result) {
    const Varnode& a = input.a;
    const Varnode& b = input.b;
    // Varnode constants carry only a 64-bit payload. A folded 128-bit NOT,
    // signed extend or arithmetic result cannot retain its upper half.
    if (input.dest.size == 0 || input.dest.size>8 || !a.isConstant()) return false;
    const unsigned sources = opInfo(input.op).sources;
    if (input.op == MintOp::kSelect) {
        if (!b.isConstant()) return false;
        *result = (a.offset != 0 ? b : input.c);
        return result->valid();
    }
    if (sources >= 2 && !b.isConstant()) return false;
    u64 value = 0;
    if (!foldConstants(input.op, input.dest.size, a.size, a.offset, sources >= 2 ? b.offset : 0, &value)) return false;
    *result = Varnode::constant(value, input.dest.size);
    return true;
}

}  // namespace

bool foldConstants(MintOp op, u8 size, u8 operandSize, u64 a, u64 b, u64* result) {
    if (size == 0 || size > 8) return false;
    switch (op) {
        case MintOp::kCopy: case MintOp::kZeroExt: case MintOp::kTrunc: *result = a & maskFor(size); return true;
        case MintOp::kSignExt: *result = signExtend(a, operandSize) & maskFor(size); return true;
        default: break;
    }
    const bool flag=op==MintOp::kCarryAdd||op==MintOp::kBorrowSub||op==MintOp::kOverflowAdd||op==MintOp::kOverflowSub;
    const bool comparison=flag||op==MintOp::kEqual||op==MintOp::kNotEqual||op==MintOp::kLessU||op==MintOp::kLessS||op==MintOp::kLessEqU||op==MintOp::kLessEqS;
    if(comparison && operandSize>8)return false;
    const u64 widthMask = maskFor(comparison?operandSize:size);
    const u64 av = a & widthMask;
    const u64 bv = b & widthMask;
    u64 value = 0;
    switch (op) {
        case MintOp::kAdd: value = av + bv; break;
        case MintOp::kSub: value = av - bv; break;
        case MintOp::kMul: value = av * bv; break;
        case MintOp::kAnd: value = av & bv; break;
        case MintOp::kOr: value = av | bv; break;
        case MintOp::kXor: value = av ^ bv; break;
        case MintOp::kNeg: value = 0 - av; break;
        case MintOp::kNot: value = ~av; break;
        // The count is reduced modulo the operand bit width first, exactly like
        // the interpreter and the C emitter. Lifters already hand in a masked
        // count, but raw IR and plugins may not, and a count above the width is
        // where the three implementations used to drift apart (and where the C
        // shift itself is undefined).
        case MintOp::kShl: value = av << (bv & (unsigned(size) * 8 - 1)); break;
        case MintOp::kShrU: value = av >> (bv & (unsigned(size) * 8 - 1)); break;
        case MintOp::kShrS:
            value = static_cast<u64>(static_cast<i64>(signExtend(av, size)) >>
                                     (bv & (unsigned(size) * 8 - 1)));
            break;
        case MintOp::kEqual: value = av == bv; break;
        case MintOp::kNotEqual: value = av != bv; break;
        case MintOp::kLessU: value = av < bv; break;
        case MintOp::kLessS: value = static_cast<i64>(signExtend(av, operandSize)) < static_cast<i64>(signExtend(bv, operandSize)); break;
        case MintOp::kLessEqU: value = av <= bv; break;
        case MintOp::kLessEqS: value = static_cast<i64>(signExtend(av, operandSize)) <= static_cast<i64>(signExtend(bv, operandSize)); break;
        case MintOp::kBorrowSub: value = av < bv; break;
        case MintOp::kCarryAdd: value = ((av + bv) & widthMask) < av; break;
        // The operands of a sum have one sign and the sum the other. A difference overflows the other way round.
        case MintOp::kOverflowAdd: value = signExtend((av ^ (av + bv)) & (bv ^ (av + bv)), operandSize) >> 63; break;
        case MintOp::kOverflowSub: value = signExtend((av ^ bv) & (av ^ (av - bv)), operandSize) >> 63; break;
        default: return false;
    }
    *result = value & maskFor(size);
    return true;
}

Status simplifyIr(IrFunction* function, IrSimplifyStats* stats) {
    if (function == nullptr) {
        return Status::error(ErrorCode::kInternalError, "no IR to simplify");
    }
    if (stats != nullptr) *stats = {};
    {
        // Revalidating the input keeps the pass self-contained for direct callers,
        // and the output revalidation below is what makes an optimizer defect the
        // optimizer's failure instead of the SSA builder's.
        const auto problems = function->verify();
        if (!problems.empty()) {
            return Status::error(ErrorCode::kBadFormat,
                                 "cannot simplify invalid IR: " + problems.front());
        }
    }

    for (IrInsn& insn : function->insns) {
        Varnode folded;
        if (fold(insn, &folded)) {
            insn.op = MintOp::kCopy;
            insn.a = folded;
            insn.b = Varnode::invalid();
            insn.c = Varnode::invalid();
            if (stats != nullptr) ++stats->constantsFolded;
        }
    }

    // This is intentionally a global may-use check, not an unsound flat-list
    // reaching-definition approximation. It removes values no later operation can
    // observe while retaining overwritten writes whose alias may be used on another
    // CFG path.
    // Machine RET operands describe the return address, not the ABI result.
    // SSA records the reaching x0/rax result later; removing its definition here
    // would erase the only evidence that a native leaf returns a value at all.
    Varnode nativeResult = Varnode::invalid();
    if (function->arch == Arch::kAArch64) nativeResult = Varnode::reg(arm64::kXn(0), 8);
    else if (function->arch == Arch::kX86_64) nativeResult = Varnode::reg(x86::kRax, 8);
    else if(function->arch==Arch::kX86_32)nativeResult=Varnode::reg(x86::kRax,4);
    else if(function->arch==Arch::kArm32 || function->arch==Arch::kThumb)nativeResult=Varnode::reg(arm32::kRn(0),4);
    else if(function->arch==Arch::kRiscV32 || function->arch==Arch::kRiscV64)nativeResult=Varnode::reg(riscv::kXn(10),function->arch==Arch::kRiscV32?4:8);
    const auto nativeResults=abiResultRegisters(function->arch);
    const bool hasNativeReturn = !nativeResults.empty() &&
        std::any_of(function->insns.begin(), function->insns.end(),
                    [](const IrInsn& insn) { return insn.op == MintOp::kReturn; });
    // Machine calls do not enumerate every physical input register as an IR
    // operand. A verified callee body, prototype or ABI reconstruction may
    // observe those registers later. Keep their definitions until those hidden
    // uses can be represented explicitly; a plain operand may-use scan cannot
    // prove such writes dead, even if a register is overwritten after the call.
    // An intrinsic can also read a register even though the lifter cannot
    // name that read. Preserve physical register writes around it.
    //
    // The question asked is the opcode's `registerRead`, not "is it an
    // intrinsic": an opcode whose row says it reads registers implicitly gets the
    // same treatment, and one with an undescribed row is read as unknown by
    // hasSideEffect() anyway (see readsImplicitState, ir_op.h).
    const bool hasImplicitRegisterRead = std::any_of(function->insns.begin(), function->insns.end(),
        [](const IrInsn& insn) { return readsImplicitState(insn.op); });
    // Which operation reads each storage byte: its index, or kSeveral. One pass over
    // the operands keeps this linear in the size of the function.
    constexpr size_t kSeveral = ~size_t{0};
    std::unordered_map<u64, size_t> readers;
    const auto byteKey = [](const Varnode& value, u64 offset) {
        return (static_cast<u64>(value.space) << 56) ^ offset;
    };
    for (size_t j = 0; j < function->insns.size(); ++j)
        for (unsigned slot = 0; slot < 3+function->insns[j].callInputs.size(); ++slot) {
            const Varnode& source = function->insns[j].source(slot);
            if (!source.isRegister() && !source.isTemp()) continue;
            for (u64 byte = 0; byte < source.size; ++byte) {
                const auto [entry, added] = readers.emplace(byteKey(source, source.offset + byte), j);
                if (!added && entry->second != j) entry->second = kSeveral;
            }
        }
    std::vector<u8> removed(function->insns.size(), 0);
    for (size_t i = 0; i < function->insns.size(); ++i) {
        IrInsn& insn = function->insns[i];
        if (!insn.dest.valid() || hasSideEffect(insn.op)) continue;
        bool used=(hasImplicitRegisterRead && insn.dest.isRegister()) || controlsLater(function->arch, insn.dest) ||
            (hasNativeReturn && std::any_of(nativeResults.begin(),nativeResults.end(),[&](const auto& result){return insn.dest.overlaps(result);}));
        for (u64 byte = 0; byte < insn.dest.size && !used; ++byte) {
            const auto reader = readers.find(byteKey(insn.dest, insn.dest.offset + byte));
            used = reader != readers.end() && reader->second != i;
        }
        if (!used) {
            removed[i] = 1;
            if (stats != nullptr) ++stats->deadWritesRemoved;
        }
    }

    if (std::find(removed.begin(), removed.end(), u8(1)) != removed.end()) {
        std::vector<IrInsn> simplified;
        simplified.reserve(function->insns.size());
        // Rebuild with the original block ranges retained in a side vector.
        std::vector<std::pair<u32, u32>> ranges;
        ranges.reserve(function->blocks.size());
        for (const IrBlock& block : function->blocks) ranges.push_back({block.firstInsn, block.insnCount});
        if (function->blocks.empty()) {
            for (u32 index = 0; index < function->insns.size(); ++index) {
                if (removed[index] == 0) simplified.push_back(function->insns[index]);
            }
        }
        for (size_t bi = 0; bi < function->blocks.size(); ++bi) {
            IrBlock& block = function->blocks[bi];
            const u32 oldStart = ranges[bi].first;
            const u32 oldCount = ranges[bi].second;
            block.firstInsn = static_cast<u32>(simplified.size());
            for (u32 j = 0; j < oldCount; ++j) {
                const u32 oldIndex = oldStart + j;
                if (oldIndex < removed.size() && removed[oldIndex] != 0) continue;
                simplified.push_back(function->insns[oldIndex]);
            }
            block.insnCount = static_cast<u32>(simplified.size()) - block.firstInsn;
        }
        function->insns = std::move(simplified);
    }
    {
        const auto problems = function->verify();
        if (!problems.empty()) {
            return Status::error(ErrorCode::kBadFormat,
                                 "IR simplification produced invalid IR: " + problems.front());
        }
    }
    return Status::success();
}

Status simplifySsa(SsaFunction* function, SsaSimplifyStats* stats) {
    if (function == nullptr) {
        return Status::error(ErrorCode::kInternalError, "no SSA to simplify");
    }
    if (stats != nullptr) *stats = {};
    const std::vector<std::string> problems = function->verify();
    if (!problems.empty()) {
        return Status::error(ErrorCode::kBadFormat,
                             "cannot simplify invalid SSA: " + problems.front());
    }

    std::vector<SsaId> parent(function->values.size());
    for (SsaId i = 0; i < parent.size(); ++i) parent[i] = i;
    // A register write is not always visible through an operand scan when an
    // opaque instruction can read the register itself. Which opcodes those are is
    // read from the effect table rather than listed here: an undescribed opcode
    // also counts, because `readsImplicitState` treats unknown as may.
    const bool hasOpaqueRegisterRead = std::any_of(function->insns.begin(), function->insns.end(),
        [](const SsaInsn& insn) { return !insn.dead && readsImplicitState(insn.op); });
    auto find = [&](SsaId id) {
        if (id == kNoValue || id >= parent.size()) return id;
        SsaId root = id;
        while (parent[root] != root) root = parent[root];
        while (parent[id] != id) {
            const SsaId next = parent[id];
            parent[id] = root;
            id = next;
        }
        return root;
    };

    for (SsaInsn& insn : function->insns) {
        if (insn.op == MintOp::kCopy && insn.dest != kNoValue && insn.use[0] != kNoValue) {
            parent[insn.dest] = find(insn.use[0]);
            const Varnode& storage = function->values[insn.dest].storage;
            insn.dead = (!hasOpaqueRegisterRead || !storage.isRegister()) && !controlsLater(function->arch, storage);
            if (stats != nullptr) ++stats->copiesPropagated;
        }
    }
    for (SsaPhi& phi : function->phis) {
        if (phi.dead || phi.dest == kNoValue) continue;
        SsaId replacement = kNoValue;
        bool same = true;
        for (SsaId argument : phi.args) {
            const SsaId canonical = find(argument);
            if (canonical == phi.dest) continue;
            if (replacement == kNoValue) replacement = canonical;
            if (replacement != canonical) {
                same = false;
                break;
            }
        }
        if (same && replacement != kNoValue) {
            parent[phi.dest] = find(replacement);
            phi.dead = true;
            if (stats != nullptr) ++stats->trivialPhisRemoved;
        }
    }
    for (SsaInsn& insn : function->insns) {
        for (SsaId& use : insn.use) use = find(use);
        for(auto& use:insn.callInputs)use=find(use);
    }
    for (SsaPhi& phi : function->phis) {
        for (SsaId& argument : phi.args) argument = find(argument);
    }

    // Copy propagation rewrote operands to their canonical values; the recorded
    // return values are operands too, in every sense that matters, so they have to
    // follow. And a returned value counts as used even though no instruction names
    // it — the caller reads it — or elimination would delete the one definition the
    // function exists to produce.
    for (auto& entry : function->returnValues) entry.second = find(entry.second);
    for(auto& entry:function->abiReturnValues)entry.value=find(entry.value);

    std::vector<u32> uses(function->values.size(), 0);
    for (const auto& entry : function->returnValues) {
        if (entry.second != kNoValue && entry.second < uses.size()) ++uses[entry.second];
    }
    for(const auto& entry:function->abiReturnValues)if(entry.value<uses.size())++uses[entry.value];
    for (const SsaInsn& insn : function->insns) {
        for (SsaId use : insn.use) {
            if (use != kNoValue) ++uses[use];
        }
        for(auto use:insn.callInputs)if(use<uses.size())++uses[use];
    }
    for (const SsaPhi& phi : function->phis) {
        for (SsaId argument : phi.args) {
            if (argument != kNoValue) ++uses[argument];
        }
    }
    for (SsaId id = 0; id < function->values.size(); ++id) {
        function->values[id].uses = uses[id];
        if (uses[id] == 0 && function->values[id].def == SsaDef::kInsn) {
            const Varnode& storage = function->values[id].storage;
            if ((hasOpaqueRegisterRead && storage.isRegister()) || controlsLater(function->arch, storage)) continue;
            const u32 index = function->values[id].defIndex;
            if (index < function->insns.size() && !hasSideEffect(function->insns[index].op)) {
                if (!function->insns[index].dead) {
                    function->insns[index].dead = true;
                    if (stats != nullptr) ++stats->deadInstructionsRemoved;
                }
            }
        }
    }
    // Copy propagation rewrites operands, so the dominance invariant has to be
    // re-proved rather than assumed: a folded alias that lands in a sibling block
    // is exactly the kind of defect that only shows up much later, in emission.
    {
        const std::vector<std::string> problems = function->verify();
        if (!problems.empty()) {
            return Status::error(ErrorCode::kBadFormat,
                                 "SSA simplification produced invalid SSA: " + problems.front());
        }
    }
    return Status::success();
}

}  // namespace mint
