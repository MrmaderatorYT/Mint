#include "mint/ir/lifter_dalvik.h"

#include <map>
#include <set>

#include "mint/ir/registers.h"
#include "mint/loader/dex_code.h"

namespace mint {
namespace {

constexpr size_t kMostCases = 256;  // A switch with more ways stays an instruction without a model.

/// One method. A register has 64 bits here. A number of 32 bits leaves zeros above it, as in the registers of AArch64, and
/// `long` and `double` use the first register of their pair.
class DalvikLifter {
public:
    DalvikLifter(const DexMethod& method, IrFunction* out) : method_(method), out_(out), b_(out) {}

    Status run();

private:
    struct Block {
        u32 start = 0, id = 0;
        std::vector<std::pair<i32, u32>> cases;  // The ways out of the switch at its end.
    };

    Address at(u32 unit) const { return dexCodeAddress(method_.index, unit); }
    static Varnode slot(u32 index) { return Varnode::reg(u64(index) * 8, 8); }
    static Varnode number(u64 value, u8 size) { return Varnode::constant(size == 4 ? value & 0xffffffffu : value, size); }
    Varnode read(u32 index, u8 size) { return size == 8 ? slot(index) : b_.resize(slot(index), size, false); }
    void write(u32 index, const Varnode& value) { b_.assign(slot(index), b_.resize(value, 8, false)); }

    bool isStart(i64 unit) const { return unit >= 0 && unit <= UINT32_MAX && instructions_.count(static_cast<u32>(unit)) != 0; }
    Status findBlocks();
    void lift(const DexInstruction& i);
    void withoutModel(const DexInstruction& i);
    bool arithmetic(const DexInstruction& i);
    void calculate(unsigned kind, u8 size, u32 to, const Varnode& left, const Varnode& right);
    void compare(const DexInstruction& i);
    void branch(const Varnode& condition, u32 target, IrBlock* block);
    void leadTo(u32 unit, IrBlock* block) { block->successors.push_back(blocks_.at(unit).id); }

    const DexMethod& method_;
    IrFunction* out_;
    IrBuilder b_;
    std::map<u32, DexInstruction> instructions_;  // By the unit where they start.
    std::map<u32, Block> blocks_;
};

Status DalvikLifter::findBlocks() {
    const std::vector<u16>& code = method_.code;
    for (u32 unit = 0; unit < code.size();) {
        DexInstruction instruction;
        if (!dexInstructionAt(code, unit, &instruction)) break;
        const u32 next = unit + instruction.units;
        if (instruction.format != DexFormat::kData) instructions_.emplace(unit, std::move(instruction));
        unit = next;
    }
    if (!isStart(0)) return Status::error(ErrorCode::kTruncated, "the first instruction is longer than the code");
    std::map<u32, std::vector<std::pair<i32, u32>>> cases;
    std::set<u32> starts, reached;
    for (std::vector<u32> pending{0}; !pending.empty();) {
        u32 unit = pending.back();
        pending.pop_back();
        starts.insert(unit);
        for (auto item = instructions_.find(unit); item != instructions_.end() && item->first == unit && reached.insert(unit).second; ++item) {
            const DexInstruction& i = item->second;
            std::vector<i64> targets;
            if (i.isGoto() || i.isTest()) targets.push_back(i.target);
            if (std::vector<std::pair<i32, u32>> ways; i.isSwitch() && dexSwitchCases(code, unit, i, &ways) && !ways.empty() && ways.size() <= kMostCases) {
                for (const auto& [value, target] : ways) targets.push_back(target);
                cases[unit] = std::move(ways);
            }
            unit += i.units;
            if (!i.ends() && !targets.empty()) targets.push_back(unit);
            for (i64 target : targets) {
                if (!isStart(target)) return Status::error(ErrorCode::kBadFormat, "a branch at unit " + std::to_string(item->first) + " leads to no instruction");
                pending.push_back(static_cast<u32>(target));
            }
            if (i.ends() || !targets.empty()) break;
        }
    }
    for (auto item = instructions_.begin(); item != instructions_.end();) {
        if (reached.count(item->first) != 0) { ++item; continue; }
        if (item->second.opcode != 0) out_->exceptionDiagnostic = "code that no branch leads to, such as an exception handler, is not shown";
        item = instructions_.erase(item);
    }
    // A switch asks for its numbers one after the other, and each question is a block.
    u32 count = 0;
    for (auto start = starts.begin(); start != starts.end(); ++start) {
        Block block{*start, count, {}};
        const auto next = std::next(start);
        if (const auto found = cases.lower_bound(*start); found != cases.end() && (next == starts.end() || found->first < *next)) block.cases = found->second;
        count += static_cast<u32>(std::max<size_t>(block.cases.size(), 1));
        blocks_.emplace(*start, std::move(block));
    }
    return Status::success();
}

void DalvikLifter::calculate(unsigned kind, u8 size, u32 to, const Varnode& left, const Varnode& right) {
    static constexpr MintOp kOps[] = {MintOp::kAdd, MintOp::kSub, MintOp::kMul, MintOp::kDivS, MintOp::kRemS, MintOp::kAnd,
                                      MintOp::kOr, MintOp::kXor, MintOp::kShl, MintOp::kShrS, MintOp::kShrU};
    // A shift uses only the lowest bits of its count.
    const Varnode count = kind < 8 ? right : b_.binary(MintOp::kAnd, right, number(size * 8 - 1, right.size));
    write(to, b_.binary(kOps[kind], left, count));
}

/// The operations on numbers. Their opcodes follow each other in the same order for every kind of operand.
bool DalvikLifter::arithmetic(const DexInstruction& i) {
    static constexpr MintOp kFloating[] = {MintOp::kFloatAdd, MintOp::kFloatSub, MintOp::kFloatMul, MintOp::kFloatDiv};
    if (i.opcode >= 0x90 && i.opcode <= 0xcf) {
        const bool two = i.opcode >= 0xb0;
        const unsigned kind = (i.opcode - 0x90) % 32;
        const u32 left = two ? i.a : i.b, right = two ? i.b : i.c;
        if (kind >= 22) {
            const unsigned operation = (kind - 22) % 5;
            const u8 size = kind < 27 ? 4 : 8;
            if (operation == 4) return false;  // The rest of a division.
            const Varnode x = read(left, size), y = read(right, size);
            write(i.a, b_.binary(kFloating[operation], x, y));
            return true;
        }
        const u8 size = kind < 11 ? 4 : 8;
        const Varnode x = read(left, size), y = read(right, kind % 11 < 8 ? size : u8(4));
        calculate(kind % 11, size, i.a, x, y);
        return true;
    }
    if (i.opcode >= 0xd0 && i.opcode <= 0xe2) {
        const unsigned kind = i.opcode < 0xd8 ? i.opcode - 0xd0 : i.opcode - 0xd8;
        const Varnode x = read(i.b, 4), y = number(static_cast<u64>(i.literal), 4);
        if (kind == 1) calculate(kind, 4, i.a, y, x);  // `rsub` takes the register away from the number.
        else calculate(kind, 4, i.a, x, y);
        return true;
    }
    const auto widened = [&](u8 from, bool isSigned) { write(i.a, b_.resize(read(i.b, from), 4, isSigned)); };
    switch (i.opcode) {
        case 0x7b: write(i.a, b_.unary(MintOp::kNeg, read(i.b, 4), 4)); return true;
        case 0x7c: write(i.a, b_.unary(MintOp::kNot, read(i.b, 4), 4)); return true;
        case 0x7d: write(i.a, b_.unary(MintOp::kNeg, slot(i.b), 8)); return true;
        case 0x7e: write(i.a, b_.unary(MintOp::kNot, slot(i.b), 8)); return true;
        case 0x81: write(i.a, b_.resize(read(i.b, 4), 8, true)); return true;
        case 0x84: write(i.a, read(i.b, 4)); return true;
        case 0x8d: widened(1, true); return true;
        case 0x8e: widened(2, false); return true;
        case 0x8f: widened(2, true); return true;
        default: return false;
    }
}

/// -1, 0 or 1. `cmpl` gives -1 and `cmpg` gives 1 when one of the operands is no number.
void DalvikLifter::compare(const DexInstruction& i) {
    const u8 size = i.opcode == 0x2d || i.opcode == 0x2e ? 4 : 8;
    const bool whole = i.opcode == 0x31, less = i.opcode != 0x2d && i.opcode != 0x2f;
    const Varnode x = read(i.b, size), y = read(i.c, size);
    const Varnode first = b_.binary(whole ? MintOp::kLessS : MintOp::kFloatLess, less ? x : y, less ? y : x);
    const Varnode equal = b_.binary(whole ? MintOp::kEqual : MintOp::kFloatEqual, x, y);
    const Varnode below = number(~u64{0}, 4), above = number(1, 4);
    const Varnode rest = b_.newTemp(4), result = b_.newTemp(4);
    b_.emit(MintOp::kSelect, rest, equal, number(0, 4), less ? above : below);
    b_.emit(MintOp::kSelect, result, first, less ? below : above, rest);
    write(i.a, result);
}

/// Only the register that the instruction writes loses its value.
void DalvikLifter::withoutModel(const DexInstruction& i) {
    const u8 op = i.opcode;
    out_->intrinsicNames[op] = i.name;
    b_.emitIntrinsic(op);
    const bool stores = (op >= 0x4b && op <= 0x51) || (op >= 0x59 && op <= 0x5f) || (op >= 0x67 && op <= 0x6d);
    if (stores || i.isSwitch() || (op >= 0x1d && op <= 0x1f) || op == 0x26) return;  // Locks, a check of a type, and a filled array.
    if (op == 0x27 || i.isUnused()) b_.emit(MintOp::kTrap, Varnode::invalid());
    else b_.emit(MintOp::kUndefined, op == 0x24 || op == 0x25 || (op >= 0xfa && op <= 0xfd) ? abiResultRegisters(Arch::kDalvik).front() : slot(i.a));
}

void DalvikLifter::lift(const DexInstruction& i) {
    switch (i.opcode) {
        case 0x00: return;
        case 0x01: case 0x02: case 0x03: case 0x04: case 0x05: case 0x06: case 0x07: case 0x08: case 0x09: b_.assign(slot(i.a), slot(i.b)); return;
        case 0x0a: case 0x0b: case 0x0c: b_.assign(slot(i.a), abiResultRegisters(Arch::kDalvik).front()); return;
        case 0x0e: b_.emit(MintOp::kReturn, Varnode::invalid()); return;
        case 0x0f: case 0x10: case 0x11: b_.emit(MintOp::kReturn, Varnode::invalid(), read(i.a, i.opcode == 0x0f ? 4 : 8)); return;
        case 0x12: case 0x13: case 0x14: case 0x15: b_.assign(slot(i.a), number(static_cast<u32>(i.literal), 8)); return;
        case 0x16: case 0x17: case 0x18: case 0x19: b_.assign(slot(i.a), number(static_cast<u64>(i.literal), 8)); return;
        case 0x2d: case 0x2e: case 0x2f: case 0x30: case 0x31: compare(i); return;
        case 0x6e: case 0x6f: case 0x70: case 0x71: case 0x72: case 0x74: case 0x75: case 0x76: case 0x77: case 0x78:
            b_.emit(MintOp::kCall, Varnode::invalid(), number(dexCodeAddress(i.index, 0), 8));
            return;
        default: if (!arithmetic(i)) withoutModel(i);
    }
}

void DalvikLifter::branch(const Varnode& condition, u32 target, IrBlock* block) {
    b_.emit(MintOp::kCondBranch, Varnode::invalid(), condition, number(at(target), 8));
    leadTo(target, block);
}

Status DalvikLifter::run() {
    if (const Status status = findBlocks(); !status.ok()) return status;
    for (auto start = blocks_.begin(); start != blocks_.end(); ++start) {
        const auto next = std::next(start);
        const u32 behind = next == blocks_.end() ? static_cast<u32>(method_.code.size()) : next->first;
        IrBlock block;
        const auto open = [&](u32 unit) { block = {}; block.id = static_cast<u32>(out_->blocks.size()); block.start = at(unit); block.firstInsn = static_cast<u32>(out_->insns.size()); };
        const auto close = [&](u32 unit) {
            if (block.firstInsn == out_->insns.size()) b_.emit(MintOp::kBranch, Varnode::invalid(), number(at(unit), 8));
            block.end = at(unit);
            block.insnCount = static_cast<u32>(out_->insns.size()) - block.firstInsn;
            // Both ways of a test can lead to the same place.
            if (block.successors.size() == 2 && block.successors[0] == block.successors[1]) block.successors.pop_back();
            out_->blocks.push_back(block);
        };
        open(start->first);
        bool goesOn = true;
        u32 end = start->first;
        for (auto item = instructions_.find(start->first); item != instructions_.end() && item->first < behind; ++item) {
            const auto& [unit, i] = *item;
            end = unit + i.units;
            b_.setAddress(at(unit));
            ++out_->machineInsnCount;
            if (i.isGoto()) {
                b_.emit(MintOp::kBranch, Varnode::invalid(), number(at(static_cast<u32>(i.target)), 8));
                leadTo(static_cast<u32>(i.target), &block);
            } else if (i.isTest()) {
                const bool zero = i.opcode >= 0x38;
                const unsigned kind = (i.opcode - (zero ? 0x38 : 0x32));
                const Varnode x = read(i.a, 4), y = zero ? number(0, 4) : read(i.b, 4);
                static constexpr MintOp kOps[] = {MintOp::kEqual, MintOp::kNotEqual, MintOp::kLessS, MintOp::kLessEqS, MintOp::kLessS, MintOp::kLessEqS};
                const bool turned = kind == 3 || kind == 4;  // `a >= b` is `b <= a`.
                branch(b_.binary(kOps[kind], turned ? y : x, turned ? x : y), static_cast<u32>(i.target), &block);
            } else if (!start->second.cases.empty() && i.isSwitch()) {
                for (size_t n = 0; n < start->second.cases.size(); ++n) {
                    const auto& [value, target] = start->second.cases[n];
                    if (n != 0) open(unit);
                    branch(b_.binary(MintOp::kEqual, read(i.a, 4), number(static_cast<u32>(value), 4)), target, &block);
                    if (n + 1 == start->second.cases.size()) break;
                    block.successors.push_back(block.id + 1);
                    close(end);
                }
            } else {
                lift(i);
            }
            goesOn = !i.ends();
            if (!goesOn || !block.successors.empty()) break;
        }
        if (goesOn && next != blocks_.end() && end == next->first) leadTo(next->first, &block);
        close(end);
    }
    separateEntryBlock(out_);
    for (IrBlock& block : out_->blocks) for (u32 target : block.successors) out_->blocks[target].predecessors.push_back(block.id);
    return Status::success();
}

}  // namespace

Status liftDalvik(const DexMethod& method, IrFunction* out) {
    if (!out) return Status::error(ErrorCode::kInternalError, "null Dalvik IR output");
    *out = {};
    out->entry = dexCodeAddress(method.index, 0);
    out->name = method.classDescriptor + "->" + method.name;
    out->arch = Arch::kDalvik;
    return method.code.empty() ? Status::success() : DalvikLifter(method, out).run();
}

}  // namespace mint
