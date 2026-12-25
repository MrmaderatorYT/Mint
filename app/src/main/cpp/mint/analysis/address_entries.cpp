#include "mint/analysis/address_entries.h"

#include <algorithm>
#include <set>
#include <unordered_set>
#include <utility>

#include "mint/analysis/abi_model.h"
#include "mint/analysis/reference_analysis.h"
#include "mint/ir/registers.h"
#include "mint/ir/stack_analysis.h"

namespace mint {
namespace {

/// Below this address a plain number is too often just a number.
constexpr Address kLowestPlainAddress = 0x10000;

bool isX86(Arch arch) { return arch == Arch::kX86_64 || arch == Arch::kX86_32; }

/// True when the instruction gets the constant from the program counter, or when the loader
/// corrects a word of the instruction that holds it.
bool followsTheImage(const ElfImage& image, const InsnRecord& insn, Arch arch, u64 value) {
    const ByteView bytes = image.memory().viewAt(insn.address, insn.size);
    const auto word = [&](size_t at, u32* out) { return at + 4 <= bytes.size() && bytes.read(at, out); };
    u32 raw = 0;
    switch (arch) {
        case Arch::kAArch64:
            return word(0, &raw) && (raw & 0x1f000000u) == 0x10000000u;  // adr, adrp
        case Arch::kRiscV32: case Arch::kRiscV64:
            return word(0, &raw) && (raw & 0x7fu) == 0x17u;  // auipc
        case Arch::kArm32: case Arch::kThumb: {
            // The program counter as an operand, or an address `adr` counts from it.
            const u64 distance = value > insn.address ? value - insn.address : insn.address - value;
            return distance <= 0x1000 + 8;
        }
        case Arch::kX86_64:
            for (size_t at = 1; at + 4 <= insn.size; ++at)
                if (word(at, &raw) && insn.next() + static_cast<u64>(static_cast<i64>(static_cast<i32>(raw))) == value) return true;
            break;
        case Arch::kX86_32:
            if (value == insn.address || value == insn.next()) return true;  // `call next; pop reg`
            break;
        default: break;
    }
    for (size_t at = 1; isX86(arch) && at < insn.size; ++at) {
        Address pointer = 0;
        if (image.relocationAt(insn.address + at) != nullptr && image.resolvePointer(insn.address + at, &pointer) && pointer == value) return true;
    }
    return false;
}

/// True when addresses change with the place the image is loaded at.
bool movable(const ElfImage& image) {
    if (image.isPositionIndependent()) return true;
    return std::any_of(image.relocations().begin(), image.relocations().end(),
                       [](const ElfRelocation& item) { return (item.type & 0xfffffff0u) == 0x80000100u; });
}

/// The register a callee returns through, where there is one.
u64 linkRegister(Arch arch) {
    switch (arch) {
        case Arch::kAArch64: return arm64::kXn(30);
        case Arch::kArm32: case Arch::kThumb: return arm32::kLr;
        case Arch::kRiscV32: case Arch::kRiscV64: return riscv::kXn(1);
        default: return ~u64{0};  // x86 keeps it on the stack
    }
}

/// True when what `insn` writes is only where a callee returns to: a call leaves that address, and
/// `adr x30, 1f; b callee` does the same by hand.
bool leavesReturnAddress(const IrFunction& ir, const IrBlock& block, u32 index, const InsnRecord* record) {
    if (record != nullptr && (record->flow == FlowKind::kCall || record->flow == FlowKind::kIndirectCall)) return true;
    const u64 link = linkRegister(ir.arch);
    const auto is = [&](const Varnode& operand) { return operand.isRegister() && operand.offset == link; };
    if (!is(ir.insns[index].dest)) return false;
    for (u32 n = index + 1; n < block.firstInsn + block.insnCount; ++n) {
        const IrInsn& next = ir.insns[n];
        if (is(next.a) || is(next.b) || is(next.c)) return false;
        if (is(next.dest) || next.op == MintOp::kCall || next.op == MintOp::kCallInd) break;
    }
    return true;
}

/// How a value is used where that says it is not the address of a function.
class Bases {
public:
    explicit Bases(const SsaFunction& ssa) : base_(ssa.values.size(), 0) {
        for (const SsaInsn& insn : ssa.insns) {
            if (insn.dead) continue;
            switch (insn.op) {
                case MintOp::kLoad: case MintOp::kStore: case MintOp::kVectorLoad: case MintOp::kVectorStore:
                case MintOp::kBranch: case MintOp::kBranchInd: case MintOp::kCall: case MintOp::kCallInd: case MintOp::kTailCall:
                case MintOp::kAtomicLoad: case MintOp::kAtomicStore: case MintOp::kAtomicExchange: case MintOp::kAtomicAdd:
                case MintOp::kAtomicCompareExchange: case MintOp::kAtomicAnd: case MintOp::kAtomicOr: case MintOp::kAtomicXor:
                case MintOp::kAtomicMinS: case MintOp::kAtomicMaxS: case MintOp::kAtomicMinU: case MintOp::kAtomicMaxU:
                    mark(insn.use[0]);
                    break;
                case MintOp::kAdd: case MintOp::kMul: case MintOp::kAnd: case MintOp::kOr:
                    mark(insn.use[0]);
                    mark(insn.use[1]);
                    break;
                // What is taken off can be the address a compare looks for.
                case MintOp::kSub: case MintOp::kShl: case MintOp::kShrU: case MintOp::kShrS:
                    mark(insn.use[0]);
                    break;
                default: break;
            }
        }
        // A use of a merge or of a copy is a use of what goes into it.
        for (bool changed = true; changed;) {
            changed = false;
            const auto pass = [&](SsaId to, SsaId from) {
                if (to < base_.size() && base_[to] && from < base_.size() && !base_[from]) base_[from] = 1, changed = true;
            };
            for (const SsaPhi& phi : ssa.phis) if (!phi.dead) for (SsaId arg : phi.args) pass(phi.dest, arg);
            for (const SsaInsn& insn : ssa.insns) {
                if (insn.dead) continue;
                if (insn.op == MintOp::kCopy || insn.op == MintOp::kZeroExt || insn.op == MintOp::kTrunc) pass(insn.dest, insn.use[0]);
                if (insn.op == MintOp::kSelect) pass(insn.dest, insn.use[1]), pass(insn.dest, insn.use[2]);
            }
        }
    }
    bool operator[](SsaId id) const { return id >= base_.size() || base_[id] != 0; }

private:
    void mark(SsaId id) { if (id < base_.size()) base_[id] = 1; }
    std::vector<u8> base_;
};

}  // namespace

std::vector<HandedOnAddress> handedOnAddresses(const ElfImage& image, const CodeMap& code,
                                               const IrFunction& ir, const SsaFunction& ssa) {
    const u8 width = static_cast<u8>(image.pointerSize());
    const bool plain = !movable(image);
    const auto codeAt = [&](u64 value) { return image.memory().isExecutable(image.canonicalAddress(value)); };

    // Constants that follow the image. SSA keeps one value per number and width.
    std::set<std::pair<u64, u8>> anchored;
    struct Handed { u64 value; Address site; };
    std::vector<Handed> direct;
    for (const IrBlock& block : ir.blocks) for (u32 n = block.firstInsn; n < block.firstInsn + block.insnCount; ++n) {
        const IrInsn& insn = ir.insns[n];
        const InsnRecord* record = nullptr;
        for (const Varnode& operand : {insn.a, insn.b, insn.c}) {
            if (!operand.isConstant() || operand.size < 4) continue;
            if (record == nullptr && (record = code.find(insn.address)) == nullptr) break;
            if (followsTheImage(image, *record, ir.arch, operand.offset)) anchored.emplace(operand.offset, operand.size);
        }
        Varnode handed;
        // A compare with a number is a subtraction on x86.
        if (insn.op == MintOp::kStore || (insn.op == MintOp::kSub && isX86(ir.arch))) handed = insn.b;
        else if ((insn.op == MintOp::kCopy || insn.op == MintOp::kZeroExt) && insn.dest.isRegister() && insn.dest.size == width) handed = insn.a;
        if (handed.isConstant() && (handed.size == width || insn.op == MintOp::kZeroExt) && codeAt(handed.offset) && !leavesReturnAddress(ir, block, n, record))
            direct.push_back({handed.offset, insn.address});
    }

    const Bases bases(ssa);
    std::vector<HandedOnAddress> result;
    const auto keep = [&](u64 value, Address site) { result.push_back({site, value}); };

    // A constant is written to a register or to memory as it is.
    std::set<u64> steps;
    for (SsaId id = 0; id < ssa.values.size(); ++id) {
        const SsaValue& value = ssa.values[id];
        if (value.def == SsaDef::kConstant && value.uses != 0 && bases[id]) steps.insert(value.storage.offset);
    }
    for (const Handed& item : direct) {
        if (steps.count(item.value)) continue;
        const bool follows = anchored.count({item.value, width}) || anchored.count({item.value, 4});
        // A page or a high part is the first half of an address, never a whole one.
        const InsnRecord* record = code.find(item.site);
        u32 raw = 0;
        const bool half = record != nullptr && image.memory().viewAt(item.site, 4).read(0, &raw) &&
            ((ir.arch == Arch::kAArch64 && (raw & 0x9f000000u) == 0x90000000u) ||
             ((ir.arch == Arch::kRiscV32 || ir.arch == Arch::kRiscV64) && ((raw & 0x7fu) == 0x17u || (raw & 0x7fu) == 0x37u)));
        if (!half && (follows || (plain && item.value >= kLowestPlainAddress))) keep(item.value, item.site);
    }

    // The other addresses are the end of a computation.
    SsaConstants constants(ssa, image);
    std::vector<u8> follows(ssa.values.size(), 0);  // 1 unknown yet, 2 no, 3 yes
    const auto fromImage = [&](auto&& self, SsaId id, unsigned depth) -> bool {
        if (id >= ssa.values.size() || depth > 64) return false;
        if (follows[id]) return follows[id] == 3;
        follows[id] = 2;
        const SsaValue& value = ssa.values[id];
        bool found = false;
        if (value.def == SsaDef::kConstant) found = anchored.count({value.storage.offset, value.storage.size}) != 0;
        else if (value.def == SsaDef::kInsn && value.defIndex < ssa.insns.size()) {
            const SsaInsn& insn = ssa.insns[value.defIndex];
            SsaConstants::Values slots;
            if (insn.op == MintOp::kLoad)
                found = constants.resolve(insn.use[0], &slots) && slots.size() == 1 && image.relocationAt(slots[0]) != nullptr;
            else
                for (SsaId use : insn.use) found = found || (use != kNoValue && self(self, use, depth + 1));
        }
        follows[id] = found ? 3 : 2;
        return found;
    };
    for (const SsaInsn& insn : ssa.insns) {
        if (insn.dead || insn.dest >= ssa.values.size() || ssa.values[insn.dest].storage.size != width) continue;
        if (insn.op != MintOp::kAdd && insn.op != MintOp::kSub && insn.op != MintOp::kOr && insn.op != MintOp::kLoad) continue;
        if (bases[insn.dest] || (ssa.values[insn.dest].uses == 0 && ssa.values[insn.dest].storage.offset == linkRegister(ssa.arch))) continue;
        SsaConstants::Values values;
        if (!constants.resolve(insn.dest, &values) || values.size() != 1 || !codeAt(values[0])) continue;
        if (fromImage(fromImage, insn.dest, 0) || (plain && values[0] >= kLowestPlainAddress)) keep(values[0], insn.address);
    }
    std::sort(result.begin(), result.end(), [](const HandedOnAddress& a, const HandedOnAddress& b) {
        return a.site != b.site ? a.site < b.site : a.pointer < b.pointer;
    });
    result.erase(std::unique(result.begin(), result.end(), [](const HandedOnAddress& a, const HandedOnAddress& b) {
        return a.site == b.site && a.pointer == b.pointer;
    }), result.end());
    return result;
}

bool holdsPointer(const ElfImage& image, const ElfRelocation& relocation) {
    const auto is = [&](std::initializer_list<u32> types) { return std::find(types.begin(), types.end(), relocation.type) != types.end(); };
    if (relocation.source == ElfRelocation::Source::kContainerRebase) return true;
    if (image.format() != ImageFormat::kElf64 && image.format() != ImageFormat::kElf32) return is({0x8000010au, 0x80000103u});
    switch (image.arch()) {
        case Arch::kAArch64: return is({elf::kRAArch64Abs64, elf::kRAArch64GlobDat, elf::kRAArch64JumpSlot, elf::kRAArch64Relative, elf::kRAArch64IRelative});
        case Arch::kX86_32: if (relocation.type == 42) return true; [[fallthrough]];
        case Arch::kX86_64: return is({elf::kRX86_64_64, elf::kRX86_64GlobDat, elf::kRX86_64JumpSlot, elf::kRX86_64Relative, elf::kRX86_64IRelative});
        case Arch::kArm32: case Arch::kThumb: return is({2, 21, 22, 23, 160});
        case Arch::kRiscV32: case Arch::kRiscV64: return is({1, 2, 3, 5, 58});
        default: return false;
    }
}

bool placesOwnAddress(const ElfImage& image, const ElfRelocation& relocation) {
    if (!relocation.symbolName.empty() || !holdsPointer(image, relocation)) return false;
    if (image.format() != ImageFormat::kElf64 && image.format() != ImageFormat::kElf32) return true;
    switch (image.arch()) {
        case Arch::kAArch64: return relocation.type != elf::kRAArch64IRelative;
        case Arch::kX86_64: return relocation.type != elf::kRX86_64IRelative;
        case Arch::kX86_32: return relocation.type != 42;
        case Arch::kArm32: case Arch::kThumb: return relocation.type != 160;
        default: return relocation.type != 58;
    }
}

bool fixedWord(const ElfImage& image, Address address, u8 size, u64* value) {
    constexpr Address kWidest = 16;  // Of the places that relocations fill.
    if ((size != 1 && size != 2 && size != 4 && size != 8) || address > kNoAddress - size) return false;
    const MemorySegment* segment = image.memory().segmentAt(address);
    if (segment == nullptr || !(segment->flags & kMemRead) || segment->writable() || image.memory().viewAt(address, size).size() != size) return false;
    bool pointer = false;
    for (const ElfRelocation* relocation : image.relocationsIn(address - std::min(address, kWidest - 1), address + size)) {
        if (!pointer && relocation->offset == address && size == image.pointerSize() && placesOwnAddress(image, *relocation)) { pointer = true; continue; }
        const Address width = holdsPointer(image, *relocation) ? image.pointerSize() : kWidest;
        if (relocation->offset >= address || address - relocation->offset < width) return false;
    }
    if (!pointer) return image.memory().readUnsigned(address, size, value);
    // Windows puts its check of indirect calls in the place of a function that does nothing.
    return image.resolvePointer(address, value) && !(image.format() == ImageFormat::kPe64 && image.memory().isExecutable(*value));
}

std::vector<Address> namedAddresses(const ElfImage& image, const SsaFunction& ssa) {
    SsaConstants constants(ssa, image);
    SsaConstants::Values values;
    std::vector<u8> step(ssa.values.size(), 0), named(ssa.values.size(), 0);
    for (const SsaInsn& insn : ssa.insns) {
        if (insn.dead) continue;
        const bool sum = insn.op == MintOp::kAdd || insn.op == MintOp::kSub || insn.op == MintOp::kOr;
        std::vector<u8>& used = sum && constants.resolve(insn.dest, &values) ? step : named;
        for (SsaId id : insn.use) if (id < used.size()) used[id] = 1;
    }
    for (const SsaPhi& phi : ssa.phis) for (SsaId id : phi.args) if (id < named.size()) named[id] = 1;
    std::vector<Address> result;
    const auto note = [&](SsaId id) {
        if ((!step[id] || named[id]) && constants.resolve(id, &values)) result.insert(result.end(), values.begin(), values.end());
    };
    for (SsaId id = 0; id < ssa.values.size(); ++id)
        if (ssa.values[id].def == SsaDef::kConstant && ssa.values[id].uses != 0) note(id);
    for (const SsaInsn& insn : ssa.insns)
        if (!insn.dead && insn.op == MintOp::kAdd && constants.resolve(insn.dest, &values)) note(insn.dest);
    std::sort(result.begin(), result.end());
    result.erase(std::unique(result.begin(), result.end()), result.end());
    return result;
}

std::vector<SsaId> TargetTables::sources(const SsaValue& value) {
    if (value.def == SsaDef::kPhi && value.defIndex < ssa_.phis.size()) return ssa_.phis[value.defIndex].args;
    std::vector<SsaId> result;
    if (value.def != SsaDef::kInsn || value.defIndex >= ssa_.insns.size() || ssa_.insns[value.defIndex].op != MintOp::kLoad) return result;
    if (frame_ == Frame::kUnread) frame_ = analyzeStackMemory(ssa_, &stack_, true).ok() ? Frame::kRead : Frame::kUnknown;
    const u32 index = frame_ == Frame::kRead && value.defIndex < stack_.accessByInstruction.size() ? stack_.accessByInstruction[value.defIndex] : kNoValue;
    if (index == kNoValue || stack_.accesses[index].store) return result;
    const StackAccess& read = stack_.accesses[index];
    if (read.reachingStore != kNoValue) return {ssa_.insns[read.reachingStore].use[1]};
    for (const StackAccess& access : stack_.accesses)
        if (access.store && access.slot == read.slot) result.push_back(ssa_.insns[access.instruction].use[1]);
    return result;
}

bool TargetTables::leadsToCode(u64 address) const {
    Address pointer = 0;
    return image_.resolvePointer(address, &pointer) && image_.memory().isExecutable(image_.canonicalAddress(pointer));
}

SsaConstants::Values TargetTables::known(SsaId id, unsigned depth) {
    constexpr size_t kMostSums = 8;
    SsaConstants::Values sums;
    if (id >= ssa_.values.size() || depth > 32) return sums;
    const auto merge = [&](const SsaConstants::Values& more) {
        for (u64 sum : more) if (sums.size() < kMostSums && std::find(sums.begin(), sums.end(), sum) == sums.end()) sums.push_back(sum);
    };
    if (constants_.resolve(id, &sums)) {
        // Of several numbers only tables count: the others can be the positions in one.
        if (sums.size() > 1) sums.erase(std::remove_if(sums.begin(), sums.end(), [&](u64 sum) { return !leadsToCode(sum); }), sums.end());
        return sums;
    }
    sums.clear();
    const SsaValue& value = ssa_.values[id];
    std::vector<SsaId> ways = sources(value);
    const SsaInsn* insn = value.def == SsaDef::kInsn && value.defIndex < ssa_.insns.size() ? &ssa_.insns[value.defIndex] : nullptr;
    if (ways.empty() && insn != nullptr && insn->op == MintOp::kSelect) ways = {insn->use[1], insn->use[2]};
    if (!ways.empty()) {
        // The register with the table is often filled on several ways, and a loop leads back to the jump.
        // Unoptimized code keeps it in the frame.
        const auto [seen, first] = sums_.emplace(id, sums);
        if (!first) return seen->second;
        for (SsaId way : ways) merge(known(way, depth + 1));
        return sums_[id] = sums;
    }
    if (insn == nullptr) return sums;
    if (insn->op == MintOp::kCopy) return known(insn->use[0], depth + 1);
    SsaConstants::Values values;
    if (insn->op == MintOp::kSub && constants_.resolve(insn->use[1], &values) && values.size() == 1) {
        sums = known(insn->use[0], depth + 1);
        for (u64& sum : sums) sum -= values[0];
    } else if (insn->op == MintOp::kAdd) {
        sums = known(insn->use[0], depth + 1);
        const SsaConstants::Values more = known(insn->use[1], depth + 1);
        if (sums.empty()) return more;
        const SsaConstants::Values one = more.empty() ? sums : std::exchange(sums, {});
        for (u64 part : more) for (u64 other : one) merge({part + other});
    }
    return sums;
}

bool TargetTables::assume(SsaId id, u64* number) {
    const auto [known, added] = assumed_.emplace(id, std::make_pair(false, u64{0}));
    if (added) {
        std::vector<SsaId> pending{id}, seen;
        std::set<u64> found;
        while (!pending.empty() && found.size() < 2 && seen.size() < 256) {
            const SsaId next = pending.back();
            pending.pop_back();
            if (next >= ssa_.values.size() || std::find(seen.begin(), seen.end(), next) != seen.end()) continue;
            seen.push_back(next);
            SsaConstants::Values values;
            if (constants_.resolve(next, &values)) { found.insert(values.begin(), values.end()); continue; }
            const SsaValue& value = ssa_.values[next];
            const std::vector<SsaId> ways = sources(value);
            pending.insert(pending.end(), ways.begin(), ways.end());
            if (value.def == SsaDef::kInsn && value.defIndex < ssa_.insns.size() && ssa_.insns[value.defIndex].op == MintOp::kCopy)
                pending.push_back(ssa_.insns[value.defIndex].use[0]);
        }
        if (pending.empty() && found.size() == 1) known->second = {true, *found.begin()};
    }
    *number = known->second.second;
    return known->second.first;
}

std::vector<Address> TargetTables::of(const std::vector<SsaId>& targets, bool relocated) {
    std::vector<Address> tables;
    std::unordered_set<SsaId> seen;
    std::vector<SsaId> pending = targets;
    while (!pending.empty()) {
        const SsaId id = pending.back();
        pending.pop_back();
        if (id >= ssa_.values.size() || !seen.insert(id).second) continue;
        const SsaValue& value = ssa_.values[id];
        if (const std::vector<SsaId> ways = sources(value); !ways.empty()) {
            pending.insert(pending.end(), ways.begin(), ways.end());
        } else if (value.def == SsaDef::kInsn && value.defIndex < ssa_.insns.size()) {
            const SsaInsn& insn = ssa_.insns[value.defIndex];
            if (insn.op != MintOp::kLoad) { pending.insert(pending.end(), std::begin(insn.use), std::end(insn.use)); continue; }
            sums_.clear();
            for (u64 table : known(insn.use[0], 0)) {
                if (image_.pointerSize() == 4) table &= 0xffffffffu;
                if (image_.relocationAt(table) != nullptr || (!relocated && image_.fixedOnceLoaded(table, image_.pointerSize()))) tables.push_back(table);
            }
        }
    }
    std::sort(tables.begin(), tables.end());
    tables.erase(std::unique(tables.begin(), tables.end()), tables.end());
    return tables;
}

namespace {

/// Registers that can bring something in: arguments, the hidden result pointer, the return address,
/// the stack pointer and what a thread keeps in registers.
bool filledByCaller(const SsaFunction& ssa, const Varnode& unit) {
    const auto is = [&](std::initializer_list<u64> offsets) { return std::find(offsets.begin(), offsets.end(), unit.offset) != offsets.end(); };
    switch (ssa.arch) {
        case Arch::kAArch64:
            return unit.offset <= arm64::kXn(8) || is({arm64::kXn(18), arm64::kXn(30), arm64::kSp, arm64::kPc, arm64::kFpsr, arm64::kTpidr});
        case Arch::kX86_64:
            if (is({x86::kRcx, x86::kRdx, x86::kGpr(8), x86::kGpr(9), x86::kRsp, x86::kRip, x86::kFlagDf, x86::kFsBase, x86::kGsBase})) return true;
            // `al` counts the vector registers of a variadic call.
            return !ssa.windowsAbi && is({x86::kRdi, x86::kRsi, x86::kRax});
        case Arch::kX86_32:
            return is({x86::kRax, x86::kRcx, x86::kRdx, x86::kRsp, x86::kRip, x86::kFlagDf, x86::kFsBase, x86::kGsBase});
        case Arch::kArm32: case Arch::kThumb:
            return unit.offset <= arm32::kRn(3) || is({arm32::kSp, arm32::kLr, arm32::kPc, arm32::kFpscr});
        case Arch::kRiscV32: case Arch::kRiscV64:
            return (unit.offset >= riscv::kXn(10) && unit.offset <= riscv::kXn(17)) ||
                is({riscv::kXn(0), riscv::kXn(1), riscv::kXn(2), riscv::kXn(3), riscv::kXn(4), riscv::kPc, riscv::kFflags, riscv::kFrm});
        default: return true;
    }
}

/// Vector registers are left out: x86 converts and rounds into the low lane and keeps what was
/// above it, so reading an old value there says nothing.
bool isVector(Arch arch, u64 offset) {
    switch (arch) {
        case Arch::kAArch64: return offset >= arm64::kV0 && offset < arm64::kFpsr;
        case Arch::kX86_64: case Arch::kX86_32: return offset >= x86::kXmm0;
        case Arch::kArm32: case Arch::kThumb: return offset >= arm32::kV0;
        case Arch::kRiscV32: case Arch::kRiscV64: return offset >= riscv::kF0 && offset < riscv::kFflags;
        default: return true;
    }
}

}  // namespace

std::string entryContradiction(const SsaFunction& ssa) {
    StackAnalysis stack;
    if (!analyzeStackMemory(ssa, &stack).ok()) return {};

    // What the body needs: its effects, its memory accesses and its branches, and all that they are made of.
    std::vector<std::vector<u32>> users(ssa.values.size());       // instructions
    std::vector<std::vector<u32>> merges(ssa.values.size());      // phis
    std::vector<u8> needed(ssa.values.size(), 0);
    std::vector<SsaId> work;
    const auto need = [&](SsaId id) { if (id < needed.size() && !needed[id]) needed[id] = 1, work.push_back(id); };
    const auto root = [](const SsaInsn& insn) { return insn.dest == kNoValue || insn.op == MintOp::kLoad || insn.op == MintOp::kVectorLoad || hasSideEffect(insn.op); };
    for (u32 n = 0; n < ssa.insns.size(); ++n) {
        const SsaInsn& insn = ssa.insns[n];
        if (insn.dead) continue;
        for (SsaId use : insn.use) if (use < users.size()) users[use].push_back(n);
        if (root(insn)) for (SsaId use : insn.use) need(use);
    }
    for (u32 n = 0; n < ssa.phis.size(); ++n)
        if (!ssa.phis[n].dead) for (SsaId arg : ssa.phis[n].args) if (arg < merges.size()) merges[arg].push_back(n);
    while (!work.empty()) {
        const SsaValue& value = ssa.values[work.back()];
        work.pop_back();
        if (value.def == SsaDef::kPhi && value.defIndex < ssa.phis.size()) for (SsaId arg : ssa.phis[value.defIndex].args) need(arg);
        else if (value.def == SsaDef::kInsn && value.defIndex < ssa.insns.size()) for (SsaId use : ssa.insns[value.defIndex].use) need(use);
    }

    // True when the body does more with a register than put it on the stack to restore it.
    const auto reads = [&](SsaId entry) {
        std::vector<u8> seen(ssa.values.size(), 0);
        std::vector<SsaId> pending{entry};
        while (!pending.empty()) {
            const SsaId id = pending.back();
            pending.pop_back();
            if (id >= seen.size() || seen[id] || !needed[id]) continue;
            seen[id] = 1;
            for (u32 n : merges[id]) pending.push_back(ssa.phis[n].dest);
            for (u32 n : users[id]) {
                const SsaInsn& insn = ssa.insns[n];
                if (insn.dest != kNoValue && insn.dest < needed.size() && !needed[insn.dest] && !root(insn)) continue;
                if (insn.op == MintOp::kStore && insn.use[1] == id && insn.use[0] != id && insn.use[0] < stack.values.size() &&
                    (stack.values[insn.use[0]].exact() || stack.values[insn.use[0]].mayBeStack)) continue;
                if (insn.op == MintOp::kCopy || insn.op == MintOp::kTrunc || insn.op == MintOp::kZeroExt) { pending.push_back(insn.dest); continue; }
                // `xor r, r` and its like do not depend on what the register held.
                if ((insn.op == MintOp::kXor || insn.op == MintOp::kSub) && insn.use[0] == insn.use[1]) continue;
                // Writing a part of a register keeps the rest of it.
                if (insn.op == MintOp::kAnd && insn.use[0] == id && insn.use[1] < ssa.values.size() && ssa.values[insn.use[1]].def == SsaDef::kConstant) {
                    const u8 size = ssa.values[id].storage.size;
                    const u64 dropped = ~ssa.values[insn.use[1]].storage.offset & (size >= 8 ? ~u64{0} : (u64{1} << (size * 8)) - 1);
                    if (dropped == 0xff || dropped == 0xff00 || dropped == 0xffff || dropped == 0xffffffffu) continue;
                }
                return true;
            }
        }
        return false;
    };
    for (SsaId id = 0; id < ssa.values.size(); ++id) {
        const SsaValue& value = ssa.values[id];
        if (value.def != SsaDef::kEntry || !value.storage.isRegister() || !needed[id]) continue;
        if (isVector(ssa.arch, value.storage.offset) || filledByCaller(ssa, value.storage)) continue;
        if (reads(id)) return "uses " + registerName(ssa.arch, value.storage.offset, value.storage.size) + " before it sets it";
    }

    // A return goes back to the caller: through the link register, or through the place on the
    // stack where the call or the body itself put the address.
    const bool onStack = isX86(ssa.arch);
    const bool called = std::any_of(ssa.insns.begin(), ssa.insns.end(), [](const SsaInsn& insn) { return !insn.dead && (insn.op == MintOp::kCall || insn.op == MintOp::kCallInd); });
    for (const SsaInsn& insn : ssa.insns) {
        if (insn.dead || insn.op != MintOp::kReturn) continue;
        std::vector<u8> seen(ssa.values.size(), 0);
        std::vector<SsaId> pending{insn.use[0]};
        while (!pending.empty()) {
            const SsaId id = pending.back();
            pending.pop_back();
            if (id >= seen.size() || seen[id]) continue;
            seen[id] = 1;
            const SsaValue& value = ssa.values[id];
            if (value.def == SsaDef::kPhi && value.defIndex < ssa.phis.size()) {
                for (SsaId arg : ssa.phis[value.defIndex].args) pending.push_back(arg);
            } else if (value.def == SsaDef::kEntry) {
                if (value.storage.isRegister() && value.storage.offset != linkRegister(ssa.arch)) return "returns to an address that is in another register";
            } else if (value.def == SsaDef::kInsn && value.defIndex < ssa.insns.size()) {
                const SsaInsn& source = ssa.insns[value.defIndex];
                if (source.op == MintOp::kAnd || source.op == MintOp::kCopy) { pending.push_back(source.use[0]); continue; }
                if (source.op != MintOp::kLoad || source.use[0] >= stack.values.size() || !stack.values[source.use[0]].exact()) continue;
                const i64 at = stack.values[source.use[0]].offset;
                // On 32-bit x86 the callee can take its arguments off the stack, which is not always known here.
                const bool right = onStack ? at == 0 || (at < 0 && called && ssa.arch == Arch::kX86_32) : at < 0;
                if (!right) return "takes the return address from another place of the stack";
            }
        }
    }
    return {};
}

}  // namespace mint
