#include "mint/analysis/label_tables.h"

#include <algorithm>

namespace mint {
namespace {

constexpr size_t kMostWords = 4096, kMostLabels = 256;

/// The constant operand, or null.
const SsaValue* constant(const SsaFunction& ssa, SsaId id) {
    return id < ssa.values.size() && ssa.values[id].def == SsaDef::kConstant ? &ssa.values[id] : nullptr;
}

/// The operand without the mask of the lowest bit. That bit selects Thumb, and RISC-V clears it.
SsaId withoutLowBit(const SsaFunction& ssa, SsaId id) {
    const SsaValue& value = ssa.values[id];
    if (value.def != SsaDef::kInsn || value.defIndex >= ssa.insns.size()) return id;
    const SsaInsn& insn = ssa.insns[value.defIndex];
    const SsaValue* mask = insn.op == MintOp::kAnd ? constant(ssa, insn.use[1]) : nullptr;
    const u64 cleared = value.storage.size == 4 ? 0xfffffffeu : ~u64{1};
    return mask != nullptr && (mask->storage.offset & (cleared | 1)) == cleared ? insn.use[0] : id;
}

}  // namespace

bool isTableWord(const SsaFunction& ssa, SsaId target, u8 width) {
    if (target >= ssa.values.size()) return false;
    std::vector<SsaId> pending{withoutLowBit(ssa, target)}, seen;
    bool loaded = false;
    while (!pending.empty()) {
        const SsaId next = pending.back();
        pending.pop_back();
        if (next >= ssa.values.size() || ssa.values[next].storage.size != width) return false;
        if (std::find(seen.begin(), seen.end(), next) != seen.end()) continue;
        if (seen.size() >= 512) return false;
        seen.push_back(next);
        const SsaValue& value = ssa.values[next];
        if (value.def == SsaDef::kPhi && value.defIndex < ssa.phis.size()) {
            const auto& arguments = ssa.phis[value.defIndex].args;
            pending.insert(pending.end(), arguments.begin(), arguments.end());
            continue;
        }
        if (value.def != SsaDef::kInsn || value.defIndex >= ssa.insns.size()) return false;
        const SsaInsn& insn = ssa.insns[value.defIndex];
        const SsaValue* added = insn.op == MintOp::kAdd ? constant(ssa, insn.use[1]) : nullptr;  // `jalr` always adds.
        if (insn.op == MintOp::kCopy || (added != nullptr && added->storage.offset == 0)) pending.push_back(insn.use[0]);
        else if (insn.op == MintOp::kLoad) loaded = true;
        else return false;
    }
    return loaded;
}

LabelTable readLabelTable(const ElfImage& image, const SsaFunction& ssa, const SsaInsn& jump, TargetTables* tables,
                          const std::vector<Address>& named, const std::function<bool(Address)>& isLabel) {
    LabelTable result;
    const u8 width = image.pointerSize();
    if (image.memory().hasOverlaps() || !isTableWord(ssa, jump.use[0], width)) return result;
    // The label of a value that cannot occur can be right behind the last code of its section.
    const auto isCode = [&](Address address) { return image.memory().isExecutable(address) || (address != 0 && image.memory().isExecutable(address - 1)); };
    // A word with the other mode bit leads to code of the other instruction set.
    const bool tagged = ssa.arch == Arch::kArm32 || (ssa.arch == Arch::kThumb && !staysInThumb(image, jump.address));
    size_t read = 0;
    for (const Address table : tables->of({jump.use[0]}, false)) {
        const auto next = std::upper_bound(named.begin(), named.end(), table);
        const Address end = next == named.end() ? kNoAddress : *next;
        for (size_t n = 0; n < kMostWords; ++n) {
            const Address slot = table + n * width;
            if (slot < table || slot >= end || !image.fixedOnceLoaded(slot, width) || image.memory().viewAt(slot, width).size() != width) break;
            const ElfRelocation* relocation = image.relocationAt(slot);
            Address pointer = 0;
            const bool code = (relocation == nullptr || placesOwnAddress(image, *relocation)) && image.resolvePointer(slot, &pointer) &&
                isCode(image.canonicalAddress(pointer));
            const bool label = code && (!tagged || (pointer & 1) == (ssa.arch == Arch::kThumb)) && isLabel(image.canonicalAddress(pointer));
            if (n == 0 && !label) break;
            if (n == 0 && ++read == 1) result.start = table;
            result.dependencies.push_back({slot, slot + width});
            if (!code) break;
            if (!label) continue;
            result.targets.push_back({image.canonicalAddress(pointer), pointer, ssa.arch});
            result.cases.push_back({n, image.canonicalAddress(pointer)});
        }
    }
    if (read != 1 || result.cases.size() > kMostLabels) result.cases.clear();
    const auto before = [](const IndirectFlowTarget& a, const IndirectFlowTarget& b) { return a.address < b.address; };
    const auto same = [](const IndirectFlowTarget& a, const IndirectFlowTarget& b) { return a.address == b.address; };
    std::stable_sort(result.targets.begin(), result.targets.end(), before);
    result.targets.erase(std::unique(result.targets.begin(), result.targets.end(), same), result.targets.end());
    if (result.targets.size() > kMostLabels) return {};
    std::vector<IndirectFlowDependency> merged;
    std::sort(result.dependencies.begin(), result.dependencies.end(), [](const auto& a, const auto& b) { return a.start < b.start; });
    for (const IndirectFlowDependency& word : result.dependencies) {
        if (!merged.empty() && merged.back().end >= word.start) merged.back().end = std::max(merged.back().end, word.end);
        else merged.push_back(word);
    }
    result.dependencies = std::move(merged);
    return result;
}

}  // namespace mint
