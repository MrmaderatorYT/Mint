#include "mint/session.h"

#include <algorithm>
#include <memory>
#include <set>

#include "mint/analysis/abi_model.h"
#include "mint/analysis/callee_cleanup.h"
#include "mint/analysis/no_return.h"
#include "mint/analysis/stack_room.h"
#include "mint/ir/tail_exits.h"

namespace mint {
namespace {
// Few callers are enough, and the short ones say the most for their size.
constexpr size_t kMaxCallers = 8, kMaxInstructions = 2000, kMaxBalances = 4096;
}  // namespace

void Session::cleanUpBehindCalls(IrFunction* ir) const {
    const bool windows = image_.format() == ImageFormat::kPe64;
    std::function<StackRemoval(Address)> elsewhere;
    if (windows) elsewhere = [this](Address callee) { return importRemoval(callee, 1); };
    addCalleeCleanup(ir, [this](Address target) { return knownCalleeStack(target); }, windows, elsewhere);
}

i64 Session::removedArguments(Address target) const {
    if (image_.arch() != Arch::kX86_32) return 0;
    const StackRemoval removal = calleeStackAt(target).removal;
    return removal.exact() ? i64{removal.least} : -1;
}

CalleeStack Session::calleeStackAt(Address target) const {
    CalleeStack result = knownCalleeStack(target);
    if (!result.removal.exact() && image_.format() == ImageFormat::kPe64) result.removal.narrow(importRemoval(result.callee, 1));
    return result;
}

/// What the callee itself says: its code, a declaration, or the name of the import.
CalleeStack Session::knownCalleeStack(Address target) const {
    if (importRemovals_ == nullptr) importRemovals_ = std::make_unique<ImportRemovals>();
    if (const auto known = importRemovals_->known.find(target); known != importRemovals_->known.end()) return known->second;
    CalleeStack result = calleeStack(image_, target, [this](Address entry) { return analyzer_.functionAt(entry); });
    const Function* body = analyzer_.functionAt(target);
    if (body == nullptr || !(body->removalKnown || body->noReturn)) {
        bool named = false;
        AbiModel model;
        const UserPrototype declared = prototypeAt(target, &named);
        if (declared.valid() && buildAbiModel(Arch::kX86_32, declared, &model, [this](const std::string& type, DataTypeLayout* layout) {
                return program_.types().resolve(type, layout); }).ok()) {
            const bool windows = image_.format() == ImageFormat::kPe64;
            // The extent counts from the stack pointer at entry, where the return address lies.
            const u32 all = static_cast<u32>(std::clamp<u64>(model.stackBytes, 4, StackRemoval::kAny) - 4);
            if (model.convention == "stdcall32" && !model.variadic) result.removal = StackRemoval::of(all);
            // On Linux the callee takes the address of a returned structure with it.
            else if (named || !windows || model.variadic) result.removal = StackRemoval::of(windows || model.hiddenResult.empty() ? 0 : 4);
            else result.removal.narrow({0, all});
        }
    }
    importRemovals_->known.emplace(target, result);
    return result;
}

StackRemoval Session::importRemoval(Address slot, unsigned further) const {
    ImportRemovals& facts = *importRemovals_;
    if (const auto known = facts.removals.find({slot, further}); known != facts.removals.end()) return known->second;
    if (!facts.indexed) {
        facts.indexed = true;
        for (const Function& function : analyzer_.functions()) {
            if (function.decodeArch != Arch::kX86_32 || function.instructions.size() > kMaxInstructions) continue;
            std::set<Address> slots;
            if (const auto report = analyzer_.indirectFlowReports().find(function.entry); report != analyzer_.indirectFlowReports().end())
                for (const IndirectFlowSite& site : report->second.sites) if (site.call && site.importSlot != kNoAddress) slots.insert(site.importSlot);
            ImportBinding import;
            for (const Address callee : function.callees) if (image_.importedCallee(callee, &import)) slots.insert(import.slot);
            for (const Address called : slots) facts.callers[called].push_back(&function);
        }
        for (auto& [called, callers] : facts.callers)
            std::stable_sort(callers.begin(), callers.end(), [](const Function* a, const Function* b) { return a->instructions.size() < b->instructions.size(); });
    }
    StackRemoval result;
    const auto callers = facts.callers.find(slot);
    for (size_t n = 0; callers != facts.callers.end() && n < std::min(callers->second.size(), kMaxCallers); ++n) {
        if (cancel_.load(std::memory_order_relaxed)) return {};
        StackBalance balance = *callerBalance(*callers->second[n]);
        std::vector<Address> others;
        for (const StackBalance::Unknown& callee : balance.unknown())
            if (further != 0 && callee.target != slot && facts.callers.count(callee.target) != 0) others.push_back(callee.target);
        for (const Address other : others) balance.limit(other, importRemoval(other, further - 1));
        if (!balance.narrow()) continue;
        for (const StackBalance::Unknown& callee : balance.unknown())
            // When two callers disagree, neither of them proves anything for the others. So all of them are asked.
            if (callee.target == slot && !result.narrow(callee.removal)) return facts.removals[{slot, further}] = {};
    }
    return facts.removals[{slot, further}] = result;
}

std::shared_ptr<const StackBalance> Session::callerBalance(const Function& caller) const {
    ImportRemovals& facts = *importRemovals_;
    if (const auto known = facts.balances.find(caller.entry); known != facts.balances.end()) return known->second;
    IrFunction ir;
    if ((facts.lifter.ready() || facts.lifter.open(Arch::kX86_32).ok()) && facts.lifter.liftFunction(caller, image_.memory(), &ir).ok()) {
        bindImports(&ir, [&](Address site) { return importSlotAt(caller.entry, site); });
        endBlocksAtNoReturnCalls(&ir, [&](Address target, Address site) { return neverReturns(caller.entry, site, target); });
        addStackRoom(&ir, [this](Address target) { return knownCalleeStack(target).room; });
    } else {
        ir = {};
    }
    const auto balance = std::make_shared<const StackBalance>(ir, [this](Address target) { return knownCalleeStack(target); }, true);
    if (facts.balances.size() < kMaxBalances) facts.balances.emplace(caller.entry, balance);
    return balance;
}

}  // namespace mint
