// Puts bodies into a saved analysis that no analysis finds (BLK-14, BLK-29).
//
// usage: mint_leaving_jumps_test elf
// A body gets the code of a function that it only jumps to, or a jump that stays inside it leads into a function of its
// own. Both have to be refused, and the analysis itself has to be accepted. A look at only one changed function has to
// know the jumps that leave it. Every line that starts with "problem: " is one.
#include <algorithm>
#include <iostream>
#include <iterator>
#include <set>
#include <vector>

#include "mint/analysis/code_analyzer.h"
#include "mint/base/mapped_file.h"

using namespace mint;
namespace {

using Addresses = std::vector<Address>;

bool owns(const Function& function, Address address) { return std::binary_search(function.instructions.begin(), function.instructions.end(), address); }

template <typename T>
std::vector<T> joined(const std::vector<T>& a, const std::vector<T>& b) {
    std::vector<T> result;
    std::set_union(a.begin(), a.end(), b.begin(), b.end(), std::back_inserter(result));
    return result;
}

/// Everything about a body that follows from its instructions.
void describe(const CodeAnalyzer& analyzer, Function* function) {
    function->lowAddress = function->highAddress = function->entry;
    function->indirectJumps = function->undecodableSites = 0;
    for (Address address : function->instructions) {
        const InsnRecord& record = *analyzer.code().find(address);
        function->lowAddress = std::min(function->lowAddress, address);
        function->highAddress = std::max(function->highAddress, record.next());
        function->indirectJumps += record.flow == FlowKind::kIndirectJump;
        function->undecodableSites += record.flow == FlowKind::kInvalid;
    }
    auto& jumps = function->resolvedIndirectJumps;
    jumps.erase(std::remove_if(jumps.begin(), jumps.end(), [&](const ResolvedIndirectJump& jump) { return !owns(*function, jump.branch); }), jumps.end());
}

/// What the body reaches from `start` when it does not follow the jump at `cut`.
Addresses reached(const CodeAnalyzer& analyzer, const Function& function, Address start, Address cut) {
    std::set<Address> seen;
    Addresses pending{start};
    while (!pending.empty()) {
        const Address address = pending.back();
        pending.pop_back();
        if (!owns(function, address) || !seen.insert(address).second) continue;
        const InsnRecord& record = *analyzer.code().find(address);
        if (fallsThrough(record.flow)) pending.push_back(record.next());
        if (address != cut && (record.flow == FlowKind::kJump || record.flow == FlowKind::kCondJump) && record.hasKnownTarget()) pending.push_back(record.target);
        for (const ResolvedIndirectJump& jump : function.resolvedIndirectJumps) if (jump.branch == address) pending.insert(pending.end(), jump.targets.begin(), jump.targets.end());
    }
    return {seen.begin(), seen.end()};
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 2) { std::cerr << "usage: mint_leaving_jumps_test elf\n"; return 2; }
    MappedFile file;
    ElfImage image;
    CodeAnalyzer analyzer;
    if (!file.open(argv[1]).ok() || !image.load(file.view()).ok() || !analyzer.analyze(image, CodeAnalyzer::Options{}).ok()) return 2;
    const CodeAnalyzer::Snapshot saved = analyzer.snapshot();
    const auto restored = [&](const CodeAnalyzer::Snapshot& state) { return CodeAnalyzer().restore(image, CodeAnalyzer::Options{}, state); };
    if (const Status status = restored(saved); !status.ok()) std::cout << "problem: the analysis is refused: " << status.toString() << '\n';
    size_t merged = 0, cut = 0;
    for (size_t n = 0; n < saved.functions.size(); ++n) {
        const Function& function = saved.functions[n];
        // A jump to the own start is a loop.
        if (std::binary_search(function.callees.begin(), function.callees.end(), function.entry) &&
            std::none_of(function.instructions.begin(), function.instructions.end(), [&](Address address) {
                const InsnRecord& record = *analyzer.code().find(address);
                return record.flow == FlowKind::kCall && record.target == function.entry;
            })) std::cout << "problem: " << function.name << " calls itself\n";
        const bool leaves = std::any_of(function.instructions.begin(), function.instructions.end(), [&](Address address) {
            const InsnRecord& record = *analyzer.code().find(address);
            return (record.flow == FlowKind::kJump || record.flow == FlowKind::kCondJump) && record.hasKnownTarget() && !owns(function, record.target);
        });
        // Nothing changed, so this one body is enough, also behind a saved analysis.
        for (const bool again : {false, true}) {
            CodeAnalyzer opened;
            if (!leaves || function.incomplete || (again && !opened.restore(image, CodeAnalyzer::Options{}, saved).ok())) continue;
            CodeAnalyzer::IncrementalResult result;
            CodeAnalyzer& used = again ? opened : analyzer;
            if (!used.reanalyzeChanged(image, CodeAnalyzer::Options{}, {{function.entry, function.entry + 1}}, &result).ok() || !result.used)
                std::cout << "problem: " << function.name << (again ? " of the saved analysis" : "") << " is not looked at alone: " << result.reason << '\n';
        }
        for (Address address : function.instructions) {
            const InsnRecord& record = *analyzer.code().find(address);
            if ((record.flow != FlowKind::kJump && record.flow != FlowKind::kCondJump) || !record.hasKnownTarget() || record.target == function.entry) continue;
            CodeAnalyzer::Snapshot state = saved;
            Function& changed = state.functions[n];
            const auto other = std::find_if(state.functions.begin(), state.functions.end(), [&](const Function& item) { return item.entry == record.target; });
            const bool inside = owns(function, record.target);
            if (!inside) {
                if (other == state.functions.end()) continue;
                changed.instructions = joined(function.instructions, other->instructions);
                changed.callees = joined(function.callees, other->callees);
                changed.incomplete = function.incomplete || other->incomplete;
                changed.resolvedIndirectJumps.insert(changed.resolvedIndirectJumps.end(), other->resolvedIndirectJumps.begin(), other->resolvedIndirectJumps.end());
                std::sort(changed.resolvedIndirectJumps.begin(), changed.resolvedIndirectJumps.end(), [](const auto& a, const auto& b) { return a.branch < b.branch; });
                describe(analyzer, &changed);
                ++merged;
            } else {
                changed.instructions = reached(analyzer, function, function.entry, address);
                // Something else leads there as well.
                if (changed.instructions.size() == function.instructions.size()) continue;
                changed.callees = joined(function.callees, {record.target});
                describe(analyzer, &changed);
                if (other == state.functions.end()) {
                    Function part;
                    part.entry = record.target;
                    part.decodeArch = function.decodeArch;
                    part.callees = function.callees;
                    part.incomplete = function.incomplete;
                    part.resolvedIndirectJumps = function.resolvedIndirectJumps;
                    part.instructions = reached(analyzer, function, record.target, kNoAddress);
                    describe(analyzer, &part);
                    state.functions.insert(std::upper_bound(state.functions.begin(), state.functions.end(), part.entry,
                                                            [](Address entry, const Function& item) { return entry < item.entry; }), std::move(part));
                }
                ++cut;
            }
            if (restored(state).ok())
                std::cout << "problem: " << function.name << (inside ? " without" : " with") << " the code behind its jump at 0x" << std::hex << address << std::dec << " is accepted\n";
        }
    }
    std::cout << merged << " bodies with the code of another function and " << cut << " without a part of their own code\n";
}
