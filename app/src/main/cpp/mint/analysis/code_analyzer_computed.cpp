#include "mint/analysis/code_analyzer.h"

#include <algorithm>
#include <cstddef>
#include <iterator>
#include <memory>
#include <tuple>

#include "mint/ir/lifter.h"
#include "mint/ir/normalize.h"
#include "mint/ssa/ssa_builder.h"

namespace mint {
namespace {

using Reports = std::map<Address, IndirectFlowReport>;

/// How far in front of a computed transfer its address is looked for.
constexpr size_t kLongestRun = BranchWalk::kLongestRun;

/// Passes over the program that always happen when they are needed. Further ones happen while the two
/// budgets of instructions last, so a small program can have more. After that the sites that still
/// change are left open, and a few passes confirm the rest.
constexpr unsigned kPasses = 8, kMostPasses = 64, kClosingPasses = 8;
constexpr size_t kMostWork = 4000000;
/// Instructions that one pass proves over all paths.
constexpr size_t kMostProved = 1000000;
/// Instructions that settleAlone() may use in one analysis, and for one function.
constexpr size_t kMostWorkAlone = 1000000, kMostWorkForOne = 250000;
/// A function that changes in this many passes in a row is finished alone.
constexpr unsigned kChangesInARow = 2;
/// The first answer of a site can come from a part of the code. A second one that does not hold
/// either shows that it depends on the code it leads to.
constexpr unsigned kLosses = 2;

bool followed(const IndirectFlowSite& site) { return (site.complete || site.candidate) && !site.targets.empty(); }

bool guardedTable(const IndirectFlowSite& site) {
    return (site.complete || site.candidate) && !site.switchTable.switchCases.empty() && !site.switchTable.openEnded;
}

const IndirectFlowSite* siteAt(const IndirectFlowReport& report, Address address, bool call) {
    const auto found = std::find_if(report.sites.begin(), report.sites.end(),
        [&](const auto& site) { return site.address == address && site.call == call; });
    return found == report.sites.end() ? nullptr : &*found;
}

/// True when `now` still leads everywhere that `before` did.
bool keeps(const IndirectFlowSite* now, const IndirectFlowSite& before) {
    return now != nullptr && followed(*now) && std::all_of(before.targets.begin(), before.targets.end(), [&](const auto& target) {
        return std::any_of(now->targets.begin(), now->targets.end(), [&](const auto& other) {
            return other.address == target.address && other.decodeArch == target.decodeArch;
        });
    });
}

bool owns(const Function* function, Address address) {
    return function != nullptr && std::binary_search(function->instructions.begin(), function->instructions.end(), address);
}

}  // namespace

bool CodeAnalyzer::hasComputedFlow(const ElfImage& image, const Function& function) const {
    if (function.indirectJumps != 0) return true;
    const bool tails = image.format() == ImageFormat::kElf64 && function.decodeArch == Arch::kX86_64;
    return std::any_of(function.instructions.begin(), function.instructions.end(), [&](Address address) {
        const InsnRecord* record = code_.find(address);
        return record != nullptr && (record->flow == FlowKind::kIndirectCall || isIndirectJump(record->flow) ||
            (tails && record->flow == FlowKind::kJump && record->target != function.entry && functionBoundaries_.count(record->target) != 0));
    });
}

std::vector<InsnRecord> CodeAnalyzer::runBefore(const Function& function, const InsnRecord& record) const {
    std::vector<InsnRecord> run{record};
    auto at = std::lower_bound(function.instructions.begin(), function.instructions.end(), record.address);
    while (run.size() <= kLongestRun && at != function.instructions.begin() && function.cfg.blockAt(*at) == kNoBlock) {
        const InsnRecord* previous = code_.find(*--at);
        if (previous == nullptr || previous->flow != FlowKind::kNormal || previous->next() != run.back().address) break;
        run.push_back(*previous);
    }
    std::reverse(run.begin(), run.end());
    return run;
}

bool CodeAnalyzer::proveFromRun(const ElfImage& image, Arch arch, const std::vector<InsnRecord>& run, IndirectFlowSite* site) const {
    if (image.arch() == Arch::kArm32 || image.arch() == Arch::kThumb)
        for (const InsnRecord& record : run) {
            const auto mode = instructionArchitectures_.find(record.address);
            if (mode != instructionArchitectures_.end() && mode->second != arch) return false;
        }
    if (!openLifter(arch)) return false;
    size_t first = run.size() > kLongestRun ? run.size() - kLongestRun : 0;
    for (bool cut = first != 0;; cut = true) {
        // An IT block reaches over four instructions, and its start can be in front of the cut.
        if (cut && arch == Arch::kThumb) first += 4;
        if (first >= run.size()) return false;
        Function body;
        CodeMap code;
        body.entry = run[first].address;
        body.decodeArch = arch;
        for (size_t n = first; n < run.size(); ++n) {
            code.insert(run[n]);
            body.instructions.push_back(run[n].address);
        }
        code.finalize();
        body.cfg = ControlFlowGraph::build(code, body.instructions, body.entry);
        IrFunction ir;
        if (!lifter_.liftFunction(body, image.memory(), &ir).ok() || !ir.verify().empty()) return false;
        // Behind an instruction without a model every register can hold something else.
        size_t behind = first;
        for (const IrInsn& insn : ir.insns)
            while (insn.op == MintOp::kIntrinsic && behind < run.size() && run[behind].address <= insn.address) ++behind;
        if (behind != first) { first = behind; continue; }
        normalizeRegisterAccesses(&ir);
        SsaFunction ssa;
        IndirectFlowReport report;
        if (!buildSsa(ir, &ssa).ok() || !ssa.verify().empty() || !recoverIndirectFlow(image, ssa, &report).ok()) return false;
        const InsnRecord& record = run.back();
        const IndirectFlowSite* found = siteAt(report, record.address, record.flow == FlowKind::kIndirectCall);
        if (found == nullptr || (!found->complete && found->importSlot == kNoAddress)) return false;
        *site = *found;
        return true;
    }
}

void CodeAnalyzer::proveFromRuns(const ElfImage& image, const Function& function, IndirectFlowReport* report) const {
    for (IndirectFlowSite& site : report->sites) {
        // Without a target in it, a finished proof over all paths has seen that the run gives none.
        if (site.complete || site.importSlot != kNoAddress || (report->converged && site.targets.empty())) continue;
        const InsnRecord* record = code_.find(site.address);
        IndirectFlowSite own;
        if (record != nullptr && proveFromRun(image, function.decodeArch, runBefore(function, *record), &own)) site = std::move(own);
    }
}

void CodeAnalyzer::answerFromRun(const ElfImage& image, const Function& function, const std::vector<InsnRecord>& run) {
    const InsnRecord& record = run.back();
    if (!answersFromRuns_ || record.hasKnownTarget()) return;
    const auto report = indirectFlowReports_.find(function.entry);
    if (report != indirectFlowReports_.end() && std::any_of(report->second.sites.begin(), report->second.sites.end(),
            [&](const auto& site) { return site.address == record.address; })) return;
    IndirectFlowSite site;
    if (!proveFromRun(image, function.decodeArch, run, &site)) return;
    // Whether a place holds the other instruction set can depend on what else is decoded there.
    if (std::any_of(site.targets.begin(), site.targets.end(), [&](const auto& target) {
            return target.decodeArch != function.decodeArch || excluded(target.address); })) return;
    IndirectFlowReport& into = indirectFlowReports_[function.entry];
    into.functionEntry = function.entry;
    into.sites.push_back(std::move(site));
}

void CodeAnalyzer::withholdAnswers(const ComputedFlow& flow, Address entry, const Function* function, IndirectFlowReport* report) const {
    if (!flow.refuted.empty()) for (IndirectFlowSite& site : report->sites)
        if (guardedTable(site) && flow.refuted.count({entry, site.address}) != 0) {
            site.complete = site.candidate = false;
            site.confidence = IndirectFlowConfidence::kUnknown;
            site.reason = "the table proof does not hold once its case bodies are in the CFG";
        }
    for (auto at = flow.open.lower_bound({entry, 0}); at != flow.open.end() && at->first == entry; ++at) {
        if (!owns(function, at->second)) continue;
        report->tailCalls.erase(std::remove_if(report->tailCalls.begin(), report->tailCalls.end(),
            [&](const auto& tail) { return tail.branch == at->second; }), report->tailCalls.end());
        const InsnRecord* record = code_.find(at->second);
        if (record == nullptr || (record->flow != FlowKind::kIndirectCall && !isIndirectJump(record->flow))) continue;
        // Without a site the walk would look for an answer itself.
        const bool call = record->flow == FlowKind::kIndirectCall;
        auto site = std::find_if(report->sites.begin(), report->sites.end(), [&](const auto& item) { return item.address == at->second; });
        if (site == report->sites.end()) {
            site = report->sites.emplace(site);
            site->address = at->second;
            site->call = call;
        }
        site->complete = site->candidate = site->pointerExit = false;
        site->importSlot = kNoAddress;
        site->confidence = IndirectFlowConfidence::kPartial;
        site->reason = "the targets did not settle within the bounds of the analysis";
    }
}

void CodeAnalyzer::settleAlone(const ElfImage& image, const Options& options, const Function& function,
                               ComputedFlow* flow, IndirectFlowReport* report) {
    const Root root{function.entry, function.origin, function.name, function.decodeArch};
    const size_t most = std::min(kMostWorkAlone, flow->aloneWork + kMostWorkForOne);
    while (flow->aloneWork < most && (options.cancel == nullptr || !options.cancel->load(std::memory_order_relaxed))) {
        code_ = CodeMap{};
        decidedBranches_.clear();
        functions_.clear();
        instructionArchitectures_.clear();
        warnings_.clear();
        stats_ = Stats{};
        indirectFlowReports_.clear();
        indirectFlowReports_[root.address] = *report;
        std::vector<Root> others;
        descend(image, options, root, &others);
        decodeExceptionHandlers(image, options);
        code_.finalize();
        if (functions_.size() != 1) return;
        Function& body = functions_.front();
        flow->aloneWork += body.instructions.size();
        if (!settleBranches()) continue;
        body.cfg = ControlFlowGraph::build(code_, body.instructions, body.entry, body.resolvedIndirectJumps, body.exceptionRegions);
        IndirectFlowReport next;
        proveIndirectFlow(image, body, &next);
        withholdAnswers(*flow, root.address, &body, &next);
        const IndirectFlowReport& used = indirectFlowReports_[root.address];
        // The passes over the program decide about an answer that does not hold.
        if (std::any_of(used.sites.begin(), used.sites.end(), [&](const auto& site) {
                return followed(site) && owns(&body, site.address) && !keeps(siteAt(next, site.address, site.call), site); })) return;
        const bool same = sameProvenFlow(image, used, next);
        *report = std::move(next);
        if (same) return;
    }
    flow->spent.insert(root.address);
}

Status CodeAnalyzer::settleIndirectFlow(const ElfImage& image, const Options& options,
                                        const std::map<Address, AddressEvidence>& named, ComputedFlow* flow, bool* settled) {
    *settled = false;
    const auto stopped = [&] { return options.cancel != nullptr && options.cancel->load(std::memory_order_relaxed); };
    const auto cancelled = [] { return Status::error(ErrorCode::kCancelled, "analysis cancelled"); };
    const IndirectFlowReport none;
    // Functions of the step before that the new entries do not lead to, or not before a table is followed.
    std::set<Address> absent;
    std::unique_ptr<CodeAnalyzer> alone;
    for (unsigned round = 0, closing = 0; closing < kClosingPasses; ++round) {
        if (stopped()) return cancelled();
        Status status = analyzeDiscovery(image, options, flow->proofs, named);
        if (!status.ok()) return status;
        const Reports& used = indirectFlowReports_;  // The proofs, and what the walk has answered itself.
        Reports current;
        size_t proved = 0;
        for (const Function& function : functions_) {
            if (stopped()) return cancelled();
            if (!hasComputedFlow(image, function)) continue;
            IndirectFlowReport report;
            // Global bound complements each pass's finite-set operation limit.
            const bool overPaths = function.instructions.size() <= kMostProved - std::min(kMostProved, proved);
            proveIndirectFlow(image, function, &report, overPaths);
            if (overPaths) proved += function.instructions.size();
            if (!report.sites.empty() || !report.tailCalls.empty()) current.emplace(function.entry, std::move(report));
        }
        flow->work += code_.size() + proved;
        // A table is refuted when it vanishes while the entries stay the same. The first round has other entries than
        // the step before: a function that is gone keeps what is proven for one round, because it is often back then.
        for (const auto& [entry, before] : used) {
            const Function* function = functionAt(entry);
            if (function == nullptr && round == 0) {
                if (!sameProvenFlow(image, before, none)) { absent.insert(entry); current.emplace(entry, before); }
                continue;
            }
            if (function == nullptr && round == 1 && absent.count(entry) != 0) continue;
            const auto found = current.find(entry);
            for (const IndirectFlowSite& site : before.sites) {
                if (!followed(site)) continue;
                const bool here = owns(function, site.address);
                const IndirectFlowSite* now = found == current.end() ? nullptr : siteAt(found->second, site.address, site.call);
                if (guardedTable(site)) {
                    if ((round != 0 || here) && (now == nullptr || !guardedTable(*now))) flow->refuted.emplace(entry, site.address);
                } else if (here && !keeps(now, site) && ++flow->lost[{entry, site.address}] >= kLosses) {
                    flow->open.emplace(entry, site.address);
                }
            }
        }
        for (auto& [entry, report] : current) withholdAnswers(*flow, entry, functionAt(entry), &report);

        std::set<Address> changed;
        const auto compare = [&](const Reports& from, const Reports& to) {
            for (const auto& [entry, report] : from) {
                const auto other = to.find(entry);
                if (!sameProvenFlow(image, report, other == to.end() ? none : other->second)) changed.insert(entry);
            }
        };
        compare(used, current);
        compare(current, used);
        if (changed.empty() && (round != 0 || absent.empty())) {
            indirectFlowReports_ = std::move(current);
            // Only the finished proofs tell whether a call ends the process, and with it which functions never return.
            const bool ends = std::any_of(indirectFlowReports_.begin(), indirectFlowReports_.end(), [](const auto& pair) {
                return std::any_of(pair.second.sites.begin(), pair.second.sites.end(), [](const auto& site) { return site.endsProcess; }); });
            if (ends && !settleEnds(image) && round + 1 < kMostPasses) {
                flow->proofs = indirectFlowReports_;
                continue;
            }
            if (ends) classifyEntries(image);
            *settled = true;
            return Status::success();
        }

        const bool over = round + 1 >= kPasses &&
            (flow->work >= kMostWork || flow->aloneWork >= kMostWorkAlone || round + 1 >= kMostPasses);
        closing += over;
        for (const Address entry : changed) {
            if (!over && flow->spent.count(entry) == 0) continue;
            const auto before = used.find(entry);
            IndirectFlowReport& now = current[entry];
            now.functionEntry = entry;
            const auto old = provenFlow(image, before == used.end() ? none : before->second), next = provenFlow(image, now);
            std::vector<ProvenFlow> unsettled;
            std::set_symmetric_difference(old.begin(), old.end(), next.begin(), next.end(), std::back_inserter(unsettled));
            for (const ProvenFlow& item : unsettled) flow->open.emplace(entry, std::get<0>(item));
            withholdAnswers(*flow, entry, functionAt(entry), &now);
        }

        for (auto at = flow->growing.begin(); at != flow->growing.end();)
            at = changed.count(at->first) != 0 ? std::next(at) : flow->growing.erase(at);
        for (const Address entry : changed) {
            const Function* function = functionAt(entry);
            const auto report = current.find(entry);
            if (++flow->growing[entry] != kChangesInARow || function == nullptr || report == current.end() || over ||
                flow->aloneWork >= kMostWorkAlone) continue;
            if (alone == nullptr) {
                alone = std::make_unique<CodeAnalyzer>();
                alone->rounds_ = rounds_;
                alone->whole_ = this;
                alone->labels_ = labels_;
                std::vector<Root> roots;
                if (!(status = alone->prepareState(image, options, &roots)).ok()) return status;
                alone->functionBoundaries_ = functionBoundaries_;
            }
            alone->foundedEntries_ = foundedEntries_;
            alone->everyEntry_ = everyEntry_;
            alone->openBranches_ = openBranches_;
            alone->decidesBranches_ = decidesBranches_;
            alone->noReturn_ = noReturn_;
            alone->leavingJumps_ = leavingJumps_;
            alone->settleAlone(image, options, *function, flow, &report->second);
        }
        flow->proofs = std::move(current);
    }
    return Status::success();
}

bool CodeAnalyzer::warnAboutOpenJumps(const ComputedFlow& flow) {
    constexpr size_t kNamed = 8;
    size_t sites = 0, functions = 0;
    std::string names;
    const Function* last = nullptr;
    for (const auto& [entry, address] : flow.open) {
        const Function* function = functionAt(entry);
        if (!owns(function, address)) continue;
        ++sites;
        if (function == last) continue;
        last = function;
        if (functions++ < kNamed) names += (names.empty() ? "" : ", ") + function->name;
    }
    if (sites == 0) return false;
    addWarning("the targets of " + std::to_string(sites) + " computed jump(s) or call(s) did not settle and stay unresolved in " +
               names + (functions > kNamed ? " and " + std::to_string(functions - kNamed) + " more" : ""));
    return true;
}

}  // namespace mint
