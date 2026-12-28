#include "mint/analysis/code_analyzer.h"
#include "mint/analysis/address_entries.h"
#include "mint/analysis/callee_cleanup.h"
#include "mint/analysis/no_return.h"
#include "mint/base/cancellation.h"
#include "mint/base/analysis_budget.h"

#include <algorithm>
#include <cstdio>
#include <iterator>
#include <limits>
#include <map>
#include <unordered_map>
#include <unordered_set>

namespace mint {
namespace {

constexpr size_t kMaxRecords = budget::defaults.instructions;
constexpr size_t kMaxFunctions = budget::defaults.functions;
constexpr size_t kMaxMemberships = 8000000;
constexpr size_t kMaxRelations = 4000000;

Status invalidState(const std::string& detail) {
    return Status::error(ErrorCode::kBadFormat, "analysis snapshot: " + detail);
}

bool cancelled(const CodeAnalyzer::Options& options) {
    return options.cancel != nullptr && options.cancel->load(std::memory_order_relaxed);
}

bool sameRecord(const InsnRecord& a, const InsnRecord& b, bool instructionId = true) {
    return a.address == b.address && a.size == b.size && a.flow == b.flow &&
           a.target == b.target && (!instructionId || a.id == b.id);
}

bool sameRanges(const std::vector<CodeAnalyzer::AddressRange>& a,
                const std::vector<CodeAnalyzer::AddressRange>& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (a[i].start != b[i].start || a[i].end != b[i].end) return false;
    }
    return true;
}

bool strictlySorted(const std::vector<Address>& addresses) {
    for (size_t i = 1; i < addresses.size(); ++i) {
        if (addresses[i - 1] >= addresses[i]) return false;
    }
    return true;
}

}  // namespace

Status CodeAnalyzer::prepareState(const ElfImage& image, const Options& options,
                                  std::vector<Root>* roots) {
    if (!image.loaded()) return invalidState("image was not loaded");
    if (options.userFunctionEntries.size() > kMaxFunctions || options.debugFunctionEntries.size() > kMaxFunctions || options.excludedRanges.size() > 100000) {
        return Status::error(ErrorCode::kTooLarge, "too many user function entries/data ranges");
    }
    std::vector<AddressRange> ranges = options.excludedRanges;
    // ARM ELF mapping symbols delimit code and inline data within their own
    // section. Debug symbol values are section offsets and can alias code VAs.
    std::vector<const ElfSymbol*> mappings;
    const auto& sections = image.sections();
    const bool armElf = (image.format() == ImageFormat::kElf64 || image.format() == ImageFormat::kElf32) &&
        (image.arch() == Arch::kAArch64 || image.arch() == Arch::kArm32 || image.arch() == Arch::kThumb);
    if (armElf) {
        for (const auto& symbol : image.symbols()) {
            cancellation::tick();
            if (symbol.undefined || !symbol.isMappingSymbol() || symbol.sectionIndex >= sections.size()) continue;
            const auto& section = sections[symbol.sectionIndex];
            if (!section.allocated() || !section.executable() || symbol.value < section.addr ||
                section.size > std::numeric_limits<Address>::max() - section.addr ||
                symbol.value - section.addr >= section.size) continue;
            mappings.push_back(&symbol);
        }
    }
    std::stable_sort(mappings.begin(), mappings.end(), [](const auto* a, const auto* b) {
        if (a->sectionIndex != b->sectionIndex) return a->sectionIndex < b->sectionIndex;
        return a->value < b->value;
    });
    for (size_t i = 0; i < mappings.size(); ++i) {
        const auto& symbol = *mappings[i];
        if (symbol.name[1] != 'd' || !image.memory().isExecutable(symbol.value)) continue;
        const auto* segment = image.memory().segmentAt(symbol.value);
        if (!segment || segment->start > std::numeric_limits<Address>::max() - segment->size) continue;
        const auto& section = sections[symbol.sectionIndex];
        Address end = std::min(segment->end(), section.addr + section.size);
        if (i + 1 < mappings.size() && mappings[i + 1]->sectionIndex == symbol.sectionIndex)
            end = std::min(end, mappings[i + 1]->value);
        if (symbol.value < end) ranges.push_back({symbol.value, end});
    }
    for (const AddressRange& range : ranges) {
        if (range.start >= range.end) return invalidState("excluded range must have start < end");
    }
    std::sort(ranges.begin(), ranges.end(), [](const AddressRange& a, const AddressRange& b) {
        return a.start < b.start;
    });
    std::vector<AddressRange> normalized;
    for (const AddressRange& range : ranges) {
        if (!normalized.empty() && normalized.back().end >= range.start) {
            normalized.back().end = std::max(normalized.back().end, range.end);
        } else normalized.push_back(range);
    }
    std::vector<Address> entries = options.userFunctionEntries;
    std::unordered_map<Address, Arch> entryModes;
    for (Address& entry : entries) {
        if (entry != kNoAddress) entryModes[image.canonicalAddress(entry)] = image.architectureAt(entry);
        entry = image.canonicalAddress(entry);
    }
    std::sort(entries.begin(), entries.end());
    entries.erase(std::unique(entries.begin(), entries.end()), entries.end());
    for (Address entry : entries) {
        ArchitectureDescription description;
        if (entry == kNoAddress || !image.memory().isExecutable(entry) ||
            !architectureDescription(entryModes[entry], &description) || entry % description.instructionAlignment != 0) {
            return invalidState("user function entry is not executable/aligned");
        }
        const auto next = std::upper_bound(normalized.begin(), normalized.end(), entry,
            [](Address value, const AddressRange& range) { return value < range.start; });
        if (next != normalized.begin() && entry < (next - 1)->end) {
            return invalidState("user function entry lies in an excluded range");
        }
    }
    Status status = disassembler_.open(image.arch());
    if (!status.ok()) return status;
    code_ = CodeMap{}; decidedBranches_.clear();
    functions_.clear(); knownEntries_.clear(); analyzed_.clear();
    functionBoundaries_.clear(); sortedFunctionBoundaries_.clear();
    unwindExtents_.clear(); symbolExtents_.clear(); foundedEntries_.clear(); everyEntry_.clear(); unwindStarts_.clear(); unwindMarks_.clear(); written_.reset();
    functionByEntry_.clear(); functionByInstruction_.clear(); callers_.clear();
    warnings_.clear(); stats_ = Stats{}; hasState_ = false;
    discardedSwitchProposals_ = false;
    imageArch_ = image.arch();
    branchModeHints_ = std::move(entryModes);
    instructionArchitectures_.clear();
    indirectFlowReports_.clear();
    addressEvidence_.clear();
    excludedRanges_ = std::move(normalized);
    userFunctionEntries_ = std::move(entries);
    debugFunctionEntries_.clear();
    for (Address pointer : options.debugFunctionEntries) {
        const Address entry = image.canonicalAddress(pointer);
        ArchitectureDescription description;
        if (pointer == kNoAddress || !image.memory().isExecutable(entry) || excluded(entry) ||
            !architectureDescription(image.architectureAt(pointer), &description) || entry % description.instructionAlignment != 0) continue;
        debugFunctionEntries_.push_back(entry);
        if (!branchModeHints_.count(entry)) branchModeHints_[entry] = image.architectureAt(pointer);
    }
    std::sort(debugFunctionEntries_.begin(), debugFunctionEntries_.end());
    debugFunctionEntries_.erase(std::unique(debugFunctionEntries_.begin(), debugFunctionEntries_.end()), debugFunctionEntries_.end());
    followedCalls_ = options.followCalls;
    linearSweepEnabled_ = options.linearSweepFallback;
    instructionLimit_ = options.maxInstructions;
    functionLimit_ = options.maxFunctions;
    roots->clear();
    for (Address entry : userFunctionEntries_) {
        functionBoundaries_.insert(entry);
        seedRoot(entry, FunctionOrigin::kUser, image.describeAddress(entry), roots);
    }
    collectRoots(image, options, roots);
    for (Root& root : *roots) if (root.decodeArch == Arch::kUnknown) root.decodeArch = image.architectureAt(root.address);
    return Status::success();
}

CodeAnalyzer::Snapshot CodeAnalyzer::snapshot() const {
    Snapshot result;
    const auto& records = code_.instructions();
    result.instructions.reserve(records.size());
    for (size_t i = 0; i < records.size();) {
        cancellation::checkpoint();
        const size_t end = std::min(i + 4096, records.size());
        result.instructions.insert(result.instructions.end(), records.begin() + i, records.begin() + end);
        i = end;
    }
    // Discard derived CFG data before copying the next function.
    result.functions.reserve(functions_.size());
    for (const Function& source : functions_) {
        cancellation::checkpoint();
        Function& function = result.functions.emplace_back(source);
        function.cfg = ControlFlowGraph{};
        function.tailCalls.clear();
        // Exception regions come from the LSDA and are re-derived with the CFG.
        // Clearing them keeps a cache file and a reloaded body indistinguishable.
        function.exceptionRegions.clear();
        function.exceptionSupport = ExceptionSupport::kAbsent;
        function.exceptionDiagnostic.clear();
        // Entry evidence and fall-off exits are derived too, and a cache file does
        // not carry them. Clearing both keeps an in-memory snapshot and a reloaded
        // cache indistinguishable here instead of letting one of them look proved.
        function.exitedTo.clear();
        function.entryEvidence = EntryEvidence::kCandidate;
        for(auto& jump:function.resolvedIndirectJumps) {
            jump.switchCases.clear();jump.selectorAddress=kNoAddress;jump.selectorRegister=0;jump.selectorWidth=0;jump.table=kNoAddress;jump.targetsProven=jump.openEnded=false;
        }
    }
    result.warnings = warnings_;
    result.functionBoundaries = sortedFunctionBoundaries_;
    result.reachedInstructionLimit = stats_.reachedInstructionLimit != 0;
    return result;
}

void CodeAnalyzer::adoptState(CodeAnalyzer&& state) {
    code_ = std::move(state.code_);
    functions_ = std::move(state.functions_);
    knownEntries_ = std::move(state.knownEntries_);
    analyzed_ = std::move(state.analyzed_);
    functionBoundaries_ = std::move(state.functionBoundaries_);
    sortedFunctionBoundaries_ = std::move(state.sortedFunctionBoundaries_);
    functionByEntry_ = std::move(state.functionByEntry_);
    functionByInstruction_ = std::move(state.functionByInstruction_);
    callers_ = std::move(state.callers_);
    warnings_ = std::move(state.warnings_);
    excludedRanges_ = std::move(state.excludedRanges_);
    userFunctionEntries_ = std::move(state.userFunctionEntries_);
    debugFunctionEntries_ = std::move(state.debugFunctionEntries_);
    imageArch_ = state.imageArch_;
    branchModeHints_ = std::move(state.branchModeHints_);
    instructionArchitectures_ = std::move(state.instructionArchitectures_);
    indirectFlowReports_ = std::move(state.indirectFlowReports_);
    addressEvidence_ = std::move(state.addressEvidence_);
    labels_ = std::move(state.labels_);
    unwindStarts_ = std::move(state.unwindStarts_);
    unwindMarks_ = std::move(state.unwindMarks_);
    unwindExtents_ = std::move(state.unwindExtents_);
    symbolExtents_ = std::move(state.symbolExtents_);
    foundedEntries_ = std::move(state.foundedEntries_);
    everyEntry_ = std::move(state.everyEntry_);
    written_ = std::move(state.written_);
    exceptionEvidence_ = std::move(state.exceptionEvidence_);
    exceptionFrames_ = std::move(state.exceptionFrames_);
    answersFromRuns_ = state.answersFromRuns_;
    decidesBranches_ = state.decidesBranches_;
    decidedBranches_ = std::move(state.decidedBranches_);
    openBranches_ = std::move(state.openBranches_);
    noReturn_ = std::move(state.noReturn_);
    leavingJumps_ = std::move(state.leavingJumps_);
    followsEnds_ = state.followsEnds_;
    followedCalls_ = state.followedCalls_;
    linearSweepEnabled_ = state.linearSweepEnabled_;
    instructionLimit_ = state.instructionLimit_;
    functionLimit_ = state.functionLimit_;
    hasState_ = state.hasState_;
    discardedSwitchProposals_ = state.discardedSwitchProposals_;
    stats_ = state.stats_;
}

Status CodeAnalyzer::restore(const ElfImage& image, const Options& options, const Snapshot& state) try {
    budget::GraphScope edges;
    if (state.instructions.size() > std::min(kMaxRecords, options.maxInstructions) ||
        state.functions.size() > std::min(kMaxFunctions, options.maxFunctions) ||
        state.functionBoundaries.size() > kMaxRecords || state.warnings.size() > 256) {
        return invalidState("record/function/warning limit exceeded");
    }
    for (const auto& warning : state.warnings) {
        if (warning.size() > 4096 || warning.find('\0') != std::string::npos) return invalidState("invalid warning text");
    }
    CodeAnalyzer prepared;
    // A truncated body never closes a guarded table, here as in discovery.
    prepared.stats_.reachedInstructionLimit = state.reachedInstructionLimit ? 1 : 0;
    std::vector<Root> roots;
    Status status = prepared.prepareState(image, options, &roots);
    if (!status.ok()) return status;
    if (strictlySorted(state.functionBoundaries)) {
        // The labels are not saved. They are what the boundaries lack, and are looked at again below.
        std::set_difference(prepared.sortedFunctionBoundaries_.begin(), prepared.sortedFunctionBoundaries_.end(),
                            state.functionBoundaries.begin(), state.functionBoundaries.end(), std::inserter(prepared.labels_, prepared.labels_.end()));
        if (!prepared.labels_.empty() && !(status = prepared.prepareState(image, options, &roots)).ok()) return status;
    }
    if (!strictlySorted(state.functionBoundaries) ||
        state.functionBoundaries != prepared.sortedFunctionBoundaries_) {
        return invalidState("authoritative function boundaries changed");
    }
    size_t modeMemberships = 0;
    for (const Function& function : state.functions) {
        const bool arm = image.arch() == Arch::kArm32 || image.arch() == Arch::kThumb;
        ArchitectureDescription descriptor;
        if (!architectureDescription(function.decodeArch, &descriptor) ||
            (arm ? function.decodeArch != Arch::kArm32 && function.decodeArch != Arch::kThumb : function.decodeArch != image.arch()) ||
            function.instructions.size() > kMaxMemberships - modeMemberships)
            return invalidState("function architecture/membership is incompatible with image");
        modeMemberships += function.instructions.size();
        for (Address address : function.instructions) {
            cancellation::tick();
            const auto previous = prepared.instructionArchitectures_.emplace(address, function.decodeArch);
            if (!previous.second && previous.first->second != function.decodeArch) return invalidState("shared instruction has conflicting decode modes");
        }
    }
    Address previous = 0;
    for (size_t i = 0; i < state.instructions.size(); ++i) {
        if (cancelled(options)) return Status::error(ErrorCode::kCancelled, "restore cancelled");
        const InsnRecord& record = state.instructions[i];
        if ((i != 0 && record.address <= previous) || record.address == kNoAddress ||
            record.size == 0 || record.size > 16 ||
            static_cast<u8>(record.flow) > static_cast<u8>(kLastFlowKind) ||
            record.address > std::numeric_limits<Address>::max() - record.size ||
            !image.memory().isExecutable(record.address) || prepared.excluded(record.address) ||
            prepared.decodeLimit(record.address, record.size) != record.size ||
            image.memory().viewAt(record.address, record.size).size() != record.size) {
            return invalidState("invalid instruction address/range/flow");
        }
        InsnRecord decoded;
        prepared.decodeRecord(image, record.address, &decoded);
        if (decoded.flow == FlowKind::kCondJump && (record.flow == FlowKind::kJump || record.flow == FlowKind::kNormal)) {
            const bool taken = record.flow == FlowKind::kJump;
            prepared.decidedBranches_.emplace(record.address, DecidedBranch{decoded, kNoAddress, taken});
            decoded.decide(taken);
        }
        if (!sameRecord(record, decoded)) return invalidState("instruction does not match current bytes");
        previous = record.address;
        prepared.code_.insert(decoded);
    }
    prepared.code_.finalize();
    for (auto& [address, branch] : prepared.decidedBranches_) {
        const auto runsInto = [&](const InsnRecord& record) {
            const InsnRecord* before = prepared.code_.before(record.address);
            return before != nullptr && (before->flow == FlowKind::kNormal || before->flow == FlowKind::kCondJump) ? before : nullptr;
        };
        const auto mode = prepared.instructionArchitectures_.find(address);
        DecidedBranch again;
        if (mode == prepared.instructionArchitectures_.end() ||
            !prepared.branchJudge_.decide(image.memory(), mode->second, branch.jump, runsInto, &again) || again.taken != branch.taken)
            return invalidState("the code in front of a jump does not decide it");
        branch = again;
    }
    prepared.rememberEntries(state.functions);
    std::unordered_map<Address, Root> automatic;
    for (const Root& root : roots) automatic.emplace(root.address, root);
    // The code around these decided about their mode, so it is taken as it was saved.
    std::unordered_set<Address> unwound;
    for (Address pointer : prepared.unwindStarts_) unwound.insert(image.canonicalAddress(pointer));
    size_t memberships = 0, relations = 0, resolvedRecords = 0;
    std::vector<u8> owners(state.instructions.size(), 0);
    previous = 0;
    for (size_t fi = 0; fi < state.functions.size(); ++fi) {
        if (cancelled(options)) return Status::error(ErrorCode::kCancelled, "restore cancelled");
        Function function = state.functions[fi];
        // Tail-state evidence is transient even in an in-memory snapshot.
        function.tailCalls.clear();
        if ((fi != 0 && function.entry <= previous) || function.entry == kNoAddress ||
            !image.memory().isExecutable(function.entry) || prepared.excluded(function.entry) ||
            static_cast<u8>(function.origin) > static_cast<u8>(kLastFunctionOrigin) ||
            function.name.size() > 4096 || function.name.find('\0') != std::string::npos ||
            !strictlySorted(function.instructions) || !strictlySorted(function.callees) ||
            function.instructions.size() > kMaxMemberships - memberships ||
            function.callees.size() > kMaxRelations - relations ||
            function.resolvedIndirectJumps.size() > kMaxFunctions - resolvedRecords) {
            return invalidState("invalid function entry/origin/body/relations");
        }
        previous = function.entry;
        memberships += function.instructions.size(); relations += function.callees.size();
        resolvedRecords += function.resolvedIndirectJumps.size();
        const auto root = automatic.find(function.entry);
        if (root != automatic.end()) {
            const std::string expected = root->second.name.empty() ? generatedName(image, function.entry) : root->second.name;
            if (function.origin != root->second.origin || function.name != expected || function.decodeArch != root->second.decodeArch)
                return invalidState("function provenance/name/mode differs from roots");
        } else if (function.origin != FunctionOrigin::kCallTarget && function.origin != FunctionOrigin::kLinearSweep &&
                   !prepared.knownByAddressOnly(function) && !(function.origin == FunctionOrigin::kUnwind && unwound.count(function.entry) != 0)) {
            return invalidState("function has unsupported provenance");
        }
        const auto modeHint = prepared.branchModeHints_.find(function.entry);
        if (modeHint != prepared.branchModeHints_.end() && modeHint->second != function.decodeArch)
            return invalidState("function mode differs from encoded call/branch target");
        if (function.origin == FunctionOrigin::kLinearSweep &&
            (!options.linearSweepFallback || image.arch() != Arch::kAArch64)) return invalidState("disabled sweep provenance");
        if (function.instructions.empty()) {
            if (!function.incomplete || function.lowAddress != function.entry || function.highAddress != function.entry ||
                !function.callees.empty() || !function.resolvedIndirectJumps.empty() || function.indirectJumps || function.undecodableSites ||
                (!state.reachedInstructionLimit && !image.memory().viewAt(function.entry, 1).empty())) {
                return invalidState("empty function is not a bounded incomplete placeholder");
            }
            function.cfg = ControlFlowGraph{};
            prepared.functions_.push_back(std::move(function));
            continue;
        }
        if (!std::binary_search(function.instructions.begin(), function.instructions.end(), function.entry)) return invalidState("function does not own its entry");
        // Exception regions are derived, not persisted. Take them from the freshly
        // parsed LSDA and keep only pads the restored body actually owns: a cache
        // written before pad decoding must not invent a block that is missing.
        function.exceptionRegions.clear();
        function.exceptionSupport = ExceptionSupport::kAbsent;
        function.exceptionDiagnostic.clear();
        if (const auto evidence = prepared.exceptionEvidence_.find(function.entry);
            evidence != prepared.exceptionEvidence_.end()) {
            function.exceptionSupport = evidence->second.support;
            function.exceptionDiagnostic = evidence->second.diagnostic;
            if (evidence->second.support == ExceptionSupport::kDecoded) {
                for (const ExceptionRegion& region : evidence->second.regions) {
                    if (region.landingPad == kNoAddress) continue;
                    if (!std::binary_search(function.instructions.begin(),
                                            function.instructions.end(), region.landingPad)) continue;
                    function.exceptionRegions.push_back(region);
                }
            }
        }
        Address low = function.entry, high = function.entry;
        u32 indirectCount = 0, invalidCount = 0;
        std::map<Address, std::vector<Address>> resolved;
        for (const auto& jump : function.resolvedIndirectJumps) {
            if (jump.targets.size() > kMaxRelations - relations || !resolved.emplace(jump.branch, jump.targets).second) return invalidState("invalid resolved branch list");
            relations += jump.targets.size();
        }
        for(auto& jump:function.resolvedIndirectJumps) {
            jump.switchCases.clear();jump.selectorAddress=kNoAddress;jump.selectorRegister=0;jump.selectorWidth=0;jump.table=kNoAddress;jump.targetsProven=jump.openEnded=false;
        }
        // Saved targets only describe a candidate CFG. Re-lift exact current
        // bytes and prove its finite target sets before any cached edge or
        // recovered call is trusted. A self-supporting seedless SSA cycle is
        // explicitly unknown in the finite-set pass.
        function.cfg = ControlFlowGraph::build(prepared.code_, function.instructions, function.entry,
                                               function.resolvedIndirectJumps,
                                               function.exceptionRegions);
        IndirectFlowReport proof;
        prepared.proveIndirectFlow(image, function, &proof);
        function.tailCalls=proof.tailCalls;
        // Selector/case metadata is transient. Even an in-memory snapshot may
        // not supply trusted labels; reconstruct them from the same fresh proof.
        for(auto& jump:function.resolvedIndirectJumps) {
            for(const auto& site:proof.sites)if((site.complete||site.candidate)&&!site.call&&site.address==jump.branch) {
                describeJump(site, &jump);
                break;
            }
        }
        if (!proof.sites.empty() || !proof.tailCalls.empty()) {
            for (const auto& site : proof.sites) if (site.complete || site.candidate)
                for (const auto& target : site.targets) prepared.branchModeHints_[target.address] = target.decodeArch;
            prepared.indirectFlowReports_[function.entry] = std::move(proof);
        }
        for (Address address : function.instructions) {
            const InsnRecord* record = prepared.code_.find(address);
            if (record == nullptr) return invalidState("function owns a missing instruction");
            owners[prepared.code_.lowerBound(address)] = 1;
            low = std::min(low, address); high = std::max(high, record->next());
            invalidCount += record->flow == FlowKind::kInvalid;
            indirectCount += isIndirectJump(record->flow);
            const auto saved = resolved.find(address);
            if (isIndirectJump(record->flow)) {
                std::vector<Address> targets;
                const bool found = prepared.recoverBranchTargets(image, function.entry, *record, &targets);
                if (found != (saved != resolved.end()) || (found && saved->second != targets)) return invalidState("indirect branch recovery differs from current image");
            } else if (saved != resolved.end()) return invalidState("resolved entry is not an indirect branch");
        }
        for (const auto& jump : resolved) if (!std::binary_search(function.instructions.begin(), function.instructions.end(), jump.first)) return invalidState("resolved branch is outside its function");
        if (function.lowAddress != low || function.highAddress != high || function.indirectJumps != indirectCount || function.undecodableSites != invalidCount) return invalidState("function extent/statistics mismatch");

        // Re-proof can reattach selector/case labels but preserves branch
        // addresses and ordered targets. The validated CFG already has every
        // block, edge and predecessor implied by those inputs.
        prepared.functions_.push_back(std::move(function));
    }
    // The bodies must be what the walks of an analysis find. Those end at a call of a function that never
    // returns and at a jump that leaves, and all bodies together show which ones these are.
    prepared.deriveEnds(image);
    for (const Function& function : prepared.functions_) if (function.noReturn) prepared.noReturn_.insert(function.entry);
    deriveRemovedArguments(prepared.code_, image.memory(), &prepared.functions_);
    prepared.leavingJumps_ = prepared.findLeavingJumps(image);
    std::unordered_set<Address> entries;
    entries.reserve(prepared.functions_.size() * 2);
    for (const Function& function : prepared.functions_) entries.insert(function.entry);
    for (const Function& function : prepared.functions_) {
        if (cancelled(options)) return Status::error(ErrorCode::kCancelled, "restore cancelled");
        if (function.instructions.empty()) continue;
        std::unordered_set<Address> reached, callees;
        const auto leaving = prepared.leavingJumps_.find(function.entry);
        const auto leaves = [&](const InsnRecord& jump) { return leaving != prepared.leavingJumps_.end() && leaving->second.count(jump.address) != 0; };
        // The cuts of an ordinary analysis: a body stops at the entry of a neighbour, unless a jump that stays leads there.
        std::unordered_set<Address> targets;
        for (Address address : function.instructions) {
            const InsnRecord& record = *prepared.code_.find(address);
            if ((record.flow == FlowKind::kJump || record.flow == FlowKind::kCondJump) && record.hasKnownTarget() && !leaves(record)) targets.insert(record.target);
        }
        for (const ResolvedIndirectJump& jump : function.resolvedIndirectJumps) targets.insert(jump.targets.begin(), jump.targets.end());
        const auto cut = [&](Address address) { return address != function.entry && entries.count(address) != 0 && targets.count(address) == 0; };
        std::vector<Address> pending{function.entry};
        // Landing pads are reached by the unwinder, not by a branch, so they are
        // walk roots here too. Without them every pad instruction would read as
        // unreachable and a correct cached body would be rejected.
        for (const ExceptionRegion& region : function.exceptionRegions) {
            if (region.landingPad != kNoAddress) pending.push_back(region.landingPad);
        }
        std::unordered_map<Address, const ResolvedIndirectJump*> resolved;
        for (const ResolvedIndirectJump& jump : function.resolvedIndirectJumps) resolved.emplace(jump.branch, &jump);
        bool incomplete = false, missing = false;
        auto follow = [&](Address address, bool jump = false) {
            if (prepared.excluded(address)) return;
            const auto mode = prepared.branchModeHints_.find(address);
            const bool interworking = (function.decodeArch == Arch::kArm32 || function.decodeArch == Arch::kThumb) &&
                mode != prepared.branchModeHints_.end() && mode->second != function.decodeArch;
            if ((address != function.entry && prepared.functionBoundaries_.count(address)) || interworking || cut(address)) { callees.insert(address); return; }
            if (!std::binary_search(function.instructions.begin(), function.instructions.end(), address)) {
                // Decoded but owned elsewhere: a neighbour the body runs into, so
                // the walk ends here. Its callees belong to the neighbour. A jump
                // that does not leave has its target in the body.
                if (prepared.code_.find(address) != nullptr) { callees.insert(address); missing |= jump; return; }
                if (!image.memory().isExecutable(address) || image.memory().viewAt(address, 1).empty() || state.reachedInstructionLimit) incomplete = true;
                else missing = true;
                return;
            }
            pending.push_back(address);
        };
        const auto jumpFrom = [&](const InsnRecord& record) {
            if (!leaves(record)) follow(record.target, true);
            else if (!prepared.excluded(record.target)) callees.insert(record.target);
        };
        const auto callThroughPointer = [&](Address address) {
            if (const auto* site = prepared.provenIndirectSite(function.entry, address, true))
                for (const auto& target : site->targets) if (!prepared.excluded(target.address)) callees.insert(target.address);
        };
        std::unordered_set<Address> owned(function.instructions.begin(), function.instructions.end());
        while (!pending.empty()) {
            cancellation::tick();
            const Address address = pending.back(); pending.pop_back();
            if (owned.count(address) == 0) continue; // neighbours are followed by their own body
            if (!reached.insert(address).second) continue;
            const InsnRecord& record = *prepared.code_.find(address);
            if ((record.flow == FlowKind::kJump || record.flow == FlowKind::kCondJump) && record.hasKnownTarget()) prepared.noteImportThunk(image, record.target);
            switch (record.flow) {
                case FlowKind::kBreakpoint:
                case FlowKind::kNormal: case FlowKind::kCondReturn: follow(record.next()); break;
                case FlowKind::kCondJump:
                    follow(record.next());
                    if (record.hasKnownTarget()) jumpFrom(record); else incomplete = true;
                    break;
                case FlowKind::kJump:
                    if (record.hasKnownTarget()) jumpFrom(record); else incomplete = true;
                    break;
                case FlowKind::kCall: case FlowKind::kIndirectCall:
                    if (record.hasKnownTarget() && !prepared.excluded(record.target)) callees.insert(record.target);
                    if (record.flow == FlowKind::kIndirectCall) callThroughPointer(address);
                    if (!prepared.callEndsPath(image, function.entry, record)) follow(record.next());
                    break;
                case FlowKind::kCondIndirectJump:
                    follow(record.next());
                    [[fallthrough]];
                case FlowKind::kIndirectJump: {
                    const auto jump = resolved.find(address);
                    if (jump == resolved.end()) {
                        callThroughPointer(address);
                        incomplete |= prepared.importSlot(image, function.entry, record) == kNoAddress && !prepared.leavesThroughPointer(function.entry, address);
                        break;
                    }
                    if (const auto* site = prepared.provenIndirectSite(function.entry, address, false))
                        incomplete |= site->candidate;
                    for (Address target : jump->second->targets) follow(target);
                    break;
                }
                case FlowKind::kInvalid: incomplete = true; break;
                case FlowKind::kReturn: case FlowKind::kTrap: break;
            }
        }
        std::vector<Address> expectedCallees(callees.begin(), callees.end());
        std::sort(expectedCallees.begin(), expectedCallees.end());
        // Callees are a superset of what the final membership re-derives: a cut
        // can append the exit it removed, so an entry can be a callee without a
        // remaining instruction. Every re-derived callee must be present.
        const bool calleesCovered = std::includes(function.callees.begin(), function.callees.end(),
                                                  expectedCallees.begin(), expectedCallees.end());
        if (missing || reached.size() != function.instructions.size() || !calleesCovered ||
            (incomplete && !function.incomplete) || (!incomplete && function.incomplete && !state.reachedInstructionLimit)) {
            return invalidState("function reachability/callees/completeness mismatch");
        }
    }
    if (std::find(owners.begin(), owners.end(), u8(0)) != owners.end()) return invalidState("unowned global code record");
    if (!prepared.settleBranches()) return invalidState("something else leads into the code that decides a jump");
    prepared.warnings_ = state.warnings;
    prepared.stats_ = Stats{};
    for (const Function& function : prepared.functions_) {
        prepared.knownEntries_.insert(function.entry); prepared.analyzed_.insert(function.entry);
        prepared.stats_.blocks += function.cfg.size(); prepared.stats_.edges += function.cfg.edgeCount();
        prepared.stats_.indirectJumps += function.indirectJumps; prepared.stats_.undecodableSites += function.undecodableSites;
        prepared.stats_.incompleteFunctions += function.incomplete;
        prepared.stats_.functionsFromSweep += function.origin == FunctionOrigin::kLinearSweep;
    }
    prepared.stats_.instructions = prepared.code_.size(); prepared.stats_.functions = prepared.functions_.size();
    prepared.stats_.reachedInstructionLimit = state.reachedInstructionLimit ? 1 : 0;
    prepared.hasState_ = true;
    prepared.buildIndexes();
    prepared.classifyEntries(image);
    // What spoke for an entry that only an address names is not saved, so it has to be found again.
    std::set<Address> labels;
    status = prepared.collectAddressEvidence(image, options, &prepared.addressEvidence_, &labels);
    if (!status.ok()) return status;
    if (!std::includes(labels.begin(), labels.end(), prepared.labels_.begin(), prepared.labels_.end()))
        return invalidState("a relocation names a function that is missing");
    for (const Function& function : prepared.functions_) {
        if (!prepared.knownByAddressOnly(function)) continue;
        const auto evidence = prepared.addressEvidence_.find(function.entry);
        if (evidence == prepared.addressEvidence_.end() || evidence->second.origin != function.origin ||
            image.calledArchitecture(evidence->second.pointer) != function.decodeArch)
            return invalidState("nothing names the address of a function that is known by it");
    }
    status = disassembler_.open(image.arch());
    if (!status.ok()) return status;
    adoptState(std::move(prepared));
    if (options.progress) options.progress->store(100, std::memory_order_relaxed);
    return Status::success();
} catch (const budget::Exceeded& excess) {
    return excess.status();
}

Status CodeAnalyzer::reanalyzeChanged(const ElfImage& image, const Options& options,
                                      const std::vector<AddressRange>& dirtyRanges,
                                      IncrementalResult* result) {
    return reanalyzeForEdit(image, options, dirtyRanges, result, nullptr);
}

Status CodeAnalyzer::reanalyzeForEdit(const ElfImage& image, const Options& options,
                                     const std::vector<AddressRange>& dirtyRanges,
                                     IncrementalResult* result, CodeAnalyzer* previous) try {
    IncrementalResult local;
    if (result == nullptr) result = &local;
    *result = {};
    std::unique_ptr<CodeAnalyzer> trial;
    auto fallback = [&](const std::string& reason) {
        result->reason = reason; result->used = false;
        // Release the abandoned trial before allocating a full replacement.
        trial.reset();
        if (previous) previous->adoptState(std::move(*this));
        const Status status = analyze(image, options);
        result->functionsReanalyzed = functions_.size();
        return status;
    };
    if (!hasState_ || !code_.finalized() || imageArch_ != image.arch()) return fallback("no compatible prior analysis");
    if (stats_.reachedInstructionLimit || functions_.size() >= options.maxFunctions) return fallback("prior analysis reached a resource limit");
    if (dirtyRanges.empty() || dirtyRanges.size() > 100000) return fallback("no bounded instruction patch range");
    trial = std::make_unique<CodeAnalyzer>();
    auto& prepared = *trial;
    prepared.labels_ = labels_;
    prepared.answersFromRuns_ = answersFromRuns_;
    prepared.noReturn_ = noReturn_;
    prepared.leavingJumps_ = leavingJumps_;
    prepared.followsEnds_ = followsEnds_;
    std::vector<Root> roots;
    Status status = prepared.prepareState(image, options, &roots);
    if (!status.ok()) return status;
    if (userFunctionEntries_ != prepared.userFunctionEntries_ || debugFunctionEntries_ != prepared.debugFunctionEntries_ || !sameRanges(excludedRanges_, prepared.excludedRanges_) ||
        followedCalls_ != options.followCalls || linearSweepEnabled_ != options.linearSweepFallback ||
        instructionLimit_ != options.maxInstructions || functionLimit_ != options.maxFunctions ||
        sortedFunctionBoundaries_ != prepared.sortedFunctionBoundaries_) return fallback("analysis options or authoritative roots/data boundaries changed");

    std::vector<AddressRange> dirty = dirtyRanges;
    for (const auto& range : dirty) if (range.start >= range.end) return fallback("invalid dirty byte range");
    std::sort(dirty.begin(), dirty.end(), [](const AddressRange& a, const AddressRange& b) { return a.start < b.start; });
    std::vector<AddressRange> merged;
    for (const auto& range : dirty) {
        cancellation::tick();
        if (!merged.empty() && merged.back().end >= range.start) merged.back().end = std::max(merged.back().end, range.end);
        else merged.push_back(range);
    }
    for (const ElfRelocation& relocation : image.relocations()) {
        cancellation::tick();
        if (!relocation.symbolName.empty()) for (const auto& range : merged) {
            cancellation::tick();
            if (relocation.offset < range.end && range.start < relocation.offset + image.pointerSize()) return fallback("patch includes the slot of an import");
        }
    }
    std::unordered_set<Address> changedInstructions;
    auto knownData = [&](Address start, Address end) {
        if (start >= end) return true;
        const auto* segment = image.memory().segmentAt(start);
        if (!segment || end > segment->end() || image.memory().viewAt(start, end - start).size() != end - start ||
            image.memory().hasOverlaps()) return false;
        if (!segment->executable()) return true;
        const auto upper = std::upper_bound(excludedRanges_.begin(), excludedRanges_.end(), start,
            [](Address address, const AddressRange& range) { return address < range.start; });
        return upper != excludedRanges_.begin() && std::prev(upper)->end >= end;
    };
    for (const auto& range : merged) {
        Address covered = range.start;
        const Address earliest = range.start > 24 ? range.start - 24 : 0;
        for (size_t i = code_.lowerBound(earliest); i < code_.size(); ++i) {
            cancellation::tick();
            const InsnRecord& record = code_.instructions()[i];
            if (record.address >= range.end) break;
            if (record.next() <= range.start) continue;
            if (record.address > covered && !knownData(covered, record.address)) return fallback("patch includes unclassified code/data gap");
            changedInstructions.insert(record.address);
            covered = std::max(covered, record.next());
        }
        if (covered < range.end && !knownData(covered, range.end)) return fallback("patch includes bytes outside known instructions/authoritative data");
    }
    std::unordered_set<Address> affected;
    for (const Function& function : functions_) {
        for (Address address : function.instructions) {
            cancellation::tick();
            if (changedInstructions.count(address)) { affected.insert(function.entry); break; }
        }
    }
    if (affected.empty() && !changedInstructions.empty()) return fallback("patched instructions have no known function owners");
    prepared.indirectFlowReports_ = indirectFlowReports_;
    for (const auto& item : branchModeHints_) prepared.branchModeHints_.emplace(item);
    size_t reproofInstructions = 0;
    for (const Function& function : functions_) {
        cancellation::tick();
        const auto saved = indirectFlowReports_.find(function.entry);
        // A failed table proof has no complete dependency set. In particular,
        // undo can repair an invalid entry outside all known instructions.
        // Recheck unresolved dispatchers even for otherwise data-only edits;
        // a newly valid proposal must trigger ordinary full case discovery.
        bool unknownExit = (function.decodeArch == Arch::kX86_64 || function.decodeArch == Arch::kAArch64) &&
            function.indirectJumps > function.resolvedIndirectJumps.size();
        if(function.decodeArch==Arch::kX86_64)for(auto address:function.instructions) {
            cancellation::tick();
            const auto* insn=code_.find(address);
            if(insn && insn->flow==FlowKind::kJump && insn->target!=function.entry && functionBoundaries_.count(insn->target) &&
                std::none_of(function.tailCalls.begin(),function.tailCalls.end(),[&](const auto& tail){return tail.branch==address;}))unknownExit=true;
        }
        if (saved == indirectFlowReports_.end() && !unknownExit) continue;
        bool dependent = affected.count(function.entry) != 0 || unknownExit;
        const auto overlaps = [&](const auto& dependency) {
            cancellation::tick();
            const auto range = std::lower_bound(merged.begin(), merged.end(), dependency.start,
                [](const auto& item, Address start) { return item.end <= start; });
            return range != merged.end() && range->start < dependency.end;
        };
        if (!dependent && saved != indirectFlowReports_.end()) {
            for (const auto& site : saved->second.sites) {
                if (std::any_of(site.dependencies.begin(), site.dependencies.end(), overlaps)) { dependent = true; break; }
            }
            const auto& tails = saved->second.tailDependencies;
            if (!dependent) dependent = std::any_of(tails.begin(), tails.end(), overlaps);
        }
        if (!dependent) continue;
        if (cancelled(options)) return Status::error(ErrorCode::kCancelled, "incremental indirect proof cancelled");
        if (function.instructions.size() > 1000000 - reproofInstructions) return fallback("incremental indirect proof budget exceeded");
        reproofInstructions += function.instructions.size();
        IndirectFlowReport current;
        proveIndirectFlow(image, function, &current);
        const IndirectFlowReport empty;
        if (!sameProvenFlow(image, saved == indirectFlowReports_.end() ? empty : saved->second, current)) return fallback("general indirect-flow target dependency changed");
        prepared.indirectFlowReports_[function.entry] = std::move(current);
    }
    const auto preparedFunction = [&](Address entry) -> const Function* {
        for (const Function& function : prepared.functions_) {
            cancellation::tick();
            if (function.entry == entry) return &function;
        }
        return nullptr;
    };
    for (const Function& old : functions_) {
        if (!affected.count(old.entry)) continue;
        if (old.incomplete || old.instructions.empty()) return fallback("affected function has unresolved/incomplete flow");
        // The bytes can have told the mode of a function that only the unwind table names.
        if (old.origin == FunctionOrigin::kUnwind && image.calledArchitecture(ArmModes{}.pointerTo(image, old.entry)) != old.decodeArch)
            return fallback("the patched bytes tell another mode");
        // A stub of a PE file has the name of the function that it leads to.
        if (const std::string import = image.format() == ImageFormat::kPe64 ? image.importName(old.entry) : std::string{}; !import.empty() && import != old.name)
            return fallback("a patched stub leads to another import");
        std::vector<Root> pending;
        prepared.descend(image, options, Root{old.entry, old.origin, old.name, old.decodeArch}, &pending);
        if (cancelled(options)) return Status::error(ErrorCode::kCancelled, "incremental analysis cancelled");
        if (preparedFunction(old.entry) == nullptr) return fallback("affected function no longer decodes");
    }
    // Exception pads are not statically reachable either, so a re-descended body
    // must decode them again or membership would look changed. `prepared` only
    // holds the affected functions here, which is exactly the set to revisit.
    prepared.decodeExceptionHandlers(image, options);
    prepared.code_.finalize();
    if (!prepared.settleBranches()) return fallback("another way into the code that decides a jump");
    // The re-descended bodies have to stop at the same neighbours as before, or a
    // correct cut elsewhere would read as a topology change.
    prepared.detachAbsorbedEntries(image, functions_);
    for (const Function& old : functions_) {
        if (!affected.count(old.entry)) continue;
        const Function* replacement = preparedFunction(old.entry);
        if (replacement == nullptr) return fallback("affected function no longer decodes");
        if (replacement->decodeArch != old.decodeArch || replacement->instructions != old.instructions || replacement->callees != old.callees ||
            replacement->incomplete != old.incomplete || replacement->indirectJumps != old.indirectJumps ||
            replacement->undecodableSites != old.undecodableSites || replacement->lowAddress != old.lowAddress || replacement->highAddress != old.highAddress ||
            replacement->resolvedIndirectJumps.size() != old.resolvedIndirectJumps.size()) return fallback("patched function flow topology changed");
        std::map<Address, std::vector<Address>> oldTargets, newTargets;
        for (const auto& jump : old.resolvedIndirectJumps) oldTargets.emplace(jump.branch, jump.targets);
        for (const auto& jump : replacement->resolvedIndirectJumps) newTargets.emplace(jump.branch, jump.targets);
        if (oldTargets != newTargets) return fallback("patched indirect targets changed");
    }
    bool localBranchesChanged = false;
    for (const Function& function : prepared.functions_) {
        for (Address address : function.instructions) {
            cancellation::tick();
            const InsnRecord* old = code_.find(address);
            const InsnRecord* replacement = prepared.code_.find(address);
            if (old == nullptr || replacement == nullptr) return fallback("instruction membership changed");
            if (!sameRecord(*old, *replacement, false)) {
                // A local branch may change its destination while all owners
                // retain exactly the same instruction membership. Calls,
                // indirect flow, new roots and changed decoding still require
                // discovery; do not reuse their old evidence.
                const bool localBranch = old->address == replacement->address && old->size == replacement->size &&
                    old->flow == replacement->flow && (old->flow == FlowKind::kJump || old->flow == FlowKind::kCondJump) &&
                    std::find(function.instructions.begin(),function.instructions.end(),old->target)!=function.instructions.end() &&
                    std::find(function.instructions.begin(),function.instructions.end(),replacement->target)!=function.instructions.end();
                if (!localBranch) return fallback("instruction size/flow/nonlocal target changed");
                const auto proof = indirectFlowReports_.find(function.entry);
                if (function.indirectJumps || (proof != indirectFlowReports_.end() && !proof->second.sites.empty()))
                    return fallback("local branch changes indirect-flow proof context");
                localBranchesChanged = true;
            }
        }
    }

    // Immutable pointer slots and switch tables may live outside their owning
    // function. Check every unaffected indirect dependency before reusing it.
    for (const Function& function : functions_) {
        if (affected.count(function.entry)) continue;
        std::map<Address, std::vector<Address>> saved;
        for (const auto& jump : function.resolvedIndirectJumps) saved.emplace(jump.branch, jump.targets);
        for (Address address : function.instructions) {
            cancellation::tick();
            const InsnRecord* old = code_.find(address);
            if (old->flow != FlowKind::kIndirectCall && !isIndirectJump(old->flow)) continue;
            InsnRecord current;
            prepared.decodeRecord(image, address, &current, function.decodeArch);
            if (!sameRecord(*old, current)) return fallback("unaffected indirect pointer dependency changed");
            if (isIndirectJump(old->flow)) {
                std::vector<Address> targets;
                const bool recovered = prepared.recoverBranchTargets(image, function.entry, current, &targets);
                const auto previous = saved.find(address);
                if (recovered != (previous != saved.end()) || (recovered && previous->second != targets)) return fallback("unaffected switch-table dependency changed");
            }
        }
    }
    CodeMap combined;
    for (const InsnRecord& old : code_.instructions()) {
        cancellation::tick();
        const InsnRecord* replacement = prepared.code_.find(old.address);
        combined.insert(replacement ? *replacement : old);
    }
    combined.finalize();
    std::unordered_map<Address, Function> replacements;
    for (Function& function : prepared.functions_) replacements.emplace(function.entry, std::move(function));
    prepared.code_ = std::move(combined);
    prepared.functions_.clear();
    prepared.functions_.reserve(functions_.size());
    for (const auto& function : functions_) {
        cancellation::tick();
        prepared.functions_.push_back(function);
    }
    for (const auto& item : instructionArchitectures_) {
        cancellation::tick();
        prepared.instructionArchitectures_.emplace(item);
    }
    budget::GraphScope edges;
    for (Function& function : prepared.functions_) {
        cancellation::tick();
        const auto replacement = replacements.find(function.entry);
        if (replacement != replacements.end()) {
            const ControlFlowGraph cfg = function.cfg;
            function = std::move(replacement->second);
            function.cfg = localBranchesChanged ? ControlFlowGraph::build(prepared.code_,function.instructions,function.entry,function.resolvedIndirectJumps,function.exceptionRegions) : cfg;
        }
        if (!localBranchesChanged || replacement == replacements.end())
            budget::GraphScope::charge(function.cfg.edgeCount() + function.cfg.exceptionEdgeCount());
        prepared.knownEntries_.insert(function.entry); prepared.analyzed_.insert(function.entry);
    }
    prepared.warnings_ = warnings_;
    prepared.stats_ = stats_;
    if (localBranchesChanged) {
        prepared.stats_.blocks = prepared.stats_.edges = 0;
        for (const auto& function : prepared.functions_) {
            prepared.stats_.blocks += function.cfg.size();
            prepared.stats_.edges += function.cfg.edgeCount();
        }
    }
    prepared.hasState_ = true;
    prepared.rememberEntries(prepared.functions_);
    prepared.discardedSwitchProposals_ = discardedSwitchProposals_;
    prepared.buildIndexes();
    if (!prepared.settleEnds(image)) return fallback("the patch changes which functions return");
    prepared.classifyEntries(image);
    // An address in the patched bytes can name a function, or stop naming one.
    std::set<Address> labels;
    status = prepared.collectAddressEvidence(image, options, &prepared.addressEvidence_, &labels);
    if (!status.ok()) return status;
    if (labels != labels_ || !std::equal(addressEvidence_.begin(), addressEvidence_.end(), prepared.addressEvidence_.begin(), prepared.addressEvidence_.end(),
                    [](const auto& a, const auto& b) { return a.first == b.first && a.second.pointer == b.second.pointer && a.second.origin == b.second.origin; }))
        return fallback("the addresses that name functions changed");
    // A table without a limit ends where the code names something else.
    if (written_ != nullptr && prepared.writtenBy(image) != *written_) return fallback("the addresses that end a table changed");
    // The inherited list is already canonical, but publishing is the contract, not
    // the copy: this keeps an incremental result ordered the same way.
    prepared.publishWarnings();
    cancellation::checkpoint();
    if (previous) previous->adoptState(std::move(*this));
    adoptState(std::move(prepared));
    result->used = true; result->functionsReanalyzed = affected.size();
    result->reason = affected.empty() ? "authoritative data-only patch with unchanged indirect-flow dependencies" :
        localBranchesChanged ? "local branch patch with unchanged instruction membership and rebuilt CFGs" :
        "instruction-only patch with unchanged flow topology";
    if (options.progress) options.progress->store(100, std::memory_order_relaxed);
    return Status::success();
} catch (const budget::Exceeded& excess) {
    return excess.status();
}

}  // namespace mint
