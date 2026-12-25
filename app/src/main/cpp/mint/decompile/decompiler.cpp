#include "mint/decompile/decompiler.h"

#include "mint/decompile/c_emitter.h"
#include "mint/decompile/cfg_structurer.h"
#include "mint/ir/ir_simplify.h"
#include "mint/ir/storage.h"
#include "mint/decompile/tail_call.h"

#include <algorithm>
#include <sstream>

namespace mint {

const char* decompileStatusName(DecompileStatus status) {
    switch (status) {
        case DecompileStatus::kComplete: return "complete";
        case DecompileStatus::kPartial: return "partial";
        case DecompileStatus::kUnsupported: return "unsupported";
        case DecompileStatus::kBudgetExhausted: return "budget-exhausted";
        case DecompileStatus::kError: return "error";
        case DecompileStatus::kCancelled: return "cancelled";
    }
    return "error";
}

const char* decompileActionName(DecompileAction action) {
    switch (action) {
        case DecompileAction::kNone: return "";
        case DecompileAction::kInspectListing: return "inspect-listing";
        case DecompileAction::kInspectCfg: return "inspect-cfg";
        case DecompileAction::kReviewPrototype: return "review-prototype";
        case DecompileAction::kReviewType: return "review-type";
        case DecompileAction::kUseListingOrIr: return "use-listing-or-ir";
    }
    return "";
}

namespace {
std::string commentText(std::string reason) {
    for (char& ch : reason) if (ch == '\r' || ch == '\n') ch = ' ';
    for (size_t at = reason.find("*/"); at != std::string::npos; at = reason.find("*/", at + 3))
        reason.replace(at, 2, "* /");
    return reason;
}

/// Stage names are analysis names in a diagnostic row. A consumer can therefore
/// tell a lifter defect from an optimizer defect without parsing the sentence,
/// and the row groups with the same rules as every other analysis.
constexpr const char* kStageIr = "ir";
constexpr const char* kStageNormalized = "normalized-ir";
constexpr const char* kStageSsa = "ssa";
constexpr const char* kStageOptimized = "optimized-ssa";

DecompileStatus stageStateFor(ErrorCode code) {
    switch (code) {
        case ErrorCode::kTooLarge: return DecompileStatus::kBudgetExhausted;
        case ErrorCode::kUnsupported: return DecompileStatus::kUnsupported;
        case ErrorCode::kCancelled: return DecompileStatus::kCancelled;
        default: return DecompileStatus::kError;
    }
}

/// Records a stage rejection and returns the matching Status.
///
/// `available` names the safer representation a consumer can still read. The
/// pipeline never publishes a stage's output as usable pseudo-C once a later
/// boundary rejects it, so the diagnostic has to say what did survive.
Status rejectStage(DecompileReport* report, const char* stage, const Status& failure,
                   Address address, const char* available) {
    const DecompileStatus state = stageStateFor(failure.code());
    std::string reason = std::string(stage) + " boundary: " + failure.message();
    if (available != nullptr && *available != '\0')
        reason += std::string("; ") + available + " remains available";
    report->note(state, reason, address, stage, DecompileAction::kUseListingOrIr);
    return Status::error(failure.code(), reason);
}

Status rejectStage(DecompileReport* report, const char* stage, const std::string& problem,
                   Address address, const char* available) {
    return rejectStage(report, stage, Status::error(ErrorCode::kBadFormat, problem), address,
                       available);
}

/// The IR verifier is the boundary contract of the lifter: structural width,
/// storage, CFG and metadata rules that every later pass assumes.
Status verifyIrBoundary(const IrFunction& function, const char* stage, const char* available,
                        DecompileReport* report) {
    const std::vector<std::string> problems = function.verify();
    if (problems.empty()) return Status::success();
    return rejectStage(report, stage, problems.front(), function.entry, available);
}

bool wholeUnit(Arch arch, const Varnode& node) {
    return !node.valid() || !node.isRegister() || accessIsWholeUnit(arch, node.offset, node.size);
}

/// Normalization's postcondition: every register operand is exactly one whole
/// storage unit. A spanning access survives normalization unchanged, and the SSA
/// builder would then report it as a generic "normalize before SSA" failure. The
/// stage that owns the gap names it here instead.
Status verifyNormalizedBoundary(const IrFunction& function, DecompileReport* report) {
    for (const IrInsn& insn : function.insns) {
        bool whole = wholeUnit(function.arch, insn.dest);
        for (unsigned slot = 0; whole && slot < 3; ++slot)
            whole = wholeUnit(function.arch, insn.source(slot));
        for (size_t slot = 0; whole && slot < insn.callInputs.size(); ++slot)
            whole = wholeUnit(function.arch, insn.callInputs[slot]);
        if (!whole)
            return rejectStage(report, kStageNormalized,
                               std::string(opName(insn.op)) +
                                   " still touches a register field that is not a whole storage unit",
                               insn.address, "the raw IR listing");
    }
    return Status::success();
}
}

void DecompileReport::note(DecompileStatus next, std::string reason, Address address,
                           std::string analysis, DecompileAction action) {
    const std::string site = analysis.empty() ? scope.analysis : analysis;
    const bool escalated = next > status;
    status = std::max(status, next);
    // One row per (analysis, reason): a worse state at the same site escalates the
    // existing row instead of repeating its text. The pair is the identity, so a
    // limitation of one analysis never overwrites another's.
    for (auto& diagnostic : diagnostics) {
        if (diagnostic.analysis != site || diagnostic.reason != reason) continue;
        diagnostic.status = std::max(diagnostic.status, next);
        return;
    }
    // Retain the first site of each distinct limitation. Bound the report
    // independently of the size of the function.
    if (diagnostics.size() == 32) {
        if (!escalated) return;
        diagnostics.pop_back();
    }
    diagnostics.push_back({next, std::move(reason), address, site, scope.profile, scope.cell,
                           scope.contract, action});
}

void DecompileReport::stampScope(const CompletenessScope& next) {
    scope = next;
    if (scope.analysis.empty()) scope.analysis = "decompile";
    for (auto& diagnostic : diagnostics) {
        if (diagnostic.analysis.empty()) diagnostic.analysis = scope.analysis;
        diagnostic.profile = scope.profile;
        diagnostic.cell = scope.cell;
        diagnostic.contract = scope.contract;
    }
}

std::vector<Completeness> DecompileReport::completions() const {
    std::vector<Completeness> grouped;
    if (diagnostics.empty())
        return {{status, scope.analysis, scope.profile, scope.cell, scope.contract,
                 "no limitation recorded"}};
    for (const auto& diagnostic : diagnostics) {
        Completeness* found = nullptr;
        for (auto& entry : grouped)
            if (entry.analysis == diagnostic.analysis && entry.cell == diagnostic.cell) found = &entry;
        if (found == nullptr) {
            grouped.push_back({diagnostic.status, diagnostic.analysis, diagnostic.profile,
                               diagnostic.cell, diagnostic.contract, diagnostic.reason});
            continue;
        }
        // Keep the reason of the strongest site: that is the one justifying the pair.
        if (diagnostic.status > found->state) {
            found->state = diagnostic.status;
            found->reason = diagnostic.reason;
        }
    }
    std::stable_sort(grouped.begin(), grouped.end(), [](const auto& left, const auto& right) {
        return left.state > right.state;
    });
    return grouped;
}

Completeness DecompileReport::verdict() const {
    return completions().front();
}

void DecompileReport::noteFailure(const Status& failure, const char* description,
                                  Address address, std::string analysis) {
    if (failure.ok()) return;
    const auto kind = stageStateFor(failure.code());
    note(kind, std::string(description) + ": " + failure.toString(), address, std::move(analysis),
         kind == DecompileStatus::kBudgetExhausted ? DecompileAction::kUseListingOrIr
                                                 : DecompileAction::kNone);
}

std::string DecompileReport::text(std::string* listingAnchors) const {
    std::ostringstream out;
    out << "/* Decompilation status: " << decompileStatusName(status) << " */\n";
    for (const auto& item : diagnostics) {
        // Reason, then its address, then the scope. The address stays adjacent to
        // the value it names; the scope goes last so a consumer that reads
        // "reason (0x…)" keeps working.
        out << "/* " << decompileStatusName(item.status) << ": " << commentText(item.reason);
        if (item.address != kNoAddress) out << " (0x" << std::hex << item.address << std::dec << ')';
        out << " [analysis=" << (item.analysis.empty() ? "unspecified" : item.analysis)
            << " profile=" << (item.profile.empty() ? "unlisted" : item.profile)
            << " cell=" << (item.cell.empty() ? "unlisted" : item.cell)
            << " contract=" << (item.contract.empty() ? "unlisted" : item.contract);
        if (item.action != DecompileAction::kNone) out << " action=" << decompileActionName(item.action);
        out << "] */\n";
    }
    if (listingAnchors) {
        std::ostringstream anchors;
        std::vector<size_t> newlines;
        for (size_t at = 0; at < cSource.size(); ++at) if (cSource[at] == '\n') newlines.push_back(at);
        const size_t before = diagnostics.size() + 1;  // The status line and one line for each reason.
        const auto lineOf = [&](size_t offset) {
            return before + static_cast<size_t>(std::lower_bound(newlines.begin(), newlines.end(), offset) - newlines.begin());
        };
        for (const auto& range : sourceRanges) {
            const size_t first = sourcePrefixBytes + range.firstByte;
            const size_t end = sourcePrefixBytes + range.endByte;
            if (first >= cSource.size() || end > cSource.size() || end < first) continue;
            // The stream position of a control expression is a point on the line.
            anchors << lineOf(first) << ' ' << lineOf(end > first ? end - 1 : first) << ' ' << std::hex << range.start << ' '
                    << range.end << std::dec << (range.exact ? "\n" : " block\n");
        }
        *listingAnchors = anchors.str();
    }
    out << cSource;
    return out.str();
}

Status decompileSsa(const SsaFunction& function, DecompileResult* result,
                    const SymbolNamer& names, const StringResolver& strings,
                    const StringResolver& offsetTable, const PrototypeResolver& prototypes,
                    const TypeLayoutResolver& typeLayouts, const LocalResolver& locals,
                    const MemoryFunctionResolver& memoryFunctions,
                    const DebugLocalResolver& debugLocals,
                    const MemoryAnalysisOptions& memoryModel, const CallerResolver& callers,
                    const CallSignatures& calls) {
    if (!result) return Status::error(ErrorCode::kInternalError, "null decompile output");
    // The rejected input stays inspectable: the caller keeps the SSA it handed in
    // and can fall back to the IR or SSA listing instead of guessing.
    result->ssa = function;
    const auto problems=function.verify();
    if(!problems.empty())
        return rejectStage(&result->report, kStageSsa, problems.front(), function.entry,
                           "the raw IR listing");
    result->structure = structureControlFlow(result->ssa);
    CEmitterOptions options;
    options.names = names;
    options.strings = strings;
    options.offsetTable = offsetTable;
    options.prototypes = prototypes;
    options.typeLayouts = typeLayouts;
    options.locals = locals;
    options.debugLocals = debugLocals;
    options.memoryFunctions = memoryFunctions;
    options.memoryModel = memoryModel;
    options.callers = callers;
    options.calls = &calls;
    result->report = {};
    result->cSource = emitC(result->ssa, result->structure, options, &result->report);
    return Status::success();
}

Status decompileIr(const IrFunction& input, DecompileResult* result,
                   const SymbolNamer& names, const StringResolver& strings,
                   const StringResolver& offsetTable, const PrototypeResolver& prototypes,
                   const TypeLayoutResolver& typeLayouts, const LocalResolver& locals,
                   const MemoryFunctionResolver& memoryFunctions,
                   const DebugLocalResolver& debugLocals,
                   const MemoryAnalysisOptions& memoryModel, const CallerResolver& callers,
                   const CallSignatureOptions& signatures) {
    if (!result) return Status::error(ErrorCode::kInternalError, "null decompile output");
    // Every boundary below is checked before the next pass consumes it, so a
    // broken stage is named where it broke instead of surfacing as a confusing
    // failure further up. Nothing downstream is published for a rejected input.
    Status status = verifyIrBoundary(input, kStageIr, "the raw IR/SSA listing", &result->report);
    if (!status.ok()) return status;
    IrFunction normalized = input;
    shareComputedJumps(&normalized);
    bindCallInputs(&normalized, prototypes, typeLayouts);
    result->normalize = normalizeRegisterAccesses(&normalized);
    CallSignatureOptions callOptions = signatures;
    callOptions.prototypes = prototypes;
    callOptions.typeLayouts = typeLayouts;
    const CallSignatures calls = inferCallSignatures(&normalized, callOptions);
    status = verifyNormalizedBoundary(normalized, &result->report);
    if (!status.ok()) return status;
    IrSimplifyStats simplifyStats;
    status = simplifyIr(&normalized, &simplifyStats);
    if (!status.ok())
        return rejectStage(&result->report, kStageOptimized, status, normalized.entry,
                           "the pre-optimization IR");
    status = verifyIrBoundary(normalized, kStageOptimized, "the pre-optimization IR",
                              &result->report);
    if (!status.ok()) return status;
    result->ssaStats = {};
    status = buildSsa(normalized, &result->ssa, &result->ssaStats);
    if (!status.ok()) return rejectStage(&result->report, kStageSsa, status, normalized.entry,
                                         "the raw IR listing");
    return decompileSsa(result->ssa, result, names, strings, offsetTable, prototypes, typeLayouts, locals, memoryFunctions, debugLocals, memoryModel, callers, calls);
}

}  // namespace mint
