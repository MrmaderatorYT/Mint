#pragma once

#include <functional>
#include <string>

#include "mint/analysis/call_signatures.h"
#include "mint/base/status.h"
#include "mint/decompile/cfg_structurer.h"
#include "mint/ir/normalize.h"
#include "mint/ssa/ssa_builder.h"
#include "mint/analysis/user_prototype.h"
#include "mint/types/data_type_manager.h"
#include "mint/analysis/local_variables.h"
#include "mint/ir/memory_analysis.h"

namespace mint {

/// Order is severity order: a later state always wins in a report, so an error
/// recorded after a partial result stays an error.
enum class DecompileStatus { kComplete, kPartial, kUnsupported, kBudgetExhausted, kError, kCancelled };
const char* decompileStatusName(DecompileStatus status);
/// complete and partial both publish text; the other four do not.
constexpr bool decompileStatusUsable(DecompileStatus status) {
    return status == DecompileStatus::kComplete || status == DecompileStatus::kPartial;
}

/// What a completeness verdict is *about*: one analysis measured against one
/// contract cell of docs/production/support-matrix.json.
///
/// "Complete" is never a verdict on the binary. The same file is complete for
/// listing, partial for decompilation and unsupported for an operation the
/// matrix does not list for its profile, all at the same time. Every limitation
/// therefore carries the analysis that produced it and the cell that bounds it,
/// so a consumer can tell "the decompiler ran out of budget" from "this profile
/// only promises native_c" without reading prose.
///
/// Unlisted values are the explicit fallback for an input without a matrix row.
struct CompletenessScope {
    std::string analysis = "decompile";
    std::string profile = "unlisted";
    std::string cell = "unlisted";
    std::string contract = "unlisted"; // production | experimental | outside-1.0 | unlisted
};

enum class DecompileAction {
    kNone, kInspectListing, kInspectCfg, kReviewPrototype, kReviewType, kUseListingOrIr,
};
const char* decompileActionName(DecompileAction action);

struct DecompileDiagnostic {
    DecompileStatus status;
    std::string reason;
    Address address;
    std::string analysis; // Empty means the report's own scope analysis.
    std::string profile;
    std::string cell;
    std::string contract;
    DecompileAction action = DecompileAction::kNone;
};

/// The verdict for one (analysis, cell) pair, after grouping the sites.
struct Completeness {
    DecompileStatus state = DecompileStatus::kComplete;
    std::string analysis;
    std::string profile;
    std::string cell;
    std::string contract;
    std::string reason;
};

struct DecompileSourceRange {
    size_t firstByte, endByte;
    Address start, end; // Half-open machine-code range for the emitted text.
    /// The instructions that start in the range are the ones the text computes. Otherwise the
    /// text is the whole block and says only that the instruction is somewhere in it.
    bool exact = false;
};

/// A layout seen through one pointer, offered to the user. Nothing uses it until it is accepted.
struct LayoutSuggestion {
    std::string identity;     // Local variable that holds the pointer.
    std::string pointer;      // Its name in this report.
    std::string name;         // Proposed type name.
    std::string declaration;  // Without the name; empty when the accesses contradict each other.
    std::vector<std::string> notes;  // Fields that hold an address, or the reason of a withheld layout.
};

struct DecompileReport {
    DecompileStatus status = DecompileStatus::kComplete;
    CompletenessScope scope;
    std::vector<DecompileDiagnostic> diagnostics;
    std::string cSource;
    std::vector<DecompileSourceRange> sourceRanges;
    size_t sourcePrefixBytes = 0;
    std::vector<LayoutSuggestion> layouts;

    /// Records one limitation. `analysis` overrides the report's scope analysis
    /// when the limitation belongs to another stage (discovery, ABI).
    void note(DecompileStatus status, std::string reason, Address address = kNoAddress,
              std::string analysis = {}, DecompileAction action = DecompileAction::kNone);
    void noteFailure(const Status& failure, const char* description,
                     Address address = kNoAddress, std::string analysis = {});
    /// Stamps the scope onto limitations recorded before the caller knew it. The
    /// per-row analysis is preserved; profile, cell and contract are per report.
    void stampScope(const CompletenessScope& next);
    /// One entry per (analysis, cell) pair, worst state first. A later complete
    /// sub-analysis cannot lower a partial state; a complete pair elsewhere in the
    /// report does not erase it either.
    std::vector<Completeness> completions() const;
    /// The worst pair, which is the report status with its scope and reason.
    Completeness verdict() const;
    bool usable() const { return decompileStatusUsable(status); }
    // Optional tabular listing anchors for the UI. Line numbers are zero-based
    // in the formatted text, including the diagnostic and declaration headers.
    std::string text(std::string* listingAnchors = nullptr) const;
};

struct DecompileResult {
    SsaFunction ssa;
    ControlFlowStructure structure;
    std::string cSource;
    NormalizeStats normalize;
    SsaBuildStats ssaStats;
    DecompileReport report;
};

/// Resolves a code address to a symbol name, or returns empty when there is none.
///
/// Passed in rather than looked up here because the IR deliberately knows nothing
/// about the image it came from: a lifted function is just blocks and values. The
/// loader owns the symbol table, so it supplies this.
using SymbolNamer = std::function<std::string(Address)>;

/// Resolves a data address to a C string literal, already quoted and escaped, or
/// returns empty when the address does not hold printable text. Same reasoning as
/// SymbolNamer: the loader owns the image, the IR does not.
using StringResolver = std::function<std::string(Address)>;
using PrototypeResolver = std::function<UserPrototype(Address)>;
using TypeLayoutResolver = std::function<Status(const std::string&, DataTypeLayout*)>;
using LocalResolver = std::function<std::vector<LocalVariableEdit>(Address)>;
using DebugLocalResolver = std::function<std::vector<DebugLocal>(Address)>;
using CallerResolver = std::function<std::vector<Address>(Address)>;

Status decompileSsa(const SsaFunction& function, DecompileResult* result,
                    const SymbolNamer& names = {},
                    const StringResolver& strings = {},
                    const StringResolver& offsetTable = {},
                    const PrototypeResolver& prototypes = {},
                    const TypeLayoutResolver& typeLayouts = {},
                    const LocalResolver& locals = {},
                    const MemoryFunctionResolver& memoryFunctions = {},
                    const DebugLocalResolver& debugLocals = {},
                    const MemoryAnalysisOptions& memoryModel = {},
                    const CallerResolver& callers = {},
                    const CallSignatures& calls = {});
Status decompileIr(const IrFunction& input, DecompileResult* result,
                   const SymbolNamer& names = {},
                   const StringResolver& strings = {},
                   const StringResolver& offsetTable = {},
                   const PrototypeResolver& prototypes = {},
                   const TypeLayoutResolver& typeLayouts = {},
                   const LocalResolver& locals = {},
                   const MemoryFunctionResolver& memoryFunctions = {},
                   const DebugLocalResolver& debugLocals = {},
                   const MemoryAnalysisOptions& memoryModel = {},
                   const CallerResolver& callers = {},
                   const CallSignatureOptions& signatures = {});

}  // namespace mint
