#pragma once

#include <map>
#include <string>
#include <vector>

#include "mint/analysis/cfg.h"
#include "mint/analysis/unwind_roots.h"

namespace mint {
struct ExceptionAction {
    Address record = 0;
    i64 filter = 0; // 0 cleanup, >0 catch type index, <0 exception specification.
    Address typeInfo = kNoAddress;
    Address indirectSlot = kNoAddress;
    bool catchAll = false;
    bool typeResolved = false;
    std::string typeSymbol;
};
struct ExceptionCallSite {
    Address start = 0, end = 0;
    Address landingPad = kNoAddress;
    u64 actionOffset = 0;
    std::vector<ExceptionAction> actions;
};
struct ExceptionLandingPad {
    Address address = kNoAddress;
    struct ProtectedRegion {
        Address start = 0, end = 0;
        u64 actionOffset = 0;
        bool cleanup = false, catchAll = false, exceptionSpecification = false;
        size_t callSiteIndex = 0; // Ordered actions live in callSites[index], no duplicated metadata.
    };
    std::vector<ProtectedRegion> regions;
};
struct ExceptionFunction {
    UnwindFrame frame;
    std::vector<ExceptionCallSite> callSites;
    std::vector<std::string> notes;
    std::vector<ExceptionLandingPad> landingPads;
};
struct ExceptionMetadataReport {
    std::vector<ExceptionFunction> functions;
    std::vector<std::string> notes;
    bool truncated = false;
    /// Unwind frames with no LSDA pointer. Nothing is claimed about them.
    size_t framesWithoutLsda = 0;
};

/// How far exception control flow for one function is proved.
///
/// `kAbsent` is the conservative default of "nothing claimed", not "cannot
/// throw". `kUnreadable` keeps the support boundary plus a diagnostic when a
/// frame names an LSDA that cannot be decoded. The enum itself lives in `cfg.h`
/// because analysis, IR and the emitted text all carry it.
struct ExceptionEvidence {
    ExceptionSupport support = ExceptionSupport::kAbsent;
    std::vector<ExceptionRegion> regions;
    /// Set for kUnreadable; the reason to surface next to the function.
    std::string diagnostic;
    bool landingPadKnown() const {
        for (const auto& region : regions) if (region.landingPad != kNoAddress) return true;
        return false;
    }
};

/// Per-function exception support for already validated frames, keyed by entry.
///
/// Cheap enough to run once per analysis: `frames` is reused rather than
/// re-parsed, and the report is bounded by `limit`. Frames outside `frames` are
/// not represented; a missing key means the function was never an unwind root.
std::map<Address, ExceptionEvidence> inspectExceptionEvidence(
    const ElfImage& image, const std::vector<UnwindFrame>& frames, size_t limit = 20000,
    std::vector<std::string>* notes = nullptr);

/// The same classification against explicit exception-section bytes, without an
/// image, so a synthetic fixture can drive exactly the real code path. `section`
/// must already be the mapped `.gcc_except_table` content.
std::map<Address, ExceptionEvidence> inspectExceptionEvidenceFrom(
    ByteView section, Address sectionAddress, const MemoryMap& memory, size_t pointerWidth,
    const std::vector<UnwindFrame>& frames, size_t limit = 20000,
    std::vector<std::string>* notes = nullptr);

// LLVM/GNU Itanium zero-cost EH LSDA, not ARM EHABI/SjLj/SEH. Bounded mapped
// function/call-site/landing-pad ranges and action chains; no runtime unwinding,
// dynamic catch matching or inferred try/catch AST. Malformed metadata clears
// output. Fixed type-table encodings and nullable absolute/PC-relative pointers
// are decoded; unknown bases fail closed.
//
// CFG integration is conservative by contract: landing pads keep a low-level
// exception edge in its own relation (`ExceptionRegion`, `cfg.h`), never a
// fabricated `try`/`catch` nesting. See inspectExceptionEvidence for how a
// missing or unreadable LSDA is reported instead of being dropped.
Status parseExceptionLsda(ByteView bytes, Address address, const MemoryMap& memory,
                          size_t pointerWidth, const UnwindFrame& frame,
                          size_t maxCallSites, ExceptionFunction* out);
ExceptionMetadataReport inspectExceptionMetadata(const ElfImage& image, size_t limit = 1024);
std::string exceptionMetadataText(const ExceptionMetadataReport& report);
std::string exceptionMetadataText(const ElfImage& image, size_t limit = 1024);
} // namespace mint
