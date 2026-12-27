#include "mint/analysis/invalidation.h"

#include <algorithm>
#include <cstdlib>
#include <iterator>
#include <string>
#include <utility>

namespace mint::invalidation {
namespace {

using E = Extent;

// Every extent field below is named at the declaration site so a reader can see
// the whole contract for one row without cross-referencing the enum order.
constexpr std::array<Extent, kArtifactCount> none(Extent value) {
    std::array<Extent, kArtifactCount> all{};
    for (auto& extent : all) extent = value;
    return all;
}
constexpr std::array<Extent, kArtifactCount> with(std::array<Extent, kArtifactCount> base,
                                                  std::initializer_list<std::pair<Artifact, Extent>> edits) {
    for (const auto& [artifact, extent] : edits) base[static_cast<size_t>(artifact)] = extent;
    return base;
}
constexpr std::array<Extent, kArtifactCount> allNone() { return none(E::kNone); }
constexpr std::array<Extent, kArtifactCount> allProgram() { return none(E::kProgram); }

constexpr const char* kBookmarkKinds[] = {"bookmark"};
constexpr const char* kCommentKinds[] = {"comment"};
constexpr const char* kNameKinds[] = {"name"};
constexpr const char* kLocalKinds[] = {"locals"};
constexpr const char* kPrototypeKinds[] = {"prototype"};
constexpr const char* kPatchKinds[] = {"patch"};
constexpr const char* kTableKinds[] = {"data"};
constexpr const char* kBoundaryKinds[] = {"function"};
constexpr const char* kTypeKinds[] = {"type-library"};
constexpr const char* kLibraryKinds[] = {"signature-library"};
constexpr const char* kOptionKinds[] = {"option"};
constexpr const char* kSourceKinds[] = {"source"};
// An unknown kind is the fallback row, so it stands for no concrete kind list.
// A zero-length array is not valid C++ and libc++ has no `std::size` overload for
// it, so the row carries one placeholder name instead.
constexpr const char* kUnknownKinds[] = {"?"};

#define MINT_INVALIDATION_ROW(edit_, kinds_, name_, rationale_, extent_) \
    Row { edit_, kinds_, sizeof(kinds_) / sizeof(kinds_[0]), name_, rationale_, extent_ }

const std::array<Row, kEditClassCount> kTable = {{
    // A bookmark is listing decoration only: it never reaches discovery, the
    // analyzer or the emitter, so a bookmark edit must not cost a rebuild.
    MINT_INVALIDATION_ROW(EditClass::kBookmark, kBookmarkKinds, "bookmark",
        "listing decoration only; no derived view reads it", allNone()),
    // A comment is copied verbatim into the function's pseudo-C header.
    MINT_INVALIDATION_ROW(EditClass::kComment, kCommentKinds, "comment",
        "function pseudo-C header carries the comment", with(allNone(), {{Artifact::kPseudoC, E::kProgram}})),
    // A name is rendered into every call site that names the address and into the
    // program prototype list, so both are whole-program even though nothing is
    // re-decoded. No fact about a callee comes from the name a user gave it.
    MINT_INVALIDATION_ROW(EditClass::kName, kNameKinds, "name",
        "symbol text appears in pseudo-C call sites and the prototype list",
        with(allNone(), {{Artifact::kPseudoC, E::kProgram}, {Artifact::kSummaries, E::kProgram}})),
    // A local binding renders only in its own function body.
    MINT_INVALIDATION_ROW(EditClass::kLocalBinding, kLocalKinds, "local-binding",
        "a local name/type renders in one function body only",
        with(allNone(), {{Artifact::kPseudoC, E::kFunction}})),
    // A prototype is an ABI fact: it changes summaries, the prototype list and the
    // typed body, but not a single decoded byte.
    MINT_INVALIDATION_ROW(EditClass::kPrototype, kPrototypeKinds, "prototype",
        "ABI contract: summaries, prototype list and typed body, no re-decode",
        with(allNone(), {{Artifact::kPseudoC, E::kProgram}, {Artifact::kSummaries, E::kProgram},
                         {Artifact::kTypeBindings, E::kProgram}, {Artifact::kCalleeFacts, E::kProgram}})),
    // An incremental code patch can keep decode and lift local. A caller's
    // pseudo-C can use the patched function's transitive memory and type facts.
    MINT_INVALIDATION_ROW(EditClass::kCodePatch, kPatchKinds, "code-patch",
        "local decode/lift/CFG when incremental; program-wide xrefs, pseudo-C and ABI facts",
        with(allNone(), {{Artifact::kDiscovery, E::kFunction}, {Artifact::kIr, E::kFunction},
                         {Artifact::kSsa, E::kFunction}, {Artifact::kReferences, E::kProgram},
                         {Artifact::kPseudoC, E::kProgram}, {Artifact::kCfg, E::kFunction},
                         {Artifact::kCaseTables, E::kFunction}, {Artifact::kSummaries, E::kProgram},
                         {Artifact::kTypeBindings, E::kProgram}, {Artifact::kCalleeFacts, E::kProgram}})),
    // A table patch changes how a range is read, so the boundaries around it move:
    // no local bound is safe.
    MINT_INVALIDATION_ROW(EditClass::kTablePatch, kTableKinds, "table-patch",
        "reclassifies a range; boundaries, xrefs and callers all move", allProgram()),
    MINT_INVALIDATION_ROW(EditClass::kBoundary, kBoundaryKinds, "boundary",
        "function seeds move the discovered extent of the program", allProgram()),
    MINT_INVALIDATION_ROW(EditClass::kTypeChange, kTypeKinds, "type-change",
        "type model feeds data sizes, ABI storage and typed rendering", allProgram()),
    MINT_INVALIDATION_ROW(EditClass::kLibraryImport, kLibraryKinds, "library-import",
        "imported signature/type library changes every prototype it covers",
        with(allNone(), {{Artifact::kPseudoC, E::kProgram}, {Artifact::kSummaries, E::kProgram},
                         {Artifact::kTypeBindings, E::kProgram}, {Artifact::kCalleeFacts, E::kProgram}})),
    MINT_INVALIDATION_ROW(EditClass::kOptionChange, kOptionKinds, "option-change",
        "an analysis option can move roots, sweep and budgets", allProgram()),
    // The recorded source path is printed above the pseudo-C.
    MINT_INVALIDATION_ROW(EditClass::kSourceChange, kSourceKinds, "source-change",
        "the source path is rendered above the pseudo-C", with(allNone(), {{Artifact::kPseudoC, E::kProgram}})),
    MINT_INVALIDATION_ROW(EditClass::kUnknown, kUnknownKinds, "unknown",
        "unrecognised kind: assume everything, never kNone", allProgram()),
}};
#undef MINT_INVALIDATION_ROW

std::array<bool, kEditClassCount>& droppedRows() {
    static std::array<bool, kEditClassCount> flags{};
    return flags;
}
bool& disabledFlag() {
    static bool value = [] {
        const char* env = std::getenv("MINT_DISABLE_INVALIDATION");
        return env != nullptr && *env != '\0' && std::string(env) != "0";
    }();
    return value;
}

size_t index(EditClass edit) {
    const auto value = static_cast<size_t>(edit);
    return value < kEditClassCount ? value : static_cast<size_t>(EditClass::kUnknown);
}
size_t index(Artifact artifact) {
    const auto value = static_cast<size_t>(artifact);
    return value < kArtifactCount ? value : static_cast<size_t>(Artifact::kPseudoC);
}
constexpr const char* kArtifactNames[kArtifactCount] = {
    "discovery", "ir", "ssa", "references", "pseudo-c", "cfg", "case-tables", "summaries", "type-bindings", "callee-facts",
};

}  // namespace

const std::array<Row, kEditClassCount>& table() { return kTable; }
const Row& row(EditClass edit) { return kTable[index(edit)]; }

EditClass classify(const std::string& kind) {
    for (const auto& entry : kTable)
        for (size_t i = 0; i < entry.kindCount; ++i)
            if (kind == entry.kinds[i]) return entry.edit;
    return EditClass::kUnknown;
}

Extent extentOf(EditClass edit, Artifact artifact) {
    if (disabled() || dropped(edit)) return Extent::kNone;
    return row(edit).extent[index(artifact)];
}
Extent extentOf(const std::string& kind, Artifact artifact) { return extentOf(classify(kind), artifact); }

bool invalidatesAnything(const std::string& kind) {
    const auto edit = classify(kind);
    for (size_t i = 0; i < kArtifactCount; ++i)
        if (extentOf(edit, static_cast<Artifact>(i)) != Extent::kNone) return true;
    return false;
}
bool invalidatesDiscovery(const std::string& kind) {
    return extentOf(kind, Artifact::kDiscovery) != Extent::kNone;
}
bool invalidatesReferences(const std::string& kind) {
    return extentOf(kind, Artifact::kReferences) != Extent::kNone;
}
bool retainsReferenceGroups(const std::string& kind) {
    return classify(kind) == EditClass::kCodePatch && invalidatesReferences(kind);
}
const char* artifactName(Artifact artifact) { return kArtifactNames[index(artifact)]; }
bool touches(EditClass edit, Artifact artifact) { return extentOf(edit, artifact) != Extent::kNone; }

std::string tableText() {
    std::string out;
    for (const auto& entry : kTable) {
        out += entry.name;
        out += dropped(entry.edit) ? " [dropped]" : "";
        out += " \t";
        for (size_t i = 0; i < kArtifactCount; ++i) {
            const auto extent = extentOf(entry.edit, static_cast<Artifact>(i));
            if (extent == Extent::kNone) continue;
            out += ' ';
            out += kArtifactNames[i];
            out += '=';
            out += extent == Extent::kFunction ? "function" : "program";
        }
        out += "\n  ";
        out += entry.rationale;
        out += '\n';
    }
    return out;
}

bool disabled() { return disabledFlag(); }
void setDisabled(bool value) { disabledFlag() = value; }

void setDropped(EditClass edit, bool value) { droppedRows()[index(edit)] = value; }
bool dropped(EditClass edit) { return droppedRows()[index(edit)]; }

ScopedDrop::ScopedDrop(EditClass edit) : edit_(edit) { setDropped(edit_, true); }
ScopedDrop::~ScopedDrop() { setDropped(edit_, false); }

}  // namespace mint::invalidation
