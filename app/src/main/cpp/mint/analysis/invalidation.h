#pragma once

#include <array>
#include <cstddef>
#include <string>

namespace mint::invalidation {

/// The one declarative contract between a user edit and the derived artifacts it
/// makes obsolete.
///
/// Nothing else decides invalidation. `Program::edit` asks this table whether the
/// reference index survives an edit, `Session::updateAfterEdit` asks whether
/// discovery has to run and which artifacts a rebuild has to replace. A dropped
/// row is therefore a visible behaviour change, not a comment that went stale:
/// `invalidation_main.cpp` runs every row and then drops rows one by one to prove
/// the corresponding named test fails.
///
/// Extent is per artifact and deliberately conservative: `kProgram` when the
/// effect cannot be bounded, `kFunction` only where the dependency is really
/// local, `kNone` where the artifact cannot see the edit at all. Only rows that
/// are genuinely local use `kFunction`; an unknown kind falls back to a whole
/// program rebuild because a missed artifact is worse than a slow one.
enum class EditClass : unsigned {
    kBookmark,
    kComment,
    kName,
    kLocalBinding,
    kPrototype,
    kCodePatch,
    kTablePatch,
    kBoundary,
    kTypeChange,
    kLibraryImport,
    kOptionChange,
    kSourceChange,
    kUnknown,
    kCount,
};
inline constexpr size_t kEditClassCount = static_cast<size_t>(EditClass::kCount);

enum class Artifact : unsigned {
    kDiscovery,
    kIr,
    kSsa,
    kReferences,
    kPseudoC,
    kCfg,
    kCaseTables,
    kSummaries,
    kTypeBindings,
    /// What is kept about other functions for the texts of those that call them: their bodies,
    /// signatures, memory effects and types.
    kCalleeFacts,
    kCount,
};
inline constexpr size_t kArtifactCount = static_cast<size_t>(Artifact::kCount);

/// `kNone` = the artifact is still current, `kFunction` = the artifacts of the
/// edited function, `kProgram` = every artifact of that kind.
enum class Extent : unsigned { kNone, kFunction, kProgram };

struct Row {
    EditClass edit;
    /// The edit kinds this row covers, for `program_format.cpp`-style kind lists
    /// and for diagnostics. Kinds are matched here, not by the caller.
    const char* const* kinds;
    size_t kindCount;
    const char* name;
    const char* rationale;
    std::array<Extent, kArtifactCount> extent;
};

const std::array<Row, kEditClassCount>& table();
const Row& row(EditClass edit);
/// Conservative: an unrecognised kind resolves to `kUnknown`, never `kNone`.
EditClass classify(const std::string& kind);
Extent extentOf(EditClass edit, Artifact artifact);
Extent extentOf(const std::string& kind, Artifact artifact);
/// Any artifact at all is invalidated.
bool invalidatesAnything(const std::string& kind);
/// Discovery membership, decode, edges: the ranges the analyzer walks.
bool invalidatesDiscovery(const std::string& kind);
bool invalidatesReferences(const std::string& kind);
/// A code patch is the only class that may keep reference dependency groups; its
/// effect is local, every other invalidating class replaces the index.
bool retainsReferenceGroups(const std::string& kind);
const char* artifactName(Artifact artifact);
/// True when the artifact of this kind must be rebuilt for this address.
bool touches(EditClass edit, Artifact artifact);

/// One row per line for the `derived-status` surface and the docs test:
/// `edit-class artifact=extent ...` plus the rationale.
std::string tableText();

/// `MINT_DISABLE_INVALIDATION=1` turns every extent to `kNone`, which is how the
/// headless suite shows that the stale wrapper text really is what a reader would
/// otherwise be served. Read once; a test flips it through `setDisabled`.
bool disabled();
void setDisabled(bool value);

/// Test-only row removal. `setDropped(kCodePatch, true)` makes the table behave
/// as if the row had never been written, so a test can prove its own coverage.
void setDropped(EditClass edit, bool dropped);
bool dropped(EditClass edit);
struct ScopedDrop {
    explicit ScopedDrop(EditClass edit);
    ~ScopedDrop();
    ScopedDrop(const ScopedDrop&) = delete;
    ScopedDrop& operator=(const ScopedDrop&) = delete;

private:
    EditClass edit_;
};

}  // namespace mint::invalidation
