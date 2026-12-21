#pragma once

#include <string>
#include <vector>

#include "mint/base/types.h"

namespace mint {

/// A byte range of the imported container that the loader parsed exactly once
/// into model objects: the container header, its own tables-of-tables, symbol,
/// string, relocation and dynamic tables, unwind and debug tables.
///
/// The ranges are captured from the original file before the first patch, so
/// they describe the container that produced `ElfImage`'s metadata — not the
/// bytes a patch later writes.
struct ContainerRegion {
    Address start = 0;
    Address end = 0;  ///< Exclusive.
    std::string name;

    /// The container header or one of its tables-of-tables. A patch here means
    /// the parsed entry point, segment list, section list and table counts are
    /// still the values the *original* file declared.
    bool header = false;
};

/// What one patch landing means for the parsed container model.
///
/// Mapped bytes (code, rodata) carry no metadata claim: the overlay is the only
/// thing that changed. `header` and `regions` are the boundary the UI must show
/// so a patched byte range is never presented as a freshly parsed file.
struct PatchBoundary {
    bool header = false;
    /// Distinct names of the touched metadata regions, in region order.
    std::vector<std::string> regions;

    bool metadata() const { return header || !regions.empty(); }
};

/// Classifies the patch `[address, address + length)` against `regions`.
///
/// `regions` must be sorted by `start`. A patch that only clips the edge of a
/// region still touches it, because a half-written table entry is exactly the
/// case where the stale parse is least obvious.
PatchBoundary classifyPatch(const std::vector<ContainerRegion>& regions, Address address,
                            size_t length);

}  // namespace mint
