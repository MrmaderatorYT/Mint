#include "mint/patch/patch_boundary.h"

#include <algorithm>

namespace mint {

PatchBoundary classifyPatch(const std::vector<ContainerRegion>& regions, Address address,
                            size_t length) {
    PatchBoundary boundary;
    if (regions.empty() || length == 0) return boundary;
    if (length > ~Address{0} - address) return boundary;

    const Address end = address + length;
    // Regions nest (`.debug_*` inside __LINKEDIT, tables inside a header range),
    // so sorting by start leaves the ends unordered and only the upper bound can
    // stop the walk early.
    for (auto it = regions.begin(); it != regions.end() && it->start < end; ++it) {
        if (it->end <= address) continue;
        if (it->header) boundary.header = true;
        if (std::find(boundary.regions.begin(), boundary.regions.end(), it->name) ==
            boundary.regions.end()) {
            boundary.regions.push_back(it->name);
        }
    }
    return boundary;
}

}  // namespace mint
