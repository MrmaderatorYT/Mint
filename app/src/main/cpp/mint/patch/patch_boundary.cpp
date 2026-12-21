#include "mint/patch/patch_boundary.h"

#include <algorithm>

namespace mint {

PatchBoundary classifyPatch(const std::vector<ContainerRegion>& regions, Address address,
                            size_t length) {
    PatchBoundary boundary;
    if (regions.empty() || length == 0) return boundary;
    if (length > ~Address{0} - address) return boundary;

    const Address end = address + length;
    // First region that can still intersect: one that ends at or before the
    // patch start cannot, and everything before it is earlier still.
    auto it = std::lower_bound(regions.begin(), regions.end(), address,
                               [](const ContainerRegion& region, Address value) {
                                   return region.end <= value;
                               });
    for (; it != regions.end() && it->start < end; ++it) {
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
