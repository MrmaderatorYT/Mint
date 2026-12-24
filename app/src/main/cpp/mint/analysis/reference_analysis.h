#pragma once
#include <vector>
#include "mint/analysis/program.h"
#include "mint/loader/elf_image.h"
#include "mint/ssa/ssa_function.h"

namespace mint {
/// The finite sets of constants that SSA values can hold. Memory is folded only where it is
/// read-only and file-backed, and every range read is kept as a dependency. Unknown values stay
/// unknown; a merge keeps the values of every branch. Bounded in depth, set size and total work.
class SsaConstants {
public:
    using Values = std::vector<u64>;
    SsaConstants(const SsaFunction& function, const ElfImage& image)
        : ssa_(function), image_(image), state_(function.values.size()), cache_(function.values.size()) {}
    bool resolve(SsaId value, Values* out) { return resolve(value, out, 0); }
    /// In the order of the reads, with repetitions.
    const std::vector<Program::DependencyRange>& dependencies() const { return dependencies_; }
private:
    bool resolve(SsaId id, Values* out, unsigned depth);
    const SsaFunction& ssa_;
    const ElfImage& image_;
    std::vector<u8> state_;
    std::vector<Values> cache_;
    std::vector<Program::DependencyRange> dependencies_;
    size_t budget_ = 1000000;
};
// Bounded, finite-value SSA address propagation. Memory folding only reads
// read-only file-backed bytes and records every consulted range. Unknown values
// remain unknown; a finite branch merge never silently chooses one predecessor.
void collectSsaReferences(const SsaFunction& function, const ElfImage& image,
                          Program::ReferenceGroup* result);
} // namespace mint
