#pragma once
#include <string>
#include <vector>
#include "mint/debug/dwarf_reader.h"

namespace mint {
/// One place in the source that the line table gives for an address.
struct SourceLocation {
    std::string file;
    /// 0 when the compiler made the code and no source line owns it.
    u32 line = 0, column = 0;
    Address start = 0, end = 0;
    std::string text() const;
};
/// Every distinct file and line whose range covers the address, narrowest range first.
/// Two entries mean that the debug data disagrees with itself: linked-in copies of one
/// function, or units with overlapping ranges. No entry is then more correct than another.
std::vector<SourceLocation> sourceLocations(const std::vector<DwarfSourceRow>& rows, Address address);
/// Inlined calls whose code covers the address, innermost first.
std::vector<const DwarfInlined*> inlinedCalls(const std::vector<DwarfInlined>& calls, Address address);
/// Address ranges of one source line in every compilation unit, by address, at most `limit`.
/// `file` is either the full recorded path or its trailing path components.
std::vector<SourceLocation> sourceLineRanges(const std::vector<DwarfSourceRow>& rows, const std::string& file, u32 line, size_t limit = 256);

/// "Files recorded under `from` are in `to`." Only the user creates a rule: `to` is a
/// directory or a document tree they chose. Nothing recorded in the binary is opened without one.
struct SourceRoot { std::string from, to; };
Status validateSourceRoots(const std::vector<SourceRoot>& roots);
std::string serializeSourceRoots(const std::vector<SourceRoot>& roots);
Status parseSourceRoots(const std::string& text, std::vector<SourceRoot>* roots);

struct SourceResolution {
    enum class State { kMapped, kNoRoot, kUnsafePath };
    State state = State::kNoRoot;
    std::string to, relative;
};
/// Applies the longest matching rule on whole path components. The result is a relative
/// path without `..`, so it cannot leave the directory that the user chose.
SourceResolution resolveSource(const std::string& file, const std::vector<SourceRoot>& roots);
/// Reads a mapped file. A link that leads out of the root is refused.
Status readMappedSource(const SourceResolution& source, std::string* text);
}  // namespace mint
