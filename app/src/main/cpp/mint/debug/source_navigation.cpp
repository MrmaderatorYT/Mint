#include "mint/debug/source_navigation.h"
#include <algorithm>
#include <climits>
#include <cstdlib>
#include <fcntl.h>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>

namespace mint {
namespace {
constexpr size_t kMaxRoots = 32, kMaxPath = 4096, kMaxSource = 16 * 1024 * 1024;
struct Path { bool absolute = false, drive = false, valid = true; std::vector<std::string> parts; };
Path split(const std::string& text) {
    Path path;
    if (text.size() > kMaxPath || std::any_of(text.begin(), text.end(), [](unsigned char c) { return c < 0x20; })) { path.valid = false; return path; }
    path.drive = text.size() >= 2 && text[1] == ':' && ((text[0] | 0x20) >= 'a' && (text[0] | 0x20) <= 'z');
    // A backslash is an ordinary character in a POSIX name.
    const bool windows = path.drive || text.compare(0, 2, "\\\\") == 0 || text.find('/') == std::string::npos;
    path.absolute = path.drive || (!text.empty() && (text[0] == '/' || (windows && text[0] == '\\')));
    std::string part;
    const auto finish = [&] {
        if (part == "..") {
            // Above the root, or above the start of a relative path.
            if (path.parts.size() <= (path.drive ? 1u : 0u)) path.valid = false; else path.parts.pop_back();
        } else if (!part.empty() && part != ".") path.parts.push_back(part);
        part.clear();
    };
    for (char c : text) if (c == '/' || (windows && c == '\\')) finish(); else part += c;
    finish();
    return path;
}
bool samePart(const std::string& a, const std::string& b, bool ignoreCase) {
    return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin(), [&](unsigned char x, unsigned char y) {
        const auto lower = [](unsigned char c) { return c >= 'A' && c <= 'Z' ? static_cast<unsigned char>(c + 32) : c; };
        return x == y || (ignoreCase && lower(x) == lower(y));
    });
}
bool endsWith(const Path& path, const Path& tail) {
    return !tail.parts.empty() && tail.parts.size() <= path.parts.size() && (!tail.absolute || tail.parts.size() == path.parts.size()) &&
        std::equal(tail.parts.rbegin(), tail.parts.rend(), path.parts.rbegin(), [&](const auto& a, const auto& b) { return samePart(a, b, path.drive); });
}
}  // namespace

std::string SourceLocation::text() const {
    if (!line) return file + " (no line: compiler-generated)";
    return file + ":" + std::to_string(line) + (column ? ":" + std::to_string(column) : "");
}
std::vector<SourceLocation> sourceLocations(const std::vector<DwarfSourceRow>& rows, Address address) {
    // A row applies until the next row of its own sequence, never past the end marker.
    std::vector<SourceLocation> found;
    for (size_t i = 0; i + 1 < rows.size(); ++i) {
        const auto& row = rows[i]; const Address end = rows[i + 1].address;
        if (row.endSequence || row.address > address || address >= end) continue;
        const auto same = std::find_if(found.begin(), found.end(), [&](const auto& item) { return item.file == row.file && item.line == row.line; });
        if (same == found.end()) { if (found.size() < 64) found.push_back({row.file, row.line, row.column, row.address, end}); }
        else if (end - row.address < same->end - same->start) *same = {row.file, row.line, row.column, row.address, end};
    }
    std::stable_sort(found.begin(), found.end(), [](const auto& a, const auto& b) { return a.end - a.start < b.end - b.start; });
    return found;
}
std::vector<const DwarfInlined*> inlinedCalls(const std::vector<DwarfInlined>& calls, Address address) {
    std::vector<const DwarfInlined*> found;
    for (const auto& call : calls)
        if (std::any_of(call.ranges.begin(), call.ranges.end(), [&](const auto& range) { return range.low <= address && address < range.high; })) found.push_back(&call);
    std::stable_sort(found.begin(), found.end(), [](const auto* a, const auto* b) { return a->depth > b->depth; });
    return found;
}
std::vector<SourceLocation> sourceLineRanges(const std::vector<DwarfSourceRow>& rows, const std::string& file, u32 line, size_t limit) {
    std::vector<SourceLocation> found;
    const Path wanted = split(file);
    if (!line || !wanted.valid) return found;
    std::string last; bool matches = false;
    for (size_t i = 0; i + 1 < rows.size(); ++i) {
        const auto& row = rows[i];
        if (row.endSequence || row.line != line || row.address >= rows[i + 1].address) continue;
        if (row.file != last) { last = row.file; const Path path = split(last); matches = last == file || (path.valid && endsWith(path, wanted)); }
        if (matches) found.push_back({row.file, row.line, row.column, row.address, rows[i + 1].address});
    }
    std::sort(found.begin(), found.end(), [](const auto& a, const auto& b) { return a.start != b.start ? a.start < b.start : a.file < b.file; });
    std::vector<SourceLocation> merged;
    for (const auto& item : found) {
        if (!merged.empty() && merged.back().file == item.file && item.start <= merged.back().end) { merged.back().end = std::max(merged.back().end, item.end); continue; }
        if (merged.size() == limit) break;
        merged.push_back(item);
    }
    return merged;
}
Status validateSourceRoots(const std::vector<SourceRoot>& roots) {
    if (roots.size() > kMaxRoots) return Status::error(ErrorCode::kTooLarge, "too many source folders");
    for (size_t i = 0; i < roots.size(); ++i) {
        const auto& root = roots[i];
        if (root.from.empty() || root.to.empty() || !split(root.from).valid || root.to.size() > kMaxPath ||
            std::any_of(root.to.begin(), root.to.end(), [](unsigned char c) { return c < 0x20; }))
            return Status::error(ErrorCode::kBadFormat, "a source folder needs a recorded prefix and a chosen folder");
        for (size_t other = 0; other < i; ++other) if (roots[other].from == root.from) return Status::error(ErrorCode::kBadFormat, "one recorded prefix has two source folders");
    }
    return Status::success();
}
std::string serializeSourceRoots(const std::vector<SourceRoot>& roots) {
    std::string text = "MINT_SOURCES 1\n";
    for (const auto& root : roots) text += root.from + '\t' + root.to + '\n';
    return text;
}
Status parseSourceRoots(const std::string& text, std::vector<SourceRoot>* roots) {
    std::istringstream input(text); std::string line; std::vector<SourceRoot> parsed;
    if (!std::getline(input, line) || line != "MINT_SOURCES 1") return Status::error(ErrorCode::kBadFormat, "invalid source folder list");
    while (std::getline(input, line)) {
        const auto tab = line.find('\t');
        if (tab == std::string::npos || parsed.size() >= kMaxRoots) return Status::error(ErrorCode::kBadFormat, "invalid source folder list");
        parsed.push_back({line.substr(0, tab), line.substr(tab + 1)});
    }
    const auto status = validateSourceRoots(parsed); if (!status.ok()) return status;
    *roots = std::move(parsed); return status;
}
SourceResolution resolveSource(const std::string& file, const std::vector<SourceRoot>& roots) {
    SourceResolution result;
    const Path path = split(file);
    if (!path.valid || path.parts.empty()) { result.state = SourceResolution::State::kUnsafePath; return result; }
    const SourceRoot* best = nullptr; size_t length = 0;
    for (const auto& root : roots) {
        const Path prefix = split(root.from);
        if (!prefix.valid || prefix.absolute != path.absolute || prefix.drive != path.drive || prefix.parts.size() >= path.parts.size()) continue;
        if (!std::equal(prefix.parts.begin(), prefix.parts.end(), path.parts.begin(), [&](const auto& a, const auto& b) { return samePart(a, b, path.drive); })) continue;
        if (!best || prefix.parts.size() > length) { best = &root; length = prefix.parts.size(); }
    }
    if (!best) return result;
    result.state = SourceResolution::State::kMapped; result.to = best->to;
    for (size_t i = length; i < path.parts.size(); ++i) result.relative += (i == length ? "" : "/") + path.parts[i];
    return result;
}
Status readMappedSource(const SourceResolution& source, std::string* text) {
    if (source.state != SourceResolution::State::kMapped) return Status::error(ErrorCode::kNotFound, "no source folder is set for this path");
    char root[PATH_MAX], target[PATH_MAX];
    if (!realpath(source.to.c_str(), root)) return Status::error(ErrorCode::kNotFound, "the source folder is missing");
    if (!realpath((source.to + "/" + source.relative).c_str(), target)) return Status::error(ErrorCode::kNotFound, "the source folder has no file " + source.relative);
    const std::string base = std::string(root) == "/" ? "/" : std::string(root) + "/", path = target;
    if (path.compare(0, base.size(), base) != 0) return Status::error(ErrorCode::kUnsupported, "a link leads out of the source folder");
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return Status::error(ErrorCode::kIoError, "the source file cannot be opened");
    struct stat info{}; Status status;
    if (fstat(fd, &info) || !S_ISREG(info.st_mode)) status = Status::error(ErrorCode::kUnsupported, "the source is not a regular file");
    else if (static_cast<u64>(info.st_size) > kMaxSource) status = Status::error(ErrorCode::kTooLarge, "the source file is too large");
    else {
        std::string content(static_cast<size_t>(info.st_size), '\0'); size_t offset = 0;
        while (offset < content.size()) { const ssize_t count = read(fd, &content[offset], content.size() - offset); if (count <= 0) break; offset += static_cast<size_t>(count); }
        content.resize(offset); *text = std::move(content);
    }
    close(fd); return status;
}
}  // namespace mint
