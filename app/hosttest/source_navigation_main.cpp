// Source places, chosen folders and mapped files (DBGDATA-06).
#include <cstdlib>
#include <unistd.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <random>
#include "mint/debug/source_navigation.h"
using namespace mint;
namespace fs = std::filesystem;
namespace {
unsigned checks = 0;
void require(bool condition, const std::string& label) { ++checks; if (!condition) { std::cerr << "source navigation: " << label << '\n'; std::exit(1); } }
using State = SourceResolution::State;
void places() {
    // Two units describe 0x1010 with different files; a third row there has no length.
    const std::vector<DwarfSourceRow> rows = {
        {0x1000, "/w/a.c", 1, 0, false}, {0x1010, "/w/a.c", 2, 5, false}, {0x1020, "", 0, 0, true},
        {0x1010, "/w/b.c", 9, 0, false}, {0x1010, "/w/b.c", 10, 0, false}, {0x1014, "", 0, 0, true},
        {0x2000, "/w/a.c", 0, 0, false}, {0x2004, "/w/h/a.c", 2, 0, false}, {0x2008, "", 0, 0, true}};
    auto found = sourceLocations(rows, 0x1010);
    require(found.size() == 2 && found[0].text() == "/w/b.c:10" && found[1].text() == "/w/a.c:2:5", "overlapping units are both kept, narrow range first");
    require(sourceLocations(rows, 0x1014).size() == 1, "an end marker stops its own sequence only");
    require(sourceLocations(rows, 0x1020).empty() && sourceLocations(rows, 0xfff).empty() && sourceLocations({}, 0).empty(), "no row crosses an end marker");
    found = sourceLocations(rows, 0x2000);
    require(found.size() == 1 && !found[0].line && found[0].text().find("no line") != std::string::npos, "line 0 is reported as code without a line");
    require(sourceLineRanges(rows, "a.c", 2).size() == 2, "a short name matches files in several units");
    require(sourceLineRanges(rows, "/w/a.c", 2).size() == 1, "a full path matches one file");
    require(sourceLineRanges(rows, "w/a.c", 2).size() == 1 && sourceLineRanges(rows, ".c", 2).empty(), "a name matches whole components");
    require(sourceLineRanges(rows, "a.c", 0).empty() && sourceLineRanges(rows, "a.c", 2, 1).size() == 1, "line 0 and the limit");
}
void rules() {
    const std::vector<SourceRoot> roots = {{"/build", "/one"}, {"/build/lib", "/two"}, {"C:\\src", "/win"}, {".", "/rel"}};
    require(validateSourceRoots(roots).ok(), "valid rules");
    const auto is = [&](const std::string& file, const std::string& to, const std::string& relative) {
        const auto result = resolveSource(file, roots);
        return result.state == State::kMapped && result.to == to && result.relative == relative;
    };
    require(is("/build/a.c", "/one", "a.c") && is("/build/lib/x/b.c", "/two", "x/b.c"), "the longest prefix wins");
    require(is("/build/./lib//b.c", "/two", "b.c") && is("/build/x/../lib/b.c", "/two", "b.c"), "paths are compared after normalisation");
    require(is("c:/SRC/a.c", "/win", "a.c") && is("C:\\src\\d\\a.c", "/win", "d/a.c"), "Windows paths ignore case and separators");
    require(is("d/a.c", "/rel", "d/a.c"), "a relative path uses the relative rule");
    require(resolveSource("/builder/a.c", roots).state == State::kNoRoot && resolveSource("/build", roots).state == State::kNoRoot, "a prefix ends at a component");
    require(resolveSource("/build/../../etc/passwd", roots).state == State::kUnsafePath && resolveSource("../a.c", roots).state == State::kUnsafePath &&
            resolveSource("C:\\..\\..\\a.c", roots).state == State::kUnsafePath, "a path that climbs out is refused");
    require(resolveSource("/build/lib/../../etc/x", roots).state == State::kNoRoot, "a path that leaves the prefix has no rule");
    require(resolveSource(std::string("/build/a\0b", 10), roots).state == State::kUnsafePath && resolveSource("", roots).state == State::kUnsafePath, "control characters and empty names");
    std::vector<SourceRoot> back;
    require(parseSourceRoots(serializeSourceRoots(roots), &back).ok() && back.size() == roots.size() && back[1].to == "/two", "rules survive a round trip");
    require(!parseSourceRoots("MINT_SOURCES 2\n", &back).ok() && !parseSourceRoots("MINT_SOURCES 1\nno tab\n", &back).ok() && back.size() == roots.size(), "a damaged list changes nothing");
    require(!validateSourceRoots({{"/a", "/b"}, {"/a", "/c"}}).ok() && !validateSourceRoots({{"/a", ""}}).ok() && !validateSourceRoots({{"/a", "x\ny"}}).ok() &&
            !validateSourceRoots(std::vector<SourceRoot>(33, {"/a", "/b"})).ok(), "invalid rules");
    // No input may produce a relative path that climbs.
    std::mt19937 random(7); const char* pieces[] = {"/", "\\", "..", ".", "a", "build", "C:", "lib", "\x01", "//"};
    for (unsigned round = 0; round < 20000; ++round) {
        std::string file = random() & 1 ? "/build/" : ""; for (unsigned n = random() % 9; n--;) file += pieces[random() % 10];
        const auto result = resolveSource(file, roots);
        if (result.state == State::kMapped) require(!result.relative.empty() && result.relative[0] != '/' && ("/" + result.relative + "/").find("/../") == std::string::npos, "relative path stays inside: " + file);
    }
}
void files() {
    std::string pattern = (fs::temp_directory_path() / "mint-source-XXXXXX").string();
    require(mkdtemp(pattern.data()), "temporary folder"); const fs::path base = pattern;
    fs::create_directories(base / "root/sub"); std::ofstream(base / "root/sub/a.c") << "one\ntwo\n"; std::ofstream(base / "secret.c") << "outside";
    fs::create_symlink(base / "secret.c", base / "root/out.c"); fs::create_symlink(base, base / "root/up"); fs::create_symlink(base / "root/sub/a.c", base / "root/in.c");
    const std::vector<SourceRoot> roots = {{"/w", (base / "root").string()}};
    std::string text = "unchanged";
    const auto read = [&](const std::string& file) { return readMappedSource(resolveSource(file, roots), &text); };
    require(!read("/w/out.c").ok() && !read("/w/up/secret.c").ok() && !read("/w/sub").ok() && !read("/w/missing.c").ok() && !read("/other/a.c").ok() && text == "unchanged", "links out, folders and missing files are refused");
    require(read("/w/sub/a.c").ok() && text == "one\ntwo\n" && read("/w/in.c").ok(), "a file and a link inside the folder are read");
    fs::remove_all(base);
}
}
int main() { places(); rules(); files(); std::cout << checks << " source navigation checks passed\n"; }
