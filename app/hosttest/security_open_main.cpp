// The open contract for untrusted input (roadmap SEC-03).
//
// Opening a file decides what the user gets, and the roadmap rule is that it
// must not run the input, load an extension, open a socket, or read a path the
// input names. Everything here is built from bytes in this file and driven
// through the public Session surface, so the assertions are facts about the
// engine rather than a snapshot of a listing:
//
//   * nothing executes — open and attach never analyse, so no discovered code
//     has run and the entry point is still the header's;
//   * nothing is loaded — no plugin command exists and the debugger transport
//     is still disconnected, so no forked process and no socket;
//   * nothing is followed — an embedded `.gnu_debuglink`, an absolute name and a
//     `../../` name are only *suggestions*: a valid, readable, existing sibling
//     stays unread until `importExternalDebug` is called, and the suggestion text
//     is normalised instead of being taken verbatim.
//
// The unit counter in the DWARF report is the oracle: the primary has one unit
// and the sibling two, so "the sibling was read" is visible as a number and not
// inferred from a log line.
#include "mint/session.h"

#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>
#include <zlib.h>

using namespace mint;
namespace {
size_t checks = 0;
void require(bool valid, const std::string& message) { ++checks; if (!valid) { std::cerr << "Open contract: " << message << '\n'; std::exit(1); } }
void okay(const Status& status, const std::string& message) { require(status.ok(), message + ": " + status.toString()); }

void put(std::vector<u8>& bytes, u64 at, u64 value, unsigned width = 4) {
    if (at + width > bytes.size()) bytes.resize(at + width, 0);
    for (unsigned n = 0; n < width; ++n) bytes[at + n] = u8(value >> (n * 8));
}

// --- synthetic ELF64 (little-endian AArch64, sections only, no PT_LOAD) ------
// Same shape as the debug identity suite: `load` accepts a section-only image, so
// a fixture needs no segments to reach the code under test.
struct Elf {
    // Header plus one RX PT_LOAD holding two instructions: `load` refuses a file
    // with no mapped segment, and the entry point stays real.
    std::vector<u8> file = std::vector<u8>(120);
    std::vector<std::pair<u32, std::pair<u32, u32>>> sections;
    std::string names = std::string(1, '\0');
    Elf() {
        file[0] = 0x7f; file[1] = 'E'; file[2] = 'L'; file[3] = 'F'; file[4] = 2; file[5] = 1; file[6] = 1;
        put(file, 16, 3, 2);     // ET_DYN
        put(file, 18, 0xb7, 2);  // EM_AARCH64
        put(file, 20, 1, 4);
        put(file, 24, 0x78, 8);  // e_entry
        put(file, 32, 64, 8);    // e_phoff
        put(file, 52, 64, 2);
        put(file, 54, 56, 2);
        put(file, 56, 1, 2);     // e_phnum
        put(file, 58, 64, 2);
        put(file, 64, 1, 4);     // PT_LOAD
        put(file, 68, 5, 4);     // PF_R | PF_X
        put(file, 72, 0x78, 8);  // p_offset
        put(file, 80, 0x78, 8);  // p_vaddr
        put(file, 88, 0x78, 8);  // p_paddr
        put(file, 96, 8, 8);     // p_filesz
        put(file, 104, 8, 8);    // p_memsz
        put(file, 112, 8, 8);    // p_align
        file.resize(128);
        file[120] = 0x1f; file[121] = 0x20; file[122] = 0x03; file[123] = 0xd5;  // nop
        file[124] = 0xc0; file[125] = 0x03; file[126] = 0x5f; file[127] = 0xd6;  // ret
    }
    void add(const std::string& name, const std::vector<u8>& data) {
        while (file.size() % 4) file.push_back(0);
        const u32 at = static_cast<u32>(file.size());
        file.insert(file.end(), data.begin(), data.end());
        sections.push_back({static_cast<u32>(names.size()), {at, static_cast<u32>(data.size())}});
        names += name; names.push_back(0);
    }
    std::vector<u8> finish() {
        add("x", {});
        sections.back().first = static_cast<u32>(names.size());
        names += ".shstrtab"; names.push_back(0);
        while (file.size() % 8) file.push_back(0);
        const size_t strings = file.size();
        file.insert(file.end(), names.begin(), names.end());
        sections.back().second = {static_cast<u32>(strings), static_cast<u32>(names.size())};
        while (file.size() % 8) file.push_back(0);
        const u64 shoff = file.size();
        file.resize(shoff + 64 * (sections.size() + 1), 0);
        for (size_t n = 0; n < sections.size(); ++n) {
            const auto& entry = sections[n];
            const u64 at = shoff + 64 * (n + 1);
            put(file, at, entry.first, 4);
            put(file, at + 4, n + 1 == sections.size() ? 3 : 1, 4);
            put(file, at + 24, entry.second.first, 8);
            put(file, at + 32, entry.second.second, 8);
            put(file, at + 48, 1, 8);
        }
        put(file, 40, shoff, 8);
        put(file, 60, sections.size() + 1, 2);
        put(file, 62, sections.size(), 2);
        return file;
    }
};

std::vector<u8> debuglink(const std::string& name, const std::vector<u8>* linked = nullptr) {
    std::vector<u8> data(name.begin(), name.end());
    data.push_back(0);
    while (data.size() % 4) data.push_back(0);
    // The CRC is of the *linked object*, so an explicit import can verify it.
    const u32 crc = linked ? static_cast<u32>(crc32(crc32(0, Z_NULL, 0), linked->data(), static_cast<uInt>(linked->size()))) : 0;
    put(data, data.size(), crc, 4);
    return data;
}

std::vector<u8> debugInfoBody(size_t units, const std::vector<std::string>& compiles) {
    std::vector<u8> info;
    for (size_t n = 0; n < units; ++n) {
        const u64 base = info.size();
        put(info, base, 0);
        put(info, base + 4, 4, 2);   // DWARF 4
        put(info, base + 6, 0);      // abbrev offset
        info.push_back(8);           // address size
        info.push_back(0x01);        // compile_unit DIE
        put(info, info.size(), 0);   // DW_AT_stmt_list -> line table at 0
        const std::string& directory = compiles[n % compiles.size()];
        info.insert(info.end(), directory.begin(), directory.end());
        info.push_back(0);           // end of DW_AT_comp_dir
        info.push_back(0);           // end of attributes
        info.push_back(0);           // null DIE closes the unit
        put(info, base, info.size() - base - 4);
    }
    return info;
}
// A section-only ELF whose DWARF body holds `units` compile units and one source
// row per unit, in `compiles` order. `units` is what the report counter shows.
// `link` adds a `.gnu_debuglink` whose CRC is computed over `linkBytes`.
std::vector<u8> dwarfObject(size_t units, const std::vector<std::string>& compiles, const std::string& source,
                            const std::string* link = nullptr, const std::vector<u8>* linkBytes = nullptr) {
    std::vector<u8> abbrev = {0x01, 0x11, 0x00, 0x10, 0x17, 0x1b, 0x08, 0x00, 0x00, 0x00};
    std::vector<u8> line;
    put(line, line.size(), 0);        // unit_length placeholder
    put(line, 4, 4, 2);               // version
    put(line, 6, 0);                  // header_length placeholder
    // header_length counts the prologue bytes that follow it, so the field is
    // patched once the prologue is complete and the program start is known.
    const size_t headerAt = line.size();
    line.push_back(1);                // min_inst_length
    line.push_back(1);                // max_ops_per_instruction
    line.push_back(1);                // default_is_stmt
    line.push_back(static_cast<u8>(-5));  // line_base
    line.push_back(14);               // line_range
    line.push_back(13);               // opcode_base
    for (u8 n = 1; n < 13; ++n) line.push_back(n == 2 || n == 3 || n == 4 || n == 5 || n == 9 || n == 12 ? 1 : 0);
    line.push_back(0);                // empty include-directory list (comp_dir is index 0)
    line.insert(line.end(), source.begin(), source.end());
    line.push_back(0);
    line.push_back(0); line.push_back(0); line.push_back(0);  // dir index, mtime, size
    line.push_back(0);                // end of file table
    const size_t programAt = line.size();
    line.push_back(0x00); line.push_back(0x09); line.push_back(0x02);  // DW_LNE_set_address
    put(line, line.size(), 0x1000, 8);
    line.push_back(0x01);             // DW_LNS_copy
    line.push_back(0x00); line.push_back(0x01); line.push_back(0x01);  // end_sequence
    put(line, 0, line.size() - 4);  // unit length covers the program
    put(line, 6, programAt - headerAt);
    Elf elf;
    elf.add(".debug_abbrev", abbrev);
    elf.add(".debug_info", debugInfoBody(units, compiles));
    elf.add(".debug_line", line);
    if (link) elf.add(".gnu_debuglink", debuglink(*link, linkBytes));
    return elf.finish();
}

bool writeFile(const std::string& path, const std::vector<u8>& bytes) {
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return false;
    const bool ok = bytes.empty() || ::write(fd, bytes.data(), bytes.size()) == static_cast<ssize_t>(bytes.size());
    return ::close(fd) == 0 && ok;
}

// "DWARF <n> units" is the report counter, so adoption of a foreign object shows
// up as a number instead of being inferred from a log line.
size_t unitCount(const Session& session) {
    const std::string text = session.debugInfoText();
    const auto at = text.find(" units /");
    if (at == std::string::npos) return 0;
    const auto space = at == 0 ? std::string::npos : text.rfind(' ', at - 1);
    return space == std::string::npos ? 0 : std::strtoul(text.c_str() + space + 1, nullptr, 10);
}

// The facts that say "opening decided nothing yet": no analysis, no plugin
// command, no connection.
void requireInert(const Session& session, const char* stage) {
    require(!session.analyzed(), std::string(stage) + ": open must not analyse");
    require(session.analyzer().functions().empty(), std::string(stage) + ": no function discovered yet");
    // A registry entry would add a tab-delimited command line and/or an `arch=`
    // decoder line; the two headers alone mean nothing was loaded.
    const std::string plugins = session.pluginCommandsText();
    require(plugins.find('\t') == std::string::npos && plugins.find("arch=") == std::string::npos,
            std::string(stage) + ": no plugin was loaded");
    require(session.debuggerSnapshot().state == DebuggerState::kDisconnected, std::string(stage) + ": no socket was opened");
}

const Session::PathSuggestion* findByKind(const std::vector<Session::PathSuggestion>& list, Session::PathSuggestion::Kind kind) {
    for (const auto& suggestion : list) if (suggestion.kind == kind) return &suggestion;
    return nullptr;
}

void existingSibling(const std::string& directory) {
    const std::string input = directory + "/input.elf";
    // The sibling is valid, readable and larger (two units): if Mint followed the
    // debuglink, the counter would move with no user action.
    const std::vector<u8> sibling = dwarfObject(2, {"/build/two"}, "unit_two.c");
    require(writeFile(directory + "/sibling.debug", sibling), "write sibling");
    const std::string linkName = "sibling.debug";
    require(writeFile(input, dwarfObject(1, {"/build/one"}, "unit_one.c", &linkName, &sibling)), "write primary");
    Session session;
    okay(session.openPath(input), "open primary");
    requireInert(session, "open");
    require(unitCount(session) == 1, "embedded DWARF only is read; the sibling stays untouched");
    require(session.externalDebugDigest().empty(), "no external object was adopted on open");

    const auto suggestions = session.debugPathSuggestions();
    size_t links = 0;
    for (const auto& suggestion : suggestions) if (suggestion.kind == Session::PathSuggestion::Kind::kDebuglink) ++links;
    require(links == 1, "exactly one debuglink suggestion");
    const auto* link = findByKind(suggestions, Session::PathSuggestion::Kind::kDebuglink);
    require(link && link->name == "sibling.debug", "embedded name is reported verbatim");
    require(!link->absolute && !link->escaped, "a plain sibling name is anchored to the input directory");
    require(link->resolved == directory + "/sibling.debug", "suggestion is normalised next to the chosen input: " + link->resolved + " != " + directory + "/sibling.debug");
    require(link->exists, "the existing sibling is reported by stat");

    // A path convention is not derived from the file either: attaching a project
    // reads only `<project>.debug`, never the suggestion.
    const std::string project = directory + "/project.mint";
    okay(session.attachProject(project), "attach an empty project");
    require(unitCount(session) == 1, "attach does not follow the debuglink either");
    require(session.debugInfoText().find("unit_two") == std::string::npos && session.debugInfoText().find("unit_one") != std::string::npos,
            "source rows still come from the primary");

    // Explicit selection is the only thing that reads it, and then the counter moves.
    okay(session.importExternalDebug(link->resolved), "explicit import of the suggestion");
    require(unitCount(session) == 2, "the selected object replaces the embedded report");
    require(session.debugInfoText().find("unit_two") != std::string::npos, "the selected object's rows are now live");
    require(!session.externalDebugDigest().empty(), "the adopted object is identified");

    // Unreadable sibling: open and attach tolerate a sidecar they cannot read, so
    // "no read" is not the same claim as "the read failed later".
    require(::chmod((directory + "/sibling.debug").c_str(), 0) == 0, "make sibling unreadable");
    Session cold;
    okay(cold.openPath(input), "open with an unreadable sibling present");
    requireInert(cold, "open with unreadable sibling");
    okay(cold.attachProject(directory + "/cold.mint"), "attach with an unreadable sibling present");
    require(unitCount(cold) == 1, "unreadable sibling did not contribute");
    ::chmod((directory + "/sibling.debug").c_str(), 0600);
}

void traversal(const std::string& root) {
    const std::string directory = root + "/a/b";
    require(::mkdir((root + "/outside").c_str(), 0700) == 0, "outside directory");
    const std::vector<u8> escaped = dwarfObject(2, {"/escape"}, "escaped.c");
    require(writeFile(root + "/outside/evil.debug", escaped), "outside object");
    const std::string input = directory + "/traversal.elf";
    const std::string climbName = "../../outside/evil.debug";
    require(writeFile(input, dwarfObject(1, {"/build/one"}, "unit_one.c", &climbName, &escaped)), "write traversal primary");

    Session session;
    okay(session.openPath(input), "open with a climbing debuglink");
    requireInert(session, "traversal open");
    const auto suggestions = session.debugPathSuggestions();
    const auto* link = findByKind(suggestions, Session::PathSuggestion::Kind::kDebuglink);
    require(link != nullptr, "climbing name is reported");
    require(link->escaped, "two levels up is marked as leaving the input directory");
    require(!link->absolute, "a climbing name is still relative");
    require(link->resolved == root + "/outside/evil.debug", "normalisation lands on the real file");
    require(link->reason.find("above the input directory") != std::string::npos, "escape has a diagnostic");
    // The escape must not be mistaken for a hit inside the project root: the
    // normalised candidate is stat'ed where it really is.
    require(link->exists, "the escaped candidate is stat'ed at its real location");
    require(unitCount(session) == 1, "climbing name is not followed on open");
    okay(session.attachProject(directory + "/climb.mint"), "attach with the climbing name");
    require(unitCount(session) == 1, "climbing name is not followed on attach either");
    okay(session.importExternalDebug(link->resolved), "explicit import of the escaped suggestion");
    require(unitCount(session) == 2, "escaped suggestion is a working path once taken");
}

void absoluteAndBounded(const std::string& directory) {
    const std::string input = directory + "/absolute.elf";
    require(writeFile(input, [] {
        Elf elf;
        elf.add(".gnu_debuglink", debuglink("/opt/mint-unused/libnative.debug"));
        return elf.finish();
    }()), "write absolute primary");
    Session session;
    okay(session.openPath(input), "open with an absolute debuglink");
    requireInert(session, "absolute open");
    const auto suggestions = session.debugPathSuggestions();
    const auto* link = findByKind(suggestions, Session::PathSuggestion::Kind::kDebuglink);
    require(link != nullptr && link->absolute, "absolute name is flagged absolute");
    require(link->resolved == "/opt/mint-unused/libnative.debug", "absolute name is kept, not rebased onto the input");
    require(!link->escaped, "an absolute name does not climb");
    require(!link->exists, "the absent absolute path is reported as absent");

    // Lexical noise must not become a different path: `.` and `//` collapse.
    const std::string noisy = directory + "/noisy.elf";
    require(writeFile(noisy, [] {
        Elf elf;
        elf.add(".gnu_debuglink", debuglink("./sub//./noisy.debug"));
        return elf.finish();
    }()), "write noisy primary");
    require(writeFile(directory + "/sub/noisy.debug", {}), "noisy sibling");
    Session collapsed;
    okay(collapsed.openPath(noisy), "open with a noisy name");
    const auto noisyList = collapsed.debugPathSuggestions();
    const auto* noisyLink = findByKind(noisyList, Session::PathSuggestion::Kind::kDebuglink);
    require(noisyLink && noisyLink->resolved == directory + "/sub/noisy.debug", "`.` and `//` collapse to the real path");
    require(noisyLink->exists, "collapsed path is found");

    // A name over the cap is reported unresolved instead of silently truncated.
    const std::string overlong = directory + "/overlong.elf";
    require(writeFile(overlong, [] {
        Elf elf;
        elf.add(".gnu_debuglink", debuglink(std::string(600, 'd') + ".debug"));
        return elf.finish();
    }()), "write overlong primary");
    Session bounded;
    okay(bounded.openPath(overlong), "open with an overlong name");
    const auto longList = bounded.debugPathSuggestions();
    const auto* longLink = findByKind(longList, Session::PathSuggestion::Kind::kDebuglink);
    require(longLink && longLink->name.size() == 606 && longLink->resolved.empty(), "overlong name is kept but not resolved: size=" + std::to_string(longLink ? longLink->name.size() : 0) + " resolved=" + (longLink ? longLink->resolved : "?"));
    require(longLink->reason.find("exceeds") != std::string::npos, "overlong name has a diagnostic");

    // An empty name cannot masquerade as the input directory itself.
    const std::string empty = directory + "/empty.elf";
    require(writeFile(empty, [] { Elf elf; elf.add(".gnu_debuglink", debuglink("")); return elf.finish(); }()), "write empty primary");
    Session blank;
    okay(blank.openPath(empty), "open with an empty name");
    const auto blankList = blank.debugPathSuggestions();
    const auto* blankLink = findByKind(blankList, Session::PathSuggestion::Kind::kDebuglink);
    require(blankLink && blankLink->name.empty() && blankLink->resolved.empty(), "empty name stays unresolved");
    require(blankLink->reason == "empty name", "empty name has a diagnostic");
}

// A compile directory is a suggestion too: it is neither stat'ed into the source
// file nor opened during open or attach.
void compileDirectory(const std::string& directory) {
    const std::string input = directory + "/compdir.elf";
    require(writeFile(input, dwarfObject(1, {directory + "/src"}, "compdir.c")), "write comp_dir primary");
    Session session;
    okay(session.openPath(input), "open with an embedded compile directory");
    requireInert(session, "comp_dir open");
    const auto suggestions = session.debugPathSuggestions();
    const auto* comp = findByKind(suggestions, Session::PathSuggestion::Kind::kCompDir);
    require(comp && comp->name == directory + "/src", "compile directory is reported from the parsed rows");
    require(!comp->exists, "an absent compile directory is reported as absent rather than read");
    require(session.debugInfoText().find(directory + "/src/compdir.c") != std::string::npos,
            "the source row keeps the compile directory as text");
    const std::string project = directory + "/compdir.mint";
    okay(session.attachProject(project), "attach over a compile directory");
    require(!session.analyzed() && session.analyzer().functions().empty(), "a compile directory is not executed either");
    require(unitCount(session) == 1, "compile directory suggestion contributed no read");
}

// DT_NEEDED is a suggestion as well: proven on a real section rather than a PE.
void neededLibraries(const std::string& directory) {
    const std::string input = directory + "/needed.elf";
    require(writeFile(input, [] {
        std::vector<u8> dynstr;
        for (const char* name : {"libc.so", "libm.so"}) { dynstr.insert(dynstr.end(), name, name + std::strlen(name)); dynstr.push_back(0); }
        std::vector<u8> dynamic;
        // Elf64 dynamic records are two 8-byte words: tag, then value.
        put(dynamic, 0, 1, 8); put(dynamic, 8, 0, 8);    // DT_NEEDED -> "libc.so"
        put(dynamic, 16, 1, 8); put(dynamic, 24, 8, 8);  // DT_NEEDED -> "libm.so"
        put(dynamic, 32, 0, 8); put(dynamic, 40, 0, 8);  // DT_NULL
        Elf elf;
        elf.add(".dynstr", dynstr);
        elf.add(".dynamic", dynamic);
        return elf.finish();
    }()), "write needed primary");
    Session session;
    okay(session.openPath(input), "open with DT_NEEDED");
    requireInert(session, "needed open");
    const auto suggestions = session.debugPathSuggestions();
    const auto* first = findByKind(suggestions, Session::PathSuggestion::Kind::kNeeded);
    require(first && first->name == "libc.so", "needed library is a suggestion");
    require(first->resolved == directory + "/libc.so" && !first->exists, "absent needed library is not invented");
    size_t needed = 0;
    for (const auto& suggestion : suggestions) if (suggestion.kind == Session::PathSuggestion::Kind::kNeeded) ++needed;
    require(needed == 2, "both needed libraries are reported");
}
}  // namespace

int main() {
    char templateName[] = "/private/tmp/mint-security-open-XXXXXX";
    require(::mkdtemp(templateName) != nullptr, "temporary root");
    const std::string root = templateName;
    for (const char* name : {"a", "a/b", "a/b/sub"}) require(::mkdir((root + "/" + name).c_str(), 0700) == 0, "fixture directory");

    existingSibling(root + "/a/b");
    traversal(root);
    absoluteAndBounded(root + "/a/b");
    compileDirectory(root + "/a/b");
    neededLibraries(root + "/a/b");

    std::cout << "Open contract: " << checks << " checks passed\n";
    return 0;
}
