// The report behind the Symbol Tree and the Program Trees, and paging a listing backwards.
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <sstream>
#include <string>
#include <unistd.h>
#include <vector>

#include "mint/session.h"

using namespace mint;
namespace fs = std::filesystem;

namespace {
unsigned checks = 0;
void require(bool condition, const std::string& label) { ++checks; if (!condition) { std::cerr << "program outline: " << label << '\n'; std::exit(1); } }
void okay(const Status& status, const std::string& label) { require(status.ok(), label + ": " + status.toString()); }

using Row = std::vector<std::string>;
std::vector<Row> rows(const std::string& text) {
    std::vector<Row> out;
    std::istringstream lines(text);
    for (std::string line; std::getline(lines, line);) {
        Row row;
        for (size_t from = 0, tab; ; from = tab + 1) {
            tab = line.find('\t', from);
            row.push_back(line.substr(from, tab == std::string::npos ? tab : tab - from));
            if (tab == std::string::npos) break;
        }
        out.push_back(std::move(row));
    }
    return out;
}
bool has(const std::vector<Row>& all, const Row& row) { return std::find(all.begin(), all.end(), row) != all.end(); }
size_t count(const std::vector<Row>& all, const std::string& kind) { return static_cast<size_t>(std::count_if(all.begin(), all.end(), [&](const Row& row) { return row[0] == kind; })); }
std::string text(Address address) { std::ostringstream out; out << std::hex << address; return out.str(); }

struct Folder {
    fs::path path;
    Folder() { std::string name = (fs::temp_directory_path() / "mint-outline-XXXXXX").string(); require(::mkdtemp(name.data()) != nullptr, "temporary folder"); path = name; }
    ~Folder() { std::error_code ignored; fs::remove_all(path, ignored); }
};

void symbols(const std::string& demo, const Folder& folder) {
    Session session;
    require(session.outlineText().empty() && session.entryReferencesText().empty(), "nothing before the analysis");
    okay(session.openPath(demo), "open the demo library");
    okay(session.attachProject((folder.path / "demo.mint").string()), "attach a project");
    okay(session.analyze(), "analyze the demo library");
    auto all = rows(session.outlineText());
    require(count(all, "entry") == 0, "a shared library has no entry");
    require(has(all, {"import", "4910", "libc.so", "memcmp"}), "an import is its stub and the library that provides it");
    require(has(all, {"export", "4820", "kind_name"}) && count(all, "export") == 6, "exported functions");
    require(count(all, "label") != 0, "data symbols are labels");
    Address last = 0;
    for (const auto& row : all) {
        if (row[0] == "section") {
            const Address at = std::stoull(row[1], nullptr, 16);
            require(row.size() == 5 && at >= last && row[4] != ".symtab" && row[4] != ".comment", "loaded sections in address order: " + row.back());
            last = at;
        } else if (row[0] == "label") {
            require(row.size() == 3 && row[2][0] != '$' && !session.analyzer().functionAt(std::stoull(row[1], nullptr, 16)), "a label is neither a function nor a mapping symbol: " + row.back());
        }
    }
    require(std::any_of(all.begin(), all.end(), [](const Row& row) { return row[0] == "section" && row[4] == ".text" && row[3] == "r-x"; }), "the permissions of a section");

    okay(session.editAnnotation(0x4820, "name", "kindOf"), "rename a function");
    okay(session.editAnnotation(0x4820, "bookmark", "read\tthis\nlater"), "bookmark it");
    okay(session.defineType("Pair=struct{first:u32;second:u32}"), "define a type");
    all = rows(session.outlineText());
    require(has(all, {"name", "4820", "kindOf"}) && has(all, {"bookmark", "4820", "read this later"}), "user names and bookmarks, one row each");
    require(std::any_of(all.begin(), all.end(), [](const Row& row) { return row.size() == 5 && row[0] == "type" && row[1] == "struct" && row[2] == "8" && row[3] == "Pair"; }), "defined types");

    // The reference report agrees with the one for a single function.
    const auto sites = rows(session.entryReferencesText());
    size_t calls = 0;
    for (const auto& row : sites) {
        const Address target = std::stoull(row[0], nullptr, 16);
        require(session.analyzer().functionAt(target) != nullptr && row.size() == 2 + std::min<size_t>(6, std::stoul(row[1])), "a count and the first references of a function");
        const auto one = session.xrefsText(target);
        for (size_t i = 2; i < row.size(); ++i) {
            const auto from = row[i].substr(0, row[i].find(' '));
            if (row[i].find('*') != std::string::npos) continue;
            require(one.find(from + "  ") != std::string::npos, "reference " + from + " is in the function's own report");
            ++calls;
        }
    }
    require(calls != 0 && std::any_of(sites.begin(), sites.end(), [](const Row& row) { return row[2].find(" *") != std::string::npos; }), "calls and pointers in the data");
}

// The pieces of a function hold all of its instructions, and none that only another function has.
void pieces(const std::string& demo, const Folder& folder) {
    Session session;
    okay(session.openPath(demo), "open");
    okay(session.attachProject((folder.path / "pieces.mint").string()), "attach");
    okay(session.analyze(), "analyze");
    const auto check = [&](const std::string& when) {
        std::map<Address, std::vector<std::pair<Address, Address>>> listed;
        for (const auto& row : rows(session.outlineText())) {
            if (row[0] != "piece") continue;
            require(row.size() == 4, when + ": an entry, a start and an end");
            listed[std::stoull(row[1], nullptr, 16)].emplace_back(std::stoull(row[2], nullptr, 16), std::stoull(row[3], nullptr, 16));
        }
        for (const auto& function : session.analyzer().functions()) {
            auto runs = listed[function.entry];
            if (runs.empty()) {
                require(function.instructions.empty() || function.lowAddress == function.entry, when + ": only a function that starts at its entry has no pieces: " + text(function.entry));
                runs.emplace_back(function.entry, function.highAddress);
            }
            const auto holds = [&](Address at) { return std::any_of(runs.begin(), runs.end(), [&](const auto& run) { return at >= run.first && at < run.second; }); };
            for (const Address at : function.instructions) require(holds(at), when + ": " + text(at) + " is in " + text(function.entry));
            for (const auto& other : session.analyzer().code().instructions())
                require(!holds(other.address) || std::binary_search(function.instructions.begin(), function.instructions.end(), other.address), when + ": " + text(other.address) + " is not in " + text(function.entry));
        }
        return listed;
    };
    check("as built");
    const auto returnOf = [&](Address entry) {
        for (const Address at : session.analyzer().functionAt(entry)->instructions) if (session.programListing(at, 1).front().text.find("ret") != std::string::npos) return at;
        require(false, "a function that returns");
        return kNoAddress;
    };
    // A compiler that shares the end of a function lets another one jump into it, forwards or backwards.
    Address first = kNoAddress, last = 0;
    for (const auto& row : rows(session.outlineText())) if (row[0] == "export") {
        first = std::min(first, static_cast<Address>(std::stoull(row[1], nullptr, 16)));
        last = std::max(last, static_cast<Address>(std::stoull(row[1], nullptr, 16)));
    }
    require(first < last, "two functions");
    const Address firstReturn = returnOf(first), lastReturn = returnOf(last);
    const auto jump = [&](Address from, Address to) {
        const u32 word = 0x14000000u | (static_cast<u32>((static_cast<i64>(to) - static_cast<i64>(from)) / 4) & 0x03ffffffu);
        char bytes[16];
        std::snprintf(bytes, sizeof(bytes), "%02x %02x %02x %02x", word & 0xff, word >> 8 & 0xff, word >> 16 & 0xff, word >> 24);
        okay(session.editAnnotation(from, "patch", bytes), "patch a return into a jump");
    };
    jump(lastReturn, firstReturn);
    auto listed = check("code in front of the entry");
    require(listed[last].size() == 2 && listed[last][0] == std::make_pair(firstReturn, firstReturn + 4) && listed[last][1].first == last, "the shared return comes first");
    okay(session.undoEdit(false), "undo");
    jump(firstReturn, lastReturn);
    listed = check("code behind another function");
    require(listed[first].size() == 2 && listed[first][0].first == first && listed[first][1] == std::make_pair(lastReturn, lastReturn + 4), "the shared return comes last");
}

// Every row of the listing is found from every later row.
void backwards(const std::string& demo, const Folder& folder) {
    Session session;
    okay(session.openPath(demo), "open");
    okay(session.attachProject((folder.path / "rows.mint").string()), "attach");
    okay(session.analyze(), "analyze");
    const auto& segments = session.image().memory().segments();
    const Address data = segments.back().start;
    okay(session.editAnnotation(data + 8, "data", "u64"), "typed data");
    std::vector<Address> starts;
    for (Address at = segments.front().start;;) {
        const auto page = session.programListing(at, 4096);
        for (const auto& row : page) starts.push_back(row.address);
        if (page.size() < 4096) break;
        at = page.back().address + page.back().size;
    }
    require(std::find(starts.begin(), starts.end(), data + 8) != starts.end() && std::find(starts.begin(), starts.end(), data + 9) == starts.end(), "the typed row takes its bytes");
    for (size_t row = 0; row < starts.size(); ++row) for (const size_t back : {1u, 3u, 100u}) {
        if (back != 1 && row % 13) continue;
        require(session.listingStartBefore(starts[row], back) == starts[row - std::min(row, back)], std::to_string(back) + " rows before " + text(starts[row]));
    }
    require(session.listingStartBefore(segments.back().end(), 1) == starts.back() && session.listingStartBefore(~Address{0}, 1) == starts.back(), "the end of the program");
    require(session.listingStartBefore(data + 12, 1) == data + 8, "an address inside a row");
}

// Names are bytes of the input file.
void names(const std::string& demo, const Folder& folder) {
    std::ifstream input(demo, std::ios::binary);
    std::string bytes((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
    size_t changed = 0;
    for (size_t at = 0; (at = bytes.find("kind_name", at)) != std::string::npos; ++at, ++changed) bytes[at + 4] = changed % 2 ? '\n' : '\t';
    const auto path = (folder.path / "names.so").string();
    std::ofstream(path, std::ios::binary) << bytes;
    Session session;
    okay(session.openPath(path), "open changed names");
    okay(session.analyze(), "analyze changed names");
    for (const auto& row : rows(session.outlineText())) {
        const size_t fields = row[0] == "section" ? 5 : row[0] == "import" || row[0] == "piece" ? 4 : 3;
        require(row.size() == fields, "a control character does not split a row: " + row[0]);
    }
    require(changed != 0 && has(rows(session.outlineText()), {"export", "4820", "kind name"}), "the changed name is still listed");
}
}  // namespace

int main(int argc, char** argv) {
    require(argc == 2, "usage: program_outline <demo library>");
    const Folder folder;
    symbols(argv[1], folder);
    pieces(argv[1], folder);
    backwards(argv[1], folder);
    names(argv[1], folder);
    std::cout << "PASS program outline: " << checks << " checks\n";
}
