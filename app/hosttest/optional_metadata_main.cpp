// Damaged debug and unwind metadata must not cost the analysis of the program itself (FMT-06).
//
// usage: mint_optional_metadata_test image...
// Every optional table of each image is overwritten in several ways in a scratch copy. The copy has to open and
// analyze with the same memory map, entry point and exported function bodies, and whatever is no longer known has
// to come with a stated reason. A damaged container header has to be refused before there is anything to analyze.
// The images are only read.
#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <random>

#include <unistd.h>

#include "mint/analysis/unwind_roots.h"
#include "mint/session.h"
#include "mint/debug/dwarf_reader.h"

using namespace mint;

namespace {
unsigned failures = 0, cases = 0, refused = 0, noted = 0;

struct Base {
    bool opened = false;
    std::string memory;
    std::map<Address, size_t> exported;  // Entry of a dynamic function symbol -> size of its body.
    size_t frames = 0, ranges = 0, debugFunctions = 0, debugTypes = 0, debugRows = 0, codeview = 0;
    std::vector<std::string> notes;
};

// Instructions reached without an exception. Landing pads are known from the damaged tables only.
size_t bodySize(const Function* function) {
    if (!function || function->cfg.blocks().empty() || function->cfg.entry() >= function->cfg.blocks().size()) return 0;
    const auto& blocks = function->cfg.blocks();
    std::vector<bool> seen(blocks.size());
    std::vector<u32> pending{function->cfg.entry()};
    size_t count = 0;
    while (!pending.empty()) {
        const u32 block = pending.back(); pending.pop_back();
        if (block >= blocks.size() || seen[block]) continue;
        seen[block] = true;
        count += blocks[block].insnCount;
        for (const auto& edge : blocks[block].successors) pending.push_back(edge.target);
    }
    return count;
}

Base inspect(const std::string& path) {
    Base out;
    Session session;
    if (!session.openPath(path).ok() || !session.analyze().ok()) return out;
    out.opened = true;
    const ElfImage& image = session.image();
    out.memory = std::to_string(image.entryPoint());
    for (const auto& segment : image.memory().segments())
        out.memory += ' ' + std::to_string(segment.start) + ':' + std::to_string(segment.size) + ':' + std::to_string(segment.flags);
    for (const auto& symbol : image.symbols()) {
        if (!symbol.fromDynsym || symbol.undefined || !symbol.isFunction()) continue;
        const Address entry = image.canonicalAddress(symbol.value);
        const Function* function = session.analyzer().functionAt(entry);
        out.exported[entry] = bodySize(function);
    }
    std::vector<std::string> notes;
    out.frames = collectUnwindFrames(image, 100000, &notes).size();
    out.ranges = image.runtimeFunctions().size();
    out.codeview = image.peCodeViewRecords().size();
    DwarfReport debug;
    (void)readDwarf(image, &debug);
    out.debugFunctions = debug.functions.size(); out.debugTypes = debug.types.size(); out.debugRows = debug.sources.size();
    // What the user is shown, without the summary line that restates it.
    for (const auto& note : session.allWarnings()) if (note.compare(0, 9, "program: ") != 0) out.notes.push_back(note);
    return out;
}

bool optional(const std::string& name) {
    static const char* const kNames[] = {".debug_", ".eh_frame", ".ARM.ex", ".gcc_except_table", ".note", ".comment", ".gnu_debuglink", ".pdata", ".xdata",
                                         "__TEXT,__unwind_info", "__TEXT,__eh_frame", "__TEXT,__gcc_except_tab", "__DWARF,"};
    for (const char* prefix : kNames) if (name.compare(0, std::strlen(prefix), prefix) == 0) return true;
    return false;
}

struct Range { std::string name; std::vector<std::pair<u64, u64>> parts; };

void check(const std::string& path, const Base& base, const std::string& what) {
    ++cases;
    const Base now = inspect(path);
    const auto fail = [&](const std::string& reason) { ++failures; if (failures <= 40) std::cout << what << ": " << reason << "\n"; };
    if (!now.opened) return fail("the whole program was refused");
    if (now.memory != base.memory) return fail("the memory map or entry point changed");
    for (const auto& item : base.exported) {
        const auto found = now.exported.find(item.first);
        if (found == now.exported.end() || found->second != item.second)
            return fail("exported function " + std::to_string(item.first) + " has " + std::to_string(found == now.exported.end() ? 0 : found->second) + " instructions instead of " + std::to_string(item.second));
    }
    const bool lost = now.frames < base.frames || now.ranges < base.ranges || now.debugFunctions < base.debugFunctions || now.debugTypes < base.debugTypes ||
                      now.debugRows < base.debugRows || now.codeview < base.codeview;
    if (!lost) return;
    for (const auto& note : now.notes) {
        if (std::find(base.notes.begin(), base.notes.end(), note) == base.notes.end()) { ++noted; return; }
    }
    fail("lost without a reason: frames " + std::to_string(base.frames) + "->" + std::to_string(now.frames) + ", ranges " + std::to_string(base.ranges) + "->" + std::to_string(now.ranges) +
         ", debug functions " + std::to_string(base.debugFunctions) + "->" + std::to_string(now.debugFunctions) + ", types " + std::to_string(base.debugTypes) + "->" + std::to_string(now.debugTypes) +
         ", rows " + std::to_string(base.debugRows) + "->" + std::to_string(now.debugRows));
}
}  // namespace

int main(int argc, char** argv) {
    std::string directory = (std::filesystem::temp_directory_path() / "mint-optional-metadata-XXXXXX").string();
    if (!::mkdtemp(&directory[0])) return 1;
    const std::string copy = directory + "/damaged.bin";
    for (int argument = 1; argument < argc; ++argument) {
        std::ifstream input(argv[argument], std::ios::binary);
        const std::vector<u8> bytes((std::istreambuf_iterator<char>(input)), {});
        const std::string label = std::string(argv[argument]).substr(std::string(argv[argument]).find_last_of('/') + 1);
        const auto store = [&](const std::vector<u8>& data) { std::ofstream(copy, std::ios::binary).write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size())); };
        store(bytes);
        const Base base = inspect(copy);
        if (!base.opened || base.exported.empty() || base.notes.size() > 100) { std::cout << label << ": no usable baseline\n"; return 1; }
        std::vector<Range> ranges;
        {
            ElfImage image;
            if (!image.load(ByteView(bytes.data(), bytes.size())).ok()) return 1;
            for (const auto& section : image.sections())
                if (optional(section.name) && section.type != 8 && section.data.size() > 8) ranges.push_back({section.name, {{section.fileOffset, section.data.size()}}});
            // PE unwind records have no section of their own.
            Range records{"unwind records", {}};
            for (const auto& function : image.runtimeFunctions()) {
                u64 at = 0;
                if (function.unwindInfo != kNoAddress && image.fileOffsetAt(function.unwindInfo, 4, &at)) records.parts.push_back({at, 4});
            }
            if (!image.peCodeViewRecords().empty()) {
                static const char kSignature[] = "RSDS";
                const auto at = std::search(bytes.begin(), bytes.end(), kSignature, kSignature + 4);
                ranges.push_back({"CodeView record", {{static_cast<u64>(at - bytes.begin()), 24 + image.peCodeViewRecords()[0].path.size()}}});
            }
            if (!records.parts.empty() && image.format() == ImageFormat::kPe64) ranges.push_back(records);
        }
        if (ranges.empty()) { std::cout << label << ": no optional metadata\n"; ++failures; }
        for (const Range& range : ranges) {
            for (unsigned kind = 0; kind < 7; ++kind) {
                std::vector<u8> damaged = bytes;
                std::mt19937 random(kind * 7919 + static_cast<unsigned>(range.parts.size()));
                for (const auto& part : range.parts) {
                u8* at = damaged.data() + part.first;
                const u64 size = part.second;
                switch (kind) {
                    case 0: std::memset(at, 0, size); break;
                    case 1: std::memset(at, 0xff, size); break;
                    case 2: for (u64 i = 0; i < size; ++i) at[i] = static_cast<u8>(random()); break;
                    case 3: std::memset(at, 0xff, 4); break;                                        // An impossible length first.
                    case 4: std::memset(at + size / 2, 0x80, size - size / 2); break;  // The second half gone.
                    default: for (u64 i = 0; i < size; i += 1 + random() % 24) at[i] ^= static_cast<u8>(1u << (random() % 8)); break;
                }
                }
                store(damaged);
                check(copy, base, label + " " + range.name + " damage " + std::to_string(kind));
            }
        }
        // The container itself: cut inside its headers, or with counts that cannot be true.
        for (unsigned kind = 0; kind < 4; ++kind) {
            std::vector<u8> damaged = bytes;
            if (kind == 0) damaged.resize(12);
            else if (kind == 1) std::memset(damaged.data() + 4, 0xff, 60);
            else if (kind == 2) std::memset(damaged.data(), 0, 4);
            else damaged.resize(40);
            store(damaged);
            Session session;
            ++refused;
            if (session.openPath(copy).ok()) { ++failures; std::cout << label << ": a container without headers was accepted, damage " << kind << "\n"; }
        }
    }
    std::error_code ignored;
    std::filesystem::remove_all(directory, ignored);
    std::cout << "Optional metadata: " << cases << " damaged images, " << noted << " with a stated loss, " << refused << " broken containers, " << failures << " failures\n";
    return failures || !cases ? 1 : 0;
}
