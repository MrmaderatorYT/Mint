#include "mint/session.h"

#include <algorithm>
#include <cstdio>
#include <set>
#include <unordered_map>
#include <utility>

#include "mint/analysis/demangle.h"

namespace mint {
namespace {

/// A symbol table can name every line of a large program. The report says how many rows it left out.
constexpr size_t kMaxRows = 20000;
/// Two for each function of a large program whose compiler moved the unlikely code away.
constexpr size_t kMaxPieces = 5 * kMaxRows;
/// The constants between the instructions of a function are not further apart than its loads can reach.
constexpr Address kMaxConstants = 4096;
/// A heading has room for a few references. The count stays exact.
constexpr size_t kMaxSites = 6;

std::string hex(Address address) {
    char text[32];
    std::snprintf(text, sizeof(text), "%llx", static_cast<unsigned long long>(address));
    return text;
}

/// Names come from the input file, so a tab or a line break in one must not end its field.
std::string field(std::string text) {
    for (char& c : text) if (static_cast<unsigned char>(c) < 0x20 || c == 0x7f) c = ' ';
    return text;
}

class Rows {
public:
    explicit Rows(std::string kind, size_t most = kMaxRows) : kind_(std::move(kind)), most_(most) {}

    void add(std::initializer_list<std::string> fields) {
        if (++count_ > most_) return;
        text_ += kind_;
        for (const auto& value : fields) { text_ += '\t'; text_ += field(value); }
        text_ += '\n';
    }

    std::string text() const {
        return count_ > most_ ? text_ + "omitted\t" + kind_ + '\t' + std::to_string(count_ - most_) + '\n' : text_;
    }

private:
    std::string kind_, text_;
    size_t most_, count_ = 0;
};

std::string permissions(u32 flags) {
    return std::string(flags & kMemRead ? "r" : "-") + (flags & kMemWrite ? "w" : "-") + (flags & kMemExec ? "x" : "-");
}

const char* typeKind(const DataTypeDefinition& type) {
    switch (type.layout.kind) {
        case DataTypeKind::kStruct: return "struct";
        case DataTypeKind::kUnion: return "union";
        case DataTypeKind::kEnum: return "enum";
        default: return "typedef";
    }
}

}  // namespace

std::string Session::outlineText() const {
    if (!analyzed_ || isDexLike()) return {};
    std::string out;
    // A shared library leaves the entry at zero, where its header is.
    if (image_.entryPoint() != 0 || analyzer_.functionAt(image_.entryPoint())) out += "entry\t" + hex(image_.entryPoint()) + '\n';

    // The section list names what a program tree shows. A file without one still has segments.
    Rows sections("section");
    const auto flagsAt = [&](Address address) { const auto* segment = image_.memory().segmentAt(address); return segment ? segment->flags : 0u; };
    const bool elf = image_.format() == ImageFormat::kElf64 || image_.format() == ImageFormat::kElf32;
    std::vector<const ElfSection*> named;
    for (const auto& section : image_.sections())  // Debug and symbol tables of an ELF file have no address.
        if (section.size != 0 && !section.name.empty() && (!elf || section.allocated()) && image_.memory().isMapped(section.addr)) named.push_back(&section);
    std::stable_sort(named.begin(), named.end(), [](const ElfSection* a, const ElfSection* b) { return a->addr < b->addr; });
    for (const auto* section : named) sections.add({hex(section->addr), std::to_string(section->size), permissions(flagsAt(section->addr)), section->name});
    if (named.empty()) for (const auto& segment : image_.memory().segments())
        sections.add({hex(segment.start), std::to_string(segment.size), permissions(segment.flags), segment.name});
    out += sections.text();

    // An import is reached through its stub when it has one, and through the pointer the loader fills otherwise.
    std::unordered_map<std::string, Address> stubs;
    for (const auto& stub : image_.pltStubs()) {
        const auto known = stubs.emplace(stub.second, stub.first);
        if (!known.second) known.first->second = std::min(known.first->second, stub.first);
    }
    std::set<std::pair<std::string, std::string>> bound;  // Library and name.
    std::set<std::string> boundSymbols;
    Rows imports("import");
    const auto addImport = [&](const std::string& library, const std::string& name, const std::string& symbol, Address slot) {
        boundSymbols.insert(symbol);
        if (!bound.emplace(library, name).second) return;
        const auto stub = stubs.find(symbol);
        const Address at = stub == stubs.end() ? slot : stub->second;
        imports.add({at == kNoAddress ? "" : hex(at), library, demangleSymbol(image_.sourceName(name))});
    };
    for (const auto& relocation : image_.relocations()) {
        ImportBinding binding;
        if (image_.importAt(relocation.offset, &binding)) addImport(binding.library, binding.name, relocation.symbolName, binding.slot);
    }
    for (const auto& symbol : image_.symbols())
        if (symbol.undefined && !symbol.name.empty() && !boundSymbols.count(symbol.name) && !image_.exportForwarders().count(symbol.name))
            addImport({}, symbol.name, symbol.name, kNoAddress);
    out += imports.text();

    Rows exports("export"), forwards("forward"), labels("label");
    std::set<std::pair<Address, std::string>> exported, labelled;
    for (const auto& symbol : image_.symbols()) {
        if (symbol.undefined || symbol.name.empty() || symbol.isMappingSymbol() || symbol.type == elf::kSttSection ||
            symbol.type == elf::kSttFile || symbol.type == elf::kSttTls || !image_.memory().isMapped(symbol.value)) continue;
        const Address at = symbol.isFunction() ? image_.canonicalAddress(symbol.value) : symbol.value;
        const std::string name = demangleSymbol(image_.sourceName(symbol.name));
        if (symbol.fromDynsym && symbol.binding != elf::kStbLocal && exported.emplace(at, name).second) exports.add({hex(at), name});
        if (!analyzer_.functionAt(at) && labelled.emplace(at, name).second) labels.add({hex(at), name});
    }
    for (const auto& forward : image_.exportForwarders()) forwards.add({image_.sourceName(forward.first), forward.second});
    out += exports.text() + forwards.text() + labels.text();

    // The function list has an entry and a size. They do not say where the code is when a part of it lies in front of
    // the entry or behind the code of another function.
    Rows pieces("piece", kMaxPieces);
    const auto& code = analyzer_.code();
    std::vector<std::pair<Address, Address>> runs;
    for (const auto& function : analyzer_.functions()) {
        runs.clear();
        for (const Address at : function.instructions) {
            const auto* record = code.find(at);
            const Address end = record ? record->next() : at + 1, last = runs.empty() ? 0 : runs.back().second;
            // Constants and padding between two instructions belong to the function. The code of another one does not.
            const auto otherBefore = [&] { const size_t next = code.lowerBound(last); return next < code.size() && code.instructions()[next].address < at; };
            if (!runs.empty() && (at <= last || (at - last <= kMaxConstants && !otherBefore()))) runs.back().second = std::max(last, end);
            else runs.emplace_back(at, end);
        }
        if (runs.size() == 1 && runs.front().first == function.entry) continue;
        for (const auto& run : runs) pieces.add({hex(function.entry), hex(run.first), hex(run.second)});
    }
    out += pieces.text();

    Rows names("name"), bookmarks("bookmark"), types("type");
    for (const auto& note : program_.annotations()) {
        if (note.kind == "name") names.add({hex(note.address), note.value});
        else if (note.kind == "bookmark") bookmarks.add({hex(note.address), note.value});
    }
    for (const auto& type : program_.types().definitions())
        types.add({typeKind(type), std::to_string(type.layout.size), type.name, type.declaration});
    return out + names.text() + bookmarks.text() + types.text();
}

std::string Session::entryReferencesText() const {
    if (!analyzed_ || isDexLike()) return {};
    struct Site { Address target, from; Address caller; char kind; };
    std::vector<Site> sites;
    for (const auto& function : analyzer_.functions()) for (const Address at : function.instructions) {
        const auto* record = analyzer_.code().find(at);
        if (!record || !record->hasKnownTarget()) continue;
        const char kind = record->flow == FlowKind::kCall ? 'c' : record->flow == FlowKind::kJump || record->flow == FlowKind::kCondJump ? 'j' : 0;
        const Address target = image_.canonicalAddress(record->target);
        if (kind && analyzer_.functionAt(target)) sites.push_back({target, at, function.entry, kind});
    }
    // A word that the loader points at a function is how a callback or a virtual call reaches it.
    for (const auto& relocation : image_.relocations()) {
        Address target;
        if (!image_.resolvePointer(relocation.offset, &target)) continue;
        target = image_.canonicalAddress(target);
        if (analyzer_.functionAt(target)) sites.push_back({target, relocation.offset, kNoAddress, '*'});
    }
    // Two functions can share an instruction; the reference is still one.
    std::sort(sites.begin(), sites.end(), [](const Site& a, const Site& b) {
        return a.target != b.target ? a.target < b.target : a.from != b.from ? a.from < b.from : a.caller < b.caller;
    });
    sites.erase(std::unique(sites.begin(), sites.end(), [](const Site& a, const Site& b) { return a.target == b.target && a.from == b.from; }), sites.end());

    std::string out;
    for (size_t first = 0; first < sites.size();) {
        size_t end = first;
        while (end < sites.size() && sites[end].target == sites[first].target) ++end;
        out += hex(sites[first].target) + '\t' + std::to_string(end - first);
        for (size_t at = first; at < end && at - first < kMaxSites; ++at)
            out += '\t' + hex(sites[at].from) + ' ' + sites[at].kind + (sites[at].caller == kNoAddress ? "" : ' ' + hex(sites[at].caller));
        out += '\n';
        first = end;
    }
    return out;
}

Address Session::listingStartBefore(Address address, size_t rows) const {
    if (!analyzed_ || isDexLike()) return address;
    const auto& code = analyzer_.code();
    std::vector<std::pair<Address, u64>> data;  // In address order, as the annotations are.
    for (const auto& note : program_.annotations()) if (note.kind == "data" && !code.find(note.address))
        data.emplace_back(note.address, std::max<u64>(1, dataSize(note.address, note.value, program_.types())));
    std::sort(data.begin(), data.end());
    const auto& segments = image_.memory().segments();
    for (size_t index = segments.size(); index-- > 0 && rows != 0;) {
        const auto& segment = segments[index];
        Address cursor = std::min(address, segment.end());
        if (cursor <= segment.start) continue;
        for (; cursor > segment.start && rows != 0; --rows) {
            // The row before the cursor holds the byte before it.
            Address start = cursor - 1;
            const auto item = std::upper_bound(data.begin(), data.end(), std::make_pair(start, ~u64{0}));
            if (const auto* record = code.covering(start)) start = record->address;
            else if (item != data.begin() && start - (item - 1)->first < (item - 1)->second) start = (item - 1)->first;
            cursor = std::max(start, segment.start);
        }
        address = cursor;
    }
    return address;
}

}  // namespace mint
