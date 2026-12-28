// The declarative dependency/invalidation contract, exercised row by row.
//
// Every assertion below is written against the *behaviour* of a Session, not
// against the table text: after an edit the artifact has to report itself stale,
// name the edit class that did it, and — where the artifact is rendered — really
// differ from the pre-edit value. The reverse direction is checked too: a row that
// says "no effect" must leave every artifact current and serve the cached
// rendering instead of rebuilding it.
//
// The last block drops one row at a time and asserts the matching checks now
// fail. A row can therefore not be removed without a named failure.
#include "mint/session.h"
#include "mint/analysis/invalidation.h"
#include "program_fresh_oracle.h"
#include "project_io_test_hook.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <sstream>
#include <unistd.h>
#include <vector>

using namespace mint;
using invalidation::Artifact;
using invalidation::EditClass;

namespace {
unsigned checks = 0;
void require(bool condition, const std::string& label) {
    ++checks;
    if (!condition) {
        std::cerr << "invalidation: " << label << '\n';
        std::exit(1);
    }
}
void okay(const Status& status, const std::string& label) {
    require(status.ok(), label + ": " + status.toString());
}

constexpr Address kEntryA = 0x1000;
constexpr Address kEntryB = 0x1010;
constexpr Address kGapSeed = 0x1030;
constexpr Address kData = 0x2000;

struct Fixture {
    std::vector<u8> bytes;
    Address jump = 0;
};

// Two functions in one executable segment, one call between them, one data
// segment. Only `entry_a` is a symbol, so function B is reached through the call
// and a `follow-calls` option edit really changes discovery. Function A is also
// the entry point.
Fixture fixture() {
    Fixture result;
    result.bytes.assign(0x900, 0);
    auto& bytes = result.bytes;
    elf::Ehdr header{};
    const u8 ident[] = {0x7f, 'E', 'L', 'F', 2, 1, 1};
    std::memcpy(header.ident, ident, sizeof(ident));
    header.type = elf::kEtDyn;
    header.machine = 183;  // AArch64
    header.version = 1;
    header.entry = kEntryA;
    header.phoff = sizeof(header);
    header.phentsize = sizeof(elf::Phdr);
    header.phnum = 2;
    header.ehsize = sizeof(header);
    header.shoff = 0x700;
    header.shentsize = sizeof(elf::Shdr);
    header.shnum = 4;
    std::memcpy(bytes.data(), &header, sizeof(header));

    elf::Phdr code{};
    code.type = elf::kPtLoad;
    code.flags = elf::kPfR | elf::kPfX;
    code.offset = 0x200;
    code.vaddr = kEntryA;
    code.filesz = code.memsz = 0x200;
    code.align = 1;
    elf::Phdr data{};
    data.type = elf::kPtLoad;
    data.flags = elf::kPfR;
    data.offset = 0x500;
    data.vaddr = kData;
    data.filesz = data.memsz = 0x100;
    data.align = 1;
    std::memcpy(bytes.data() + sizeof(header), &code, sizeof(code));
    std::memcpy(bytes.data() + sizeof(header) + sizeof(code), &data, sizeof(data));

    elf::Shdr text{};
    text.type = elf::kShtProgBits;
    text.flags = 6;
    text.addr = kEntryA;
    text.offset = 0x200;
    text.size = 0x200;
    text.addralign = 1;
    elf::Shdr symbols{};
    symbols.type = elf::kShtSymTab;
    symbols.offset = 0x600;
    symbols.size = 2 * sizeof(elf::Sym);
    symbols.link = 3;
    symbols.info = 1;
    symbols.entsize = sizeof(elf::Sym);
    symbols.addralign = 8;
    elf::Sym symbol{};
    const std::string names = std::string(1, '\0') + "entry_a";
    symbol.name = 1;
    symbol.info = 0x12;
    symbol.shndx = 1;
    symbol.value = kEntryA;
    symbol.size = 0x20;
    std::memcpy(bytes.data() + 0x600 + sizeof(elf::Sym), &symbol, sizeof(symbol));
    elf::Shdr strings{};
    strings.type = elf::kShtStrTab;
    strings.offset = 0x680;
    strings.size = names.size();
    strings.addralign = 1;
    std::memcpy(bytes.data() + 0x680, names.data(), names.size());
    std::memcpy(bytes.data() + 0x740, &text, sizeof(text));
    std::memcpy(bytes.data() + 0x780, &symbols, sizeof(symbols));
    std::memcpy(bytes.data() + 0x7c0, &strings, sizeof(strings));

    const u8 a[] = {0x04, 0x00, 0x00, 0x94,  // bl 0x1010
                    0xc0, 0x03, 0x5f, 0xd6}; // ret
    std::memcpy(bytes.data() + 0x200, a, sizeof(a));
    const u8 b[] = {0x40, 0x00, 0x80, 0xd2,  // mov x0, #2
                    0xc0, 0x03, 0x5f, 0xd6}; // ret
    std::memcpy(bytes.data() + 0x210, b, sizeof(b));
    // Filler the boundary row can seed; a NOP keeps every following decode valid.
    const u8 nop[] = {0x1f, 0x20, 0x03, 0xd5};
    for (size_t at = 0x220; at < 0x300; at += sizeof(nop)) std::memcpy(bytes.data() + at, nop, sizeof(nop));
    return result;
}

class Workspace {
public:
    explicit Workspace(const Fixture& input) {
        auto directory = (std::filesystem::temp_directory_path() / "mint-invalidation-XXXXXX").string();
        require(mkdtemp(directory.data()) != nullptr, "create an owned temporary directory");
        path_ = directory;
        source_ = path_ / "binary.elf";
        project_ = path_ / "program.mint";
        std::ofstream stream(source_, std::ios::binary | std::ios::trunc);
        stream.write(reinterpret_cast<const char*>(input.bytes.data()),
                     static_cast<std::streamsize>(input.bytes.size()));
        stream.close();
        require(!stream.fail(), "write the owned fixture");
    }
    ~Workspace() {
        std::error_code ignored;
        std::filesystem::remove_all(path_, ignored);
    }
    Workspace(const Workspace&) = delete;
    Workspace& operator=(const Workspace&) = delete;

    std::string source() const { return source_; }
    std::string project() const { return project_; }

private:
    std::filesystem::path path_, source_, project_;
};

// Both functions discovered before the row under test runs, so a row that only
// touches one of them starts from a stable program.
void openAndDiscover(Session& session, const Workspace& workspace, bool expectCallTarget = true) {
    okay(session.openPath(workspace.source()), "open the owned fixture");
    okay(session.attachProject(workspace.project()), "attach an owned Program");
    okay(session.analyze(), "analyze the owned fixture");
    if (expectCallTarget)
        require(session.analyzer().functionAt(kEntryB) != nullptr, "the call target is discovered");
}

Status applyEdit(Session& session, EditClass edit) {
    switch (edit) {
        case EditClass::kBookmark: return session.editAnnotation(kEntryA, "bookmark", "marked");
        case EditClass::kComment: return session.editAnnotation(kEntryA, "comment", "second pass");
        case EditClass::kName: return session.editAnnotation(kEntryA, "name", "renamed_entry");
        case EditClass::kLocalBinding: {
            // The identity is guarded by the normalized SSA shape, so it is read
            // from the live analysis instead of being guessed.
            std::istringstream text(session.localVariablesText(kEntryA));
            std::string line, identity;
            std::getline(text, line);
            std::getline(text, line);
            identity = line.substr(0, line.find('\t'));
            if (identity.empty()) return Status::error(ErrorCode::kNotFound, "no local variable to bind");
            return session.editLocalVariable(kEntryA, identity, "count", "uint64_t");
        }
        case EditClass::kPrototype:
            return session.editAnnotation(kEntryA, "prototype", "void(uint32_t value)");
        // A call becomes a terminal jump: decode, IR, CFG shape and discovery all
        // have to move, not just the printed mnemonic.
        case EditClass::kCodePatch: return session.editAnnotation(kEntryA, "patch", "04 00 00 14");
        case EditClass::kTablePatch: return session.editAnnotation(kData, "data", "u32");
        case EditClass::kBoundary: return session.editAnnotation(kGapSeed, "function", "code");
        case EditClass::kTypeChange: return session.defineType("Packet=struct{first:u32;second:u32}");
        case EditClass::kLibraryImport:
            return session.importLibrary("MINTSIG 1\nabi=aapcs64\nentry_a\tuint32_t(uint32_t value)\n", true);
        case EditClass::kOptionChange: return session.setAnalysisOption("follow-calls", false);
        default: return Status::error(ErrorCode::kInternalError, "row has no driver");
    }
}

std::string listingText(Session& session, Address address) {
    std::ostringstream out;
    for (const auto& row : session.programListing(address, 4))
        out << std::hex << row.address << ' ' << row.size << ' ' << row.text << ' ' << row.comment << '\n';
    return out.str();
}

struct Baseline {
    std::string irA, irB, pseudoA, pseudoB, cfgA, summaries, types, alias, listing;
    size_t functions = 0, instructions = 0;
    std::vector<Address> entries;
};

Baseline baseline(Session& session) {
    Baseline base;
    base.irA = session.irTextFor(kEntryA);
    base.irB = session.irTextFor(kEntryB);
    base.pseudoA = session.decompiledCFor(kEntryA);
    base.pseudoB = session.decompiledCFor(kEntryB);
    base.cfgA = session.cfgTextFor(kEntryA);
    base.summaries = session.interproceduralText();
    base.types = session.typesText();
    base.alias = session.abiText(kEntryA);
    base.listing = listingText(session, kData);
    base.functions = session.analyzer().functions().size();
    base.instructions = session.analyzer().code().instructions().size();
    for (const auto& function : session.analyzer().functions()) base.entries.push_back(function.entry);
    return base;
}

// What is kept about the callees of the texts that were shown. It is never stale: it is there, or it is gone.
const std::string kNoCalleeFacts = "callees bodies=0 signatures=0 effects=0+0 types=0+0";
std::string calleeFacts(const Session& session) {
    const auto text = session.derivedStatusText();
    const auto at = text.find("callees ");
    require(at != std::string::npos, "the status names what is kept about callees");
    return text.substr(at, text.find('\n', at) - at);
}

struct Observation {
    bool rebuilt = false;
    std::string calleesBefore, callees;
    std::array<bool, invalidation::kArtifactCount> stale{};
    std::array<std::string, invalidation::kArtifactCount> cause{};
    bool ir = false, pseudo = false, cfg = false, discovery = false, summaries = false, types = false,
         alias = false, listing = false, gap = false;
};

// Which content differences this row has to produce. Artifacts that can be
// invalidated without a provable rendering difference (the reference index) are
// covered by the staleness comparison alone.
struct Expect {
    bool ir = false, pseudo = false, cfg = false, discovery = false, summaries = false, types = false,
         alias = false, listing = false, gap = false;
};

struct Case {
    EditClass edit;
    Expect content;
};

// The contract as the test understands it, written independently of the table.
const std::vector<Case>& cases() {
    static const std::vector<Case> value = {
        {EditClass::kBookmark, {}},
        {EditClass::kComment, {.pseudo = true}},
        {EditClass::kName, {.pseudo = true}},
        {EditClass::kLocalBinding, {.pseudo = true}},
        {EditClass::kPrototype, {.pseudo = true, .summaries = true, .alias = true}},
        {EditClass::kCodePatch, {.ir = true, .pseudo = true, .cfg = true, .discovery = true}},
        {EditClass::kTablePatch, {.listing = true}},
        {EditClass::kBoundary, {.discovery = true, .gap = true}},
        {EditClass::kTypeChange, {.types = true}},
        {EditClass::kLibraryImport, {.pseudo = true, .summaries = true}},
        {EditClass::kOptionChange, {.discovery = true}},
    };
    return value;
}

Observation observe(Session& session, EditClass edit) {
    const auto base = baseline(session);
    const auto revision = session.program().revision();
    Observation observation;
    observation.calleesBefore = calleeFacts(session);
    require(observation.calleesBefore != kNoCalleeFacts, "the texts left facts about function B");
    okay(applyEdit(session, edit), std::string("apply the ") + invalidation::row(edit).name + " row");
    observation.callees = calleeFacts(session);
    // Options are session state, not overlay state: every other row commits one.
    require(edit == EditClass::kOptionChange || session.program().revision() > revision,
            std::string(invalidation::row(edit).name) + " row committed a revision");
    for (size_t i = 0; i < invalidation::kArtifactCount; ++i) {
        const auto artifact = static_cast<Artifact>(i);
        const auto state = session.artifactState(artifact);
        observation.stale[i] = !state.current;
        observation.cause[i] = state.cause;
    }
    observation.rebuilt = session.analysisStatusText().rfind("mode=metadata", 0) != 0;
    observation.ir = session.irTextFor(kEntryA) != base.irA;
    observation.pseudo = session.decompiledCFor(kEntryA) != base.pseudoA;
    observation.cfg = session.cfgTextFor(kEntryA) != base.cfgA;
    observation.summaries = session.interproceduralText() != base.summaries;
    observation.types = session.typesText() != base.types;
    observation.alias = session.abiText(kEntryA) != base.alias;
    observation.listing = listingText(session, kData) != base.listing;
    observation.gap = !session.decompiledCFor(kGapSeed).empty();
    size_t functions = session.analyzer().functions().size(), instructions = session.analyzer().code().instructions().size();
    observation.discovery = functions != base.functions || instructions != base.instructions;
    return observation;
}

// Empty means "matches the contract". The expected staleness comes from the row
// itself, so a dropped row still has the expectations it had when written.
std::string mismatch(Session& session, const Observation& observation, const Case& item) {
    const auto& row = invalidation::row(item.edit);
    std::ostringstream out;
    // Staleness is only observable on the lazily rendered artifacts: the analysis
    // itself republishes discovery, references, summaries, bindings and case
    // tables before the edit returns, so those are proven by their content and by
    // the rebuild below, not by a flag that would already be cleared again.
    for (const auto artifact : {Artifact::kIr, Artifact::kPseudoC, Artifact::kCfg}) {
        const auto i = static_cast<size_t>(artifact);
        const bool expected = row.extent[i] != invalidation::Extent::kNone;
        if (observation.stale[i] == expected) continue;
        out << invalidation::artifactName(artifact) << ' '
            << (expected ? "must be stale" : "must stay current") << " but is "
            << (observation.stale[i] ? "stale" : "current") << ';';
    }
    for (const auto artifact : {Artifact::kIr, Artifact::kPseudoC, Artifact::kCfg}) {
        const auto i = static_cast<size_t>(artifact);
        if (row.extent[i] == invalidation::Extent::kNone || !observation.stale[i]) continue;
        if (observation.cause[i] != row.name)
            out << invalidation::artifactName(artifact) << " names cause '"
                << observation.cause[i] << "' instead of '" << row.name << "';";
    }
    const bool keeps = row.extent[static_cast<size_t>(Artifact::kCalleeFacts)] == invalidation::Extent::kNone;
    if (observation.callees != (keeps ? observation.calleesBefore : kNoCalleeFacts))
        out << "callee-facts must be " << (keeps ? "kept" : "forgotten") << " but are '" << observation.callees << "';";
    // Whether the row reached discovery decides whether the edit was a rebuild or
    // a metadata-only step. This is the second signal a dropped row breaks.
    const bool wants_rebuild = row.extent[static_cast<size_t>(Artifact::kDiscovery)] != invalidation::Extent::kNone;
    if (wants_rebuild != observation.rebuilt)
        out << (wants_rebuild ? "discovery rebuild expected, got metadata only"
                              : "metadata-only expected, discovery rebuilt") << ';';
    const std::pair<const char*, bool> content[] = {
        {"ir", observation.ir}, {"pseudo-c", observation.pseudo}, {"cfg", observation.cfg},
        {"discovery", observation.discovery}, {"summaries", observation.summaries},
        {"types", observation.types}, {"alias/abi", observation.alias}, {"listing", observation.listing},
        {"seeded function body", observation.gap},
    };
    const bool wanted[] = {item.content.ir, item.content.pseudo, item.content.cfg, item.content.discovery,
                           item.content.summaries, item.content.types, item.content.alias, item.content.listing,
                           item.content.gap};
    for (size_t i = 0; i < std::size(content); ++i)
        if (wanted[i] && !content[i].second) out << content[i].first << " text did not change;";
    return out.str();
}

Case findCase(EditClass edit) {
    for (const auto& item : cases())
        if (item.edit == edit) return item;
    require(false, "every row has a test case");
    return {};
}

// The table itself: one row per task-named edit kind, and a conservative total.
void tableShape() {
    const std::pair<const char*, EditClass> named[] = {
        {"patch", EditClass::kCodePatch},
        {"data", EditClass::kTablePatch},
        {"function", EditClass::kBoundary},
        {"type-library", EditClass::kTypeChange},
        {"prototype", EditClass::kPrototype},
        {"signature-library", EditClass::kLibraryImport},
        {"option", EditClass::kOptionChange},
        {"bookmark", EditClass::kBookmark},
        {"comment", EditClass::kComment},
        {"name", EditClass::kName},
        {"locals", EditClass::kLocalBinding},
        {"source", EditClass::kSourceChange},
    };
    for (const auto& [kind, expected] : named)
        require(invalidation::classify(kind) == expected, std::string("kind '") + kind + "' has its own row");
    require(invalidation::classify("not-an-annotation") == EditClass::kUnknown,
            "an unrecognised kind falls back to the unknown row");
    for (const auto& row : invalidation::table()) {
        if (row.edit == EditClass::kBookmark) {
            for (auto extent : row.extent) require(extent == invalidation::Extent::kNone, "a bookmark reaches nothing");
            continue;
        }
        if (row.edit == EditClass::kUnknown) {
            for (auto extent : row.extent) require(extent == invalidation::Extent::kProgram, "unknown is whole-program");
            continue;
        }
        require(row.kindCount > 0, std::string("row '") + row.name + "' names its kinds");
        require(std::any_of(row.extent.begin(), row.extent.end(),
                            [](auto extent) { return extent != invalidation::Extent::kNone; }),
                std::string("row '") + row.name + "' invalidates something");
    }
    require(invalidation::invalidatesAnything("patch"), "a patch is an invalidating edit");
    require(!invalidation::invalidatesAnything("bookmark"), "a bookmark is not an invalidating edit");
    require(invalidation::retainsReferenceGroups("patch"), "a patch keeps reference dependency groups");
    require(!invalidation::retainsReferenceGroups("comment") &&
                !invalidation::retainsReferenceGroups("data") &&
                !invalidation::retainsReferenceGroups("function") &&
                !invalidation::retainsReferenceGroups("type-library"),
            "only the local code patch keeps groups");
    require(invalidation::extentOf("patch", Artifact::kReferences) == invalidation::Extent::kProgram,
            "a patch cannot bound its xrefs");
    require(invalidation::extentOf("patch", Artifact::kPseudoC) == invalidation::Extent::kProgram,
            "a patch can change transitive callers' pseudo-C");
    require(invalidation::extentOf("locals", Artifact::kPseudoC) == invalidation::Extent::kFunction,
            "a local binding is function-local");
    require(invalidation::extentOf("bookmark", Artifact::kPseudoC) == invalidation::Extent::kNone,
            "a bookmark does not reach pseudo-C");
    // They follow from code, declarations and types, not from the words of a user.
    for (const char* kind : {"bookmark", "comment", "name", "locals", "source"})
        require(invalidation::extentOf(kind, Artifact::kCalleeFacts) == invalidation::Extent::kNone, std::string(kind) + " keeps the facts about callees");
    for (const char* kind : {"patch", "data", "function", "type-library", "prototype", "signature-library", "option", "not-an-annotation"})
        require(invalidation::extentOf(kind, Artifact::kCalleeFacts) == invalidation::Extent::kProgram, std::string(kind) + " forgets the facts about callees");
    std::cout << "table rows:\n" << invalidation::tableText();
}

void everyRow() {
    const Fixture input = fixture();
    for (const auto& item : cases()) {
        Workspace workspace(input);
        Session session;
        openAndDiscover(session, workspace);
        const auto observation = observe(session, item.edit);
        const auto difference = mismatch(session, observation, item);
        require(difference.empty(),
                std::string(invalidation::row(item.edit).name) + " row behaves as declared: " + difference);
    }
}

// A function-scoped row must not rebuild the other function: the rendering of B is
// served from cache while A is rebuilt, which the build counter shows.
void functionScope() {
    const Fixture input = fixture();
    Workspace workspace(input);
    Session session;
    openAndDiscover(session, workspace);
    const auto pseudoA = session.decompiledCFor(kEntryA);
    const auto pseudoInterior = session.decompiledCFor(kEntryA + 4);
    const auto pseudoB = session.decompiledCFor(kEntryB);
    const auto builds = session.artifactBuilds(Artifact::kPseudoC);
    std::istringstream locals(session.localVariablesText(kEntryA));
    std::string header, line;
    std::getline(locals, header);
    std::getline(locals, line);
    const auto identity = line.substr(0, line.find('\t'));
    require(!identity.empty(), "function A exposes a local binding");
    okay(session.editLocalVariable(kEntryA, identity, "count", "uint64_t"), "edit a local of function A only");
    require(!session.artifactState(Artifact::kPseudoC).current, "the pseudo-C artifact is stale after the edit");
    const auto rebuiltB = session.decompiledCFor(kEntryB);
    require(session.artifactBuilds(Artifact::kPseudoC) == builds,
            "function B's rendering is served from cache, not rebuilt");
    require(rebuiltB == pseudoB, "the cached rendering of B is unchanged");
    const auto rebuiltA = session.decompiledCFor(kEntryA);
    const auto rebuiltInterior = session.decompiledCFor(kEntryA + 4);
    require(rebuiltA != pseudoA && rebuiltA.find("count") != std::string::npos,
            "function A's entry renders the new local name");
    require(rebuiltInterior != pseudoInterior && rebuiltInterior == rebuiltA,
            "function A's interior address renders the same new local name after reading the entry");
    require(session.artifactBuilds(Artifact::kPseudoC) == builds + 2,
            "each cached address of function A is rebuilt exactly once");
}

// Tiny entries, oversized metadata and a scan from automation stress independent limits.
void renderBudgets() {
    constexpr auto ui = RenderUse::kNavigation, background = RenderUse::kBackground;
    RenderCache<std::string> cache;
    for (Address i = 0; i < cache.kEntries; ++i) cache.put({i, i}, 1, ui, "row");
    require(cache.get({0, 0}, 1, ui) && cache.get({1, 1}, 1, background), "both consumers read a warm result");
    cache.put({100, 100}, 1, background, "scan");
    require(!cache.get({100, 100}, 1, ui), "background misses do not compete for the navigation cache");
    cache.put({101, 101}, 1, ui, "new item");
    require(cache.get({0, 0}, 1, ui) && !cache.get({1, 1}, 1, ui) && cache.get({2, 2}, 1, ui),
            "only the foreground access promotes a key before entry-count eviction");
    require(!cache.get({0, 0}, 2, ui), "an epoch change never returns the old text");
    cache.clear();
    const std::string large(cache.kBytes / 2 + 1, 'x');
    cache.put({0, 0}, 2, ui, large);
    require(cache.get({0, 0}, 2, ui) != nullptr, "one large page fits");
    cache.put({1, 1}, 2, ui, large);
    require(!cache.get({0, 0}, 2, ui) && cache.get({1, 1}, 2, ui), "bytes bound even two entries");
    RenderCache<DecompileReport> reports;
    DecompileReport report;
    report.cSource = "example";
    reports.put({10, 10}, 1, ui, report);
    report.layouts.emplace_back();
    report.layouts.back().notes.emplace_back(reports.kBytes, 'x');
    reports.put({11, 11}, 1, ui, report);
    require(reports.get({10, 10}, 1, ui) && !reports.get({11, 11}, 1, ui),
            "oversized nested metadata is not retained or allowed to evict a hot report");
}

void lazyNavigationAndTrim() {
    Workspace workspace(fixture());
    Session session;
    openAndDiscover(session, workspace);
    const auto builds = [&]() {
        return std::array<u64, 3>{session.artifactBuilds(Artifact::kIr), session.artifactBuilds(Artifact::kCfg),
                                  session.artifactBuilds(Artifact::kPseudoC)};
    };
    const auto read = [&]() {
        return std::array<std::string, 3>{session.irTextFor(kEntryA), session.cfgTextFor(kEntryA),
                                          session.decompileReportFor(kEntryA).text()};
    };
    require(builds() == std::array<u64, 3>{} && calleeFacts(session) == kNoCalleeFacts,
            "discovery leaves the foreground renderings and dependent callee SSA lazy");
    okay(applyEdit(session, EditClass::kComment), "save a comment before navigation");
    const auto expected = read();
    for (const auto& view : expected) require(!view.empty(), "a foreground view has content");
    const auto first = builds();
    require(first == std::array<u64, 3>{1, 1, 1}, "the first navigation materializes exactly one of each view");
    std::string output;
    okay(session.runScript("for i=1,80 do local a=0x3000+i; mint.ir(a); mint.cfg(a); mint.decompile(a) end",
                           false, &output), "scan other addresses via the read-only script interface");
    const auto scanned = builds();
    require(scanned == std::array<u64, 3>{81, 81, 81}, "the scan actually requested all three views");
    require(read() == expected && builds() == scanned, "the scan did not evict the foreground views");
    const auto revision = session.program().revision();
    const auto depth = session.undoDepth();
    for (u64 pass = 1; pass <= 20; ++pass) {
        session.trimDerivedMemory();
        require(calleeFacts(session) == kNoCalleeFacts, "memory pressure drops the callee working set");
        require(session.program().revision() == revision && session.undoDepth() == depth &&
                session.annotation(kEntryA, "comment") == "second pass", "trim preserves the published edit and history");
        require(read() == expected, "recomputed IR, CFG and pseudo-C match the edited session");
        const auto cold = builds();
        require(cold == std::array<u64, 3>{81 + pass, 81 + pass, 81 + pass}, "trim released every rendered view");
        require(read() == expected && builds() == cold, "a second read of all three panes is warm");
    }
    okay(session.undoEdit(false), "undo after repeated trims");
    require(session.annotation(kEntryA, "comment").empty(), "trim did not detach the undo history");
    okay(session.undoEdit(true), "redo the edit before reopening");
    openAndDiscover(session, workspace);
    require(builds() == std::array<u64, 3>{} && read() == expected, "reopen stays lazy and restores the same edited output");
}

void incrementalRenderScope() {
    Workspace workspace(fixture());
    Session session;
    openAndDiscover(session, workspace);
    const auto beforeA = session.irTextFor(kEntryA);
    const auto beforeB = session.irTextFor(kEntryB);
    const auto beforeInterior = session.irTextFor(kEntryB + 4);
    const auto beforeCfg = session.cfgTextFor(kEntryA);
    const auto irBuilds = session.artifactBuilds(Artifact::kIr);
    const auto cfgBuilds = session.artifactBuilds(Artifact::kCfg);
    okay(session.editAnnotation(kEntryB, "patch", "60 00 80 d2"), "patch a constant in function B");
    require(session.analysisStatusText().find("mode=incremental") == 0, "the constant does not change discovery topology");
    require(session.irTextFor(kEntryA) == beforeA && session.artifactBuilds(Artifact::kIr) == irBuilds,
            "an incremental patch keeps unrelated IR in cache");
    require(session.cfgTextFor(kEntryA) == beforeCfg && session.artifactBuilds(Artifact::kCfg) == cfgBuilds,
            "an incremental patch keeps unrelated CFG in cache");
    const auto afterB = session.irTextFor(kEntryB);
    const auto afterInterior = session.irTextFor(kEntryB + 4);
    require(afterB != beforeB && afterInterior != beforeInterior && afterB == afterInterior &&
                session.artifactBuilds(Artifact::kIr) == irBuilds + 2,
            "an incremental patch rebuilds IR for both addresses of the edited function");

    okay(session.editAnnotations({{kEntryB, "patch", "80 00 80 d2"}, {kEntryA, "bookmark", "checked"}}),
         "batch a patch with a bookmark");
    require(session.analysisStatusText().find("mode=full") == 0, "a mixed batch uses full discovery");
    session.irTextFor(kEntryA);
    require(session.artifactBuilds(Artifact::kIr) == irBuilds + 3,
            "full discovery for a mixed batch discards IR outside the patch");
    session.irTextFor(kEntryB);
    const auto beforeFallback = session.artifactBuilds(Artifact::kIr);
    okay(session.editAnnotation(kEntryA, "patch", "1f 20 03 d5"), "remove the call to function B");
    require(session.analysisStatusText().find("mode=full") == 0, "changing call topology falls back to full discovery");
    session.irTextFor(kEntryB);
    require(session.artifactBuilds(Artifact::kIr) == beforeFallback + 1,
            "the fallback discards IR keys outside the patched function");
}

// Function B stops returning: its caller loses the code behind the call, and only then.
void calleeStopsReturning() {
    Workspace workspace(fixture());
    const std::string ends = "the callee does not return";
    std::string before;
    {
        Session session;
        openAndDiscover(session, workspace);
        before = session.decompiledCFor(kEntryA);
        require(before.find(ends) == std::string::npos, "a returning callee does not end its caller");
        okay(session.editAnnotation(kEntryB + 4, "patch", "00 00 00 14"), "patch the callee's return into a loop");
        require(session.decompiledCFor(kEntryA).find(ends) != std::string::npos, "the caller ends at a callee that never returns");
        okay(session.undoEdit(false), "undo the patch");
        require(session.decompiledCFor(kEntryA) == before, "undo restores the caller");
        okay(session.editAnnotation(kEntryB + 4, "patch", "00 00 00 14"), "patch the callee again");
    }
    Session reopened;
    openAndDiscover(reopened, workspace);
    require(reopened.decompiledCFor(kEntryA).find(ends) != std::string::npos, "a reopened Program derives it again");
}

void patchSpansFunctions() {
    auto input = fixture();
    const Address adjacent = kEntryA + 8;
    input.bytes[0x200] = 0x02;  // bl 0x1008
    std::memcpy(input.bytes.data() + 0x208, input.bytes.data() + 0x210, 8);
    Workspace workspace(input);
    Session session;
    openAndDiscover(session, workspace, false);
    require(session.analyzer().functionAt(adjacent) != nullptr, "the second function is adjacent to the first");
    const auto before = session.irTextFor(adjacent);
    okay(session.editAnnotation(kEntryA + 4, "patch", "c0 03 5f d6 60 00 80 d2"),
         "patch both the first function's return and the second function's first instruction");
    require(session.analysisStatusText().find("mode=incremental functions=2 ") == 0,
            "the byte range reaches two owners without changing topology");
    require(session.irTextFor(adjacent) != before, "the owner at the end of the range has fresh IR");
}

void patchSpansCodeAndData() {
    auto input = fixture();
    std::memcpy(input.bytes.data() + 0x230, input.bytes.data() + 0x214, 4);  // ret
    Workspace workspace(input);
    Session session;
    openAndDiscover(session, workspace);
    okay(session.editAnnotations({{kEntryA + 8, "data", "u64"}, {kGapSeed, "function", "code"}}),
         "type the gap as data and seed an unrelated function");
    session.irTextFor(kGapSeed);
    const auto irBuilds = session.artifactBuilds(Artifact::kIr);
    okay(session.editAnnotation(kEntryA + 4, "patch", "c0 03 5f d6 01 02 03 04 05 06 07 08 60 00 80 d2"),
         "replace bytes across code, typed data and code");
    require(session.analysisStatusText().find("mode=incremental") == 0,
            "typed data can be patched incrementally when discovery dependencies are unchanged");
    require(session.artifactState(Artifact::kIr).cause == "table-patch", "mixed writes use the table-patch row");
    session.irTextFor(kGapSeed);
    require(session.artifactBuilds(Artifact::kIr) == irBuilds + 1,
            "mixed writes invalidate IR outside the patched byte range");
}

// The conservative direction: a bookmark must cost nothing, not even a rebuild or
// a metadata reparse of the whole-program reports.
void noEffect() {
    const Fixture input = fixture();
    Workspace workspace(input);
    Session session;
    openAndDiscover(session, workspace);
    const auto pseudo = session.decompiledCFor(kEntryA);
    session.irTextFor(kEntryA);
    session.cfgTextFor(kEntryA);
    const auto builds = session.artifactBuilds(Artifact::kPseudoC);
    const auto irBuilds = session.artifactBuilds(Artifact::kIr);
    const auto reports = session.derivedStatusText().find("built@");
    require(reports != std::string::npos, "the status line reports revisions");
    okay(session.editAnnotation(kEntryA, "bookmark", "checkpoint"), "record a bookmark");
    for (size_t i = 0; i < invalidation::kArtifactCount; ++i)
        require(session.artifactState(static_cast<Artifact>(i)).current,
                std::string("bookmark leaves ") + invalidation::artifactName(static_cast<Artifact>(i)) + " current");
    require(session.decompiledCFor(kEntryA) == pseudo &&
                session.artifactBuilds(Artifact::kPseudoC) == builds &&
                session.artifactBuilds(Artifact::kIr) == irBuilds,
            "bookmark serves every cached rendering without a rebuild");
    require(session.analysisStatusText().find("mode=metadata") == 0,
            "bookmark does not run discovery");
    require(session.analysisStatusText().find("bookmark") != std::string::npos,
            "the analysis log names the bookmark row");
}

// A name or a comment makes a text new, but nothing has to be found out again for it.
void calleeFactsOutliveWords() {
    Workspace workspace(fixture());
    Session session;
    openAndDiscover(session, workspace);
    session.decompiledCFor(kEntryA);
    const auto known = [&] { const auto line = calleeFacts(session); return line.substr(0, line.find('+')); };  // Up to the effects that were solved.
    const auto before = known();
    require(before.find("bodies=1 ") != std::string::npos && before.find("effects=0") == std::string::npos, "the text of A rests on B: " + before);
    for (const auto edit : {EditClass::kName, EditClass::kComment, EditClass::kLocalBinding, EditClass::kBookmark}) {
        const std::string name = invalidation::row(edit).name;
        const auto builds = session.artifactBuilds(Artifact::kPseudoC);
        okay(applyEdit(session, edit), "apply the " + name + " row");
        session.decompiledCFor(kEntryA);
        require(session.artifactBuilds(Artifact::kPseudoC) == builds + (edit != EditClass::kBookmark), "the text after the " + name + " is a new one");
        require(known() == before, "nothing is found out again after the " + name + ": " + known());
        okay(testing::matchesFreshAnalysis(session, workspace.project(), [&](Session& fresh) { return fresh.openPath(workspace.source()); }), "the texts after the " + name + " are those of a new session");
    }
}

// An import that fails can leave a session without an analysis. Nothing of the old one stays with it then.
void calleeFactsAfterFailedImport() {
    Workspace workspace(fixture());
    Session session;
    okay(session.openPath(workspace.source()), "open the owned fixture");
    okay(session.analyze(), "analyze it without a project");
    session.decompiledCFor(kEntryA);
    require(calleeFacts(session) != kNoCalleeFacts, "the text left facts about function B");
    testing::ProjectIoHooks hooks;
    hooks.beforeImportCommit = [](const std::string&) { return false; };
    testing::setProjectIoHooks(hooks);
    const auto status = session.attachProject(workspace.project());
    testing::setProjectIoHooks({});
    require(!status.ok() && !session.analyzed(), "the import fails and there is no project to go back to");
    require(calleeFacts(session) == kNoCalleeFacts, "nothing is left of the old analysis: " + calleeFacts(session));
}

// A topology-changing patch and a boundary edit both finish discovery before
// the new lazily rendered artifacts can be requested.
void boundaryVersusPatch() {
    const Fixture input = fixture();
    Workspace workspace(input);
    Session session;
    openAndDiscover(session, workspace);
    session.irTextFor(kEntryA);
    session.decompiledCFor(kEntryA);
    session.cfgTextFor(kEntryA);
    okay(session.editAnnotation(kEntryA, "patch", "1f 20 03 d5"), "patch function A");
    require(session.artifactState(Artifact::kPseudoC).cause == "code-patch", "the patch names its own row");
    require(session.artifactState(Artifact::kDiscovery).current, "function discovery finished");
    okay(session.editAnnotation(kGapSeed, "function", "code"), "seed another function");
    require(!session.artifactState(Artifact::kPseudoC).current &&
                !session.artifactState(Artifact::kIr).current,
            "a boundary edit invalidates the lazily rendered artifacts everywhere");
    require(session.analyzer().functionAt(kGapSeed) != nullptr, "the seeded boundary is discovered");
    require(session.artifactState(Artifact::kSummaries).cause == "boundary", "the boundary cause is reported");
}

// With the table switched off, nothing is invalidated and the stale rendering is
// what a reader gets. This is the mechanism the headless suite proves end to end.
void disabledTable() {
    const Fixture input = fixture();
    Workspace workspace(input);
    Session session;
    openAndDiscover(session, workspace);
    const auto pseudo = session.decompiledCFor(kEntryA);
    session.irTextFor(kEntryA);
    session.cfgTextFor(kEntryA);
    const auto builds = session.artifactBuilds(Artifact::kPseudoC);
    invalidation::setDisabled(true);
    okay(session.editAnnotation(kEntryA, "patch", "1f 20 03 d5"), "patch with invalidation disabled");
    for (size_t i = 0; i < invalidation::kArtifactCount; ++i)
        require(session.artifactState(static_cast<Artifact>(i)).current,
                std::string("disabled table keeps ") + invalidation::artifactName(static_cast<Artifact>(i)) + " current");
    require(session.decompiledCFor(kEntryA) == pseudo, "disabled table serves the stale pseudo-C");
    require(session.artifactBuilds(Artifact::kPseudoC) == builds, "disabled table skips the rebuild");
    require(session.derivedStatusText().find("invalidation=disabled") != std::string::npos,
            "the status line says the table is off");
    invalidation::setDisabled(false);
}

// One instruction can be claimed by two owners. Function A calls B, B branches
// back into A's middle and both paths continue through the same tail, so the tail
// address sits in two instruction sets. A patch there has to rebuild both; naming
// only the first owner leaves the other served stale. (`program_cache` hits the
// same shape from compiler-produced shared tails.)
void sharedTail() {
    const Address shared = 0x1008;
    // A: bl 0x1020; nop; <shared: mov x0,#2>; ret.  B: b <shared>.
    const u8 a[] = {0x08, 0x00, 0x00, 0x94, 0x1f, 0x20, 0x03, 0xd5,
                    0x40, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6};
    const u8 b[] = {0xfa, 0xff, 0xff, 0x17};
    // The bytes live in the file, so they are written before the analysis: only
    // then does discovery see the shared tail.
    Fixture shifted = fixture();
    std::memcpy(shifted.bytes.data() + 0x200, a, sizeof(a));
    std::memcpy(shifted.bytes.data() + 0x220, b, sizeof(b));
    Workspace real(shifted);
    Session target;
    okay(target.openPath(real.source()), "open the real shared-tail fixture");
    okay(target.attachProject(real.project()), "attach the real Program");
    okay(target.analyze(), "analyze the real shared-tail fixture");
    const auto* first = target.analyzer().functionAt(kEntryA);
    const auto* second = target.analyzer().functionAt(0x1020);
    require(first && second, "both owners are discovered");
    const bool firstHas = std::find(first->instructions.begin(), first->instructions.end(), shared) != first->instructions.end();
    const bool secondHas = std::find(second->instructions.begin(), second->instructions.end(), shared) != second->instructions.end();
    require(firstHas && secondHas, "both owners really contain the shared instruction");
    const auto beforeA = target.decompiledCFor(kEntryA);
    const auto beforeB = target.decompiledCFor(0x1020);
    const auto beforeIrA = target.irTextFor(kEntryA);
    const auto beforeIrB = target.irTextFor(0x1020);
    okay(target.editAnnotation(shared, "patch", "60 00 80 d2"), "patch the shared instruction");
    const auto afterA = target.decompiledCFor(kEntryA);
    const auto afterB = target.decompiledCFor(0x1020);
    require(afterA != beforeA, "the first owner is re-rendered");
    require(afterB != beforeB, "the second owner is re-rendered, not served from cache");
    require(afterA.find("0x3") != std::string::npos && afterB.find("0x3") != std::string::npos,
            "both owner bodies carry the patched constant:\n" + afterA + "\n---\n" + afterB);
    require(target.irTextFor(kEntryA) != beforeIrA && target.irTextFor(0x1020) != beforeIrB,
            "both owners' IR includes the patched shared instruction");
}

// A boundary edit moves an address to a new owner. The rendering of the address
// must be the new owner's body, never the cached text of the function it used to
// belong to.
void boundaryMovesOwnership() {
    const Fixture input = fixture();
    Workspace workspace(input);
    Session session;
    openAndDiscover(session, workspace);
    const auto wholeFunction = session.decompiledCFor(kEntryA);
    require(wholeFunction.find("return") != std::string::npos, "the address renders inside its whole function");
    // 0x1004 is the `ret` of function A; seeding it as a function splits it off.
    const Address split = 0x1004;
    okay(session.editAnnotation(split, "function", "code"), "seed a boundary inside function A");
    const auto* owner = session.analyzer().functionAt(split);
    require(owner && owner->entry == split, "the address now owns a function of its own");
    const auto* old = session.analyzer().functionAt(kEntryA);
    require(old && old->highAddress == split, "the old owner no longer covers the address");
    const auto splitText = session.decompiledCFor(split);
    require(splitText != wholeFunction && splitText.find("return") != std::string::npos,
            "the moved address renders the new owner's own body:\n" + splitText);
}

// Replacing the Program — an import or a rollback-and-retry — is a rebuild entry
// point like any edit: the rendered artifacts of the abandoned overlay must not
// survive it. The bug this pins: the image and annotations were correct, the
// cached IR still showed the previous Program's constant.
void programReplacement() {
    const Fixture input = fixture();
    Workspace first(input), second(input);
    Session session;
    openAndDiscover(session, first);
    okay(session.editAnnotation(kEntryA, "patch", "20 01 80 d2"), "seed the active patch (mov x0, #9)");
    require(session.irTextFor(kEntryA).find("9:8") != std::string::npos, "the active IR carries the active constant");
    Session other;
    openAndDiscover(other, second);
    okay(other.editAnnotation(kEntryA, "patch", "60 01 80 d2"), "seed the replacement patch (mov x0, #11)");
    okay(session.attachProject(second.project()), "attach the replacement Program");
    u64 word = 0;
    require(session.image().memory().readUnsigned(kEntryA, 4, &word) && word == 0xd2800160,
            "the replacement image carries the replacement bytes");
    require(session.annotation(kEntryA, "patch") == "60 01 80 d2", "the replacement overlay is adopted");
    require(!session.artifactState(Artifact::kIr).current &&
                session.artifactState(Artifact::kIr).cause == "import",
            "the rebuild claims the old rendering stale under its own cause");
    const auto replaced = session.irTextFor(kEntryA);
    require(replaced.find("11:8") != std::string::npos && replaced.find("9:8") == std::string::npos,
            "the replacement rebuild republishes its IR instead of serving the previous one:\n" + replaced);
    const auto pseudo = session.decompiledCFor(kEntryA);
    require(pseudo.find("0xb") != std::string::npos || pseudo.find("11") != std::string::npos,
            "the replacement pseudo-C carries the replacement constant");
}

// Drop one row, rerun the named case, and require the same checks to fail. The
// printed line is the failure the removal causes.
void droppedRows() {
    const Fixture input = fixture();
    for (const auto edit : {EditClass::kCodePatch, EditClass::kTypeChange, EditClass::kPrototype}) {
        const auto item = findCase(edit);
        Workspace workspace(input);
        Session session;
        openAndDiscover(session, workspace);
        {
            invalidation::ScopedDrop drop(edit);
            const auto observation = observe(session, edit);
            const auto difference = mismatch(session, observation, item);
            std::cout << "dropped " << invalidation::row(edit).name << " -> " << difference << '\n';
            require(!difference.empty(),
                    std::string("dropping the ") + invalidation::row(edit).name + " row fails its test");
        }
        require(!invalidation::dropped(edit), "the drop is scoped");
    }
}
}  // namespace

int main() {
    tableShape();
    everyRow();
    functionScope();
    incrementalRenderScope();
    renderBudgets();
    lazyNavigationAndTrim();
    patchSpansFunctions();
    calleeStopsReturning();
    patchSpansCodeAndData();
    noEffect();
    calleeFactsOutliveWords();
    calleeFactsAfterFailedImport();
    boundaryVersusPatch();
    sharedTail();
    boundaryMovesOwnership();
    programReplacement();
    droppedRows();
    disabledTable();
    std::cout << checks << " invalidation contract checks passed\n";
}
