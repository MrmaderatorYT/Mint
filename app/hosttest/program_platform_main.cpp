#include <cerrno>
#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>
#include <unistd.h>

#include "mint/session.h"
#include "mint/types/runtime_observation.h"

using namespace mint;

namespace {

bool check(bool condition, const std::string& message) {
    if (!condition) std::cerr << "program platform integration: " << message << '\n';
    return condition;
}

bool success(const Status& status, const std::string& message) {
    return check(status.ok(), message + ": " + status.toString());
}

class TemporaryFiles {
public:
    ~TemporaryFiles() { for (const auto& path : paths_) {::unlink(path.c_str());::unlink((path+".analysis").c_str());} }

    std::string create(const std::vector<u8>& bytes, bool removeForNewFile = false) {
        auto path = (std::filesystem::temp_directory_path() / "mint-platform-test-XXXXXX").string();
        const int fd = ::mkstemp(path.data());
        if (fd < 0) return {};
        paths_.push_back(path);
        size_t at = 0;
        bool ok = true;
        while (at < bytes.size()) {
            const auto count = ::write(fd, bytes.data() + at, bytes.size() - at);
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) { ok = false; break; }
            at += static_cast<size_t>(count);
        }
        if (::close(fd) != 0) ok = false;
        if (removeForNewFile && ::unlink(path.c_str()) != 0) ok = false;
        return ok ? path : std::string{};
    }

private:
    std::vector<std::string> paths_;
};

std::vector<u8> contents(const std::string& path) {
    std::ifstream input(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

template <typename T>
void store(std::vector<u8>* bytes, size_t offset, T value) {
    if (offset + sizeof(T) > bytes->size()) bytes->resize(offset + sizeof(T));
    std::memcpy(bytes->data() + offset, &value, sizeof(T));
}

template <typename T>
void append(std::vector<u8>* bytes, T value) {
    const size_t offset = bytes->size(); bytes->resize(offset + sizeof(T));
    std::memcpy(bytes->data() + offset, &value, sizeof(T));
}

std::vector<u8> projectWithInvalidSymbol() {
    std::vector<u8> bytes{'M', 'I', 'N', 'T', 'P', 'R', '0', '1'};
    append<u32>(&bytes, 1); append<Address>(&bytes, 0x1000);
    append<u32>(&bytes, 4); append<u32>(&bytes, 11);
    const std::string kind = "name", value = "not a label";
    bytes.insert(bytes.end(), kind.begin(), kind.end());
    bytes.insert(bytes.end(), value.begin(), value.end());
    return bytes;
}

std::vector<u8> fixture() {
    std::vector<u8> bytes(0x50, 0);
    constexpr u32 nop = 0xd503201f, ret = 0xd65f03c0;
    store<u32>(&bytes, 0x00, nop); store<u32>(&bytes, 0x04, nop);
    store<u32>(&bytes, 0x08, ret);
    store<u32>(&bytes, 0x10, nop); store<u32>(&bytes, 0x14, ret);
    bytes[0x20] = 'A'; store<u32>(&bytes, 0x24, 0x11223344);
    store<u32>(&bytes, 0x28, 0x55667788);
    const std::string string = "mint";
    std::memcpy(bytes.data() + 0x30, string.c_str(), string.size() + 1);
    store<u32>(&bytes, 0x40, 0x97fffff0); // bl 0x1000 from 0x1040
    store<u32>(&bytes, 0x44, ret);
    return bytes;
}

bool memoryWord(const Session& session, Address address, u32 expected) {
    u32 value = 0;
    return session.image().memory().readInt(address, &value) && value == expected;
}

bool constantReturnRegression() {
    TemporaryFiles temporary;
    struct Fixture {
        Arch architecture;
        std::vector<u8> bytes;
        Address patchAddress;
        std::string patch;
    };
    const std::vector<Fixture> fixtures{
        {Arch::kAArch64, {0xe0, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6}, 0x1000, "20 01 80 d2"},
        {Arch::kX86_64, {0xb8, 0x07, 0x00, 0x00, 0x00, 0xc3}, 0x1001, "09"}
    };
    auto returnedConstant = [](Session& session, unsigned value) {
        const auto source = session.decompiledCFor(0x1000);
        return source.find("void sub_") == std::string::npos &&
               source.find("return;") == std::string::npos &&
               source.find("return ") != std::string::npos &&
               source.find(std::to_string(value)) != std::string::npos;
    };
    for (const auto& fixture : fixtures) {
        const auto source = temporary.create(fixture.bytes);
        const auto project = temporary.create({}, true);
        Session session;
        if (!success(session.openRawPath(source, fixture.architecture, 0x1000, 0x1000), "open constant-return native leaf") ||
            !success(session.attachProject(project), "attach constant-return project") ||
            !success(session.analyze(), "analyze constant-return native leaf") ||
            !check(returnedConstant(session, 7), std::string(archName(fixture.architecture)) +
                   " implicit ABI return value survives pre-SSA simplification") ||
            !success(session.editAnnotation(fixture.patchAddress, "patch", fixture.patch), "patch constant return from7 to9") ||
            !check(returnedConstant(session, 9), "patched return value reaches decompiler [" +
                   session.decompiledCFor(0x1000) + "]") ||
            !success(session.undoEdit(false), "undo constant-return patch") ||
            !check(returnedConstant(session, 7), "undo restores return semantics") ||
            !success(session.undoEdit(true), "redo constant-return patch") ||
            !check(returnedConstant(session, 9), "redo restores patched return semantics")) return false;
        Session reopened;
        if (!success(reopened.openRawPath(source, fixture.architecture, 0x1000, 0x1000), "reopen constant-return input") ||
            !success(reopened.attachProject(project), "reopen constant-return project") ||
            !success(reopened.analyze(), "analyze restored constant-return patch") ||
            !check(returnedConstant(reopened, 9) && contents(source) == fixture.bytes,
                   "persisted return-value patch survives reopen without modifying source")) return false;
    }
    return true;
}

bool tests() {
    TemporaryFiles temporary;
    const auto original = fixture();
    const auto source = temporary.create(original);
    const auto project = temporary.create({}, true);
    const auto exported = temporary.create({}, true);
    if (!check(!source.empty() && !project.empty() && !exported.empty(), "create unique test files")) return false;

    Session session;
    if (!success(session.openRawPath(source, Arch::kAArch64, 0x1000, 0x1000), "open explicit native raw input") ||
        !success(session.analyze(), "analyze original input") ||
        !success(session.attachProject(project), "attach new persistent project")) return false;
    if (!check(session.analyzed() && session.analyzer().functions().size() == 1 &&
               session.analyzer().code().size() == 3, "initial raw function discovery") ||
        !check(session.program().memory().segments().size() == 1 &&
               session.memoryBlocksText().find("raw") != std::string::npos,
               "central Program exposes bound native memory blocks")) return false;

    if (!success(session.editAnnotation(0x1000, "name", "entry_demo"), "rename function") ||
        !success(session.editAnnotation(0x1000, "comment", "owned review\nsecond line"), "persist multiline comment") ||
        !success(session.editAnnotation(0x1004, "bookmark", "review this data"), "persist bookmark") ||
        !success(session.defineType("Packet=struct{tag:u8;value:u32}"), "define aggregate type")) return false;
    DataTypeLayout layout;
    if (!success(session.program().types().resolve("Packet", &layout), "resolve custom type") ||
        !check(layout.size == 8 && layout.fields.size() == 2 && layout.fields[1].offset == 4,
               "aggregate layout reaches central Program")) return false;

    if (!success(session.editAnnotation(0x1020, "data", "Packet"), "define aggregate data") ||
        !success(session.editAnnotation(0x1028, "data", "u32"), "define adjacent data") ||
        !success(session.editAnnotation(0x1030, "data", "cstring"), "define terminated string") ||
        !success(session.editAnnotation(0x1035, "data", "u8"), "define data immediately after string terminator") ||
        !success(session.editAnnotation(0x1004, "data", "u32"), "reclassify former instruction as data")) return false;
    if (!check(session.analyzer().code().find(0x1004) == nullptr &&
               session.analyzer().code().find(0x1008) == nullptr &&
               session.analyzer().functionAt(0x1000)->instructions.size() == 1,
               "data definition changes authoritative descent and function bounds")) return false;
    const auto dataRows = session.programListing(0x1004, 1);
    if (!check(dataRows.size() == 1 && dataRows[0].address == 0x1004 && dataRows[0].size == 4 &&
               dataRows[0].text.find("u32") != std::string::npos &&
               dataRows[0].comment.find("review this data") != std::string::npos,
               "unified listing renders persisted data and bookmark")) return false;

    if (!success(session.editAnnotation(0x1010, "function", "code"), "seed unreachable function") ||
        !success(session.editAnnotation(0x1040, "function", "code"), "seed direct caller") ||
        !success(session.editAnnotation(0x1000, "prototype", "uint64_t(uint64_t context)"), "edit user prototype")) return false;
    if (!check(session.analyzer().functionAt(0x1010) &&
               session.analyzer().functionAt(0x1010)->origin == FunctionOrigin::kUser &&
               session.analyzer().functionAt(0x1010)->instructions.size() == 2,
               "user function seed is included with provenance") ||
        !check(session.provenanceText(0x1010).find("Origin: user") != std::string::npos,
               "provenance report exposes user authority")) return false;
    const auto pseudoC = session.decompiledCFor(0x1000);
    if (!check(pseudoC.find("entry_demo") != std::string::npos &&
               pseudoC.find("context") != std::string::npos &&
               pseudoC.find("owned review") != std::string::npos,
               "decompiler uses central symbol, signature and comment") ||
        !check(!session.cfgTextFor(0x1010).empty() && !session.irTextFor(0x1010).empty(),
               "CFG/IR address views resolve explicit function")) return false;
    const auto references = session.referencesText(0x1000);
    if (!check(session.program().referencesReady() &&
               references.find("1040") != std::string::npos && references.find("call") != std::string::npos,
               "reference index includes direct caller with navigable source") ||
        !check(session.searchText("0X1004").find("1004\taddress") == 0 &&
               session.searchText("0x123456").empty() &&
               session.searchText("0x10000000000000000").find("exceeds") != std::string::npos &&
               session.searchText("MiNt").find("1030\tstring mint") != std::string::npos &&
               session.searchText("bytes: 00", 1).find('\n') == session.searchText("bytes: 00", 1).size() - 1 &&
               session.searchText("entry_demo", 500, []{return true;}).empty() &&
               session.searchText("bytes: 6d 69 6e 74", 500, []{return true;}).empty(),
               "bounded address, string and cancelled searches") ||
        !check(session.searchText("entry_demo").find("1000") != std::string::npos &&
               session.searchText("review this data").find("1004") != std::string::npos &&
               session.searchText("bytes: 6d 69 6e 74").find("1030") != std::string::npos,
               "global symbol/comment/bookmark/byte searches use Program addresses")) return false;

    const auto revision = session.program().revision();
    const auto library = session.program().types().serialize();
    bool rejected = true;
    rejected &= check(!session.editAnnotation(0x1010, "name", "return").ok(), "reject keyword symbol");
    rejected &= check(!session.editAnnotation(0x1010, "name", "entry_demo").ok(), "reject duplicate symbol");
    rejected &= check(!session.editAnnotation(0x9999, "comment", "outside").ok(), "reject unmapped annotation");
    rejected &= check(!session.editAnnotation(0, "source", "replacement").ok(), "source identity is read-only");
    rejected &= check(!session.editAnnotation(0x1024, "data", "u64").ok(), "reject overlapping data object");
    rejected &= check(!session.defineType("Bad=struct{a:u32@0;b:u32@2}").ok(), "reject overlapping struct fields");
    rejected &= check(!session.defineType("Packet=struct{tag:u8;value:u64}").ok(), "reject type growth overlapping adjacent data");
    rejected &= check(!session.eraseType("Packet").ok(), "reject deletion of mapped data type");
    rejected &= check(!session.editAnnotation(0x1002, "function", "code").ok(), "reject unaligned AArch64 function");
    rejected &= check(!session.editAnnotation(0x1004, "function", "code").ok(), "reject function in defined data");
    rejected &= check(!session.editAnnotation(0x1010, "data", "u32").ok(), "reject data covering user function seed");
    rejected &= check(!session.editAnnotation(0x1034, "patch", "41").ok(),
                      "reject patched cstring terminator extending into adjacent data");
    u8 terminator = 1;
    rejected &= check(session.image().memory().read(0x1034, &terminator, 1) && terminator == 0 &&
                      session.annotation(0x1034, "patch").empty(),
                      "rejected terminator patch preserves original memory and patch model");
    rejected &= check(session.program().revision() == revision && session.analyzed() &&
                      session.program().types().serialize() == library &&
                      session.annotation(0x1002, "function").empty() &&
                      session.annotation(0x1004, "function").empty() &&
                      session.annotation(0x1010, "data").empty(),
                      "rejected edits preserve live analysis, revision, types and persistent decisions");
    if (!rejected) return false;

    if (!success(session.editAnnotation(0x1010, "patch", "c0 03 5f d6"), "persist instruction-byte patch") ||
        !check(memoryWord(session, 0x1010, 0xd65f03c0) &&
               session.analyzer().functionAt(0x1010)->instructions.size() == 1 &&
               !session.program().referencesReady(), "patch applies to bound memory, reanalysis and index invalidation") ||
        !success(session.undoEdit(false), "undo patch") ||
        !check(memoryWord(session, 0x1010, 0xd503201f) &&
               session.analyzer().functionAt(0x1010)->instructions.size() == 2,
               "patch undo restores original instruction and CFG") ||
        !success(session.undoEdit(true), "redo patch") ||
        !check(memoryWord(session, 0x1010, 0xd65f03c0), "redo reapplies bytes") ||
        !success(session.editAnnotation(0x1010, "patch", ""), "reset patch") ||
        !check(memoryWord(session, 0x1010, 0xd503201f), "reset removes overlay") ||
        !success(session.undoEdit(false), "undo reset to leave persistent patch")) return false;
    const auto patchRevision = session.program().revision();
    if (!check(!session.editAnnotation(0x1012, "patch", "00 00 00 00").ok() &&
               !session.editAnnotation(0x1010, "patch", "gg").ok() &&
               !session.editAnnotation(0x104f, "patch", "00 00").ok() &&
               session.program().revision() == patchRevision,
               "malformed/overlapping/non-file-backed patches are rejected atomically")) return false;

    if (!check(contents(source) == original, "patches never modify input file") ||
        !success(session.exportPatchedCopy(exported), "export new patched copy")) return false;
    auto expectedExport = original;
    store<u32>(&expectedExport, 0x10, 0xd65f03c0);
    if (!check(contents(exported) == expectedExport, "export contains only requested overlay") ||
        !check(!session.exportPatchedCopy(exported).ok() && contents(exported) == expectedExport,
               "O_EXCL refuses overwriting prior export") ||
        !check(!session.exportPatchedCopy(source).ok() && contents(source) == original,
               "O_EXCL refuses overwriting original source")) return false;

    const auto savedProject = contents(project);
    Session reopened;
    if (!success(reopened.openRawPath(source, Arch::kAArch64, 0x1000, 0x1000), "reopen original input") ||
        !success(reopened.attachProject(project), "restore project before analysis") ||
        !success(reopened.analyze(), "analyze restored Program") ||
        !check(reopened.nameAt(0x1000) == "entry_demo" &&
               reopened.annotation(0x1000, "comment") == "owned review\nsecond line" &&
               reopened.annotation(0x1004, "bookmark") == "review this data" &&
               reopened.annotation(0x1020, "data") == "Packet" &&
               reopened.annotation(0x1010, "function") == "code" &&
               reopened.annotation(0x1010, "patch") == "c0 03 5f d6" &&
               reopened.program().types().serialize() == library &&
               memoryWord(reopened, 0x1010, 0xd65f03c0) &&
               reopened.analyzer().code().find(0x1004) == nullptr &&
               reopened.analyzer().functionAt(0x1010)->origin == FunctionOrigin::kUser,
               "reopen preserves edits, aggregate types, exclusions, user roots and patched memory")) return false;

    Session wrongConfiguration;
    if (!success(wrongConfiguration.openRawPath(source, Arch::kAArch64, 0x2000, 0x2000), "open alternate raw configuration") ||
        !check(!wrongConfiguration.attachProject(project).ok() && contents(project) == savedProject,
               "source guard rejects alternate raw base without rewriting project")) return false;
    auto changed = original; changed.back() = 0x42;
    const auto changedSource = temporary.create(changed);
    Session wrongBinary;
    if (!success(wrongBinary.openRawPath(changedSource, Arch::kAArch64, 0x1000, 0x1000), "open different input") ||
        !check(!wrongBinary.attachProject(project).ok() && contents(project) == savedProject,
               "source guard rejects binary with a different fingerprint")) return false;

    const auto invalidProject = temporary.create(projectWithInvalidSymbol());
    const auto restoredRevision = reopened.program().revision();
    if (!check(!reopened.attachProject(invalidProject).ok() && reopened.analyzed() &&
               reopened.nameAt(0x1000) == "entry_demo" &&
               reopened.program().revision() == restoredRevision,
               "invalid persisted symbol cannot replace active Program")) return false;
    auto trailingProject = savedProject; trailingProject.push_back(0x42);
    const auto trailingPath = temporary.create(trailingProject);
    if (!check(!reopened.attachProject(trailingPath).ok() && contents(project) == savedProject,
               "trailing bytes reject malformed project without touching valid project")) return false;

    // The generic Program serializer cannot validate mapped-address semantics.
    // Build a syntactically valid but conflicting model and require Session's
    // native preflight to reject it before replacing the already-open project.
    const auto conflictingProject = temporary.create({}, true);
    Program conflicting;
    if (!success(conflicting.open(conflictingProject, session.annotation(0, "source")), "create semantically invalid project fixture") ||
        !success(conflicting.edit(0x1004, "data", "u32"), "persist conflicting data fixture") ||
        !success(conflicting.edit(0x1004, "function", "code"), "persist conflicting user seed fixture") ||
        !check(!reopened.attachProject(conflictingProject).ok() && reopened.analyzed() &&
               reopened.nameAt(0x1000) == "entry_demo" &&
               reopened.program().revision() == restoredRevision &&
               memoryWord(reopened, 0x1010, 0xd65f03c0) &&
               reopened.annotation(0x1010, "patch") == "c0 03 5f d6",
               "persisted code/data conflict cannot replace Program or reset active patched memory")) return false;

    const auto standaloneProject = temporary.create({}, true);
    Program standalone;
    if (!success(standalone.open(standaloneProject, "fixture identity"), "open standalone Program") ||
        !success(standalone.edit(0x1000, "comment", "standalone comment"), "persist direct Program edit")) return false;
    standalone.setReferences({{0x1000, 0x1020, "read"}, {0x1004, 0x1020, "address candidate"}});
    if (!check(standalone.referencesAt(0x1020).size() == 2 && standalone.referencesAt(0x1000).size() == 1,
               "bidirectional central reference index") ||
        !success(standalone.edit(0x1000, "bookmark", "direct review"), "edit after indexing") ||
        !check(standalone.referencesReady() && standalone.referencesAt(0x1020).size()==2,
               "metadata edits preserve structural reference indexes") ||
        !success(standalone.undo(), "standalone Program undo") ||
        !check(standalone.get(0x1000, "bookmark").empty() && standalone.referencesReady(),
               "metadata undo removes bookmark without discarding references") ||
        !success(standalone.redo(), "standalone Program redo")) return false;
    const auto standaloneRevision = standalone.revision();
    if (!check(!standalone.open(source + "/project", "fixture identity").ok() &&
               standalone.revision() == standaloneRevision &&
               standalone.get(0x1000, "comment") == "standalone comment",
               "failed project open preserves previous direct Program state")) return false;
    Program directReopen;
    if (!success(directReopen.open(standaloneProject, "fixture identity"), "reopen standalone Program") ||
        !check(directReopen.get(0x1000, "bookmark") == "direct review", "redo persists across Program reopen")) return false;
    if(!success(standalone.edit(0x1000,"patch","1f 20 03 d5"),"structural edit after indexing") ||
       !check(!standalone.referencesReady(),"structural mutations invalidate reference indexes"))return false;
    return true;
}

/// Completeness is per analysis and per contract cell: the scope names both, the
/// export carries a discovery verdict that never borrows the decompiler's.
bool completenessScope() {
    TemporaryFiles temporary;
    const auto source = temporary.create({0x8d, 0x47, 0x07, 0xc3}); // lea eax,[rdi+7]; ret
    Session session;
    if (!success(session.openRawPath(source, Arch::kX86_64, 0x4000, 0x4000),
                 "open completeness fixture")) return false;
    if (!success(session.analyze(), "analyze completeness fixture")) return false;

    const auto report = session.decompileReportFor(0x4000);
    if (!check(report.status == DecompileStatus::kComplete &&
               report.scope.analysis == "decompile" &&
               report.scope.profile == "raw-x64" &&
               report.scope.cell == "raw_core_decompile" &&
               report.scope.contract == "production" &&
               report.verdict().cell == "raw_core_decompile",
               "a complete decompile names its analysis and production contract cell")) return false;

    const auto text = report.text();
    if (!check(text.rfind("/* Decompilation status: complete */\n", 0) == 0 &&
               report.verdict().analysis == "decompile" &&
               report.verdict().contract == "production",
               "the status line stays first and the verdict carries its scope")) return false;

    const auto json = session.completenessJsonText(0x4000);
    if (!check(json.find("\"state\": \"complete\"") != std::string::npos &&
               json.find("\"usable\": true") != std::string::npos &&
               json.find("\"cell\": \"raw_core_decompile\"") != std::string::npos &&
               json.find("\"contract\": \"production\"") != std::string::npos,
               "the export of a complete verdict carries the same scope")) return false;

    const auto missing = session.completenessJsonText(0xdead);
    if (!check(missing.find("\"state\": \"error\"") != std::string::npos &&
               missing.find("\"usable\": false") != std::string::npos &&
               missing.find("\"cell\": \"raw_core_decompile\"") != std::string::npos,
               "a missing function is an error verdict with the same contract cell")) return false;

    const auto exported = session.exportJsonText();
    if (!check(exported.find("\"completeness\": {\"state\": \"complete\", \"analysis\": "
                             "\"discovery\", \"profile\": \"raw-x64\", \"cell\": "
                             "\"raw_core_listing\", \"contract\": \"production\"") != std::string::npos &&
               exported.find("\"completeness\": {\"state\": \"complete\", \"analysis\": "
                             "\"discovery\"") != std::string::npos,
               "the export labels its verdict as discovery, not as the decompiler's")) return false;
    // The decompiler verdict and the export verdict are different cells.
    if (!check(session.exportCompleteness().cell == "raw_core_listing" &&
               session.exportCompleteness().analysis == "discovery" &&
               report.scope.cell != session.exportCompleteness().cell,
               "discovery and decompilation resolve to different cells")) return false;
    return true;
}

/// A user override of imported debug metadata keeps both values, their ranks and
/// the conflict across reopen and JSON export.
bool typeProvenanceRetention() {
    TemporaryFiles temporary;
    const auto source = temporary.create(fixture());
    const auto project = temporary.create({}, true);
    if (source.empty() || project.empty()) return false;
    // A version 2 library as a debug/loader import would hand it over: one
    // supported debug fact and one unsupported encoding.
    const std::string imported =
        "MINT_TYPES 2 8\nD Packet=struct{tag:u8;value:u32}\nD2 Opaque\n";
    Session session;
    if (!success(session.openRawPath(source, Arch::kAArch64, 0x1000, 0x1000), "open provenance source") ||
        !success(session.attachProject(project), "attach provenance project") ||
        !success(session.analyze(), "analyze provenance source") ||
        !success(session.editAnnotation(0, "type-library", imported), "persist imported debug facts")) return false;
    DataTypeLayout layout;
    if (!success(session.program().types().resolve("Packet", &layout), "resolve imported debug type") ||
        !check(layout.size == 8, "an imported debug layout is usable before an override")) return false;
    if (!success(session.defineType("Packet=struct{tag:u8}"), "user overrides the debug type")) return false;
    if (!success(session.program().types().resolve("Packet", &layout), "resolve the override")) return false;
    const auto& facts = session.program().types().provenance().facts();
    const bool bothKept = std::any_of(facts.begin(), facts.end(), [](const auto& fact) {
        return fact.rank == TypeProvenanceRank::kDebugFact && fact.expression == "struct{tag:u8;value:u32}";
    });
    const auto view = session.typesText();
    if (!check(layout.size == 1 && facts.size() == 3 && bothKept,
               "the user layout wins and the debug value stays retrievable with its rank") ||
        !check(view.find("winner  user declaration: Packet=struct{tag:u8}") != std::string::npos &&
               view.find("conflict  authoritative debug fact: Packet=struct{tag:u8;value:u32}") != std::string::npos,
               "the conflict is the ordinary type view") ||
        !check(view.find("  authoritative debug fact, unsupported encoding: Opaque=<unsupported>") != std::string::npos &&
               session.program().types().declarationFor("Opaque").empty(),
               "the unsupported debug encoding keeps its label and caveat without a guessed layout")) return false;
    const auto json = session.exportJsonText();
    if (!check(json.find("\"kind\": \"type-library\"") != std::string::npos &&
               json.find("D Packet=struct{tag:u8;value:u32}") != std::string::npos &&
               json.find("U Packet=struct{tag:u8}") != std::string::npos &&
               json.find("D2 Opaque") != std::string::npos,
               "ranks, caveats and the loser survive the JSON export")) return false;

    Session reopened;
    if (!success(reopened.openRawPath(source, Arch::kAArch64, 0x1000, 0x1000), "reopen provenance input") ||
        !success(reopened.attachProject(project), "reopen provenance project") ||
        !success(reopened.analyze(), "analyze restored provenance")) return false;
    const auto reopenedView = reopened.typesText();
    if (!success(reopened.program().types().resolve("Packet", &layout), "resolve after reopen") ||
        !check(layout.size == 1, "the persisted user declaration still wins after reopen") ||
        !check(reopenedView.find("conflict  authoritative debug fact: Packet=struct{tag:u8;value:u32}") != std::string::npos &&
               reopenedView.find("Opaque=<unsupported>") != std::string::npos,
               "the conflict and the caveat survive reopen")) return false;
    std::string header;
    if (!success(reopened.program().types().cHeader(&header), "export header from restored ranks") ||
        !check(header.find("offsetof(Packet, tag)") != std::string::npos,
               "the C header follows the winning rank")) return false;
    // The override is one transaction, and its undo must expose the suppressed
    // debug layout again rather than leaving an emptied library.
    return success(session.undoEdit(false), "undo the type edit") &&
           check(session.program().types().resolve("Packet", &layout).ok() && layout.size == 8,
                 "undo returns the suppressed debug layout, not an empty library");
}

/// A secondary profile must report its experimental cell, never a production one.
bool secondaryProfileScope() {
    TemporaryFiles temporary;
    const auto source = temporary.create({0x13, 0x05, 0x05, 0x00, 0x82, 0x80}); // riscv32: li a0,0; ret
    Session session;
    if (!success(session.openRawPath(source, Arch::kRiscV32, 0x4000, 0x4000),
                 "open riscv32 completeness fixture")) return false;
    if (!success(session.analyze(), "analyze riscv32 completeness fixture")) return false;
    const auto report = session.decompileReportFor(0x4000);
    if (!check(report.scope.profile == "raw-riscv32" &&
               report.scope.cell == "native_c" &&
               report.scope.contract == "experimental",
               "a secondary profile resolves to its experimental cell")) return false;
    return check(session.exportCompleteness().cell == "native_listing" &&
                 session.exportCompleteness().contract == "experimental",
                 "the export verdict follows the same secondary profile");
}

bool cancelledAnalysis() {    TemporaryFiles temporary;
    const auto source = temporary.create({0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6});
    const auto project = temporary.create({}, true);
    Session session;
    if (!success(session.openRawPath(source, Arch::kAArch64, 0x1000, 0x1000), "open cancellation fixture") ||
        !success(session.attachProject(project), "attach cancellation fixture")) return false;
    const auto saved = contents(project);
    session.requestCancel();
    const auto analysis = session.analyze();
    const auto report = session.decompileReportFor(0x1000);
    if (!check(analysis.code() == ErrorCode::kCancelled && !session.analyzed() &&
               report.status == DecompileStatus::kCancelled &&
               report.text().find("Decompilation status: cancelled") != std::string::npos &&
               report.cSource.empty() && contents(project) == saved,
               "cancelled discovery reports cancellation without claiming a result or changing Program")) return false;
    return success(session.reanalyze(), "retry cancelled analysis") &&
           check(session.decompileReportFor(0x1000).status == DecompileStatus::kComplete,
                 "explicit full retry clears cancellation");
}

// Passive metadata only. The snapshot and the supplied change span are local
// values and no debugger transport is created by these checks.
bool observationScope() {
    DebuggerSnapshot first;
    first.identityEstablished = true;
    first.state = DebuggerState::kStopped;
    first.targetGeneration = 7;
    first.processId = 112;
    first.activeMappings = 1;
    first.imageId.assign(64, 'a');
    constexpr auto active = DebuggerAddressMappingState::kActive;
    const auto sample = observationDependencies(first, active, 0x5000, 1785000000000);
    if (!check(sample == std::vector<std::string>{"run:7@5000", "status:observed",
               "target-module:" + first.imageId, "target-pid:112", "time-unix-ms:1785000000000"},
               "the local snapshot contributes its explicit process and image identity")) return false;
    auto second = first;
    second.targetGeneration++;
    second.processId = 113;
    second.imageId.assign(64, 'b');
    const auto later = observationDependencies(second, active, 0x5000, 1785000000001);
    DataTypeManager manager;
    if (!success(manager.observe("Word=u32", sample, 80), "first isolated observation") ||
        !success(manager.observe("Word=u32", later, 98), "same value observed in another process") ||
        !success(manager.observe("Word=u32", sample, 85), "a duplicate sample can strengthen its confidence")) return false;
    DataTypeManager restored;
    if (!success(restored.deserialize(manager.serialize()), "read the two independent observations")) return false;
    const auto& facts = restored.provenance().facts();
    if (!check(facts.size() == 2 && facts[0].dependencies == sample && facts[0].confidence == 85 &&
               facts[1].dependencies == later && facts[1].confidence == 98 && !restored.provenance().proven("Word"),
               "time, process and module remain associated with the right run after reopen")) return false;

    auto applies = [&](const DebuggerSnapshot& snapshot, Address changed, u64 bytes) {
        return observationStillApplies(facts[0], snapshot, active, 0x5000, 4, changed, bytes);
    };
    if (!check(applies(first, 0x4ffc, 4) && applies(first, 0x5004, 1) && applies(first, 0x5000, 0),
               "adjacent and empty changes preserve the sample") ||
        !check(!applies(first, 0x4fff, 2) && !applies(first, 0x5003, 1) && !applies(first, kNoAddress - 1, 4),
               "a change crossing either boundary or a wrapping span rejects the sample")) return false;
    auto other = first;
    other.processId++;
    if (!check(!applies(other, 0, 0), "a different process cannot reuse a sample")) return false;
    other = first;
    other.imageId = second.imageId;
    if (!check(!applies(other, 0, 0), "a different module cannot reuse a sample")) return false;
    other = first;
    other.targetGeneration++;
    if (!check(!applies(other, 0, 0), "a later generation of the same process cannot reuse a sample")) return false;
    auto incomplete = facts[0];
    incomplete.dependencies.back() = "time-unix-ms:9223372036854775808";
    if (!check(!observationStillApplies(incomplete, first, active, 0x5000, 4, 0, 0),
               "overflow in a supplied timestamp rejects the sample")) return false;
    incomplete.dependencies = {"run:7@5000"};
    if (!check(!observationStillApplies(incomplete, first, active, 0x5000, 4, 0, 0),
               "legacy samples lack the identity required for reuse")) return false;
    TypeProvenance bounded;
    if (!success(bounded.deserialize("A;da,b,c,d,e,f,g,h Proof=u32\n"), "load a full dependency set")) return false;
    const auto before = bounded.serialize();
    if (!check(!bounded.add("Proof", "u32", TypeProvenanceRank::kAnalysisEvidence, kCaveatNone, 10, {"i"}).ok() &&
               bounded.serialize() == before && !bounded.deserialize("A;di Proof=u32\n").ok() &&
               bounded.serialize() == before, "an oversized evidence merge is rejected atomically")) return false;
    other = first;
    other.imageId = "/private/local-name";
    return check(observationDependencies(other, active, 0x5000, 1)[2] == "target-module:unknown" &&
                 observationDependencies(first, DebuggerAddressMappingState::kStale, 0x5000, 1)[2] == "target-module:unknown" &&
                 !observationStillApplies(facts[0], first, DebuggerAddressMappingState::kUnmapped, 0x5000, 4, 0, 0),
                 "missing or stale mapping never labels arbitrary module text as a digest");
}

/// CORE-05: a runtime observation is stored as a sampled fact naming the run and
/// address it came from, ranks below analysis evidence, and survives undo, redo,
/// reopen and JSON export instead of living only in memory.
bool typeObservationProvenance() {
    TemporaryFiles temporary;
    auto input = fixture();
    store<u32>(&input, 0, 0xd61f0000); // br x0, no statically known target.
    const auto source = temporary.create(input);
    const auto project = temporary.create({}, true);
    if (source.empty() || project.empty()) return false;
    Session session;
    if (!success(session.openRawPath(source, Arch::kAArch64, 0x1000, 0x1000), "open observation source") ||
        !success(session.attachProject(project), "attach observation project") ||
        !success(session.analyze(), "analyze observation source")) return false;
    // No debugger is attached. Opening still advanced the generation, so the
    // observation records the live generation counter and address it was taken
    // at — never only a value. It is asserted against the snapshot, not a literal.
    const auto unresolved = [](const Session& current) {
        const auto& reports = current.analyzer().indirectFlowReports();
        const auto found = reports.find(0x1000);
        return found != reports.end() && !found->second.sites.empty() &&
               !found->second.sites.front().complete && found->second.sites.front().targets.empty();
    };
    if (!check(unresolved(session), "the fixture begins with an unresolved indirect transfer")) return false;
    const auto dependency = "run:" + std::to_string(session.debuggerSnapshot().targetGeneration) + "@1020";
    if (!success(session.observeType(0x1020, "Snapshot=struct{magic:u32}", 80),
                 "record a runtime observation")) return false;
    const auto& provenance = session.program().types().provenance();
    const auto* sample = provenance.effective("Snapshot");
    if (!check(sample != nullptr && sample->rank == TypeProvenanceRank::kRuntimeObservation,
               "the sample keeps the runtime-observation origin") ||
        !check(sample->bound() == TypeProofBound::kSampled && !provenance.proven("Snapshot"),
               "one observed run is sampled, not proof") ||
        !check(sample->dependencies.size() == 5 && sample->dependencies[0] == dependency &&
               sample->dependencies[1] == "status:observed" && sample->dependencies[2] == "target-module:unknown" &&
               sample->dependencies[3] == "target-pid:unknown" &&
               sample->dependencies[4].find("time-unix-ms:") == 0 && sample->dependencies[4] != "time-unix-ms:unknown",
               "a disconnected caller records time and address without inventing a target") ||
        !check(unresolved(session), "a sampled type cannot close a static indirect target set")) return false;
    const auto recorded = sample->dependencies;
    DataTypeLayout layout;
    if (!success(session.program().types().resolve("Snapshot", &layout), "resolve the observation") ||
        !check(layout.size == 4, "the observed layout is usable")) return false;
    const auto view = session.typesText();
    if (!check(view.find("runtime observation: Snapshot=struct{magic:u32} [sampled]") != std::string::npos &&
               view.find("depends on " + dependency) != std::string::npos,
               "the observation is visible as sampled with its dependency") ||
        !check(view.find("winner  user declaration: Snapshot") == std::string::npos,
               "an observation is never rendered as a user declaration")) return false;

    // Analysis evidence outranks the sample, and the sample stays retrievable.
    if (!success(session.editAnnotation(0, "type-library",
                                        session.program().types().serialize() + "A Snapshot=struct{magic:u32;value:u64}\n"),
                 "analysis evidence over the observation")) return false;
    if (!success(session.program().types().resolve("Snapshot", &layout), "resolve the winner")) return false;
    const auto conflictView = session.typesText();
    if (!check(layout.size == 16 && session.program().types().provenance().proven("Snapshot"),
               "analysis evidence wins and reads as proven") ||
        !check(conflictView.find("conflict  runtime observation: Snapshot=struct{magic:u32} [sampled] "
                                 "(outranked by a stronger origin) confidence 80/100 depends on " + dependency) !=
                   std::string::npos,
               "the conflict records the reason and the sample's evidence")) return false;

    // The observation is a persisted fact, not a session-local note.
    if (!success(session.undoEdit(false), "undo the observation revision") ||
        !check(session.program().types().provenance().effective("Snapshot") != nullptr &&
               session.program().types().provenance().effective("Snapshot")->rank ==
                   TypeProvenanceRank::kRuntimeObservation,
               "undo returns to the observation, not an empty library")) return false;
    if (!success(session.undoEdit(true), "redo the analysis revision")) return false;
    if (!check(session.program().types().provenance().facts().size() == 2, "redo restores both facts")) return false;

    Session reopened;
    if (!success(reopened.openRawPath(source, Arch::kAArch64, 0x1000, 0x1000), "reopen observation input") ||
        !success(reopened.attachProject(project), "reopen observation project") ||
        !success(reopened.analyze(), "analyze restored observation")) return false;
    const auto reopenedFacts = reopened.program().types().provenance().facts();
    const bool sampleSurvived = std::any_of(reopenedFacts.begin(), reopenedFacts.end(), [&](const auto& fact) {
        return fact.rank == TypeProvenanceRank::kRuntimeObservation && fact.confidence == 80 &&
               fact.dependencies == recorded;
    });
    if (!check(sampleSurvived && reopenedFacts.size() == 2 && unresolved(reopened), "the sampled fact and its evidence survive reopen") ||
        !check(reopened.typesText().find("conflict  runtime observation: Snapshot=struct{magic:u32} [sampled] "
                                         "(outranked by a stronger origin)") != std::string::npos,
               "the conflict reason survives reopen")) return false;
    const auto json = reopened.exportJsonText();
    return check(json.find("O;c80;drun:") != std::string::npos && json.find(recorded.back()) != std::string::npos, "the observation, its confidence and dependency "
                                                                "survive the JSON export");
}

}  // namespace

int main() {
    if (!constantReturnRegression() || !tests() || !completenessScope() ||
        !typeProvenanceRetention() || !observationScope() || !typeObservationProvenance() || !secondaryProfileScope() ||
        !cancelledAnalysis()) return 1;
    std::cout << "Program/Session/type/data/function/patch/reopen/export integration tests passed\n";
    return 0;
}
