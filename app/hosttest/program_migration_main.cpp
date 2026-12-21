// STATE-04: every supported Program revision migrates to the current one, and a
// newer revision is rejected without a rewrite.
//
// A fixture is a whole project directory: source image, overlay with one record
// of every payload class, external debug binding and its content-addressed
// sidecar. Each revision of every family is opened and the *records* are
// compared, not only the fact that the file still opens. Analysis of the
// migrated project is compared with an independent clean analysis of the same
// source, and a fresh edit plus undo/redo still has to land.
#include "mint/session.h"
#include "mint/analysis/program_format.h"
#include "mint/base/sha256.h"
#include "program_save_test_hook.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <map>
#include <set>
#include <unistd.h>

using namespace mint;

namespace {
constexpr Address kRawBase = 0x2000;
constexpr Address kMachBase = 0x100000000;
constexpr Address kMachEntry = kMachBase + 0x200;
constexpr const char* kPatched = "1f 20 03 d5";
size_t checks = 0;
int saveAttempts = 0;

void require(bool value, const std::string& message) {
    ++checks;
    if (!value) { std::cerr << "Program migration: " << message << '\n'; std::exit(1); }
}
void okay(const Status& status, const std::string& message) {
    require(status.ok(), message + ": " + status.toString());
}

template <typename T>
void put(std::vector<u8>* bytes, size_t offset, T value) {
    if (offset + sizeof(T) > bytes->size()) bytes->resize(offset + sizeof(T));
    std::memcpy(bytes->data() + offset, &value, sizeof(T));
}
void putText(std::vector<u8>* bytes, size_t offset, const char* text) {
    if (offset + 16 > bytes->size()) bytes->resize(offset + 16);
    std::memcpy(bytes->data() + offset, text, std::min<size_t>(std::strlen(text), 16));
}

// Minimal thin Mach-O64 with one executable __text slice. Same shape the loader
// suite uses, trimmed to what the identity and the patch paths need.
std::vector<u8> macho(Arch architecture) {
    std::vector<u8> bytes(0x600, 0);
    const Address base = kMachBase;
    put<u32>(&bytes, 0, 0xfeedfacf);
    put<u32>(&bytes, 4, architecture == Arch::kX86_64 ? 0x01000007 : 0x0100000c);
    put<u32>(&bytes, 8, 3);
    put<u32>(&bytes, 12, 2);
    put<u32>(&bytes, 16, 6);
    put<u32>(&bytes, 20, 408);
    put<u32>(&bytes, 24, 0x200000);
    size_t at = 32;
    put<u32>(&bytes, at, 0x19); put<u32>(&bytes, at + 4, 232); putText(&bytes, at + 8, "__TEXT");
    put<u64>(&bytes, at + 24, base); put<u64>(&bytes, at + 32, 0x400); put<u64>(&bytes, at + 48, 0x400);
    put<u32>(&bytes, at + 56, 5); put<u32>(&bytes, at + 60, 5); put<u32>(&bytes, at + 64, 2);
    putText(&bytes, at + 72, "__text"); putText(&bytes, at + 88, "__TEXT");
    put<u64>(&bytes, at + 104, base + 0x200); put<u64>(&bytes, at + 112, 0x80);
    put<u32>(&bytes, at + 120, 0x200); put<u32>(&bytes, at + 136, 0x80000400);
    putText(&bytes, at + 152, "__cstring"); putText(&bytes, at + 168, "__TEXT");
    put<u64>(&bytes, at + 184, base + 0x280); put<u64>(&bytes, at + 192, 0x40);
    put<u32>(&bytes, at + 200, 0x280); put<u32>(&bytes, at + 216, 2);
    at += 232;
    put<u32>(&bytes, at, 0x19); put<u32>(&bytes, at + 4, 72); putText(&bytes, at + 8, "__LINKEDIT");
    put<u64>(&bytes, at + 24, base + 0x1000); put<u64>(&bytes, at + 32, 0x200);
    put<u64>(&bytes, at + 40, 0x400); put<u64>(&bytes, at + 48, 0x200);
    put<u32>(&bytes, at + 56, 1); put<u32>(&bytes, at + 60, 1);
    at += 72;
    put<u32>(&bytes, at, 0x80000028); put<u32>(&bytes, at + 4, 24); put<u64>(&bytes, at + 8, 0x200);
    at += 24;
    put<u32>(&bytes, at, 2); put<u32>(&bytes, at + 4, 24); put<u32>(&bytes, at + 8, 0x400);
    put<u32>(&bytes, at + 12, 2); put<u32>(&bytes, at + 16, 0x420); put<u32>(&bytes, at + 20, 0x20);
    at += 24;
    put<u32>(&bytes, at, 0x26); put<u32>(&bytes, at + 4, 16);
    put<u32>(&bytes, at + 8, 0x450); put<u32>(&bytes, at + 12, 4);
    at += 16;
    // Sixth command: one dyld dependency. Without it the header's ncmds and
    // sizeofcmds do not add up and the loader rejects the slice.
    put<u32>(&bytes, at, 0xc); put<u32>(&bytes, at + 4, 40); put<u32>(&bytes, at + 8, 24);
    putText(&bytes, at + 24, "libc.dylib");
    // stp x29,x30,[sp,#-16]!; mov x0,#7; ldp x29,x30,[sp],#16; ret
    put<u32>(&bytes, 0x200, 0xa9bf7bfd);
    put<u32>(&bytes, 0x204, 0xd28000e0);
    put<u32>(&bytes, 0x208, 0xa8c17bfd);
    put<u32>(&bytes, 0x20c, 0xd65f03c0);
    return bytes;
}

// The same code shape as a raw mapping, with zero padding the data payload can
// live in. Raw and Mach-O are separate identity classes: raw carries the
// explicit base/entry configuration, Mach-O carries the selected fat slice.
std::vector<u8> rawImage() {
    std::vector<u8> bytes(0x40, 0);
    put<u32>(&bytes, 0, 0xa9bf7bfd);
    put<u32>(&bytes, 4, 0xd28000e0);
    put<u32>(&bytes, 8, 0xa8c17bfd);
    put<u32>(&bytes, 12, 0xd65f03c0);
    return bytes;
}

std::vector<u8> fat(const std::vector<u8>& x86, const std::vector<u8>& arm) {
    std::vector<u8> bytes(0x2600, 0);
    put<u32>(&bytes, 0, 0xcafebabe); put<u32>(&bytes, 4, 2);
    put<u32>(&bytes, 8, 0x01000007); put<u32>(&bytes, 16, 0x1000); put<u32>(&bytes, 20, x86.size()); put<u32>(&bytes, 24, 12);
    put<u32>(&bytes, 28, 0x0100000c); put<u32>(&bytes, 36, 0x2000); put<u32>(&bytes, 40, arm.size()); put<u32>(&bytes, 44, 12);
    std::copy(x86.begin(), x86.end(), bytes.begin() + 0x1000);
    std::copy(arm.begin(), arm.end(), bytes.begin() + 0x2000);
    return bytes;
}

std::string read(const std::filesystem::path& path) {
    std::ifstream stream(path, std::ios::binary);
    require(stream.is_open(), "read " + path.filename().string());
    return {std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
}
void write(const std::filesystem::path& path, const std::string& bytes) {
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    stream.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    stream.close();
    require(!stream.fail(), "write " + path.filename().string());
}
std::string hash(const std::string& bytes) {
    return sha256(ByteView(reinterpret_cast<const u8*>(bytes.data()), bytes.size()));
}

using Records = std::map<std::pair<Address, std::string>, std::string>;

// Raw overlay reader, independent of Program: the test must see the bytes, not
// what the code under test decided they mean.
Records parse(const std::string& bytes) {
    Records records;
    require(bytes.size() >= 12, "project has a header and a record count");
    u32 count = 0;
    std::memcpy(&count, bytes.data() + 8, 4);
    size_t at = 12;
    for (u32 i = 0; i < count; ++i) {
        require(at + 16 <= bytes.size(), "record header fits");
        Address address = 0; u32 kindSize = 0, valueSize = 0;
        std::memcpy(&address, bytes.data() + at, 8);
        std::memcpy(&kindSize, bytes.data() + at + 8, 4);
        std::memcpy(&valueSize, bytes.data() + at + 12, 4);
        at += 16;
        require(at + kindSize + valueSize <= bytes.size(), "record payload fits");
        records[{address, bytes.substr(at, kindSize)}] = bytes.substr(at + kindSize, valueSize);
        at += kindSize + valueSize;
    }
    require(at == bytes.size(), "no trailing data");
    return records;
}

std::string header(const std::string& bytes) { return bytes.substr(0, 8); }

std::string withVersion(std::string bytes, const char* magic) {
    bytes.replace(0, 8, magic, 8);
    return bytes;
}

class Directory {
public:
    Directory() {
        auto name = (std::filesystem::temp_directory_path() / "mint-migration-XXXXXX").string();
        require(mkdtemp(name.data()) != nullptr, "create a private fixture directory");
        root = name;
    }
    ~Directory() {
        std::error_code error;
        std::filesystem::remove_all(root, error);
    }
    std::filesystem::path at(const std::string& name) const { return root / name; }
    std::filesystem::path root;
};

struct Snapshot {
    std::string pseudoC, ir, cfg, references, types;
    bool operator==(const Snapshot& other) const {
        return pseudoC == other.pseudoC && ir == other.ir && cfg == other.cfg &&
               references == other.references && types == other.types;
    }
};

Snapshot snapshot(Session& session, Address entry) {
    return {session.decompiledCFor(entry), session.irTextFor(entry), session.cfgTextFor(entry),
            session.referencesText(entry), session.program().types().serialize()};
}

enum class Family { Raw, MachO };

struct Source {
    Family family;
    Address entry, data;
};

std::string place(const Directory& directory, Family family) {
    if (family == Family::Raw) {
        write(directory.at("input.bin"), std::string(reinterpret_cast<const char*>(rawImage().data()), 0x40));
        return directory.at("input.bin").string();
    }
    const auto image = fat(macho(Arch::kX86_64), macho(Arch::kAArch64));
    write(directory.at("input.bin"), std::string(reinterpret_cast<const char*>(image.data()), image.size()));
    return directory.at("input.bin").string();
}

Status open(Session& session, const Directory& directory, Family family) {
    if (family == Family::Raw)
        return session.openRawPath(directory.at("input.bin").string(), Arch::kAArch64, kRawBase, kRawBase);
    return session.openMachOPath(directory.at("input.bin").string(), Arch::kAArch64);
}

Source coordinates(Family family) {
    return family == Family::Raw ? Source{family, kRawBase, kRawBase + 0x20}
                                 : Source{family, kMachEntry, kMachBase + 0x2c0};
}

// Returns the first bindable local identity and its storage width. The width
// matters because validateLocalVariableEdit requires an exactly matching type.
std::pair<std::string, unsigned> firstLocalIdentity(Session& session, Address entry) {
    const auto text = session.localVariablesText(entry);
    const auto headerEnd = text.find('\n');
    require(headerEnd != std::string::npos, "local variable table has a header line");
    for (size_t line = headerEnd; line != std::string::npos;) {
        const auto end = text.find('\n', line + 1);
        const auto row = text.substr(line + 1, end == std::string::npos ? std::string::npos : end - line - 1);
        if (!row.empty() && row[0] != '!' && row.compare(0, 4, "ssa:") == 0) {
            std::vector<std::string> columns;
            for (size_t start = 0; start <= row.size();) {
                const auto tab = row.find('\t', start);
                columns.push_back(row.substr(start, tab == std::string::npos ? std::string::npos : tab - start));
                if (tab == std::string::npos) break;
                start = tab + 1;
            }
            require(columns.size() >= 4, "a local table row carries a width column");
            return {columns[0], static_cast<unsigned>(std::stoul(columns[3]))};
        }
        line = end;
    }
    return {};
}

std::string localType(unsigned width) {
    switch (width) {
        case 1: return "u8";
        case 2: return "u16";
        case 4: return "u32";
        case 8: return "u64";
        default: return {};
    }
}

// One project with every payload class the task names, written by the current
// writer. The caller re-stamps the header to the revision under test.
void buildProject(const Directory& directory, Family family, const std::string& debug) {
    const auto source = coordinates(family);
    Session session;
    okay(open(session, directory, family), "open fixture source");
    okay(session.attachProject(directory.at("program.mint").string()), "attach a new Program");
    okay(session.analyze(), "analyze the fixture");
    okay(session.editAnnotation(source.entry, "name", "migrated_entry"), "record a name");
    okay(session.editAnnotation(source.entry, "comment", "comment across revisions"), "record a comment");
    okay(session.editAnnotation(source.entry, "bookmark", "bookmark across revisions"), "record a bookmark");
    okay(session.editAnnotation(source.entry, "function", "code"), "record an explicit function seed");
    okay(session.defineType("MigrationPacket=struct{tag:u32;length:u32}"), "record a type");
    okay(session.editAnnotation(source.data, "data", "MigrationPacket"), "record typed data");
    okay(session.editAnnotation(source.entry, "patch", kPatched), "record a patch");
    okay(session.editAnnotation(source.entry, "prototype", "uint64_t(void)"), "record a prototype");
    const auto [identity, width] = firstLocalIdentity(session, source.entry);
    require(!identity.empty(), "fixture function exposes a local variable to bind");
    const auto type = localType(width);
    require(!type.empty() && session.editLocalVariable(source.entry, identity, "slot", type).ok(),
            "record a local binding");
    if (!debug.empty()) okay(session.importExternalDebug(debug, true), "record an external debug binding");
    // Reopen once so the on-disk file is the validated current revision.
    Session reread;
    okay(open(reread, directory, family), "reopen fixture source");
    okay(reread.attachProject(directory.at("program.mint").string()), "reopen fixture project");
}

void expectPayloads(Session& session, const Source& source, bool debug) {
    require(session.annotation(source.entry, "name") == "migrated_entry", "name survives");
    require(session.annotation(source.entry, "comment") == "comment across revisions", "comment survives");
    require(session.annotation(source.entry, "bookmark") == "bookmark across revisions", "bookmark survives");
    require(session.annotation(source.entry, "function") == "code", "function seed survives");
    require(session.annotation(source.entry, "patch") == kPatched, "patch survives");
    require(session.annotation(source.entry, "prototype") == "uint64_t(void)", "prototype survives");
    require(session.annotation(source.data, "data") == "MigrationPacket", "typed data survives");
    require(session.program().locals(source.entry).size() == 1 &&
                session.program().locals(source.entry).front().name == "slot",
            "local binding survives");
    require(session.program().types().declarationFor("MigrationPacket") ==
                "MigrationPacket=struct{tag:u32;length:u32}",
            "user type survives with its layout");
    // The source binding is what carries the raw configuration or the selected
    // slice: without it the overlay would be attached to the wrong identity.
    const auto sourceBinding = session.program().get(0, "source");
    require(sourceBinding.find(source.family == Family::Raw ? "raw:arm64" : "Mach-O64:arm64") == 0,
            "source identity keeps the format and architecture: " + sourceBinding);
    char entry[32], base[32];
    std::snprintf(entry, sizeof(entry), ":%llx:", static_cast<unsigned long long>(source.entry));
    std::snprintf(base, sizeof(base), ":%llx:", static_cast<unsigned long long>(
        source.family == Family::Raw ? kRawBase : kMachBase));
    require(sourceBinding.find(entry) != std::string::npos && sourceBinding.find(base) != std::string::npos,
            "source identity keeps the entry and base configuration");
    require(session.image().arch() == Arch::kAArch64 && session.image().entryPoint() == source.entry,
            "the image is rebuilt for the bound identity");
    if (debug) require(session.externalDebugDigest().size() == 64, "external debug binding survives");
    require(session.annotation(source.entry, "patch") == kPatched &&
                session.image().memory().viewAt(source.entry, 4).data()[0] == 0x1f,
            "the patch is applied to the image rather than only stored");
}

// The independent oracle: a second, clean session over the same source and the
// same migrated overlay, with full reanalysis. A reopened cache must not be
// enough to pass.
void expectSameAnalysis(const Directory& directory, Family family, const Source& source) {
    Session clean;
    okay(open(clean, directory, family), "open the clean-analysis source");
    okay(clean.attachProject(directory.at("clean.mint").string()), "attach the migrated overlay");
    okay(clean.analyze(), "initial clean analysis");
    okay(clean.reanalyze(), "independent full analysis");
    Session migrated;
    okay(open(migrated, directory, family), "open the migrated source");
    okay(migrated.attachProject(directory.at("program.mint").string()), "attach the migrated overlay");
    okay(migrated.discardDerivedCache(), "drop the reopened derived cache");
    okay(migrated.analyze(), "analysis of the migrated project");
    require(snapshot(clean, source.entry) == snapshot(migrated, source.entry),
            "migrated analysis equals an independent clean analysis");
}

// A fresh edit, undone and redone, still has to reach the file and the views.
void expectEditsStillEffective(Session& session, const std::filesystem::path& project, const Source& source) {
    const auto before = read(project);
    okay(session.editAnnotation(source.entry, "bookmark", "edited after migration"), "edit after migration");
    require(session.annotation(source.entry, "bookmark") == "edited after migration", "the edit is live");
    require(read(project) != before && header(read(project)) == "MINTPR04", "the edit persists as current");
    okay(session.undoEdit(false), "undo after migration");
    require(session.annotation(source.entry, "bookmark") == "bookmark across revisions" &&
                read(project) == before, "undo returns the migrated value and persists it");
    okay(session.undoEdit(true), "redo after migration");
    require(session.annotation(source.entry, "bookmark") == "edited after migration", "redo re-applies the edit");
}

// The external debug binding is a sibling-file contract keyed by the project
// file name, so the clean-analysis overlay needs its own copy of it.
void mirrorBinding(const Directory& directory, const std::string& from, const std::string& to) {
    const auto binding = directory.at(from + ".debug");
    if (!std::filesystem::exists(binding)) return;
    std::filesystem::copy_file(binding, directory.at(to + ".debug"),
                               std::filesystem::copy_options::overwrite_existing);
    for (const auto& entry : std::filesystem::directory_iterator(directory.root))
        if (entry.path().filename().string().rfind(from + ".debug.", 0) == 0)
            std::filesystem::copy_file(entry.path(),
                directory.at(to + ".debug." + entry.path().filename().string().substr(from.size() + 7)),
                std::filesystem::copy_options::overwrite_existing);
}

std::string expectedPathFor(u8 version) {
    std::string path;
    for (u8 at = version; at <= program_format::kCurrent; ++at) {
        path += program_format::revision(at)->header;
        if (at != program_format::kCurrent) path += '>';
    }
    return path;
}

// Open, migrate and verify one fixture at one revision.
void migrateCase(Family family, u8 version, const std::string& debug) {
    Directory directory;
    place(directory, family);
    buildProject(directory, family, debug);
    const auto source = coordinates(family);
    const auto project = directory.at("program.mint");
    const auto original = read(project);
    const auto records = parse(original);
    const auto expectedPath = expectedPathFor(version);
    // The fixture under test replaces the current-revision one; the same bytes
    // stay beside it as the independent clean-analysis overlay.
    const auto legacy = withVersion(original, program_format::revision(version)->header);
    write(project, legacy);
    write(directory.at("clean.mint"), legacy);
    mirrorBinding(directory, "program.mint", "clean.mint");
    const auto legacyHash = hash(legacy);

    Session session;
    okay(open(session, directory, family), "open the migrating source");
    okay(session.attachProject(project.string()), "attach the migrating Program");
    okay(session.analyze(), "read the migrating Program analysis");
    require(session.program().formatVersion() == program_format::kCurrent,
            std::string("revision is current after opening ") + program_format::revision(version)->header);
    require(session.program().migrationPath() == expectedPath,
            std::string("migration walks one step per revision from ") + program_format::revision(version)->header +
                " (walked " + session.program().migrationPath() + ")");
    const auto migrated = read(project);
    require(header(migrated) == "MINTPR04", "the migrated file is rewritten to the current revision");
    require(parse(migrated) == records, "every record survives migration byte for byte");
    expectPayloads(session, source, !debug.empty());
    expectSameAnalysis(directory, family, source);
    expectEditsStillEffective(session, project, source);

    // Idempotent: a second open of the migrated revision writes nothing at all.
    const auto settled = read(project);
    Session again;
    okay(open(again, directory, family), "open the settled source");
    testing::ProgramSaveHooks hooks;
    hooks.write = [](int, const void*, size_t) -> ssize_t { errno = EIO; return -1; };
    testing::setProgramSaveHooks(hooks);
    okay(again.attachProject(project.string()), "reopen the migrated Program");
    testing::setProgramSaveHooks({});
    require(read(project) == settled && again.program().formatVersion() == program_format::kCurrent,
            "a second open changes no byte and needs no write");
    require(again.program().migrationPath() == "MINTPR04", "a current revision reports no rewrite path");
    std::cout << "  revision " << program_format::revision(version)->header << " / "
              << (family == Family::Raw ? "raw" : "mach-o") << " -> " << expectedPath
              << ", payloads " << records.size() << ", sha256 " << legacyHash << " -> "
              << hash(settled) << '\n';
}

void inventory() {
    require(program_format::kOldest == 1 && program_format::kCurrent == 4,
            "the supported revision range is MINTPR01..MINTPR04");
    for (u8 version = program_format::kOldest; version <= program_format::kCurrent; ++version) {
        const auto* revision = program_format::revision(version);
        require(revision && std::string(revision->header) == "MINTPR0" + std::to_string(version) &&
                    program_format::revision(revision->header) == revision,
                "revision " + std::to_string(version) + " round-trips through its header");
    }
    require(program_format::revision(u8{0}) == nullptr && program_format::revision(u8{5}) == nullptr,
            "only the listed revisions are known");
    require(program_format::revision(u8{1})->maxValue == 65536 &&
                program_format::revision(u8{2})->maxValue == 65536 &&
                program_format::revision(u8{3})->maxValue == 1024 * 1024 &&
                program_format::revision(u8{4})->maxValue == 1024 * 1024,
            "the recorded per-value bound is 64 KiB until MINTPR03 and 1 MiB after it");
    u8 newer = 0;
    require(program_format::newer("MINTPR05", &newer) && newer == 5, "MINTPR05 is newer");
    require(program_format::newer("MINTPR12", &newer) && newer == 12, "multi-digit newer revision is parsed");
    require(!program_format::newer("MINTPR04", &newer), "the current revision is not newer");
    require(!program_format::newer("MINTPR0x", &newer), "a non-numeric revision is not newer");
    require(!program_format::newer("MINTPRAA", &newer), "an alphabetic revision is not newer");
}

// A newer header is rejected and the file keeps its bytes: the format has no
// forward-compatible marker, so nothing is guessed.
void newerRejected() {
    Directory directory;
    place(directory, Family::Raw);
    buildProject(directory, Family::Raw, {});
    const auto original = read(directory.at("program.mint"));
    for (const char* magic : {"MINTPR05", "MINTPR09", "MINTPR99"}) {
        write(directory.at("newer.mint"), withVersion(original, magic));
        const auto before = read(directory.at("newer.mint"));
        const auto beforeHash = hash(before);
        Session session;
        const auto status = session.attachProject(directory.at("newer.mint").string());
        require(status.code() == ErrorCode::kBadFormat, std::string("reject ") + magic);
        require(status.message().find(magic) != std::string::npos &&
                    status.message().find("newer than this build (MINTPR04)") != std::string::npos,
                std::string("the rejection names ") + magic + " and the current revision: " + status.message());
        require(hash(read(directory.at("newer.mint"))) == beforeHash, std::string("no rewrite for ") + magic);
        require(!std::filesystem::exists(directory.at("newer.mint").string() + ".analysis"),
                std::string("no cache is published for ") + magic);
    }
}

std::string oversizedType() {
    // Forty packed aggregates of 256 fields each stay under both the definition
    // count and the 256-field limit while exceeding 64 KiB.
    std::string library = "MINT_TYPES 1 8\nMigrationPacket=struct{tag:u32;length:u32}\n";
    for (unsigned aggregate = 0; aggregate < 40 && library.size() < 70000; ++aggregate) {
        library += "S" + std::to_string(aggregate) + "=struct{";
        for (unsigned field = 0; field < 256; ++field) library += "f" + std::to_string(field) + ":u8;";
        library += "}\n";
    }
    return library;
}

// The byte bound is the one record-level difference between revisions: a value
// above 64 KiB must be refused under MINTPR01/02 and accepted from MINTPR03.
void versionBoundEnforced() {
    for (const char* magic : {"MINTPR01", "MINTPR02", "MINTPR03", "MINTPR04"}) {
        Directory directory;
        place(directory, Family::Raw);
        buildProject(directory, Family::Raw, {});
        const auto oversized = oversizedType();
        require(oversized.size() > 65536 && oversized.size() < 1024 * 1024, "fixture value is over the old bound");
        const auto records = parse(read(directory.at("program.mint")));
        std::string bytes("MINTPR04", 8);
        const auto append = [&](Address address, const std::string& kind, const std::string& value) {
            const u32 kindSize = static_cast<u32>(kind.size()), valueSize = static_cast<u32>(value.size());
            bytes.append(reinterpret_cast<const char*>(&address), 8);
            bytes.append(reinterpret_cast<const char*>(&kindSize), 4);
            bytes.append(reinterpret_cast<const char*>(&valueSize), 4);
            bytes += kind;
            bytes += value;
        };
        const u32 count = static_cast<u32>(records.size());
        bytes.append(reinterpret_cast<const char*>(&count), 4);
        for (const auto& record : records)
            if (record.first.second != "type-library") append(record.first.first, record.first.second, record.second);
        // Replace the small fixture library with the oversized one: the key is
        // unique in the map, so it must be emitted exactly once.
        append(0, "type-library", oversized);
        const auto payload = bytes;
        write(directory.at("bound.mint"), withVersion(payload, magic));
        const auto before = hash(read(directory.at("bound.mint")));
        Session session;
        okay(open(session, directory, Family::Raw), "open the bound fixture source");
        const auto status = session.attachProject(directory.at("bound.mint").string());
        const bool accepted = std::string(magic) == "MINTPR03" || std::string(magic) == "MINTPR04";
        if (accepted) {
            okay(status, std::string("a 64 KiB+ value is legal in ") + magic);
            require(read(directory.at("bound.mint")).find(oversized) != std::string::npos,
                    "the oversized value survives the migration");
        } else {
            require(status.code() == ErrorCode::kBadFormat, std::string("a 64 KiB+ value is illegal in ") + magic);
            require(status.message().find(magic) != std::string::npos &&
                        status.message().find("65536-byte limit") != std::string::npos,
                    std::string("the bound rejection names its revision: ") + status.message());
            require(hash(read(directory.at("bound.mint"))) == before,
                    std::string("the refused file keeps its bytes under ") + magic);
        }
    }
}

// Record grammar is checked at the revision that carried the file, including
// the current one: the terminal step is not a no-op.
void grammarPerRevision() {
    for (const char* magic : {"MINTPR01", "MINTPR03", "MINTPR04"}) {
        Directory directory;
        place(directory, Family::Raw);
        buildProject(directory, Family::Raw, {});
        const auto records = parse(read(directory.at("program.mint")));
        std::string bytes("MINTPR04", 8);
        const u32 count = static_cast<u32>(records.size());
        bytes.append(reinterpret_cast<const char*>(&count), 4);
        for (const auto& record : records) {
            const u32 kindSize = static_cast<u32>(record.first.second.size());
            const std::string value = record.first.second == "prototype" ? "uint64_t(" : record.second;
            const u32 valueSize = static_cast<u32>(value.size());
            const Address address = record.first.first;
            bytes.append(reinterpret_cast<const char*>(&address), 8);
            bytes.append(reinterpret_cast<const char*>(&kindSize), 4);
            bytes.append(reinterpret_cast<const char*>(&valueSize), 4);
            bytes += record.first.second;
            bytes += value;
        }
        write(directory.at("grammar.mint"), withVersion(bytes, magic));
        const auto before = hash(read(directory.at("grammar.mint")));
        Session session;
        const auto status = session.attachProject(directory.at("grammar.mint").string());
        require(status.code() == ErrorCode::kBadFormat, std::string("reject a malformed prototype in ") + magic);
        require(status.message().find(magic) != std::string::npos,
                std::string("the grammar rejection names ") + magic + ": " + status.message());
        require(hash(read(directory.at("grammar.mint"))) == before,
                std::string("malformed ") + magic + " keeps its bytes");
    }
}

void failedMigrationLeavesOriginal() {
    for (int point = 0; point < 3; ++point) {
        Directory directory;
        place(directory, Family::Raw);
        buildProject(directory, Family::Raw, {});
        write(directory.at("older.mint"), withVersion(read(directory.at("program.mint")), "MINTPR01"));
        const auto before = read(directory.at("older.mint"));
        testing::ProgramSaveHooks hooks;
        if (point == 0) hooks.write = [](int, const void*, size_t) -> ssize_t { errno = ENOSPC; return -1; };
        if (point == 1) hooks.syncTemporary = [](int) { errno = ENOSPC; return -1; };
        if (point == 2) hooks.rename = [](const char*, const char*) { errno = ENOSPC; return -1; };
        testing::setProgramSaveHooks(hooks);
        Session session;
        okay(open(session, directory, Family::Raw), "open the migrating fixture source");
        const auto status = session.attachProject(directory.at("older.mint").string());
        testing::setProgramSaveHooks({});
        require(status.code() == ErrorCode::kIoError, "a failed migration reports the storage failure");
        require(read(directory.at("older.mint")) == before, "a failed migration leaves the old revision intact");
        require(header(read(directory.at("older.mint"))) == "MINTPR01", "the failed file stays on its revision");
        require(session.program().path().empty() && session.program().annotations().empty(),
                "the failure happens before the project is adopted");
    }
}

// An overlay that carries no source binding used to stay on its old revision
// until some later edit. Opening it is what "on open" has to mean.
void unboundLegacyMigrates() {
    Directory directory;
    place(directory, Family::Raw);
    buildProject(directory, Family::Raw, {});
    auto bytes = withVersion(read(directory.at("program.mint")), "MINTPR02");
    const auto records = parse(bytes);
    std::string unbound("MINTPR02", 8);
    u32 count = 0;
    for (const auto& record : records) if (record.first.second != "source") ++count;
    unbound.append(reinterpret_cast<const char*>(&count), 4);
    for (const auto& record : records) {
        if (record.first.second == "source") continue;
        const u32 kindSize = static_cast<u32>(record.first.second.size());
        const u32 valueSize = static_cast<u32>(record.second.size());
        const Address address = record.first.first;
        unbound.append(reinterpret_cast<const char*>(&address), 8);
        unbound.append(reinterpret_cast<const char*>(&kindSize), 4);
        unbound.append(reinterpret_cast<const char*>(&valueSize), 4);
        unbound += record.first.second;
        unbound += record.second;
    }
    write(directory.at("unbound.mint"), unbound);
    Program program;
    okay(program.open(directory.at("unbound.mint").string()), "open an unbound older overlay");
    require(header(read(directory.at("unbound.mint"))) == "MINTPR04" && program.get(0, "source").empty(),
            "an unbound older overlay is migrated on open without inventing a binding");
    require(program.migrationPath() == "MINTPR02>MINTPR03>MINTPR04", "the unbound overlay walks the full chain");
}

void currentRoundTrip() {
    Directory directory;
    place(directory, Family::Raw);
    buildProject(directory, Family::Raw, {});
    const auto bytes = read(directory.at("program.mint"));
    const auto before = hash(bytes);
    Session session;
    saveAttempts = 0;
    testing::ProgramSaveHooks hooks;
    hooks.write = [](int, const void*, size_t) -> ssize_t { ++saveAttempts; errno = EIO; return -1; };
    testing::setProgramSaveHooks(hooks);
    okay(open(session, directory, Family::Raw), "open a current-revision source");
    okay(session.attachProject(directory.at("program.mint").string()), "reopen a current-revision overlay");
    testing::setProgramSaveHooks({});
    require(saveAttempts == 0 && hash(read(directory.at("program.mint"))) == before,
            "a revision written by this build round-trips without a write");
}
// The rollback reopen decodes without publishing, so a storage failure during
// recovery cannot cost the user the Program it is recovering.
void decodeOnlyKeepsRevision() {
    Directory directory;
    place(directory, Family::Raw);
    buildProject(directory, Family::Raw, {});
    write(directory.at("older.mint"), withVersion(read(directory.at("program.mint")), "MINTPR01"));
    const auto before = read(directory.at("older.mint"));
    testing::ProgramSaveHooks hooks;
    hooks.write = [](int, const void*, size_t) -> ssize_t { errno = ENOSPC; return -1; };
    testing::setProgramSaveHooks(hooks);
    Program program;
    okay(program.open(directory.at("older.mint").string(), {}, {}, false), "decode an older overlay without publishing");
    testing::setProgramSaveHooks({});
    require(read(directory.at("older.mint")) == before && program.formatVersion() == 1,
            "a decode-only open keeps the older revision on disk and reports it");
    require(program.migrationPath() == "MINTPR01>MINTPR02>MINTPR03>MINTPR04",
            "the decode-only open still walks the chain in memory");
    Program persisted;
    okay(persisted.open(directory.at("older.mint").string()), "the next ordinary open publishes");
    require(header(read(directory.at("older.mint"))) == "MINTPR04" && persisted.formatVersion() == 4,
            "an ordinary open still migrates the same file");
}
}  // namespace

int main(int argc, char** argv) {
    require(argc == 1 || argc == 2, "usage: program_migration_test [external-debug-object]");
    const std::string debug = argc == 2 ? argv[1] : "";
    inventory();
    std::cout << "Program migration: supported MINTPR01..MINTPR04\n";
    currentRoundTrip();
    for (const u8 version : {u8{1}, u8{2}, u8{3}}) {
        migrateCase(Family::Raw, version, debug);
        migrateCase(Family::MachO, version, "");
    }
    migrateCase(Family::Raw, program_format::kCurrent, debug);
    migrateCase(Family::MachO, program_format::kCurrent, "");
    newerRejected();
    versionBoundEnforced();
    grammarPerRevision();
    failedMigrationLeavesOriginal();
    decodeOnlyKeepsRevision();
    unboundLegacyMigrates();
    std::cout << "Program migration passed: " << checks << " checks over MINTPR01..MINTPR04\n";
    return 0;
}
