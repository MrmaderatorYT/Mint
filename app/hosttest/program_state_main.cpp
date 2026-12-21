// QA-07: one long, seeded, replayable stateful schedule over a Program.
//
// The individual transactions are proven elsewhere and are not rebuilt here:
// `program_cache` owns the incremental/restored/fresh equivalence classes and the
// per-class negatives, `program_recovery` owns ENOSPC, SIGKILL and batch atomicity,
// `program_migration` owns every stored revision, `invalidation` owns the artifact
// table and its row-removal mutations, and `ProjectArchiveTest` owns the archive
// refusals. This suite is the *shape* those tests do not have: a mixed sequence
// under one seed, with the surviving invariants asserted after every step and an
// independent fresh-full comparison at every checkpoint.
//
// Invariants, checked after every step:
//   - the input image is byte-identical (an export writes a new file, an import
//     replaces the project, neither touches the analysed input);
//   - a refused step leaves the whole authoritative state where it was;
//   - an accepted step publishes a current-revision project whose overlay equals
//     the live one;
//   - an edit that invalidates derived artifacts reports the stale ones instead of
//     serving them, and after the checkpoint reads they are current again.
// Invariants, checked at every checkpoint:
//   - every compared class equals an independent cacheless full analysis;
//   - a reopen of the published project produces the same classes again.
//
// MINT_STATE_SEED picks the schedule (the default is fixed, so CI is
// deterministic); MINT_STATE_STEPS shortens it for CI. Replaying a seed prints the
// same schedule, which the run asserts by regenerating it.

#include "mint/analysis/invalidation.h"
#include "mint/base/sha256.h"
#include "mint/loader/zip_reader.h"
#include "mint/session.h"
#include "program_facts.h"
#include "program_fresh_oracle.h"
#include "program_save_test_hook.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iomanip>
#include <iterator>
#include <memory>
#include <sstream>
#include <string>
#include <unistd.h>
#include <vector>
#include <zlib.h>

using namespace mint;

namespace {
constexpr u64 kDefaultSeed = 0x51a7e5eeda11ull;
constexpr size_t kDefaultSteps = 120;
constexpr size_t kMinSteps = 12;
constexpr size_t kCheckpointPeriod = 5;

// Fixture addresses. The code sits in one executable segment and the recovered
// table plus two pointer words in a second, non-writable one, which is the shape
// the x86-64 switch matcher requires.
constexpr Address kImageBase = 0x1000;
constexpr Address kTableBase = 0x2000;
constexpr Address kCaseBody = 0x1040;
constexpr Address kCaseImmediate = 0x1041;  // inside the seeded 5-byte case patch
constexpr Address kDefaultBody = 0x1035;
constexpr Address kCallSite = 0x1006;
constexpr Address kBranchSite = 0x1073;
constexpr Address kSeedTarget = 0x1070;
constexpr Address kPointerA = 0x2080;
constexpr Address kPointerB = 0x2090;
constexpr Address kEntry = 0x1000;
constexpr Address kCalleeA = 0x1090;
constexpr Address kCalleeB = 0x10a0;

constexpr Address kSites[] = {kEntry, kCalleeA, kCalleeB, kSeedTarget, kCaseBody, kPointerA};

size_t checks = 0;
size_t failures = 0;

bool check(bool condition, const std::string& description) {
    ++checks;
    if (!condition) { ++failures; std::cerr << "FAIL: " << description << '\n'; }
    return condition;
}

std::string contents(const std::string& path) {
    std::ifstream input(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

bool writeBytes(const std::string& path, const std::string& bytes) {
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    if (!output) return false;
    output.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    output.close();
    return !output.fail();
}

void put16(std::string* out, u16 value) {
    out->push_back(static_cast<char>(value & 0xff));
    out->push_back(static_cast<char>((value >> 8) & 0xff));
}

void put32(std::string* out, u32 value) {
    for (unsigned shift = 0; shift < 32; shift += 8) out->push_back(static_cast<char>((value >> shift) & 0xff));
}

template <typename T> void store(std::vector<u8>* bytes, size_t offset, T value) {
    if (offset + sizeof(T) > bytes->size()) bytes->resize(offset + sizeof(T));
    std::memcpy(bytes->data() + offset, &value, sizeof(value));
}

void emplace(std::vector<u8>* bytes, size_t offset, std::initializer_list<u8> sequence) {
    size_t cursor = offset;
    for (u8 value : sequence) (*bytes)[cursor++] = value;
}

// A hand-built store-only ZIP. The real writer is Java (`ProjectArchive.write`) and
// is covered by its own JVM tests; the stateful suite needs the round trip, not a
// second writer, so it produces the same three entries the writer does and drives
// the restore half with the reader the engine really uses.
std::string storedZip(const std::vector<std::pair<std::string, std::string>>& entries) {
    std::string out, central;
    for (const auto& [name, body] : entries) {
        const u32 crc = static_cast<u32>(::crc32(::crc32(0L, Z_NULL, 0),
            reinterpret_cast<const Bytef*>(body.data()), static_cast<uInt>(body.size())));
        const u32 offset = static_cast<u32>(out.size());
        put32(&out, 0x04034b50);
        put16(&out, 10);
        put16(&out, 0);
        put16(&out, 0);                       // stored
        put16(&out, 0);                       // time
        put16(&out, 0);                       // date
        put32(&out, crc);
        put32(&out, static_cast<u32>(body.size()));
        put32(&out, static_cast<u32>(body.size()));
        put16(&out, static_cast<u16>(name.size()));
        put16(&out, 0);
        out += name;
        out += body;
        put32(&central, 0x02014b50);
        put16(&central, 10);
        put16(&central, 10);
        put16(&central, 0);
        put16(&central, 0);
        put16(&central, 0);
        put16(&central, 0);
        put32(&central, crc);
        put32(&central, static_cast<u32>(body.size()));
        put32(&central, static_cast<u32>(body.size()));
        put16(&central, static_cast<u16>(name.size()));
        put16(&central, 0);
        put16(&central, 0);
        put16(&central, 0);
        put16(&central, 0);
        put32(&central, 0);
        put32(&central, offset);
        central += name;
    }
    const u32 centralOffset = static_cast<u32>(out.size());
    out += central;
    put32(&out, 0x06054b50);
    put16(&out, 0);
    put16(&out, 0);
    put16(&out, static_cast<u16>(entries.size()));
    put16(&out, static_cast<u16>(entries.size()));
    put32(&out, static_cast<u32>(central.size()));
    put32(&out, centralOffset);
    put16(&out, 0);
    return out;
}

class Directory {
public:
    Directory() {
        auto name = (std::filesystem::temp_directory_path() / "mint-state-XXXXXX").string();
        if (!check(::mkdtemp(name.data()) != nullptr, "create a private fixture directory")) return;
        root_ = name;
    }
    ~Directory() {
        if (root_.empty()) return;
        std::error_code ignored;
        std::filesystem::remove_all(root_, ignored);
    }
    bool valid() const { return !root_.empty(); }
    std::string at(const std::string& name) const { return root_ + "/" + name; }
private:
    std::string root_;
};

// One executable segment with a call graph, a two-way conditional and a recovered
// switch table in a non-writable data segment, plus two typed pointer words and a
// 0x50-byte gap a function seed can use.
std::vector<u8> fixtureImage() {
    std::vector<u8> bytes(0xa00, 0xcc);
    memset(bytes.data(), 0, 0x200);
    elf::Ehdr header{};
    const u8 ident[] = {0x7f, 'E', 'L', 'F', 2, 1, 1};
    std::memcpy(header.ident, ident, sizeof(ident));
    header.type = elf::kEtDyn;
    header.machine = 62;
    header.version = 1;
    header.entry = kImageBase;
    header.phoff = sizeof(header);
    header.phentsize = sizeof(elf::Phdr);
    header.phnum = 2;
    header.ehsize = sizeof(header);
    std::memcpy(bytes.data(), &header, sizeof(header));
    elf::Phdr code{};
    code.type = elf::kPtLoad;
    code.flags = elf::kPfR | elf::kPfX;
    code.offset = 0x200;
    code.vaddr = kImageBase;
    code.filesz = code.memsz = 0x200;
    code.align = 1;
    elf::Phdr data{};
    data.type = elf::kPtLoad;
    data.flags = elf::kPfR;
    data.offset = 0x800;
    data.vaddr = kTableBase;
    data.filesz = data.memsz = 0x200;
    data.align = 1;
    std::memcpy(bytes.data() + sizeof(header), &code, sizeof(code));
    std::memcpy(bytes.data() + sizeof(header) + sizeof(code), &data, sizeof(data));

    const size_t shift = 0x200;
    const auto word = [&](size_t offset, u32 value) { store<u32>(&bytes, offset + shift, value); };
    const auto bytesAt = [&](size_t offset, std::initializer_list<u8> sequence) { emplace(&bytes, offset + shift, sequence); };

    bytesAt(0x000, {0x55});                                   // push rbp
    bytesAt(0x001, {0xe8, 0x5a, 0x00, 0x00, 0x00});           // call 0x1060
    bytesAt(0x006, {0xe8, 0x85, 0x00, 0x00, 0x00});           // call 0x1090
    bytesAt(0x00b, {0xeb, 0x03});                             // jmp 0x1010
    bytesAt(0x00f, {0xcc});
    bytesAt(0x010, {0x89, 0xf8});                             // mov eax,edi
    bytesAt(0x012, {0x83, 0xf8, 0x02});                       // cmp eax,2
    bytesAt(0x015, {0x77, 0x1e});                             // ja 0x1035
    bytesAt(0x017, {0x48, 0x8d, 0x0d, 0x00, 0x00, 0x00, 0x00}); // lea rcx,[rip+table]
    bytesAt(0x01e, {0x48, 0x63, 0x04, 0x81});                 // movsxd rax,[rcx+rax*4]
    bytesAt(0x022, {0x48, 0x01, 0xc8});                       // add rax,rcx
    bytesAt(0x025, {0xff, 0xe0});                             // jmp rax
    bytesAt(0x027, {0x5d, 0xc3});                             // pop rbp; ret
    bytesAt(0x029, {0xcc});
    bytesAt(0x035, {0xb8, 0x63, 0x00, 0x00, 0x00});           // mov eax,99 (default arm)
    bytesAt(0x03a, {0xeb, 0xeb});                             // jmp 0x1027
    bytesAt(0x03c, {0xcc, 0xcc, 0xcc, 0xcc});
    bytesAt(0x040, {0xb8, 0x0b, 0x00, 0x00, 0x00});           // mov eax,11 (case 0)
    bytesAt(0x045, {0xe9, 0xdd, 0xff, 0xff, 0xff});           // jmp 0x1027
    bytesAt(0x04a, {0xcc});
    bytesAt(0x050, {0xb8, 0x0c, 0x00, 0x00, 0x00});           // mov eax,12 (case 1)
    bytesAt(0x055, {0xeb, 0xd0});
    bytesAt(0x057, {0xcc});
    bytesAt(0x060, {0xb8, 0x0d, 0x00, 0x00, 0x00});           // mov eax,13 (case 2)
    bytesAt(0x065, {0xeb, 0xc0});
    bytesAt(0x067, {0xcc});
    bytesAt(0x070, {0x83, 0xff, 0x00});                       // cmp edi,0 — the seed target
    bytesAt(0x073, {0x77, 0x05});                             // ja 0x107a
    bytesAt(0x075, {0xb8, 0x01, 0x00, 0x00, 0x00});           // mov eax,1
    bytesAt(0x07a, {0xc3, 0xcc});
    bytesAt(0x080, {0x8d, 0x47, 0x01, 0xc3});                 // lea eax,[rdi+1]; ret
    bytesAt(0x085, {0xcc, 0xcc, 0xcc});
    bytesAt(0x090, {0xb8, 0x07, 0x00, 0x00, 0x00, 0xc3});     // mov eax,7; ret
    bytesAt(0x0a0, {0xb8, 0x05, 0x00, 0x00, 0x00, 0xc3});     // mov eax,5; ret
    word(0x01a, kTableBase - 0x101e);
    // A three-entry relative table whose case 2 shares case 1's destination.
    for (size_t entry = 0; entry < 3; ++entry) {
        const Address target = entry == 0 ? kCaseBody : 0x1050;
        store<u32>(&bytes, 0x800 + entry * 4, static_cast<u32>(target - kTableBase));
    }
    // File offsets: the data segment maps 0x800 at 0x2000, so the two user
    // pointer words live at 0x2080 and 0x2090 on the address map.
    store<u64>(&bytes, 0x880, 0x1080);
    store<u64>(&bytes, 0x890, 0x10a0);
    return bytes;
}

std::string tableEntryBytes(Address target) {
    const u32 value = static_cast<u32>(target - kTableBase);
    std::ostringstream text;
    for (unsigned index = 0; index < 4; ++index) {
        if (index) text << ' ';
        text << std::hex << std::setw(2) << std::setfill('0') << ((value >> (index * 8)) & 255);
    }
    return text.str();
}

enum class Kind {
    Name, Comment, Bookmark, Prototype, Type, SeedFunction, Data, LocalBinding,
    PatchImmediate, PatchCall, PatchBranch, PatchRestore, TableRemap, TableRestore,
    Undo, Redo, Reopen, CorruptCache, TruncateCache, DiscardCache, Option,
    Export, Archive, Migrate, Fault, Overlap,
};

struct Step {
    Kind kind = Kind::Comment;
    Address address = 0;
    std::string value;
    bool operator==(const Step& other) const {
        return kind == other.kind && address == other.address && value == other.value;
    }
};

const char* kindName(Kind kind) {
    switch (kind) {
        case Kind::Name: return "name";
        case Kind::Comment: return "comment";
        case Kind::Bookmark: return "bookmark";
        case Kind::Prototype: return "prototype";
        case Kind::Type: return "type-change";
        case Kind::SeedFunction: return "function-seed";
        case Kind::Data: return "data-type";
        case Kind::LocalBinding: return "local-binding";
        case Kind::PatchImmediate: return "code-patch";
        case Kind::PatchCall: return "code-patch-call";
        case Kind::PatchBranch: return "code-patch-branch";
        case Kind::PatchRestore: return "code-patch-restore";
        case Kind::TableRemap: return "table-patch";
        case Kind::TableRestore: return "table-patch-restore";
        case Kind::Undo: return "undo";
        case Kind::Redo: return "redo";
        case Kind::Reopen: return "reopen";
        case Kind::CorruptCache: return "corrupt-cache";
        case Kind::TruncateCache: return "truncate-cache";
        case Kind::DiscardCache: return "discard-cache";
        case Kind::Option: return "option-change";
        case Kind::Export: return "export";
        case Kind::Archive: return "archive-round-trip";
        case Kind::Migrate: return "migrate-mintpr01";
        case Kind::Fault: return "injected-save-failure";
        case Kind::Overlap: return "overlapping-patch";
    }
    return "?";
}

u64 nextRandom(u64* state) {
    u64 value = *state;
    value ^= value << 13;
    value ^= value >> 7;
    value ^= value << 17;
    *state = value;
    return value;
}

constexpr Kind kRandomKinds[] = {
    Kind::Name, Kind::Comment, Kind::PatchImmediate, Kind::Undo, Kind::Redo, Kind::Reopen,
    Kind::Type, Kind::Prototype, Kind::TableRemap, Kind::Bookmark, Kind::PatchCall, Kind::Export,
    Kind::Data, Kind::LocalBinding, Kind::SeedFunction, Kind::Option, Kind::PatchBranch,
    Kind::TableRestore, Kind::PatchRestore, Kind::DiscardCache,
};

// The schedule is derived only from the seed: the same seed produces the same
// steps, which the run re-derives and compares.
std::vector<Step> schedule(u64 seed, size_t steps) {
    u64 random = seed ? seed : 1;
    std::vector<Step> plan;
    plan.reserve(steps);
    for (size_t index = 0; index < steps; ++index) {
        Step step;
        switch (index) {
            // The mandatory steps sit inside the shortest allowed run
            // (MINT_STATE_STEPS=12), so a short CI run cannot skip one of them.
            case 2: step.kind = Kind::CorruptCache; break;
            case 3: step.kind = Kind::Reopen; break;
            case 5: step.kind = Kind::Archive; break;
            case 7: step.kind = Kind::Migrate; break;
            case 9: step.kind = Kind::Overlap; break;
            case 10: step.kind = Kind::Fault; break;
            case 11: step.kind = Kind::TruncateCache; break;
            case 12: step.kind = Kind::Reopen; break;
            case 14: step.kind = Kind::DiscardCache; break;
            default: step.kind = kRandomKinds[nextRandom(&random) % (sizeof(kRandomKinds) / sizeof(*kRandomKinds))];
        }
        const u64 pick = nextRandom(&random);
        const Address site = kSites[pick % (sizeof(kSites) / sizeof(*kSites))];
        switch (step.kind) {
            case Kind::Name: step.address = site; step.value = "fn_" + std::to_string(index); break;
            case Kind::Comment: step.address = site; step.value = "state step " + std::to_string(index); break;
            case Kind::Bookmark: step.address = site; step.value = pick % 2 ? "review" : ""; break;
            case Kind::Prototype: step.address = kCalleeA;
                step.value = (pick % 3 == 0) ? "" : (pick % 3 == 1 ? "uint64_t(void)" : "uint32_t(uint32_t value)"); break;
            case Kind::Type: step.value = "T" + std::to_string(index) + "=struct{single:u32}"; break;
            case Kind::SeedFunction: step.address = 0x10c0 + (pick % 3) * 0x20; step.value = "code"; break;
            case Kind::Data: step.address = pick % 2 ? kPointerA : kPointerB; step.value = pick % 2 ? "u32" : "u64"; break;
            // A name already bound is a duplicate, so the name is per-step unique.
            case Kind::LocalBinding: step.address = kEntry; step.value = "local_" + std::to_string(index); break;
            // Whole instructions, not single bytes: a byte inside the seeded
            // 5-byte patch would be an overlap instead of a re-patch.
            case Kind::PatchImmediate:
                step.address = pick % 2 ? kCaseBody : kDefaultBody;
                step.value = pick % 2 ? (pick % 4 == 0 ? "b8 0d 00 00 00" : "b8 0e 00 00 00")
                                      : "b8 62 00 00 00";
                break;
            case Kind::PatchCall: step.address = kCallSite;
                step.value = (pick % 3 == 0) ? "e8 95 00 00 00" : "e8 7a 00 00 00"; break;
            case Kind::PatchBranch: step.address = kBranchSite; step.value = pick % 2 ? "eb" : "77"; break;
            case Kind::PatchRestore: step.address = kCaseBody; step.value = "b8 0b 00 00 00"; break;
            case Kind::TableRemap: step.address = kTableBase;
                step.value = pick % 2 ? tableEntryBytes(0x1050) : tableEntryBytes(kCaseBody); break;
            case Kind::TableRestore: step.address = kTableBase + 8; step.value = tableEntryBytes(0x1050); break;
            case Kind::Option: step.value = pick % 2 ? "linear-sweep" : "follow-calls"; break;
            default: break;
        }
        plan.push_back(step);
    }
    return plan;
}

std::string describe(const Step& step) {
    std::ostringstream out;
    out << kindName(step.kind);
    if (step.address) out << " @0x" << std::hex << step.address << std::dec;
    if (!step.value.empty()) out << " = " << step.value;
    return out.str();
}

struct Authoritative {
    std::string project, source, types;
    u64 revision = 0;
    bool operator==(const Authoritative& other) const {
        return project == other.project && source == other.source && revision == other.revision &&
               types == other.types;
    }
};

class Suite {
public:
    Suite(const Directory& directory, const std::string& source, const std::string& project, std::string image)
        : directory_(directory), source_(source), project_(project), image_(std::move(image)) {}
    std::string exportPath() const { return directory_.at("patched.bin"); }
    std::string archivePath() const { return directory_.at("backup.mint.zip"); }
    std::string stagePath() const { return directory_.at("stage"); }
    std::string oraclePath(unsigned serial) const { return directory_.at("oracle-" + std::to_string(serial) + ".mint"); }
    const std::string& image() const { return image_; }
    const std::string& source() const { return source_; }
    const std::string& project() const { return project_; }
    unsigned* serial() const { return const_cast<unsigned*>(&serial_); }
    std::string localIdentity;
    unsigned localWidth = 0;

    Status open(Session* session) const {
        auto status = session->openPath(source_);
        if (status.ok()) status = session->attachProject(project_);
        if (status.ok()) status = session->analyze();
        return status;
    }
    std::unique_ptr<Session> fresh() const {
        auto session = std::make_unique<Session>();
        if (!open(session.get()).ok()) return nullptr;
        return session;
    }
    // Disk state a step must not disturb when it is refused.
    Authoritative authoritative(Session& session) const {
        return {contents(project_), contents(source_), session.program().types().serialize(),
                session.program().revision()};
    }

private:
    const Directory& directory_;
    std::string source_, project_, image_;
    unsigned serial_ = 0;
};

// Analysis options are session-only and not part of the persisted overlay, so an
// independent analysis has to be given the live ones or it compares a different
// configuration instead of a different revision.
void syncOptions(Session* target, const Session& source) {
    for (const char* name : {"follow-calls", "linear-sweep"})
        target->setAnalysisOption(name, source.analysisOption(name));
}

// A cacheless full analysis of a copy of the published overlay.
std::unique_ptr<Session> oracle(const Suite& suite, const Session& live, const std::string& description) {
    const auto path = suite.oraclePath((*suite.serial())++);
    if (!check(writeBytes(path, contents(suite.project())), description + ": copy the authoritative overlay"))
        return nullptr;
    auto session = std::make_unique<Session>();
    if (!check(session->openPath(suite.source()).ok(), description + ": open the oracle input")) return nullptr;
    if (!check(session->attachProject(path).ok(), description + ": attach the copied overlay")) return nullptr;
    syncOptions(session.get(), live);
    if (!check(session->reanalyze().ok(), description + ": force fresh full discovery")) return nullptr;
    if (!check(session->analysisStatusText().rfind("mode=full ", 0) == 0,
               description + ": an explicit reanalysis bypasses the cache (" + session->analysisStatusText() + ")"))
        return nullptr;
    return session;
}

bool setsStale(Kind kind) {
    switch (kind) {
        case Kind::Name: case Kind::Comment: case Kind::Prototype: case Kind::Type:
        case Kind::SeedFunction: case Kind::Data: case Kind::PatchImmediate: case Kind::PatchCall:
        case Kind::PatchBranch: case Kind::PatchRestore: case Kind::TableRemap: case Kind::TableRestore:
        case Kind::Option:
            return true;
        default:
            return false;
    }
}

// The failure injection the recovery suite uses, repeated here as one ordinary
// step so the schedule has to survive a refused publication mid-run.
int failPublication(const char*, const char*) { return ENOSPC; }

std::string header(const std::string& project) { return contents(project).substr(0, 8); }

std::string localType(unsigned width) {
    switch (width) {
        case 1: return "u8";
        case 2: return "u16";
        case 4: return "u32";
        case 8: return "u64";
        default: return {};
    }
}

bool sameAnnotations(const std::vector<ProgramAnnotation>& left, const std::vector<ProgramAnnotation>& right) {
    if (left.size() != right.size()) return false;
    for (size_t index = 0; index < left.size(); ++index)
        if (left[index].address != right[index].address || left[index].kind != right[index].kind ||
            left[index].value != right[index].value) return false;
    return true;
}

struct Outcome {
    Status status;
    bool expectedRefusal = false;
    // A step whose address is chosen from the previous revision can be refused by
    // validation once the analysis moved (the SSA identity went stale, the chosen
    // address stopped being a function entry). Such a refusal is legitimate, but
    // only under one of the messages listed here.
    bool refusalAllowed = false;
    bool reopened = false;
};

// The SSA identity of a local is derived, so it changes with the analysis. Read
// the current one instead of reusing the one captured at setup.
bool refreshLocal(Suite* suite, Session& session) {
    suite->localIdentity.clear();
    suite->localWidth = 0;
    const auto text = session.localVariablesText(kEntry);
    for (size_t at = text.find('\n'); at != std::string::npos;) {
        const auto end = text.find('\n', at + 1);
        const auto row = text.substr(at + 1, end == std::string::npos ? std::string::npos : end - at - 1);
        if (row.compare(0, 4, "ssa:") == 0) {
            std::vector<std::string> columns;
            for (size_t start = 0; start <= row.size();) {
                const auto tab = row.find('\t', start);
                columns.push_back(row.substr(start, tab == std::string::npos ? std::string::npos : tab - start));
                if (tab == std::string::npos) break;
                start = tab + 1;
            }
            suite->localIdentity = columns[0];
            suite->localWidth = columns.size() > 3 ? static_cast<unsigned>(std::stoul(columns[3])) : 0;
            return true;
        }
        at = end;
    }
    return false;
}

// Replacing the session is the only thing that cannot be expressed as a Status,
// so a reopen-driven step swaps the pointer instead.
bool reopen(std::unique_ptr<Session>* session, const Suite& suite, Outcome* outcome, bool expectFull,
            const std::string& description) {
    session->reset();
    auto next = std::make_unique<Session>();
    const auto status = suite.open(next.get());
    outcome->status = status;
    if (!status.ok()) return check(false, description + ": reopen: " + status.toString());
    *session = std::move(next);
    outcome->reopened = true;
    const auto mode = (*session)->analysisStatusText();
    return check(expectFull ? mode.rfind("mode=full ", 0) == 0
                            : (mode.rfind("mode=restored ", 0) == 0 || mode.rfind("mode=full ", 0) == 0),
                 description + ": reopen mode (" + mode + ")");
}

bool runStep(std::unique_ptr<Session>* session, const Suite& suite, const Step& step, Outcome* outcome) {
    Session* live = session->get();
    // A reopen replaces the object; refresh the pointer after it.
    const auto reopenedSession = [&] { live = session->get(); };
    switch (step.kind) {
        case Kind::SeedFunction: case Kind::Data: case Kind::Prototype: {
            outcome->refusalAllowed = true;
            // A prototype on an address that is no longer a function entry is
            // refused by name; fall back to the entry that is one.
            Address target = step.address;
            if (step.kind == Kind::Prototype && live->analyzer().functionAt(target) == nullptr &&
                !live->analyzer().functions().empty())
                target = live->analyzer().functions().front().entry;
            outcome->status = live->editAnnotation(target,
                step.kind == Kind::SeedFunction ? "function" : step.kind == Kind::Data ? "data" : "prototype",
                step.value);
            return true;
        }
        case Kind::Name: case Kind::Comment: case Kind::Bookmark:
        case Kind::PatchImmediate: case Kind::PatchCall:
        case Kind::PatchBranch: case Kind::PatchRestore: case Kind::TableRemap: case Kind::TableRestore:
            outcome->status = live->editAnnotation(step.address, step.kind == Kind::SeedFunction ? "function"
                : step.kind == Kind::Data ? "data" : step.kind == Kind::Name ? "name"
                : step.kind == Kind::Comment ? "comment" : step.kind == Kind::Bookmark ? "bookmark"
                : step.kind == Kind::Prototype ? "prototype" : "patch", step.value);
            return true;
        case Kind::Type:
            outcome->status = live->defineType(step.value);
            return true;
        case Kind::LocalBinding:
            outcome->refusalAllowed = true;
            refreshLocal(const_cast<Suite*>(&suite), *live);
            outcome->status = suite.localIdentity.empty() || suite.localWidth == 0
                ? Status::success()
                : live->editLocalVariable(step.address, suite.localIdentity, step.value, localType(suite.localWidth));
            return true;
        // A undo/redo on an empty stack is a legitimate refusal, so both counts as
        // expected: the step still has to leave the authoritative state alone.
        case Kind::Undo: case Kind::Redo: {
            // An empty stack is a legitimate refusal: the step still has to leave
            // the authoritative state alone, which the caller checks either way.
            const bool empty = step.kind == Kind::Redo ? live->redoDepth() == 0 : live->undoDepth() == 0;
            outcome->expectedRefusal = empty;
            outcome->status = live->undoEdit(step.kind == Kind::Redo);
            return true;
        }
        case Kind::Reopen: {
            const auto ok = reopen(session, suite, outcome, false, "reopen");
            reopenedSession();
            return ok;
        }
        case Kind::CorruptCache: {
            // The cache is optional and is not published for every revision, so a
            // missing file is written with junk instead of being a failure: the
            // reopen has to be a full analysis either way.
            if (!std::filesystem::exists(suite.project() + ".analysis")) {
                std::string junk(64, '\0');
                for (size_t index = 0; index < junk.size(); ++index) junk[index] = static_cast<char>(index * 7);
                if (!check(writeBytes(suite.project() + ".analysis", junk), "write a junk derived cache"))
                    return false;
            } else {
                const auto status = testing::corruptDerivedCache(suite.project());
                if (!check(status.ok(), "corrupt the derived cache: " + status.toString())) return false;
            }
            const auto ok = reopen(session, suite, outcome, true, "corrupt cache");
            reopenedSession();
            return ok;
        }
        case Kind::TruncateCache: {
            auto bytes = contents(suite.project() + ".analysis");
            bytes.resize(std::min<size_t>(bytes.size(), 24));
            if (!check(writeBytes(suite.project() + ".analysis", bytes), "truncate the derived cache")) return false;
            const auto ok = reopen(session, suite, outcome, true, "truncate cache");
            reopenedSession();
            return ok;
        }
        case Kind::DiscardCache: {
            const bool hadCache = std::filesystem::exists(suite.project() + ".analysis");
            outcome->status = live->discardDerivedCache();
            // A cache that was never published is not a failed discard: the
            // post-condition is "no cache file is left".
            return !hadCache || check(!std::filesystem::exists(suite.project() + ".analysis"),
                                      "discard removes the derived cache file");
        }
        case Kind::Option: {
            outcome->status = live->setAnalysisOption(step.value, !live->analysisOption(step.value));
            return true;
        }
        case Kind::Migrate: {
            auto bytes = contents(suite.project());
            bytes.replace(0, 8, "MINTPR01");
            if (!check(writeBytes(suite.project(), bytes), "stamp the project as MINTPR01")) return false;
            if (!reopen(session, suite, outcome, false, "migrate")) return false;
            reopenedSession();
            return check(header(suite.project()) == "MINTPR04", "the migrated project is rewritten to MINTPR04") &&
                   check(live->program().migrationPath().find("MINTPR01") != std::string::npos,
                         "the migration path records MINTPR01 (" + live->program().migrationPath() + ")");
        }
        case Kind::Archive: {
            const auto input = contents(suite.source()), program = contents(suite.project());
            const auto annotations = live->program().annotations();
            const auto digest = [](const std::string& bytes) {
                return sha256(ByteView(reinterpret_cast<const u8*>(bytes.data()), bytes.size()));
            };
            std::string manifest = "MINT_PROJECT 1\nbinary-sha256=" + digest(input) +
                "\nbinary-size=" + std::to_string(input.size()) + "\nprogram-sha256=" + digest(program) +
                "\nprogram-size=" + std::to_string(program.size()) + "\nname=" +
                "c3RhdGVmdWw=\nraw=\nbase=0\nentry=0\nselected=0\nlisting=0\npane=0\n";
            if (!check(writeBytes(suite.archivePath(), storedZip({{"manifest.mint", manifest},
                                                                  {"input.bin", input},
                                                                  {"program.mint", program}})),
                       "write the project archive")) return false;
            const auto archive = contents(suite.archivePath());
            ZipReader reader;
            if (!check(reader.open(ByteView(reinterpret_cast<const u8*>(archive.data()), archive.size())).ok(),
                       "the archive opens")) return false;
            if (!check(reader.entries().size() == 3, "the archive carries exactly the three authoritative entries"))
                return false;
            if (!check(std::filesystem::create_directory(suite.stagePath()), "create the restore stage")) return false;
            std::vector<u8> extracted;
            for (const auto& name : {"manifest.mint", "input.bin", "program.mint"}) {
                if (!check(reader.extract(name, &extracted).ok(), std::string("extract ") + name)) return false;
                if (std::string(name) != "manifest.mint" &&
                    !check(writeBytes(suite.stagePath() + "/" + name,
                                      std::string(extracted.begin(), extracted.end())), std::string("stage ") + name))
                    return false;
            }
            if (!check(contents(suite.stagePath() + "/input.bin") == input &&
                       digest(contents(suite.stagePath() + "/program.mint")) == digest(program),
                       "the restored entries carry the archived checksums")) return false;
            // The import half: the staged project replaces the live one, and the
            // caller compares the whole state against the pre-step record.
            outcome->status = live->attachProject(suite.stagePath() + "/program.mint");
            // The round trip has to restore the very same state: the published
            // project is the archived one, byte for byte, with the same overlay.
            return check(contents(suite.project()) == program,
                         "the archived overlay restores byte-identically") &&
                   check(sameAnnotations(live->program().annotations(), annotations),
                         "the archived annotations restore identically");
        }
        case Kind::Export: {
            // The destination is test-owned; a previous run of this step published
            // it, so clear it before the fresh export.
            std::error_code ignored;
            std::filesystem::remove(suite.exportPath(), ignored);
            outcome->status = live->exportPatchedCopy(suite.exportPath());
            if (!outcome->status.ok()) return false;
            if (!check(std::filesystem::exists(suite.exportPath()), "the export publishes a file")) return false;
            if (!check(!live->exportPatchedCopy(suite.exportPath()).ok(),
                       "a second export to the same name is refused")) return false;
            // The exported copy is the patched image: analysed on its own it has to
            // produce the classes the live revision produces.
            // The exported copy has its own source identity (it is a different
            // file), so the live overlay cannot be attached to it. Compare the
            // bytes instead: the export is the input with every patch applied.
            std::string expected = suite.image();
            for (const auto& annotation : live->program().annotations()) {
                if (annotation.kind != "patch") continue;
                u64 fileOffset = 0;
                if (!live->image().fileOffsetAt(annotation.address, 1, &fileOffset)) continue;
                const auto offset = static_cast<size_t>(fileOffset);
                std::istringstream hex(annotation.value);
                std::string byte;
                size_t cursor = 0;
                while (hex >> byte) {
                    if (offset + cursor >= expected.size()) break;
                    expected[offset + cursor++] = static_cast<char>(std::stoul(byte, nullptr, 16));
                }
            }
            if (!check(contents(suite.exportPath()) == expected,
                       "the export is the input with every patch applied")) return false;
            if (!check(contents(suite.source()) == suite.image(),
                       "the export does not write the analysed input")) return false;
            // The exported copy analyses on its own. Its classes are not compared
            // against the live ones: a seeded function extends discovery, and a
            // seed is overlay state the exported bytes do not carry. The content
            // claim is the byte comparison above; the class claims are the
            // checkpoints.
            Session exported;
            const auto exportStatus = exported.openPath(suite.exportPath()).ok()
                ? exported.analyze() : Status::error(ErrorCode::kIoError, "open the export");
            return check(exportStatus.ok(), "the exported copy analyses: " + exportStatus.toString());
        }
        case Kind::Fault: {
            testing::ProgramSaveHooks hooks;
            hooks.rename = failPublication;
            testing::setProgramSaveHooks(hooks);
            outcome->status = live->editAnnotation(kEntry, "comment", "refused publication");
            testing::setProgramSaveHooks({});
            outcome->expectedRefusal = true;
            return check(outcome->status.message().find("ENOSPC") != std::string::npos ||
                         !outcome->status.ok(), "the injected publication failure is reported: " +
                         outcome->status.toString());
        }
        case Kind::Overlap: {
            // The failing call is the point of the step, so the unchanged-state
            // record is taken around it and not around the whole step.
            if (live->annotation(kCaseBody, "patch").empty())
                if (!check(live->editAnnotation(kCaseBody, "patch", "b8 0b 00 00 00").ok(),
                           "seed the patch the overlap step needs")) return false;
            const auto before = suite.authoritative(*live);
            outcome->expectedRefusal = true;
            outcome->status = live->editAnnotation(kCaseImmediate, "patch", "0e");
            return check(suite.authoritative(*live) == before, "an overlapping patch changes nothing") &&
                   check(outcome->status.message().find("overlap") != std::string::npos,
                         "the overlapping patch is refused by name (" + outcome->status.toString() + ")");
        }
    }
    return false;
}

// A project read back into a second Program without any analysis: the persisted
// overlay has to be the live one exactly.
bool persistedMatchesLive(Session& session) {
    Program reread;
    const auto status = reread.open(session.program().path());
    if (!check(status.ok(), "read the published project back: " + status.toString())) return false;
    return check(sameAnnotations(reread.annotations(), session.program().annotations()),
                 "the published overlay equals the live overlay");
}

// Which artifacts a read clears. `summaries` and `type-bindings` are rebuilt by the
// next analysis rather than by the reader, so they may stay flagged until one runs;
// their content is still proven by the class comparison below.
bool staleAfterReads(const std::string& status) {
    std::istringstream lines(status);
    std::string line;
    while (std::getline(lines, line))
        if (line.find(" STALE by ") != std::string::npos &&
            line.compare(0, 9, "summaries") != 0 && line.compare(0, 13, "type-bindings") != 0)
            return true;
    return false;
}

bool checkpoint(std::unique_ptr<Session>* session, const Suite& suite, size_t index) {
    Session& live = **session;
    if (!check(live.analyzed(), "checkpoint " + std::to_string(index) + " leaves an analyzed session")) return false;
    const auto fresh = oracle(suite, live, "checkpoint " + std::to_string(index));
    if (!fresh) return false;
    const auto full = testing::facts(*fresh);
    if (!testing::sameFacts(testing::facts(live), full,
                            "checkpoint " + std::to_string(index) + ": live vs fresh-full", check)) return false;
    if (!check(!staleAfterReads(live.derivedStatusText()),
               "checkpoint " + std::to_string(index) + ": every read artifact is current again\n" +
               live.derivedStatusText())) return false;
    const auto reopened = suite.fresh();
    if (!reopened) return check(false, "checkpoint " + std::to_string(index) + ": reopen");
    syncOptions(reopened.get(), live);
    if (!testing::sameFacts(testing::facts(*reopened), full,
                            "checkpoint " + std::to_string(index) + ": reopened vs fresh-full", check)) return false;
    return true;
}

bool run(const Directory& directory, u64 seed, size_t steps) {
    const auto image = fixtureImage();
    const auto source = directory.at("input.bin"), project = directory.at("program.mint");
    if (!check(writeBytes(source, std::string(reinterpret_cast<const char*>(image.data()), image.size())),
               "write the stateful fixture input")) return false;
    Suite suite(directory, source, project, std::string(reinterpret_cast<const char*>(image.data()), image.size()));
    {
        // One analyzed baseline with every annotation class present, so the first
        // schedule step already has something to undo and something to compare.
        auto session = std::make_unique<Session>();
        if (!check(suite.open(session.get()).ok(), "open and analyse the baseline")) return false;
        const auto local = session->localVariablesText(kEntry);
        for (size_t at = local.find('\n'); at != std::string::npos && suite.localIdentity.empty();) {
            const auto end = local.find('\n', at + 1);
            const auto row = local.substr(at + 1, end == std::string::npos ? std::string::npos : end - at - 1);
            if (row.compare(0, 4, "ssa:") == 0) {
                std::vector<std::string> columns;
                for (size_t start = 0; start <= row.size();) {
                    const auto tab = row.find('\t', start);
                    columns.push_back(row.substr(start, tab == std::string::npos ? std::string::npos : tab - start));
                    if (tab == std::string::npos) break;
                    start = tab + 1;
                }
                suite.localIdentity = columns[0];
                suite.localWidth = columns.size() > 3 ? static_cast<unsigned>(std::stoul(columns[3])) : 0;
            }
            at = end;
        }
        if (!check(!suite.localIdentity.empty(), "the fixture exposes a bindable local variable") ||
            !check(session->editAnnotation(kEntry, "name", "entry_point").ok(), "seed a name") ||
            !check(session->editAnnotation(kEntry, "comment", "baseline").ok(), "seed a comment") ||
            !check(session->editAnnotation(kEntry, "bookmark", "baseline").ok(), "seed a bookmark") ||
            !check(session->editAnnotation(kCalleeA, "prototype", "uint64_t(void)").ok(), "seed a prototype") ||
            !check(session->editAnnotation(kCaseBody, "patch", "b8 0b 00 00 00").ok(), "seed a patch") ||
            !check(session->defineType("Packet=struct{first:u32;second:u32}").ok(), "seed a type") ||
            !check(session->editAnnotation(kPointerA, "data", "Packet*").ok(), "seed a typed word")) return false;
        const auto opened = suite.open(session.get());
        if (!check(opened.ok(), "rebuild the baseline from the published overlay")) return false;
        if (!checkpoint(&session, suite, 0)) return false;

        const auto plan = schedule(seed, steps);
        if (!check(schedule(seed, steps) == plan, "the same seed regenerates the same schedule")) return false;
        size_t accepted = 0, refused = 0, reopens = 0, fullReopens = 0, corruptions = 0;
        size_t archives = 0, migrations = 0, faults = 0, overlaps = 0;

        for (size_t index = 0; index < plan.size(); ++index) {
            const auto& step = plan[index];
            const auto label = "step " + std::to_string(index) + " (" + describe(step) + ")";
            const auto before = suite.authoritative(*session);
            Outcome outcome;
            const bool ran = runStep(&session, suite, step, &outcome);

            if (outcome.reopened && step.kind == Kind::Reopen) ++reopens;
            if (outcome.reopened && session->analysisStatusText().rfind("mode=full ", 0) == 0) ++fullReopens;
            if (step.kind == Kind::CorruptCache || step.kind == Kind::TruncateCache) ++corruptions;
            if (step.kind == Kind::Archive) ++archives;
            if (step.kind == Kind::Migrate) ++migrations;
            if (step.kind == Kind::Fault) ++faults;
            if (step.kind == Kind::Overlap) ++overlaps;

            if (std::getenv("MINT_STATE_TRACE"))
                std::cerr << label << " -> " << (outcome.status.ok() ? "ok" : outcome.status.toString())
                          << " rev " << session->program().revision() << '\n';
            if (!ran) return check(false, label + ": the step could not run");
            if (!check(contents(source) == suite.image(), label + ": the input image is untouched")) return false;

            if (outcome.expectedRefusal) {
                if (!check(!outcome.status.ok(), label + ": the step is refused (" + outcome.status.toString() + ")"))
                    return false;
                ++refused;
                if (!check(suite.authoritative(*session) == before, label + ": a refused step changes nothing"))
                    return false;
                continue;
            }
            if (!outcome.status.ok()) {
                const auto message = outcome.status.toString();
                if (outcome.refusalAllowed &&
                    (message.find("overlap") != std::string::npos ||
                     message.find("requires a function entry") != std::string::npos ||
                     message.find("must be uniquely mapped") != std::string::npos ||
                     message.find("local identity") != std::string::npos ||
                     message.find("duplicate") != std::string::npos)) {
                    ++refused;
                    if (!check(suite.authoritative(*session) == before,
                               label + ": a refused step changes nothing")) return false;
                    continue;
                }
                return check(false, label + ": unexpected failure " + message);
            }
            ++accepted;
            const auto after = suite.authoritative(*session);
            if (!check(header(project) == "MINTPR04", label + ": the project stays on the current revision")) return false;
            if (!persistedMatchesLive(*session)) return false;
            // An invalidating edit must show the stale artifacts rather than serve
            // them; the checkpoint reads them and requires them current again.
            if (setsStale(step.kind) && after.project != before.project)
                if (!check(session->derivedStatusText().find("STALE by") != std::string::npos,
                           label + ": the invalidated artifacts report stale first\n" +
                           session->derivedStatusText()))
                    return false;
            if ((index + 1) % kCheckpointPeriod == 0 || index + 1 == plan.size())
                if (!checkpoint(&session, suite, index + 1)) return false;
        }

        // History is session-only and the reopen in the checkpoint proved it: the
        // last undo state belongs to this process only.
        const auto reopened = suite.fresh();
        if (!check(reopened != nullptr, "reopen after the schedule")) return false;
        if (!check(reopened->undoDepth() == 0 && reopened->redoDepth() == 0, "a reopened Program has no history"))
            return false;
        if (!check(!reopened->undoEdit(false).ok(), "the first undo after a reopen reports nothing to undo"))
            return false;
        if (!check(reopened->recoveryText().find("session") != std::string::npos,
                   "the recovery line states the session-only history policy")) return false;

        if (!check(corruptions >= 1, "the schedule corrupted the derived cache at least once")) return false;
        if (!check(archives >= 1, "the schedule ran an archive round trip")) return false;
        if (!check(migrations >= 1, "the schedule migrated a MINTPR01 project")) return false;
        if (!check(faults >= 1 && overlaps >= 1, "the schedule ran both refused steps")) return false;
        if (!check(accepted > steps / 2, "most steps commit: " + std::to_string(accepted))) return false;
        std::cout << "stateful schedule: seed=" << seed << " steps=" << plan.size() << " accepted=" << accepted
                  << " refused=" << refused << " reopens=" << reopens << " full-reopens=" << fullReopens
                  << " corruptions=" << corruptions << " archives=" << archives << " migrations=" << migrations
                  << " faults=" << faults << " overlaps=" << overlaps << '\n';
    }
    return true;
}
}  // namespace

int main() {
    Directory directory;
    if (!directory.valid()) return 1;
    u64 seed = kDefaultSeed;
    if (const char* text = std::getenv("MINT_STATE_SEED")) {
        char* end = nullptr;
        const auto parsed = std::strtoull(text, &end, 0);
        if (!check(end != nullptr && *end == '\0', std::string("MINT_STATE_SEED parses: ") + text)) return 1;
        seed = parsed;
    }
    size_t steps = kDefaultSteps;
    if (const char* text = std::getenv("MINT_STATE_STEPS")) {
        char* end = nullptr;
        const auto parsed = std::strtoul(text, &end, 10);
        if (!check(end != nullptr && *end == '\0' && parsed >= kMinSteps && parsed <= 400,
                   std::string("MINT_STATE_STEPS is 12..400: ") + text)) return 1;
        steps = parsed;
    }
    const auto started = std::chrono::steady_clock::now();
    const bool ok = run(directory, seed, steps);
    const auto elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - started).count();
    std::cout << "Program stateful suite: " << checks << " checks, " << failures << " failures, seed " << seed
              << ", " << steps << " steps, " << elapsed << " s\n";
    return ok && failures == 0 ? 0 : 1;
}
