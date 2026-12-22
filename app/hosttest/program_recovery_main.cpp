#include "mint/session.h"
#include "mint/analysis/invalidation.h"
#include "program_save_test_hook.h"
#include "program_fresh_oracle.h"
#include "project_io_test_hook.h"
#include "session_edit_test_hook.h"

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <map>
#include <sys/wait.h>
#include <unistd.h>

using namespace mint;

namespace {
constexpr Address kEntry = 0x1000;
constexpr const char* kPatched = "20 01 80 d2";
constexpr const char* kUncommitted = "60 01 80 d2";

void require(bool value, const std::string& message) {
    if (!value) {
        std::cerr << "Program recovery: " << message << '\n';
        std::exit(1);
    }
}
void okay(const Status& status, const std::string& stage) {
    require(status.ok(), stage + ": " + status.toString());
}

class Fixture {
public:
    Fixture() {
        auto temporary = (std::filesystem::temp_directory_path() / "mint-recovery-XXXXXX").string();
        require(mkdtemp(temporary.data()) != nullptr, "create a private fixture directory");
        directory = temporary;
        source = directory / "source.bin";
        program = directory / "program.mint";
        cache = directory / "program.mint.analysis";
        write(source, {0xe0, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6});
    }
    ~Fixture() {
        std::error_code error;
        std::filesystem::remove_all(directory, error);
    }
    static std::string read(const std::filesystem::path& path) {
        std::ifstream stream(path, std::ios::binary);
        require(stream.is_open(), "read " + path.filename().string());
        return {std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
    }
    static void write(const std::filesystem::path& path, std::initializer_list<unsigned char> bytes) {
        std::ofstream stream(path, std::ios::binary | std::ios::trunc);
        for (const auto byte : bytes) stream.put(static_cast<char>(byte));
        stream.close();
        require(!stream.fail(), "write " + path.filename().string());
    }
    static void write(const std::filesystem::path& path, const std::string& bytes) {
        std::ofstream stream(path, std::ios::binary | std::ios::trunc);
        stream.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
        stream.close();
        require(!stream.fail(), "write " + path.filename().string());
    }
    void attach(Session& session, const std::filesystem::path& path, bool full = false) const {
        okay(session.openRawPath(source.string(), Arch::kAArch64, kEntry, kEntry), "open fixture input");
        okay(session.attachProject(path.string()), "attach fixture Program");
        okay(full ? session.reanalyze() : session.analyze(), "read fixture analysis");
    }
    size_t pendingTransactions() const {
        size_t count = 0;
        for (const auto& item : std::filesystem::directory_iterator(directory))
            if (item.path().filename().string().rfind("program.mint.tmp.", 0) == 0) ++count;
        return count;
    }
    std::filesystem::path directory, source, program, cache;
};

struct Snapshot {
    std::string pseudoC, ir, cfg, references, types;

    bool operator==(const Snapshot& other) const {
        return pseudoC == other.pseudoC && ir == other.ir && cfg == other.cfg &&
               references == other.references && types == other.types;
    }
};

Snapshot snapshot(Session& session) {
    return {session.decompiledCFor(kEntry), session.irTextFor(kEntry),
            session.cfgTextFor(kEntry), session.referencesText(kEntry),
            session.program().types().serialize()};
}

int writeAttempts = 0;
ssize_t failAfterPartialWrite(int fd, const void* data, size_t size) {
    if (++writeAttempts == 1) return ::write(fd, data, std::min(size, size_t{7}));
    errno = ENOSPC;
    return -1;
}

int failTemporarySync(int) {
    errno = ENOSPC;
    return -1;
}

int failPublication(const char*, const char*) {
    errno = ENOSPC;
    return -1;
}

enum class FailurePoint { Write, Sync, Rename };

template <typename Operation>
void outOfSpace(Session& session, const Fixture& fixture, Operation operation,
                FailurePoint point = FailurePoint::Write) {
    const auto bytes = Fixture::read(fixture.program);
    const auto before = snapshot(session);
    const auto revision = session.program().revision();
    const auto patch = session.annotation(kEntry, "patch");
    writeAttempts = 0;
    testing::ProgramSaveHooks hooks;
    const char* stage = nullptr;
    switch (point) {
        case FailurePoint::Write: hooks.write = failAfterPartialWrite; stage = "write temporary file"; break;
        case FailurePoint::Sync: hooks.syncTemporary = failTemporarySync; stage = "sync temporary file"; break;
        case FailurePoint::Rename: hooks.rename = failPublication; stage = "publish project"; break;
    }
    testing::setProgramSaveHooks(hooks);
    const auto status = operation();
    testing::setProgramSaveHooks({});
    require(status.code() == ErrorCode::kIoError && (point != FailurePoint::Write || writeAttempts == 2) &&
            status.message().find(stage) != std::string::npos &&
            status.message().find(std::strerror(ENOSPC)) != std::string::npos,
            std::string("ENOSPC gives an actionable failure at ") + stage);
    require(Fixture::read(fixture.program) == bytes && fixture.pendingTransactions() == 0,
            "ENOSPC leaves the committed file intact and removes the partial temporary file");
    require(session.program().revision() == revision && session.annotation(kEntry, "patch") == patch &&
            snapshot(session) == before, "ENOSPC leaves the live model and all derived views intact");
}

void reopenWithWriteFailure(const Fixture& fixture, Session& session) {
    const auto committed = Fixture::read(fixture.program);
    const auto pending = fixture.pendingTransactions();
    writeAttempts = 0;
    testing::setProgramSaveHooks({failAfterPartialWrite});
    fixture.attach(session, fixture.program);
    testing::setProgramSaveHooks({});
    require(writeAttempts == 0 && Fixture::read(fixture.program) == committed &&
            fixture.pendingTransactions() == pending,
            "opening the current bound Program never attempts an authoritative write");
}

void copyWithVersion(const std::filesystem::path& source, const std::filesystem::path& destination,
                     const char* magic) {
    std::filesystem::copy_file(source, destination, std::filesystem::copy_options::overwrite_existing);
    std::fstream file(destination, std::ios::binary | std::ios::in | std::ios::out);
    file.write(magic, 8);
    file.close();
    require(!file.fail(), std::string("prepare test-owned Program header ") + magic);
}

void bindingAndUpgradeStillWrite(const Fixture& fixture, const Snapshot& patched) {
    const auto legacy = fixture.directory / "legacy.mint";
    copyWithVersion(fixture.program, legacy, "MINTPR03");
    const auto legacyBytes = Fixture::read(legacy);
    const auto unbound = fixture.directory / "unbound.mint";
    Fixture::write(unbound, {'M','I','N','T','P','R','0','4',0,0,0,0});
    const auto unboundBytes = Fixture::read(unbound);

    Session initial;
    okay(initial.openRawPath(fixture.source.string(), Arch::kAArch64, kEntry, kEntry), "open binding input");
    for (const auto& filePath : {legacy, unbound, fixture.directory / "new.mint"}) {
        writeAttempts = 0;
        testing::setProgramSaveHooks({failAfterPartialWrite});
        const auto status = initial.attachProject(filePath.string());
        testing::setProgramSaveHooks({});
        require(status.code() == ErrorCode::kIoError && writeAttempts == 2,
                "legacy migration and first source binding still require a durable write");
    }
    require(Fixture::read(legacy) == legacyBytes && Fixture::read(unbound) == unboundBytes &&
            !std::filesystem::exists(fixture.directory / "new.mint"),
            "failed upgrades and bindings leave all previous Program files intact");
    for (const char* magic : {"MINTPR01", "MINTPR02", "MINTPR03"}) {
        copyWithVersion(fixture.program, legacy, magic);
        fixture.attach(initial, legacy);
        const auto same = snapshot(initial) == patched;
        const auto annotations = initial.annotation(kEntry, "prototype") == "uint64_t(void)" &&
                                 initial.annotation(kEntry, "comment") == "acknowledged comment" &&
                                 initial.annotation(kEntry, "patch") == kPatched;
        if (!same && std::string(magic) == "MINTPR01") {
            std::cerr << "ir: " << initial.irTextFor(kEntry) << "\nexpected: " << patched.ir << "\n";
            std::cerr << "types: " << initial.program().types().serialize().substr(0, 200) << "\n";
        }
        require(Fixture::read(legacy).rfind("MINTPR04", 0) == 0 && same && annotations,
                std::string("migration preserves metadata and analysis for ") + magic +
                    (same ? "" : " (analysis differs)") + (annotations ? "" : " (annotations differ)"));
    }
    fixture.attach(initial, unbound);
    require(Fixture::read(unbound) != unboundBytes && !initial.program().get(0, "source").empty(),
            "retrying an unbound Program establishes its source identity");
}

void rejectWithoutRewriting(const Fixture& fixture, Session& session) {
    const auto unbound = fixture.directory / "incompatible-unbound.mint";
    Program standalone;
    okay(standalone.open(unbound.string()), "open standalone Program fixture");
    okay(standalone.edit(0x2000, "comment", "valid only in a different raw mapping"),
         "write standalone edit outside the current image");
    const auto rejected = fixture.directory / "invalid-program.mint";
    const auto active = snapshot(session);
    const auto revision = session.program().revision();
    const auto activeBytes = Fixture::read(fixture.program);
    for (const char* magic : {"MINTPR01", "MINTPR02", "MINTPR03", "MINTPR04", "MINTPR05"}) {
        copyWithVersion(unbound, rejected, magic);
        const auto original = Fixture::read(rejected);
        const auto status = session.attachProject(rejected.string());
        require(status.code() == ErrorCode::kBadFormat, std::string("reject incompatible Program ") + magic);
        require(Fixture::read(rejected) == original && !std::filesystem::exists(rejected.string() + ".analysis"),
                std::string("rejected reopen preserves bytes and cache absence for ") + magic);
        require(session.analyzed() && session.program().path() == fixture.program.string() &&
                    session.program().revision() == revision && snapshot(session) == active &&
                    Fixture::read(fixture.program) == activeBytes,
                std::string("rejected reopen preserves the active Program after ") + magic);
    }
}

void replacingProgramRebuildsPrototypeEvidence(const Fixture& fixture) {
    Session switched;
    fixture.attach(switched, fixture.program);
    const auto before = switched.interproceduralText();
    require(before.find("ABI argument 0") == std::string::npos, "original Program declares no arguments");

    const auto alternate = fixture.directory / "other-prototype.mint";
    Session oracle;
    fixture.attach(oracle, alternate, true);
    okay(oracle.editAnnotation(kEntry, "prototype", "uint64_t(uint32_t counter)"),
         "commit an alternate Program prototype");
    const auto expected = oracle.interproceduralText();
    require(expected.find("ABI argument 0") != std::string::npos && expected != before,
            "fresh analysis confirms the alternate prototype evidence");

    okay(switched.attachProject(alternate.string()), "switch the same analyzed Session to the alternate Program");
    require(switched.interproceduralText() == expected, "switching Programs clears obsolete prototype evidence");
}

void abruptExit() {
    if (kill(getpid(), SIGKILL) != 0) _exit(2);
    _exit(3);
}

enum class DeathPoint { BeforeRename, AfterRename, AfterAcknowledgement };

void runKilledChild(const Fixture& fixture, DeathPoint point) {
    const auto child = fork();
    require(child >= 0, "fork an owned test worker");
    if (child == 0) {
        Session session;
        fixture.attach(session, fixture.program);
        if (point == DeathPoint::AfterAcknowledgement) {
            okay(session.editAnnotation(kEntry, "bookmark", "acknowledged before death"), "commit child bookmark");
            abruptExit();
        }
        testing::ProgramSaveHooks hooks;
        if (point == DeathPoint::BeforeRename) {
            hooks.beforeRename = abruptExit;
            testing::setProgramSaveHooks(hooks);
            session.editAnnotation(kEntry, "patch", kUncommitted);
        } else {
            hooks.afterRename = abruptExit;
            testing::setProgramSaveHooks(hooks);
            session.editAnnotation(kEntry, "bookmark", "published before acknowledgement");
        }
        _exit(4);
    }
    int status = 0;
    pid_t waited;
    do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
    require(waited == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
            "worker actually died at the requested transaction boundary");
}
// ---- STATE-01: edit transaction boundary -----------------------------------
//
// An edit commits the authoritative overlay first and publishes the derived
// revision (image, discovery, references, pseudo-C, cache) after it. Faults are
// injected into that second half because it is the half a caller can still
// lose. The required outcome is the previous revision, whole: same project
// bytes, same annotations, same revision, same views, working analysis. The
// forbidden outcome is the mixture — a persisted annotation next to views that
// still describe the previous bytes.

struct Authoritative {
    std::string project, source, cache, analysis;
    std::vector<ProgramAnnotation> annotations;
    u64 revision = 0;
};

Authoritative authoritative(Session& session, const std::filesystem::path& project,
                            const std::filesystem::path& source) {
    const auto cache = project.string() + ".analysis";
    return {Fixture::read(project), Fixture::read(source),
            std::filesystem::exists(cache) ? Fixture::read(cache) : std::string{},
            mint::testing::analysisSnapshot(session), session.program().annotations(),
            session.program().revision()};
}

bool sameAnnotations(const std::vector<ProgramAnnotation>& left,
                     const std::vector<ProgramAnnotation>& right) {
    return left.size() == right.size() && std::equal(left.begin(), left.end(), right.begin(),
        [](const auto& a, const auto& b) {
            return a.address == b.address && a.kind == b.kind && a.value == b.value;
        });
}

// The persisted file is the only revision another process sees, so it has to be
// the live one. A file at an earlier or later revision is the mixture.
void requirePersistedMatchesLive(Session& session, const std::filesystem::path& project) {
    Program persisted;
    okay(persisted.open(project.string()), "decode the persisted revision");
    require(sameAnnotations(persisted.annotations(), session.program().annotations()),
            "the persisted revision equals the live revision");
}

// `revision` is session-local and restarts when the Program instance is
// replaced, which an import always does. A rolled-back import must still be
// indistinguishable from the previous state in every stored fact.
void requireUnchanged(Session& session, const std::filesystem::path& project,
                      const std::filesystem::path& source, const Authoritative& before,
                      const std::string& stage, bool sameRevision = true) {
    require(Fixture::read(project) == before.project, stage + " leaves the persisted revision intact");
    require(Fixture::read(source) == before.source, stage + " leaves the input bytes intact");
    require(sameAnnotations(session.program().annotations(), before.annotations) &&
                (!sameRevision || session.program().revision() == before.revision),
            stage + " restores the previous annotations and revision");
    require(mint::testing::analysisSnapshot(session) == before.analysis,
            stage + " restores the previous analysis");
    require(session.analyzed(), stage + " leaves the session analyzed");
    requirePersistedMatchesLive(session, project);
    // Recomputing the previous revision legitimately republishes its cache, so
    // the proof is not stored bytes but where a reopen lands: a cache of the
    // abandoned revision would show up as a different analysis here.
    Session reopened;
    okay(reopened.openRawPath(source.string(), Arch::kAArch64, kEntry, kEntry), stage + " reopen input");
    okay(reopened.attachProject(project.string()), stage + " reopen project");
    okay(reopened.analyze(), stage + " reopen analysis");
    require(mint::testing::analysisSnapshot(reopened) == before.analysis,
            stage + " reopens at the previous analysis");
}

decltype(auto) failRefresh() {
    return [](const std::string&) { return false; };
}
decltype(auto) failImport() {
    return [](const char*) { return false; };
}

void injectedPublicationFailure(const Fixture& fixture) {
    Session session;
    fixture.attach(session, fixture.program);
    okay(session.editAnnotation(kEntry, "comment", "committed before injection"), "seed a comment");
    okay(session.editAnnotation(kEntry, "patch", kPatched), "seed a committed patch");

    // A structural edit is the widest transaction: new bytes, new image, full
    // rediscovery. Failing its publication must not leave the patch behind.
    auto before = authoritative(session, fixture.program, fixture.source);
    testing::setSessionEditHooks({failRefresh()});
    auto status = session.editAnnotation(kEntry, "patch", kUncommitted);
    testing::setSessionEditHooks({});
    require(status.code() == ErrorCode::kInternalError &&
                status.message().find("injected derived publication failure at edit") != std::string::npos &&
                status.message().find("edit rolled back, previous revision preserved") != std::string::npos,
            "a failed derived publication is reported as a rolled-back edit");
    requireUnchanged(session, fixture.program, fixture.source, before, "failed publication");
    require(session.irTextFor(kEntry).find("9:8") != std::string::npos,
            "the rolled-back patch is gone from the effective instruction");
    require(session.program().get(kEntry, "patch") == kPatched,
            "the rolled-back revision keeps the previous patch");
    // The boundary must leave a usable transaction, not a poisoned session.
    okay(session.editAnnotation(kEntry, "patch", kUncommitted), "retry the rolled-back patch");
    const auto retried = mint::testing::analysisSnapshot(session);
    require(session.irTextFor(kEntry) != before.analysis && retried != before.analysis,
            "the retried patch takes effect");

    // Same boundary for history navigation: a failed undo must come back with
    // the patch still applied and the undo still available.
    before = authoritative(session, fixture.program, fixture.source);
    testing::setSessionEditHooks({failRefresh()});
    status = session.undoEdit(false);
    testing::setSessionEditHooks({});
    require(status.message().find("injected derived publication failure at undo") != std::string::npos &&
                status.message().find("rolled back") != std::string::npos,
            "a failed undo publication is reported as rolled back");
    requireUnchanged(session, fixture.program, fixture.source, before, "failed undo");
    okay(session.undoEdit(false), "retry the rolled-back undo");
    require(session.annotation(kEntry, "patch") == kPatched, "the retried undo restores the previous patch");

    // A failed redo must leave the redo available rather than consume it.
    before = authoritative(session, fixture.program, fixture.source);
    testing::setSessionEditHooks({failRefresh()});
    status = session.undoEdit(true);
    testing::setSessionEditHooks({});
    require(status.message().find("injected derived publication failure at redo") != std::string::npos &&
                status.message().find("rolled back") != std::string::npos,
            "a failed redo publication is reported as rolled back");
    requireUnchanged(session, fixture.program, fixture.source, before, "failed redo");
    okay(session.undoEdit(true), "retry the rolled-back redo");
    require(session.program().get(kEntry, "patch") == kUncommitted && retried == mint::testing::analysisSnapshot(session),
            "the retried redo republishes the reverted patch");

    // Metadata edits do not touch discovery; the rollback must not either.
    before = authoritative(session, fixture.program, fixture.source);
    testing::setSessionEditHooks({failRefresh()});
    status = session.editAnnotation(kEntry, "comment", "abandoned comment");
    testing::setSessionEditHooks({});
    requireUnchanged(session, fixture.program, fixture.source, before, "failed metadata edit");
    require(session.annotation(kEntry, "comment") == "committed before injection",
            "the rolled-back comment is gone");
    okay(session.editAnnotation(kEntry, "comment", "committed after injection"), "retry the rolled-back comment");
    okay(mint::testing::matchesFreshAnalysis(session, fixture.program.string(),
        [&](Session& fresh) -> Status { fixture.attach(fresh, fixture.program); return Status::success(); }),
        "the recovered session still equals a clean analysis");
}

// A derived cache is published by rename, so a crash or a short write can leave
// a complete old file, a truncated new one, a checksum-only damage, or a
// leftover temporary. None of those may be adopted as the current revision.
void partialCachePublication(const Fixture& fixture) {
    const auto project = fixture.directory / "cache.mint";
    const auto cache = std::filesystem::path(project.string() + ".analysis");
    std::filesystem::copy_file(fixture.program, project);
    Session session;
    fixture.attach(session, project);
    okay(session.editAnnotation(kEntry, "patch", kPatched), "warm the derived cache");
    require(std::filesystem::exists(cache), "the warm edit published a derived cache");
    const auto good = Fixture::read(cache);
    const auto committed = Fixture::read(project);
    const auto live = mint::testing::analysisSnapshot(session);
    require(good.size() > 128, "the warmed cache has a payload to damage");

    auto expectMiss = [&](const std::string& label, const std::string& diagnostic) {
        Session reopened;
        fixture.attach(reopened, project);
        require(reopened.analysisStatusText().find(diagnostic) != std::string::npos,
                label + " is refused with '" + diagnostic + "'");
        require(reopened.analysisStatusText().find("mode=full") == 0,
                label + " falls back to full discovery");
        require(mint::testing::analysisSnapshot(reopened) == live,
                label + " leaves the analysis equal to the committed revision");
        require(reopened.annotation(kEntry, "patch") == kPatched && Fixture::read(project) == committed,
                label + " never touches the authoritative overlay");
    };

    // Truncated publication, as a short write or a death mid-write leaves it.
    Fixture::write(cache, good.substr(0, good.size() - 64));
    expectMiss("a truncated payload", "payload size disagrees with file length");
    Session repaired;
    fixture.attach(repaired, project);
    require(repaired.analysisStatusText().find("mode=restored") == 0 &&
                mint::testing::analysisSnapshot(repaired) == live,
            "the refused truncated cache is republished for the same revision");

    // Complete length, one damaged byte, as a torn write with a reused size.
    auto damaged = good;
    damaged[damaged.size() / 2] = static_cast<char>(damaged[damaged.size() / 2] ^ 0x40);
    Fixture::write(cache, damaged);
    expectMiss("a checksum mismatch", "checksum mismatch");

    // A leftover temporary is not a published cache.
    Fixture::write(fixture.directory / "cache.mint.analysis.tmp.XXXXXX", std::string("left"));
    Session temporary;
    fixture.attach(temporary, project);
    require(temporary.analysisStatusText().find("mode=restored") == 0,
            "a leftover publication temporary is ignored and the published cache is used");
    require(mint::testing::analysisSnapshot(temporary) == live,
            "the cache behind a leftover temporary still equals a clean analysis");

    // A well-formed cache from the previous revision is the interesting case:
    // it parses completely, so only the dependency identity can reject it.
    const auto stale = fixture.directory / "stale.analysis";
    std::filesystem::copy_file(cache, stale, std::filesystem::copy_options::overwrite_existing);
    okay(session.editAnnotation(kEntry, "patch", kUncommitted), "advance the revision past the saved cache");
    const auto advanced = mint::testing::analysisSnapshot(session);
    const auto advancedBytes = Fixture::read(project);
    std::filesystem::copy_file(stale, cache, std::filesystem::copy_options::overwrite_existing);
    Session staleReader;
    fixture.attach(staleReader, project);
    require(staleReader.analysisStatusText().find("dependency identity changed") != std::string::npos &&
                staleReader.analysisStatusText().find("mode=full") == 0,
            "a complete but previous-revision cache is refused by identity");
    require(mint::testing::analysisSnapshot(staleReader) == advanced &&
                staleReader.annotation(kEntry, "patch") == kUncommitted &&
                Fixture::read(project) == advancedBytes,
            "the previous-revision cache cannot pass stale results off as current");
    require(staleReader.analysisStatusText().find("mode=full") == 0 &&
                mint::testing::analysisSnapshot(staleReader) != live,
            "the advanced revision is visibly different from the rejected cache");

    Session again;
    fixture.attach(again, project);
    require(again.analysisStatusText().find("mode=restored") == 0,
            "the advanced revision republished a usable cache");
    okay(mint::testing::matchesFreshAnalysis(again, project.string(),
        [&](Session& fresh) -> Status { fixture.attach(fresh, project); return Status::success(); }),
        "the cache round trip still equals a clean analysis");
}

// ---- STATE-02: every remaining phase boundary ------------------------------
//
// save was covered above. The phases left are import, export and the storage
// paths themselves: a directory that refuses a temporary file, a directory that
// refuses a sync, a source file whose read the provider abandoned, and a
// read-back nobody checksummed. Each case ends at the same requirement — the
// previous valid state survives whole and the phase names why it failed.

namespace fs = std::filesystem;

size_t pendingTemporaries(const fs::path& directory, const std::string& stem) {
    size_t count = 0;
    for (const auto& item : fs::directory_iterator(directory))
        if (item.path().filename().string().rfind(stem + ".tmp.", 0) == 0) ++count;
    return count;
}

// Every regular file under a directory with its exact bytes, keyed by path
// relative to the root. Used to state "nothing changed" about neighbours rather
// than only about the requested destination.
std::map<std::string, std::string> tree(const fs::path& root) {
    std::map<std::string, std::string> files;
    for (const auto& item : fs::recursive_directory_iterator(root))
        if (item.is_regular_file()) files[item.path().lexically_relative(root).string()] = Fixture::read(item.path());
    return files;
}

// The source bytes with the fixture patch applied, which is what an export of
// this revision must equal byte for byte.
const std::string kPatchExport("\x20\x01\x80\xd2\xc0\x03\x5f\xd6", 8);

int exportWrites = 0;
ssize_t failExportMidCopy(int fd, const void* data, size_t size) {
    if (++exportWrites == 1) return ::write(fd, data, std::min(size, size_t{3}));
    errno = ENOSPC;
    return -1;
}
int failExportSync(int) { errno = ENOSPC; return -1; }
int failExportPublish(const char*, const char*) { errno = ENOSPC; return -1; }

// Publication happens only after syncing the sibling temporary. Simulate a
// second writer winning the destination name during that window.
fs::path exportRaceDestination;
int createCompetingExportAtSync(int fd) {
    if (::fsync(fd) != 0) return -1;
    Fixture::write(exportRaceDestination, {0xaa, 0xbb});
    return 0;
}

// The sibling temporary protects the destination from partial writes. Every
// path also leaves the mapped source alone.
void exportFaults(const Fixture& fixture) {
    const auto project = fixture.directory / "export.mint";
    const auto destination = fixture.directory / "exported.bin";
    Session session;
    fixture.attach(session, project);
    okay(session.editAnnotation(kEntry, "patch", kPatched), "commit the exported patch");
    const auto sourceBytes = Fixture::read(fixture.source);

    auto expectFailure = [&](const std::string& stage, testing::ProjectIoHooks hooks, int cause = ENOSPC) {
        exportWrites = 0;
        testing::setProjectIoHooks(std::move(hooks));
        const auto status = session.exportPatchedCopy(destination.string());
        testing::setProjectIoHooks({});
        require(status.code() == ErrorCode::kIoError && status.message().find(stage) != std::string::npos &&
                    status.message().find(std::strerror(cause)) != std::string::npos,
                "export fails at '" + stage + "' with the storage cause: " + status.message());
        require(!fs::exists(destination), "failed export never leaves a file under the requested name");
        require(pendingTemporaries(fixture.directory, "exported.bin") == 0, "failed export removes its temporary");
        require(Fixture::read(fixture.source) == sourceBytes, "failed export never touches the mapped source");
    };
    testing::ProjectIoHooks partial; partial.write = failExportMidCopy;
    expectFailure("write export", partial);
    require(exportWrites == 2, "the short write was retried before the disk was reported full");
    testing::ProjectIoHooks unsynced; unsynced.sync = failExportSync;
    expectFailure("sync export", unsynced);
    testing::ProjectIoHooks unpublished; unpublished.publish = failExportPublish;
    expectFailure("publish export", unpublished);
    testing::ProjectIoHooks unavailable;
    unavailable.publish = [](const char*, const char*) { errno = ENOSYS; return -1; };
    expectFailure("publish export", unavailable, ENOSYS);

    exportRaceDestination = fixture.directory / "competing-export.bin";
    testing::ProjectIoHooks competing; competing.sync = createCompetingExportAtSync;
    testing::setProjectIoHooks(competing);
    const auto collision = session.exportPatchedCopy(exportRaceDestination.string());
    testing::setProjectIoHooks({});
    require(collision.code() == ErrorCode::kIoError && collision.message().find("publish export") != std::string::npos &&
                collision.message().find(std::strerror(EEXIST)) != std::string::npos &&
                Fixture::read(exportRaceDestination) == std::string("\xaa\xbb", 2),
            "a destination that appears after staging begins is refused and stays byte-identical");
    require(pendingTemporaries(fixture.directory, "competing-export.bin") == 0 &&
                Fixture::read(fixture.source) == sourceBytes,
            "losing the publication race cleans staging and preserves the mapped source");

    // A short write that keeps succeeding is joined, not rejected.
    testing::ProjectIoHooks trickle; trickle.write = [](int fd, const void* data, size_t size) {
        return size ? ::write(fd, data, 1) : ssize_t{0};
    };
    testing::setProjectIoHooks(trickle);
    okay(session.exportPatchedCopy(destination.string()), "export through one-byte writes");
    testing::setProjectIoHooks({});
    require(Fixture::read(destination) == kPatchExport, "the joined short-write export is complete and patched");
    require(pendingTemporaries(fixture.directory, "exported.bin") == 0, "a published export leaves no temporary");

    // The two names the export must never overwrite.
    const auto published = Fixture::read(destination);
    require(session.exportPatchedCopy(destination.string()).code() == ErrorCode::kIoError &&
                Fixture::read(destination) == published,
            "an existing export is refused rather than rewritten");
    require(session.exportPatchedCopy(fixture.source.string()).code() == ErrorCode::kIoError &&
                Fixture::read(fixture.source) == sourceBytes,
            "the mapped source itself is refused rather than rewritten");

    // A destination named through relative segments. Neither `..` nor `.` is
    // dropped or resolved early: the temporary, the publication and the
    // directory sync have to happen in the directory the path finally names, and
    // an existing file reached the same way must still be refused. Every
    // neighbour in the fixture tree is compared byte for byte afterwards.
    const auto elsewhere = fixture.directory / "elsewhere";
    fs::create_directory(elsewhere);
    const auto foreign = elsewhere / "taken.bin";
    Fixture::write(foreign, {0xaa, 0xbb});
    const std::string foreignBytes = Fixture::read(foreign);
    const auto before = tree(fixture.directory);
    const auto traversed = elsewhere / ".." / "elsewhere" / "traversed.bin";
    okay(session.exportPatchedCopy(traversed.string()), "export through a '..' and '.' segment");
    require(Fixture::read(traversed) == kPatchExport, "the traversed export is complete and patched");
    require(!fs::exists(fixture.directory / "traversed.bin"),
            "the '..' segment is honoured, not skipped into the starting directory");
    require(pendingTemporaries(elsewhere, "traversed.bin") == 0 &&
                pendingTemporaries(fixture.directory, "traversed.bin") == 0,
            "the temporary was built next to the final destination and removed");
    const auto foreignStatus = session.exportPatchedCopy((elsewhere / ".." / "elsewhere" / "taken.bin").string());
    require(foreignStatus.code() == ErrorCode::kIoError &&
                foreignStatus.message().find("must be a new writable file") != std::string::npos &&
                Fixture::read(foreign) == foreignBytes,
            "a foreign file reached through '..' is refused before the copy and left byte-identical: " +
                foreignStatus.message());
    require(Fixture::read(fixture.source) == sourceBytes,
            "the traversed exports never touch the mapped source");
    auto after = tree(fixture.directory); auto expected = before;
    expected[traversed.lexically_normal().lexically_relative(fixture.directory).string()] = std::string();
    require(after.size() == expected.size(), "the traversed export is the only new file in the tree");
    for (const auto& entry : expected)
        require(after.count(entry.first) == 1 && after[entry.first] ==
                    (entry.second.empty() ? kPatchExport : entry.second),
                "neighbour unchanged by the traversed exports: " + entry.first);

    // Denied directory permission: mkstemp never runs, so nothing is created.
    const auto locked = fixture.directory / "locked";
    fs::create_directory(locked);
    fs::permissions(locked, fs::perms::owner_read | fs::perms::owner_exec, fs::perm_options::replace);
    const auto blocked = locked / "out.bin";
    const auto denied = session.exportPatchedCopy(blocked.string());
    require(denied.code() == ErrorCode::kIoError &&
                denied.message().find("create temporary file") != std::string::npos &&
                denied.message().find(std::strerror(EACCES)) != std::string::npos && !fs::exists(blocked),
            "a denied destination directory is reported as a create failure");
    fs::permissions(locked, fs::perms::owner_all, fs::perm_options::replace);
    okay(session.exportPatchedCopy(blocked.string()), "the same export succeeds once the directory is writable");
    require(Fixture::read(blocked) == kPatchExport && Fixture::read(fixture.source) == sourceBytes,
            "the retried export is complete and still leaves the source alone");

    // Both phases sync the directory only after publication. Without read
    // permission the directory cannot be opened, so its sync is skipped. The
    // guarantee is the rename/link, not the durable entry: assert the commit
    // still happens instead of pretending the sync did.
    const auto unsyncedDirectory = fixture.directory / "unsynced";
    fs::create_directory(unsyncedDirectory);
    fs::permissions(unsyncedDirectory, fs::perms::owner_write | fs::perms::owner_exec,
                    fs::perm_options::replace);
    const auto bare = unsyncedDirectory / "bare.mint";
    Session bareSession;
    fixture.attach(bareSession, bare);
    okay(bareSession.editAnnotation(kEntry, "comment", "committed without a directory sync"),
         "a save commits in a directory that cannot be opened for fsync");
    require(Fixture::read(bare).find("committed without a directory sync") != std::string::npos,
            "the skipped directory sync still leaves the new revision in the file");
    okay(bareSession.editAnnotation(kEntry, "patch", kPatched), "commit the unsynced export patch");
    okay(bareSession.exportPatchedCopy((unsyncedDirectory / "bare.bin").string()),
         "an export commits in a directory that cannot be opened for fsync");
    require(Fixture::read(unsyncedDirectory / "bare.bin") == kPatchExport,
            "the unsynced export is complete");
    fs::permissions(unsyncedDirectory, fs::perms::owner_all, fs::perm_options::replace);
}

void requireKilled(pid_t child) {
    int status = 0;
    pid_t waited;
    do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
    require(waited == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
            "the worker really died at the requested phase boundary");
}

// Death in the middle of the copy: the temporary exists and is partial, the
// requested name does not, and the source is untouched. The retry finishes.
void exportKilledMidCopy(const Fixture& fixture) {
    const auto project = fixture.directory / "killed-export.mint";
    const auto destination = fixture.directory / "killed.bin";
    const auto sourceBytes = Fixture::read(fixture.source);
    const auto child = fork();
    require(child >= 0, "fork an export worker");
    if (child == 0) {
        Session session;
        fixture.attach(session, project);
        session.editAnnotation(kEntry, "patch", kPatched);
        testing::ProjectIoHooks hooks;
        hooks.write = [](int fd, const void* data, size_t size) -> ssize_t {
            const auto count = ::write(fd, data, std::min(size, size_t{3}));
            abruptExit();
            return count;
        };
        testing::setProjectIoHooks(hooks);
        session.exportPatchedCopy(destination.string());
        _exit(6);
    }
    requireKilled(child);
    require(!fs::exists(destination), "death mid-copy never publishes the requested name");
    require(pendingTemporaries(fixture.directory, "killed.bin") == 1,
            "death mid-copy leaves exactly one unpublished temporary behind");
    require(Fixture::read(fixture.source) == sourceBytes, "death mid-copy leaves the source untouched");
    Session retry;
    fixture.attach(retry, project);
    okay(retry.exportPatchedCopy(destination.string()), "the export retried after the death succeeds");
    require(Fixture::read(destination) == kPatchExport, "the retried export is complete and patched");
    require(pendingTemporaries(fixture.directory, "killed.bin") == 1,
            "the leftover temporary of the dead attempt is ignored, not consumed");
}

// Death after link and before the caller is told: the export is already the
// complete new revision and no temporary remains.
void exportKilledAfterPublish(const Fixture& fixture) {
    const auto project = fixture.directory / "acknowledged-export.mint";
    const auto destination = fixture.directory / "acknowledged.bin";
    const auto child = fork();
    require(child >= 0, "fork an export worker");
    if (child == 0) {
        Session session;
        fixture.attach(session, project);
        session.editAnnotation(kEntry, "patch", kPatched);
        testing::ProjectIoHooks hooks;
        hooks.afterPublish = abruptExit;
        testing::setProjectIoHooks(hooks);
        session.exportPatchedCopy(destination.string());
        _exit(7);
    }
    requireKilled(child);
    require(Fixture::read(destination) == kPatchExport,
            "death after publication leaves a complete export under the requested name");
    require(pendingTemporaries(fixture.directory, "acknowledged.bin") == 0,
            "death after publication leaves no temporary");
}

// Import kills the process after the target Project file was migrated and
// synced but before rename (for example a provider that tore down the copy):
// the target stays the previous complete revision. After rename the migrated
// revision is already the last published one, so the reopen has to land on it.
enum class ImportPoint { BeforeRename, AfterRename };
void importKilled(const Fixture& fixture, ImportPoint point) {
    const auto target = fixture.directory /
        (point == ImportPoint::BeforeRename ? "killed-before.mint" : "killed-after.mint");
    // The reference is the revision that is published when the worker dies.
    Session reference;
    fixture.attach(reference, fixture.program);
    const auto expected = snapshot(reference);
    copyWithVersion(fixture.program, target, "MINTPR03");
    const auto child = fork();
    require(child >= 0, "fork an import worker");
    if (child == 0) {
        Session session;
        fixture.attach(session, fixture.program);
        testing::ProgramSaveHooks hooks;
        if (point == ImportPoint::BeforeRename) hooks.beforeRename = abruptExit;
        else hooks.afterRename = abruptExit;
        testing::setProgramSaveHooks(hooks);
        session.attachProject(target.string());
        _exit(8);
    }
    requireKilled(child);
    require(Fixture::read(target).rfind(point == ImportPoint::BeforeRename ? "MINTPR03" : "MINTPR04", 0) == 0,
            "the death lands on the requested side of the publication");
    require(pendingTemporaries(fixture.directory, target.filename().string()) ==
                (point == ImportPoint::BeforeRename ? 1u : 0u),
            "an unpublished migration leaves its temporary, a published one does not");
    // The reopen must land on the last published revision with the overlay
    // whole: the migration is required to keep every annotation.
    Session reopened;
    fixture.attach(reopened, target);
    require(snapshot(reopened) == expected,
            "the import death reopens at the last published analysis");
    require(sameAnnotations(reopened.program().annotations(), reference.program().annotations()),
            "the import death preserves every acknowledged annotation");
    require(reopened.annotation(kEntry, "patch") == reference.annotation(kEntry, "patch") &&
                reopened.program().types().serialize() == reference.program().types().serialize() &&
                !reopened.annotation(kEntry, "patch").empty(),
            "the import death preserves the patch and the user type");
}

// Import has the same two halves as an edit: the target file is written and
// adopted first, then the image and analysis are republished from it. The
// target file keeps the transaction that Program::open already owns; the half
// this test refuses is the republication, which must return the session to the
// project it had instead of leaving the imported overlay without an analysis.
void importFaults(const Fixture& fixture) {
    const auto project = fixture.directory / "active.mint";
    Session session;
    fixture.attach(session, project);
    okay(session.editAnnotation(kEntry, "comment", "active before import"), "seed the active Project");
    okay(session.editAnnotation(kEntry, "patch", kPatched), "seed the active patch");
    const auto activeView = snapshot(session);
    require(session.analyzed(), "the active Project starts analyzed");

    // A source whose read the provider abandoned: the copy is short, so the
    // record header is truncated. Opening is refused, the live Project stays.
    const auto abandoned = fixture.directory / "abandoned.mint";
    Fixture::write(abandoned, Fixture::read(project).substr(0, 16));
    auto before = authoritative(session, project, fixture.source);
    const auto torn = session.attachProject(abandoned.string());
    require(!torn.ok() && (torn.code() == ErrorCode::kBadFormat || torn.code() == ErrorCode::kTruncated),
            "a short provider read is refused as a truncated Project");
    requireUnchanged(session, project, fixture.source, before, "provider disconnect", false);
    require(session.program().revision() == before.revision,
            "a short read publishes no revision at all");

    // The candidate is validated against the live image before anything is
    // adopted, and validation itself writes nothing.
    const auto outOfReach = fixture.directory / "out-of-reach.mint";
    auto shifted = Fixture::read(project);
    testing::setProgramSaveHooks({failAfterPartialWrite});
    writeAttempts = 0;
    const auto fragile = session.attachProject(outOfReach.string());
    testing::setProgramSaveHooks({});
    require(fragile.code() == ErrorCode::kIoError && writeAttempts == 2,
            "a first binding still requires a durable write");
    require(!fs::exists(outOfReach), "a failed first binding creates no file");

    // Denied read permission on the imported Project.
    const auto unreadable = fixture.directory / "unreadable.mint";
    fs::copy_file(project, unreadable);
    fs::permissions(unreadable, fs::perms::none, fs::perm_options::replace);
    before = authoritative(session, project, fixture.source);
    const auto denied = session.attachProject(unreadable.string());
    fs::permissions(unreadable, fs::perms::owner_all, fs::perm_options::replace);
    require(denied.code() == ErrorCode::kIoError && denied.message().find("cannot read project") != std::string::npos,
            "a Project without read permission is refused as unreadable");
    requireUnchanged(session, project, fixture.source, before, "denied import permission", false);
    require(snapshot(session) == activeView, "the refused import leaves the active views intact");

    // The refused publication is reported and the previous Project is returned
    // whole, persisted file included.
    const auto alternate = fixture.directory / "alternate.mint";
    Session other;
    fixture.attach(other, alternate);
    okay(other.editAnnotation(kEntry, "comment", "alternate after import"), "seed the imported Project");
    okay(other.editAnnotation(kEntry, "patch", kUncommitted), "seed the imported patch");
    const auto alternateBytes = Fixture::read(alternate);
    const auto alternateView = mint::testing::analysisSnapshot(other);

    before = authoritative(session, project, fixture.source);
    testing::setProjectIoHooks({failImport()});
    const auto refused = session.attachProject(alternate.string());
    testing::setProjectIoHooks({});
    require(refused.code() == ErrorCode::kInternalError &&
                refused.message().find("injected derived publication failure at import") != std::string::npos &&
                refused.message().find("import rolled back, previous program preserved") != std::string::npos,
            "a failed import republication is reported as a rolled-back import");
    require(session.program().path() == project.string(), "the rolled-back import restores the previous Project");
    requireUnchanged(session, project, fixture.source, before, "failed import republication", false);
    require(snapshot(session) == activeView, "the rolled-back import restores the previous views");
    require(session.annotation(kEntry, "comment") == "active before import" &&
                session.annotation(kEntry, "patch") == kPatched,
            "the rolled back import keeps the previous overlay");
    require(Fixture::read(alternate) == alternateBytes, "the refused import never rewrites the imported file");
    okay(session.editAnnotation(kEntry, "bookmark", "still usable"), "the session still commits edits after the rollback");

    // The retry has to reach exactly the revision the refused attempt would
    // have installed, so the rollback cannot have poisoned the candidate.
    okay(session.attachProject(alternate.string()), "retry the rolled-back import");
    require(session.program().path() == alternate.string(), "the retried import is adopted");
    const auto importedView = mint::testing::analysisSnapshot(session);
    if (importedView != alternateView) {
        u64 word = 0;
        session.image().memory().readUnsigned(kEntry, 4, &word);
        std::cerr << "retried import word=" << std::hex << word << std::dec
                  << " annotation=" << session.annotation(kEntry, "patch")
                  << " mode=" << session.analysisStatusText() << "\n";
        std::cerr << "actual:\n" << importedView << "\nexpected:\n" << alternateView << "\n";
    }
    require(importedView == alternateView, "the retried import publishes the imported analysis: " +
        mint::testing::firstSnapshotDifference(importedView, alternateView));
    require(session.annotation(kEntry, "patch") == kUncommitted &&
                session.annotation(kEntry, "comment") == "alternate after import",
            "the retried import carries the imported overlay");
    // The rendered IR is an artifact like any other: the retry must not serve the
    // rendering of the revision the rollback abandoned. `9:8` is the ITSELF
    // rolled-back constant, `11:8` the imported one.
    const auto retriedIr = session.irTextFor(kEntry);
    require(retriedIr.find("11:8") != std::string::npos && retriedIr.find("9:8") == std::string::npos,
            "the retried import republishes the imported IR, not the rolled-back one:\n" + retriedIr);
    require(session.artifactState(invalidation::Artifact::kIr).current,
            "the IR artifact is current again after the rebuild");
    okay(mint::testing::matchesFreshAnalysis(session, alternate.string(),
        [&](Session& fresh) -> Status { fixture.attach(fresh, alternate); return Status::success(); }),
        "the retried import equals a clean analysis of the imported Project");

    // The format has no checksum, so a plausible byte flip is accepted in
    // silence and only structure is verified. Assert that, rather than pretend
    // a checksum exists.
    auto flipped = Fixture::read(alternate);
    const auto at = flipped.find(kUncommitted);
    require(at != std::string::npos, "the imported patch text is present in the file");
    flipped[at] = '7';
    const auto damaged = fixture.directory / "damaged-value.mint";
    Fixture::write(damaged, flipped);
    Session damagedReader;
    fixture.attach(damagedReader, damaged);
    require(damagedReader.analyzed() &&
                damagedReader.annotation(kEntry, "patch") == std::string("70 01 80 d2"),
            "a value-preserving byte flip is accepted without a checksum");
    u64 word = 0;
    require(damagedReader.image().memory().readUnsigned(kEntry, 4, &word) && word == 0xd2800170,
            "the flipped byte reaches the effective instruction, silently");
}

u64 nextRandom(u64* state) { *state = *state * 6364136223846793005ull + 1442695040888963407ull; return *state >> 33; }
// The recovery note is what tells a user that an unfinished operation happened
// and what happened to it. It must name this Project's own temporaries, ignore
// a neighbour's, and stay quiet and analyzable when there is nothing to report.
void recoveryNote(const Fixture& fixture) {
    // The death tests above leave their own temporaries in the fixture directory,
    // so this note gets a directory of its own.
    const auto directory = fixture.directory / "recovery-note";
    fs::create_directories(directory);
    const auto project = directory / "program.mint";
    Session session;
    fixture.attach(session, project);
    const auto quiet = session.recoveryText();
    require(session.interruptedTransactions().empty() &&
                quiet.find("no unfinished save or cache write") != std::string::npos &&
                quiet.find("undo/redo history is session-only and is not restored") != std::string::npos,
            "a clean Project reports nothing unfinished and states the history policy");
    // Another project in the same directory must not be claimed by this one.
    const auto before = snapshot(session);
    Fixture::write(directory / "other.mint.tmp.aaaaaa", {0});
    Fixture::write(project.string() + ".analysis.tmp.bbbbbb", {0});
    Fixture::write(project.string() + ".tmp.cccccc", {0});
    fixture.attach(session, project);
    const auto found = session.interruptedTransactions();
    require(found.size() == 2 && found[0] == "program.mint.analysis.tmp.bbbbbb" &&
                found[1] == "program.mint.tmp.cccccc",
            "both of this Project's temporary patterns are reported, sorted");
    const auto text = session.recoveryText();
    require(text.find("2 unfinished save/cache files ignored, never read") != std::string::npos &&
                text.find(found[0]) != std::string::npos && text.find(found[1]) != std::string::npos &&
                text.find("other.mint.tmp.aaaaaa") == std::string::npos,
            "the recovery note names every ignored file of this Project and no neighbour");
    require(session.analyzed() && snapshot(session) == before,
            "reporting a leftover does not disturb the analysis");

    // The cap must not depend on `readdir` order: with more matches than fit,
    // the report is the first ones by name. The neighbours sit before and after
    // the own names in sort order, so a claimed neighbour would also shift the
    // expected set.
    const auto capped = fixture.directory / "recovery-note-cap";
    fs::create_directories(capped);
    const auto cappedProject = capped / "program.mint";
    Session cappedSession;
    fixture.attach(cappedSession, cappedProject);
    const auto cappedBefore = snapshot(cappedSession);
    Fixture::write(capped / "aaa-before.mint.tmp.zzzz", {0});
    Fixture::write(capped / "zzz-after.mint.tmp.aaaa", {0});
    std::vector<std::string> expected;
    for (int index = 0; index < 20; ++index) {
        const auto suffix = (index < 10 ? "a0" : "a1") + std::to_string(index % 10);
        expected.push_back("program.mint.analysis.tmp." + suffix);
        expected.push_back("program.mint.tmp." + suffix);
        Fixture::write(cappedProject.string() + ".analysis.tmp." + suffix, {0});
        Fixture::write(cappedProject.string() + ".tmp." + suffix, {0});
    }
    fixture.attach(cappedSession, cappedProject);
    std::sort(expected.begin(), expected.end());
    expected.resize(32);
    const auto reported = cappedSession.interruptedTransactions();
    if (reported != expected) {
        std::cerr << "reported " << reported.size() << ", expected " << expected.size() << "\n";
        for (size_t i = 0; i < std::min(reported.size(), expected.size()); ++i)
            if (reported[i] != expected[i]) std::cerr << "first difference at " << i << ": " << reported[i] << " vs " << expected[i] << "\n";
    }
    require(reported == expected,
            "40 own temporaries report as the first 32 by name, not in readdir order");
    const auto cappedText = cappedSession.recoveryText();
    require(cappedText.find("32 unfinished save/cache files ignored, never read") != std::string::npos &&
                cappedText.find("zzz-after.mint.tmp.aaaa") == std::string::npos &&
                cappedText.find("aaa-before.mint.tmp.zzzz") == std::string::npos &&
                cappedText.find("program.mint.tmp.a19") == std::string::npos,
            "the capped report keeps the cap, the sorted first 32 and neither neighbour");
    require(cappedSession.analyzed() && snapshot(cappedSession) == cappedBefore,
            "the capped report does not disturb the analysis");
}

// Random edits, undos, redos and reopens with random faults. Every step has to
// end at a single revision: either the previous one untouched or the complete
// new one, and accepted revisions must still equal a cacheless full analysis.
void randomEditSequence(const Fixture& fixture) {
    const auto project = fixture.directory / "random.mint";
    Session session;
    fixture.attach(session, project);
    okay(session.editAnnotation(kEntry, "comment", "randomized baseline"), "seed the randomized baseline");
    okay(session.editAnnotation(kEntry, "bookmark", "seed"), "seed a randomized undo entry");
    u64 random = 0x51a7e5eed;
    size_t accepted = 0, rejected = 0, faults = 0;

    auto operation = [&](u64 pick) -> std::function<Status()> {
        switch (pick % 11) {
            case 0: return [&, pick] { return session.editAnnotation(kEntry, "patch", kPatched); };
            case 1: return [&, pick] { return session.editAnnotation(kEntry, "patch", kUncommitted); };
            case 2: return [&, pick] { return session.editAnnotation(kEntry, "patch", ""); };
            case 3: return [&, pick] { return session.editAnnotation(kEntry, "comment", "comment " + std::to_string(pick % 7)); };
            case 4: return [&, pick] { return session.editAnnotation(kEntry, "bookmark", pick % 2 ? "jam" : ""); };
            case 5: return [&, pick] { return session.editAnnotation(kEntry, "name", pick % 2 ? "renamed" : "sub_entry"); };
            case 6: return [&, pick] { return session.editAnnotation(kEntry, "prototype", pick % 2 ? "uint64_t(void)" : ""); };
            case 7: return [&, pick] { return session.editAnnotation(kEntry, "data", "u32"); };
            case 8: return [&, pick] { return session.editAnnotation(kEntry, "function", "code"); };
            case 9: return [&, pick] { return pick % 2 ? session.undoEdit(true) : session.undoEdit(false); };
            default: return [&, pick] { return session.editLocalVariable(kEntry, "x0", pick % 2 ? "count" : "", "u32"); };
        }
    };

    for (int step = 0; step < 40; ++step) {
        const auto before = authoritative(session, project, fixture.source);
        const auto call = operation(nextRandom(&random));
        const auto fault = nextRandom(&random) % 3;
        const bool inject = nextRandom(&random) % 3 == 0;
        Status status;
        if (inject) {
            ++faults;
            writeAttempts = 0;
            testing::ProgramSaveHooks save;
            if (fault == 0) testing::setSessionEditHooks({failRefresh()});
            else if (fault == 1) save.write = failAfterPartialWrite;
            else save.rename = failPublication;
            testing::setProgramSaveHooks(save);
        }
        status = call();
        testing::setSessionEditHooks({});
        testing::setProgramSaveHooks({});
        if (!status.ok()) {
            ++rejected;
            requireUnchanged(session, project, fixture.source, before, "rejected step " + std::to_string(step));
            continue;
        }
        ++accepted;
        require(session.analyzed(), "accepted step " + std::to_string(step) + " leaves an analyzed session");
        requirePersistedMatchesLive(session, project);
        const auto after = mint::testing::analysisSnapshot(session);
        // The snapshot does not carry comments or locals, so the overlay decides
        // whether this was a change at all; the file has to follow it exactly.
        if (sameAnnotations(session.program().annotations(), before.annotations)) {
            require(Fixture::read(project) == before.project && session.program().revision() == before.revision,
                    "accepted no-op step " + std::to_string(step) + " publishes nothing");
        } else {
            require(Fixture::read(project) != before.project,
                    "accepted change " + std::to_string(step) + " publishes a new revision");
        }
        // The oracle is the point: an incremental result that only agrees with
        // itself, and not with a clean analysis, is the stale result this test
        // exists to catch.
        okay(mint::testing::matchesFreshAnalysis(session, project.string(),
            [&](Session& fresh) -> Status { fixture.attach(fresh, project); return Status::success(); }),
            "step " + std::to_string(step) + " equals a clean analysis");
        if (step % 8 == 7) {
            Session reopened;
            fixture.attach(reopened, project);
            require(sameAnnotations(reopened.program().annotations(), session.program().annotations()) &&
                        mint::testing::analysisSnapshot(reopened) == after,
                    "step " + std::to_string(step) + " survives reopen unchanged");
            okay(mint::testing::matchesFreshAnalysis(reopened, project.string(),
                [&](Session& fresh) -> Status { fixture.attach(fresh, project); return Status::success(); }),
                "step " + std::to_string(step) + " reopened equals a clean analysis");
        }
    }
    std::cout << "randomized edit sequence: " << accepted << " accepted, " << rejected
              << " rejected, " << faults << " injected faults\n";
    require(accepted > 15 && rejected > 4 && faults > 4,
            "the randomized sequence covered commits, rejections and injected faults: " + std::to_string(accepted) + "/" + std::to_string(rejected) + "/" + std::to_string(faults));
}
// ---- STATE-05: one undo step for related records --------------------------
//
// A batch is the only place where "atomic" is observable from outside: the
// overlay file, the undo stack and the redo stack all move together or not at
// all, and one step restores or reapplies every record. Each case below asserts
// the *state*, not that nothing crashed: an undo that stops halfway leaves a
// prototype without its type, or a patch without its boundary, and the persisted
// bytes are the oracle for that.

std::string libraryWith(Session& session, const std::string& declaration) {
    auto types = session.program().types();
    okay(types.define(declaration), "define " + declaration);
    return types.serialize();
}

void batchIsOneStep(const Fixture& fixture) {
    const auto project = fixture.directory / "batch-step.mint";
    Session session;
    fixture.attach(session, project);
    okay(session.editAnnotation(kEntry, "comment", "baseline"), "seed a baseline the batch can build on");

    // (a) a prototype and the type it needs. Undoing the type alone would leave a
    // prototype whose parameter type no longer resolves.
    const auto before = authoritative(session, project, fixture.source);
    const auto depth = session.undoDepth();
    require(depth == 1 && session.redoDepth() == 0, "the baseline left exactly one undo step");
    okay(session.editAnnotations({{0, "type-library", libraryWith(session, "AtomicPacket=struct{tag:u32}")},
                                  {kEntry, "prototype", "void(AtomicPacket* packet)"}}),
         "commit a type and the prototype that needs it as one step");
    require(session.program().types().declarationFor("AtomicPacket").find("AtomicPacket") != std::string::npos &&
                session.annotation(kEntry, "prototype") == "void(AtomicPacket* packet)",
            "both records of the batch are live");
    require(session.undoDepth() == depth + 1,
            "a two-record batch costs exactly one undo step: " + std::to_string(session.undoDepth()));
    require(Fixture::read(project) != before.project, "the batch publishes one new revision");

    okay(session.undoEdit(false), "undo the batch");
    require(session.program().types().declarationFor("AtomicPacket").empty() &&
                session.annotation(kEntry, "prototype").empty(),
            "one undo removed the prototype and its type together");
    require(Fixture::read(project) == before.project,
            "one undo restored the persisted revision byte for byte, no half state");
    require(session.undoDepth() == depth && session.redoDepth() == 1,
            "the undo consumed one step and left one redo");
    // The next undo has to hit the baseline comment, not the batch again.
    okay(session.undoEdit(false), "the step below the batch is the baseline");
    require(session.annotation(kEntry, "comment").empty(), "the baseline step is the one below the batch");
    okay(session.undoEdit(true), "redo the baseline");
    okay(session.undoEdit(true), "redo the batch");
    require(session.annotation(kEntry, "prototype") == "void(AtomicPacket* packet)" &&
                session.program().types().declarationFor("AtomicPacket").find("AtomicPacket") != std::string::npos,
            "one redo reapplied both records of the batch");
    require(session.annotation(kEntry, "comment") == "baseline" && session.redoDepth() == 0,
            "the redo stack is empty after the batch is reapplied");

    // (b) a code patch and the function boundary that gives it a body. The bytes
    // and the boundary are useless apart: the patch alone still belongs to the
    // previous function, the boundary alone describes bytes that did not change.
    const auto codeProject = fixture.directory / "batch-boundary.mint";
    Session code;
    fixture.attach(code, codeProject);
    const auto codeBefore = authoritative(code, codeProject, fixture.source);
    okay(code.editAnnotations({{kEntry, "function", "code"}, {kEntry, "patch", kUncommitted}}),
         "commit a function seed and a patch as one step");
    require(code.annotation(kEntry, "function") == "code" && code.annotation(kEntry, "patch") == kUncommitted,
            "both the boundary and the bytes are live");
    u64 word = 0;
    require(code.image().memory().readUnsigned(kEntry, 4, &word) && word == 0xd2800160,
            "the patched word is the batch's own, not the injected 9");
    okay(code.undoEdit(false), "undo the boundary and the patch");
    require(code.annotation(kEntry, "function").empty() && code.annotation(kEntry, "patch").empty(),
            "one undo removed the boundary and the bytes together");
    require(Fixture::read(codeProject) == codeBefore.project, "the undone pair leaves the previous bytes on disk");
    require(code.image().memory().readUnsigned(kEntry, 4, &word) && word == 0xd28000e0,
            "the undone patch is gone from the effective instruction");
    okay(code.undoEdit(true), "redo the boundary and the patch");
    require(code.annotation(kEntry, "function") == "code" && code.annotation(kEntry, "patch") == kUncommitted &&
                code.image().memory().readUnsigned(kEntry, 4, &word) && word == 0xd2800160,
            "one redo reapplied the boundary and its bytes");
}

void secondRecordRefusalLeavesNoEntry(const Fixture& fixture) {
    const auto project = fixture.directory / "batch-refusal.mint";
    Session session;
    fixture.attach(session, project);
    // Two non-overlapping single patches, so the second one can be made to
    // overlap: 0x1004 holds a patch and 0x1000 gets two words that reach it.
    okay(session.editAnnotation(0x1000 + 4, "patch", "c0 03 5f d6"), "commit the high patch");
    okay(session.editAnnotation(0x1000, "patch", kPatched), "commit the low patch");
    okay(session.undoEdit(false), "retire the low patch but keep its redo");
    const auto before = authoritative(session, project, fixture.source);
    const auto depth = session.undoDepth();
    require(depth == 1 && session.redoDepth() == 1, "one undo and one redo are available");

    // Record one is valid (a type), record two overlaps the high patch. The
    // failure is injected at the *second* record on purpose.
    const auto refused = session.editAnnotations(
        {{0, "type-library", libraryWith(session, "OverlapPacket=struct{tag:u64}")},
         {kEntry, "patch", "20 01 80 d2 c0 03 5f d6"}});
    require(refused.code() == ErrorCode::kBadFormat &&
                refused.message().find("patch overlaps another patch") != std::string::npos,
            "an invalid second record refuses the batch: " + refused.toString());
    require(session.program().types().declarationFor("OverlapPacket").empty(),
            "the valid first record was not committed by itself");
    require(session.annotation(kEntry, "patch").empty() && Fixture::read(project) == before.project,
            "a refused batch changes no bytes");
    require(session.undoDepth() == depth && session.redoDepth() == 1,
            "a refused batch leaves both stacks exactly as they were");
    okay(session.undoEdit(true), "the pending redo still replays after the refusal");

    // Same batch with the overlapping record fixed: now it is accepted, so the
    // refusal above was about the record and not about the batch shape.
    okay(session.editAnnotations({{0, "type-library", libraryWith(session, "OverlapPacket=struct{tag:u64}")},
                                  {kEntry, "patch", kPatched}}),
         "the corrected batch is accepted");
    require(session.program().types().declarationFor("OverlapPacket").find("OverlapPacket") != std::string::npos &&
                session.annotation(kEntry, "patch") == kPatched,
            "the corrected batch commits both records");
}

void batchPublicationFailure(const Fixture& fixture) {
    const auto project = fixture.directory / "batch-publish.mint";
    Session session;
    fixture.attach(session, project);
    okay(session.editAnnotation(kEntry, "comment", "before the batch"), "seed a committed revision");
    const auto before = authoritative(session, project, fixture.source);
    const auto depth = session.undoDepth();
    testing::setSessionEditHooks({failRefresh()});
    const auto refused = session.editAnnotations(
        {{0, "type-library", libraryWith(session, "PublishPacket=struct{tag:u32}")},
         {kEntry, "prototype", "void(PublishPacket* packet)"}});
    testing::setSessionEditHooks({});
    require(refused.message().find("injected derived publication failure at edit-batch") != std::string::npos &&
                refused.message().find("rolled back") != std::string::npos,
            "a failed batch publication is reported as a rolled-back batch: " + refused.toString());
    require(session.annotation(kEntry, "prototype").empty() &&
                session.program().types().declarationFor("PublishPacket").empty(),
            "a rolled-back batch leaves neither record");
    require(session.undoDepth() == depth && session.redoDepth() == 0,
            "a rolled-back batch leaves no history entry");
    require(Fixture::read(project) == before.project &&
                mint::testing::analysisSnapshot(session) == before.analysis,
            "a rolled-back batch restores the persisted revision and the analysis");
    okay(session.editAnnotations({{0, "type-library", libraryWith(session, "PublishPacket=struct{tag:u32}")},
                                  {kEntry, "prototype", "void(PublishPacket* packet)"}}),
         "the retried batch commits");
    require(session.undoDepth() == depth + 1, "the retried batch is one step, like the refused one would have been");
    okay(session.undoEdit(false), "the retried batch undoes as one step");
    require(session.annotation(kEntry, "prototype").empty(), "the retried batch is reversed whole");
}

void historyDepthIsEnforced(const Fixture& fixture) {
    const auto project = fixture.directory / "batch-depth.mint";
    Session session;
    fixture.attach(session, project);
    // One more edit than the documented depth, each on the same key so every one
    // is a real change.
    constexpr size_t edits = Program::kHistoryDepth + 1;
    // The depth is a documented contract, so it is pinned literally: expressed
    // only through the constant, a raised cap would keep the test self-consistent.
    require(Program::kHistoryDepth == 64, "the documented history depth stays 64");
    for (size_t index = 0; index < edits; ++index)
        okay(session.editAnnotation(kEntry, "comment", "history " + std::to_string(index)),
             "commit history " + std::to_string(index));
    require(session.undoDepth() == Program::kHistoryDepth,
            "the stack is capped at the documented depth, not grown: " + std::to_string(session.undoDepth()));
    require(session.annotation(kEntry, "comment") == "history " + std::to_string(edits - 1),
            "the newest edit is the live one");
    for (size_t index = 0; index < Program::kHistoryDepth; ++index)
        okay(session.undoEdit(false), "undo step " + std::to_string(index + 1));
    // The dropped step was the transition from "" to "history 0": its resulting
    // state is what survives, its own undo is what is gone.
    require(session.annotation(kEntry, "comment") == "history 0",
            "the oldest reachable state is the one the dropped step produced");
    require(session.undoDepth() == 0, "the kept depth is exhausted exactly here");
    const auto exhausted = session.undoEdit(false);
    require(exhausted.code() == ErrorCode::kNotFound && exhausted.message() == "nothing to undo",
            "after the kept depth there is nothing to undo: " + exhausted.toString());
    require(session.annotation(kEntry, "comment") == "history 0",
            "the dropped edit cannot be reached again, so the empty baseline never reappears");
    // Redo cannot resurrect what was dropped: it walks the kept steps only, and
    // ends at the newest edit rather than at the dropped one.
    size_t redone = 0;
    while (session.undoEdit(true).ok()) ++redone;
    require(redone == Program::kHistoryDepth,
            "redo replays exactly the kept steps: " + std::to_string(redone));
    require(session.annotation(kEntry, "comment") == "history " + std::to_string(edits - 1),
            "redo lands on the newest revision, not on the dropped one");
    const auto redoExhausted = session.undoEdit(true);
    require(redoExhausted.code() == ErrorCode::kNotFound && redoExhausted.message() == "nothing to redo",
            "the dropped step is not left behind as an extra redo: " + redoExhausted.toString());
}

void historyIsSessionOnly(const Fixture& fixture) {
    const auto project = fixture.directory / "batch-session-only.mint";
    {
        Session session;
        fixture.attach(session, project);
        okay(session.editAnnotation(kEntry, "comment", "made before the reopen"), "commit an edit to lose");
        okay(session.editAnnotation(kEntry, "patch", kPatched), "commit a second edit to lose");
        require(session.undoDepth() == 2, "the live session has two steps");
        require(session.recoveryText().find("session-only") != std::string::npos &&
                    session.recoveryText().find(std::to_string(Program::kHistoryDepth)) != std::string::npos,
                "the recovery note states the history policy and its depth");
    }
    Session reopened;
    fixture.attach(reopened, project);
    // Real state, no history: the overlay is there, the steps are not.
    require(reopened.annotation(kEntry, "comment") == "made before the reopen" &&
                reopened.annotation(kEntry, "patch") == kPatched,
            "the reopen keeps the committed edits");
    require(reopened.undoDepth() == 0 && reopened.redoDepth() == 0,
            "the reopen starts with no history at all");
    const auto nothing = reopened.undoEdit(false);
    require(nothing.code() == ErrorCode::kNotFound && nothing.message() == "nothing to undo",
            "the reopen reports nothing to undo: " + nothing.toString());
    require(reopened.recoveryText().find("undo/redo history is session-only and is not restored") !=
                std::string::npos,
            "the reopen states that history does not survive a process");
    // What does look undoable afterwards is real: one new edit, one undo.
    okay(reopened.editAnnotation(kEntry, "bookmark", "fresh"), "commit a fresh edit after the reopen");
    require(reopened.undoDepth() == 1, "the fresh edit is the only live step");
    okay(reopened.undoEdit(false), "undo the fresh edit");
    require(reopened.annotation(kEntry, "bookmark").empty() &&
                reopened.annotation(kEntry, "patch") == kPatched &&
                reopened.annotation(kEntry, "comment") == "made before the reopen",
            "the undo reverses the fresh edit only, never a pre-reopen one");
    require(reopened.undoDepth() == 0, "the pre-reopen edits are still not undoable");
}

// The headless and the JNI path must not own a second history. Headless is
// compared here by persisted bytes: the same sequence through the API and
// through `edit-batch` has to land on the same revision, after the batch, after
// the undo and after the redo. Each point is a fresh project and a fresh
// process, so a no-op replay cannot stand in for a real step.
void headlessPathParity(const Fixture& fixture, const std::string& headless) {
    enum class Point { kBatch, kUndo, kRedo };
    const std::string baseline = "edit 0x1000 comment parity baseline\n";
    const std::string batch = "edit-batch 0x1000 function code; 0x1000 patch 60 01 80 d2\n";
    const std::string undo = "undo\n";
    size_t counter = 0;
    auto prefix = [&](Point point) {
        std::string text = baseline + batch;
        if (point == Point::kUndo || point == Point::kRedo) text += undo;
        if (point == Point::kRedo) text += "redo\n";
        return text;
    };
    for (const auto point : {Point::kBatch, Point::kUndo, Point::kRedo}) {
        const auto suffix = std::to_string(++counter);
        const auto apiProject = fixture.directory / ("parity-api-" + suffix + ".mint");
        const auto toolProject = fixture.directory / ("parity-tool-" + suffix + ".mint");
        const auto script = fixture.directory / ("parity-script-" + suffix + ".mint");
        Fixture::write(script, prefix(point));

        // The API side runs the same prefix in this process.
        Session session;
        fixture.attach(session, apiProject);
        okay(session.editAnnotation(kEntry, "comment", "parity baseline"), "API parity baseline");
        okay(session.editAnnotations({{kEntry, "function", "code"}, {kEntry, "patch", kUncommitted}}),
             "the API applies the batch");
        if (point != Point::kBatch) okay(session.undoEdit(false), "the API undoes the batch");
        if (point == Point::kRedo) okay(session.undoEdit(true), "the API redoes the batch");

        const auto log = fixture.directory / ("parity-tool-" + suffix + ".log");
        const auto command = "\"" + headless + "\" \"" + fixture.source.string() +
                             "\" --raw aarch64 0x1000 0x1000 --project \"" +
                             toolProject.string() + "\" --script \"" + script.string() + "\" > \"" +
                             log.string() + "\" 2>&1";
        require(std::system(command.c_str()) == 0,
                "the tool runs the parity script: " + Fixture::read(log));
        require(Fixture::read(toolProject) == Fixture::read(apiProject),
                "the tool and the API persist the same revision at point " + suffix);
        const auto persisted = Fixture::read(toolProject);
        const auto boundary = persisted.find("function");
        const auto patch = persisted.find(std::string("patch") + kUncommitted);
        switch (point) {
            case Point::kBatch:
                require(boundary != std::string::npos && patch != std::string::npos,
                        "the batch point holds both records");
                break;
            case Point::kUndo:
                require(persisted.find("parity baseline") != std::string::npos &&
                            persisted.find(kUncommitted) == std::string::npos,
                        "one undo through the tool removed both records, not one");
                break;
            case Point::kRedo:
                require(patch != std::string::npos, "the redo through the tool reapplied the patch");
                break;
        }
    }
}
} // namespace

int main(int argc, char** argv) {
    // The headless parity case needs the tool; the build passes it as the single
    // argument so the path is the freshly built binary and never a guess.
    if (argc < 2) {
        std::cerr << "usage: " << argv[0] << " <mint_headless>\n";
        return 2;
    }
    const std::string headless = argv[1];
    Fixture fixture;
    const auto originalSource = Fixture::read(fixture.source);
    Session session;
    fixture.attach(session, fixture.program);
    okay(session.defineType("RecoveryRecord=struct{value:u64}"), "commit user type");
    okay(session.editAnnotation(kEntry, "prototype", "uint64_t(void)"), "commit prototype");
    okay(session.editAnnotation(kEntry, "comment", "acknowledged comment"), "commit comment");
    okay(session.editAnnotation(kEntry, "patch", kPatched), "commit first patch");
    const auto patched = snapshot(session);
    require(patched.ir.find("9:8") != std::string::npos, "committed patch changes effective instruction");

    outOfSpace(session, fixture, [&] { return session.editAnnotation(kEntry, "patch", kUncommitted); });
    outOfSpace(session, fixture, [&] { return session.editAnnotation(kEntry, "patch", kUncommitted); }, FailurePoint::Sync);
    outOfSpace(session, fixture, [&] { return session.editAnnotation(kEntry, "patch", kUncommitted); }, FailurePoint::Rename);
    outOfSpace(session, fixture, [&] { return session.undoEdit(false); });
    okay(session.undoEdit(false), "retry undo after ENOSPC");
    require(session.annotation(kEntry, "patch").empty(), "retry undo removes the last successful patch");
    require(Fixture::read(fixture.source) == originalSource &&
            session.irTextFor(kEntry).find("7:8") != std::string::npos,
            "undo restores the original effective bytes");
    outOfSpace(session, fixture, [&] { return session.editAnnotation(kEntry, "patch", kUncommitted); }, FailurePoint::Rename);
    outOfSpace(session, fixture, [&] { return session.undoEdit(true); });
    okay(session.undoEdit(true), "retry redo after ENOSPC");
    require(snapshot(session) == patched, "a failed divergent edit and failed redo both leave the redo available");
    bindingAndUpgradeStillWrite(fixture, patched);
    rejectWithoutRewriting(fixture, session);
    replacingProgramRebuildsPrototypeEvidence(fixture);

    const auto committedBytes = Fixture::read(fixture.program);
    runKilledChild(fixture, DeathPoint::BeforeRename);
    require(fixture.pendingTransactions() == 1 && Fixture::read(fixture.program) == committedBytes,
            "death after syncing the temporary file leaves only an unpublished transaction");
    Session recovered;
    reopenWithWriteFailure(fixture, recovered);
    require(recovered.analysisStatusText().find("mode=restored") != std::string::npos &&
            recovered.annotation(kEntry, "patch") == kPatched && snapshot(recovered) == patched,
            "warm reopen during ENOSPC ignores the uncommitted temporary patch");
    runKilledChild(fixture, DeathPoint::AfterRename);
    Session published;
    reopenWithWriteFailure(fixture, published);
    require(fixture.pendingTransactions() == 1 &&
            published.annotation(kEntry, "bookmark") == "published before acknowledgement" &&
            published.annotation(kEntry, "patch") == kPatched,
            "process death just after rename leaves a complete, published transaction");

    runKilledChild(fixture, DeathPoint::AfterAcknowledgement);
    Fixture::write(fixture.cache, {0, 1, 2, 3});

    Session afterDeath;
    reopenWithWriteFailure(fixture, afterDeath);
    require(afterDeath.analysisStatusText().find("mode=full") != std::string::npos,
            "corrupted derived cache is rebuilt by full discovery");
    require(afterDeath.annotation(kEntry, "bookmark") == "acknowledged before death" &&
            afterDeath.annotation(kEntry, "comment") == "acknowledged comment" &&
            afterDeath.annotation(kEntry, "prototype") == "uint64_t(void)" &&
            afterDeath.annotation(kEntry, "patch") == kPatched &&
            afterDeath.program().types().serialize().find("RecoveryRecord") != std::string::npos,
            "death after commit and unusable cache preserve all acknowledged user state");
    const auto oracleProgram = fixture.directory / "oracle.mint";
    std::filesystem::copy_file(fixture.program, oracleProgram);
    Session oracle;
    fixture.attach(oracle, oracleProgram, true);
    require(snapshot(afterDeath) == snapshot(oracle), "recovered Program equals independent full analysis");

    require(std::filesystem::remove(fixture.cache) && std::filesystem::create_directory(fixture.cache),
            "block publication at the test-owned cache path");
    Session withoutCache;
    reopenWithWriteFailure(fixture, withoutCache);
    require(withoutCache.analysisStatusText().find("mode=full") != std::string::npos &&
            withoutCache.analysisStatusText().find("derived cache could not be saved") != std::string::npos &&
            snapshot(withoutCache) == snapshot(oracle), "failed cache publication cannot hide or alter the authoritative state");
    require(Fixture::read(fixture.source) == originalSource, "recovery never rewrites the imported binary");

    // The import cases sit at the end; a single-case run keeps them reachable
    // while an unrelated suite is still red.
    const bool importOnly = std::getenv("MINT_RECOVERY_IMPORT_ONLY") != nullptr;
    if (!importOnly) {
    injectedPublicationFailure(fixture);
    partialCachePublication(fixture);
    randomEditSequence(fixture);
    batchIsOneStep(fixture);
    secondRecordRefusalLeavesNoEntry(fixture);
    batchPublicationFailure(fixture);
    historyDepthIsEnforced(fixture);
    historyIsSessionOnly(fixture);
    headlessPathParity(fixture, headless);
    exportFaults(fixture);
    exportKilledMidCopy(fixture);
    exportKilledAfterPublish(fixture);
    }
    importFaults(fixture);
    importKilled(fixture, ImportPoint::BeforeRename);
    importKilled(fixture, ImportPoint::AfterRename);
    recoveryNote(fixture);

    std::cout << "Program recovery passed: ENOSPC write/sync/rename, failed edit/undo/redo, "
                 "legacy migration, rejected binding without writes, SIGKILL at publication, corrupt and unwritable cache, "
                 "failed derived publication, partial cache publication, randomized edit/undo/redo/reopen, "
                 "atomic batch undo/redo, second-record refusal, batch rollback, history depth cap, session-only history, "
                 "headless batch parity, "
                 "export write/sync/publish/denied/two deaths, import read/write/permission/publication and two deaths, "
                 "recovery note for own and neighbouring temporaries\n";
}
