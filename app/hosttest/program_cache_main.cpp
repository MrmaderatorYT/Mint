#include <algorithm>
#include <cerrno>
#include <cstring>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <sstream>
#include <string>
#include <vector>
#include <unistd.h>

#include "mint/session.h"
#include "mint/db/analysis_cache.h"
#include "program_facts.h"
#include "program_fresh_oracle.h"

namespace {
using namespace mint;
// The class blocks live in program_facts.h so the stateful suite compares the
// same facts; the substitution negatives below are what keep them honest.
using mint::testing::differingClasses;
using mint::testing::Facts;
using mint::testing::facts;
using mint::testing::sameFacts;
int checks = 0, failures = 0;

bool check(bool condition, const std::string& description) {
    ++checks;
    if (!condition) { ++failures; std::cerr << "FAIL: " << description << '\n'; }
    return condition;
}

bool success(const Status& status, const std::string& description) {
    return check(status.ok(), description + ": " + status.toString());
}

class TemporaryDirectory {
public:
    TemporaryDirectory() {
        std::error_code error;
        const auto temporary = std::filesystem::temp_directory_path(error);
        if (error) return;
        auto name = (temporary / "mint-cache-contract-XXXXXX").string();
        if (::mkdtemp(name.data())) path_ = std::move(name);
    }
    ~TemporaryDirectory() {
        if (path_.empty()) return;
        std::error_code ignored;
        // All children belong to this freshly created test-only directory.
        for (const auto& entry : std::filesystem::directory_iterator(path_, ignored)) {
            if (!ignored) std::filesystem::remove(entry.path(), ignored);
        }
        ::rmdir(path_.c_str());
    }
    bool valid() const { return !path_.empty(); }
    std::string file(const std::string& name) const { return path_ + "/" + name; }
private:
    std::string path_;
};

std::vector<u8> contents(const std::string& path) {
    std::ifstream input(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

bool writeBytes(const std::string& path, const std::vector<u8>& bytes) {
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    if (!output) return false;
    if (!bytes.empty()) output.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    output.close();
    return !output.fail();
}

template <class T> void store(std::vector<u8>* bytes, size_t offset, T value) {
    if (offset + sizeof(T) > bytes->size()) std::abort();
    std::memcpy(bytes->data() + offset, &value, sizeof(value));
}

struct Fixture {
    Arch architecture;
    std::vector<u8> bytes;
    Address patchAddress;
    std::string immediatePatch;
    Address branchPatchAddress;
    std::string branchPatch;
};

Fixture fixture(Arch architecture) {
    Fixture result{architecture, std::vector<u8>(160, 0), 0, "", 0x1020, ""};
    if (architecture == Arch::kAArch64) {
        store<u32>(&result.bytes, 0, 0x94000008);   // bl 0x1020
        store<u32>(&result.bytes, 4, 0x9400000f);   // bl 0x1040
        store<u32>(&result.bytes, 8, 0xd65f03c0);
        store<u32>(&result.bytes, 0x20, 0xd28000e0); // mov x0,#7
        store<u32>(&result.bytes, 0x24, 0xd65f03c0);
        store<u32>(&result.bytes, 0x40, 0xd2800160); // mov x0,#11
        store<u32>(&result.bytes, 0x44, 0xd65f03c0);
        result.patchAddress = 0x1020;
        result.immediatePatch = "20 01 80 d2";      // mov x0,#9
        result.branchPatch = "08 00 00 14";        // b 0x1040
    } else {
        result.bytes[0] = 0xe8; store<u32>(&result.bytes, 1, 0x1b);
        result.bytes[5] = 0xe8; store<u32>(&result.bytes, 6, 0x36);
        result.bytes[10] = 0xc3;
        result.bytes[0x20] = 0xb8; store<u32>(&result.bytes, 0x21, 7); result.bytes[0x25] = 0xc3;
        result.bytes[0x40] = 0xb8; store<u32>(&result.bytes, 0x41, 11); result.bytes[0x45] = 0xc3;
        result.patchAddress = 0x1021;
        result.immediatePatch = "09";
        result.branchPatch = "e9 1b 00 00 00";     // jmp 0x1040
    }
    const std::string text = "cached binary";
    std::memcpy(result.bytes.data() + 0x70, text.c_str(), text.size() + 1);
    store<Address>(&result.bytes, 0x80, 0x1020);
    return result;
}

Fixture sharedOwnerFixture(Arch architecture) {
    auto result = fixture(architecture);
    if (architecture == Arch::kAArch64) {
        store<u32>(&result.bytes, 0x20, 0x14000010); // b 0x1060
        store<u32>(&result.bytes, 0x40, 0x14000008); // b 0x1060
        store<u32>(&result.bytes, 0x60, 0xd28000e0); // shared mov x0,#7
        store<u32>(&result.bytes, 0x64, 0xd65f03c0);
        result.patchAddress = 0x1060;
    } else {
        result.bytes[0x20] = 0xe9; store<u32>(&result.bytes, 0x21, 0x3b);
        result.bytes[0x40] = 0xe9; store<u32>(&result.bytes, 0x41, 0x1b);
        result.bytes[0x60] = 0xb8; store<u32>(&result.bytes, 0x61, 7);
        result.bytes[0x65] = 0xc3;
        result.patchAddress = 0x1061;
    }
    return result;
}

std::string statusField(const Session& session, const std::string& field) {
    const auto status = session.analysisStatusText();
    const std::string prefix = field + '=';
    const auto at = status.find(prefix);
    if (at == std::string::npos) return {};
    const auto begin = at + prefix.size();
    const auto end = status.find_first_of(" \r\n", begin);
    return status.substr(begin, end == std::string::npos ? end : end - begin);
}

bool mode(const Session& session, const std::string& expected, const std::string& description) {
    return check(statusField(session, "mode") == expected, description + " (" + session.analysisStatusText() + ")");
}

// Compare every publicly observable derived discovery field, not just counts.
// User display names intentionally are absent: metadata must not change this.
std::string analysisSnapshot(const CodeAnalyzer& analyzer) {
    std::ostringstream out;
    const auto& stats = analyzer.stats();
    out << "stats " << stats.instructions << ' ' << stats.functions << ' ' << stats.blocks << ' '
        << stats.edges << ' ' << stats.indirectJumps << ' ' << stats.undecodableSites << ' '
        << stats.incompleteFunctions << ' ' << stats.functionsFromSweep << ' ' << stats.reachedInstructionLimit << '\n';
    for (const auto& instruction : analyzer.code().instructions()) {
        out << "insn " << instruction.address << ' ' << instruction.target << ' ' << instruction.id << ' '
            << unsigned(instruction.size) << ' ' << unsigned(instruction.flow) << '\n';
    }
    for (const auto& function : analyzer.functions()) {
        out << "fn " << function.entry << ' ' << function.name << ' ' << unsigned(function.origin) << ' '
            << function.lowAddress << ' ' << function.highAddress << ' ' << function.incomplete << ' '
            << function.indirectJumps << ' ' << function.undecodableSites << ' ' << function.cfg.entry() << '\n';
        for (Address address : function.instructions) out << "owned " << address << '\n';
        for (Address callee : function.callees) out << "callee " << callee << '\n';
        for (Address caller : analyzer.callersOf(function.entry)) out << "caller " << caller << '\n';
        for (const auto& recovered : function.resolvedIndirectJumps) {
            out << "resolved " << recovered.branch;
            for (Address target : recovered.targets) out << ' ' << target;
            out << '\n';
        }
        for (const auto& block : function.cfg.blocks()) {
            out << "block " << block.id << ' ' << block.start << ' ' << block.end << ' '
                << block.insnCount << ' ' << unsigned(block.terminator) << '\n';
            for (const auto& edge : block.successors) out << "edge " << edge.target << ' ' << unsigned(edge.kind) << '\n';
            for (u32 predecessor : block.predecessors) out << "predecessor " << predecessor << '\n';
        }
    }
    for (const auto& warning : analyzer.warnings()) out << "warning " << warning << '\n';
    return out.str();
}

std::string analysisSnapshot(const Session& session) { return analysisSnapshot(session.analyzer()); }

struct Snapshot { std::string analysis, views, references; };

Snapshot snapshot(Session& session) {
    Snapshot result;
    result.analysis = analysisSnapshot(session);
    std::ostringstream views;
    for (const auto& function : session.analyzer().functions()) {
        views << "function " << function.entry << '\n' << session.irTextFor(function.entry)
            << session.cfgTextFor(function.entry) << session.decompiledCFor(function.entry);
    }
    const Address base = session.image().imageBase();
    for (const auto& row : session.programListing(base, 4096)) {
        views << "row " << row.address << ' ' << row.size << ' ' << unsigned(row.flow) << ' '
            << row.target << ' ' << row.text << ' ' << row.comment << '\n';
    }
    result.views = views.str();
    for (Address address : {base, base + 0x20, base + 0x40, base + 0x80})
        result.references += std::to_string(address) + '\n' + session.referencesText(address);
    return result;
}

bool sameSnapshot(const Snapshot& actual, const Snapshot& expected, const std::string& description) {
    const auto compare = [&](const std::string& left, const std::string& right, const char* area) {
        const auto difference = testing::firstSnapshotDifference(left, right);
        return check(difference.empty(), description + " — " + area + "\n" + difference);
    };
    return compare(actual.analysis, expected.analysis, "code/functions/CFG/stats/indexes") &&
           compare(actual.views, expected.views, "listing/IR/decompiler views") &&
           compare(actual.references, expected.references, "code/data references");
}

bool open(Session* session, const Fixture& fixture, const std::string& source, const std::string& project) {
    return success(session->openRawPath(source, fixture.architecture, 0x1000, 0x1000), "open fixture") &&
           success(session->attachProject(project), "attach persistent Program") &&
           success(session->analyze(), "analyze/restore Program");
}

bool equivalentFresh(Session& current, const Fixture& fixture, const std::string& source,
                     const std::string& project, const TemporaryDirectory& temporary,
                     unsigned* serial, const std::string& description) {
    const auto oracleProject = temporary.file("oracle-" + std::to_string((*serial)++) + ".mint");
    if (!check(writeBytes(oracleProject, contents(project)), "copy authoritative annotations for full oracle")) return false;
    Session oracle;
    if (!success(oracle.openRawPath(source, fixture.architecture, 0x1000, 0x1000), "open full oracle") ||
        !success(oracle.attachProject(oracleProject), "attach equivalent oracle overlay") ||
        !success(oracle.reanalyze(), "force fresh full discovery oracle") ||
        !mode(oracle, "full", "explicit reanalysis bypasses cache")) return false;
    return sameSnapshot(snapshot(current), snapshot(oracle), description);
}

// The dependency key travels as the first length-prefixed payload field. Reading
// it back lets a test re-publish the very same cache with a deliberate stale
// annotation, or under a different identity, without knowing the internals.
std::string storedDependencyKey(const std::vector<u8>& bytes) {
    if (bytes.size() < 36) return {};
    u32 length = 0;
    std::memcpy(&length, bytes.data() + 32, sizeof(length));
    if (length > 4096 || bytes.size() < 36 + length) return {};
    return std::string(reinterpret_cast<const char*>(bytes.data() + 36), length);
}

std::string replaceKeySegment(const std::string& key, size_t index, const std::string& value) {
    size_t begin = 0;
    for (size_t field = 0; field < index; ++field) {
        begin = key.find('|', begin);
        if (begin == std::string::npos) return {};
        ++begin;
    }
    auto end = key.find('|', begin);
    if (end == std::string::npos) return {};
    return key.substr(0, begin) + value + key.substr(end);
}

u32 payloadCrc(const std::vector<u8>& bytes) {
    u32 crc = 0xffffffffU;
    for (size_t i = 32; i < bytes.size(); ++i) {
        crc ^= bytes[i];
        for (unsigned bit = 0; bit < 8; ++bit) crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320U : 0U);
    }
    return crc ^ 0xffffffffU;
}

void repairEnvelope(std::vector<u8>* bytes) {
    store<u64>(bytes, 16, bytes->size() - 32);
    store<u32>(bytes, 24, payloadCrc(*bytes));
}

bool serializerContracts() {
    TemporaryDirectory temporary;
    if (!check(temporary.valid(), "create serializer fixture directory")) return false;
    const auto raw = fixture(Arch::kAArch64);
    const auto source = temporary.file("codec-source.bin"), path = temporary.file("codec.analysis");
    const std::string key = "fixture-dependency-key";
    if (!check(writeBytes(source, raw.bytes), "write serializer native source")) return false;
    Session session;
    if (!success(session.openRawPath(source, raw.architecture, 0x1000, 0x1000), "open serializer source") ||
        !success(session.analyze(), "discover serializer source")) return false;
    CachedAnalysis cached;
    cached.analysis = session.analyzer().snapshot();
    cached.analysis.warnings.push_back("bounded codec diagnostic");
    cached.referencesReady = true;
    cached.references = {{0x1000, 0x1020, "call"}, {0x1080, 0x1020, "user pointer"}};
    if (!success(AnalysisCache::save(path, key, cached), "save portable derived-state cache")) return false;
    const auto valid = contents(path);
    CachedAnalysis loaded;
    if (!success(AnalysisCache::load(path, key, &loaded), "load portable derived-state cache") ||
        !check(loaded.analysis.instructions.size() == cached.analysis.instructions.size() &&
               loaded.analysis.functions.size() == cached.analysis.functions.size() &&
               loaded.analysis.functionBoundaries == cached.analysis.functionBoundaries &&
               loaded.analysis.warnings == cached.analysis.warnings &&
               loaded.analysis.reachedInstructionLimit == cached.analysis.reachedInstructionLimit,
               "portable cache preserves all snapshot collections") ||
        !check(loaded.referencesReady && loaded.references.size() == 2 &&
               loaded.references[1].from == 0x1080 && loaded.references[1].to == 0x1020 &&
               loaded.references[1].kind == "user pointer", "portable cache preserves ready reference index")) return false;
    CodeAnalyzer restored;
    auto restoredState = loaded.analysis;
    restoredState.warnings = session.analyzer().warnings();
    if (!success(restored.restore(session.image(), CodeAnalyzer::Options{}, restoredState), "restore validated snapshot into analyzer") ||
        !check(analysisSnapshot(restored) == analysisSnapshot(session), "restored analyzer rebuilds equivalent CFG, callers and statistics")) return false;

    auto rejectedLoad = [&](const std::vector<u8>& bytes, const std::string& dependency, const std::string& description) {
        if (!check(writeBytes(path, bytes), "write owned " + description + " fixture")) return false;
        CachedAnalysis output;
        output.analysis.warnings = {"keep output"};
        output.analysis.functionBoundaries = {23};
        output.referencesReady = true;
        output.references = {{17, 19, "existing reference"}};
        bool ok = check(!AnalysisCache::load(path, dependency, &output).ok(), description + " is rejected");
        ok &= check(output.analysis.warnings == std::vector<std::string>{"keep output"} &&
                    output.analysis.functionBoundaries == std::vector<Address>{23} &&
                    output.referencesReady && output.references.size() == 1 &&
                    output.references[0].from == 17 && output.references[0].kind == "existing reference",
                    description + " cannot publish partial decoded state");
        return ok;
    };
    if (!rejectedLoad(valid, key + "-changed", "wrong dependency identity")) return false;
    for (size_t length = 0; length < valid.size(); ++length) {
        const std::vector<u8> prefix(valid.begin(), valid.begin() + length);
        if (!rejectedLoad(prefix, key, "truncated-prefix " + std::to_string(length))) return false;
    }
    auto corrupted = valid; corrupted[corrupted.size() / 2] ^= 0x40;
    if (!rejectedLoad(corrupted, key, "payload checksum corruption")) return false;
    corrupted = valid; corrupted.push_back(0);
    if (!rejectedLoad(corrupted, key, "trailing file byte")) return false;
    repairEnvelope(&corrupted);
    if (!rejectedLoad(corrupted, key, "trailing decoded payload with valid checksum")) return false;
    for (size_t offset : {size_t{8}, size_t{12}, size_t{28}}) {
        corrupted = valid; store<u32>(&corrupted, offset, offset == 8 ? 0xffffffffU : 1);
        if (!rejectedLoad(corrupted, key, "unsupported header field at " + std::to_string(offset))) return false;
    }
    const size_t instructionCountOffset = 32 + 4 + key.size();
    corrupted = valid; store<u32>(&corrupted, instructionCountOffset, 0xffffffffU); repairEnvelope(&corrupted);
    if (!rejectedLoad(corrupted, key, "oversized instruction count with valid checksum")) return false;
    corrupted = valid; corrupted[instructionCountOffset + 4 + 19] = 255; repairEnvelope(&corrupted);
    if (!rejectedLoad(corrupted, key, "invalid flow enum with valid checksum")) return false;
    corrupted = valid; corrupted[instructionCountOffset + 4 + 18] = 0; repairEnvelope(&corrupted);
    if (!rejectedLoad(corrupted, key, "zero instruction size with valid checksum")) return false;

    if (!check(writeBytes(path, valid), "restore good cache before failed-save checks")) return false;
    auto rejectedSave = [&](const CachedAnalysis& candidate, const std::string& dependency, const std::string& description) {
        bool ok = check(!AnalysisCache::save(path, dependency, candidate).ok(), description + " is rejected before publication");
        ok &= check(contents(path) == valid, description + " preserves previous good cache byte-for-byte");
        return ok;
    };
    auto invalid = cached; invalid.analysis.instructions.front().size = 0;
    if (!rejectedSave(invalid, key, "zero-size instruction save")) return false;
    invalid = cached; invalid.analysis.instructions.front().flow = static_cast<FlowKind>(255);
    if (!rejectedSave(invalid, key, "invalid flow save")) return false;
    invalid = cached; invalid.analysis.instructions.push_back(invalid.analysis.instructions.back());
    if (!rejectedSave(invalid, key, "duplicate instruction save")) return false;
    invalid = cached; invalid.analysis.functions.front().origin = static_cast<FunctionOrigin>(255);
    if (!rejectedSave(invalid, key, "invalid function origin save")) return false;
    invalid = cached; invalid.analysis.functions.front().name = std::string("bad\0name", 8);
    if (!rejectedSave(invalid, key, "embedded-NUL symbol save")) return false;
    invalid = cached; invalid.analysis.functionBoundaries.push_back(invalid.analysis.functionBoundaries.back());
    if (!rejectedSave(invalid, key, "duplicate function boundary save")) return false;
    invalid = cached; invalid.referencesReady = false;
    if (!rejectedSave(invalid, key, "unready nonempty reference index save")) return false;
    invalid = cached; invalid.references.front().kind.clear();
    if (!rejectedSave(invalid, key, "empty reference kind save") ||
        !rejectedSave(cached, "", "empty dependency key save") ||
        !rejectedSave(cached, std::string(4097, 'x'), "oversized dependency key save")) return false;
    const auto directoryDestination = temporary.file("directory-destination");
    if (!check(std::filesystem::create_directory(directoryDestination), "create failed-rename fixture directory") ||
        !check(!AnalysisCache::save(directoryDestination, key, cached).ok(), "failed atomic rename is reported") ||
        !check(std::filesystem::is_directory(directoryDestination) && std::filesystem::is_empty(directoryDestination),
               "failed save preserves existing directory target") ||
        !check(contents(path) == valid, "failed unrelated save leaves good cache intact")) return false;

    const auto beforeRejectedRestore = analysisSnapshot(restored);
    auto forged = restoredState;
    forged.instructions.front().target = 0x1040; // Actual source bytes still call 0x1020.
    if (!check(!restored.restore(session.image(), CodeAnalyzer::Options{}, forged).ok(),
               "snapshot semantic validation rejects forged branch target") ||
        !check(analysisSnapshot(restored) == beforeRejectedRestore,
               "failed semantic snapshot restore leaves prior analyzer intact")) return false;
    std::cout << "portable AnalysisCache serializer contracts passed\n";
    return true;
}

bool boundedSnapshotContracts(Arch architecture) {
    TemporaryDirectory temporary;
    if (!check(temporary.valid(), "create bounded snapshot fixture directory")) return false;
    const auto raw = fixture(architecture);
    const auto source = temporary.file("bounded-source.bin");
    if (!check(writeBytes(source, raw.bytes), "write bounded native source")) return false;
    Session imageOwner;
    if (!success(imageOwner.openRawPath(source, architecture, 0x1000, 0x1000), "open bounded native image")) return false;
    for (bool instructionBound : {false, true}) {
        const std::string label = std::string(archName(architecture)) +
            (instructionBound ? " instruction-limit" : " function-limit");
        CodeAnalyzer::Options options;
        if (instructionBound) options.maxInstructions = 2;
        else options.maxFunctions = 1;
        CodeAnalyzer bounded;
        if (!success(bounded.analyze(imageOwner.image(), options), label + " bounded discovery")) return false;
        if (instructionBound) {
            if (!check(bounded.code().instructions().size() == 2 && bounded.stats().reachedInstructionLimit == 1,
                       label + " records the canonical reached-limit state")) return false;
        } else if (!check(bounded.functions().size() == 1 && bounded.stats().functions == 1,
                          label + " stops after one actual discovered function")) return false;
        const auto original = bounded.snapshot();
        CodeAnalyzer restored;
        if (!success(restored.restore(imageOwner.image(), options, original), label + " direct snapshot restore") ||
            !check(analysisSnapshot(restored) == analysisSnapshot(bounded),
                   label + " direct restore preserves code/functions/CFG/stats/warnings/indexes")) return false;
        CachedAnalysis cached;
        cached.analysis = original;
        const auto path = temporary.file(instructionBound ? "instructions.analysis" : "functions.analysis");
        if (!success(AnalysisCache::save(path, label, cached), label + " durable snapshot save")) return false;
        CachedAnalysis loaded;
        if (!success(AnalysisCache::load(path, label, &loaded), label + " durable snapshot load") ||
            !check(loaded.analysis.reachedInstructionLimit == original.reachedInstructionLimit &&
                   loaded.analysis.functionBoundaries == original.functionBoundaries &&
                   loaded.analysis.warnings == original.warnings,
                   label + " codec preserves resource state, boundaries and warnings")) return false;
        CodeAnalyzer durable;
        if (!success(durable.restore(imageOwner.image(), options, loaded.analysis), label + " durable snapshot restore") ||
            !check(analysisSnapshot(durable) == analysisSnapshot(bounded),
                   label + " durable restore remains exactly equivalent")) return false;
    }
    std::cout << archName(architecture) << " bounded snapshot contracts passed\n";
    return true;
}

bool localBranchContract(Arch architecture) {
    TemporaryDirectory temporary;
    if(!check(temporary.valid(),"local branch temporary directory"))return false;
    Fixture raw{architecture,{},0,"",0,""};
    Address at;std::string patch;
    if(architecture==Arch::kAArch64) {
        raw.bytes.resize(20);
        store<u32>(&raw.bytes,0,0x7100001f); // cmp w0,#0
        store<u32>(&raw.bytes,4,0x54000040); // b.eq +8
        store<u32>(&raw.bytes,8,0x11000400); // add w0,w0,#1
        store<u32>(&raw.bytes,12,0x51000400); // sub w0,w0,#1
        store<u32>(&raw.bytes,16,0xd65f03c0);
        at=0x1004;patch="20 00 00 54"; // redirect to fallthrough, all instructions still reachable
    } else {
        raw.bytes={0x85,0xc0,0x74,0x04,0xff,0xc0,0xeb,0x00,0xff,0xc8,0xc3};
        at=0x1003;patch="00";
    }
    const auto source=temporary.file("branch.bin"),project=temporary.file("branch.mint");
    if(!check(writeBytes(source,raw.bytes),"write local branch fixture"))return false;
    Session session;unsigned serial=0;
    if(!open(&session,raw,source,project) ||
       !success(session.editAnnotation(at,"patch",patch),"redirect local conditional branch") ||
       !mode(session,"incremental","local branch patch avoids full discovery") ||
       !equivalentFresh(session,raw,source,project,temporary,&serial,"local branch CFG rebuild vs full") ||
       !success(session.undoEdit(false),"undo local branch") ||
       !mode(session,"incremental","local branch undo incremental") ||
       !equivalentFresh(session,raw,source,project,temporary,&serial,"local branch undo vs full") ||
       !success(session.undoEdit(true),"redo local branch") ||
       !mode(session,"incremental","local branch redo incremental") ||
       !equivalentFresh(session,raw,source,project,temporary,&serial,"local branch redo vs full"))return false;
    const auto expected=snapshot(session);Session reopened;
    return open(&reopened,raw,source,project) && mode(reopened,"restored","local branch cache restored") &&
           sameSnapshot(snapshot(reopened),expected,"local branch cache equivalence");
}

bool sharedOwnerContract(Arch architecture) {
    TemporaryDirectory temporary;
    if (!check(temporary.valid(), "create shared-owner fixture directory")) return false;
    const auto raw = sharedOwnerFixture(architecture);
    const auto source = temporary.file("shared-source.bin"), project = temporary.file("shared.mint");
    if (!check(writeBytes(source, raw.bytes), "write shared-tail native fixture")) return false;
    Session session;
    if (!open(&session, raw, source, project) ||
        !check(session.analyzer().functions().size() == 3, "shared-tail fixture has entry and two direct-call roots")) return false;
    size_t owners = 0;
    for (const auto& function : session.analyzer().functions())
        owners += std::find(function.instructions.begin(), function.instructions.end(), 0x1060) != function.instructions.end();
    if (!check(owners == 2, "shared arithmetic instruction belongs to both direct-call roots")) return false;
    unsigned oracleSerial = 0;
    if (!success(session.editAnnotation(raw.patchAddress, "patch", raw.immediatePatch), "patch shared-tail arithmetic immediate") ||
        !mode(session, "incremental", "shared arithmetic patch preserves flow topology") ||
        !check(statusField(session, "functions") == "2", "shared patch reanalyzes every owning function") ||
        !check(session.decompiledCFor(0x1020).find("9") != std::string::npos &&
               session.decompiledCFor(0x1040).find("9") != std::string::npos,
               "shared patch reaches both callers' decompiled bodies") ||
        !equivalentFresh(session, raw, source, project, temporary, &oracleSerial, "shared-owner incremental vs full") ||
        !success(session.undoEdit(false), "undo shared-tail patch") ||
        !mode(session, "incremental", "shared-tail undo is incremental") ||
        !check(statusField(session, "functions") == "2", "shared-tail undo updates both owners") ||
        !equivalentFresh(session, raw, source, project, temporary, &oracleSerial, "shared-owner undo vs full") ||
        !success(session.undoEdit(true), "redo shared-tail patch") ||
        !mode(session, "incremental", "shared-tail redo is incremental") ||
        !check(statusField(session, "functions") == "2", "shared-tail redo updates both owners") ||
        !equivalentFresh(session, raw, source, project, temporary, &oracleSerial, "shared-owner redo vs full") ||
        !check(contents(source) == raw.bytes, "shared-owner reanalysis never changes original input")) return false;
    const auto expected = snapshot(session);
    Session reopened;
    if (!open(&reopened, raw, source, project) ||
        !mode(reopened, "restored", "shared-owner patched state restores without discovery") ||
        !sameSnapshot(snapshot(reopened), expected, "shared-owner warm restore vs patched state")) return false;
    std::cout << archName(architecture) << " shared-owner incremental contract passed\n";
    return true;
}

bool reusedSessionContract() {
    TemporaryDirectory temporary;
    if (!check(temporary.valid(), "create reused-session fixture directory")) return false;
    const auto first = fixture(Arch::kAArch64), second = fixture(Arch::kX86_64);
    const auto firstSource = temporary.file("first-arm64.bin"), secondSource = temporary.file("second-x86.bin");
    const auto firstProject = temporary.file("first.mint");
    if (!check(writeBytes(firstSource, first.bytes) && writeBytes(secondSource, second.bytes), "write reused-session inputs")) return false;
    Session reused;
    if (!open(&reused, first, firstSource, firstProject) ||
        !success(reused.editAnnotation(0x1000, "name", "first_project_entry"), "annotate first source") ||
        !check(reused.irTextFor(0x1020).find("x0") != std::string::npos, "initialize AArch64 lifter before reuse")) return false;
    snapshot(reused);
    const auto projectBefore = contents(firstProject), cacheBefore = contents(firstProject + ".analysis");
    if (!check(!projectBefore.empty() && !cacheBefore.empty(), "first source has durable user and derived project state")) return false;
    if (!success(reused.openRawPath(secondSource, second.architecture, 0x2000, 0x2000), "reuse Session for different source/ISA/base") ||
        !check(!reused.analyzed() && reused.program().annotations().empty() && reused.program().memory().empty(),
               "new open clears old analysis, authoritative project and bound Program memory") ||
        !success(reused.analyze(), "analyze reused x86 Session without attaching old project") ||
        !mode(reused, "full", "different source cannot reuse previous project cache") ||
        !check(reused.image().arch() == Arch::kX86_64 && reused.image().memory().minAddress() == 0x2000 &&
               reused.analyzer().functionAt(0x2020), "reused Session binds new ISA/address space") ||
        !check(reused.irTextFor(0x2020).find("rax") != std::string::npos,
               "lifter is reopened when reused Session changes architecture")) return false;
    Session fresh;
    if (!success(fresh.openRawPath(secondSource, second.architecture, 0x2000, 0x2000), "open independent second-source oracle") ||
        !success(fresh.reanalyze(), "fully analyze independent second-source oracle") ||
        !sameSnapshot(snapshot(reused), snapshot(fresh), "reused Session vs fresh second source") ||
        !check(contents(firstProject) == projectBefore && contents(firstProject + ".analysis") == cacheBefore,
               "reused Session cannot modify the first project's authoritative or derived files")) return false;
    std::cout << "cross-ISA reused Session contract passed\n";
    return true;
}

// Recovery path 1: the user throws the derived cache away on purpose. Nothing
// authoritative may move, the current analysis stays readable, and the open that
// follows is a full analysis equivalent to an independent cacheless one.
bool cacheRecovery(Arch architecture) {
    TemporaryDirectory temporary;
    if (!check(temporary.valid(), "create cache recovery fixture directory")) return false;
    const auto raw = fixture(architecture);
    const auto source = temporary.file("recovery-source.bin"), project = temporary.file("recovery.mint");
    const auto cache = project + ".analysis";
    if (!check(writeBytes(source, raw.bytes), "write cache recovery input")) return false;
    Session session;
    if (!open(&session, raw, source, project) ||
        !success(session.editAnnotation(0x1000, "name", "recovery_entry"), "name the recovery entry") ||
        !success(session.editAnnotation(0x1000, "comment", "survives a discard"), "comment the recovery entry") ||
        !success(session.editAnnotation(0x1080, "data", "pointer"), "define authoritative pointer data") ||
        !check(session.referencesText(0x1080).find("user pointer") != std::string::npos,
               "build the derived reference index") ||
        !check(!contents(cache).empty(), "the warm revision has a derived cache")) return false;
    const auto expected = snapshot(session);

    if (!success(session.discardDerivedCache(), "discard the derived cache") ||
        !check(!std::filesystem::exists(cache), "a discarded cache leaves no file behind") ||
        !check(contents(source) == raw.bytes, "a discard never changes the input bytes") ||
        !check(session.annotation(0x1000, "name") == "recovery_entry" &&
               session.annotation(0x1000, "comment") == "survives a discard" &&
               session.annotation(0x1080, "data") == "pointer", "a discard keeps every authoritative annotation") ||
        !check(session.analyzed(), "a discard keeps the analysis of the unchanged revision usable") ||
        !check(session.analysisStatusText().find("derived cache discarded") != std::string::npos,
               "a discard is named in the analysis status") ||
        !check([&] { const auto warnings = session.allWarnings();
                     return std::find(warnings.begin(), warnings.end(),
                                      "program: " + session.analysisStatusText()) != warnings.end(); }(),
               "a discard reaches the user-visible analysis log") ||
        !success(session.discardDerivedCache(), "a second discard is not an error") ||
        !check(contents(source) == raw.bytes && session.annotation(0x1080, "data") == "pointer",
               "a repeated discard stays harmless") ||
        !check(session.analysisStatusText().find("derived cache discarded") != std::string::npos &&
               [&] { const auto warnings = session.allWarnings();
                     return std::find(warnings.begin(), warnings.end(),
                                      "program: " + session.analysisStatusText()) != warnings.end(); }(),
               "a repeated discard is still named in the status and the analysis log")) return false;

    // The point of the discard: the next analysis cannot restore, so it must
    // rebuild and land on the same result as an independent clean analysis.
    Session reopened;
    if (!open(&reopened, raw, source, project) ||
        !mode(reopened, "full", "a discarded cache forces a full analysis") ||
        !check(reopened.analysisStatusText().find("analysis cache not found") != std::string::npos,
               "the missing cache is reported, not silently retried") ||
        !sameSnapshot(snapshot(reopened), expected, "the rebuilt analysis matches the discarded one") ||
        !check(reopened.annotation(0x1000, "comment") == "survives a discard" &&
               reopened.annotation(0x1080, "data") == "pointer",
               "the rebuilt session still carries the user state") ||
        !check(!contents(cache).empty(), "the full analysis republishes a cache of its own")) return false;
    unsigned serial = 0;
    if (!equivalentFresh(reopened, raw, source, project, temporary, &serial, "discarded cache rebuild vs full"))
        return false;
    Session again;
    if (!open(&again, raw, source, project) || !mode(again, "restored", "the rebuilt cache is usable again") ||
        !sameSnapshot(snapshot(again), expected, "the republished cache matches the rebuilt analysis")) return false;

    // A session with no project has no cache to discard: an explicit refusal, not
    // a silent success that would hide a caller wiring mistake.
    Session bare;
    if (!success(bare.openRawPath(source, architecture, 0x1000, 0x1000), "open a projectless session") ||
        !check(bare.discardDerivedCache().code() == ErrorCode::kUnsupported,
               "a projectless session refuses to discard a cache")) return false;
    std::cout << archName(architecture) << " cache discard recovery contract passed\n";
    return true;
}

// Recovery path 2: detection is switched off only by using a corrupt file, and a
// stale proof fact that only the old snapshot carried must not survive the
// rebuild. The positive control proves the injected fact really is applied while
// the cache is trusted, so the negative cases fail if detection is removed.
bool staleProofFacts(Arch architecture) {
    TemporaryDirectory temporary;
    if (!check(temporary.valid(), "create stale proof fixture directory")) return false;
    const auto raw = fixture(architecture);
    const auto source = temporary.file("stale-source.bin"), project = temporary.file("stale.mint");
    const auto cache = project + ".analysis";
    if (!check(writeBytes(source, raw.bytes), "write stale proof input")) return false;
    Session session;
    if (!open(&session, raw, source, project) ||
        !success(session.editAnnotation(0x1080, "data", "pointer"), "define pointer data for references") ||
        !check(session.referencesText(0x1080).find("user pointer") != std::string::npos,
               "build references before the stale snapshot")) return false;
    const auto warm = snapshot(session);

    const auto good = contents(cache);
    const auto key = storedDependencyKey(good);
    if (!check(!key.empty(), "the warm cache carries a readable dependency key") ||
        !check(key.find("mint-native-analysis-1|") == 0, "the dependency key starts with the engine contract") ||
        !check(!replaceKeySegment(key, 1, "other-engine").empty() &&
               !replaceKeySegment(key, 2, "deadbeef").empty(),
               "the dependency key has separate engine and input fields")) return false;

    CachedAnalysis loaded;
    if (!success(AnalysisCache::load(cache, key, &loaded), "load the warm snapshot for injection")) return false;
    // A proof fact the fresh analysis does not produce: a call edge to the entry
    // itself. Callees are a validated superset, so a bogus one is accepted and
    // would otherwise travel into `callersOf`.
    const auto& functions = loaded.analysis.functions;
    if (!check(!functions.empty() && !functions.front().callees.empty() &&
               !std::binary_search(functions.front().callees.begin(), functions.front().callees.end(),
                                   functions.front().entry),
               "the injection target has real callees and no self-edge")) return false;
    const Address victim = functions.front().entry;
    loaded.analysis.functions.front().callees.insert(loaded.analysis.functions.front().callees.begin(), victim);
    loaded.analysis.warnings.push_back("stale proof: switch table at the entry");
    if (!success(AnalysisCache::save(cache, key, loaded), "republish the cache with stale proof facts")) return false;

    auto staleApplied = [&](Session& reader, const std::string& label) {
        const auto& warnings = reader.allWarnings();
        const auto& callees = reader.analyzer().functionAt(victim)->callees;
        return check(reader.analysisStatusText().find("stale proof: switch table at the entry") ==
                     std::string::npos, label + " does not leak the fact through the status text") &&
               check(std::find(warnings.begin(), warnings.end(),
                               "analysis: stale proof: switch table at the entry") == warnings.end(),
                     label + " rebuilds warnings instead of reusing the cached ones") &&
               check(std::find(callees.begin(), callees.end(), victim) == callees.end(),
                     label + " does not keep the invented self call edge");
    };
    {
        // Positive control: an intact snapshot is restored, so the injected facts
        // are exactly what a rebuild has to remove.
        Session trusted;
        if (!open(&trusted, raw, source, project) || !mode(trusted, "restored", "the injected snapshot is trusted"))
            return false;
        const auto& warnings = trusted.allWarnings();
        const auto& callees = trusted.analyzer().functionAt(victim)->callees;
        if (!check(std::find(warnings.begin(), warnings.end(),
                             "analysis: stale proof: switch table at the entry") != warnings.end(),
                   "a restored cache supplies the injected warning") ||
            !check(std::find(callees.begin(), callees.end(), victim) != callees.end(),
                   "a restored cache supplies the invented self call edge")) return false;
    }

    unsigned serial = 0;
    // Case A: a single damaged payload byte, as an undetected bit flip produces.
    auto damaged = contents(cache);
    damaged[damaged.size() / 2] = static_cast<u8>(damaged[damaged.size() / 2] ^ 0x20);
    if (!check(writeBytes(cache, damaged), "damage the stale snapshot payload")) return false;
    {
        Session rebuilt;
        if (!open(&rebuilt, raw, source, project) || !mode(rebuilt, "full", "a damaged snapshot rebuilds") ||
            !check(rebuilt.analysisStatusText().find("checksum mismatch") != std::string::npos,
                   "the damaged payload is named as the reason") ||
            !staleApplied(rebuilt, "a rebuilt analysis") ||
            !sameSnapshot(snapshot(rebuilt), warm, "the rebuild matches the pre-injection snapshot") ||
            !equivalentFresh(rebuilt, raw, source, project, temporary, &serial, "damaged cache rebuild vs full"))
            return false;
    }

    auto republishUnder = [&](const std::string& dependency) {
        if (!success(AnalysisCache::save(cache, dependency, loaded), "republish under a changed identity")) return false;
        Session reader;
        if (!open(&reader, raw, source, project) || !mode(reader, "full", "a changed identity rebuilds") ||
            !check(reader.analysisStatusText().find("dependency identity changed") != std::string::npos,
                   "the changed identity is named as the reason") ||
            !staleApplied(reader, "an identity-rejected analysis")) return false;
        return equivalentFresh(reader, raw, source, project, temporary, &serial, "identity mismatch vs full");
    };
    // Case B: the same payload published under another engine identity. The
    // contents are complete and the checksum is valid, so only the engine field
    // can reject it.
    if (!republishUnder(replaceKeySegment(key, 1, "0142deadbeefcafe"))) return false;
    // Case C: the same payload published under another input identity.
    if (!republishUnder(replaceKeySegment(key, 2, "0123456789abcdef"))) return false;

    Session healed;
    if (!open(&healed, raw, source, project) || !mode(healed, "restored", "the advanced key republishes a usable cache") ||
        !staleApplied(healed, "the republished honest cache")) return false;
    std::cout << archName(architecture) << " stale proof fact contract passed\n";
    return true;
}

// A project file can come from somebody else, with a saved analysis whose checksum fits whatever is in it. A wrong
// byte at any place either refuses the snapshot or leaves a Program whose views all work, and the edits stay.
bool foreignSnapshots(Arch architecture) {
    TemporaryDirectory temporary;
    if (!check(temporary.valid(), "create owned temporary directory")) return false;
    const auto raw = fixture(architecture);
    const auto source = temporary.file("source.bin"), project = temporary.file("program.mint");
    const auto cache = project + ".analysis";
    if (!check(writeBytes(source, raw.bytes), "write test-only raw fixture")) return false;
    std::string honest;
    {
        Session session;
        if (!open(&session, raw, source, project) ||
            !success(session.editAnnotation(0x1000, "comment", "edit of the user"), "comment the entry")) return false;
        snapshot(session); // Builds the reference index, which the saved analysis holds too.
        honest = analysisSnapshot(session);
    }
    const auto valid = contents(cache), edits = contents(project);
    const auto key = storedDependencyKey(valid);
    const size_t begin = 32 + 4 + key.size();
    if (!check(!key.empty() && begin < valid.size(), "the snapshot has a key and a payload")) return false;
    Session alone;
    if (!success(alone.openRawPath(source, architecture, 0x1000, 0x1000), "open the image without a project")) return false;
    // The first two of the three checks that a saved analysis has to pass, without a project that is written each time.
    const auto plausible = [&] {
        CachedAnalysis cached;
        return AnalysisCache::load(cache, key, &cached).ok() && CodeAnalyzer().restore(alone.image(), {}, cached.analysis).ok();
    };
    if (!check(plausible(), "the honest snapshot passes them")) return false;
    size_t used = 0, refused = 0;
    const auto survives = [&](std::vector<u8> forged, const std::string& where) {
        repairEnvelope(&forged);
        if (!check(writeBytes(cache, forged), "write the forged snapshot")) return false;
        const bool accepted = plausible();
        // Of those that are refused here every 32nd goes the whole way too.
        if (!accepted && ++refused % 32) return true;
        Session reader;
        if (!open(&reader, raw, source, project)) return check(false, where + " keeps the project from opening");
        const auto taken = statusField(reader, "mode");
        if (taken == "restored") {
            if (!check(accepted, where + " is taken although a check refuses it")) return false;
            ++used;
            snapshot(reader); // Every view over whatever was taken.
        } else if (!check(taken == "full" && analysisSnapshot(reader) == honest, where + " leaves traces after a refusal")) {
            return false;
        }
        return check(reader.annotation(0x1000, "comment") == "edit of the user", where + " changes an edit") &&
               check(contents(project) == edits, where + " changes the stored Program");
    };
    for (size_t offset = begin; offset < valid.size(); ++offset) {
        auto forged = valid;
        forged[offset] = static_cast<u8>(forged[offset] ^ (offset % 2 ? 0x80 : 0x01));
        if (!survives(std::move(forged), "byte " + std::to_string(offset))) return false;
    }
    // Several places at once, with values that a single changed bit does not reach.
    u64 state = 0x9e3779b97f4a7c15ULL;
    const auto random = [&](size_t bound) {
        state ^= state << 13; state ^= state >> 7; state ^= state << 17;
        return static_cast<size_t>(state % bound);
    };
    for (unsigned round = 0; round < 400; ++round) {
        auto forged = valid;
        for (size_t left = 1 + random(4); left; --left) {
            const size_t offset = begin + random(forged.size() - begin);
            const u8 values[] = {0x00, 0x7f, 0xff, static_cast<u8>(random(256))};
            for (size_t i = offset, end = std::min(forged.size(), offset + 1 + random(8)); i < end; ++i) forged[i] = values[random(4)];
        }
        if (!survives(std::move(forged), "random change " + std::to_string(round))) return false;
    }
    if (!check(used && refused >= 32, "both outcomes occur")) return false;
    std::cout << archName(architecture) << " foreign snapshots: " << valid.size() - begin << " bytes, " << used << " used, "
              << refused << " refused at once\n";
    return true;
}

bool integration(Arch architecture) {
    TemporaryDirectory temporary;
    if (!check(temporary.valid(), "create owned temporary directory")) return false;
    const auto fixtureData = fixture(architecture);
    const auto source = temporary.file("source.bin"), project = temporary.file("program.mint");
    const auto cache = project + ".analysis";
    if (!check(writeBytes(source, fixtureData.bytes), "write test-only raw fixture")) return false;
    Session session;
    if (!open(&session, fixtureData, source, project) || !mode(session, "full", "cold Program discovery is full") ||
        !check(session.analyzer().functions().size() == 3, "entry and two direct callees are discovered") ||
        !success(session.editAnnotation(0x1080, "data", "pointer"), "define authoritative pointer data") ||
        !mode(session, "full", "structural data edit triggers full discovery")) return false;
    snapshot(session); // Builds and durably saves the lazily computed reference index.
    if (!check(session.program().referencesReady(), "reference index is ready before metadata edits") ||
        !check(!contents(cache).empty(), "derived Program Database companion is saved")) return false;

    const auto analysisBeforeMetadata = analysisSnapshot(session);
    for (const auto& item : std::vector<std::pair<std::string, std::string>>{
             {"name", "cache_entry"}, {"comment", "durable cache comment"}, {"bookmark", "cache bookmark"}}) {
        if (!success(session.editAnnotation(0x1000, item.first, item.second), "edit " + item.first + " metadata") ||
            !mode(session, "metadata", "metadata edit skips code rediscovery") ||
            !check(statusField(session, "functions") == "0", "metadata update affects zero discovered functions") ||
            !check(session.program().referencesReady(), "metadata edit preserves authoritative reference index") ||
            !check(analysisSnapshot(session) == analysisBeforeMetadata, "metadata edit preserves every discovery field")) return false;
    }
    const auto warmExpected = snapshot(session);
    const auto warmCache = contents(cache);
    if (!check(!warmCache.empty(), "warm native derived state is persisted")) return false;
    {
        Session reopened;
        if (!open(&reopened, fixtureData, source, project) || !mode(reopened, "restored", "warm reopen restores Program Database") ||
            !check(reopened.program().referencesReady(), "warm reopen restores ready code/data reference index") ||
            !sameSnapshot(snapshot(reopened), warmExpected, "warm derived state matches original")) return false;
    }

    // Invalid derived state cannot discard or reinterpret the user Program.
    auto truncated = warmCache; truncated.resize(warmCache.size() / 2);
    if (!check(writeBytes(cache, truncated), "truncate owned derived cache fixture")) return false;
    {
        Session reopened;
        if (!open(&reopened, fixtureData, source, project) || !mode(reopened, "full", "truncated cache falls back to full discovery") ||
            !check(reopened.annotation(0x1000, "comment") == "durable cache comment", "truncated cache keeps annotations") ||
            !sameSnapshot(snapshot(reopened), warmExpected, "truncated-cache fallback is equivalent")) return false;
    }
    auto corrupt = warmCache; corrupt[0] ^= 0x80;
    if (!check(writeBytes(cache, corrupt), "corrupt owned derived cache header")) return false;
    {
        Session reopened;
        if (!open(&reopened, fixtureData, source, project) || !mode(reopened, "full", "corrupt cache falls back to full discovery") ||
            !check(reopened.annotation(0x1000, "name") == "cache_entry", "corrupt cache keeps user symbol") ||
            !sameSnapshot(snapshot(reopened), warmExpected, "corrupt-cache fallback is equivalent")) return false;
    }

    unsigned oracleSerial = 0;
    if (!success(session.editAnnotation(fixtureData.patchAddress, "patch", fixtureData.immediatePatch), "patch arithmetic immediate") ||
        !mode(session, "incremental", "unchanged-flow arithmetic patch uses incremental update") ||
        !check(statusField(session, "functions") == "1", "safe arithmetic patch updates one owning function") ||
        !check(session.decompiledCFor(0x1020).find("9") != std::string::npos, "incremental bytes reach decompiler") ||
        !equivalentFresh(session, fixtureData, source, project, temporary, &oracleSerial, "incremental vs fresh full") ||
        !success(session.undoEdit(false), "undo arithmetic patch") ||
        !mode(session, "incremental", "safe patch undo uses incremental update") ||
        !equivalentFresh(session, fixtureData, source, project, temporary, &oracleSerial, "incremental undo vs full") ||
        !success(session.undoEdit(true), "redo arithmetic patch") ||
        !mode(session, "incremental", "safe patch redo uses incremental update") ||
        !equivalentFresh(session, fixtureData, source, project, temporary, &oracleSerial, "incremental redo vs full")) return false;

    // An older valid cache belongs to a different authoritative patch model.
    if (!check(writeBytes(cache, warmCache), "install structurally stale cache fixture")) return false;
    {
        Session reopened;
        if (!open(&reopened, fixtureData, source, project) || !mode(reopened, "full", "model-mismatched cache is not restored") ||
            !check(reopened.annotation(fixtureData.patchAddress, "patch") == fixtureData.immediatePatch,
                   "stale cache cannot discard persisted patch") ||
            !equivalentFresh(reopened, fixtureData, source, project, temporary, &oracleSerial, "model mismatch fallback vs full")) return false;
    }
    if (fixtureData.patchAddress != fixtureData.branchPatchAddress &&
        !success(session.editAnnotation(fixtureData.patchAddress, "patch", ""), "remove immediate-only overlay before replacing opcode")) return false;
    if (!success(session.editAnnotation(fixtureData.branchPatchAddress, "patch", fixtureData.branchPatch), "patch control-flow opcode") ||
        !mode(session, "full", "control-flow change safely falls back to full discovery") ||
        !equivalentFresh(session, fixtureData, source, project, temporary, &oracleSerial, "control-flow fallback vs full") ||
        !success(session.undoEdit(false), "undo control-flow patch") ||
        !mode(session, "full", "undo control-flow change performs full discovery") ||
        !equivalentFresh(session, fixtureData, source, project, temporary, &oracleSerial, "control-flow undo vs full") ||
        !success(session.undoEdit(true), "redo control-flow patch") ||
        !mode(session, "full", "redo control-flow change performs full discovery") ||
        !equivalentFresh(session, fixtureData, source, project, temporary, &oracleSerial, "control-flow redo vs full")) return false;
    if (!success(session.editAnnotation(0x1090, "patch", "a5"), "patch bytes without a known code owner") ||
        !mode(session, "full", "unknown data dependency safely falls back to full discovery") ||
        !equivalentFresh(session, fixtureData, source, project, temporary, &oracleSerial, "unknown-data fallback vs full") ||
        !check(contents(source) == fixtureData.bytes, "cache/reanalysis never changes source input") ||
        !check(session.annotation(0x1000, "bookmark") == "cache bookmark", "all reanalysis preserves authoritative annotations")) return false;
    std::cout << archName(architecture) << " Program cache/incremental integration passed\n";
    return true;
}

// ---------------------------------------------------------------------------
// STATE-07: the three sources have to describe the same revision.
//
// An incremental result, a restored result and a fresh full result are compared
// fact class by fact class, so a shortcut that serves one class of stale data
// names the class it broke instead of only moving a count. Every step runs one
// metadata, one patch, one table and one boundary edit, and each step is
// compared against an independent cacheless full analysis of the same overlay.
// The mutation block then substitutes one class with its pre-edit value and
// requires the comparison to fail in exactly that class.
//
// Deliberately absent from the facts: raw pointer addresses of the snapshot
// strings and the discovery order of the function vector (see the limits in
// docs/production/state-transactions.md).
// ---------------------------------------------------------------------------

struct BreadthFixture {
    Arch architecture = Arch::kX86_64;
    std::vector<u8> bytes;
    Address seed = 0x1070;
    Address callSite = 0, branchSite = 0, caseSite = 0;
    Address tableEntry0 = 0, tableEntry2 = 0;
    std::string callReplacement, branchReplacement, caseReplacement;
    std::string tableEntry0Bytes, tableEntry2Bytes;  // empty when the arch has no recovered table
};

// One call graph, one conditional, one indirect dispatch, one seeded gap and two
// pointer words in the same read/execute blob. Everything an edit needs is a
// byte range inside it, so the three edit classes are the same shape on every
// architecture and only the encoding differs.
BreadthFixture breadthFixture(Arch architecture) {
    BreadthFixture result;
    result.architecture = architecture;
    // Only the x86-64 switch matcher insists on a real ELF64 container, because
    // it proves the table lives in a non-writable, file-backed segment. The other
    // two architectures run the same shape out of a raw blob.
    const bool elf = architecture == Arch::kX86_64;
    const Address tableBase = elf ? 0x2000 : 0x1400;
    result.bytes.assign(elf ? 0xa00 : 0x700, 0xcc);
    auto& bytes = result.bytes;
    if (elf) {
        elf::Ehdr header{};
        const u8 ident[] = {0x7f, 'E', 'L', 'F', 2, 1, 1};
        std::memcpy(header.ident, ident, sizeof(ident));
        header.type = elf::kEtDyn;
        header.machine = 62;
        header.version = 1;
        header.entry = 0x1000;
        header.phoff = sizeof(header);
        header.phentsize = sizeof(elf::Phdr);
        header.phnum = 2;
        header.ehsize = sizeof(header);
        std::memcpy(bytes.data(), &header, sizeof(header));
        elf::Phdr code{};
        code.type = elf::kPtLoad;
        code.flags = elf::kPfR | elf::kPfX;
        code.offset = 0x200;
        code.vaddr = 0x1000;
        code.filesz = code.memsz = 0x600;
        code.align = 1;
        elf::Phdr data{};
        data.type = elf::kPtLoad;
        data.flags = elf::kPfR;
        data.offset = 0x800;
        data.vaddr = 0x2000;
        data.filesz = data.memsz = 0x200;
        data.align = 1;
        std::memcpy(bytes.data() + sizeof(header), &code, sizeof(code));
        std::memcpy(bytes.data() + sizeof(header) + sizeof(code), &data, sizeof(data));
    }
    // `put`/`word` address file offsets in the raw case; the ELF case keeps the
    // code 0x200 bytes into the file, so the offset is shifted by the caller's
    // vaddr difference instead.
    const size_t shift = elf ? 0x200 : 0;
    const auto emplace = [&](size_t offset, std::initializer_list<u8> sequence) {
        size_t cursor = offset + shift;
        for (u8 value : sequence) bytes[cursor++] = value;
    };
    const auto word = [&](size_t offset, u32 value) { store<u32>(&bytes, offset + shift, value); };
    if (architecture == Arch::kAArch64) {
        word(0x000, 0xa9bf7bfd);  // stp x29,x30,[sp,#-0x10]!
        word(0x004, 0x2a0003f3);  // mov w19,w0
        word(0x008, 0x9400001e);  // bl 0x1080
        word(0x00c, 0x94000021);  // bl 0x1090
        word(0x010, 0x71000a7f);  // cmp w19,#2
        word(0x014, 0x540000e0);  // b.hi 0x1030
        word(0x018, 0x34000153);  // cbz w19,0x1040
        word(0x01c, 0x1400000d);  // b 0x1050
        word(0x020, 0xd65f03c0);  // ret
        for (size_t at = 0x024; at < 0x030; at += 4) word(at, 0x1f2003d5);  // nop
        word(0x030, 0x52800160);  // mov w0,#11 (default body)
        word(0x034, 0x1400001f);  // b 0x10b0
        for (size_t at = 0x038; at < 0x040; at += 4) word(at, 0x1f2003d5);
        word(0x040, 0x52800180);  // mov w0,#12
        word(0x044, 0x1400001b);  // b 0x10b0
        for (size_t at = 0x048; at < 0x050; at += 4) word(at, 0x1f2003d5);
        word(0x050, 0x528001a0);  // mov w0,#13
        word(0x054, 0x14000017);  // b 0x10b0
        for (size_t at = 0x058; at < 0x070; at += 4) word(at, 0x1f2003d5);
        word(0x070, 0x7100001f);  // cmp w0,#0 — the seed's own conditional
        word(0x074, 0x54000040);  // b.eq 0x107c, both sides local to the seed
        word(0x078, 0xd65f03c0);
        word(0x07c, 0xd65f03c0);
        word(0x080, 0x11000400);  // add w0,w0,#1
        word(0x084, 0xd65f03c0);
        for (size_t at = 0x088; at < 0x090; at += 4) word(at, 0x1f2003d5);
        word(0x090, 0x528000e0);  // mov w0,#7
        word(0x094, 0xd65f03c0);
        for (size_t at = 0x098; at < 0x0a0; at += 4) word(at, 0x1f2003d5);
        word(0x0a0, 0x528000a0);  // mov w0,#5
        word(0x0a4, 0xd65f03c0);
        for (size_t at = 0x0a8; at < 0x0b0; at += 4) word(at, 0x1f2003d5);
        word(0x0b0, 0xd65f03c0);  // shared epilogue
        for (size_t at = 0x0b4; at < 0x100; at += 4) word(at, 0x1f2003d5);
        result.callSite = 0x100c;
        result.callReplacement = "25 00 00 94";  // bl 0x10a0
        result.branchSite = 0x1074;
        result.branchReplacement = "02 00 00 14"; // b 0x107c (was b.eq)
        result.caseSite = 0x1030;                  // default body immediate
        result.caseReplacement = "c0 01 80 52";    // mov w0,#14
    } else if (architecture == Arch::kArm32) {
        word(0x000, 0xe92d4010);  // push {r4,lr}
        word(0x004, 0xeb000005);  // bl 0x1020
        word(0x008, 0xeb00001c);  // bl 0x1080
        word(0x00c, 0xe1a04000);  // mov r4,r0
        word(0x010, 0xe3540002);  // cmp r4,#2
        word(0x014, 0x8a000005);  // bhi 0x1030
        word(0x018, 0x0a000008);  // beq 0x1040
        word(0x01c, 0xea00000b);  // b 0x1050
        word(0x020, 0xe8bd8010);  // pop {r4,pc}
        for (size_t at = 0x024; at < 0x030; at += 4) word(at, 0xe1a00000);
        word(0x030, 0xe3a0000b);  // mov r0,#11 (default body)
        word(0x034, 0xe12fff1e);
        for (size_t at = 0x038; at < 0x040; at += 4) word(at, 0xe1a00000);
        word(0x040, 0xe3a0000c);
        word(0x044, 0xe12fff1e);
        for (size_t at = 0x048; at < 0x050; at += 4) word(at, 0xe1a00000);
        word(0x050, 0xe3a0000d);
        word(0x054, 0xe12fff1e);
        for (size_t at = 0x058; at < 0x060; at += 4) word(at, 0xe1a00000);
        word(0x060, 0x47702009);  // Thumb: movs r0,#9; bx lr
        for (size_t at = 0x064; at < 0x070; at += 4) word(at, 0x46c046c0);  // Thumb nop; nop
        word(0x070, 0xe3500000);  // cmp r0,#0 — the seed's own conditional
        word(0x074, 0x0a000000);  // beq 0x107c, both sides local to the seed
        word(0x078, 0xe12fff1e);  // fallthrough exit
        word(0x07c, 0xe12fff1e);  // taken exit
        word(0x080, 0xe2800001);  // add r0,r0,#1
        word(0x084, 0xe12fff1e);
        for (size_t at = 0x088; at < 0x090; at += 4) word(at, 0xe1a00000);
        word(0x090, 0xe3a00007);
        word(0x094, 0xe12fff1e);
        for (size_t at = 0x098; at < 0x0a0; at += 4) word(at, 0xe1a00000);
        word(0x0a0, 0xe3a00005);
        word(0x0a4, 0xe12fff1e);
        for (size_t at = 0x0a8; at < 0x100; at += 4) word(at, 0xe1a00000);
        result.callSite = 0x1004;
        result.callReplacement = "15 00 00 fa";  // blx 0x1060, a Thumb-only body
        result.branchSite = 0x1074;
        result.branchReplacement = "00 00 00 ea"; // b 0x107c (was beq)
        result.caseSite = 0x1030;
        result.caseReplacement = "0e 00 a0 e3";   // mov r0,#14
    } else {
        // The calls sit in their own block: the guard block has to be a bare
        // `mov/cmp/ja` so the proven zero-extension of the index is inside it.
        bytes[shift + 0x000] = 0x55;                                  // push rbp
        emplace(0x001, {0xe8, 0x7a, 0x00, 0x00, 0x00});           // call 0x1080
        emplace(0x006, {0xe8, 0x85, 0x00, 0x00, 0x00});           // call 0x1090
        emplace(0x00b, {0xeb, 0x03});                             // jmp 0x1010 (block end)
        emplace(0x010, {0x89, 0xf8});                             // mov eax,edi
        emplace(0x012, {0x83, 0xf8, 0x02});                       // cmp eax,2
        emplace(0x015, {0x77, 0x1e});                             // ja 0x1035
        emplace(0x017, {0x48, 0x8d, 0x0d, 0x00, 0x00, 0x00, 0x00}); // lea rcx,[rip+table]
        emplace(0x01e, {0x48, 0x63, 0x04, 0x81});                 // movsxd rax,[rcx+rax*4]
        emplace(0x022, {0x48, 0x01, 0xc8});                       // add rax,rcx
        emplace(0x025, {0xff, 0xe0});                             // jmp rax
        emplace(0x027, {0x5d, 0xc3});                             // pop rbp; ret
        emplace(0x035, {0xb8, 0x63, 0x00, 0x00, 0x00});           // mov eax,99 (default body)
        emplace(0x03a, {0xeb, 0xeb});                             // jmp 0x1027
        emplace(0x040, {0xb8, 0x0b, 0x00, 0x00, 0x00});           // mov eax,11
        emplace(0x045, {0xe9, 0xdd, 0xff, 0xff, 0xff});           // jmp 0x1027
        emplace(0x050, {0xb8, 0x0c, 0x00, 0x00, 0x00});
        emplace(0x055, {0xeb, 0xd0});
        emplace(0x060, {0xb8, 0x0d, 0x00, 0x00, 0x00});
        emplace(0x065, {0xeb, 0xc0});
        // The seed is its own conditional: the switch guard is patched later and
        // would otherwise take the recovered table away with it.
        emplace(0x070, {0x83, 0xff, 0x00});                           // cmp edi,0
        emplace(0x073, {0x77, 0x05});                                 // ja 0x107a
        emplace(0x075, {0xb8, 0x01, 0x00, 0x00, 0x00});               // mov eax,1
        emplace(0x07a, {0xc3, 0xcc});                                 // ret
        emplace(0x080, {0x8d, 0x47, 0x01, 0xc3});                 // lea eax,[rdi+1]; ret
        emplace(0x090, {0xb8, 0x07, 0x00, 0x00, 0x00, 0xc3});     // mov eax,7; ret
        emplace(0x0a0, {0xb8, 0x05, 0x00, 0x00, 0x00, 0xc3});     // mov eax,5; ret
        result.callSite = 0x1006;
        result.callReplacement = "e8 95 00 00 00";            // call 0x10a0
        result.branchSite = 0x1073;
        result.branchReplacement = "eb";                      // jmp 0x107a (was ja)
        result.caseSite = 0x1041;
        result.caseReplacement = "0e";                        // mov eax,14
        store<u32>(&bytes, shift + 0x01a, tableBase - 0x101e);
        // A three-entry relative table whose case 2 shares case 1's destination:
        // a proven mapping that is not one-to-one.
        const auto table = [&](size_t entry, Address target) {
            store<u32>(&bytes, (elf ? 0x800 : 0x400) + entry * 4, static_cast<u32>(target - tableBase));
        };
        table(0, 0x1040);
        table(1, 0x1050);
        table(2, 0x1050);
        std::ostringstream low, high;
        for (Address target : {Address{0x1040}, Address{0x1050}}) {
            const u32 value = static_cast<u32>(target - tableBase);
            std::ostringstream text;
            for (unsigned n = 0; n < 4; ++n) { if (n) text << ' '; text << std::hex << std::setw(2) << std::setfill('0') << ((value >> (n * 8)) & 255); }
            (target == 0x1040 ? low : high) << text.str();
        }
        result.tableEntry0Bytes = low.str();
        result.tableEntry2Bytes = high.str();
        result.tableEntry0 = tableBase;
        result.tableEntry2 = tableBase + 8;
    }
    // Two user pointer words outside the code: xrefs leave the listing and enter
    // the reference index, which is what the callgraph class compares.
    const Address pointerSize = architecture == Arch::kX86_64 || architecture == Arch::kAArch64 ? 8 : 4;
    if (pointerSize == 8) {
        store<u64>(&bytes, shift + 0x500, 0x1080);
        store<u64>(&bytes, shift + 0x510, 0x10a0);
    } else {
        store<u32>(&bytes, shift + 0x500, 0x1080);
        store<u32>(&bytes, shift + 0x510, 0x10a0);
    }
    return result;
}

bool open(Session* session, const BreadthFixture& fixture, const std::string& source, const std::string& project) {
    const auto opened = fixture.architecture == Arch::kX86_64
        ? session->openPath(source)
        : session->openRawPath(source, fixture.architecture, 0x1000, 0x1000);
    return success(opened, "open breadth fixture") &&
           success(session->attachProject(project), "attach breadth Program") &&
           success(session->analyze(), "analyze/restore breadth Program");
}

std::unique_ptr<Session> breadthOracle(const BreadthFixture& fixture, const std::string& source,
                                       const std::string& project, const TemporaryDirectory& temporary,
                                       unsigned* serial, const std::string& description) {
    const auto oracleProject = temporary.file("breadth-oracle-" + std::to_string((*serial)++) + ".mint");
    if (!check(writeBytes(oracleProject, contents(project)), description + ": copy authoritative annotations"))
        return nullptr;
    auto oracle = std::make_unique<Session>();
    if (!success(fixture.architecture == Arch::kX86_64
                     ? oracle->openPath(source)
                     : oracle->openRawPath(source, fixture.architecture, 0x1000, 0x1000), description + ": open") ||
        !success(oracle->attachProject(oracleProject), description + ": attach overlay") ||
        !success(oracle->reanalyze(), description + ": force fresh full discovery") ||
        !mode(*oracle, "full", description + ": explicit reanalysis bypasses the cache"))
        return nullptr;
    return oracle;
}

// One edit, then the same revision from all three sources: the incremental
// result that is live, a reopen of the published cache, and an independent
// cacheless full analysis of the copied overlay.
bool breadthStep(Session& live, const BreadthFixture& fixture, const std::string& source,
                 const std::string& project, const TemporaryDirectory& temporary, unsigned* serial,
                 const std::string& expectedMode, const std::string& description) {
    if (!mode(live, expectedMode, description + ": edit path")) return false;
    auto oracle = breadthOracle(fixture, source, project, temporary, serial, description);
    if (!oracle) return false;
    const Facts incremental = facts(live);
    const Facts full = facts(*oracle);
    if (!sameFacts(incremental, full, description + ": incremental vs fresh-full", check)) return false;
    Session restored;
    if (!open(&restored, fixture, source, project) || !check(statusField(restored, "mode") == "restored",
        description + ": reopen restores (" + restored.analysisStatusText() + ")")) return false;
    const Facts cached = facts(restored);
    if (!sameFacts(cached, full, description + ": restored vs fresh-full", check)) return false;
    return sameFacts(cached, incremental, description + ": restored vs incremental", check);
}

bool neighboringBranchContract() {
    TemporaryDirectory temporary;
    if (!check(temporary.valid(), "create neighboring-branch fixture directory")) return false;
    auto fixture = breadthFixture(Arch::kAArch64);
    const Address neighbor = 0x1080;
    store<u32>(&fixture.bytes, 0x074, 0x54000060);  // b.eq 0x1080, with a local fallthrough
    const auto source = temporary.file("neighbor.bin"), project = temporary.file("neighbor.mint");
    Session live;
    unsigned serial = 0;
    if (!check(writeBytes(source, fixture.bytes), "write neighboring-branch fixture") ||
        !open(&live, fixture, source, project) ||
        !check(live.analyzer().functionAt(neighbor) != nullptr, "an independent call discovers the neighboring entry") ||
        !success(live.editAnnotation(fixture.seed, "function", "code"), "seed the branch function")) return false;
    facts(live);  // Warm the same rendering caches the oracle verifies after the edit.

    const std::string directJump = "03 00 00 14";
    const auto ownsNeighbor = [&]() {
        const auto* seed = live.analyzer().functionAt(fixture.seed);
        return seed != nullptr && std::binary_search(seed->instructions.begin(), seed->instructions.end(), neighbor);
    };
    if (!success(live.editAnnotation(fixture.branchSite, "patch", directJump), "jump unconditionally to the neighboring function") ||
        !breadthStep(live, fixture, source, project, temporary, &serial, "full", "neighboring entry branch patch") ||
        !check(live.analyzer().functionAt(neighbor) != nullptr && !ownsNeighbor(),
               "without a frame the branch leaves for the function that something calls") ||
        !success(live.undoEdit(false), "undo the neighboring entry branch patch") ||
        !breadthStep(live, fixture, source, project, temporary, &serial, "full", "neighboring entry branch undo") ||
        !success(live.undoEdit(true), "redo the neighboring entry branch patch") ||
        !breadthStep(live, fixture, source, project, temporary, &serial, "full", "neighboring entry branch redo")) return false;

    if (!success(live.undoEdit(false), "restore the conditional before defining the neighboring boundary") ||
        !success(live.editAnnotation(neighbor, "function", "code"), "declare an authoritative neighboring boundary") ||
        !success(live.editAnnotation(fixture.branchSite, "patch", directJump), "patch a branch to the authoritative boundary") ||
        !breadthStep(live, fixture, source, project, temporary, &serial, "full", "neighboring authoritative boundary patch") ||
        !check(live.analyzer().functionAt(fixture.seed) != nullptr && live.analyzer().functionAt(neighbor) != nullptr && !ownsNeighbor(),
               "the authoritative neighbor owns its body exclusively")) return false;
    return check(contents(source) == fixture.bytes, "neighboring branch analysis keeps the input unchanged");
}

bool equivalenceBreadth(Arch architecture) {
    TemporaryDirectory temporary;
    if (!check(temporary.valid(), "create breadth fixture directory")) return false;
    const auto raw = breadthFixture(architecture);
    const auto source = temporary.file("breadth.bin"), project = temporary.file("breadth.mint");
    if (!check(writeBytes(source, raw.bytes), "write breadth fixture input")) return false;
    Session live;
    unsigned serial = 0;
    if (!open(&live, raw, source, project) || !mode(live, "full", "an unknown input is discovered in full")) return false;

    // The fixture has to own the shapes the comparison is about, otherwise every
    // class below would pass vacuously.
    size_t functions = 0, callees = 0;
    std::vector<Address> entries;
    for (const auto& function : live.analyzer().functions()) {
        ++functions;
        callees += function.callees.size();
        entries.push_back(function.entry);
    }
    if (!check(functions >= 3 && callees >= 2, std::string(archName(architecture)) + " fixture has a call graph and several bodies") ||
        !check(std::find(entries.begin(), entries.end(), 0x10a0) == entries.end(),
               "the patch target is not a callee before the edit")) return false;
    if (raw.tableEntry0Bytes.empty()) {
        if (!check(live.analyzer().functionAt(0x1000)->resolvedIndirectJumps.empty(),
                   "a fixture without a table has no recovered case mapping")) return false;
    } else {
        const auto& jumps = live.analyzer().functionAt(0x1000)->resolvedIndirectJumps;
        if (!check(!jumps.empty() && !jumps.front().switchCases.empty(),
                   "the dispatch site starts with a proven case->target mapping") ||
            !check(jumps.front().switchCases.size() == 3 && jumps.front().switchCases[1].target ==
                       jumps.front().switchCases[2].target,
                   "the mapping is proven but not one-to-one")) return false;
    }
    const auto baseline = facts(live);

    // Metadata: rendering and the summaries that name the function move, nothing
    // decodes. Both classes are exercised without touching a byte.
    if (!success(live.editAnnotation(0x1000, "name", "breadth_entry"), "name the entry") ||
        !success(live.editAnnotation(0x1030, "comment", "default arm"), "comment the default arm") ||
        !breadthStep(live, raw, source, project, temporary, &serial, "metadata", "metadata edit")) return false;

    // ABI and type library: proto evidence, argument bindings and the type text
    // that a restored snapshot could quietly keep from before the edit.
    if (!success(live.defineType("Packet=struct{first:u32;second:u32}"), "define an authoritative type") ||
        !success(live.editAnnotation(0x1080, "prototype", "uint32_t(uint32_t value)"), "declare a prototype") ||
        !breadthStep(live, raw, source, project, temporary, &serial, "metadata", "prototype and type edit")) return false;
    if (!success(live.editAnnotation(0x1500, "data", "Packet*"), "type the pointer word as a tracked object") ||
        !success(live.editAnnotation(0x1510, "data", "Packet*"), "type the second pointer word") ||
        !check(live.referencesText(0x1500).find("user pointer") != std::string::npos,
               "the typed word enters the reference index") ||
        !breadthStep(live, raw, source, project, temporary, &serial, "full", "xref edit")) return false;

    // A local immediate: the decompiled body and its IR must be re-rendered from
    // the new bytes, not served from before the patch.
    if (!success(live.editAnnotation(raw.caseSite, "patch", raw.caseReplacement), "patch a case body immediate") ||
        // A patch of real instruction bytes stays local: the table-patch fallback
        // below must not turn every code patch into a program-wide rebuild.
        !check(statusField(live, "functions") == "1", "a code patch reanalyzes one owning function") ||
        !breadthStep(live, raw, source, project, temporary, &serial, "incremental", std::string(archName(architecture)) + " case body patch")) return false;

    // The table: the case->target mapping changes while the target set stays the
    // same, so a set- or count-based comparison would not see it.
    if (!raw.tableEntry0Bytes.empty()) {
        const auto targetsBefore = live.analyzer().functionAt(0x1000)->resolvedIndirectJumps.front().targets;
        if (!success(live.editAnnotation(raw.tableEntry0, "patch", raw.tableEntry2Bytes), "remap case 0 onto case 1") ||
            !success(live.editAnnotation(raw.tableEntry2, "patch", raw.tableEntry0Bytes), "remap case 2 onto case 0") ||
            !check(live.analyzer().functionAt(0x1000)->resolvedIndirectJumps.front().targets == targetsBefore,
                   "the table edit keeps every target address")) return false;
        // The edited bytes belong to no function, so the mapping and the case
        // labels rendered from it are stale under the program-wide table row; a
        // function-scoped code-patch row would leave them current and serve the
        // pre-remap labels.
        if (!check(live.derivedStatusText().find("ir STALE by table-patch") != std::string::npos &&
                   live.derivedStatusText().find("pseudo-c STALE by table-patch") != std::string::npos,
                   "a table remap is a program-wide table patch (" + live.derivedStatusText() + ")")) return false;
        if (!breadthStep(live, raw, source, project, temporary, &serial, "full", "table remap")) return false;
    }

    // The call: one callee disappears, another appears, and both caller lists and
    // the reference index follow.
    if (!success(live.editAnnotation(raw.callSite, "patch", raw.callReplacement), "redirect the call") ||
        !check(live.analyzer().functionAt(0x1000) != nullptr, "the caller survives the redirect") ||
        !breadthStep(live, raw, source, project, temporary, &serial, "full", std::string(archName(architecture)) + " call redirect")) return false;
    const auto& calleesAfter = live.analyzer().functionAt(0x1000)->callees;
    const auto calls = [&](Address target) {
        return std::find(calleesAfter.begin(), calleesAfter.end(), target) != calleesAfter.end();
    };
    const Address addedCallee = raw.architecture == Arch::kArm32 ? 0x1060 : 0x10a0;
    const Address droppedCallee = raw.architecture == Arch::kArm32 ? 0x1020 : 0x1090;
    if (!check(calls(addedCallee), "the redirect added the new call edge") ||
        !check(!calls(droppedCallee), "the replaced call edge is gone")) return false;

    // A new function: membership and the summaries that list it. It carries its
    // own conditional so the switch guard above can stay untouched.
    const auto functionsBefore = live.analyzer().functions().size();
    if (!success(live.editAnnotation(raw.seed, "function", "code"), "seed a function in the gap") ||
        !check(live.analyzer().functions().size() == functionsBefore + 1, "the seed adds exactly one function") ||
        !breadthStep(live, raw, source, project, temporary, &serial, "full", "boundary seed")) return false;

    // The conditional: the seeded two-way branch block becomes an unconditional
    // one. The switch guard is a different branch and stays proven.
    const auto branchBlock = [&]() -> const BasicBlock* {
        for (const auto& function : live.analyzer().functions())
            for (const auto& block : function.cfg.blocks())
                if (raw.branchSite >= block.start && raw.branchSite < block.end) return &block;
        return nullptr;
    };
    const auto* before = branchBlock();
    if (!check(before != nullptr && before->successors.size() == 2,
               std::string(archName(architecture)) + " the branch block starts with a taken and a not-taken successor")) return false;
    const auto dumpLive = [&]() {
        if (!std::getenv("MINT_FACTS_DUMP")) return;
        std::cerr << "STATUS " << live.analysisStatusText() << '\n';
        for (const auto& function : live.analyzer().functions()) {
            std::cerr << "fn " << std::hex << function.entry << std::dec << " insns";
            for (auto a : function.instructions) std::cerr << ' ' << std::hex << a << std::dec;
            std::cerr << '\n';
            for (const auto& b : function.cfg.blocks())
                std::cerr << " blk " << b.id << ' ' << std::hex << b.start << ' ' << b.end << std::dec
                          << " term " << unsigned(b.terminator) << " n " << b.insnCount << " succ " << b.successors.size() << '\n';
        }
    };
    dumpLive();
    if (!success(live.editAnnotation(raw.branchSite, "patch", raw.branchReplacement), "make the branch unconditional"))
        return false;
    dumpLive();
    if (!breadthStep(live, raw, source, project, temporary, &serial, "full",
                     std::string(archName(architecture)) + " branch patch")) return false;
    const auto* patchedBlock = branchBlock();
    if (!check(patchedBlock != nullptr && patchedBlock->successors.size() == 1 &&
                   patchedBlock->successors.front().kind == EdgeKind::kJump,
               "an unconditional branch keeps exactly its jump successor")) return false;
    // The guard is a different branch: where the fixture has a table, its mapping
    // has to survive the patch of the seeded branch.
    if (!raw.tableEntry0Bytes.empty() &&
        !check(live.analyzer().functionAt(0x1000) != nullptr &&
                   !live.analyzer().functionAt(0x1000)->resolvedIndirectJumps.empty() &&
                   !live.analyzer().functionAt(0x1000)->resolvedIndirectJumps.front().switchCases.empty(),
               "the switch mapping survives a patch of the seeded branch")) return false;

    if (!check(contents(source) == raw.bytes, "no analysis path ever writes the input")) return false;

    // Every class must have moved at least once; otherwise the mutation block
    // below would pass without proving anything.
    const auto after = facts(live);
    std::string unused;
    const auto moved = differingClasses(baseline, after, &unused);
    for (const std::string& item : {"function membership and extents", "CFG edges and predecessors",
                                    "callees, callers and xrefs", "summaries and prototypes",
                                    "types and type bindings", "pseudo-C and IR facts"})
        if (!check(std::find(moved.begin(), moved.end(), item) != moved.end(),
                   "the edit sequence moves " + item)) return false;
    if (!raw.tableEntry0Bytes.empty() &&
        !check(std::find(moved.begin(), moved.end(), Facts::name(3)) != moved.end(),
               "the edit sequence moves the case mapping")) return false;
    if (architecture == Arch::kArm32 &&
        !check(std::find(moved.begin(), moved.end(), Facts::name(1)) != moved.end(),
               "the interworking patch moves a function's decode mode")) return false;

    // Negative half: substituting one class with its pre-edit value has to fail
    // in exactly that class. This is what a shortcut serving one stale artifact
    // produces, on the incremental and on the restored source alike.
    Session restored;
    if (!open(&restored, raw, source, project) || !mode(restored, "restored", "final state restores")) return false;
    for (Session* subject : {&live, &restored}) {
        const auto current = facts(*subject);
        for (size_t index = 0; index < Facts::kCount; ++index) {
            const std::string label = Facts::name(index);
            const bool constant = std::find(moved.begin(), moved.end(), label) == moved.end();
            Facts mutated = current;
            *mutated.at(index) = *baseline.at(index);
            std::string first;
            const auto classes = differingClasses(mutated, current, &first);
            if (constant) {
                // The fixture cannot move this class on this architecture: the
                // substitution is a no-op and proves nothing about the class.
                if (!check(classes.empty(), "the unchanged " + label + " survives a substitution")) return false;
            } else if (!check(classes.size() == 1 && classes[0] == label,
                              "a source serving the pre-edit " + label + " fails in exactly that class\n" + first)) {
                return false;
            } else {
                // The evidence file quotes this line, so it carries both sides
                // of the first difference instead of only the class name.
                std::string detail = first.substr(first.find('\n') + 1);
                for (auto& character : detail) if (character == '\n') character = ' ';
                std::cout << "  mutation " << label << " caught: " << detail << '\n';
            }
        }
    }
    // A comparison of two equal-length views is not a count: the same instruction
    // count with a different address is caught.
    const auto firstInstructionLine = [](const std::string& text) {
        std::istringstream input(text);
        std::string line, found;
        while (std::getline(input, line))
            if (!line.empty() && line.compare(0, 4, "insn") == 0) { found = line; break; }
        return found;
    };
    Facts retargeted = after;
    const auto instruction = firstInstructionLine(retargeted.modes);
    if (!check(!instruction.empty(), "the decode-mode view carries rendered instructions")) return false;
    const auto at = retargeted.modes.find(instruction);
    retargeted.modes.replace(at, instruction.size(), instruction + " 0");
    if (!check(!differingClasses(retargeted, after, &unused).empty(),
               "a view of identical length still fails when one field moves")) return false;
    std::cout << archName(architecture) << " source equivalence breadth passed\n";
    return true;
}
}  // namespace

int main() {
    const auto mismatch = mint::testing::firstSnapshotDifference("equal\npatch A\nlater",
                                                                  "equal\npatch B\nlater");
    bool ok = check(mismatch == "line 2, column 7\n  current: patch A\n  full:    patch B",
                    "first difference identifies the scenario's line and values");
    ok = serializerContracts() && ok;
    ok = boundedSnapshotContracts(Arch::kAArch64) && ok;
    ok = boundedSnapshotContracts(Arch::kX86_64) && ok;
    ok = sharedOwnerContract(Arch::kAArch64) && ok;
    ok = sharedOwnerContract(Arch::kX86_64) && ok;
    ok = localBranchContract(Arch::kAArch64) && ok;
    ok = localBranchContract(Arch::kX86_64) && ok;
    ok = reusedSessionContract() && ok;
    ok = cacheRecovery(Arch::kAArch64) && ok;
    ok = cacheRecovery(Arch::kX86_64) && ok;
    ok = staleProofFacts(Arch::kAArch64) && ok;
    ok = staleProofFacts(Arch::kX86_64) && ok;
    ok = foreignSnapshots(Arch::kAArch64) && ok;
    ok = foreignSnapshots(Arch::kX86_64) && ok;
    ok = integration(Arch::kAArch64) && ok;
    ok = integration(Arch::kX86_64) && ok;
    ok = neighboringBranchContract() && ok;
    ok = equivalenceBreadth(Arch::kX86_64) && ok;
    ok = equivalenceBreadth(Arch::kAArch64) && ok;
    ok = equivalenceBreadth(Arch::kArm32) && ok;
    std::cout << "Program cache contracts: " << checks << " checks, " << failures << " failures\n";
    return ok && failures == 0 ? 0 : 1;
}
