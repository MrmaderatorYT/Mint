// MEM-05: a call summary, a type hypothesis or a memory fact may be reused only
// while every input it was derived from is unchanged. Each case edits one input of
// a caller two calls away, checks that the caller's evidence moved, and compares
// the whole Session with an independent full analysis.
#include "mint/analysis/invalidation.h"
#include "mint/session.h"
#include "program_fresh_oracle.h"

#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <unistd.h>

using namespace mint;
namespace {
unsigned checks = 0, failures = 0;
bool require(bool value, const std::string& label, const std::string& detail = {}) {
    ++checks;
    if (!value) { ++failures; std::cerr << "FAIL: " << label << '\n' << detail << '\n'; }
    return value;
}
void okay(const Status& status, const std::string& label) { require(status.ok(), label, status.toString()); }
bool has(const std::string& text, const std::string& part) { return text.find(part) != std::string::npos; }

constexpr Address kRoot = 0x1000, kMiddle = 0x1030, kLeaf = 0x1050;
struct Files {
    std::filesystem::path directory;
    std::string binary, project;
    Files() {
        auto name = (std::filesystem::temp_directory_path() / "mint-memory-dependency-XXXXXX").string();
        if (!mkdtemp(name.data())) std::abort();
        directory = name; binary = (directory / "input.bin").string(); project = (directory / "work.mint").string();
        const u32 code[] = {
            0xa9bf7bf3,  // root: stp x19, x30, [sp, #-16]!
            0xaa0003f3,  // mov x19, x0
            0xf9000261,  // str x1, [x19]
            0xaa1303e0,  // mov x0, x19
            0x94000008,  // bl middle
            0xf9400260,  // ldr x0, [x19]
            0xa8c17bf3,  // ldp x19, x30, [sp], #16
            0xd65f03c0,  // ret
            0xd503201f, 0xd503201f, 0xd503201f, 0xd503201f,
            0xa9bf7bff,  // middle: stp xzr, x30, [sp, #-16]!
            0xf9400009,  // ldr x9, [x0]
            0x94000006,  // bl leaf
            0xa8c17bff,  // ldp xzr, x30, [sp], #16
            0xd65f03c0,  // ret
            0xd503201f, 0xd503201f, 0xd503201f,
            0xf9400402,  // leaf: ldr x2, [x0, #8]
            0xf9400803,  // ldr x3, [x0, #16]
            0x8b030040,  // add x0, x2, x3
            0xd65f03c0,  // ret
            0xd503201f, 0xd503201f, 0xd503201f, 0xd503201f,
            0xf9000001,  // other: str x1, [x0]
            0xf9401002,  // ldr x2, [x0, #32]
            0xd65f03c0,  // ret
            0xd503201f,
        };
        std::ofstream out(binary, std::ios::binary);
        for (u32 word : code) for (unsigned n = 0; n < 4; ++n) out.put(static_cast<char>(word >> (n * 8)));
    }
    ~Files() { std::error_code ignored; std::filesystem::remove_all(directory, ignored); }
};
void open(Session& session, const Files& files) {
    okay(session.openRawPath(files.binary, Arch::kAArch64, kRoot, kRoot), "open fixture");
    okay(session.attachProject(files.project), "attach project");
    okay(session.analyze(), "analyze fixture");
}
Status againstFresh(Session& session, const Files& files) {
    return testing::matchesFreshAnalysis(session, files.project, [&](Session& oracle) {
        return oracle.openRawPath(files.binary, Arch::kAArch64, kRoot, kRoot);
    });
}
std::string root(Session& session) { return session.decompiledCFor(kRoot); }

struct Edit {
    const char* name;
    bool changesRoot;  // The caller's own text must move, not only its callee's.
    std::function<Status(Session&)> apply;
};
void everyDependency() {
    const std::vector<Edit> edits = {
        {"bytes of a transitive callee become a write", true,
         [](Session& s) { return s.editAnnotation(kLeaf + 4, "patch", "01 00 00 f9"); }},
        {"bytes of a transitive callee read another offset", true,
         [](Session& s) { return s.editAnnotation(kLeaf, "patch", "02 0c 40 f9"); }},
        {"call graph edge of the middle callee", true,
         [](Session& s) { return s.editAnnotation(kMiddle + 8, "patch", "0e 00 00 94"); }},
        {"call graph edge becomes unknown", true,
         [](Session& s) { return s.editAnnotation(kMiddle + 8, "patch", "20 01 3f d6"); }},
        {"prototype of a direct callee", true,
         [](Session& s) { return s.editAnnotation(kMiddle, "prototype", "uint64_t(uint64_t scalar)"); }},
        {"prototype of a transitive callee", true,
         [](Session& s) { return s.editAnnotation(kLeaf, "prototype", "uint64_t(uint64_t scalar)"); }},
        {"ABI declared for a direct callee", true,
         [](Session& s) { return s.editAnnotation(kMiddle, "prototype", "void(void)"); }},
        {"prototype of the caller", true,
         [](Session& s) { return s.editAnnotation(kRoot, "prototype", "uint64_t(uint64_t scalar, uint64_t value)"); }},
        // The raw image has no trusted symbol a library could match, so only the
        // absence of a stale result is checked; `invalidation` covers a match.
        {"imported signature library", false,
         [](Session& s) { return s.importLibrary("MINTSIG 1\nabi=aapcs64\nwrapped\tuint64_t(uint64_t scalar)\n", true); }},
    };
    for (const auto& edit : edits) {
        Files files; Session session; open(session, files);
        okay(session.editAnnotation(kMiddle, "name", "wrapped"), "name the callee a library can describe");
        const auto before = root(session);
        // The callee writes nothing but its own frame.
        require(has(before, "1 read-only calls") && has(before, "field_8"), "fixture imports memory and type facts", before);
        okay(edit.apply(session), edit.name);
        const auto after = root(session);
        require(!edit.changesRoot || after != before, std::string(edit.name) + ": the caller is rendered again", after);
        okay(againstFresh(session, files), std::string(edit.name) + ": matches full analysis");
        okay(session.undoEdit(false), std::string(edit.name) + ": undo");
        require(root(session) == before, std::string(edit.name) + ": undo restores the first evidence", root(session));
        okay(session.undoEdit(true), std::string(edit.name) + ": redo");
        require(root(session) == after, std::string(edit.name) + ": redo restores the second evidence", root(session));
        Session reopened; open(reopened, files);
        require(root(reopened) == after, std::string(edit.name) + ": reopen derives the same evidence", root(reopened));
    }
}

// A redefined type keeps its spelling in every prototype that names it.
void typeRevision() {
    Files files; Session session; open(session, files);
    okay(session.defineType("Packet=struct{head:u64;middle:u64;tail:u64}"), "define layout");
    okay(session.editAnnotation(kRoot, "prototype", "uint64_t(Packet* packet, uint64_t value)"), "bind layout");
    const auto before = root(session);
    require(has(before, "->head"), "fixture renders the declared field", before);
    okay(session.defineType("Packet=struct{first:u64;middle:u64;tail:u64}"), "redefine layout");
    require(has(root(session), "->first") && !has(root(session), "->head"), "a type revision reaches its users", root(session));
    okay(againstFresh(session, files), "type revision matches full analysis");
}

void options() {
    Files files; Session session; open(session, files);
    const auto before = root(session);
    okay(session.setAnalysisOption("follow-calls", false), "disable call following");
    okay(session.setAnalysisOption("linear-sweep", false), "disable linear sweep");
    require(!session.analyzer().functionAt(kLeaf), "the option removes the callee bodies");
    const auto without = root(session);
    require(has(without, "0 read-only calls") && has(without, "1 calls that write only what they can reach"),
            "a body the options no longer discover supplies no summary", without);
    okay(session.setAnalysisOption("follow-calls", true), "enable call following");
    okay(session.setAnalysisOption("linear-sweep", true), "enable linear sweep");
    require(root(session) == before, "restoring the options restores the evidence", root(session));
}

// Reuse is still reuse: an unrelated edit serves the stored result.
void unrelatedEdit() {
    Files files; Session session; open(session, files);
    const auto before = root(session);
    const auto builds = session.artifactBuilds(invalidation::Artifact::kPseudoC);
    okay(session.editAnnotation(kRoot, "bookmark", "seen"), "bookmark");
    require(root(session) == before && session.artifactBuilds(invalidation::Artifact::kPseudoC) == builds,
            "an edit no fact depends on keeps the stored evidence");
}

// A stop request makes every callee body unavailable. The evidence of that
// request is weaker than the inputs allow, so it must not be stored under them.
void cancelledEvidence() {
    Files files; Session session, reference; open(session, files); open(reference, files);
    const auto expected = root(reference);
    session.requestCancel();
    const auto stopped = session.decompileReportFor(kRoot);
    require(has(stopped.text(), "Stopped: callee memory and type evidence was not collected"), "a stopped request says so", stopped.text());
    require(session.artifactBuilds(invalidation::Artifact::kPseudoC) == 0, "a stopped request is not stored");
    okay(session.reanalyze(), "analyze again");
    require(root(session) == expected, "the next request uses the callee bodies", root(session));
}

// The oracle must be able to fail: with invalidation off the stale text is served.
void oracleDetectsStaleReuse() {
    Files files; Session session; open(session, files);
    const auto before = root(session);
    invalidation::setDisabled(true);
    const auto status = session.editAnnotation(kLeaf, "prototype", "uint64_t(uint64_t scalar)");
    const auto stale = root(session);
    invalidation::setDisabled(false);
    okay(status, "edit without invalidation");
    require(stale == before, "without invalidation the stored evidence is stale");
    require(!againstFresh(session, files).ok(), "the full-analysis comparison detects stale evidence");
}
}  // namespace
int main() {
    everyDependency(); typeRevision(); options(); unrelatedEdit(); cancelledEvidence(); oracleDetectsStaleReuse();
    std::cout << checks << " memory dependency checks, " << failures << " failures\n";
    return failures ? 1 : 0;
}
