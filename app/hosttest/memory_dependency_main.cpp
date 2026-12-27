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
    // What was found out while somebody asked to stop can lack something. A script ends that request.
    const auto known = [&] { return !has(session.derivedStatusText(), "callees bodies=0 signatures=0 effects=0+0 types=0+0"); };
    std::string output;
    okay(session.runScript("", false, &output), "a script that nobody stops");
    require(known(), "it forgets nothing about the callees");
    session.requestCancel();
    okay(session.runScript("", false, &output), "a script after a stop request");
    require(!known(), "it forgets what was found out about the callees");
    okay(session.editAnnotation(kRoot, "comment", "again"), "ask for a new text");
    require(has(root(session), "again") && root(reference) == expected, "the text is a new one");
    okay(againstFresh(session, files), "the text after a stop request matches full analysis");
}

// A 32-bit Windows program that calls functions of other files. What such a call does to memory follows from
// the name behind its slot, and how many arguments it takes off the stack from the functions that call it.
constexpr Address kBase = 0x400000, kCaller = kBase + 0x1000, kStub = kBase + 0x1040, kFirst = kBase + 0x1060, kSecond = kBase + 0x1080;
struct WindowsFiles {
    std::filesystem::path directory;
    std::string binary, project;
    WindowsFiles() {
        auto name = (std::filesystem::temp_directory_path() / "mint-memory-dependency-XXXXXX").string();
        if (!mkdtemp(name.data())) std::abort();
        directory = name; binary = (directory / "input.exe").string(); project = (directory / "work.mint").string();
        std::vector<u8> bytes(0x600, 0);
        const auto put = [&](size_t at, u32 value, unsigned size = 4) { for (unsigned n = 0; n < size; ++n) bytes.at(at + n) = static_cast<u8>(value >> (n * 8)); };
        const auto text = [&](size_t at, const std::string& value) { std::copy(value.begin(), value.end(), bytes.begin() + static_cast<std::ptrdiff_t>(at)); };
        const auto code = [&](Address at, std::initializer_list<int> values) { size_t to = at - kBase - 0x1000 + 0x200; for (int value : values) bytes.at(to++) = static_cast<u8>(value); };
        text(0, "MZ"); put(0x3c, 0x80); text(0x80, "PE"); put(0x84, 0x14c, 2); put(0x86, 2, 2); put(0x94, 224, 2); put(0x96, 0x102, 2);
        put(0x98, 0x10b, 2); put(0xa8, 0x1000); put(0xb4, kBase); put(0xb8, 0x1000); put(0xbc, 0x200); put(0xd0, 0x3000); put(0xd4, 0x200); put(0xf4, 16);
        put(0x100, 0x2000); put(0x104, 60);  // The imports.
        text(0x178, ".text"); put(0x180, 0x200); put(0x184, 0x1000); put(0x188, 0x200); put(0x18c, 0x200); put(0x19c, 0x60000020);
        text(0x1a0, ".rdata"); put(0x1a8, 0x200); put(0x1ac, 0x2000); put(0x1b0, 0x200); put(0x1b4, 0x400); put(0x1c4, 0x40000040);
        put(0x40c, 0x2080); put(0x410, 0x2040);  // ucrtbase.dll: strlen and free.
        put(0x420, 0x2090); put(0x424, 0x2050);  // other.dll: take.
        put(0x440, 0x20a0); put(0x444, 0x20b0); put(0x450, 0x20c0);
        text(0x480, "ucrtbase.dll"); text(0x490, "other.dll"); text(0x4a2, "strlen"); text(0x4b2, "free"); text(0x4c2, "take");
        // push ebx; mov ebx, [esp+8]; mov dword ptr [ebx], 7; push ebx; call stub; add esp, 4; add eax, [ebx]; mov ebx, eax; call first; call second; mov eax, ebx; pop ebx; ret
        code(kCaller, {0x53, 0x8b, 0x5c, 0x24, 0x08, 0xc7, 0x03, 7, 0, 0, 0, 0x53, 0xe8, 0x2f, 0, 0, 0, 0x83, 0xc4, 0x04, 0x03, 0x03, 0x8b, 0xd8, 0xe8, 0x43, 0, 0, 0, 0xe8, 0x5e, 0, 0, 0, 0x8b, 0xc3, 0x5b, 0xc3});
        code(kStub, {0xff, 0x25, 0x40, 0x20, 0x40, 0x00});  // jmp [strlen]
        code(kFirst, {0x6a, 1, 0x6a, 2, 0xff, 0x15, 0x50, 0x20, 0x40, 0x00, 0x90, 0x90, 0x90, 0xc3});  // push 1; push 2; call [take]; nop; nop; nop; ret
        // push ebp; mov ebp, esp; push 5; push 3; push 4; call [take]; mov eax, [esp]; leave; ret
        code(kSecond, {0x55, 0x8b, 0xec, 0x6a, 5, 0x6a, 3, 0x6a, 4, 0xff, 0x15, 0x50, 0x20, 0x40, 0x00, 0x8b, 0x04, 0x24, 0xc9, 0xc3});
        std::ofstream(binary, std::ios::binary).write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    }
    ~WindowsFiles() { std::error_code ignored; std::filesystem::remove_all(directory, ignored); }
};
void importedFunctions() {
    struct Patch { const char* name; Address shown, at; const char* bytes; };
    for (const Patch& patch : {Patch{"a stub leads to another import", kCaller, kStub + 2, "44 20 40 00"},
                               Patch{"a caller takes the arguments of an import off the stack", kSecond, kFirst + 10, "83 c4 08"}}) {
        WindowsFiles files; Session session;
        okay(session.openPath(files.binary), "open the Windows program");
        okay(session.attachProject(files.project), "attach project"); okay(session.analyze(), "analyze it");
        const auto before = session.decompiledCFor(patch.shown);
        require(has(before, patch.shown == kCaller ? "strlen)(a_stack0)" : "take)(0x4, 0x3)"), "the call has the arguments of the import", before);
        okay(session.editAnnotation(patch.at, "patch", patch.bytes), patch.name);
        const auto after = session.decompiledCFor(patch.shown);
        require(has(after, patch.shown == kCaller ? "free)(a_stack0)" : "take)()"), std::string(patch.name) + ": the caller is rendered again", after);
        okay(testing::matchesFreshAnalysis(session, files.project, [&](Session& fresh) { return fresh.openPath(files.binary); }), std::string(patch.name) + ": matches full analysis");
        okay(session.undoEdit(false), std::string(patch.name) + ": undo");
        require(session.decompiledCFor(patch.shown) == before, std::string(patch.name) + ": undo restores the first evidence", session.decompiledCFor(patch.shown));
    }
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
    everyDependency(); typeRevision(); options(); unrelatedEdit(); cancelledEvidence(); importedFunctions(); oracleDetectsStaleReuse();
    std::cout << checks << " memory dependency checks, " << failures << " failures\n";
    return failures ? 1 : 0;
}
