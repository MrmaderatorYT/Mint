// ABI-05: prototype and type edits rebuild every dependent binding at once, and
// an explicit prototype the target cannot map is reported, never re-read as
// another convention.
#include "mint/session.h"
#include "program_fresh_oracle.h"

#include <filesystem>
#include <fstream>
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

constexpr Address kCaller = 0x1000, kCallee = 0x1020;
struct Files {
    std::filesystem::path directory;
    std::string binary, project;
    Files() {
        auto name = (std::filesystem::temp_directory_path() / "mint-prototype-edit-XXXXXX").string();
        if (!mkdtemp(name.data())) std::abort();
        directory = name; binary = (directory / "input.bin").string(); project = (directory / "work.mint").string();
        const u32 code[] = {
            0xa9bf7bfd,  // stp x29, x30, [sp, #-16]!
            0xd2800560,  // mov x0, #43
            0xd28000e1,  // mov x1, #7
            0x94000005,  // bl callee
            0x91000400,  // add x0, x0, #1
            0xa8c17bfd,  // ldp x29, x30, [sp], #16
            0xd65f03c0,  // ret
            0xd503201f,
            0x8b010000,  // callee: add x0, x0, x1
            0xd65f03c0, 0xd503201f, 0xd503201f,
        };
        std::ofstream out(binary, std::ios::binary);
        for (u32 word : code) for (unsigned n = 0; n < 4; ++n) out.put(static_cast<char>(word >> (n * 8)));
    }
    ~Files() { std::error_code ignored; std::filesystem::remove_all(directory, ignored); }
};
void open(Session& session, const Files& files) {
    okay(session.openRawPath(files.binary, Arch::kAArch64, kCaller, kCaller), "open fixture");
    okay(session.attachProject(files.project), "attach project");
    okay(session.analyze(), "analyze fixture");
}
void fresh(Session& session, const Files& files, const std::string& step) {
    okay(testing::matchesFreshAnalysis(session, files.project, [&](Session& oracle) {
        return oracle.openRawPath(files.binary, Arch::kAArch64, kCaller, kCaller);
    }), step + " matches full analysis");
}
std::string body(Session& session, Address entry) { return session.decompiledCFor(entry); }

void prototypeEdits() {
    Files files; Session session; open(session, files);
    // Render everything first: a stale view can only be caught if it was cached.
    const auto initial = testing::analysisSnapshot(session);
    okay(session.editAnnotation(kCallee, "prototype", "uint64_t(uint64_t left, uint64_t right)"), "declare two inputs");
    const auto two = body(session, kCaller);
    require(has(two, "(uint64_t)(0x2b), (uint64_t)(0x7))"), "caller binds both declared inputs", two);
    require(has(body(session, kCallee), "(uint64_t left, uint64_t right)"), "callee signature follows the edit");
    require(has(session.interproceduralText(), "[authoritative]"), "prototype evidence follows the edit");
    fresh(session, files, "two-input prototype");
    okay(session.editAnnotation(kCallee, "prototype", "uint32_t(uint64_t left)"), "narrow the declaration");
    const auto one = body(session, kCaller);
    require(has(one, "(uint32_t(*)(uint64_t))") && has(one, "((uint64_t)(0x2b))") && !has(one, "(uint64_t)(0x7)"),
            "caller drops the undeclared input", one);
    fresh(session, files, "one-input prototype");

    const auto before = testing::analysisSnapshot(session);
    const auto revision = session.program().revision();
    for (const char* text : {"@sysv64 uint64_t(uint64_t left)", "@windows64 uint64_t(uint64_t left)",
                             "@riscv64 uint64_t(uint64_t left)", "uint64_t(Missing value)"})
        require(!session.editAnnotation(kCallee, "prototype", text).ok(), std::string("refuse ") + text);
    require(session.program().revision() == revision && testing::analysisSnapshot(session) == before,
            "a refused prototype changes neither the project nor any view");
    okay(session.undoEdit(false), "undo narrow declaration");
    require(body(session, kCaller) == two, "undo restores the two-input call");
    okay(session.undoEdit(false), "undo first declaration");
    require(testing::analysisSnapshot(session) == initial, "undo restores every inferred view");
    okay(session.undoEdit(true), "redo first declaration");
    require(body(session, kCaller) == two, "redo restores the two-input call");
}

void typeEdits() {
    Files files; Session session; open(session, files);
    okay(session.defineType("Pair=struct{a:u64;b:u64}"), "define a two-register aggregate");
    okay(session.editAnnotation(kCallee, "prototype", "uint64_t(Pair value)"), "pass the aggregate by value");
    const auto registers = body(session, kCaller), storage = session.abiText(kCallee);
    require(has(registers, "op_abi_unpack_Pair(0x2b, 0x7)"), "the aggregate binds x0 and x1", registers);
    fresh(session, files, "register aggregate");
    okay(session.defineType("Pair=struct{a:u64;b:u64;c:u64}"), "grow the aggregate past two registers");
    const auto indirect = body(session, kCaller);
    require(session.abiText(kCallee) != storage && !has(indirect, "op_abi_unpack_Pair(0x2b, 0x7)") &&
            has(indirect, "*(Pair*)(uintptr_t)(0x2b)"), "a type edit rebuilds the by-value binding", indirect);
    fresh(session, files, "indirect aggregate");
    okay(session.undoEdit(false), "undo the layout edit");
    require(body(session, kCaller) == registers && session.abiText(kCallee) == storage, "undo restores the binding");

    const auto before = testing::analysisSnapshot(session);
    const auto revision = session.program().revision();
    const auto erased = session.eraseType("Pair");
    require(!erased.ok() && has(erased.toString(), "prototype") && has(erased.toString(), "1020"),
            "erasing a type an explicit prototype depends on is refused and names the function", erased.toString());
    require(session.program().revision() == revision && testing::analysisSnapshot(session) == before,
            "the refused type edit changes nothing");
    okay(session.editAnnotation(kCallee, "prototype", "uint64_t(Pair* value)"), "a pointer needs no layout");
    okay(session.eraseType("Pair"), "the type is erasable once nothing passes it by value");
    fresh(session, files, "type erased");
}

// A project written by a build with another rule set, or edited by hand, can
// hold a declaration this target cannot map. It must stay visible and unapplied.
void unmappablePersistedPrototype() {
    for (const char* text : {"@sysv64 uint64_t(uint64_t left)", "uint64_t(Missing value)"}) {
        Files files;
        { Session session; open(session, files); okay(session.editAnnotation(kCallee, "comment", "seed"), "create the project"); }
        {
            Program program(8);
            std::string source;
            { Session session; open(session, files); source = session.program().get(0, "source"); }
            okay(program.open(files.project, source), "open the project store directly");
            okay(program.edit(kCallee, "prototype", text), "persist the unmappable declaration");
        }
        Session session; open(session, files);
        require(session.annotation(kCallee, "prototype") == text, "the declaration is kept as written");
        const auto caller = body(session, kCaller), callee = body(session, kCallee);
        require(!has(caller, "= op_unmapped_abi_call") && has(caller, "op_unmapped_abi_call(sub_1020);") && !has(caller, "= ((uint64_t(*)"),
                "the call result is not read from the default ABI register", caller);
        require(has(caller, "op_undefined(); /* declared ABI cannot be mapped */"), "the lost result is explicit", caller);
        require(session.decompileReportFor(kCaller).status == DecompileStatus::kPartial, "caller reports partial");
        require(has(callee, "Authoritative ABI cannot be mapped"), "callee names the mapping failure", callee);
        require(has(callee, "return op_undefined();"), "callee does not return the default ABI register", callee);
        fresh(session, files, "unmappable prototype");
        okay(session.defineType("Other=struct{a:u32}"), "an already unmappable prototype does not block type edits");
        okay(session.defineType("Missing=struct{a:u64}"), "the missing type can be supplied");
        if (has(text, "Missing"))
            require(has(body(session, kCaller), "= ((uint64_t(*)(Missing))"), "supplying the type maps the declaration", body(session, kCaller));
        okay(session.editAnnotation(kCallee, "prototype", "uint64_t(uint64_t left)"), "replace with a mappable declaration");
        require(has(body(session, kCaller), "= ((uint64_t(*)(uint64_t))"), "the binding recovers at once", body(session, kCaller));
        fresh(session, files, "repaired prototype");
    }
}
}  // namespace
int main() {
    prototypeEdits();
    typeEdits();
    unmappablePersistedPrototype();
    std::cout << checks << " prototype edit checks, " << failures << " failures\n";
    return failures ? 1 : 0;
}
