// Long chains of computed jumps and calls. Each step is followed, however many there are, and the C text
// reads as if the jumps were direct. A function whose targets do not settle stays open alone: the ones next
// to it keep their jump, their jump table and the callback that only its address names.
#include <unistd.h>

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <regex>
#include <sstream>

#include "mint/analysis/code_analyzer.h"
#include "mint/decompile/c_emitter.h"
#include "mint/decompile/decompiler.h"
#include "mint/ir/lifter.h"
#include "mint/session.h"
#include "program_fresh_oracle.h"

using namespace mint;
namespace {

unsigned checks = 0, failures = 0;
bool check(bool condition, const std::string& label, const std::string& detail = {}) {
    ++checks;
    if (!condition) { ++failures; std::cerr << "FAIL computed chain: " << label << '\n' << detail; }
    return condition;
}
void okay(const Status& status, const std::string& label) {
    if (!check(status.ok(), label + ": " + status.toString())) std::exit(1);
}
size_t count(const std::string& text, const std::string& part) {
    size_t total = 0;
    for (size_t at = text.find(part); at != std::string::npos; at = text.find(part, at + part.size())) ++total;
    return total;
}
bool has(const std::string& text, const std::string& part) { return text.find(part) != std::string::npos; }

/// The recovered functions, and what a compiled copy of them has to answer. See computed_chain_c_test.cmake.
std::string runtime, expectations;

// --- a small AArch64 program ------------------------------------------------------------------------

constexpr Address kCode = 0x1000, kTables = 0x80000;
constexpr u32 kNop = 0xd503201f, kRet = 0xd65f03c0, kAddOne = 0x91000400 /* add x0, x0, #1 */;

class Assembly {
public:
    Address pc() const { return kCode + code_.size() * 4; }
    int label() { places_.push_back(kNoAddress); return static_cast<int>(places_.size()) - 1; }
    void at(int label) { places_[label] = pc(); }
    Address place(int label) const { return places_[label]; }
    void op(std::initializer_list<u32> words) { code_.insert(code_.end(), words); }
    void adr(u32 reg, int label, int less = 0) { reach(label, less, [=](i64 distance) {
        return 0x10000000u | (static_cast<u32>(distance) & 3) << 29 | (static_cast<u32>(distance >> 2) & 0x7ffff) << 5 | reg; }); }
    void adrTable(u32 reg) { const auto distance = static_cast<u32>(kTables + words_.size() * 4 - pc());
        op({0x10000000u | (distance & 3) << 29 | ((distance >> 2) & 0x7ffff) << 5 | reg}); }
    void b(int label) { reach(label, 0, [](i64 distance) { return 0x14000000u | (static_cast<u32>(distance >> 2) & 0x3ffffff); }); }
    void bl(int label) { reach(label, 0, [](i64 distance) { return 0x94000000u | (static_cast<u32>(distance >> 2) & 0x3ffffff); }); }
    void bhi(int label) { reach(label, 0, [](i64 distance) { return 0x54000008u | (static_cast<u32>(distance >> 2) & 0x7ffff) << 5; }); }
    void cbz(int label) { reach(label, 0, [](i64 distance) { return 0xb4000000u | (static_cast<u32>(distance >> 2) & 0x7ffff) << 5; }); }  // of x0
    /// The next words of the read-only tables: the distance from here to each label.
    void table(const std::vector<int>& labels) {
        const Address base = kTables + words_.size() * 4;
        for (int label : labels) { entries_.push_back({words_.size(), label, base}); words_.push_back(0); }
    }
    void name(const std::string& symbol, Address from) { symbols_.push_back({symbol, from, pc()}); }
    std::vector<u8> bytes() const;

private:
    template <class Encode> void reach(int label, int less, Encode encode) {
        const size_t at = code_.size();
        code_.push_back(0);
        fixes_.push_back([=](const std::vector<Address>& places, std::vector<u32>& code) {
            code[at] = encode(static_cast<i64>(places[label] - less) - static_cast<i64>(kCode + at * 4)); });
    }
    struct Symbol { std::string name; Address from, to; };
    struct Entry { size_t word; int label; Address base; };
    std::vector<u32> code_, words_;
    std::vector<Address> places_;
    std::vector<std::function<void(const std::vector<Address>&, std::vector<u32>&)>> fixes_;
    std::vector<Entry> entries_;
    std::vector<Symbol> symbols_;
};

std::vector<u8> Assembly::bytes() const {
    std::vector<u32> code = code_, words = words_;
    for (const auto& fix : fixes_) fix(places_, code);
    for (const Entry& entry : entries_) words[entry.word] = static_cast<u32>(places_[entry.label] - entry.base);
    std::vector<elf::Sym> symbols(1);
    std::string names(1, '\0');
    for (const Symbol& symbol : symbols_) {
        elf::Sym item{};
        item.name = static_cast<u32>(names.size());
        item.info = 0x12; item.shndx = 1; item.value = symbol.from; item.size = symbol.to - symbol.from;
        symbols.push_back(item);
        names += symbol.name + '\0';
    }
    std::vector<u8> out(sizeof(elf::Ehdr) + 2 * sizeof(elf::Phdr));
    const auto append = [&](const void* data, size_t size) {
        const size_t at = out.size();
        out.resize(at + size);
        if (size != 0) std::memcpy(out.data() + at, data, size);
        return at;
    };
    const size_t codeAt = append(code.data(), code.size() * 4), wordsAt = append(words.data(), words.size() * 4),
                 symbolsAt = append(symbols.data(), symbols.size() * sizeof(elf::Sym)), namesAt = append(names.data(), names.size());
    elf::Shdr sections[4]{};
    sections[1].type = 1; sections[1].flags = 6;  // PROGBITS, allocated and executable
    sections[1].addr = kCode; sections[1].offset = codeAt; sections[1].size = code.size() * 4;
    sections[2].type = 2; sections[2].offset = symbolsAt; sections[2].size = symbols.size() * sizeof(elf::Sym);
    sections[2].link = 3; sections[2].info = 1; sections[2].entsize = sizeof(elf::Sym);
    sections[3].type = 3; sections[3].offset = namesAt; sections[3].size = names.size();
    elf::Ehdr header{};
    const u8 ident[] = {0x7f, 'E', 'L', 'F', 2, 1, 1};
    std::memcpy(header.ident, ident, sizeof(ident));
    header.type = elf::kEtDyn; header.machine = 183; header.version = 1; header.entry = 0;
    header.phoff = sizeof(header); header.ehsize = sizeof(header);
    header.phentsize = sizeof(elf::Phdr); header.phnum = 2;
    header.shoff = append(sections, sizeof(sections)); header.shentsize = sizeof(elf::Shdr); header.shnum = 4; header.shstrndx = 3;
    elf::Phdr loads[2]{};
    loads[0].type = loads[1].type = elf::kPtLoad;
    loads[0].flags = elf::kPfR | elf::kPfX; loads[0].offset = codeAt; loads[0].vaddr = kCode;
    loads[0].filesz = loads[0].memsz = code.size() * 4; loads[0].align = loads[1].align = 1;
    loads[1].flags = elf::kPfR; loads[1].offset = wordsAt; loads[1].vaddr = kTables;
    loads[1].filesz = loads[1].memsz = words.size() * 4;
    std::memcpy(out.data(), &header, sizeof(header));
    std::memcpy(out.data() + sizeof(header), loads, sizeof(loads));
    return out;
}

/// What obfuscated code puts behind a jump: bytes that are no instruction, or that look like a function.
void junk(Assembly* program, size_t step) {
    if (step % 3 == 0) program->op({0xa9bf7bfd});                    // stp x29, x30, [sp, #-16]!
    else if (step % 3 == 1) program->op({0xffffffff});
    else program->op({0xd10083ff, 0xa9017bfd, 0x910043fd});          // sub sp, sp, #32; stp x29, x30, [sp, #16]; add x29, sp, #16
}

/// `steps` times: add x0, x0, #1; adr x16, next - 4; add x16, x16, #4; br x16.
void chain(Assembly* program, const std::string& name, size_t steps) {
    const Address from = program->pc();
    for (size_t step = 0; step < steps; ++step) {
        const int next = program->label();
        program->op({kAddOne});
        program->adr(16, next, 4);
        program->op({0x91001210, 0xd61f0200});
        junk(program, step);
        program->at(next);
    }
    program->op({kAddOne, kRet});
    program->name(name, from);
}

/// The same with a table: only the first instruction of the function gives its address. With `other` the function first
/// goes there when x0 is 0.
void walk(Assembly* program, const std::string& name, size_t steps, size_t filler, int other = -1) {
    const Address from = program->pc();
    std::vector<int> places;
    if (other >= 0) program->cbz(other);
    program->adrTable(11);
    for (size_t step = 0; step < steps; ++step) {
        places.push_back(program->label());
        program->op({0xb9800169u | static_cast<u32>(step) << 10, 0x8b0b0129, 0xd61f0120});  // ldrsw x9, [x11, #4n]; add x9, x9, x11; br x9
        junk(program, step);
        program->at(places.back());
        program->op({kAddOne});
        for (size_t n = 0; n < filler; ++n) program->op({kNop});
    }
    program->op({kRet});
    program->table(places);
    program->name(name, from);
}

/// A guarded jump table with four cases.
void choose(Assembly* program) {
    const Address from = program->pc();
    const int other = program->label();
    std::vector<int> cases;
    program->op({0x71000c1f});                                       // cmp w0, #3
    program->bhi(other);
    program->adrTable(9);
    program->op({0x2a0003e8, 0xb8a8792a, 0x8b0a012a, 0xd61f0140});   // mov w8, w0; ldrsw x10, [x9, x8, lsl #2]; add x10, x9, x10; br x10
    for (u32 n = 0; n < 4; ++n) {
        cases.push_back(program->label());
        program->at(cases.back());
        program->op({0x52800000u | (n * 11 + 5) << 5, kRet});        // mov w0, #...; ret
    }
    program->at(other);
    program->op({0x52800000, kRet});
    program->table(cases);
    program->name("choose", from);
}

/// One of the two ways to the end is a computed jump, and each brings its own value.
void join(Assembly* program) {
    const Address from = program->pc();
    const int other = program->label(), meet = program->label();
    program->cbz(other);
    program->op({0xd2800021});                                       // mov x1, #1
    program->adr(9, meet);
    program->op({0xd61f0120, 0xffffffff});                           // br x9
    program->at(other);
    program->op({0xd2800041});                                       // mov x1, #2
    program->at(meet);
    program->op({0x8b010000, kRet});                                 // add x0, x0, x1; ret
    program->name("join", from);
}

/// Stores the address of a function that nothing else leads to.
void keep(Assembly* program, int callback) {
    const Address from = program->pc();
    program->adr(9, callback);
    program->op({0xf9000029, kRet});                                 // str x9, [x1]; ret
    program->name("keep", from);
    program->at(callback);
    program->op({0x531d7008, 0x11002500, kRet});                     // lsl w8, w0, #3; add w0, w8, #9; ret
}

// --- looking at the result --------------------------------------------------------------------------

/// Everything the graph says, as text.
std::string state(const CodeAnalyzer& analyzer) {
    std::ostringstream out;
    out << std::hex;
    for (const Function& function : analyzer.functions()) {
        out << function.name << ' ' << function.entry << ' ' << unsigned(function.origin) << (function.incomplete ? " open" : " closed") << '\n';
        for (Address address : function.instructions) out << address << ' ';
        for (const auto& jump : function.resolvedIndirectJumps) {
            out << "\n  " << jump.branch << (jump.targetsProven ? " proven" : " candidate");
            for (Address target : jump.targets) out << ' ' << target;
            for (const auto& item : jump.switchCases) out << " case " << item.value << ':' << item.target;
        }
        for (Address callee : function.callees) out << "\n  calls " << callee;
        out << '\n';
    }
    return out.str();
}

struct Subject {
    std::string label;
    std::vector<u8> bytes;  ///< The image refers to them.
    ElfImage image;
    CodeAnalyzer analyzer;

    /// Analyzes the bytes. A saved analysis has to come back exactly as it was, and a second one is the same.
    Subject(std::string name, std::vector<u8> input, Arch arch = Arch::kUnknown, bool twice = true)
        : label(std::move(name)), bytes(std::move(input)) {
        const ByteView view(bytes.data(), bytes.size());
        okay(arch == Arch::kUnknown ? image.load(view) : image.loadRaw(view, arch, kCode, kCode, ByteOrder::kLittle), label + ": load");
        okay(analyzer.analyze(image), label + ": analyze");
        CodeAnalyzer again, restored;
        if (twice) {
            okay(again.analyze(image), label + ": analyze again");
            check(state(again) == state(analyzer), label + ": two analyses agree");
        }
        if (analyzer.discardedSwitchProposals()) return;
        const Status status = restored.restore(image, {}, analyzer.snapshot());
        if (check(status.ok(), label + ": restore " + status.toString()))
            check(state(restored) == state(analyzer), label + ": a restored analysis is the same", state(restored));
    }
    const Function& at(const std::string& name) const {
        for (const Function& function : analyzer.functions()) if (function.name == name) return function;
        check(false, label + ": no function " + name, state(analyzer));
        std::exit(1);
    }
    /// Every computed jump of the function has all of its targets, and nothing else is open in it.
    void closed(const std::string& name, size_t jumps) const {
        const Function& function = at(name);
        check(!function.incomplete && function.resolvedIndirectJumps.size() == jumps &&
              std::all_of(function.resolvedIndirectJumps.begin(), function.resolvedIndirectJumps.end(),
                          [](const auto& jump) { return jump.targetsProven && !jump.targets.empty(); }),
              label + ": " + name + " is closed with " + std::to_string(jumps) + " jump(s)", state(analyzer));
    }
    bool warns(const std::string& part) const {
        return std::any_of(analyzer.warnings().begin(), analyzer.warnings().end(), [&](const auto& text) { return has(text, part); });
    }
    std::string reason(const std::string& name) const {
        std::string all;
        const auto report = analyzer.indirectFlowReports().find(at(name).entry);
        if (report != analyzer.indirectFlowReports().end())
            for (const auto& site : report->second.sites) if (!site.complete) all += site.reason + '\n';
        return all;
    }
    std::string text(const Function& function, DecompileStatus* status = nullptr) const {
        Lifter lifter;
        IrFunction ir;
        DecompileResult result;
        okay(lifter.open(function.decodeArch), label + ": lifter");
        okay(lifter.liftFunction(function, image.memory(), &ir), label + ": lift " + function.name);
        okay(decompileIr(ir, &result), label + ": decompile " + function.name);
        if (status != nullptr) *status = result.report.status;
        return result.cSource;
    }
    /// Adds a recovered function to the program that `--emit-c` writes. `calls` has arguments with their results.
    void runs(const std::string& name, const std::string& unique, const std::vector<std::pair<u32, u32>>& calls, std::string c = {}) const {
        if (c.empty()) c = text(at(name));
        const size_t head = c.find(name + "(");
        if (!check(head != std::string::npos, label + ": " + name + " has a head", c)) return;
        c.replace(head, name.size(), unique);
        // The text reads the tables where the program has them. The copy has them in an array.
        std::string words;
        u64 word = 0;
        for (Address at = kTables; image.memory().readUnsigned(at, 4, &word); at += 4) words += std::to_string(word) + "u, ";
        if (!words.empty()) {
            runtime += "static const uint32_t " + unique + "_tables[] = {" + words + "};\n";
            c = std::regex_replace(c, std::regex("0x80([0-9a-f]{3})\\b"), "((uintptr_t)" + unique + "_tables + 0x$1)");
        }
        runtime += c + "\n";
        for (const auto& call : calls)
            expectations += "    if ((uint32_t)" + unique + "(" + std::to_string(call.first) + "u) != " + std::to_string(call.second) +
                            "u) { puts(\"" + unique + "(" + std::to_string(call.first) + ")\"); failed = 1; }\n";
    }
    /// The text has neither a choice nor a label: the jumps lead straight on.
    void straight(const std::string& name) const {
        DecompileStatus status = DecompileStatus::kError;
        const std::string c = text(at(name), &status);
        check(status == DecompileStatus::kComplete && !has(c, "switch (") && !has(c, "goto ") && !has(c, "block_") && count(c, "return") == 1,
              label + ": " + name + " reads as straight code", c);
    }
};

/// The neighbours of the function under test. Nothing that happens in it may cost them anything.
struct Neighbours {
    int callback;
    explicit Neighbours(Assembly* program) : callback(program->label()) {
        chain(program, "single", 1);
        choose(program);
        keep(program, callback);
    }
    void intact(const Assembly& program, const Subject& subject) const {
        subject.closed("single", 1);
        subject.closed("choose", 1);
        const auto& jumps = subject.at("choose").resolvedIndirectJumps;
        check(jumps.size() == 1 && jumps[0].switchCases.size() == 4, subject.label + ": the jump table keeps its four cases");
        const Function* function = subject.analyzer.functionAt(program.place(callback));
        check(function != nullptr && function->origin == FunctionOrigin::kAddress && !function->incomplete,
              subject.label + ": the callback is still a function", state(subject.analyzer));
        check(!subject.warns("fixedpoint limit reached"), subject.label + ": nothing is given up for the whole program");
    }
};

// --- the tests --------------------------------------------------------------------------------------

/// The closure condition of BLK-30: a chain longer than the old limit of eight passes, next to a function
/// with one jump, a jump table and a callback.
void longChains() {
    for (const size_t steps : {1, 7, 8, 9, 40, 1000}) {
        Assembly program;
        chain(&program, "chain", steps);
        const Neighbours neighbours(&program);
        const Subject subject("chain of " + std::to_string(steps), program.bytes());
        subject.closed("chain", steps);
        neighbours.intact(program, subject);
        check(subject.analyzer.functions().size() == 5, subject.label + ": the bytes behind a jump are no functions", state(subject.analyzer));
        check(!subject.analyzer.discardedSwitchProposals(), subject.label + ": the analysis can be saved");
        if (steps > 40) continue;
        subject.straight("chain");
        const std::string c = subject.text(subject.at("chain"));
        check(count(c, "0x1)") + count(c, "0x1;") == steps + 1, subject.label + ": every step is in the text", c);
        check(count(subject.text(subject.at("choose")), "case ") == 4, subject.label + ": a jump table stays a choice");
        subject.runs("chain", "chain_" + std::to_string(steps), {{2, static_cast<u32>(steps) + 3}});
        if (steps == 40) subject.runs("choose", "choose", {{0, 5}, {1, 16}, {2, 27}, {3, 38}, {4, 0}});
    }
}

/// No instruction right before the jump gives the address of the table, so each step needs a proof over the
/// whole function. That is repeated for this function alone: there are more steps than passes.
void chainsThroughTable() {
    Assembly program;
    walk(&program, "walk", 100, 0);
    const Neighbours neighbours(&program);
    const Subject subject("chain through a table", program.bytes());
    subject.closed("walk", 100);
    subject.straight("walk");
    subject.runs("walk", "walk", {{2, 102}});
    neighbours.intact(program, subject);
}

/// Nobody can follow the computed jump of another function, and that does not matter for the one that ends with a jump
/// to it.
void chainNextToAnother() {
    Assembly program;
    const int other = program.label();
    const Address from = program.pc();
    program.op({0xa9bf7bfd});                                        // stp x29, x30, [sp, #-16]!
    program.bl(other);
    program.op({0xa8c17bfd, kRet});                                  // ldp x29, x30, [sp], #16; ret
    program.name("calls", from);
    walk(&program, "walk", 100, 0, other);
    program.at(other);
    program.op({0xca020021, 0xd61f0020});                            // eor x1, x1, x2; br x1
    const Neighbours neighbours(&program);
    const Subject subject("chain next to another function", program.bytes());
    subject.closed("walk", 100);
    const Function* called = subject.analyzer.functionAt(program.place(other));
    check(called != nullptr && called->incomplete && called->instructions.size() == 2, subject.label + ": the other one stays open", state(subject.analyzer));
    neighbours.intact(program, subject);
}

/// The address can be computed long before the jump, behind other long straight code.
void addressesFurtherBack() {
    Assembly program;
    for (const size_t between : {20, 30, 31, 45}) {
        const Address from = program.pc();
        for (size_t step = 0; step < (between < 31 ? 100 : 12); ++step) {
            const int next = program.label();
            for (size_t n = 0; n < 50; ++n) program.op({kNop});
            program.adr(9, next);
            for (size_t n = 0; n < between; ++n) program.op({kNop});
            program.op({0xd61f0120});                                // br x9
            junk(&program, step);
            program.at(next);
        }
        program.op({kRet});
        program.name("back_" + std::to_string(between), from);
    }
    const Neighbours neighbours(&program);
    const Subject subject("address further back", program.bytes());
    for (const char* name : {"back_20", "back_30"}) subject.closed(name, 100);
    for (const char* name : {"back_31", "back_45"}) subject.closed(name, 12);
    neighbours.intact(program, subject);
}

/// Past the budget the function stays open, and it is named. Everything else is as good as before.
void unsettledStaysAlone() {
    Assembly program;
    chain(&program, "chain", 20);
    walk(&program, "walk", 90, 200);
    walk(&program, "other", 90, 200);
    const Neighbours neighbours(&program);
    const Subject subject("two chains past the budget", program.bytes());
    subject.closed("chain", 20);
    neighbours.intact(program, subject);
    for (const char* name : {"walk", "other"}) {
        const Function& function = subject.at(name);
        check(function.incomplete && !function.resolvedIndirectJumps.empty() && function.resolvedIndirectJumps.size() < 90,
              subject.label + ": " + name + " is followed as far as the budget goes");
        check(subject.warns(name), subject.label + ": a warning names " + name);
        check(has(subject.reason(name), "did not settle within the bounds"), subject.label + ": the open jump of " + name + " says why");
    }
    check(subject.warns("the targets of 2 computed jump(s) or call(s) did not settle"), subject.label + ": only two jumps are open");
    check(subject.analyzer.discardedSwitchProposals(), subject.label + ": such an analysis is made again, not restored");
}

/// Each function is only known from the call in the one before it, and the walk cannot answer that call. Such a chain
/// takes a pass over the program for each step, so it ends at the budget of the program. Nothing else does.
/// A small program ends at the number of passes, one with `filler` more instructions at the work of all passes.
void unsettledProgram(const std::string& label, size_t filler, size_t least, size_t most) {
    const size_t kSteps = most + 20;
    Assembly program;
    std::vector<int> entries;
    for (size_t n = 0; n <= kSteps; ++n) entries.push_back(program.label());
    program.at(entries[0]);
    for (size_t n = 0; n < kSteps; ++n) {
        const Address from = program.pc();
        program.adr(9, entries[n + 1]);
        program.op({0xaa1e03f3, 0xb4000020, 0xd63f0120, 0xd65f0260}); // mov x19, x30; cbz x0, .+4; blr x9; ret x19
        if (n == 0) program.name("first", from);
        program.at(entries[n + 1]);
    }
    program.op({kRet});
    if (filler != 0) {
        const Address from = program.pc();
        for (size_t n = 0; n < filler; ++n) program.op({kNop});
        program.op({kRet});
        program.name("filler", from);
    }
    const Neighbours neighbours(&program);
    const Subject subject(label, program.bytes(), Arch::kUnknown, filler == 0);
    neighbours.intact(program, subject);
    size_t followed = 0;
    while (followed <= kSteps && subject.analyzer.functionAt(program.place(entries[followed])) != nullptr) ++followed;
    check(followed >= least && followed <= most, label + ": the chain is followed as far as the budget goes",
          std::to_string(followed) + " functions\n");
    check(subject.warns("the targets of 1 computed jump(s) or call(s) did not settle"), label + ": only the last call is open");
    check(subject.analyzer.functions().size() == followed + 4 + (filler != 0), label + ": nothing else is listed", state(subject.analyzer));
}

/// The code behind a jump can take the proof of that jump away. The targets that led there still hold.
void unknownWayBack() {
    Assembly program;
    Address from = program.pc();
    const int first = program.label(), dispatch = program.label();
    program.adr(9, first);
    program.b(dispatch);
    program.at(dispatch);
    program.op({0xd61f0120});                                        // br x9
    program.at(first);
    program.op({0xf8408409, 0x91000421});                            // ldr x9, [x0], #8; add x1, x1, #1
    program.b(dispatch);
    program.name("again", from);

    // Two known steps, then a jump that nobody can answer.
    from = program.pc();
    const int one = program.label(), two = program.label();
    program.op({kAddOne}); program.adr(16, one); program.op({0xd61f0200, 0xffffffff}); program.at(one);
    program.op({kAddOne}); program.adr(16, two); program.op({0xd61f0200, 0xffffffff}); program.at(two);
    program.op({0xf9400009, 0xca010129, 0xd61f0120});                // ldr x9, [x0]; eor x9, x9, x1; br x9
    program.name("hidden", from);
    const Neighbours neighbours(&program);
    const Subject subject("unknown jumps", program.bytes());
    neighbours.intact(program, subject);

    const Function& again = subject.at("again");
    check(again.incomplete && again.resolvedIndirectJumps.size() == 1 && !again.resolvedIndirectJumps[0].targetsProven &&
          again.resolvedIndirectJumps[0].targets == std::vector<Address>{program.place(first)},
          "unknown way back: the known target stays, and the function is open", state(subject.analyzer));
    DecompileStatus status = DecompileStatus::kError;
    std::string c = subject.text(again, &status);
    check(status == DecompileStatus::kPartial && has(c, "switch (") && has(c, "__builtin_trap();") && !has(c, "__builtin_unreachable();"),
          "unknown way back: the text keeps the jump that has an unknown way", c);

    const Function& hidden = subject.at("hidden");
    check(hidden.incomplete && hidden.resolvedIndirectJumps.size() == 2 && hidden.resolvedIndirectJumps[0].targetsProven &&
          hidden.resolvedIndirectJumps[1].targetsProven, "unknown last jump: the two before it are proven", state(subject.analyzer));
    c = subject.text(hidden, &status);
    check(status == DecompileStatus::kPartial && !has(c, "switch (") && count(c, "Unresolved indirect transfer */") == 1,
          "unknown last jump: only that one is unresolved in the text", c);
    check(!subject.analyzer.discardedSwitchProposals() && !subject.warns("did not settle"), "unknown jumps: the analysis has settled");
}

/// An instruction without a model may change any register. A jump that gets its address after it is still proven.
void unmodelledInstructions() {
    constexpr u32 kReadCounter = 0xd53be048;                         // mrs x8, cntvct_el0
    Assembly program;
    Address from = program.pc();
    const int next = program.label(), lost = program.label(), first = program.label(), second = program.label();
    const int called[] = {program.label(), program.label()};
    program.op({kReadCounter});
    program.adr(9, next);
    program.op({0xd61f0120, 0xffffffff});
    program.at(next);
    program.op({0x8b080000, kRet});                                  // add x0, x0, x8; ret
    program.name("after", from);

    from = program.pc();
    program.adr(9, lost);
    program.op({kReadCounter, 0xd61f0120, 0xffffffff});
    program.at(lost);
    program.op({0x8b080000, kRet});
    program.name("across", from);

    // Two ways to the jump: the instructions right before it give only one of its targets.
    from = program.pc();
    program.op({kReadCounter});
    program.adr(9, first);
    program.op({0xb4000040});                                        // cbz x0, .+8
    program.adr(9, second);
    program.op({0xd61f0120, 0xffffffff});                            // br x9
    program.at(first);
    program.op({kAddOne, kRet});
    program.at(second);
    program.op({0x8b080000, kRet});
    program.name("joined", from);

    // The same with a call. A callee that is not proven is no callee.
    from = program.pc();
    program.op({0xa9bf7bfd, kReadCounter});                          // stp x29, x30, [sp, #-16]!
    program.adr(9, called[0]);
    program.op({0xb4000040});
    program.adr(9, called[1]);
    program.op({0xd63f0120, 0xa8c17bfd, kRet});                      // blr x9; ldp x29, x30, [sp], #16; ret
    program.name("calls", from);
    for (const int label : called) { program.at(label); program.op({kAddOne, kRet}); }
    const Neighbours neighbours(&program);
    const Subject subject("unmodelled instruction", program.bytes());
    neighbours.intact(program, subject);
    subject.closed("after", 1);
    const Function& across = subject.at("across");
    check(across.incomplete && across.resolvedIndirectJumps.empty(), "unmodelled instruction in front of the jump: nothing is claimed",
          state(subject.analyzer));
    const Function& joined = subject.at("joined");
    check(joined.incomplete && joined.resolvedIndirectJumps.size() == 1 && !joined.resolvedIndirectJumps[0].targetsProven &&
          joined.resolvedIndirectJumps[0].targets == std::vector<Address>{program.place(first), program.place(second)},
          "unmodelled instruction in the function: both targets are followed but not proven", state(subject.analyzer));
    const Function& calls = subject.at("calls");
    check(calls.callees.empty() && subject.analyzer.functionAt(program.place(called[0])) == nullptr,
          "unmodelled instruction in the function: a call has no callee that is not proven", state(subject.analyzer));
}

/// Such a body is too large for a proof over all of its paths. What the instructions before a jump give is proven anyway.
void hugeFunctions() {
    Assembly program;
    const Address from = program.pc();
    for (size_t n = 0; n < 66000; ++n) program.op({kNop});
    const int next = program.label(), far = program.label();
    program.adr(11, far);
    program.adr(9, next);
    program.op({0xd61f0120, 0xa9bf7bfd});
    program.at(next);
    program.op({0xd61f0160});                                        // br x11
    program.at(far);
    program.op({kRet});
    program.name("huge", from);
    const Neighbours neighbours(&program);
    const Subject subject("huge function", program.bytes());
    neighbours.intact(program, subject);
    const Function& huge = subject.at("huge");
    check(huge.incomplete && huge.resolvedIndirectJumps.size() == 1 && huge.resolvedIndirectJumps[0].targetsProven,
          "huge function: the jump that its block answers is followed");
    check(has(subject.reason("huge"), "longer than a proof over all its paths"), "huge function: the other one says why it is open",
          subject.reason("huge"));
}

/// The sweep leaves out the few bytes that a jump skips, and nothing more.
void sweepKeepsFunctions() {
    Assembly program;
    Address from = program.pc();
    program.op({0xf9400009, 0xd61f0120});                            // ldr x9, [x0]; br x9
    program.name("leaves", from);
    const Address unnamed = program.pc();
    program.op({0xa9bf7bfd, 0x910003fd, kAddOne, 0xa8c17bfd, kRet}); // stp x29, x30, [sp, #-16]!; mov x29, sp; ...; ldp; ret
    from = program.pc();
    const int beyond = program.label();
    program.adr(9, beyond);
    program.op({0xd61f0120});
    const Address between = program.pc();
    program.op({0xa9bf7bfd, 0x910003fd});
    for (size_t n = 0; n < 16; ++n) program.op({kAddOne});
    program.op({0xa8c17bfd, kRet});
    program.at(beyond);
    program.op({kRet});
    program.name("jumps", from);
    const Neighbours neighbours(&program);
    const Subject subject("function behind a jump", program.bytes());
    neighbours.intact(program, subject);
    subject.closed("jumps", 1);
    check(subject.analyzer.functionAt(unnamed) != nullptr, "a function behind a jump that skips nothing is found", state(subject.analyzer));
    check(subject.analyzer.functionAt(between) != nullptr, "a function that a jump leads far across is found", state(subject.analyzer));
}

/// The rule does not depend on the instruction set. Each step has the same bytes, or an address of its own.
void otherInstructionSets() {
    constexpr size_t kSteps = 40;
    const auto little = [](u32 value) { return std::vector<u8>{u8(value), u8(value >> 8), u8(value >> 16), u8(value >> 24)}; };
    const auto words = [&](std::initializer_list<u32> values) {
        std::vector<u8> bytes;
        for (u32 value : values) for (u8 byte : little(value)) bytes.push_back(byte);
        return bytes;
    };
    struct Case { const char* name; Arch arch; std::function<std::vector<u8>(Address)> step; std::vector<u8> end; };
    const Case cases[] = {
        // add rdi, 1; lea rax, [rip + 3]; jmp rax; the first byte of a call
        {"x86-64", Arch::kX86_64, [](Address) { return std::vector<u8>{0x48, 0x83, 0xc7, 1, 0x48, 0x8d, 5, 3, 0, 0, 0, 0xff, 0xe0, 0xe8}; },
         {0x48, 0x89, 0xf8, 0xc3}},
        // add ecx, 1; mov eax, <next>; jmp eax; the first byte of a call
        {"x86", Arch::kX86_32, [&](Address at) {
            std::vector<u8> bytes{0x83, 0xc1, 1, 0xb8};
            for (u8 byte : little(static_cast<u32>(at + 11))) bytes.push_back(byte);
            bytes.insert(bytes.end(), {0xff, 0xe0, 0xe8});
            return bytes; }, {0x89, 0xc8, 0xc3}},
        // add r0, r0, #1; add r12, pc, #4; bx r12; a word that is no instruction
        {"arm", Arch::kArm32, [&](Address) { return words({0xe2800001, 0xe28fc004, 0xe12fff1c, 0xffffffff}); }, words({0xe12fff1e})},
        // adds r0, #1; adr r3, <next>; adds r3, #1; bx r3; push {r4-r7, lr} twice
        {"thumb", Arch::kThumb, [](Address) { return std::vector<u8>{1, 0x30, 2, 0xa3, 1, 0x33, 0x18, 0x47, 0xf0, 0xb5, 0xf0, 0xb5}; }, {0x70, 0x47}},
        // addi a0, a0, 1; auipc t1, 0; addi t1, t1, 16; jr t1; a word that is no instruction
        {"riscv64", Arch::kRiscV64, [&](Address) { return words({0x00150513, 0x00000317, 0x01030313, 0x00030067, 0xffffffff}); }, words({0x00008067})},
    };
    for (const Case& item : cases) {
        std::vector<u8> bytes;
        for (size_t n = 0; n < kSteps; ++n) for (u8 byte : item.step(kCode + bytes.size())) bytes.push_back(byte);
        bytes.insert(bytes.end(), item.end.begin(), item.end.end());
        const Subject subject(item.name, bytes, item.arch);
        const std::string name = subject.analyzer.functions().empty() ? std::string{} : subject.analyzer.functions().front().name;
        check(subject.analyzer.functions().size() == 1, std::string(item.name) + ": one function", state(subject.analyzer));
        subject.closed(name, kSteps);
        subject.straight(name);
        if (item.arch == Arch::kX86_32) continue;  // Its value comes in ECX, which is no parameter in C.
        std::string unique = std::string("steps_") + item.name;
        std::replace(unique.begin(), unique.end(), '-', '_');
        subject.runs(name, unique, {{2, kSteps + 2}});
    }
}

/// Each function is only known from the computed call in the one before it.
void chainsOfCalls() {
    constexpr size_t kSteps = 100;
    std::vector<u8> bytes;
    // sub rsp, 8; add rdi, 1; lea rax, [rip + 8]; call rax; add rsp, 8; ret; int3
    for (size_t n = 0; n < kSteps; ++n)
        for (u8 byte : {0x48, 0x83, 0xec, 8, 0x48, 0x83, 0xc7, 1, 0x48, 0x8d, 5, 8, 0, 0, 0, 0xff, 0xd0, 0x48, 0x83, 0xc4, 8, 0xc3, 0xcc})
            bytes.push_back(static_cast<u8>(byte));
    for (u8 byte : {0x48, 0x89, 0xf8, 0xc3}) bytes.push_back(byte);  // mov rax, rdi; ret
    const Subject subject("chain of calls", bytes, Arch::kX86_64);
    check(subject.analyzer.functions().size() == kSteps + 1, "chain of calls: every function is found",
          std::to_string(subject.analyzer.functions().size()) + " functions\n");
    for (const Function& function : subject.analyzer.functions())
        check(!function.incomplete && function.callees.size() == (function.entry == kCode + kSteps * 23 ? 0u : 1u), "chain of calls: " + function.name);
}

/// Where the search for the address ends, a Thumb instruction may have lost the IT that makes it conditional.
void cutInFrontOfCondition() {
    std::vector<u8> bytes;
    const auto half = [&](std::initializer_list<unsigned> values) {
        for (unsigned value : values) { bytes.push_back(static_cast<u8>(value)); bytes.push_back(static_cast<u8>(value >> 8)); }
    };
    const auto movw = [&](unsigned value) {                          // movw r3, #value
        half({0xf240u | (value >> 11 & 1) << 10 | value >> 12, (value >> 8 & 7) << 12 | 0x300u | (value & 0xff)});
    };
    const Address zero = kCode + 4 + 4 + 2 + 2 + 4 + 30 * 2 + 2, other = zero + 4;
    half({0xee1d, 0x1f70});                                          // mrc p15, #0, r1, c13, c0, #3: no model
    movw(static_cast<unsigned>(other | 1));
    half({0x2800, 0xbf08});                                          // cmp r0, #0; it eq
    movw(static_cast<unsigned>(zero | 1));
    for (unsigned n = 0; n < 30; ++n) half({0xbf00});
    half({0x4718, 0x2001, 0x4770, 0x2002, 0x4770});                  // bx r3; zero: movs r0, #1; bx lr; other: movs r0, #2; bx lr
    const Subject subject("cut in front of a condition", bytes, Arch::kThumb);
    const auto& jumps = subject.analyzer.functions().front().resolvedIndirectJumps;
    check(jumps.size() == 1 && !jumps[0].targetsProven && jumps[0].targets == std::vector<Address>{zero, other},
          "cut in front of a condition: both targets are followed but not proven", state(subject.analyzer));
}

/// The labelled form, which stands in for a body that has no structure, writes such a jump as a goto.
void labelledForm() {
    Assembly program;
    chain(&program, "chain", 12);
    join(&program);
    const Neighbours neighbours(&program);
    const Subject subject("labelled form", program.bytes());
    subject.closed("join", 1);
    subject.runs("join", "join", {{0, 2}, {5, 6}});
    struct Case { const char* name; size_t choices; std::vector<std::pair<u32, u32>> calls; };
    for (const Case& item : {Case{"chain", 0, {{2, 15}}}, Case{"join", 0, {{0, 2}, {5, 6}}},
                             Case{"choose", 1, {{0, 5}, {1, 16}, {2, 27}, {3, 38}, {4, 0}}}}) {
        Lifter lifter;
        IrFunction ir;
        DecompileResult result;
        okay(lifter.open(Arch::kAArch64), "labelled form: lifter");
        okay(lifter.liftFunction(subject.at(item.name), subject.image.memory(), &ir), "labelled form: lift");
        okay(decompileIr(ir, &result), "labelled form: decompile");
        CEmitterOptions options;
        options.useAST = false;
        const std::string c = emitC(result.ssa, result.structure, options), name = item.name;
        check(count(c, "switch (") == item.choices && has(c, "goto "), "labelled form of " + name, c);
        subject.runs(name, "labelled_" + name, item.calls, c);
    }
}

// --- programs in a file -----------------------------------------------------------------------------

class TemporaryDirectory {
    std::string path_;
public:
    TemporaryDirectory() {
        auto path = (std::filesystem::temp_directory_path() / "mint-chain-XXXXXX").string();
        if (::mkdtemp(path.data()) != nullptr) path_ = path;
        if (!check(!path_.empty(), "create a private directory")) std::exit(1);
    }
    ~TemporaryDirectory() { std::error_code error; std::filesystem::remove_all(path_, error); }
    std::string file(const std::string& name) const { return path_ + "/" + name; }
};

/// Each of many sums has 32 values on both sides. Such a proof is given up, and the report says so. Behind the jump there can
/// be more code, so the text is no use. Without the target of a call it is still whole.
void unfinishedProofIsReported() {
    Assembly program;
    program.op({0xd2800009, 0xf100001f});                                    // mov x9, #0; cmp x0, #0
    for (u32 bit = 1; bit < 32; bit *= 2) program.op({0x9100012b | bit << 10, 0x9a8b0129});  // add x11, x9, #bit; csel x9, x9, x11, eq
    program.op({0xaa0903ea});                                                // mov x10, x9
    for (size_t n = 0; n < 5000; ++n) program.op({0x8b0a0129, 0x92401129});  // add x9, x9, x10; and x9, x9, #31
    program.op({0x8b090850, 0xd63f0200, 0xd61f0060});                        // add x16, x2, x9, lsl #2; blr x16; br x3
    program.name("sums", kCode);
    const TemporaryDirectory directory;
    const std::string source = directory.file("sums.so");
    const std::vector<u8> bytes = program.bytes();
    std::ofstream(source, std::ios::binary).write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    Session session;
    okay(session.openPath(source), "open a function with long sums");
    okay(session.analyze(), "analyze a function with long sums");
    std::string all;
    size_t jumps = 0, calls = 0;
    for (const auto& note : session.decompileReportFor(kCode).diagnostics) {
        all += note.reason + '\n';
        if (has(note.reason, "Indirect branch target unproven: ")) jumps += note.status == DecompileStatus::kBudgetExhausted ? 1 : 100;
        if (has(note.reason, "Indirect call target unproven: ")) calls += note.status == DecompileStatus::kPartial ? 1 : 100;
    }
    check(jumps == 1 && calls == 1, "an unfinished proof: only the open jump makes the text useless", all);
}

/// A saved project opens without a new analysis. A patch in the chain moves one jump, and undo brings it back.
void projects() {
    Assembly program;
    chain(&program, "chain", 12);
    const Neighbours neighbours(&program);
    const TemporaryDirectory directory;
    const std::string source = directory.file("chain.so"), project = directory.file("chain.mint");
    const std::vector<u8> bytes = program.bytes();
    std::ofstream(source, std::ios::binary).write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    const auto open = [&](Session* session) {
        okay(session->openPath(source), "open the chain");
        okay(session->attachProject(project), "attach a project");
        okay(session->analyze(), "analyze or restore");
    };
    const auto fresh = [&](Session& session, const std::string& label) {
        okay(testing::matchesFreshAnalysis(session, project, [&](Session& oracle) { return oracle.openPath(source); }), label);
    };
    Session session;
    open(&session);
    const std::string initial = testing::analysisSnapshot(session);
    const auto reopen = [&](const std::string& expected, const std::string& label) {
        Session again;
        open(&again);
        check(testing::hasAnalysisMode(again, "restored"), label + ": the saved analysis is used", again.analysisStatusText() + "\n");
        check(testing::analysisSnapshot(again) == expected, label + ": nothing is different after opening again");
    };
    okay(session.editAnnotation(kCode, "comment", "first step"), "comment");
    reopen(testing::analysisSnapshot(session), "chain");

    // The second step begins at the first one's target. Its address moves on by four, so its `add` is skipped.
    const Address jump = session.analyzer().functions().front().resolvedIndirectJumps.front().branch;
    const Address target = session.analyzer().functions().front().resolvedIndirectJumps.front().targets.front();
    okay(session.editAnnotation(jump - 4, "patch", "10 22 00 91"), "patch: add x16, x16, #8");
    const auto& moved = session.analyzer().functions().front().resolvedIndirectJumps.front();
    check(moved.targets == std::vector<Address>{target + 4}, "patch: the jump leads on by four");
    check(session.analyzer().functions().front().resolvedIndirectJumps.size() == 12 && !session.analyzer().functions().front().incomplete,
          "patch: the rest of the chain is still followed");
    fresh(session, "patched chain against a fresh analysis");
    okay(session.undoEdit(false), "undo the patch");
    fresh(session, "undone patch against a fresh analysis");
    okay(session.undoEdit(false), "undo the comment");
    check(testing::analysisSnapshot(session) == initial, "undo restores every view");

    okay(session.editAnnotation(kCode, "patch", "00 08 00 91"), "patch: add x0, x0, #2");
    fresh(session, "patched arithmetic against a fresh analysis");
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 1 && (argc != 3 || std::strcmp(argv[1], "--emit-c") != 0)) {
        std::cerr << "usage: mint_computed_chain_test [--emit-c output.c]\n";
        return 2;
    }
    longChains();
    chainsThroughTable();
    chainNextToAnother();
    otherInstructionSets();
    labelledForm();
    if (argc == 1) {
        addressesFurtherBack();
        unsettledStaysAlone();
        unfinishedProofIsReported();
        unsettledProgram("program past the passes", 0, 50, 70);
        unsettledProgram("program past the work", 120000, 20, 45);  // more would reach the table of `choose`
        unknownWayBack();
        unmodelledInstructions();
        cutInFrontOfCondition();
        hugeFunctions();
        sweepKeepsFunctions();
        chainsOfCalls();
        projects();
    }
    if (failures) { std::cerr << failures << " of " << checks << " computed chain checks failed\n"; return 1; }
    if (argc == 3) {
        std::ofstream output(argv[2]);
        output << "#include <stdbool.h>\n#include <stdint.h>\n#include <stdio.h>\n\n" << runtime << "int main(void) {\n    int failed = 0;\n"
               << expectations << "    return failed;\n}\n";
        if (!output.flush()) { std::cerr << "cannot write " << argv[2] << '\n'; return 1; }
    }
    std::cout << checks << " computed chain checks passed\n";
}
