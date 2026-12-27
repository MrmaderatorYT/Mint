// Checks that an analysis remembers just what it would find out again (BLK-70).
//
// The rounds of one analysis come to the same code many times. Decoded instructions, decisions for conditional jumps
// and proofs for computed calls are kept meanwhile. Here each of these memories is asked next to somebody without one,
// and small programs whose functions change from one round to the next are proved once more from nothing.
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <random>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "mint/analysis/code_analyzer.h"
#include "mint/analysis/decided_branch.h"
#include "mint/disasm/disassembler.h"
#include "mint/loader/elf_image.h"

namespace {
using namespace mint;
using Bytes = std::vector<u8>;

constexpr Address kBase = 0x1000;
size_t checks = 0, failures = 0;

bool check(bool condition, const std::string& what, const std::string& detail = {}) {
    ++checks;
    if (!condition && ++failures <= 20) std::fprintf(stderr, "FAIL %s\n%s", what.c_str(), detail.c_str());
    return condition;
}
ByteView view(const Bytes& bytes) { return ByteView(bytes.data(), bytes.size()); }
std::string hex(Address value) {
    std::ostringstream out;
    out << std::hex << value;
    return out.str();
}

std::string text(bool decoded, const InsnRecord& record) {
    std::ostringstream out;
    out << (decoded ? "decoded " : "nothing ") << hex(record.address) << " to " << hex(record.target) << " id " << record.id << " size " << unsigned(record.size)
        << " flow " << unsigned(record.flow) << (record.decided ? " decided" : "") << (record.conditional ? " conditional" : "") << '\n';
    return out.str();
}

/// Walks through random code, back and forth, with one decoder that has a memory and one that has none.
void decoding(Arch arch, Arch other) {
    std::mt19937_64 random(static_cast<u64>(arch) + 70);
    Bytes bytes(2048);
    for (u8& byte : bytes) byte = static_cast<u8>(random());
    // An `it` of Thumb code changes how up to four instructions behind it decode.
    if (arch == Arch::kThumb || other == Arch::kThumb)
        for (size_t at = 0; at < bytes.size(); at += 2) if (random() % 6 == 0) bytes[at + 1] = 0xbf;
    DecodeMemo memo;
    Disassembler with, without;
    if (!check(with.open(arch).ok() && without.open(arch).ok(), std::string("a decoder for ") + archName(arch))) return;
    size_t decoded = 0, blocks = 0;
    Address at = kBase;
    for (size_t step = 0; step < 20000; ++step) {
        if (random() % 5 == 0 || at >= kBase + bytes.size()) at = kBase + random() % bytes.size() / without.minInstructionSize() * without.minInstructionSize();
        if (arch != other && random() % 24 == 0) {
            const Arch now = with.arch() == arch ? other : arch;
            if (!check(with.open(now).ok() && without.open(now).ok(), "a decoder for the other mode")) return;
            at &= ~Address{3};
        }
        // Sometimes only a few bytes are left in front of the next function.
        ByteView code = view(bytes).subview(at - kBase, std::min<size_t>(random() % 6 == 0 ? random() % 5 : 16, bytes.size() - (at - kBase)));
        const Address asked = with.arch() == Arch::kThumb && random() % 8 == 0 ? at | 1 : at;
        InsnRecord a, b;
        const bool first = memo.decode(&with, asked, code, &a), second = without.decode(asked, code, &b);
        if (!check(text(first, a) == text(second, b), std::string(archName(with.arch())) + " at step " + std::to_string(step), text(first, a) + text(second, b))) return;
        decoded += second;
        blocks += without.insideItBlock();
        at += std::max<u8>(b.size, 1);
    }
    check(decoded > 1000, std::string(archName(arch)) + ": the bytes are code", std::to_string(decoded) + '\n');
    check((blocks > 100) == (arch == Arch::kThumb || other == Arch::kThumb), std::string(archName(arch)) + ": blocks behind an it", std::to_string(blocks) + '\n');
}

/// Instructions that decide something, the ones that use it, and some between them.
struct Pieces { Arch arch; std::vector<Bytes> all; };
const Pieces kPieces[] = {
    {Arch::kX86_64, {{0x31, 0xc9}, {0x31, 0xc0}, {0x85, 0xc9}, {0x39, 0xc0}, {0xb8, 5, 0, 0, 0}, {0xb8, 0x31, 0xc9, 0x90, 0x90}, {0x83, 0xf8, 5}, {0x83, 0xf8, 7},
                     {0x90}, {0x89, 0xc1}, {0xff, 0xc1}, {0xf8}, {0xf9}, {0x74, 2}, {0x75, 2}, {0x72, 2}, {0x74, 0}, {0x0f, 0x84, 2, 0, 0, 0}}},
    {Arch::kAArch64, {{0, 0, 0x80, 0x52}, {0x20, 0, 0x80, 0x52}, {0x1f, 0, 0, 0x71}, {0x1f, 4, 0, 0x71}, {0x40, 0, 0, 0x54}, {0x41, 0, 0, 0x54},
                      {0x40, 0, 0, 0x34}, {0x40, 0, 0, 0x35}, {0x1f, 0x20, 0x03, 0xd5}, {0x20, 0, 1, 0x0b}}},
    {Arch::kArm32, {{0, 0, 0xa0, 0xe3}, {1, 0, 0xa0, 0xe3}, {0, 0, 0x50, 0xe3}, {1, 0, 0x50, 0xe3}, {0, 0, 0, 0x0a}, {0, 0, 0, 0x1a}, {0, 0, 0xa0, 0xe1}, {1, 0, 0x90, 0xe0}}},
    {Arch::kThumb, {{0, 0x20}, {5, 0x20}, {0, 0x28}, {5, 0x28}, {0, 0xd0}, {0, 0xd1}, {0x40, 0x40}, {0, 0xbf}, {8, 0xbf}, {0x18, 0xbf}, {4, 0xbf}, {0x40, 0xf2, 5, 0}, {0xb0, 0xeb, 0, 0x0f}}},
    {Arch::kRiscV64, {{0x01, 0x45}, {0x05, 0x45}, {0x13, 0x05, 0, 0}, {0x13, 0x05, 0x50, 0}, {0x63, 0x04, 0x05, 0}, {0x63, 0x14, 0x05, 0}, {0x01, 0}, {0x33, 0x05, 0xb5, 0}}},
};

/// Asks for the same jumps with one way in front of them after the other, as the rounds of an analysis do when they find
/// out that something else leads there.
void deciding(const Pieces& pieces) {
    const std::string name = archName(pieces.arch);
    std::mt19937_64 random(static_cast<u64>(pieces.arch) + 700);
    size_t taken = 0, passed = 0, open = 0, changed = 0;
    BranchJudge remembers;
    for (size_t program = 0; program < 12; ++program) {
        Bytes bytes;
        for (size_t n = 0; n < 60; ++n) {
            const Bytes& piece = pieces.all[random() % pieces.all.size()];
            bytes.insert(bytes.end(), piece.begin(), piece.end());
        }
        bytes.resize(bytes.size() + 16);
        ElfImage image;
        Disassembler disassembler;
        if (!check(image.loadRaw(view(bytes), pieces.arch, kBase, kBase, ByteOrder::kLittle).ok() && disassembler.open(pieces.arch).ok(), name + ": load")) return;
        remembers.forget();  // This is another program.
        // Every reading of the bytes, by the place behind the instruction.
        std::multimap<Address, InsnRecord> before;
        std::vector<InsnRecord> jumps;
        for (Address at = kBase; at + 16 < kBase + bytes.size(); at += disassembler.minInstructionSize()) {
            // Without the conditions of an `it`, whose instructions the judge finds itself.
            Disassembler fresh;
            InsnRecord record;
            if (pieces.arch == Arch::kThumb && !fresh.open(pieces.arch).ok()) return;
            if (!(pieces.arch == Arch::kThumb ? fresh : disassembler).decode(at, image.memory().viewAt(at, 16), &record)) continue;
            before.emplace(record.next(), record);
            if (record.flow == FlowKind::kCondJump && record.hasKnownTarget()) jumps.push_back(record);
        }
        std::map<Address, std::string> last;
        for (size_t ask = 0; ask < 400 && !jumps.empty(); ++ask) {
            const InsnRecord& jump = jumps[random() % std::min<size_t>(jumps.size(), 12)];
            std::map<Address, InsnRecord> way;  // By the place behind the instruction.
            for (Address at = jump.address; way.size() < 24 && random() % 9 != 0;) {
                const auto [first, end] = before.equal_range(at);
                std::vector<InsnRecord> choices;
                for (auto one = first; one != end; ++one)
                    if (one->second.flow == FlowKind::kNormal || one->second.flow == FlowKind::kCondJump) choices.push_back(one->second);
                if (choices.empty()) break;
                const InsnRecord& chosen = choices[random() % choices.size()];
                way.emplace(at, chosen);
                at = chosen.address;
            }
            const auto previous = [&](const InsnRecord& record) {
                const auto found = way.find(record.address);
                return found == way.end() ? nullptr : &found->second;
            };
            const auto answer = [&](BranchJudge* judge) {
                DecidedBranch branch;
                if (!judge->decide(image.memory(), pieces.arch, jump, previous, &branch)) return std::string("open");
                return (branch.taken ? "taken since " : "passed since ") + hex(branch.first) + ", jump " + hex(branch.jump.address);
            };
            BranchJudge forgets;
            const std::string found = answer(&remembers), wanted = answer(&forgets);
            if (!check(found == wanted, name + ": the jump at " + hex(jump.address), "remembered: " + found + "\nfound: " + wanted + '\n')) return;
            (wanted == "open" ? open : wanted[0] == 't' ? taken : passed) += 1;
            const auto old = last.emplace(jump.address, wanted);
            changed += old.first->second != wanted;
            old.first->second = wanted;
        }
    }
    check(taken > 50 && passed > 50 && open > 50 && changed > 100, name + ": there are all kinds of answers, and they change with the way",
          std::to_string(taken) + ' ' + std::to_string(passed) + ' ' + std::to_string(open) + ' ' + std::to_string(changed) + '\n');
}

/// The same bytes as `cmp.w r0, r0; beq.w` of Thumb and as two instructions of ARM, of which the second is `bhi`.
void otherMode() {
    const Bytes bytes = {0xb0, 0xeb, 0, 0x0f, 0, 0xf0, 0, 0x8a, 0, 0, 0, 0};
    ElfImage image;
    if (!check(image.loadRaw(view(bytes), Arch::kArm32, kBase, kBase, ByteOrder::kLittle).ok(), "two modes: load")) return;
    BranchJudge judge;
    for (const Arch arch : {Arch::kThumb, Arch::kArm32, Arch::kThumb}) {
        Disassembler disassembler;
        InsnRecord compare, jump;
        check(disassembler.open(arch).ok() && disassembler.decode(kBase, view(bytes), &compare) && disassembler.decode(kBase + 4, view(bytes).subview(4, 8), &jump) &&
              compare.size == 4 && jump.size == 4 && jump.flow == FlowKind::kCondJump, std::string(archName(arch)) + ": a conditional jump", text(true, compare) + text(true, jump));
        DecidedBranch branch;
        const bool decided = judge.decide(image.memory(), arch, jump, [&](const InsnRecord& at) { return at.address == jump.address ? &compare : nullptr; }, &branch);
        check(decided == (arch == Arch::kThumb) && (!decided || branch.taken), std::string(archName(arch)) + ": the same bytes say something else in the other mode");
    }
}

/// Everything that was proved about computed calls and about jumps to other functions, as text.
std::string flows(const CodeAnalyzer& analyzer) {
    std::ostringstream out;
    out << std::hex;
    for (const Function& function : analyzer.functions()) {
        out << "function " << function.entry << (function.incomplete ? " open:" : " closed:");
        for (const Address address : function.instructions) out << ' ' << address;
        out << '\n';
    }
    for (const auto& [entry, report] : analyzer.indirectFlowReports()) {
        if (report.sites.empty() && report.tailCalls.empty()) continue;
        out << "proof of " << entry << '\n';
        for (const IndirectFlowSite& site : report.sites) {
            out << "  " << site.address << (site.call ? " calls" : " jumps to") << (site.complete ? " exactly" : " perhaps");
            for (const IndirectFlowTarget& target : site.targets) out << ' ' << target.address;
            out << '\n';
            for (const SwitchCaseTarget& item : site.switchTable.switchCases) out << (&item == &site.switchTable.switchCases.front() ? "  cases " : " ") << item.value << ':' << item.target;
            if (!site.switchTable.switchCases.empty()) out << '\n';
        }
        for (const ResolvedTailCall& tail : report.tailCalls) out << "  " << tail.branch << " leaves to " << tail.target << '\n';
    }
    return out.str();
}

/// A program with nothing but one segment. Its functions are found by the calls. The machine is x86-64.
Bytes program(const Bytes& code, Address entry = kBase, u16 machine = 62) {
    Bytes bytes(kBase + code.size());
    const auto put = [&](size_t at, auto value) { std::memcpy(bytes.data() + at, &value, sizeof(value)); };
    const u8 ident[] = {0x7f, 'E', 'L', 'F', 2, 1, 1};
    std::copy(std::begin(ident), std::end(ident), bytes.begin());
    put(16, u16{2}); put(18, machine); put(20, u32{1}); put(24, entry); put(32, u64{64}); put(52, u16{64}); put(54, u16{56}); put(56, u16{1}); put(58, u16{64});
    put(64, u32{elf::kPtLoad}); put(68, u32{elf::kPfR | elf::kPfX}); put(96, u64{bytes.size()}); put(104, u64{bytes.size()}); put(112, u64{0x1000});
    std::copy(code.begin(), code.end(), bytes.begin() + kBase);
    return bytes;
}

/// Machine code with labels, for short programs.
class Code {
public:
    Code& bytes(const Bytes& more) { code_.insert(code_.end(), more.begin(), more.end()); return *this; }
    Code& label(const std::string& name) { labels_[name] = code_.size(); return *this; }
    /// Instructions that end in the distance to a label, of 1 or 4 bytes.
    Code& to(const Bytes& opcode, const std::string& name, size_t width = 4) {
        bytes(opcode);
        holes_.push_back({code_.size(), width, name});
        code_.resize(code_.size() + width);
        return *this;
    }
    Bytes finish() {
        for (const auto& [at, width, name] : holes_) {
            const i32 distance = static_cast<i32>(labels_.at(name)) - static_cast<i32>(at + width);
            std::memcpy(code_.data() + at, &distance, width);
        }
        return code_;
    }
    Address at(const std::string& name) const { return kBase + labels_.at(name); }
    size_t size() const { return code_.size(); }

private:
    struct Hole { size_t at, width; std::string name; };
    Bytes code_;
    std::map<std::string, size_t> labels_;
    std::vector<Hole> holes_;
};

/// Analyzes a program. The proofs that are left have to be the ones that a restored analysis finds without a memory.
std::string proved(const std::string& name, const Bytes& bytes) {
    ElfImage image;
    CodeAnalyzer analyzer, restored;
    if (!check(image.load(view(bytes)).ok() && analyzer.analyze(image).ok(), name + ": analyze")) return {};
    const std::string found = flows(analyzer);
    const Status status = restored.restore(image, {}, analyzer.snapshot());
    if (check(status.ok(), name + ": restore: " + status.toString(), found))
        check(flows(restored) == found, name + ": the proofs hold without a memory", "found:\n" + found + "again:\n" + flows(restored));
    return found;
}
bool has(const std::string& text, const std::string& part) { return text.find(part) != std::string::npos; }

const Bytes kReturn = {0xc3};
/// Calls one of two functions, or jumps to it. The walk sees the second one, and only the proof over all paths the first.
Code& choice(Code& code, const std::string& one, const std::string& other, const std::string& before = {}, u8 transfer = 0xd0) {
    const std::string here = std::to_string(code.size());
    code.bytes({0x85, 0xff}).to({0x74}, here + "2", 1);                  // test edi, edi; je 2f
    if (!before.empty()) code.to({0xe8}, before);                        // call before
    code.to({0x48, 0x8d, 0x05}, one).to({0xeb}, here + "3", 1);          // lea rax, [rip + one]; jmp 3f
    code.label(here + "2");
    return code.to({0x48, 0x8d, 0x05}, other).label(here + "3").bytes({0xff, transfer});  // lea rax, [rip + other]; 3: call rax
}
Code& gives(Code& code, const std::string& name, u8 number) { return code.label(name).bytes({0xb8, number, 0, 0, 0}).bytes(kReturn); }

/// The way to the first target goes through a function that jumps to an endless loop. Only its proof tells whether it can
/// also jump to a return, so the way is found in the second round.
void longerBody() {
    for (const bool ends : {false, true}) {
        Code code;
        choice(code, "one", "two", "waits").bytes(kReturn);
        gives(code, "one", 1); gives(code, "two", 2);
        code.label("waits");
        choice(code, "end", "loop", {}, 0xe0);  // jmp rax
        code.label("end").bytes(ends ? kReturn : Bytes{0xeb, 0xfe}).label("loop").bytes({0xeb, 0xfe});
        const std::string name = ends ? "a body gets longer" : "a body stays";
        const std::string found = proved(name, program(code.finish()));
        check(has(found, " calls exactly " + (ends ? hex(code.at("one")) + ' ' : std::string()) + hex(code.at("two")) + "\n"), name, found);
    }
}

/// The instructions stay the same, but a jump among them that was always taken can go on now. In the second program, a
/// computed call that takes a proof of its own leads into the instruction in front of this jump.
void withdrawnDecision() {
    for (const char* other : {"two", "inside"}) {
        Code code;
        code.to({0xe8}, "calls").to({0xe8}, "chooses").bytes(kReturn);
        code.label("calls").to({0x48, 0x8d, 0x1d}, "one").bytes({0x85, 0xff}).to({0x74}, "call", 1);     // lea rbx, [rip + one]; test edi, edi; je call
        code.to({0x48, 0x8d, 0x1d}, "two").bytes({0x31}).label("inside").bytes({0xc9}).to({0x74}, "end", 1);  // lea rbx, [rip + two]; xor ecx, ecx; je end
        code.label("call").bytes({0xff, 0xd3}).label("end").bytes(kReturn);                              // call rbx; end: ret
        code.label("chooses");
        choice(code, other, "one").bytes(kReturn);
        gives(code, "one", 1); gives(code, "two", 2);
        const std::string name = std::string("a decided jump, and a call of ") + other;
        const std::string found = proved(name, program(code.finish()));
        const bool alone = std::string(other) == "two";
        check(has(found, hex(code.at("call")) + " calls exactly " + hex(code.at("one")) + (alone ? "" : ' ' + hex(code.at("two"))) + "\n"), name, found);
    }
}

/// A function jumps to the entry of the program. In the second program, a computed call that takes a proof of its own
/// leads into the first instruction there. From then on it is not clear what the jump leads to.
void leavingFunction() {
    for (const char* other : {"two", "inside"}) {
        Code code;
        code.label("leaves").bytes({0x89, 0xf8}).label("leaving").to({0xe9}, "entry");  // mov eax, edi; jmp entry
        code.label("chooses");
        choice(code, other, "one").bytes(kReturn);
        gives(code, "one", 1); gives(code, "two", 2);
        code.label("entry").bytes({0xb8}).label("inside").bytes({0xc3, 0x90, 0x90, 0x90});  // mov eax, 0x909090c3, with a ret in it
        code.to({0xe8}, "chooses").to({0xe8}, "leaves").bytes(kReturn);
        const std::string name = std::string("a jump to the entry, and a call of ") + other;
        const std::string found = proved(name, program(code.finish(), code.at("entry")));
        const bool alone = std::string(other) == "two";
        check(has(found, hex(code.at("leaving")) + " leaves to " + hex(code.at("entry"))) == alone, name, found);
        const Address first = std::min(code.at("one"), code.at(other)), second = std::max(code.at("one"), code.at(other));
        check(has(found, " calls exactly " + hex(first) + ' ' + hex(second) + "\n"), name, found);
    }
}

/// One analyzer for two programs at the same addresses.
void anotherProgram() {
    Code first, second;
    first.bytes({0x31, 0xc9, 0x74, 2, 0x0f, 0x0b}).bytes(kReturn);       // xor ecx, ecx; je 1f; ud2; 1: ret
    second.bytes({0x85, 0xc9, 0x74, 2, 0x0f, 0x0b}).bytes(kReturn);      // test ecx, ecx; the rest is the same
    CodeAnalyzer both;
    for (Code* code : {&first, &second, &first}) {
        const Bytes bytes = program(code->finish());
        ElfImage image;
        CodeAnalyzer fresh;
        if (!check(image.load(view(bytes)).ok() && both.analyze(image).ok() && fresh.analyze(image).ok(), "two programs: analyze")) return;
        check(flows(both) == flows(fresh), "an analyzer knows nothing about the program before", flows(both) + flows(fresh));
        check(has(flows(fresh), " 1004") == (code == &second), "the jump of the first program is decided", flows(fresh));
    }
}

/// Nothing limits the index of a table, so it ends where another function names an address. A patch can move that end.
void tableWithoutLimit() {
    Code code;
    code.label("start").to({0xe8}, "chooses").to({0xe8}, "names").to({0xe8}, "apart").to({0xe8}, "reads").to({0xe8}, "counts").to({0xe8}, "returns").bytes(kReturn);
    code.label("chooses").to({0x48, 0x8d, 0x0d}, "table").bytes({0x48, 0x63, 0x04, 0xb9, 0x48, 0x01, 0xc8});  // lea rcx, [rip + table]; movsxd rax, [rcx + rdi*4]; add rax, rcx
    code.label("jump").bytes({0xff, 0xe0});                                                                   // jmp rax
    gives(code, "one", 1); gives(code, "two", 2); gives(code, "three", 3);
    code.label("names").to({0x48, 0x8d, 0x05}, "other").bytes(kReturn);                                       // lea rax, [rip + other]
    gives(code, "apart", 4);
    // Only a sum of this function gives the address of its table, and of what lies behind it.
    code.label("reads").to({0x48, 0x8d, 0x0d}, "start").bytes({0x48, 0x81, 0xc1}).label("far").bytes(Bytes(4));  // lea rcx, [rip + start]; add rcx, far
    code.bytes({0x8b, 0x71, 0x08, 0x48, 0x63, 0x04, 0xb9, 0x48, 0x01, 0xc8});                                 // mov esi, [rcx + 8]; movsxd rax, [rcx + rdi*4]; add rax, rcx
    code.label("again").bytes({0xff, 0xe0});
    gives(code, "five", 5); gives(code, "six", 6); gives(code, "seven", 7);
    // Everything can be counted from the start of the image. Then no instruction shows where a table is.
    code.label("counts").to({0x48, 0x8d, 0x15}, "start").bytes({0x48, 0x63, 0x8c, 0xba}).label("place").bytes(Bytes(4)).bytes({0x48, 0x01, 0xd1});  // lea rdx, [rip + start]; movsxd rcx, [rdx + rdi*4 + place]; add rcx, rdx
    code.label("unread").bytes({0xff, 0xe1});                                                                 // jmp rcx
    gives(code, "eight", 8); gives(code, "nine", 9);
    // Distances from the code behind the jump. One of nothing is a case, and the empty bytes at the end are none.
    code.label("returns").to({0x48, 0x8d, 0x15}, "ten").to({0x48, 0x8d, 0x0d}, "behind").bytes({0x48, 0x63, 0x04, 0xb9, 0x48, 0x01, 0xd0});  // lea rdx, [rip + ten]; lea rcx, [rip + behind]; movsxd rax, [rcx + rdi*4]; add rax, rdx
    code.label("leaps").bytes({0xff, 0xe0});
    gives(code, "ten", 10); gives(code, "eleven", 11);
    code.bytes(Bytes(-code.size() & 15)).label("behind").bytes(Bytes(16));
    code.label("table").bytes(Bytes(8)).label("other").bytes(Bytes(8)).label("own").bytes(Bytes(16)).label("counted").bytes(Bytes(16));
    Bytes bytes = program(code.finish());
    const char* entries[] = {"one", "two", "three", "one"};
    const char* others[] = {"five", "six", "seven", "five"};
    const char* rest[] = {"eight", "nine", "eight", "nine"};
    const char* last[] = {"ten", "eleven", "ten", "ten"};
    const auto place = [&](Address at, const char* label, const char* from) {
        const i32 distance = static_cast<i32>(code.at(label) - code.at(from));
        std::memcpy(bytes.data() + at, &distance, 4);
    };
    const auto fill = [&](const char* table, const char* const* labels, const char* from) {
        for (size_t n = 0; n < 4; ++n) place(code.at(table) + n * 4, labels[n], from);
    };
    fill("table", entries, "table"); fill("own", others, "own"); fill("counted", rest, "start"); fill("behind", last, "ten");
    place(code.at("place"), "counted", "start"); place(code.at("far"), "own", "start");
    const auto leads = [&](const std::string& found, const char* jump, const char* const* labels, size_t count) {
        std::string expected = hex(code.at(jump)) + " jumps to perhaps";
        for (size_t n = 0; n < count; ++n) expected += ' ' + hex(code.at(labels[n]));
        return has(found, expected + "\n");
    };
    const auto cases = [&](const std::string& found, size_t count) { return leads(found, "jump", entries, count); };
    const std::string found = proved("a table without a limit", program(Bytes(bytes.begin() + kBase, bytes.end())));
    check(cases(found, 2), "a table ends at an address that another function names", found);
    check(leads(found, "again", others, 2), "a table ends at an address that only its own function works out", found);
    check(leads(found, "unread", rest, 0), "a table that nothing names is not read", found);
    check(leads(found, "leaps", last, 2) && has(found, "  cases 0:" + hex(code.at("ten")) + " 1:" + hex(code.at("eleven")) + "\n"), "a distance of nothing is a case", found);

    ElfImage image;
    CodeAnalyzer analyzer;
    CodeAnalyzer::IncrementalResult update;
    if (!check(image.load(view(bytes)).ok() && analyzer.analyze(image).ok(), "a table and patches: analyze")) return;
    const u8 further = static_cast<u8>(bytes[code.at("names") + 3] + 4);
    CodeAnalyzer restored;
    ElfImage changed;
    check(changed.load(view(bytes)).ok() && restored.restore(changed, {}, analyzer.snapshot()).ok() && changed.applyPatch(code.at("names") + 3, ByteView(&further, 1)).ok() &&
          restored.reanalyzeChanged(changed, {}, {{code.at("names") + 3, code.at("names") + 4}}, &update).ok() && !update.used, "a patch moves the end of a table in a saved analysis", update.reason + '\n');
    const auto patched = [&](Address at, u8 value) {
        CodeAnalyzer fresh;
        if (!check(image.applyPatch(at, ByteView(&value, 1)).ok() && analyzer.reanalyzeChanged(image, {}, {{at, at + 1}}, &update).ok(), "a table and patches: patch")) return;
        if (!update.used) check(analyzer.analyze(image).ok(), "a table and patches: analyze again");
        check(fresh.analyze(image).ok() && flows(fresh) == flows(analyzer), "the patched program is the same as a new one", flows(analyzer) + flows(fresh));
    };
    patched(code.at("apart") + 1, 5);
    check(update.used && cases(flows(analyzer), 2), "a patch somewhere else leaves the table", update.reason + '\n');
    patched(code.at("names") + 3, further);
    check(!update.used && cases(flows(analyzer), 3), "a patch moves the end of the table", update.reason + '\n' + flows(analyzer));
}

/// A call leaves the address behind it for its callee. In a program with a fixed place that number names no function, also
/// when the call never returns and nothing else tells what the code there is.
void behindTheCall() {
    Code code;
    code.to({0xe8}, "starts").bytes(kReturn).bytes(Bytes(0xf002, 0xcc));       // Below 0x10000 a number is just a number.
    code.label("starts").to({0x48, 0x8d, 0x3d}, "named").to({0xe8}, "waits");  // lea rdi, [rip + named]; call waits
    code.bytes({0xb8, 1, 0, 0, 0}).bytes(kReturn);
    gives(code, "named", 2);
    code.label("waits").bytes({0xeb, 0xfe});
    // The same with `jal t0, waits` for RISC-V, and with `adr x30, behind; b waits` for AArch64.
    const u32 risc[] = {0x00000517, 0x01450513, 0x014002ef, 0x00100513, 0x00008067, 0x00200513, 0x00008067, 0x0000006f};
    const u32 arm[] = {0x100000a0, 0x1000005e, 0x14000005, 0x52800020, 0xd65f03c0, 0x52800040, 0xd65f03c0, 0x14000000};
    const auto words = [](u32 call, u32 returns, const u32 (&rest)[8]) {
        Bytes bytes(0xf008, 0xff);
        std::memcpy(bytes.data(), &call, 4);
        std::memcpy(bytes.data() + 4, &returns, 4);
        const u8* first = reinterpret_cast<const u8*>(rest);
        bytes.insert(bytes.end(), first, first + sizeof(rest));
        return bytes;
    };
    struct Case { const char* name; Bytes bytes; Address behind, named; };
    for (const Case& item : {Case{"x86-64", program(code.finish()), 0x10014, 0x1001a},
                             Case{"RISC-V", program(words(0x0080f0ef, 0x00008067, risc), kBase, 243), 0x10014, 0x1001c},
                             Case{"AArch64", program(words(0x94003c02, 0xd65f03c0, arm), kBase, 183), 0x10014, 0x1001c}}) {
        const std::string found = proved(std::string("behind a call: ") + item.name, item.bytes);
        check(has(found, "function " + hex(item.named)), std::string("an address that is passed on names a function: ") + item.name, found);
        check(!has(found, "function " + hex(item.behind)), std::string("the place behind a call that never returns is no function: ") + item.name, found);
    }
}

/// A Mach-O library with one section, and with a list of the addresses where functions start.
Bytes library(const Bytes& code, const std::vector<Address>& starts) {
    const size_t end = kBase + code.size(), list = (end + 0xfff) & ~size_t{0xfff};
    Bytes bytes(list);
    std::copy(code.begin(), code.end(), bytes.begin() + kBase);
    const auto put = [&](size_t at, auto value) { std::memcpy(bytes.data() + at, &value, sizeof(value)); };
    const auto segment = [&](size_t at, const char* name, size_t start, size_t size, u32 rights, u32 sections) {
        put(at, u32{0x19}); put(at + 4, u32{72 + sections * 80}); std::memcpy(bytes.data() + at + 8, name, std::strlen(name));
        put(at + 24, u64{start}); put(at + 32, u64{(size + 0xfff) & ~size_t{0xfff}}); put(at + 40, u64{start}); put(at + 48, u64{size});
        put(at + 56, rights); put(at + 60, rights); put(at + 64, sections);
    };
    Address last = 0;
    for (const Address start : starts) {  // Differences of seven bits in each byte.
        for (Address rest = start - last; rest != 0; rest >>= 7) bytes.push_back(static_cast<u8>((rest & 0x7f) | (rest > 0x7f ? 0x80 : 0)));
        last = start;
    }
    bytes.push_back(0);
    put(0, 0xfeedfacfu); put(4, 0x01000007u); put(8, u32{3}); put(12, u32{6}); put(16, u32{3}); put(20, u32{152 + 72 + 16});
    segment(32, "__TEXT", 0, end, 5, 1);
    std::memcpy(bytes.data() + 104, "__text", 6); std::memcpy(bytes.data() + 120, "__TEXT", 6);
    put(136, u64{kBase}); put(144, u64{code.size()}); put(152, static_cast<u32>(kBase)); put(168, 0x80000400u);
    segment(184, "__LINKEDIT", list, bytes.size() - list, 1, 0);
    put(256, u32{0x26}); put(260, u32{16}); put(264, static_cast<u32>(list)); put(268, static_cast<u32>(bytes.size() - list));
    return bytes;
}

/// Apple's linker puts the table of a `switch` that lies between two functions into that list.
void listedTable() {
    Code code;
    code.label("chooses").to({0x48, 0x8d, 0x0d}, "table").bytes({0x48, 0x63, 0x04, 0xb9, 0x48, 0x01, 0xc8});  // lea rcx, [rip + table]; movsxd rax, [rcx + rdi*4]; add rax, rcx
    code.label("jump").bytes({0xff, 0xe0});
    gives(code, "one", 1); gives(code, "two", 2);
    code.label("table").bytes(Bytes(8));
    gives(code, "behind", 3); gives(code, "last", 4);
    Bytes bytes = code.finish();
    for (const auto& [slot, label] : {std::pair{0, "one"}, std::pair{4, "two"}}) {
        const i32 distance = static_cast<i32>(code.at(label) - code.at("table"));
        std::memcpy(bytes.data() + (code.at("table") - kBase) + slot, &distance, 4);
    }
    const Bytes file = library(bytes, {code.at("chooses"), code.at("table"), code.at("behind"), code.at("last")});
    const std::string found = proved("a listed table", file);
    check(has(found, hex(code.at("jump")) + " jumps to perhaps " + hex(code.at("one")) + ' ' + hex(code.at("two")) + '\n'), "a listed table is read", found);
    check(!has(found, "function " + hex(code.at("table"))), "a listed table is no function", found);
    for (const char* name : {"chooses", "behind", "last"}) check(has(found, "function " + hex(code.at(name))), std::string("a listed function: ") + name, found);
    // Without its jump nothing tells the table from a function.
    ElfImage image;
    CodeAnalyzer analyzer, whole;
    CodeAnalyzer::IncrementalResult update;
    const Address jump = code.at("jump");
    if (!check(image.load(view(file)).ok() && analyzer.analyze(image).ok(), "a listed table and patches: analyze")) return;
    for (const bool uses : {false, true}) {
        const Bytes patch = uses ? Bytes{0xff, 0xe0} : Bytes{0xc3, 0x90};  // jmp rax, or ret; nop
        if (!check(image.applyPatch(jump, view(patch)).ok() && analyzer.reanalyzeChanged(image, {}, {{jump, jump + 2}}, &update).ok() &&
                   (update.used || analyzer.analyze(image).ok()) && whole.analyze(image).ok(), "a listed table and patches: patch")) return;
        check(flows(analyzer) == flows(whole), "a listed table and patches", flows(analyzer) + "whole:\n" + flows(whole));
        check(has(flows(analyzer), "function " + hex(code.at("table"))) != uses, "a listed table without a jump is a function", flows(analyzer));
    }
}

constexpr Address kImage = 0x140000000;
/// A Windows library for x64: the code, words of the data that the loader corrects, functions with unwind data, and places in
/// the code that the loader corrects, too. A word is the address of code.
Bytes windows(const Bytes& code, const std::vector<Address>& words, const std::vector<std::pair<Address, Address>>& framed, const std::vector<Address>& corrected) {
    constexpr u32 kData = 0x2000, kFrames = 0x3000, kUnwind = 0x3800, kCorrections = 0x4000, kOptional = 0x98;
    Bytes bytes(0x5000);
    const auto put = [&](size_t at, auto value) { std::memcpy(bytes.data() + at, &value, sizeof(value)); };
    put(0, u16{0x5a4d}); put(0x3c, u32{0x80}); put(0x80, u32{0x4550}); put(0x84, u16{0x8664}); put(0x86, u16{4}); put(0x94, u16{240}); put(0x96, u16{0x2022});
    put(kOptional, u16{0x20b}); put(kOptional + 16, u32{kBase}); put(kOptional + 24, kImage); put(kOptional + 32, u32{0x1000}); put(kOptional + 36, u32{0x200});
    put(kOptional + 56, static_cast<u32>(bytes.size())); put(kOptional + 60, u32{0x400}); put(kOptional + 70, u16{0x40}); put(kOptional + 108, u32{16});
    const std::pair<u32, u32> sections[] = {{u32{kBase}, 0x60000020}, {kData, 0xc0000040}, {kFrames, 0x40000040}, {kCorrections, 0x42000040}};
    for (size_t n = 0; n < 4; ++n) {
        const size_t at = kOptional + 240 + n * 40;
        put(at, u32{0x6365732e});  // ".sec"
        put(at + 8, u32{0x1000}); put(at + 12, sections[n].first); put(at + 16, u32{0x1000}); put(at + 20, sections[n].first); put(at + 36, sections[n].second);
    }
    std::copy(code.begin(), code.end(), bytes.begin() + kBase);
    for (size_t n = 0; n < words.size(); ++n) put(kData + n * 8, kImage + words[n]);
    for (size_t n = 0; n < framed.size(); ++n) {
        put(kFrames + n * 12, static_cast<u32>(framed[n].first)); put(kFrames + n * 12 + 4, static_cast<u32>(framed[n].second)); put(kFrames + n * 12 + 8, kUnwind);
    }
    put(kUnwind, u32{1});
    size_t end = kCorrections;
    const auto block = [&](u32 page, const std::vector<u32>& places) {
        const size_t size = 8 + (places.size() + 1) / 2 * 4;
        put(end, page); put(end + 4, static_cast<u32>(size));
        for (size_t n = 0; n < places.size(); ++n) put(end + 8 + n * 2, static_cast<u16>(0xa000 | (places[n] - page)));
        end += size;
    };
    std::vector<u32> places;
    for (Address place : corrected) places.push_back(static_cast<u32>(place));
    block(kBase, places);
    places.clear();
    for (size_t n = 0; n < words.size(); ++n) places.push_back(kData + static_cast<u32>(n) * 8);
    block(kData, places);
    put(kOptional + 112 + 24, kFrames); put(kOptional + 112 + 28, static_cast<u32>(framed.size() * 12));
    put(kOptional + 112 + 40, kCorrections); put(kOptional + 112 + 44, static_cast<u32>(end - kCorrections));
    return bytes;
}

/// A function without a frame has no unwind data on Windows. When a word names it and another function ends with a jump to it,
/// only the code tells that it is no part of that one.
void sharedPieces() {
    const Bytes make = {0x48, 0x83, 0xec, 0x28}, drop = {0x48, 0x83, 0xc4, 0x28}, asks = {0x85, 0xc9};  // sub rsp, 0x28; add rsp, 0x28; test ecx, ecx
    Code code;
    for (const char* name : {"to plain", "to asked", "to framed", "gives", "to given", "to called", "called", "framed", "asks inside", "to behind", "runs on", "unknown"})
        code.to({0xe8}, name);
    code.bytes(kReturn);
    code.label("to plain").bytes({0xff, 0xc1}).to({0xe9}, "plain");  // inc ecx; jmp plain
    gives(code, "plain", 1);
    code.label("to asked").bytes(asks).to({0x0f, 0x84}, "asked").bytes(kReturn);
    gives(code, "asked", 2);
    // It goes on in the middle of a function that has unwind data.
    code.label("to framed").to({0xe9}, "goes on");
    code.label("goes on").bytes({0xff, 0xc1}).to({0xe9}, "middle");
    code.label("framed").bytes(make).to({0xe8}, "called").bytes(drop);
    gives(code, "middle", 3).label("framed end");
    // Not a word of the data has its address, but an instruction: `mov rax, offset given`.
    code.label("gives").to({0x48, 0x8d, 0x15}, "other").bytes({0x48, 0xb8}).label("hole").bytes(Bytes(8)).bytes(kReturn);
    gives(code, "other", 4);
    code.label("to given").to({0xe9}, "given");
    gives(code, "given", 5);
    code.label("to called").to({0xe9}, "called");
    gives(code, "called", 6);
    code.label("asks inside").bytes(make).to({0xe8}, "called").bytes(drop).bytes(asks).to({0x0f, 0x84}, "inside").bytes(kReturn);
    gives(code, "inside", 7).label("asks end");
    code.label("to behind").to({0xe9}, "behind");
    code.label("runs on").bytes({0xff, 0xc1});
    gives(code, "behind", 8);
    // The jump of `unknown` could be the reader of the words. No known way leads to `turns back`.
    code.label("unknown").bytes(asks).to({0x0f, 0x84}, "one of them").bytes({0xff, 0xe2});  // jmp rdx
    gives(code, "one of them", 9);
    code.label("turns back").bytes({0xff, 0xc1}).to({0xe9}, "one of them");
    Bytes bytes = code.finish();
    const Address given = kImage + code.at("given");
    std::memcpy(bytes.data() + (code.at("hole") - kBase), &given, 8);
    std::vector<Address> words;
    for (const char* name : {"plain", "asked", "goes on", "called", "inside", "behind", "one of them", "turns back"}) words.push_back(code.at(name));
    const Bytes file = windows(bytes, words, {{code.at("framed"), code.at("framed end")}, {code.at("asks inside"), code.at("asks end")}}, {code.at("hole")});
    const std::string found = proved("a word names a piece of code", file);
    const auto is = [&](const char* name) { return has(found, "function " + hex(kImage + code.at(name))); };
    for (const char* name : {"plain", "asked", "other", "called"}) check(is(name), std::string("a function without a frame: ") + name, found);
    for (const char* name : {"goes on", "given", "inside", "behind", "one of them", "turns back"}) check(!is(name), std::string("a piece of a function: ") + name, found);
    ElfImage image;
    CodeAnalyzer analyzer;
    if (!check(image.load(view(file)).ok() && analyzer.analyze(image).ok(), "a word names a piece of code: analyze")) return;
    for (const auto& [name, origin] : {std::pair{"plain", FunctionOrigin::kRelocation}, std::pair{"called", FunctionOrigin::kCallTarget}}) {
        const Function* function = analyzer.functionAt(kImage + code.at(name));
        check(function != nullptr && function->origin == origin, std::string("what says that it is a function: ") + name);
    }
}

/// Distances of one byte from `base`, right in front of an address that another function names. That address is `room` more
/// than a multiple of 32.
void shortTable(const char* name, const Bytes& entries, size_t room, const std::vector<std::pair<unsigned, const char*>>& expected, const char* base = "one") {
    Code code;
    code.to({0xe8}, "chooses").to({0xe8}, "names").bytes(kReturn);
    code.label("chooses").to({0x48, 0x8d, 0x15}, base).to({0x48, 0x8d, 0x0d}, "table").bytes({0x48, 0x0f, 0xbe, 0x04, 0x39, 0x48, 0x01, 0xd0});  // lea rdx, [rip + base]; lea rcx, [rip + table]; movsx rax, byte [rcx + rdi]; add rax, rdx
    code.label("jump").bytes({0xff, 0xe0});
    gives(code, "one", 1); gives(code, "two", 2); gives(code, "three", 3);  // Six bytes each.
    code.label("names").to({0x48, 0x8d, 0x05}, "other").bytes(kReturn);                                       // lea rax, [rip + other]
    const size_t start = (code.size() + 31) / 32 * 32 + 32 + room - entries.size();
    code.bytes(Bytes(start - code.size())).label("table").bytes(entries).label("other").bytes(Bytes(8));
    const std::string found = proved(name, program(code.finish()));
    std::string wanted = hex(code.at("jump")) + " jumps to perhaps", cases;
    std::set<Address> targets;
    for (const auto& [value, label] : expected) targets.insert(code.at(label)), cases += ' ' + hex(value) + ':' + hex(code.at(label));
    for (const Address target : targets) wanted += ' ' + hex(target);
    check(has(found, wanted + '\n' + (cases.empty() ? "" : "  cases" + cases + '\n')), std::string("a table of bytes: ") + name, wanted + cases + '\n' + found);
}
void shortTables() {
    shortTable("up to the end", {0, 6, 12}, 0, {{0, "one"}, {1, "two"}, {2, "three"}});
    shortTable("the last byte leads elsewhere", {0, 6, 12, 0x7f}, 0, {});
    shortTable("one empty byte behind it", {0, 6, 12, 0}, 0, {{0, "one"}, {1, "two"}, {2, "three"}});
    shortTable("four empty bytes behind it", {0, 6, 12, 0, 0, 0, 0}, 8, {{0, "one"}, {1, "two"}, {2, "three"}});
    shortTable("no place needs empty bytes", {0, 6, 12, 0}, 1, {{0, "one"}, {1, "two"}, {2, "three"}, {3, "one"}});
    shortTable("a place needs one empty byte", {0, 6, 12, 0, 0}, 2, {{0, "one"}, {1, "two"}, {2, "three"}, {3, "one"}});
    shortTable("only an empty byte leads to a label", {6, 12, 0, 0}, 0, {{0, "two"}, {1, "three"}, {2, "one"}});
    shortTable("the last byte is not empty", {0, 6, 12, 6}, 0, {{0, "one"}, {1, "two"}, {2, "three"}, {3, "two"}});
    // The distances count back from the end of the function here, so one of nothing is no case at all.
    shortTable("an empty byte that leads to nothing", {0xee, 0xf4, 0xee, 0}, 0, {{0, "one"}, {1, "two"}, {2, "one"}}, "names");
}

}  // namespace

int main() {
    for (const Arch arch : {Arch::kX86_64, Arch::kX86_32, Arch::kAArch64, Arch::kRiscV64}) decoding(arch, arch);
    decoding(Arch::kThumb, Arch::kThumb);
    decoding(Arch::kArm32, Arch::kThumb);
    for (const Pieces& pieces : kPieces) deciding(pieces);
    otherMode();
    longerBody();
    withdrawnDecision();
    leavingFunction();
    anotherProgram();
    tableWithoutLimit();
    shortTables();
    listedTable();
    sharedPieces();
    behindTheCall();
    std::printf("Remembered analysis: %zu checks, %zu failures\n", checks, failures);
    return failures != 0;
}
