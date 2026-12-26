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
        }
        for (const ResolvedTailCall& tail : report.tailCalls) out << "  " << tail.branch << " leaves to " << tail.target << '\n';
    }
    return out.str();
}

/// A program for x86-64 with nothing but one segment. Its functions are found by the calls.
Bytes program(const Bytes& code, Address entry = kBase) {
    Bytes bytes(kBase + code.size());
    const auto put = [&](size_t at, auto value) { std::memcpy(bytes.data() + at, &value, sizeof(value)); };
    const u8 ident[] = {0x7f, 'E', 'L', 'F', 2, 1, 1};
    std::copy(std::begin(ident), std::end(ident), bytes.begin());
    put(16, u16{2}); put(18, u16{62}); put(20, u32{1}); put(24, entry); put(32, u64{64}); put(52, u16{64}); put(54, u16{56}); put(56, u16{1}); put(58, u16{64});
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
    std::printf("Remembered analysis: %zu checks, %zu failures\n", checks, failures);
    return failures != 0;
}
