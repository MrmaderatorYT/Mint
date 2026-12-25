// Checks the conditional jumps that the analysis decided against the interpreter (BLK-32).
//
// usage: mint_decided_branches_test elf [runs]
//        mint_decided_branches_test --saved elf
// The functions of the ELF are random code made by decided_branches_test.py and are only read. Their jumps only lead
// forward, and no other jump leads right behind one. So a run took a jump exactly when it did not enter the block
// behind it. The code is lifted here as it is encoded, without what the analysis decided.
//
// With --saved the analysis is saved and restored. A saved jump that goes one way only is refused unless the code
// decides just that. One that goes both ways claims less and may stay.
#include <cstdlib>
#include <iostream>
#include <map>
#include <random>
#include <set>
#include <string>

#include "mint/analysis/code_analyzer.h"
#include "mint/base/mapped_file.h"
#include "mint/disasm/disassembler.h"
#include "mint/interp/executor.h"
#include "mint/ir/lifter.h"
#include "mint/ir/registers.h"

using namespace mint;
namespace {

/// Values that comparisons tell apart, besides random ones.
constexpr u64 kValues[] = {0, 1, 2, 5, 7, 0x7f, 0x80, 0xff, 0x100, 0x7fffffff, 0x80000000, 0xffffffff, 0x100000000,
                           0x7fffffffffffffff, 0x8000000000000000, 0xffffffffffffff80, ~u64{0}};

InterpState randomState(Arch arch, std::mt19937_64* random) {
    InterpState state(arch);
    const auto value = [&] { return (*random)() % 4 == 0 ? (*random)() : kValues[(*random)() % std::size(kValues)]; };
    const auto flags = [&](u64 first, u64 last) { for (u64 at = first; at <= last; ++at) state.setRegister(at, (*random)() & 1, 1); };
    for (unsigned n = 0; n < 16; ++n) {
        if (arch == Arch::kAArch64) state.setRegister(arm64::kXn(n), value(), 8);
        else if (arch == Arch::kRiscV64) state.setRegister(riscv::kXn(n), n == 0 ? 0 : value(), 8);
        else if (arch == Arch::kArm32 || arch == Arch::kThumb) state.setRegister(arm32::kRn(n), static_cast<u32>(value()), 4);
        else state.setRegister(x86::kGpr(n), value(), 8);
    }
    if (arch == Arch::kAArch64) flags(arm64::kFlagN, arm64::kFlagV);
    else if (arch == Arch::kArm32 || arch == Arch::kThumb) flags(arm32::kFlagN, arm32::kFlagV);
    else if (arch != Arch::kRiscV64) flags(x86::kFlagCf, x86::kFlagOf);
    return state;
}

struct Jump {
    Address address = 0, behind = 0;
    bool decided = false, taken = false;
    size_t went[2] = {0, 0};
};

int checkSaved(const ElfImage& image, const CodeAnalyzer& analyzer) {
    const CodeAnalyzer::Snapshot saved = analyzer.snapshot();
    size_t forged = 0, accepted = 0, other = 0;
    CodeAnalyzer restored;
    if (const Status status = restored.restore(image, CodeAnalyzer::Options{}, saved); !status.ok()) {
        std::cout << "not restored: " << status.toString() << '\n';
        return 1;
    }
    for (const InsnRecord& record : analyzer.code().instructions()) {
        const InsnRecord* again = restored.code().find(record.address);
        other += again == nullptr || again->flow != record.flow || again->decided != record.decided;
    }
    for (size_t n = 0; n < saved.instructions.size(); ++n) {
        if (saved.instructions[n].undecided().flow != FlowKind::kCondJump) continue;
        for (const FlowKind flow : {FlowKind::kNormal, FlowKind::kJump}) {
            if (flow == saved.instructions[n].flow) continue;
            CodeAnalyzer::Snapshot changed = saved;
            changed.instructions[n].flow = flow;
            ++forged;
            if (!CodeAnalyzer().restore(image, CodeAnalyzer::Options{}, changed).ok()) continue;
            ++accepted;
            std::cout << "accepted: 0x" << std::hex << saved.instructions[n].address << std::dec << " as " << static_cast<int>(flow) << '\n';
        }
    }
    std::cout << "forged " << forged << ", accepted " << accepted << ", restored in another way " << other << '\n';
    return accepted != 0 || other != 0;
}

}  // namespace

int main(int argc, char** argv) {
    const bool saved = argc == 3 && std::string(argv[1]) == "--saved";
    if (argc != 2 && argc != 3) { std::cerr << "usage: mint_decided_branches_test elf [runs]\n       mint_decided_branches_test --saved elf\n"; return 2; }
    const size_t runs = argc == 3 ? std::strtoul(argv[2], nullptr, 10) : 48;
    MappedFile file;
    ElfImage image;
    CodeAnalyzer analyzer;
    if (!file.open(argv[saved ? 2 : 1]).ok() || !image.load(file.view()).ok() || !analyzer.analyze(image, CodeAnalyzer::Options{}).ok()) return 2;
    if (saved) return checkSaved(image, analyzer);
    std::mt19937_64 random(32);
    size_t always = 0, never = 0, open = 0, oneWay = 0, wrong = 0, unread = 0, unknown = 0;
    for (const Function& function : analyzer.functions()) {
        const ElfSymbol* symbol = image.findSymbol(function.name);
        if (symbol == nullptr || symbol->size == 0) continue;
        Function encoded;
        encoded.entry = function.entry;
        encoded.decodeArch = function.decodeArch;
        CodeMap code;
        Disassembler disassembler;
        Lifter lifter;
        if (!disassembler.open(function.decodeArch).ok() || !lifter.open(function.decodeArch).ok()) return 2;
        std::vector<Jump> jumps;
        // In order, for the instructions that an IT makes conditional.
        for (Address at = function.entry; at < function.entry + symbol->size;) {
            InsnRecord record;
            if (!disassembler.decode(at, image.memory().viewAt(at, 16), &record)) break;
            // The low bit of a target says Thumb.
            if (record.hasKnownTarget()) record.target = image.canonicalAddress(record.target);
            code.insert(record);
            encoded.instructions.push_back(at);
            if (record.flow == FlowKind::kCondJump) {
                Jump jump;
                jump.address = at;
                jump.behind = record.next();
                if (const InsnRecord* found = analyzer.code().find(at)) {
                    jump.decided = found->decided;
                    jump.taken = !found->neverTaken();
                }
                jumps.push_back(jump);
            }
            at = record.next();
        }
        code.finalize();
        encoded.cfg = ControlFlowGraph::build(code, encoded.instructions, encoded.entry, {}, {});
        IrFunction ir;
        if (!lifter.liftFunction(encoded, image.memory(), &ir).ok() || !ir.verify().empty()) { ++unread; continue; }
        const auto blockOf = [&](Address address) {
            for (const IrBlock& block : ir.blocks) if (address >= block.start && address < block.end) return block.id;
            return ~u32{0};
        };
        for (size_t run = 0; run < runs; ++run) {
            InterpState state = randomState(function.decodeArch, &random);
            std::set<u32> entered;
            InterpOptions options;
            options.enteredBlocks = &entered;
            InterpResult result;
            if (!executeIr(ir, &state, options, &result).ok()) { ++unread; break; }
            // A flag without a defined value, as after a long shift on x86. The interpreter just goes on then.
            if (result.hitUnknownBranch) { ++unknown; continue; }
            for (Jump& jump : jumps) if (entered.count(blockOf(jump.address)) != 0) ++jump.went[entered.count(blockOf(jump.behind)) == 0];
        }
        for (const Jump& jump : jumps) {
            if (!jump.decided) {
                ++open;
                oneWay += (jump.went[0] == 0) != (jump.went[1] == 0);
                continue;
            }
            ++(jump.taken ? always : never);
            if (jump.went[!jump.taken] == 0) continue;
            ++wrong;
            std::cout << "wrong: " << function.name << " at 0x" << std::hex << jump.address << std::dec << " is not " << (jump.taken ? "always" : "never")
                      << " taken: " << jump.went[!jump.taken] << " of " << jump.went[0] + jump.went[1] << " runs went the other way\n";
        }
    }
    std::cout << "always " << always << ", never " << never << ", open " << open << ", open with one way in every run " << oneWay << ", not read " << unread
              << ", wrong " << wrong << ", runs with an undefined flag " << unknown << '\n';
    return wrong != 0;
}
