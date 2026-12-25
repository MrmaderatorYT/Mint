// The form of Mint 0.9, instruction by instruction (BLK-17 and BLK-64).
//
// A name that 0.9 saved belongs to a number in its form of the function, so the engine must still be able to
// make that form. fixtures/release09_forms.txt says what 0.9 made of small pieces of code: one of each
// instruction, and some whole functions. The pieces are only read.
#include <cstdio>
#include <fstream>
#include <iostream>
#include <map>
#include <string>
#include <vector>

#include "mint/analysis/code_analyzer.h"
#include "mint/analysis/jump_table_recovery.h"
#include "mint/analysis/release09_form.h"
#include "mint/disasm/disassembler.h"
#include "mint/ir/ir_simplify.h"
#include "mint/ir/lifter.h"
#include "mint/ir/normalize.h"
#include "mint/loader/elf_image.h"
#include "mint/obfuscation/deobfuscator.h"
#include "mint/ssa/ssa_builder.h"

using namespace mint;
namespace {

constexpr Address kStart = 0x1000;
const std::map<std::string, Arch> kArchitectures = {{"aarch64", Arch::kAArch64}, {"arm", Arch::kArm32}, {"thumb", Arch::kThumb},
                                                    {"x86-64", Arch::kX86_64}, {"x86-32", Arch::kX86_32}, {"riscv64", Arch::kRiscV64}};

/// The guard of one form, or why there is none.
std::string guardOf(const Function& shape, const ElfImage& image, LiftForm form) {
    Lifter lifter;
    IrFunction ir;
    Status status = lifter.open(image.arch());
    if (status.ok()) status = lifter.liftFunction(shape, image.memory(), &ir, form);
    if (!status.ok()) return status.toString();
    JumpTableRecovery tables;
    recoverJumpTables(image, ir, &tables);
    augmentIrCfg(&ir, tables);
    deobfuscate(&ir);
    normalizeRegisterAccesses(&ir);
    SsaFunction ssa;
    status = simplifyIr(&ir);
    if (status.ok()) status = buildSsa(ir, &ssa);
    return status.ok() ? release09Guard(ssa) : status.toString();
}

std::string textOf(const ElfImage& image, size_t size) {
    Disassembler disassembler;
    std::string text;
    if (!disassembler.open(image.arch()).ok()) return text;
    DecodedInsn insn;
    for (Address at = kStart; at < kStart + size; at = insn.record.next()) {
        if (!disassembler.decodeVerbose(at, image.memory().viewAt(at, disassembler.maxInstructionSize()), &insn)) break;
        text += (text.empty() ? "" : "; ") + insn.text();
    }
    return text;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 2) { std::cerr << "usage: release09_forms FIXTURE\n"; return 2; }
    std::ifstream file(argv[1]);
    Arch arch = Arch::kUnknown;
    std::map<std::string, size_t> read;
    size_t problems = 0, different = 0, forms = 0;
    std::string name;
    for (std::string line; std::getline(file, line);) {
        if (line.empty() || line[0] == '#') continue;
        if (line[0] == '[') {
            name = line.substr(1, line.size() - 2);
            const auto known = kArchitectures.find(name);
            if (known == kArchitectures.end()) { std::cerr << "no architecture " << name << "\n"; return 2; }
            arch = known->second;
            continue;
        }
        const size_t space = line.find(' ');
        std::vector<u8> code;
        for (size_t at = 0; at + 1 < space; at += 2) code.push_back(static_cast<u8>(std::stoul(line.substr(at, 2), nullptr, 16)));
        const std::string guard = line.substr(space + 1);
        ElfImage image;
        CodeAnalyzer analyzer;
        const Status status = image.loadRaw(ByteView(code.data(), code.size()), arch, kStart, kStart);
        const Function* function = status.ok() && analyzer.analyze(image).ok() ? analyzer.functionAt(kStart) : nullptr;
        ++forms;
        ++read[name];
        std::vector<std::string> found;
        bool same = false;
        if (function != nullptr) {
            release09Shapes(*function, kStart, analyzer, image, [&](const Function& shape) {
                found.push_back(guardOf(shape, image, LiftForm::kRelease09));
                return same = found.back() == guard;
            });
            different += guardOf(*function, image, LiftForm::kCurrent) != guard;
        }
        if (same) continue;
        if (++problems > 12) continue;
        std::cerr << name << ": " << textOf(image, code.size()) << "\n  0.9 had " << guard << ", and now there is";
        for (const std::string& other : found) std::cerr << " " << other;
        std::cerr << (found.empty() ? " nothing\n" : "\n");
    }
    // The fixture tests something only where the form of today is another one.
    if (read.size() != kArchitectures.size() || different < forms / 4) { std::cerr << "the fixture is not complete\n"; ++problems; }
    std::cout << forms << " forms of 0.9, " << different << " of them are others today, " << problems << " problems\n";
    return problems != 0;
}
