// Executes lifted machine code in the interpreter against known results (ISA-01, ISA-03, ISA-05).
//
// usage: mint_machine_execution_test elf vectors
// Rows starting with '#' describe the instructions that ran in functions with a correct result:
//   # mnemonic widths flags aliasing
// widths are operand bytes, flags is any of r and w, aliasing tells that a written register was read.
// The ELF is compiled from a repository fixture and is only read. Each vector line is
//   function result arguments... = result [before after]
// where a type is w (32-bit), d (64-bit), f, g (float, double), v (none) or an argument
// "p<offset>" into the buffer. Values are hexadecimal.
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <sstream>

#include "mint/analysis/code_analyzer.h"
#include "mint/base/mapped_file.h"
#include "mint/interp/emulator.h"
#include "mint/interp/float80.h"
#include "mint/ir/lifter.h"
#include "mint/ir/registers.h"

using namespace mint;
namespace {
constexpr Address kStack = 0x60000000, kBuffer = 0x50000000, kReturn = 0x7ffffff0;

struct Machine {
    Arch arch;
    InterpState* state;
    unsigned integers = 0, floats = 0;
    Address stack = kStack;
    bool narrow() const { return arch == Arch::kArm32 || arch == Arch::kThumb || arch == Arch::kX86_32 || arch == Arch::kRiscV32; }
    bool arm() const { return arch == Arch::kArm32 || arch == Arch::kThumb; }
    bool riscv() const { return arch == Arch::kRiscV32 || arch == Arch::kRiscV64; }

    u64 integer(unsigned n) const {
        static const u64 sysv[] = {x86::kRdi, x86::kRsi, x86::kRdx, x86::kRcx, x86::kR8, x86::kGpr(9)};
        return arm() ? arm32::kRn(n) : riscv() ? riscv::kXn(10 + n) : arch == Arch::kAArch64 ? arm64::kXn(n) : sysv[n];
    }
    void start() {
        // Every register holds a known, distinct value; none of them may reach a result.
        for (u64 offset = 0; offset < registerFileSize(arch); ++offset) state->setRegister(offset, (offset * 37 + 11) & 0xff, 1);
        const auto flags = [&](u64 first, u64 last) { for (u64 at = first; at <= last; ++at) state->setRegister(at, 0, 1); };
        if (arm()) { flags(arm32::kFlagN, arm32::kFlagV); state->setRegister(arm32::kFpscr, 0, 4); state->setRegister(arm32::kLr, kReturn, 4); }
        else if (riscv()) { flags(riscv::kFflags, riscv::kFileSize - 1); state->setRegister(riscv::kXn(0), 0, 8); state->setRegister(riscv::kXn(1), kReturn, 8); }
        else if (arch == Arch::kAArch64) { flags(arm64::kFlagN, arm64::kFlagV); state->setRegister(arm64::kXn(30), kReturn, 8); }
        else { flags(x86::kFlagCf, x86::kFlagOf); state->setRegister(x86::kFpuControl, 0x37f, 2); }
        if (arch == Arch::kX86_64 || arch == Arch::kX86_32) {
            stack -= narrow() ? 4 : 8;
            state->memory().write(stack, InterpValue::concrete(kReturn, narrow() ? 4 : 8), narrow() ? 4 : 8);
        }
        const u64 pointer = arm() ? arm32::kSp : riscv() ? riscv::kSp : arch == Arch::kAArch64 ? arm64::kSp : x86::kRsp;
        state->setRegister(pointer, stack, narrow() ? 4 : 8);
        stack += arch == Arch::kX86_32 ? 4 : 0;
    }
    void argument(char type, u64 bits) {
        const bool floating = type == 'f' || type == 'g', wide = type == 'd' || type == 'g';
        if (arch == Arch::kX86_32) {
            state->memory().write(stack, InterpValue::concrete(bits, wide ? 8 : 4), wide ? 8 : 4);
            stack += wide ? 8 : 4;
        } else if (floating && !arm()) {
            if (riscv()) state->setRegister(riscv::kF0 + (10 + floats++) * 8, wide ? bits : bits | ~u64{0xffffffff}, 8);
            else state->setRegisterWide(arch == Arch::kAArch64 ? arm64::kVn(floats++) : x86::kXmmN(floats++), bits, 0);
        } else if (!narrow()) {
            if (riscv() && !wide && type != 'p') bits = static_cast<u64>(static_cast<i64>(static_cast<i32>(bits)));
            state->setRegister(integer(integers++), bits, 8);
        } else {
            if (arm() && wide) integers += integers & 1;
            state->setRegister(integer(integers++), static_cast<u32>(bits), 4);
            if (wide) state->setRegister(integer(integers++), bits >> 32, 4);
        }
    }
    InterpValue result(char type) const {
        const bool floating = type == 'f' || type == 'g', wide = type == 'd' || type == 'g';
        if (floating && arch == Arch::kX86_32) {
            const InterpValue top = state->registerValue(x86::kSt0, x86::kStSize);
            const float80::Bits number = float80::Bits{top.highBits} << 64 | top.bits;
            return top.concreteLike() ? InterpValue::concrete(wide ? float80::toDouble(number) : float80::toFloat(number), wide ? 8 : 4) : InterpValue::unknown(wide ? 8 : 4);
        }
        if (floating && !arm()) {
            const u64 at = riscv() ? riscv::kF0 + 80 : arch == Arch::kAArch64 ? arm64::kVn(0) : x86::kXmm0;
            return state->registerValue(at, wide ? 8 : 4);
        }
        const u64 low = arch == Arch::kX86_32 || arch == Arch::kX86_64 ? x86::kRax : integer(0);
        const u64 high = arch == Arch::kX86_32 ? x86::kRdx : integer(1);
        if (!wide || !narrow()) return state->registerValue(low, wide ? 8 : 4);
        const InterpValue a = state->registerValue(low, 4), b = state->registerValue(high, 4);
        return a.concreteLike() && b.concreteLike() ? InterpValue::concrete(a.bits | b.bits << 32, 8) : InterpValue::unknown(8);
    }
};
u64 canonical(char type, u64 bits) {  // NaN payloads are target-defined.
    if (type == 'f' && (bits & 0x7fffffff) > 0x7f800000) return 0x7fc00000;
    if (type == 'g' && (bits & ~(u64{1} << 63)) > 0x7ff0000000000000) return 0x7ff8000000000000;
    return bits;
}
struct Coverage { std::set<unsigned> widths; bool reads = false, writes = false, aliased = false; };

bool isFlag(Arch arch, const Varnode& node) {
    if (!node.isRegister()) return false;
    const auto within = [&](u64 first, u64 last) { return node.offset >= first && node.offset <= last; };
    switch (arch) {
        case Arch::kAArch64: return within(arm64::kFlagN, arm64::kFlagV);
        case Arch::kArm32: case Arch::kThumb: return within(arm32::kFlagN, arm32::kFlagV) || within(arm32::kFpscr, arm32::kFpscr + 3);
        case Arch::kRiscV32: case Arch::kRiscV64: return within(riscv::kFflags, riscv::kFileSize - 1);
        default: return within(x86::kFlagCf, x86::kFlagOf);
    }
}
void cover(const Function& function, const IrFunction& ir, const std::set<u32>& entered, const ElfImage& image, std::map<std::string, Coverage>* coverage) {
    const Arch arch = function.decodeArch;
    Disassembler decoder;
    if (!decoder.open(arch).ok()) return;
    std::map<Address, std::vector<const IrInsn*>> machine;
    for (u32 id : entered)
        for (u32 n = 0; n < ir.blocks[id].insnCount; ++n) machine[ir.insns[ir.blocks[id].firstInsn + n].address].push_back(&ir.insns[ir.blocks[id].firstInsn + n]);
    // Every instruction is decoded in order: the ones in an IT block depend on it.
    for (Address address : function.instructions) {
        DecodedInsn decoded;
        if (!decoder.decodeVerbose(address, image.memory().viewAt(address, 16), &decoded)) continue;
        // An instruction without IR, such as IT, ran if the one after it did.
        const auto found = machine.find(address);
        if (found == machine.end() && machine.count(decoded.record.next()) == 0) continue;
        const auto insns = found == machine.end() ? std::vector<const IrInsn*>{} : found->second;
        Coverage& row = (*coverage)[decoded.mnemonic];
        std::vector<Varnode> read;
        for (const IrInsn* insn : insns) {
            for (const Varnode& source : {insn->a, insn->b, insn->c}) {
                if (isFlag(arch, source)) row.reads = true;
                else if (source.isRegister()) { read.push_back(source); row.widths.insert(source.size); }
            }
            if (insn->op == MintOp::kLoad) row.widths.insert(insn->dest.size);
            if (insn->op == MintOp::kStore) row.widths.insert(insn->b.size);
            if (isFlag(arch, insn->dest)) row.writes = true;
            else if (insn->dest.isRegister()) {
                row.widths.insert(insn->dest.size);
                for (const Varnode& source : read)
                    row.aliased |= source.offset < insn->dest.offset + insn->dest.size && insn->dest.offset < source.offset + source.size;
            }
        }
    }
}
}  // namespace

int main(int argc, char** argv) {
    if (argc != 3) { std::cerr << "usage: mint_machine_execution_test elf vectors\n"; return 2; }
    MappedFile file;
    ElfImage image;
    CodeAnalyzer analyzer;
    if (!file.open(argv[1]).ok() || !image.load(file.view()).ok() || !analyzer.analyze(image, CodeAnalyzer::Options{}).ok()) return 2;
    std::map<std::string, const Function*> functions;
    for (const Function& function : analyzer.functions()) functions[function.name] = &function;
    // `unknown`: the interpreter refused to name a value, which is never wrong.
    struct Outcome { unsigned equal = 0, unknown = 0; std::string skipped, wrong, why; InterpMemory memory; };
    std::map<std::string, Outcome> outcomes;
    std::map<std::string, IrFunction> lifted;
    std::map<std::string, std::set<u32>> entered;
    std::ifstream vectors(argv[2]);
    for (std::string line; std::getline(vectors, line);) {
        std::istringstream fields(line);
        std::string name, type, field;
        fields >> name >> type;
        Outcome& outcome = outcomes[name];
        if (!outcome.skipped.empty() || !outcome.wrong.empty()) continue;
        if (functions.count(name) == 0) { outcome.wrong = "not discovered"; continue; }
        const Function& function = *functions[name];
        if (lifted.count(name) == 0) {
            Lifter lifter;
            IrFunction& ir = lifted[name];
            if (!lifter.open(function.decodeArch).ok() || !lifter.liftFunction(function, image.memory(), &ir).ok() || !ir.verify().empty()) { outcome.wrong = "not lifted"; continue; }
            for (const IrInsn& insn : ir.insns) {
                if (insn.op == MintOp::kIntrinsic) outcome.skipped = "unmodelled " + std::string(lifter.instructionName(insn.intrinsicId));
                if (insn.op == MintOp::kCall || insn.op == MintOp::kCallInd || insn.op == MintOp::kTailCall) outcome.skipped = "call";
            }
            for (const IrInsn& insn : ir.insns)
                if (insn.op == MintOp::kBranch && insn.a.isConstant() && ir.blockAt(insn.a.offset) == nullptr) outcome.skipped = "call";
            if (!outcome.skipped.empty()) continue;
            outcome.memory.map(image.memory(), InterpMemory::Outside::Scratch);  // Preserve the synthetic stack between vectors.
        }
        const Arch arch = function.decodeArch;
        Emulator emulator(arch);
        std::swap(emulator.state().memory(), outcome.memory);
        Machine machine{arch, &emulator.state()};
        machine.start();
        while (fields >> field && field != "=") {
            const u64 bits = std::strtoull(field.c_str() + 1, nullptr, 16);
            machine.argument(field[0], field[0] == 'p' ? kBuffer + bits : bits);
        }
        std::string expected, before, after;
        fields >> expected >> before >> after;
        const auto byte = [](const std::string& text, size_t n) { return static_cast<u8>(std::strtoul(text.substr(n * 2, 2).c_str(), nullptr, 16)); };
        for (size_t n = 0; n < before.size() / 2; ++n) emulator.state().memory().writeByte(kBuffer + n, byte(before, n));
        InterpOptions options;
        options.assumeDefaultFloatingPoint = true;
        std::set<u32> visited;
        options.enteredBlocks = &visited;
        InterpResult run;
        const Status status = emulator.run(lifted[name], options, &run);
        std::ostringstream wrong;
        std::string unknown;
        if (!status.ok()) wrong << status.toString();
        else if (!run.returned && (run.hitUnknownBranch || run.stopReason == "indirect branch" || run.stopReason == "unresolved conditional branch")) unknown = run.stopReason;
        else if (!run.returned) wrong << "did not return: " << run.stopReason;
        else if (type != "v") {
            const InterpValue value = machine.result(type[0]);
            const u64 want = canonical(type[0], std::strtoull(expected.c_str(), nullptr, 16));
            if (!value.concreteLike()) unknown = "result";
            else if (canonical(type[0], value.bits) != want) wrong << "got " << value.toString() << ", expected 0x" << std::hex << want;
        }
        for (size_t n = 0; n < after.size() / 2 && wrong.str().empty() && unknown.empty(); ++n) {
            u8 actual = 0;
            if (!emulator.state().memory().readByte(kBuffer + n, &actual)) unknown = "memory";
            else if (actual != byte(after, n)) wrong << "buffer differs at " << n;
        }
        std::swap(emulator.state().memory(), outcome.memory);
        if (!unknown.empty()) {
            if (outcome.unknown++ == 0) outcome.why = unknown + "; input " + line.substr(0, line.find(" = "));
        } else if (wrong.str().empty()) {
            ++outcome.equal;
            entered[name].insert(visited.begin(), visited.end());
        }
        else outcome.wrong = wrong.str() + "; input " + line.substr(0, line.find(" = "));
    }
    std::map<std::string, Coverage> coverage;
    for (const auto& [name, blocks] : entered)
        if (outcomes[name].wrong.empty()) cover(*functions[name], lifted[name], blocks, image, &coverage);
    for (const auto& [mnemonic, row] : coverage) {
        std::cout << "#\t" << mnemonic << '\t';
        for (unsigned width : row.widths) std::cout << (width == *row.widths.begin() ? "" : ",") << width;
        std::cout << '\t' << (row.reads ? "r" : "") << (row.writes ? "w" : "") << '\t' << row.aliased << '\n';
    }
    int failures = 0;
    for (const auto& [name, outcome] : outcomes) {
        failures += !outcome.wrong.empty();
        std::cout << name << '\t' << (!outcome.wrong.empty() ? "wrong\t" + outcome.wrong : !outcome.skipped.empty() ? "skipped\t" + outcome.skipped :
            outcome.equal == 0 ? "unknown\t" + outcome.why : "equal\t" + std::to_string(outcome.equal) + "\t" + std::to_string(outcome.unknown) + "\t" + outcome.why) << '\n';
    }
    return failures != 0;
}
