// Runs compiled ABI probes with arguments placed by Mint's ABI model (ABI-01).
//
// usage: mint_abi_matrix_test elf table
//        mint_abi_matrix_test --text image
// Each table line is one of
//   C <calling convention the container declares, or ->
//   T <type declaration>
//   P <symbol> <TAB> <prototype> <TAB> <index of the argument the function returns>
// The ELF is only read; its functions run in the IR interpreter. A probe passes when the returned
// object has the bytes of that argument and the registers the convention preserves are unchanged.
#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <sstream>

#include "mint/analysis/abi_model.h"
#include "mint/analysis/code_analyzer.h"
#include "mint/analysis/local_variables.h"
#include "mint/base/mapped_file.h"
#include "mint/interp/emulator.h"
#include "mint/interp/float80.h"
#include "mint/ir/lifter.h"
#include "mint/ir/registers.h"
#include "mint/session.h"

using namespace mint;
namespace {
constexpr Address kStack = 0x60000000, kObjects = 0x50000000, kResult = 0x40000000, kFrame = 0x200;

/// Bytes of an object that hold a value; padding has none.
bool occupied(DataTypeManager& types, const std::string& type, u64 base, std::vector<bool>* bytes) {
    DataTypeLayout layout;
    if (type.back() == '*') { for (u64 n = 0; n < types.pointerSize(); ++n) (*bytes)[base + n] = true; return true; }
    if (!types.resolve(type, &layout).ok()) return false;
    if (layout.kind == DataTypeKind::kArray) {
        for (u64 n = 0; n < layout.elementCount; ++n)
            if (!occupied(types, layout.elementType, base + n * layout.size / layout.elementCount, bytes)) return false;
    } else if (!layout.fields.empty()) {
        for (const auto& field : layout.fields) if (!occupied(types, field.type, base + field.offset, bytes)) return false;
    } else for (u64 n = 0; n < layout.size; ++n) (*bytes)[base + n] = true;
    return true;
}
/// Registers a callee must preserve, from the text of each convention.
std::vector<Varnode> preserved(Arch arch, const std::string& convention) {
    std::vector<Varnode> result;
    const auto add = [&](u64 offset, u8 size) { result.push_back(Varnode::reg(offset, size)); };
    if (arch == Arch::kAArch64) {
        for (unsigned n = 19; n < 30; ++n) add(arm64::kXn(n), 8);
        for (unsigned n = 8; n < 16; ++n) add(arm64::kVn(n), 8);
        add(arm64::kSp, 8);
    } else if (arch == Arch::kX86_64) {
        for (u64 reg : {x86::kRbx, x86::kRbp}) add(reg, 8);
        for (unsigned n = 12; n < 16; ++n) add(x86::kGpr(n), 8);
        if (convention == "windows64") { add(x86::kRsi, 8); add(x86::kRdi, 8); for (unsigned n = 6; n < 16; ++n) add(x86::kXmmN(n), 16); }
    } else if (arch == Arch::kX86_32) {
        for (u64 reg : {x86::kRbx, x86::kRbp, x86::kRsi, x86::kRdi}) add(reg, 4);
    } else if (arch == Arch::kArm32 || arch == Arch::kThumb) {
        for (unsigned n = 4; n < 12; ++n) add(arm32::kRn(n), 4);
        add(arm32::kSp, 4);
    } else {
        const u8 word = arch == Arch::kRiscV32 ? 4 : 8;
        for (unsigned n : {2u, 8u, 9u, 18u, 19u, 20u, 21u, 22u, 23u, 24u, 25u, 26u, 27u}) add(riscv::kXn(n), word);
        if (convention.back() == 'd') for (unsigned n : {8u, 9u, 18u, 19u, 20u, 21u, 22u, 23u, 24u, 25u, 26u, 27u}) add(riscv::kF0 + n * 8, 8);
    }
    return result;
}
u64 fold(const std::vector<u8>& bytes, u64 at, unsigned width, bool big) {
    u64 value = 0;
    for (unsigned n = 0; n < width; ++n) value |= u64{bytes[at + n]} << ((big ? width - 1 - n : n) * 8);
    return value;
}
std::string hex(const std::vector<u8>& bytes) {
    std::ostringstream out;
    for (u8 byte : bytes) out << "0123456789abcdef"[byte >> 4] << "0123456789abcdef"[byte & 15];
    return out.str();
}
}  // namespace

int main(int argc, char** argv) {
    if (argc == 3 && std::string(argv[1]) == "--text") {
        // Pseudo-C of every function, in address order, without any declaration.
        Session session;
        if (!session.openPath(argv[2]).ok() || !session.analyze().ok()) { std::cerr << "not analyzed\n"; return 2; }
        for (const Function& function : session.analyzer().functions()) std::cout << session.decompiledCFor(function.entry) << '\n';
        std::cout << session.interproceduralText();
        return 0;
    }
    if (argc != 3) { std::cerr << "usage: mint_abi_matrix_test (elf table | --text image)\n"; return 2; }
    MappedFile file; ElfImage image; CodeAnalyzer analyzer;
    if (!file.open(argv[1]).ok() || !image.load(file.view()).ok() || !analyzer.analyze(image, CodeAnalyzer::Options{}).ok()) { std::cerr << "not analyzed\n"; return 2; }
    const bool big = image.memory().byteOrder() == ByteOrder::kBig;
    std::map<std::string, const Function*> functions;
    for (const Function& function : analyzer.functions()) functions[function.name] = &function;
    DataTypeManager types(image.pointerSize());
    const AbiTypeResolver resolver = [&](const std::string& type, DataTypeLayout* out) { return types.resolve(type, out); };
    std::ifstream table(argv[2]);
    unsigned passed = 0, failed = 0;
    std::map<std::string, unsigned> refused;
    std::map<Arch, std::unique_ptr<Lifter>> lifters;
    std::map<Arch, std::unique_ptr<Emulator>> emulators;
    for (std::string line; std::getline(table, line);) {
        const std::string body = line.substr(2);
        if (line[0] == 'T') {
            if (const auto status = types.define(body); !status.ok()) { std::cerr << body << ": " << status.toString() << '\n'; return 2; }
            continue;
        }
        if (line[0] == 'C') {
            // What the container says about its own convention; "-" when it says nothing.
            const std::string found = image.defaultCallingConvention();
            if ((found.empty() ? "-" : found) != body) { std::cerr << "container convention " << found << ", expected " << body << '\n'; return 2; }
            continue;
        }
        const size_t first = body.find('\t'), second = body.find('\t', first + 1);
        const std::string name = body.substr(0, first), declaration = body.substr(first + 1, second - first - 1);
        const size_t returned = std::strtoul(body.c_str() + second + 1, nullptr, 10);
        const auto fail = [&](const std::string& why) { ++failed; std::cout << "wrong\t" << name << '\t' << declaration << '\t' << why << '\n'; };
        UserPrototype prototype; AbiModel model;
        if (const auto status = parseUserPrototype(declaration, &prototype); !status.ok()) { fail(status.toString()); continue; }
        if (big) prototype.byteOrder = ByteOrder::kBig;
        if (functions.count(name) == 0) { fail("not discovered"); continue; }
        const Function& function = *functions[name];
        const Arch arch = function.decodeArch;
        if (const auto status = buildAbiModel(arch, prototype, &model, resolver); !status.ok()) { ++refused[status.toString()]; continue; }
        auto& lifter = lifters[arch]; IrFunction ir;
        if (!lifter) { lifter = std::make_unique<Lifter>(); if (!lifter->open(arch).ok()) { std::cerr << "no lifter\n"; return 2; } }
        if (!lifter->liftFunction(function, image.memory(), &ir).ok() || !ir.verify().empty() || ir.intrinsicCount) { fail("not lifted"); continue; }
        // A copy the compiler left to memcpy says nothing about argument storage.
        if (std::any_of(ir.insns.begin(), ir.insns.end(), [](const auto& insn) { return insn.op == MintOp::kCall || insn.op == MintOp::kTailCall; })) { ++refused["calls a copy helper"]; continue; }
        // The image is mapped once. Every register, the stack and the result object are refilled for each probe.
        auto& emulator = emulators[arch];
        if (!emulator) { emulator = std::make_unique<Emulator>(arch); emulator->state().memory().map(image.memory(), InterpMemory::Outside::Scratch); }
        InterpState& state = emulator->state();
        // Everything the convention leaves undefined holds noise: registers, stack slots, padding, upper bits.
        for (u64 offset = 0; offset < registerFileSize(arch); ++offset) state.setRegister(offset, (offset * 37 + 0x91) & 0xff, 1);
        const auto zero = [&](u64 from, u64 to) { for (u64 at = from; at <= to; ++at) state.setRegister(at, 0, 1); };
        if (arch == Arch::kAArch64) zero(arm64::kFlagN, arm64::kFlagV);
        else if (arch == Arch::kArm32 || arch == Arch::kThumb) { zero(arm32::kFlagN, arm32::kFlagV); state.setRegister(arm32::kLr, 0x7000, 4); }
        else if (arch == Arch::kRiscV32 || arch == Arch::kRiscV64) { zero(riscv::kFflags, riscv::kFileSize - 1); state.setRegister(riscv::kXn(0), 0, 8); }
        else zero(x86::kFlagCf, x86::kFlagOf);
        const u8 word = image.pointerSize();
        const u64 pointer = arch == Arch::kAArch64 ? arm64::kSp : arch == Arch::kArm32 || arch == Arch::kThumb ? arm32::kSp :
            arch == Arch::kRiscV32 || arch == Arch::kRiscV64 ? riscv::kSp : x86::kRsp;
        state.setRegister(pointer, kStack, word);
        for (u64 n = 0; n < model.stackBytes + 64 + kFrame; ++n) state.memory().writeByte(kStack - kFrame + n, static_cast<u8>(0xc1 + n));
        for (u64 n = 0; n < 64; ++n) state.memory().writeByte(kResult + n, 0xee);
        std::vector<u8> expected; std::vector<bool> relevant;
        for (size_t n = 0; n < model.parameters.size(); ++n) {
            const AbiValue& argument = model.parameters[n];
            // No byte reaches 0x7f, so no pattern is a NaN, and every byte of a call is distinct enough to notice.
            std::vector<u8> object(argument.size);
            for (size_t at = 0; at < object.size(); ++at) object[at] = static_cast<u8>(0x11 + (n * 29 + at * 7) % 0x5b);
            std::vector<bool> used(object.size());
            occupied(types, localTypeExpression(prototype.parameters[n].type), 0, &used);
            if (n == returned) { expected = object; relevant = used; }
            const Address address = kObjects + n * 0x100;
            if (argument.indirect) for (size_t at = 0; at < object.size(); ++at) state.memory().writeByte(address + at, object[at]);
            DataTypeLayout layout;
            const bool known = resolver(localTypeExpression(prototype.parameters[n].type), &layout).ok();
            for (const auto& piece : argument.pieces) {
                const u64 content = argument.indirect ? address : fold(object, piece.valueOffset, piece.width, big);
                if (!piece.storage.valid()) { state.memory().write(kStack + piece.stackOffset, InterpValue::concrete(content, piece.width), piece.width); continue; }
                u64 value = content << piece.registerShift;
                if (!argument.indirect && piece.width < piece.storage.size && piece.storage.size <= 8 && !piece.floating) {
                    // Clang callers extend a narrow integer to 32 bits, on RISC-V to the whole register. Nothing else is defined.
                    const bool scalar = known && layout.kind == DataTypeKind::kPrimitive && !big;
                    const bool riscv = arch == Arch::kRiscV32 || arch == Arch::kRiscV64;
                    const unsigned clean = !scalar || arch == Arch::kAArch64 || model.convention == "windows64" ? piece.width : riscv ? piece.storage.size : 4;
                    if (piece.registerShift == 0 && clean < 8) value |= u64{0xc3b5a79986f4e2d1} << (clean * 8);
                }
                if (piece.nanBoxed) value |= 0xffffffff00000000;
                if (piece.storage.size > 8) state.setRegisterWide(piece.storage.offset, piece.width < 8 ? value | u64{0x5a5a5a5a} << 32 : value, 0x5a5a5a5a5a5a5a5a);
                else state.setRegister(piece.storage.offset, value, piece.storage.size);
            }
        }
        for (const auto& piece : model.hiddenResult) {
            if (piece.storage.valid()) state.setRegister(piece.storage.offset, kResult, word);
            else state.memory().write(kStack + piece.stackOffset, InterpValue::concrete(kResult, word), word);
        }
        const auto saved = preserved(arch, model.convention);
        std::vector<InterpValue> before;
        for (const Varnode& reg : saved) before.push_back(state.registerValue(reg.offset, reg.size));
        InterpOptions options; options.assumeDefaultFloatingPoint = true;
        InterpResult run;
        const Status status = emulator->run(ir, options, &run);
        if (!status.ok() || !run.returned) { fail(status.ok() ? "stopped: " + run.stopReason : status.toString()); continue; }
        std::string problem;
        for (size_t n = 0; n < saved.size() && problem.empty(); ++n) {
            const InterpValue now = state.registerValue(saved[n].offset, saved[n].size);
            if (!now.concreteLike() || now.bits != before[n].bits || now.highBits != before[n].highBits) problem = "changes preserved " + registerName(arch, saved[n].offset, saved[n].size);
        }
        std::vector<u8> actual(model.result.size);
        if (actual.size() != expected.size()) problem = "result size differs";
        if (model.result.indirect) for (size_t n = 0; n < actual.size() && problem.empty(); ++n) { if (!state.memory().readByte(kResult + n, &actual[n]) && relevant[n]) problem = "result byte not written"; }
        else for (const auto& piece : model.result.pieces) {
            InterpValue value = state.registerValue(piece.storage.offset, piece.storage.size);
            if (!value.concreteLike()) { problem = "result register unknown"; break; }
            if (piece.storage == x86::x87Top()) {
                // The register has its own format. The caller stores the number in the width of the type.
                const float80::Bits number = float80::Bits{value.highBits} << 64 | value.bits;
                value = InterpValue::concrete(piece.width == 4 ? float80::toFloat(number) : float80::toDouble(number), piece.width);
            }
            for (unsigned n = 0; n < piece.width; ++n) actual[piece.valueOffset + n] = static_cast<u8>((value.bits >> piece.registerShift) >> ((big ? piece.width - 1 - n : n) * 8));
        }
        for (size_t n = 0; n < actual.size() && problem.empty(); ++n)
            if (relevant[n] && actual[n] != expected[n]) problem = "got " + hex(actual) + ", expected " + hex(expected);
        if (problem.empty()) ++passed; else fail(problem);
    }
    for (const auto& [reason, count] : refused) std::cout << "refused\t" << count << '\t' << reason << '\n';
    std::cout << "passed\t" << passed << '\n';
    return failed != 0;
}
