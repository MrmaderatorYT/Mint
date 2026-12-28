// The arguments of calls nobody declared (ABI-03): what the code in front of a call proves, what the
// code of the callee proves, how both become one argument list, and what is said to be missing.
#include "memory_fixture.h"
#include "mint/analysis/abi_model.h"
#include "mint/analysis/call_signatures.h"
#include "mint/analysis/interprocedural_prototypes.h"
#include "mint/analysis/library_contracts.h"
#include "mint/decompile/decompiler.h"
#include "mint/ir/call_arguments.h"
#include "mint/ir/ir_simplify.h"
#include "mint/ir/normalize.h"
#include "mint/session.h"
#include "mint/ssa/path_conditions.h"
#include "mint/ssa/ssa_builder.h"

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <sstream>
#include <string>
#include <unistd.h>

using namespace mint;
using namespace mint::fixture;

namespace {

unsigned checks = 0, failures = 0;
bool check(bool value, const std::string& what) {
    ++checks;
    if (!value) { ++failures; std::cerr << "call signatures: " << what << '\n'; }
    return value;
}
template <class T> void same(const T& actual, const T& expected, const std::string& what) {
    ++checks;
    if (actual == expected) return;
    ++failures;
    std::cerr << "call signatures: " << what << ": " << actual << " instead of " << expected << '\n';
}

using Source = CallSignature::Source;
using Known = CalleeSignature::Source;
constexpr Address kEntry = 0x10000, kEarlier = 0x700000, kTarget = 0x700100, kSecond = 0x700200;

const Abi& abi(const std::string& name) {
    static const std::vector<Abi> all = abis();
    return *std::find_if(all.begin(), all.end(), [&](const Abi& item) { return item.name == name; });
}

/// A function whose registers are written by hand.
class Code : public Writer {
public:
    explicit Code(const std::string& name, Address entry = kEntry) : Writer(abi(name), entry) { block(); }
    Varnode argument(size_t n) const { return reg(abi_.arguments.at(n)); }
    Varnode elsewhere(u8 size = 0) { return load(constant(0x40000000), size); }
    /// A value that is computed and not only copied.
    void put(Varnode target) { op(MintOp::kMul, target, elsewhere(target.size), constant(3, target.size)); }
    void put(std::initializer_list<unsigned> arguments) { for (unsigned n : arguments) put(argument(n)); }
    void to(Address target) { op(MintOp::kCall, {}, constant(target)); }
    /// The same with the registers it is known to take.
    void to(Address target, std::vector<Varnode> inputs) { to(target); code_[current_].back().callInputs = std::move(inputs); }
    /// A call through a pointer.
    void toComputed(std::vector<Varnode> inputs = {}) { op(MintOp::kCallInd, {}, elsewhere()); code_[current_].back().callInputs = std::move(inputs); }
    /// A call of an import whose address `held` has, as bindImports() leaves it.
    void through(Varnode held, Address slot) { to(slot); held_.push_back({current_, static_cast<u32>(code_[current_].size() - 1), held}); }
    /// The call written last can throw into `pad`, where the unwinder leaves the exception and the selector.
    void protect(u32 pad) { pads_.push_back({current_, pad}); }
    void thrown(size_t count) { for (size_t n = 0; n < count; ++n) op(MintOp::kUndefined, abiResultRegisters(abi_.arch).at(n)); }
    /// The operations written last are one machine instruction.
    size_t size() const { return code_[current_].size(); }
    void one(size_t count) { together_.push_back({current_, static_cast<u32>(code_[current_].size() - count), static_cast<u32>(count)}); }
    void done() { op(MintOp::kReturn, {}, constant(0x7000)); }
    /// Goes on in another function when the condition holds, and in `next` otherwise.
    void leave(Varnode condition, Address target, u32 next) { op(MintOp::kCondBranch, {}, condition, constant(target)); successors_[current_] = {next}; }
    /// A jump through a table that is known.
    void select(const std::vector<u32>& targets) { op(MintOp::kBranchInd, {}, elsewhere()); code_[current_].back().targetsProven = true; successors_[current_] = targets; }
    void pop(Varnode target) {
        const Varnode above = temp();
        op(MintOp::kLoad, target, sp());
        op(MintOp::kAdd, above, sp(), constant(w_));
        op(MintOp::kCopy, sp(), above);
        one(3);
    }
    void reads(Varnode from) { store(constant(0x40000100), from); }
    /// `vmov low, high, d16`.
    void halves(Varnode low, Varnode high) {
        const Varnode number = elsewhere(8), first = temp(4), upper = temp(8), second = temp(4);
        op(MintOp::kTrunc, first, number);
        op(MintOp::kCopy, low, first);
        op(MintOp::kShrU, upper, number, constant(32, 1));
        op(MintOp::kTrunc, second, upper);
        op(MintOp::kCopy, high, second);
        one(5);
    }
    /// Words from `base` on, loaded by one instruction. With `moves` the base is behind them afterwards.
    void together(const std::vector<Varnode>& targets, Varnode base, bool moves = false) {
        const size_t before = size();
        const Varnode at = temp();
        std::vector<Varnode> found;
        op(MintOp::kCopy, at, base);
        for (size_t n = 0; n < targets.size(); ++n) op(MintOp::kLoad, found.emplace_back(temp()), n == 0 ? at : plus(at, static_cast<i64>(n * w_)));
        for (size_t n = 0; n < targets.size(); ++n) op(MintOp::kCopy, targets[n], found[n]);
        if (moves) op(MintOp::kCopy, base, plus(at, static_cast<i64>(targets.size() * w_)));
        one(size() - before);
    }
    /// Room on the stack. What lies above it are arguments of this function.
    void frame() { op(MintOp::kCopy, sp(), plus(sp(), -32)); one(2); }
    void select(Varnode target, Varnode condition, Varnode yes, Varnode no) { op(MintOp::kSelect, target, condition, yes); code_[current_].back().c = no; }
    void lanes(MintOp code, Varnode target, u8 lane, Varnode a, Varnode b = {}, Varnode c = {}) {
        op(code, target, a, b);
        code_[current_].back().c = c;
        code_[current_].back().laneWidth = lane;
    }
    /// One machine instruction each, as the lifter writes them.
    void push(Varnode value) {
        const u32 first = static_cast<u32>(code_[current_].size());
        const Varnode below = temp();
        op(MintOp::kSub, below, sp(), constant(w_));
        op(MintOp::kCopy, sp(), below);
        store(below, value);
        together_.push_back({current_, first, 3});
    }
    /// `bsr`. A source without a set bit leaves the register alone.
    void scan(Varnode target, u8 size) {
        const Varnode source = elsewhere(size), empty = temp(1), zeros = temp(size), found = temp(size), kept = temp(size);
        const u32 first = static_cast<u32>(code_[current_].size());
        op(MintOp::kEqual, empty, source, constant(0, size));
        op(MintOp::kClz, zeros, source);
        op(MintOp::kSub, found, constant(size * 8u - 1, size), zeros);
        select(kept, empty, Varnode::reg(target.offset, size), found);
        op(MintOp::kUndefined, Varnode::reg(x86::kFlagCf, 1));
        op(size == target.size ? MintOp::kCopy : MintOp::kZeroExt, target, kept);
        together_.push_back({current_, first, 6});
    }
    /// The third operand of the operation written last.
    void third(Varnode value) { code_[current_].back().c = value; }
    /// A conditional move: the register keeps its value when the condition holds.
    void choose(Varnode target, Varnode condition, Varnode value) {
        const u32 first = static_cast<u32>(code_[current_].size());
        const Varnode chosen = temp(target.size);
        select(chosen, condition, target, value);
        op(MintOp::kCopy, target, chosen);
        together_.push_back({current_, first, 2});
    }
    /// Byte n of the result is byte indices[n] of b:a.
    Varnode shuffle(Varnode a, Varnode b, const std::vector<unsigned>& indices) {
        u64 half[2] = {0, 0};
        for (unsigned n = 0; n < 16; ++n) half[n / 8] |= u64(indices[n]) << (n % 8 * 8);
        const Varnode picks = temp(16), out = temp(16);
        lanes(MintOp::kVectorInsert, picks, 8, Varnode::constant(half[0], 16), constant(half[1], 8), constant(1, 1));
        lanes(MintOp::kVectorShuffle, out, 1, a, b, picks);
        return out;
    }
    u8 width() const { return w_; }
    /// The first stack argument, seen from the stack pointer at entry.
    i64 firstWord() const { return abi_.returnSlot() + static_cast<i64>(abi_.shadow); }
    /// The function as the signatures are looked for: normalized and not simplified.
    IrFunction code() const {
        IrFunction ir = write();
        for (const auto& [block, at, count] : together_) {
            const u32 index = ir.blocks[block].firstInsn + at;
            for (u32 n = 1; n < count; ++n) ir.insns[index + n].address = ir.insns[index].address;
        }
        for (const auto& [block, at, value] : held_) ir.computedTargets[ir.insns[ir.blocks[block].firstInsn + at].address] = {value, true};
        const auto errors = ir.verify();
        check(errors.empty(), "the fixture is well formed" + (errors.empty() ? "" : ": " + errors[0]));
        normalizeRegisterAccesses(&ir);
        return ir;
    }

private:
    struct Held { u32 block, at; Varnode value; };
    std::vector<Held> held_;
    struct Together { u32 block, first, count; };
    std::vector<Together> together_;  // Operations of one machine instruction.
};

/// The same for x86-32, whose convention has no registers.
Varnode ia32(unsigned n) { return Varnode::reg(x86::kGpr(n), 4); }  // 0 eax, 1 ecx, 2 edx.

std::string text(const CallSignature* found) {
    if (found == nullptr) return "none";
    std::string out = "(";
    for (size_t n = 0; n < found->prototype.parameters.size(); ++n) {
        if (n) out += ", ";
        if (found->prototype.variadic && n == found->named) out += "| ";
        out += found->prototype.parameters[n].type;
    }
    if (found->prototype.variadic && found->named == found->prototype.parameters.size()) out += found->named ? " |" : "|";
    out += ")";
    if (found->more) out += found->passing ? " perhaps more" : " more";
    return out;
}
std::string ending(const std::string& whole, size_t length) { return whole.size() > length ? whole.substr(whole.size() - length) : whole; }
std::string mask(u32 value) {
    std::string out;
    for (u32 n = 0; n < 32; ++n) if (value >> n & 1) out += (out.empty() ? "" : ",") + std::to_string(n);
    return out.empty() ? "none" : out;
}

CalleeSignature reads(u32 registers, u32 stackWords = 0) {
    CalleeSignature out;
    out.source = Known::kCode;
    out.read = registers;
    out.stackWords = stackWords;
    return out;
}
CalleeSignature variadic(CalleeSignature signature) { signature.variadic = true; return signature; }

struct Shown { IrFunction ir; CallSignatures all; SignatureFacts facts; const CallSignature* last = nullptr; const IrInsn* call = nullptr; };
/// The signatures in `code`, whose calls of kTarget meet `callee`.
Shown infer(const Code& code, const CalleeSignature& callee = {}, const std::string& convention = {}, const std::string& declared = {}, bool unnamedOnStack = false) {
    Shown out;
    out.ir = code.code();
    CallSignatureOptions options;
    options.convention = convention;
    options.unnamedOnStack = unnamedOnStack;
    options.callees = [&](Address target) { return target == kTarget ? callee : CalleeSignature{}; };
    options.prototypes = [&](Address target) {
        UserPrototype prototype;
        if (target == kTarget && !declared.empty()) check(parseUserPrototype(declared, &prototype).ok(), "the declaration " + declared + " is read");
        return prototype;
    };
    out.all = inferCallSignatures(&out.ir, options, &out.facts);
    for (const IrInsn& insn : out.ir.insns) if (insn.op == MintOp::kCall || insn.op == MintOp::kCallInd) out.call = &insn;
    if (out.call != nullptr) if (const auto found = out.all.calls.find(out.call->address); found != out.all.calls.end()) out.last = &found->second;
    return out;
}
std::string inputs(const Shown& shown) {
    std::string out;
    for (const Varnode& input : shown.call->callInputs) out += (out.empty() ? "" : " ") + registerName(shown.ir.arch, input.offset, input.size);
    return out;
}

/// The registers that a function reads of its own, from its body and from what its calls get.
std::string readBy(const Code& code, const std::string& callee = "nobody knows it") {
    Shown shown = infer(code, callee == "nobody knows it" ? CalleeSignature{} : callee == "reads" ? reads(1) : reads(0));
    SsaFunction body;
    check(simplifyIr(&shown.ir).ok() && buildSsa(shown.ir, &body).ok() && body.verify().empty(), "the SSA of a body with calls is built");
    readOwnSignature(body, {}, &shown.facts);
    return mask(shown.facts.own.read);
}

/// ARM passes up to sixteen numbers in q0 to q3. Four bytes are s<n>, eight are d<n>.
Varnode s(unsigned n) { return Varnode::reg(arm32::kV0 + n * 4, 4); }
Varnode d(unsigned n) { return Varnode::reg(arm32::kV0 + n * 8, 8); }
Varnode q(unsigned n) { return Varnode::reg(arm32::kV0 + n * 16, 16); }
std::string names(const VfpParts& parts) {
    std::string out;
    for (unsigned n = 0; n < 16; ++n) {
        const unsigned width = parts.whole >> n & 1 ? 4 : parts.wide >> n & 1 ? 2 : 1;
        if ((parts.read >> n & 1) && n % width == 0) out += (out.empty() ? "" : " ") + std::string(1, width == 4 ? 'q' : width == 2 ? 'd' : 's') + std::to_string(n / width);
    }
    return out.empty() ? "none" : out;
}
VfpParts numbers(const std::string& names) {
    VfpParts out;
    std::istringstream in(names);
    for (std::string name; in >> name;) {
        const unsigned width = name[0] == 'q' ? 4 : name[0] == 'd' ? 2 : 1;
        const u16 all = static_cast<u16>(((1u << width) - 1) << std::stoi(name.substr(1)) * width);
        out.read |= all;
        if (width == 2) out.wide |= all;
        if (width == 4) out.whole |= all;
    }
    return out;
}
/// A callee that reads these numbers and integer registers.
CalleeSignature takes(const std::string& names, u32 integers = 0) {
    CalleeSignature out = reads(integers);
    out.parts = numbers(names);
    for (unsigned n = 0; n < 16; ++n) if (out.parts.read >> n & 1) out.read |= u32{1} << (4 + n / 4);
    return out;
}
/// What a call leaves in a register that the next callee does not read is no argument of that one, and nobody asks the
/// first call for a result there (BLK-87).
void leftovers() {
    using Kind = ResultKind;
    // The registers that the last call takes. `earlier`: what kEarlier returns, and `kept`: what it leaves alone.
    // kWord returns a word.
    constexpr Address kWord = kEarlier + 0x40;
    const auto taken = [](const Code& code, const CalleeSignature& callee, Kind earlier, const Varnode& kept = {}) {
        Shown shown;
        shown.ir = code.code();
        if (kept.valid()) for (IrInsn& insn : shown.ir.insns) if (insn.op == MintOp::kCall && insn.a.offset == kEarlier) insn.kept = keptRegisterBit(shown.ir.arch, shown.ir.windowsAbi, kept);
        CallSignatureOptions options;
        options.callees = [&](Address target) { return target == kTarget ? callee : CalleeSignature{}; };
        options.results = [&](Address target) { return target == kEarlier ? earlier : target == kWord ? Kind::kInteger : Kind::kNone; };
        inferCallSignatures(&shown.ir, options);
        for (const IrInsn& insn : shown.ir.insns) if (insn.op == MintOp::kCall) shown.call = &insn;
        return inputs(shown);
    };
    const auto behind = [](const std::string& name, std::initializer_list<unsigned> written) {
        Code code(name);
        code.to(kEarlier);
        code.put(written);
        code.to(kTarget); code.done();
        return code;
    };
    const auto opens = [](CalleeSignature callee, u32 registers) { callee.open = registers; return callee; };
    const Code second = behind("arm32", {0, 2}), first = behind("aarch64", {1});
    same<std::string>(taken(second, reads(0b101), Kind::kInteger), "r0 r2", "a result of one word leaves the second register behind");
    same<std::string>(taken(second, reads(0b101), Kind::kNone), "r0 r2", "and so does a call without one");
    same<std::string>(taken(second, reads(0b101), Kind::kWide), "r0 r1 r2", "a result of two words lies in both");
    same<std::string>(taken(second, reads(0b111), Kind::kInteger), "r0 r1 r2", "what the callee reads is an argument");
    same<std::string>(taken(second, opens(reads(0b101), 0b10), Kind::kInteger), "r0 r1 r2", "and so is what other code can read");
    same<std::string>(taken(second, {}, Kind::kInteger), "r0 r1 r2", "nobody knows what an unknown callee reads");
    same<std::string>(taken(first, reads(0b10), Kind::kNone), "x1", "nothing comes back");
    same<std::string>(taken(first, reads(0b10), Kind::kDouble), "x1", "a number comes back elsewhere");
    same<std::string>(taken(first, reads(0b10), Kind::kInteger), "x0 x1", "a result can be handed on");
    same<std::string>(taken(first, reads(0b10), Kind::kUnknown), "x0 x1", "and an unknown call can have one");
    {
        Code code("aarch64");
        code.to(kEarlier);
        code.put(Varnode::reg(arm64::kVn(1), 8));
        code.to(kTarget); code.done();
        same<std::string>(taken(code, reads(1u << 9), Kind::kInteger), "q1", "an integer leaves the number register behind");
        same<std::string>(taken(code, reads(1u << 9), Kind::kDouble), "q0 q1", "a number does not");
    }
    {
        Code code("aarch64");
        code.put({0}); code.to(kEarlier); code.put({1}); code.to(kTarget); code.done();
        same<std::string>(taken(code, reads(0b10), Kind::kNone), "x1", "a value that the call in front may have destroyed");
        same<std::string>(taken(code, reads(0b10), Kind::kNone, code.argument(0)), "x0 x1", "one that it leaves alone is still there");
        same<std::string>(taken(code, reads(0b10), Kind::kNone, code.argument(2)), "x1", "another register says nothing");
    }
    {
        Code code("aarch64");
        code.to(kWord); code.to(kEarlier); code.put({1}); code.to(kTarget); code.done();
        same<std::string>(taken(code, reads(0b10), Kind::kNone), "x1", "a result that the next call may have destroyed");
        same<std::string>(taken(code, reads(0b10), Kind::kNone, code.argument(0)), "x0 x1", "one that it leaves alone can be handed on");
    }
    // It is enough that the register holds such a value on one way: a compiler sets an argument on all of them.
    const auto loop = [](unsigned kept, std::initializer_list<unsigned> written) {
        Code code("aarch64");
        const u32 body = code.reserve(), out = code.reserve();
        code.put({kept}); code.jump(body);
        code.enter(body); code.put(written); code.to(kTarget); code.branch(code.elsewhere(1), body, out);
        code.enter(out); code.done();
        return code;
    };
    same<std::string>(taken(loop(2, {0, 3}), reads(0b1001), Kind::kUnknown), "x0 x3", "a value from in front of a loop that the call in it destroys");
    same<std::string>(taken(loop(2, {0, 1, 3}), reads(0b1101), Kind::kUnknown), "x0 x1 x2 x3", "is an argument when the callee reads it");
    const auto joined = [](bool both) {
        Code code("aarch64");
        const u32 one = code.reserve(), two = code.reserve(), join = code.reserve();
        code.branch(code.elsewhere(1), one, two);
        code.enter(one); code.put({0}); code.jump(join);
        code.enter(two); code.to(kEarlier); if (both) code.put({0}); code.jump(join);
        code.enter(join); code.put({1}); code.to(kTarget); code.done();
        return code;
    };
    same<std::string>(taken(joined(false), reads(0b10), Kind::kNone), "x1", "the first register, written on the other way only");
    same<std::string>(taken(joined(false), reads(0b10), Kind::kInteger), "x0 x1", "a result on one way and a value on the other");
    same<std::string>(taken(joined(true), reads(0b10), Kind::kNone), "x0 x1", "written on both ways");
    {
        Code code("aarch64");
        code.to(kEarlier); code.to(kWord); code.put({1}); code.to(kTarget); code.done();
        same<std::string>(taken(code, reads(0b10), Kind::kNone), "x0 x1", "what an earlier call left there is gone when the last one returns a word");
    }
    {
        Code code("aarch64");
        const u32 one = code.reserve(), two = code.reserve(), join = code.reserve();
        code.branch(code.elsewhere(1), one, two);
        code.enter(one); code.to(kWord); code.jump(join);
        code.enter(two); code.to(kEarlier); code.put({0}); code.jump(join);
        code.enter(join); code.put({1}); code.to(kTarget); code.done();
        same<std::string>(taken(code, reads(0b10), Kind::kNone), "x0 x1", "and when a value is written behind it");
    }
}

/// What x86-32 compilers do with a function that only its own file calls.
void localConventions() {
    const auto placed = [](const std::string& declaration, Arch arch = Arch::kX86_32) -> std::string {
        UserPrototype prototype;
        AbiModel model;
        if (!check(parseUserPrototype(declaration, &prototype).ok(), "the convention of " + declaration + " is known")) return "unknown";
        if (!buildAbiModel(arch, prototype, &model).ok()) return "refused";
        std::string out;
        for (const auto& parameter : model.parameters) {
            if (!out.empty()) out += " ";
            for (size_t n = 0; n < parameter.pieces.size(); ++n) {
                const auto& piece = parameter.pieces[n];
                out += (n ? "+" : "") + (piece.storage.valid() ? registerName(arch, piece.storage.offset, piece.storage.size) : "sp" + std::to_string(piece.stackOffset));
            }
        }
        return out;
    };
    same<std::string>(placed("@clang-local32 void(u32 a, u32 b, u32 c, float x)"), "ecx edx sp4 xmm0", "Clang uses ecx and edx");
    same<std::string>(placed("@gcc-local32 void(u32 a, u32 b, u32 c, u32 d, double x)"), "eax edx ecx sp4 xmm0", "GCC uses eax, edx and ecx");
    // Two words are two arguments for Clang. GCC keeps them together and then stops using registers.
    same<std::string>(placed("@clang-local32 void(u32 a, u64 b, u32 c)"), "ecx edx+sp4 sp8", "Clang splits a wide integer");
    same<std::string>(placed("@gcc-local32 void(u64 a, u32 b)"), "eax+edx ecx", "GCC puts a wide integer into two registers");
    same<std::string>(placed("@gcc-local32 void(u32 a, u32 b, u64 c, u32 d)"), "eax edx sp4+sp8 sp12", "GCC uses no register behind a wide integer that did not fit");
    same<std::string>(placed("@gcc-local32 void(u32 a, ...)"), "refused", "no compiler changes a variadic function");
    same<std::string>(placed("@clang-local32 u64(u64 a)", Arch::kX86_64), "refused", "the convention belongs to x86-32");
}

void layouts() {
    const auto shape = [](const ArgumentLayout& layout) {
        return layout.convention + " " + std::to_string(layout.integers) + "+" + std::to_string(layout.units.size() - layout.integers) + "x" + std::to_string(layout.word) +
               (layout.shared ? " shared" : "") + (layout.pairs ? " pairs" : "") + (layout.packed ? " packed" : "") + (layout.local ? " local" : "");
    };
    same<std::string>(shape(argumentLayout(Arch::kAArch64, false, "")), "aapcs64 8+8x8", "AArch64 registers");
    same<std::string>(shape(argumentLayout(Arch::kX86_64, false, "")), "sysv64 6+8x8", "System V registers");
    same<std::string>(shape(argumentLayout(Arch::kX86_64, true, "")), "windows64 4+4x8 shared", "Windows registers");
    same<std::string>(shape(argumentLayout(Arch::kArm32, false, "")), "aapcs32 4+0x4 pairs", "ARM base registers");
    same<std::string>(shape(argumentLayout(Arch::kThumb, false, "aapcs32-vfp")), "aapcs32-vfp 4+4x4 pairs packed", "ARM floating-point registers hold several arguments each");
    same<std::string>(shape(argumentLayout(Arch::kRiscV64, false, "riscv64d")), "riscv64d 8+8x8", "RISC-V registers");
    same<std::string>(shape(argumentLayout(Arch::kX86_32, false, "")), "cdecl32 0+0x4", "x86-32 has no register for arguments");
    same<std::string>(shape(evidenceLayout(Arch::kX86_32, false, "")), "gcc-local32 3+3x4 local", "x86-32 registers are still looked at");
    for (const Arch arch : {Arch::kArm32, Arch::kThumb}) {
        same<std::string>(shape(evidenceLayout(arch, false, "")), "aapcs32-vfp 4+4x4 pairs packed local", "so are the floating-point registers of ARM");
        same<std::string>(shape(evidenceLayout(arch, false, "aapcs32-vfp")), "aapcs32-vfp 4+4x4 pairs packed", "which a file can use for every function");
    }
    const auto number = [](Arch arch, const std::string& convention) { const Varnode found = floatingResultRegister(argumentLayout(arch, false, convention)); return found.valid() ? registerName(arch, found.offset, found.size) : "none"; };
    same<std::string>(number(Arch::kArm32, ""), "q0", "where a function that the compiler treats so returns a number");
    same<std::string>(number(Arch::kArm32, "aapcs32-vfp"), "q0", "the same as with floating-point registers");
    same<std::string>(number(Arch::kX86_32, ""), "xmm0", "on 32-bit x86");
    same<std::string>(number(Arch::kRiscV64, "riscv64"), "none", "RISC-V without them has no such choice");
    check(!argumentLayout(Arch::kAArch64, false, "").number.valid() && !argumentLayout(Arch::kArm32, false, "aapcs32-vfp").number.valid(), "where every function returns it there is nothing to say");
    same<std::string>(shape(argumentLayout(Arch::kAArch64, false, "windows64")), "aapcs64 8+8x8", "a convention of another machine is not used");
    same<unsigned>(argumentLayout(Arch::kUnknown, false, "").word, 0, "an unknown machine has no layout");
    // Only half of a RISC-V bank survives a call.
    for (const Arch arch : {Arch::kRiscV32, Arch::kRiscV64}) {
        const auto lost = abiCallerSavedRegisters(arch, false);
        u32 floats = 0;
        for (unsigned n = 0; n < 32; ++n)
            if (std::any_of(lost.begin(), lost.end(), [&](const Varnode& unit) { return unit.offset == riscv::kF0 + n * 8; })) floats |= u32{1} << n;
        same<std::string>(mask(~floats), "8,9,18,19,20,21,22,23,24,25,26,27", "fs0 to fs11 survive a call");
    }
}

Dominance dominators(const SsaFunction& body) {
    std::vector<std::vector<u32>> successors;
    for (const SsaBlock& block : body.blocks) successors.push_back(block.successors);
    return computeDominance(successors);
}
/// A function with one branch after another, and what is known on its edges.
void pathConditions() {
    // Tests a < b in block 0 and `second` in block 3, where both ways of the first test meet.
    struct Built { SsaFunction body; std::vector<SsaId> branches; };
    const auto twice = [](const std::function<Varnode(Code&, Varnode, Varnode)>& second) {
        Code code("x86_64");
        const u32 yes = code.reserve(), join = code.reserve(), again = code.reserve(), out = code.reserve();
        const Varnode a = code.argument(0), b = code.argument(1), less = code.temp(1);
        code.op(MintOp::kLessU, less, a, b);
        code.branch(less, yes, join);
        code.enter(yes); code.reads(a); code.jump(join);
        code.enter(join); code.branch(second(code, a, b), again, out);
        code.enter(again); code.reads(b); code.jump(out);
        code.enter(out); code.done();
        Built built;
        const IrFunction ir = code.write();
        check(buildSsa(ir, &built.body).ok(), "the SSA of two tests is built");
        for (const SsaInsn& insn : built.body.insns) if (insn.op == MintOp::kCondBranch) built.branches.push_back(insn.use[0]);
        return built;
    };
    const auto relation = [&](const std::function<Varnode(Code&, Varnode, Varnode)>& second) -> std::string {
        const Built built = twice(second);
        const Dominance dominance = dominators(built.body);
        const PathConditions conditions(built.body, dominance);
        const PathFact first = conditions.factOf(built.branches[0]), other = conditions.factOf(built.branches[1]);
        if (first.condition != other.condition) return "other";
        // The way around the first body and into the second one.
        std::vector<PathFact> facts;
        conditions.between(0, 2, &facts);
        conditions.between(2, 3, &facts);
        const bool impossible = PathConditions::contradictory(&facts);
        check(impossible == (first.holds == other.holds), "a way is impossible when both tests are the same one");
        return first.holds == other.holds ? "same" : "opposite";
    };
    const auto compare = [](MintOp op, bool swapped) {
        return [=](Code& code, Varnode a, Varnode b) { const Varnode flag = code.temp(1); code.op(op, flag, swapped ? b : a, swapped ? a : b); return flag; };
    };
    same<std::string>(relation(compare(MintOp::kLessU, false)), "same", "the same comparison twice");
    same<std::string>(relation(compare(MintOp::kLessEqU, true)), "opposite", "b <= a is not a < b");
    same<std::string>(relation(compare(MintOp::kBorrowSub, false)), "same", "a borrow is an unsigned comparison");
    same<std::string>(relation(compare(MintOp::kLessS, false)), "other", "a signed comparison is another one");
    same<std::string>(relation(compare(MintOp::kLessU, true)), "other", "b < a says something else");
    same<std::string>(relation([&](Code& code, Varnode a, Varnode b) {
        const Varnode flag = compare(MintOp::kLessU, false)(code, a, b), turned = code.temp(1);
        code.op(MintOp::kXor, turned, flag, code.constant(1, 1));
        return turned;
    }), "opposite", "a negated test");
    // A register that changed between the tests.
    same<std::string>(relation([&](Code& code, Varnode a, Varnode b) {
        code.op(MintOp::kAdd, a, a, code.constant(1));
        return compare(MintOp::kLessU, false)(code, a, b);
    }), "other", "another value in the same register");

    // Machine flags compare a difference with zero.
    Code flags("x86_64");
    const Varnode a = flags.argument(0), b = flags.argument(1), difference = flags.temp(), zero = flags.temp(1), equal = flags.temp(1), both = flags.temp(1);
    flags.op(MintOp::kSub, difference, a, b);
    flags.op(MintOp::kEqual, zero, difference, flags.constant(0));
    flags.op(MintOp::kNotEqual, equal, b, a);
    flags.op(MintOp::kAnd, both, zero, equal);
    flags.reads(zero); flags.reads(equal); flags.reads(both);
    flags.done();
    SsaFunction body;
    check(buildSsa(flags.write(), &body).ok(), "the SSA of the flags is built");
    const Dominance dominance = dominators(body);
    const PathConditions conditions(body, dominance);
    const auto fact = [&](MintOp op) {
        for (const SsaInsn& insn : body.insns) if (insn.op == op) return conditions.factOf(insn.dest);
        return PathFact{};
    };
    same(fact(MintOp::kEqual).condition, fact(MintOp::kNotEqual).condition, "a difference of zero is equality");
    check(fact(MintOp::kEqual).holds != fact(MintOp::kNotEqual).holds, "and the opposite of inequality");
    check(fact(MintOp::kAnd).condition != fact(MintOp::kEqual).condition, "two conditions together are a third one");

    // In a loop a test has another outcome every time, unless it compares what was there before.
    Code loop("x86_64");
    const u32 head = loop.reserve(), out = loop.reserve();
    const Varnode counter = loop.argument(0), limit = loop.argument(1), more = loop.temp(1), fixed = loop.temp(1);
    loop.jump(head);
    loop.enter(head);
    loop.op(MintOp::kAdd, counter, counter, loop.constant(1));
    loop.op(MintOp::kLessU, more, counter, limit);
    loop.op(MintOp::kEqual, fixed, limit, loop.constant(7));
    loop.reads(fixed);
    loop.branch(more, head, out);
    loop.enter(out); loop.done();
    SsaFunction turns;
    check(buildSsa(loop.write(), &turns).ok(), "the SSA of the loop is built");
    const Dominance order = dominators(turns);
    const PathConditions known(turns, order);
    for (const SsaInsn& insn : turns.insns) {
        if (insn.op == MintOp::kLessU) check(!known.settledBefore(known.factOf(insn.dest).condition, head), "a counter is not settled before its loop");
        if (insn.op == MintOp::kEqual) check(known.settledBefore(known.factOf(insn.dest).condition, head), "a parameter is settled before the loop");
    }
}

/// What the code in front of a call says about the registers.
void writtenForCalls() {
    const auto last = [](const Code& code) {
        const IrFunction ir = code.code();
        const auto calls = callRegisters(ir, argumentLayout(ir.arch, ir.windowsAbi, "").units);
        return calls.empty() ? CallRegisters{} : calls.back();
    };
    for (const std::string name : {"aarch64", "x86_64", "windows64", "arm32", "riscv64", "riscv32"}) {
        Code code(name);
        code.put({0, 2});
        code.to(kTarget);
        code.done();
        const CallRegisters site = last(code);
        same<std::string>(mask(site.written), "0,2", name + ": a value nobody else can read is written for the call");
        same<std::string>(mask(site.untouched & 0xf), "1,3", name + ": the others hold what the caller left");
        same<std::string>(mask(site.destroyed), "none", name + ": no earlier call");
    }
    {
        Code code("aarch64");
        code.put({0, 1, 2});
        code.reads(code.argument(1));
        code.to(kTarget); code.done();
        same<std::string>(mask(last(code).written), "0,2", "a value with another reader proves nothing");
    }
    {
        Code code("aarch64");
        code.to(kEarlier);
        code.op(MintOp::kCopy, code.argument(1), code.argument(0));
        code.op(MintOp::kCopy, code.argument(2), code.reg(arm64::kXn(19)));
        code.to(kTarget); code.done();
        const CallRegisters site = last(code);
        same<std::string>(mask(site.written), "1,2", "copies count as written");
        same<std::string>(mask(site.copied), "1", "a copy of a register that calls destroy may be left over");
        same<std::string>(mask(site.returned & 0xff), "0", "the result of the earlier call lies in its register");
        same<std::string>(mask(site.destroyed & 0xff), "3,4,5,6,7", "the others hold nothing of this function");
        same<std::string>(mask(site.untouched), "none", "nothing survives a call");
    }
    {
        // The earlier call leaves `kept` alone, and its function `leaves` besides.
        Code code("aarch64");
        const auto bits = [&](std::initializer_list<unsigned> registers) { u64 all = 0; for (unsigned n : registers) all |= keptRegisterBit(Arch::kAArch64, false, code.argument(n)); return all; };
        code.put({1}); code.to(kEarlier); code.to(kEarlier); code.put({0}); code.to(kTarget); code.done();
        const auto behind = [&](u64 first, u64 second, u64 leaves = 0) {
            IrFunction ir = code.code();
            bool later = false;
            for (IrInsn& insn : ir.insns) if (insn.op == MintOp::kCall && insn.a.offset == kEarlier) { insn.kept = later ? second : first; later = true; }
            return callRegisters(ir, argumentLayout(ir.arch, false, "").units, [&](Address target) { return target == kEarlier ? leaves : 0; }).back();
        };
        CallRegisters site = behind(bits({1, 2, 3}), bits({1, 2, 3}));
        same<std::string>(mask(site.waited), "2,3", "what the caller left there has waited, and a value of this function has not");
        same<std::string>(mask(site.untouched), "none", "that is not the same as a register that no call came by");
        same<std::string>(mask(site.destroyed & 0xff), "4,5,6,7", "a register that is left alone holds nothing of the call");
        site = behind(0, 0, bits({0, 1, 2}));
        same<std::string>(mask(site.waited), "2", "the function can say so, too");
        same<std::string>(mask(site.destroyed & 0xff), "2,3,4,5,6,7", "but nobody relies on that");
        same<std::string>(mask(behind(bits({2, 3}), bits({3})).waited), "3", "every call in front has to leave it alone");
        site = behind(bits({3}), bits({1, 2, 3, 4}));
        same<std::string>(mask(site.waited) + " " + mask(site.destroyed & 0xff) + " " + mask(site.returned & 0xff), "3 2,4,5,6,7 1", "what the first call left is still there behind one that leaves it alone");
    }
    for (const bool swapped : {false, true}) {
        // It waits on one of two ways, and the blocks behind them stand in the other order.
        Code code("aarch64");
        const u32 last = code.reserve(), before = code.reserve(), join = code.reserve(), waits = code.reserve(), lost = code.reserve();
        code.branch(code.elsewhere(1), swapped ? lost : waits, swapped ? waits : lost);
        code.enter(waits); code.to(kEarlier); code.jump(join);
        code.enter(lost); code.to(kSecond); code.jump(join);
        code.enter(join); code.jump(before);
        code.enter(before); code.jump(last);
        code.enter(last); code.put({0}); code.to(kTarget); code.done();
        const IrFunction ir = code.code();
        const u64 third = keptRegisterBit(Arch::kAArch64, false, code.argument(2));
        for (const CallRegisters& site : callRegisters(ir, argumentLayout(ir.arch, false, "").units, [&](Address target) { return target == kEarlier ? third : 0; }))
            if (ir.insns[site.instruction].a.offset == kTarget) same<std::string>(mask(site.waited), "2", "one way is enough");
    }
    {
        // `mul` writes two registers. Only one of them can be wanted.
        Code code("x86_64");
        code.put(code.argument(2));
        code.op(MintOp::kCopy, code.reg(x86::kRax), code.elsewhere());
        code.to(kTarget); code.done();
        IrFunction ir = code.code();
        same<std::string>(mask(callRegisters(ir, argumentLayout(ir.arch, false, "").units).back().written), "2", "an instruction for one register");
        for (IrInsn& insn : ir.insns) if (insn.dest.valid()) insn.address = kEntry;
        same<std::string>(mask(callRegisters(ir, argumentLayout(ir.arch, false, "").units).back().written), "none", "the other half of a product is not wanted");
    }
    {
        // Two ways to one call, each with its own value.
        Code code("aarch64");
        const u32 one = code.reserve(), two = code.reserve(), join = code.reserve();
        code.branch(code.elsewhere(1), one, two);
        code.enter(one); code.put({0}); code.jump(join);
        code.enter(two); code.put({0, 1}); code.jump(join);
        code.enter(join); code.to(kTarget); code.done();
        const CallRegisters site = last(code);
        same<std::string>(mask(site.written), "0,1", "a value for one of the ways is written for the call");
        same<std::string>(mask(site.untouched & 3), "1", "and still untouched on the other way");
    }
    {
        // The value also gets to a place that ends without the call.
        Code code("aarch64");
        const u32 call = code.reserve(), leave = code.reserve();
        code.put({0});
        code.branch(code.elsewhere(1), call, leave);
        code.enter(call); code.put({1}); code.to(kTarget); code.done();
        code.enter(leave); code.op(MintOp::kCopy, code.argument(0), code.constant(0)); code.done();
        same<std::string>(mask(last(code).written), "1", "a value that is also lost can be a leftover");
    }
    {
        Code code("arm32");
        code.op(MintOp::kCopy, code.argument(0), code.argument(0));
        code.put({1});
        code.to(kTarget); code.done();
        same<std::string>(mask(last(code).written), "1", "mov r0, r0 fills space only");
    }
    {
        Code code("aarch64");
        code.put({0});
        code.op(MintOp::kIntrinsic);
        code.put({1});
        code.to(kTarget); code.done();
        const CallRegisters site = last(code);
        same<std::string>(mask(site.written), "1", "nothing is known in front of an instruction without a model");
        same<std::string>(mask(site.untouched | site.destroyed), "none", "and nothing about what it leaves");
    }
    {
        // A landing pad gets the exception in the first register, and has to hand it on.
        const auto handler = [](const std::string& name, size_t handed, const std::function<void(Code&)>& body, bool thrown = true) {
            Code code(name);
            const u32 pad = code.reserve(), out = code.reserve();
            code.to(kEarlier);
            if (thrown) code.protect(pad);
            code.jump(out);
            code.enter(out); code.done();
            code.enter(pad); code.thrown(handed);
            code.op(MintOp::kCopy, code.reg(name == "arm32" ? arm32::kRn(4) : arm64::kXn(19)), code.constant(1));
            code.one(handed + 1);  // The unwinder writes where the first instruction stands.
            body(code);
            code.to(kTarget); code.done();
            const IrFunction ir = code.code();
            const std::vector<CallRegisters> calls = callRegisters(ir, argumentLayout(ir.arch, false, "").units);
            const auto found = std::find_if(calls.begin(), calls.end(), [&](const CallRegisters& item) { return ir.insns[item.instruction].a.offset == kTarget; });
            return found == calls.end() ? "no call" : mask(found->written);
        };
        const auto nothing = [](Code&) {};
        same<std::string>(handler("aarch64", 1, nothing), "0", "an exception nobody else takes is an argument");
        same<std::string>(handler("arm32", 1, nothing), "0", "on 32-bit machines too");
        same<std::string>(handler("aarch64", 2, nothing), "0", "the selector next to it can be unused");
        same<std::string>(handler("aarch64", 1, [](Code& code) { code.put({1}); }), "0,1", "a value written in the pad follows it");
        same<std::string>(handler("aarch64", 1, [](Code& code) { code.op(MintOp::kCopy, code.reg(arm64::kXn(20)), code.argument(0)); }), "none", "a pad that keeps the exception may hand it on later");
        const auto pair = [](Code& code, MintOp op) {
            for (const unsigned n : {0u, 20u}) code.op(op, code.reg(arm64::kXn(n)), op == MintOp::kLoad ? code.constant(0x40000000) : Varnode{});
        };
        same<std::string>(handler("aarch64", 1, [&](Code& code) { pair(code, MintOp::kUndefined); code.one(2); }), "none", "one of two unknown results is no exception");
        same<std::string>(handler("aarch64", 1, [&](Code& code) { pair(code, MintOp::kLoad); code.one(4); }), "none", "neither is what the first instruction writes");
        same<std::string>(handler("aarch64", 1, nothing, false), "none", "without an exception edge nobody throws");
    }
    // Whether somebody reads the result of a call. It lies in the first argument register too.
    {
        const auto used = [](const std::string& name, const std::function<void(Code&)>& behind) {
            Code code(name);
            code.to(kTarget);
            behind(code);
            code.done();
            const IrFunction ir = code.code();
            return mask(callRegisters(ir, evidenceLayout(ir.arch, false, "").units).front().used);
        };
        const auto first = [](Code& code) { code.reads(code.argument(0)); };
        same<std::string>(used("aarch64", first), "0", "a stored result is used");
        same<std::string>(used("aarch64", [](Code&) {}), "none", "what lies there at the return can be a leftover");
        same<std::string>(used("aarch64", [](Code& code) { code.put({0}); code.reads(code.argument(0)); }), "none", "a new value there is another one");
        same<std::string>(used("aarch64", [](Code& code) { code.to(kSecond); code.reads(code.argument(0)); }), "none", "so is the result of the next call");
        same<std::string>(used("aarch64", [](Code& code) { code.op(MintOp::kIntrinsic); }), "none", "an instruction without a model proves nothing");
        same<std::string>(used("aarch64", [](Code& code) { code.reads(code.argument(1)); code.reads(code.argument(2)); }), "1", "a result has two integer registers");
        same<std::string>(used("aarch64", [](Code& code) { code.reads(Varnode::reg(arm64::kVn(0), 8)); code.reads(Varnode::reg(arm64::kVn(1), 8)); }), "8", "or a floating-point one");
        same<std::string>(used("aarch64", [](Code& code) {
            const u32 one = code.reserve(), out = code.reserve();
            code.branch(code.elsewhere(1), one, out);
            code.enter(one); code.reads(code.argument(0)); code.jump(out);
            code.enter(out);
        }), "0", "a use on one of the ways is enough");
        // A byte or a lane that is written keeps what lies around it.
        same<std::string>(used("aarch64", [](Code& code) { code.op(MintOp::kCopy, Varnode::reg(arm64::kXn(0), 1), code.elsewhere(1)); }), "none", "a byte written there reads nothing");
        same<std::string>(used("aarch64", [](Code& code) { code.op(MintOp::kCopy, Varnode::reg(arm64::kVn(0) + 8, 8), code.elsewhere(8)); }), "none", "neither does a lane");
        same<std::string>(used("aarch64", [](Code& code) { code.op(MintOp::kAnd, code.argument(3), code.argument(0), code.constant(0xffffffffffffff00)); code.reads(code.argument(3)); }), "none", "masking the rest is the same");
        same<std::string>(used("aarch64", [](Code& code) { code.op(MintOp::kAnd, code.argument(3), code.argument(0), code.constant(0xff)); code.reads(code.argument(3)); }), "0", "masking the byte is a use");
        same<std::string>(used("aarch64", [](Code& code) { code.op(MintOp::kXor, code.argument(0), code.argument(0), code.argument(0)); }), "none", "clearing a register reads nothing");
        for (const MintOp op : {MintOp::kXor, MintOp::kVectorCmpEq}) {
            const Varnode first = Varnode::reg(arm64::kVn(0), 16), second = Varnode::reg(arm64::kVn(1), 16);
            same<std::string>(used("aarch64", [&](Code& code) { code.lanes(op, first, 4, first, first); }), "none", "neither does filling one with zeros or ones");
            same<std::string>(used("aarch64", [&](Code& code) { code.lanes(op, first, 4, first, second); }), "8", "mixing it with another one is a use");
        }
        same<std::string>(used("aarch64", [](Code& code) { code.op(MintOp::kXor, code.argument(3), code.argument(0), code.argument(1)); code.reads(code.argument(3)); }), "0,1", "a difference reads both");
        // `movne r0, #1` keeps the old value where the condition fails. `csel` names it.
        const auto chosen = [](Code& code) { code.choose(code.argument(0), code.elsewhere(1), code.constant(1)); };
        same<std::string>(used("arm32", chosen), "none", "an ARM instruction with a condition reads nothing");
        same<std::string>(used("aarch64", chosen), "0", "a conditional select does");
        same<std::string>(used("arm32", first), "0", "a plain read counts there too");
        // x86 passes a local argument in eax. edx is written by too many instructions.
        same<std::string>(used("x86_32", [](Code& code) { code.reads(ia32(0)); code.reads(ia32(2)); }), "0", "x86-32 has one integer register");
        same<std::string>(used("x86_32", [](Code& code) { code.push(ia32(0)); }), "none", "a push can make room only");
    }
    check(callRegisters(Code("aarch64").code(), {}).empty(), "no registers, no answer");
}

/// The argument list of one call.
void shownSignatures() {
    const auto call = [](const std::string& name, std::initializer_list<unsigned> written, bool earlier = false) {
        Code code(name);
        if (earlier) code.to(kEarlier);
        code.put(written);
        code.to(kTarget); code.done();
        return code;
    };
    // Nothing is known about the callee.
    {
        const Shown shown = infer(call("aarch64", {0, 1}));
        same<std::string>(text(shown.last), "(uint64_t, uint64_t)", "what is written for the call is shown");
        check(shown.last && shown.last->source == Source::kSite && !shown.last->complete, "and it is only what the call shows");
        same<std::string>(inputs(shown), "x0 x1", "the registers are uses of the call");
        same<std::string>(text(infer(call("aarch64", {})).last), "()", "nothing written, nothing shown");
        same<std::string>(text(infer(call("arm32", {0, 1})).last), "(uint32_t, uint32_t)", "words of 32 bits");
    }
    // The code of the callee is known.
    {
        const Shown shown = infer(call("aarch64", {1}), reads(0b111));
        same<std::string>(text(shown.last), "(uint64_t, uint64_t, uint64_t)", "what the callee reads is shown, written or not");
        check(shown.last && shown.last->source == Source::kCallee && shown.last->complete, "and it is complete");
        same<std::string>(inputs(shown), "x0 x1 x2", "a register passed on is a use too");
        same<std::string>(text(infer(call("aarch64", {0, 1}), reads(0b1)).last), "(uint64_t, uint64_t)", "a value nobody else can use is an argument the callee ignores");
        CalleeSignature keeps = reads(0b1);
        keeps.keeps = true;
        same<std::string>(text(infer(call("aarch64", {0, 1}), keeps).last), "(uint64_t)", "unoptimized code reads all of its parameters");
        same<std::string>(text(infer(call("aarch64", {0}), reads(0b1, 2)).last), "(uint64_t) more", "stack words need full registers in front of them");
        const Shown many = infer(call("aarch64", {0, 1, 2, 3, 4, 5, 6, 7}), reads(0xff, 2));
        same<std::string>(text(many.last), "(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t)", "words on the stack follow");
        same<std::string>(inputs(many).substr(0, 2), "sp", "and are found from the stack pointer");
        CalleeSignature open = reads(0b1);
        open.open = 0b10;
        check(!infer(call("aarch64", {0}), open).last->complete, "a register passed to unknown code keeps the list open");
        CalleeSignature behind = reads(0xff, 1);
        behind.more = true;
        same<std::string>(ending(text(infer(call("aarch64", {0}), behind).last), 24), "uint64_t, uint64_t) more", "an address of stack arguments hides their number");
    }
    // The callee can leave x0 alone, which is where its result lies. Who reads the result proves the argument.
    {
        const auto result = [](const std::string& name, const std::function<void(Code&)>& behind) {
            Code code(name);
            code.op(MintOp::kCopy, code.argument(0), code.argument(1));
            code.to(kTarget);
            behind(code);
            code.done();
            return code;
        };
        CalleeSignature back = reads(0);
        back.passedBack = 0b1;
        const auto stored = [](Code& code) { code.reads(code.argument(0)); };
        const Shown shown = infer(result("aarch64", stored), back);
        same<std::string>(text(shown.last), "(uint64_t)", "a result that was handed back is an argument");
        check(shown.last && shown.last->source == Source::kCallee && shown.last->complete, "and that is all of them");
        same<std::string>(inputs(shown), "x0", "its register is a use of the call");
        same<std::string>(text(infer(result("aarch64", [](Code&) {}), back).last), "()", "nobody reads it, so a copy stays a leftover");
        same<std::string>(text(infer(result("aarch64", stored), reads(0)).last), "()", "a result the callee makes itself says nothing");
        CalleeSignature real = reads(0);
        real.passedBack = 1u << 8;
        const auto wide = [](Code& code) { code.reads(Varnode::reg(arm64::kVn(0), 8)); };
        const Shown hidden = infer(result("aarch64", wide), real);
        check(hidden.last && !hidden.last->complete, "a floating-point value of unknown width leaves the list open");
        same<std::string>(text(hidden.last), "() more", "which is announced");
        real.read = 1u << 8;
        same<std::string>(text(infer(result("aarch64", wide), real).last), "(double)", "with a width it is shown");
    }
    // A copy the callee does not read, next to a value.
    {
        Code code("aarch64");
        code.to(kEarlier);
        code.op(MintOp::kCopy, code.argument(1), code.argument(0));
        code.put({0});
        code.to(kTarget); code.done();
        same<std::string>(text(infer(code, reads(0b1)).last), "(uint64_t)", "the register allocator leaves copies behind");
        same<std::string>(text(infer(code).last), "(uint64_t, uint64_t)", "for an unknown callee they are shown");
    }
    // Arguments fill the registers in order.
    {
        same<std::string>(text(infer(call("aarch64", {0, 1, 3}, true)).last), "(uint64_t, uint64_t)", "nothing is passed behind what an earlier call left");
        same<std::string>(text(infer(call("aarch64", {0, 2}, true)).last), "(uint64_t, uint64_t, uint64_t)", "unless it can be the second half of a result");
        const Shown gap = infer(call("aarch64", {0, 1, 3}, true), reads(0b1011));
        same<std::string>(text(gap.last), "(uint64_t, uint64_t, uint64_t, uint64_t)", "a parameter nobody reads keeps its place");
        same<std::string>(inputs(gap), "x0 x1 x3", "without a value");
        same<std::string>(text(infer(call("aarch64", {0, 1}, true), reads(0b111)).last), "(uint64_t, uint64_t)", "a leftover at the end is no argument");
        check(!infer(call("aarch64", {0, 1}, true), reads(0b111)).last->complete, "and the list is not called complete");
    }
    // Floating-point registers have their own order.
    {
        const auto vector = [](Code& code, unsigned n) { code.put(Varnode::reg(arm64::kVn(n), 8)); };
        Code code("aarch64");
        code.put({0}); vector(code, 0); vector(code, 1);
        code.to(kTarget); code.done();
        CalleeSignature callee = reads(0b1 | 0x300);
        callee.single = 0x200;
        same<std::string>(text(infer(code).last), "(uint64_t, double, double)", "a register does not say how much of it is used");
        same<std::string>(text(infer(code, callee).last), "(uint64_t, double, float)", "the callee does");
        same<std::string>(inputs(infer(code, callee)), "x0 q0 q1", "whole registers are the uses");
        callee.vectors = 0x100;
        const Shown cut = infer(code, callee);
        same<std::string>(text(cut.last), "(uint64_t, __uint128_t, float)", "and that it is a whole vector");
        check(cut.last->complete, "which is a parameter like any other");
    }
    // Windows: position n is one register of the two.
    {
        Code code("windows64");
        code.put({0}); code.put(Varnode::reg(x86::kXmmN(1), 8)); code.put({2});
        code.to(kTarget); code.done();
        same<std::string>(text(infer(code).last), "(uint64_t, double, uint64_t)", "both kinds share their places");
        same<std::string>(text(infer(call("windows64", {0, 1, 3}, true)).last), "(uint64_t, uint64_t)", "a place that holds nothing ends the list");
        Code behind("windows64");
        behind.to(kEarlier);
        behind.put({0, 1, 3}); behind.put(Varnode::reg(x86::kXmmN(2), 8));
        behind.to(kTarget); behind.done();
        same<std::string>(text(infer(behind).last), "(uint64_t, uint64_t, double, uint64_t)", "one register of a place is enough");
        same<std::string>(text(infer(call("windows64", {0, 1, 2, 3}), reads(0xf, 1)).last), "(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t)", "four places, then the stack");
    }
    // ARM: 64 bits start at an even register.
    {
        same<std::string>(text(infer(call("arm32", {0, 2, 3}, true)).last), "(uint32_t, uint64_t)", "a wide argument leaves one register out");
        const Code words = call("arm32", {0, 2, 3});
        const Shown maybe = infer(words);
        same<std::string>(text(maybe.last), "(uint32_t, uint64_t)", "one possible reading of the registers");
        check(maybe.last && maybe.last->ambiguousPair && !maybe.last->complete, "an untouched r1 can precede two separate words");
        same<std::string>(inputs(maybe), "r0 r2 r3", "r1 stays unproven");
        const Shown wide = infer(words, reads(0b1101));
        check(wide.last && !wide.last->ambiguousPair && wide.last->complete, "the callee reads only the aligned pair behind r0");
        const Shown four = infer(words, reads(0b1111));
        check(four.last && !four.last->ambiguousPair && inputs(four) == "r0 r1 r2 r3", "the callee reads all four words");
        check(!infer(words, {}, {}, "uint32_t(uint32_t a, uint64_t b)").last, "a declared pair needs no inference");
        same<std::string>(text(infer(call("arm32", {0, 1, 2}), reads(0b111, 2)).last), "(uint32_t, uint32_t, uint32_t, uint64_t)", "with three registers taken it lies on the stack");
        same<std::string>(text(infer(call("arm32", {0, 1, 2}), reads(0b111, 1)).last), "(uint32_t, uint32_t, uint32_t) more", "one word there is no wide argument");
        same<std::string>(text(infer(call("riscv32", {0, 1, 3, 4, 5}, true)).last), "(uint32_t, uint32_t)", "RISC-V has no such rule for named arguments");
    }
    // ARM with floating-point registers: one of them can hold several arguments, so the call only says that there are some.
    {
        const auto real = [&](std::initializer_list<unsigned> written) {
            Code code = call("arm32", written);
            return code;
        };
        const std::string hard = "aapcs32-vfp";
        Code code("arm32");
        code.put({0}); code.put(Varnode::reg(arm32::kV0, 8));
        code.to(kTarget); code.done();
        same<std::string>(text(infer(code, {}, hard).last), "(uint32_t) more", "a value in d0 is an argument");
        same<std::string>(text(infer(code).last), "(uint32_t)", "without that convention it is none");
        same<std::string>(text(infer(code, variadic(reads(0b1)), hard).last), "(uint32_t |) perhaps more", "a variadic function gets nothing there");
        same<std::string>(text(infer(real({0}), reads(0b10001), hard).last), "(uint32_t) more", "the callee reads what came in q0");
        check(!infer(real({0}), reads(0b10001), hard).last->complete, "so the list is not complete");
        same<std::string>(text(infer(real({0}), reads(0b1), hard).last), "(uint32_t)", "integers alone are shown as before");
        const auto passed = infer(real({0}), {}, hard).facts.passed;
        check(passed.size() == 2, "the callee is asked for its parts of the floating-point registers, and for the other ones");
        same<std::string>(mask(passed[0].registers) + " and " + mask(passed[1].registers), "4,5,6,7 and 1,2,3", "the registers are followed from function to function");
    }
    // x86-32: only a function of the same file gets registers.
    {
        const auto local = [](std::initializer_list<unsigned> written) {
            Code code("x86_32");
            for (unsigned n : written) code.put(ia32(n));
            code.to(kTarget); code.done();
            return code;
        };
        const Shown clang = infer(local({1, 2}), reads(0b110));
        same<std::string>(text(clang.last), "(uint32_t, uint32_t)", "ecx and edx");
        same<std::string>(clang.last->prototype.callingConvention, "clang-local32", "are what Clang uses");
        same<std::string>(inputs(clang), "ecx edx", "in its order");
        const Shown gcc = infer(local({0, 2}), reads(0b011));
        same<std::string>(gcc.last->prototype.callingConvention, "gcc-local32", "eax is what GCC uses");
        same<std::string>(inputs(gcc), "eax edx", "in its order");
        const Shown plain = infer(local({1, 2}), reads(0, 2));
        same<std::string>(text(plain.last), "(uint32_t, uint32_t)", "the stack words are the arguments");
        same<std::string>(plain.last->prototype.callingConvention, "cdecl32", "of an ordinary function");
        same<std::string>(text(infer(local({1, 2})).last), "()", "registers of an unknown callee prove nothing");
    }
    // One machine call in two copies of its block.
    {
        Code code("aarch64");
        const u32 one = code.reserve(), two = code.reserve();
        code.put({0});
        code.branch(code.elsewhere(1), one, two);
        code.enter(one); code.put({1}); code.to(kTarget); code.done();
        code.enter(two); code.reads(code.argument(1)); code.to(kTarget); code.done();
        IrFunction ir = code.code();
        std::vector<u32> calls;
        for (u32 n = 0; n < ir.insns.size(); ++n) if (ir.insns[n].op == MintOp::kCall) calls.push_back(n);
        ir.insns[calls[1]].address = ir.insns[calls[0]].address;
        CallSignatureOptions options;
        const CallSignatures all = inferCallSignatures(&ir, options);
        same<size_t>(all.calls.size(), 1, "it has one signature");
        same<std::string>(text(&all.calls.begin()->second), "(uint64_t, uint64_t)", "with the arguments of both");
        check(ir.insns[calls[0]].callInputs == ir.insns[calls[1]].callInputs && ir.insns[calls[0]].callInputs.size() == 2, "and the same uses");
    }
}

/// Unnamed arguments, and what is said when some of them can be missing.
void unnamedArguments() {
    const auto call = [](const std::string& name, std::initializer_list<unsigned> written, bool earlier) {
        Code code(name);
        if (earlier) code.to(kEarlier);
        code.put(written);
        code.to(kTarget); code.done();
        return code;
    };
    const CalleeSignature format = variadic(reads(0b1));
    same<std::string>(text(infer(call("riscv64", {0, 1, 2}, true), format).last), "(uint64_t, | uint64_t, uint64_t)", "the ellipsis starts behind what the callee names");
    same<std::string>(text(infer(call("riscv64", {0}, true), format).last), "(uint64_t |)", "nothing unnamed is passed");
    same<std::string>(text(infer(call("riscv64", {0, 1}, false), format).last), "(uint64_t, | uint64_t) perhaps more", "a register that came with the function can be passed on");
    same<std::string>(ending(text(infer(call("riscv64", {0, 1, 2, 3, 4, 5, 6, 7}, true), format).last), 14), "uint64_t) more", "behind the last register the stack follows");
    // Without floating-point registers there is nothing to say about them.
    same<std::string>(text(infer(call("arm32", {0, 1}, true), format).last), "(uint32_t, | uint32_t)", "soft floating point has one row of registers");
    {
        // The next register holds a value of this function that is also read elsewhere.
        Code code("riscv64");
        code.to(kEarlier);
        code.put({0, 1, 2});
        code.reads(code.argument(2));
        code.to(kTarget); code.done();
        same<std::string>(text(infer(code, format).last), "(uint64_t, | uint64_t) more", "a value with another reader can be an argument too");
    }
    {
        // On ARM it can also lie behind the register that a wide argument leaves out.
        Code code("arm32");
        code.to(kEarlier);
        code.put({0, 2, 3});
        code.reads(code.argument(2)); code.reads(code.argument(3));
        code.to(kTarget); code.done();
        same<std::string>(text(infer(code, format).last), "(uint32_t |) more", "the sign lies one register further");
    }
    {
        // The result of the call before is no sign.
        Code code("riscv64");
        code.to(kEarlier);
        code.to(kTarget); code.done();
        same<std::string>(text(infer(code, variadic(reads(0))).last), "(|)", "a result nobody took is not passed on");
    }
    same<std::string>(text(infer([] { Code code("x86_32"); code.to(kTarget); code.done(); return code; }(), variadic(reads(0, 1))).last), "(|) more", "x86-32 passes everything on the stack");
    for (const bool onStack : {false, true})
        same<std::string>(text(infer(call("aarch64", {0, 1}, true), format, {}, {}, onStack).last), onStack ? "(uint64_t |) more" : "(uint64_t, | uint64_t)",
                          onStack ? "Apple passes the unnamed ones on the stack, so the next register has none" : "elsewhere it can have one");
    // The registers behind the named ones still hold what this function got. When nobody can read the format of a library
    // function, they can be arguments of it.
    const auto open = [&](const CalleeSignature& callee, bool onStack) {
        const Shown shown = infer(call("aarch64", {0, 1}, false), callee, {}, {}, onStack);
        std::string out;
        for (const auto& item : shown.facts.unnamed) out += mask(item.registers & 0xff) + (item.call == shown.call->address ? "" : " elsewhere");
        return out;
    };
    CalleeSignature library = format;
    library.source = Known::kContract;
    same<std::string>(open(library, false), "2,3,4,5,6,7", "a library function can take them");
    same<std::string>(open(library, true), "", "Apple passes nothing there");
    same<std::string>(open(format, false), "", "the code of a function of the file says what it takes");
    // A declaration names the first ones.
    const Shown declared = infer(call("riscv64", {0, 1, 2}, true), {}, {}, "int32_t(char* format, ...)");
    check(declared.last && declared.last->source == Source::kDeclared, "a declaration with an ellipsis is continued");
    same<std::string>(text(declared.last), "(char*, | uint64_t, uint64_t)", "its parameters keep their types");
    same<std::string>(inputs(declared), "a1 a2", "only the unnamed ones are new uses");
    check(infer(call("riscv64", {0, 1}, true), {}, {}, "int32_t(char* format)").last == nullptr, "a full declaration needs no inference");
}

/// A callee nobody knows. What is written for the call alone is shown; for everything else that can be an argument the
/// call says that there can be more.
void unknownCallees() {
    using Kind = ResultKind;
    struct Asked { CalleeSignature own = {}, callee = {}; Kind earlier = Kind::kUnknown; std::string declared = {}; };
    const auto all = [](const Code& code, const Asked& asked) {
        IrFunction ir = code.code();
        CallSignatureOptions options;
        options.callees = [&](Address target) { return target == kEntry ? asked.own : target == kTarget ? asked.callee : CalleeSignature{}; };
        options.results = [&](Address target) { return target == kEarlier ? asked.earlier : Kind::kUnknown; };
        options.prototypes = [&](Address target) {
            UserPrototype prototype;
            if (target == kEntry && !asked.declared.empty()) check(parseUserPrototype(asked.declared, &prototype).ok(), "the declaration is read");
            return prototype;
        };
        return inferCallSignatures(&ir, options).calls;
    };
    const auto last = [&](const Code& code, const Asked& asked) {
        const auto calls = all(code, asked);
        return calls.empty() ? std::string("none") : text(&calls.rbegin()->second) + (calls.rbegin()->second.goesOn ? " and the stack" : "");
    };
    const auto writes = [](const std::string& name, std::initializer_list<unsigned> written, bool earlier = false) {
        Code code(name);
        if (earlier) code.to(kEarlier);
        code.put(written);
        code.to(kTarget); code.done();
        return code;
    };
    // Registers that this function leaves alone.
    const std::string one = "(uint64_t)", two = "(uint64_t, uint64_t)", more = " more";
    same<std::string>(last(writes("aarch64", {0}), {reads(0b11)}), one + more, "a parameter that stays in its register can go on");
    same<std::string>(last(writes("aarch64", {0}), {reads(0b1)}), one, "a register that holds no parameter says nothing");
    same<std::string>(last(writes("aarch64", {0}), {}), one, "nobody knows whether it holds one");
    same<std::string>(last(writes("aarch64", {0}), {reads(0b100)}), one + more, "a parameter lies in front of another one");
    same<std::string>(last(writes("aarch64", {0}), {reads(0b1, 1)}), one + more, "and in front of those on the stack");
    same<std::string>(last(writes("aarch64", {0}), {{}, {}, Kind::kUnknown, "uint64_t(uint64_t a, uint64_t b)"}), one + more, "a declaration names it");
    same<std::string>(last(writes("aarch64", {0}), {{}, {}, Kind::kUnknown, "uint64_t(uint64_t a)"}), one, "or it does not");
    same<std::string>(last(writes("aarch64", {0}), {reads(1u << 8)}), one + more, "a number in a floating-point register");
    same<std::string>(last(writes("aarch64", {0}, true), {reads(0b11)}), one, "a call in front has overwritten it");
    // On ARM a wide argument can leave the next register out.
    same<std::string>(last(writes("arm32", {0}), {reads(0b111)}), "(uint32_t) more", "the next register");
    {
        same<std::string>(last(writes("arm32", {0, 1}), {reads(0b111)}), "(uint32_t, uint32_t) more", "an even register");
        same<std::string>(last(writes("arm32", {0, 1}), {reads(0b11)}), "(uint32_t, uint32_t)", "that is no parameter");
        Code far("arm32");
        far.to(kEarlier);
        far.put({0, 2});
        far.reads(far.argument(2));
        far.to(kTarget); far.done();
        same<std::string>(last(far, {}), "(uint32_t) more", "a wide argument leaves the register in front of it out");
        Code even("arm32");
        even.to(kEarlier);
        even.put({0, 1, 3});
        even.reads(even.argument(3));
        even.to(kTarget); even.done();
        same<std::string>(last(even, {}), "(uint32_t, uint32_t)", "behind an even one there is none");
        // A wide argument leaves out a register that holds a value of this function.
        const auto between = [&](bool own, const CalleeSignature& callee) {
            Code code("arm32");
            if (own) code.put(code.argument(1)), code.reads(code.argument(1));
            code.put({0, 2, 3});
            code.to(kTarget); code.done();
            return last(code, {{}, callee});
        };
        const std::string wide = "(uint32_t, uint64_t)", full = " and the stack";
        same<std::string>(between(true, {}), wide + more + full, "that can be an argument, and the wide one two words");
        same<std::string>(between(false, {}), wide + full, "a register that nobody has filled is none");
        same<std::string>(between(true, reads(0b1101)), wide, "a callee that is known does not read it");
        // One instruction takes both halves out of a number.
        const auto halves = [&](bool first, bool second) {
            Code code("arm32");
            code.put({0});
            code.halves(code.argument(1), code.argument(2));
            if (first) code.reads(code.argument(1));
            if (second) code.reads(code.argument(2));
            code.to(kTarget); code.done();
            return last(code, {});
        };
        same<std::string>(halves(false, false), "(uint32_t, uint32_t, uint32_t)", "both halves of a number are arguments");
        same<std::string>(halves(false, true) + ", " + halves(true, false), "(uint32_t) more, (uint32_t) more", "a half beside one that is used is there because of the instruction");
    }
    // One instruction loads several values.
    for (const std::string arch : {"arm32", "aarch64"}) {
        const bool wide = arch == "aarch64";
        const Varnode saved = Varnode::reg(wide ? arm64::kXn(19) : arm32::kRn(4), wide ? 8 : 4), base = Varnode::reg(wide ? arm64::kXn(20) : arm32::kRn(5), wide ? 8 : 4);
        const std::string type = wide ? "uint64_t" : "uint32_t";
        const auto loaded = [&](const std::function<void(Code&)>& body) {
            Code code(arch);
            code.frame();
            body(code);
            code.to(kTarget); code.done();
            return last(code, {});
        };
        same<std::string>(loaded([&](Code& code) { code.together({saved, code.argument(0)}, base); }), "(" + type + ")", "a value beside one that is no argument on " + arch);
        same<std::string>(loaded([&](Code& code) { code.together({code.argument(0), code.argument(1)}, base); code.reads(code.argument(1)); }), "(" + type + ") more",
                          "or beside one that something else reads on " + arch);
        same<std::string>(loaded([&](Code& code) { code.together({code.argument(0), code.argument(1)}, code.sp(), true); }), "(" + type + ", " + type + ")",
                          "two that are taken from the stack on " + arch);
        same<std::string>(loaded([&](Code& code) { code.together({code.argument(0), saved}, code.sp(), true); }) + loaded([&](Code& code) { code.together({code.argument(0)}, code.sp(), true); }) +
                              loaded([&](Code& code) { code.together({code.argument(0), code.argument(1)}, base, true); }), "() more() more() more", "nobody has to want what a pop only skips on " + arch);
    }
    // Values that this function computes and that somebody else reads, too.
    {
        const auto shared = [&](bool second) {
            Code code("aarch64");
            code.to(kEarlier);
            code.put({0, second ? 1u : 2u});
            code.reads(code.argument(second ? 1 : 2));
            code.to(kTarget); code.done();
            return last(code, {});
        };
        same<std::string>(shared(true), one + more, "a value with another reader can be an argument, too");
        same<std::string>(shared(false), one, "behind a gap there is none");
    }
    // The register of a result.
    {
        const auto behind = [&](const std::string& name, Kind kind) { Code code(name); code.to(kEarlier); code.to(kTarget); code.done(); return last(code, {{}, {}, kind}); };
        same<std::string>(behind("aarch64", Kind::kNarrow), "() more", "the result of the call in front can go on");
        same<std::string>(behind("aarch64", Kind::kUnknown), "() more", "also when nobody knows whether there is one");
        same<std::string>(behind("aarch64", Kind::kNone), "()", "a call without a result leaves nothing");
        same<std::string>(behind("aarch64", Kind::kDouble), "() more", "a number goes on in the first floating-point register");
        const auto taken = [&](Kind kind) {
            Code code("aarch64");
            code.to(kEarlier);
            code.put({0});
            code.to(kTarget); code.done();
            return last(code, {{}, {}, kind});
        };
        same<std::string>(taken(Kind::kNarrow), one, "the second register of a result stays empty");
        same<std::string>(taken(Kind::kWide), one + more, "unless the result fills both");
        same<std::string>(taken(Kind::kUnknown), one, "nobody expects that without a reason");
        same<std::string>(behind("x86_64", Kind::kNarrow), "()", "on x86-64 no argument lies where a result does");
        same<std::string>(behind("x86_64", Kind::kDouble), "() more", "but a number does");
        Code computed("aarch64");
        computed.to(kEarlier);
        computed.op(MintOp::kCallInd, {}, computed.elsewhere());
        computed.to(kTarget); computed.done();
        same<std::string>(last(computed, {{}, {}, Kind::kNone}), "() more", "a computed call has a result, too");
    }
    // The call in front of this one is in another block.
    {
        const auto apart = [&](bool both, Kind kind) {
            Code code("aarch64");
            const u32 left = code.reserve(), right = code.reserve(), end = code.reserve();
            const Varnode condition = code.temp(1);
            code.op(MintOp::kEqual, condition, code.elsewhere(), code.constant(5));
            code.to(kEarlier);
            code.branch(condition, left, right);
            code.enter(left); if (both) code.to(kSecond); code.jump(end);
            code.enter(right); code.done();
            code.enter(end); code.to(kTarget); code.done();
            return last(code, {{}, {}, kind});
        };
        same<std::string>(apart(false, Kind::kNarrow), "() more", "a result that came through a jump");
        same<std::string>(apart(false, Kind::kNone), "()", "or none");
        same<std::string>(apart(true, Kind::kNone), "() more", "the nearer call counts");
        Code joined("aarch64");
        const u32 left = joined.reserve(), end = joined.reserve();
        const Varnode condition = joined.temp(1);
        joined.op(MintOp::kEqual, condition, joined.elsewhere(), joined.constant(5));
        joined.to(kEarlier);
        joined.branch(condition, left, end);
        joined.enter(left); joined.to(kSecond); joined.jump(end);
        joined.enter(end); joined.to(kTarget); joined.done();
        same<std::string>(last(joined, {{}, {}, Kind::kNone}), "() more", "where two ways meet nobody asks which call it was");
        Code circle("aarch64");
        const u32 loop = circle.reserve();
        circle.to(kEarlier);
        circle.jump(loop);
        circle.enter(loop); circle.to(kTarget); circle.jump(loop);
        same<std::string>(last(circle, {{}, {}, Kind::kNone}), "() more", "a loop leads back to the call itself");
    }
    // The register with the address of the callee.
    {
        const auto through = [&](const std::function<Varnode(Code&, Varnode)>& address, bool together = true) {
            Code code("aarch64");
            code.to(kEarlier);
            code.put({0, 1});
            const size_t before = code.size();
            const Varnode target = address(code, code.argument(1));
            code.op(MintOp::kCallInd, {}, target);
            if (together) code.one(code.size() - before);
            code.done();
            return last(code, {});
        };
        const auto cleared = [](Code& code, Varnode held) { const Varnode even = code.temp(); code.op(MintOp::kAnd, even, held, code.constant(~u64{1})); return even; };
        same<std::string>(through([](Code&, Varnode held) { return held; }), one, "the address of the callee is no argument");
        same<std::string>(through(cleared), one, "nor is it when its lowest bit is cleared");
        same<std::string>(through([&](Code& code, Varnode held) { return cleared(code, code.plus(held, 8)); }), one, "or something is added");
        same<std::string>(through([&](Code& code, Varnode held) {
            const Varnode even = cleared(code, held);
            code.op(MintOp::kCopy, code.temp(), code.reg(arm64::kXn(9)));
            return even;
        }), one, "the instruction does something else, too");
        same<std::string>(through([](Code& code, Varnode held) { return code.load(code.plus(held, 16)); }), one + more, "an object that holds the address can be one");
        const auto import = [&](unsigned held) {  // The number of the register.
            Code code("aarch64");
            code.to(kEarlier);
            code.put({0, 1});
            code.through(code.reg(arm64::kXn(held)), kTarget);
            code.done();
            return last(code, {});
        };
        same<std::string>(import(1), one, "nor is the address of an import");
        same<std::string>(import(9), two, "the register behind it is an argument without that");
        same<std::string>(through(cleared, false), one + more, "another instruction can compute it from an argument");
        same<std::string>(through([](Code& code, Varnode held) { const Varnode sum = code.temp(); code.op(MintOp::kAdd, sum, held, code.elsewhere()); return sum; }), one + more, "and so can a sum of two values");
    }
    // Windows gives an integer and a number the same place.
    {
        const auto windows = [&](u32 own, std::initializer_list<unsigned> written) { return last(writes("windows64", written), {reads(own)}); };
        same<std::string>(windows(0b11, {0}), one + more, "the second place");
        same<std::string>(windows(1u << 5, {0}), one + more, "with a number in it");
        same<std::string>(windows(0b1, {0}), one, "or with nothing");
        const auto mixed = [&](u32 own) {
            Code code("windows64");
            code.put({0});
            code.put(Varnode::reg(x86::kXmmN(1), 8));
            code.to(kTarget); code.done();
            return last(code, {reads(own)});
        };
        same<std::string>(mixed(0b10), "(uint64_t, double)", "a number has taken the second place");
        same<std::string>(mixed(0b100), "(uint64_t, double) more", "the third one is free");
        same<std::string>(windows(0b1, {0, 1, 2, 3}), "(uint64_t, uint64_t, uint64_t, uint64_t) and the stack", "behind the fourth place the stack follows");
    }
    // The stack.
    same<std::string>(last(writes("aarch64", {0, 1, 2, 3, 4, 5, 6}), {}), "(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t)", "one register is left");
    same<std::string>(last(writes("aarch64", {0, 1, 2, 3, 4, 5, 6, 7}), {}), "(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t) and the stack", "none is left");
    same<std::string>(last(writes("x86_32", {}), {}), "() and the stack", "32-bit x86 has none");
    // What is known about the callee comes first.
    {
        CalleeSignature open = reads(0);
        open.open = 0b10;
        same<std::string>(last(writes("aarch64", {0}), {reads(0b11), open}), one + more, "a function that only hands its registers on");
        open.open = 0b100;
        same<std::string>(last(writes("aarch64", {0}), {reads(0b11), open}), one, "but not this one");
        open = reads(0b1);
        open.open = 0b10;
        same<std::string>(last(writes("aarch64", {0}), {reads(0b11), open}), one, "a callee that reads arguments has shown them");
        same<std::string>(last(writes("aarch64", {0}), {reads(0b11), reads(0b1)}), one, "and a callee that is known completely");
    }
}

/// What a function says about its own arguments when it only passes them on.
void passedOn() {
    Code code("aarch64");
    code.put({1});
    code.to(kTarget); code.done();
    const Shown shown = infer(code, reads(0b1));
    same<size_t>(shown.facts.passed.size(), 1, "one call takes registers of the caller");
    same<std::string>(mask(shown.facts.passed[0].registers & 0xff), "2,3,4,5,6,7", "those the call is not known to read stay a question");
    same<std::string>(mask(shown.facts.passed[0].used), "none", "and nobody reads a result");
    {
        Code result("aarch64");
        result.to(kTarget);
        result.reads(result.argument(0)); result.reads(Varnode::reg(arm64::kVn(0), 8));
        result.done();
        const Shown read = infer(result, reads(0));
        same<std::string>(mask(read.facts.passed[0].used), "0", "the integer register of a result that is read");
        same<std::string>(mask(read.facts.passed[0].registers & 0xff), "0,1,2,3,4,5,6,7", "is one of the registers passed on");
    }
    {
        Code more("aarch64");
        more.put({1, 2});
        more.to(kTarget); more.done();
        const Shown contract = infer(more, [] { CalleeSignature c = reads(0b11); c.source = Known::kContract; return c; }());
        same<std::string>(text(contract.last), "(uint64_t, uint64_t)", "a contract counts the arguments");
        check(contract.last->source == Source::kContract && contract.last->complete && contract.facts.passed.empty(), "all of them");
    }
    {
        Code indirect("aarch64");
        indirect.op(MintOp::kCallInd, {}, indirect.elsewhere()); indirect.done();
        same<std::string>(mask(infer(indirect).facts.own.open & 0xff), "0,1,2,3,4,5,6,7", "an indirect call can take any of them");
    }
    {
        Code opaque("aarch64");
        opaque.op(MintOp::kIntrinsic); opaque.done();
        same<u32>(infer(opaque).facts.own.open, ~u32{0}, "so can an instruction without a model");
    }

    {
        // Another call comes first and leaves two registers alone.
        Code late("aarch64");
        late.to(kEarlier); late.put({0}); late.to(kTarget); late.done();
        const u64 kept = keptRegisterBit(Arch::kAArch64, false, late.argument(1)) | keptRegisterBit(Arch::kAArch64, false, late.argument(3));
        const auto passed = [&](const CalleeSignature& callee, const std::string& declared = {}) {
            IrFunction ir = late.code();
            CallSignatureOptions options;
            options.callees = [&](Address target) { return target == kTarget ? callee : CalleeSignature{}; };
            options.effects = [&](Address target, u64 always, u64) { return CallEffect{target == kEarlier ? always & kept : 0, false}; };
            options.prototypes = [&](Address target) { UserPrototype prototype; if (target == kTarget && !declared.empty()) check(parseUserPrototype(declared, &prototype).ok(), "the declaration is read"); return prototype; };
            SignatureFacts facts;
            inferCallSignatures(&ir, options, &facts);
            std::string out;
            for (const SignatureFacts::Passed& item : facts.passed) if (item.target == kTarget) out += (out.empty() ? "" : " ") + mask(item.registers) + (item.waited ? " waited" : "");
            return out;
        };
        same<std::string>(passed(reads(0b1)), "1,3 waited", "an argument can wait while another function runs");
        same<std::string>(passed({}), "1,3 waited", "nobody knows yet what the last function reads");
        CalleeSignature contract = reads(0b1);
        contract.source = Known::kContract;
        same<std::string>(passed(contract), "", "a library function takes what its contract says");
        same<std::string>(passed({}, "void(int32_t a)"), "", "and a declared one what its declaration says");
    }

    // Answers for a chain of functions.
    std::map<Address, SignatureFacts> program;
    unsigned asked = 0;
    const auto facts = [&](Address address) { ++asked; const auto found = program.find(address); return found == program.end() ? SignatureFacts{} : found->second; };
    const auto resolved = [&](Address address) { return resolveCalleeSignature(address, facts); };
    const auto known = [](u32 registers, u32 stackWords = 0) { SignatureFacts out; out.own = reads(registers, stackWords); return out; };
    program[1] = known(0b1); program[1].passed = {{2, 0b110}};
    program[2] = known(0b10); program[2].passed = {{3, 0b100}};
    program[3] = known(0b1111);
    same<std::string>(mask(resolved(1).read), "0,1,2", "an argument passed on twice is read");
    same<std::string>(mask(resolved(1).open), "none", "and nothing stays open");
    program[3].passed = {{1, 0b111}}; program[3].own.read = 0;
    asked = 0;
    same<std::string>(mask(resolved(1).read), "0,1", "a circle proves nothing");
    check(asked < 10, "and ends");
    program[2].passed = {{9, 0b100}};
    same<std::string>(mask(resolved(1).open), "2", "nobody looked at the last function");
    program[9].own.foreign = true;
    same<std::string>(mask(resolved(1).open), "none", "a function of another file cannot take registers of its own");
    program[9].own.open = 0b110;
    same<std::string>(mask(resolved(1).open), "2", "only those of the convention");
    same<std::string>(mask(resolved(9).open), "none", "nothing is said about the function itself");
    program[9] = known(0b1); program[9].own.variadic = true;
    same<std::string>(mask(resolved(1).open), "2", "the unnamed arguments of the last one are not counted");
    program[9] = known(0b100); program[9].own.single = 0b100;
    same<std::string>(mask(resolved(1).single), "2", "the kind of a value comes along");
    program[1].own.keeps = true;
    check(!resolved(1).keeps, "a parameter that is only passed on was not put into the frame");
    check(resolved(77).source == Known::kNone, "nothing is known about a function nobody looked at");
    // Longer than the bound.
    program.clear();
    for (Address n = 0; n < 200; ++n) { program[100 + n] = known(0); program[100 + n].passed = {{101 + n, 0b1}}; }
    asked = 0;
    same<std::string>(mask(resolved(100).open), "0", "a chain without end stays open");
    check(asked < 100, "after a bounded number of questions");
    // What waited while another function ran.
    program.clear();
    program[1] = known(0b1); program[1].passed = {{2, 0b110, 0, 0, 0, true}};
    program[2] = known(0b10);
    same<std::string>(mask(resolved(1).read) + " open " + mask(resolved(1).open), "0,1 open none", "a function that reads it gets an argument");
    program[2].own.open = 0b100;
    same<std::string>(mask(resolved(1).read) + " open " + mask(resolved(1).open), "0,1 open none", "and one that may read it says nothing");
    program[2] = known(0); program[2].passed = {{3, 0b110}, {9, 0b10}};
    program[3] = known(0b100);
    same<std::string>(mask(resolved(1).read) + " open " + mask(resolved(1).open), "0,2 open none", "the same behind another function");
    program[2] = known(0); program[2].pushed = {{3, 0b10, 0}, {4, 0b100, 0}};
    program[3] = known(0, 1);
    same<std::string>(mask(resolved(1).read) + " open " + mask(resolved(1).open), "0,1 open none", "or when it goes on over the stack");
    program[1].passed = {{2, 0b110}};
    program[2] = known(0); program[2].passed = {{9, 0b10, 0, 0, 0, true}, {3, 0b100, 0, 0, 0, true}};
    program[3] = known(0b100);
    same<std::string>(mask(resolved(1).read) + " open " + mask(resolved(1).open), "0,2 open none", "or when it waited in the other function");
    // It does not take the place of what is known better.
    program[1] = known(0);
    for (Address n = 0; n < 200; ++n) program[1].passed.push_back({100 + n, 0b1, 0, 0, 0, true});
    program[1].passed.push_back({9, 0b10});
    program[1].passed.push_back({2, 0b100});
    program[2] = known(0b100);
    same<std::string>(mask(resolved(1).read) + " open " + mask(resolved(1).open), "2 open 1", "many calls behind others do not hide the first one");
    program[1] = known(0); program[1].passed = {{2, 0b100, 0, 0, 0, true}, {2, 0b100}};
    program[2] = known(0); program[2].own.open = 0b100;
    same<std::string>(mask(resolved(1).open), "2", "a function can be asked for both reasons");
    // Handed back by the last function, and the one in front of it reads that result.
    program.clear();
    program[1] = known(0b10); program[1].passed = {{2, 0b101, 0b1}};
    program[2] = known(0); program[2].own.passedBack = 0b111;
    same<std::string>(mask(resolved(1).read), "0,1", "a result that comes back was an argument");
    program[1].passed = {{2, 0b101, 0}};
    same<std::string>(mask(resolved(1).read), "1", "without a reader nobody knows");
    program[1].passed = {{2, 0b101, 0}, {2, 0b101, 0b1}};
    same<std::string>(mask(resolved(1).read), "0,1", "one of two calls is enough");
    program[1] = known(0); program[1].passed = {{3, 0b11, 0}};
    program[3] = known(0); program[3].passed = {{2, 0b1, 0b1}};
    same<std::string>(mask(resolved(1).read), "0", "also behind another function");
    program[3].passed = {{2, 0b100, 0b100}};
    same<std::string>(mask(resolved(1).read), "none", "but only for a register that got there");
    program[1].passed = {{3, 0b1, 0b1}}; program[3].passed = {{1, 0b1, 0b1}}; program[3].own.passedBack = 0b1;
    asked = 0;
    same<std::string>(mask(resolved(1).read), "0", "a circle of results");
    check(asked < 10, "ends too");
    // Pushed for a call: an argument only if the callee takes a word there.
    program.clear();
    program[1] = known(0); program[1].pushed = {{2, 0b1, 0}, {2, 0b10, 1}, {3, 0b100, 0}};
    program[2] = known(0, 1);
    same<std::string>(mask(resolved(1).read), "0", "the callee reads the first word");
    same<std::string>(mask(resolved(1).open), "2", "an unknown callee may read it");
    program[2].own.more = true;
    same<std::string>(mask(resolved(1).open), "1,2", "so may one that reads more than was counted");
    // A floating-point value that is only handed on: the last function says how much of the register it uses.
    program.clear();
    const auto width = [&] { const CalleeSignature found = resolved(1); return mask(found.single) + " vectors " + mask(found.vectors); };
    program[1] = known(0b11); program[1].own.single = 0b11; program[1].handed = {{2, 0, 1}};
    program[2] = known(0b10);
    same<std::string>(width(), "1 vectors none", "eight bytes");
    program[2].own.single = 0b10;
    same<std::string>(width(), "0,1 vectors none", "four");
    program[2].own.single = 0; program[2].own.vectors = 0b10;
    same<std::string>(width(), "1 vectors 0", "all of them");
    program[1].handed = {{2, 0, 1, 8}};
    same<std::string>(width(), "1 vectors 0", "also when the lower half is a new number");
    program[2].own.vectors = 0;
    same<std::string>(width(), "0,1 vectors none", "which is all that this one uses");
    program[1].handed = {{2, 0, 1, 4}};
    same<std::string>(width(), "1 vectors none", "behind a new number of four bytes it uses four more");
    program[1].handed = {{77, 0, 1}};
    same<std::string>(width(), "1 vectors none", "a function nobody looked at can use eight");
    program[1].handed = {{2, 0, 1}}; program[2].own.single = 0b10; program[2].handed = {{3, 1, 0}, {1, 1, 0}};
    program[3] = known(0b1);
    same<std::string>(width(), "1 vectors none", "handed on twice, and in a circle");
    program[1] = known(0b10); program[1].own.single = 0b10; program[1].passed = {{4, 0b1}};
    program[4] = known(0b1); program[4].own.single = 0b1; program[4].handed = {{3, 0, 0}};
    same<std::string>(width(), "1 vectors none", "or left where it was by the first function");
    program.clear();
    program[1] = known(0b1); program[1].own.single = 0b1; program[1].handed = {{2, 0, 1}};
    program[2] = known(0); program[2].own.variadic = true;
    same<std::string>(width(), "none vectors none", "an unnamed argument is at least a double");
    program[2].own.read = 0b10; program[2].own.single = 0b10;
    same<std::string>(width(), "0 vectors none", "a named one is what the callee reads");
    program[1].handed = {{77, 0, 1, 0, true}};
    same<std::string>(width(), "none vectors 0", "sixteen bytes that waited in the frame stay sixteen for a function nobody looked at");
    program[2] = known(0); program[2].own.variadic = true; program[1].handed = {{2, 0, 1, 0, true}};
    same<std::string>(width(), "none vectors 0", "and as an unnamed argument");
    program[2] = known(0b10);
    same<std::string>(width(), "none vectors none", "but the callee knows better");
    program[2].own.single = 0b10; program[2].handed = {{77, 1, 1}};
    same<std::string>(width(), "none vectors 0", "also when it hands the value on");
    program[1].handed = {{77, 0, 1, 0, false, 4}};
    same<std::string>(width(), "0 vectors none", "four bytes are a float, whoever gets them");
    program[1].handed = {{2, 0, 1, 0, false, 4}};
    same<std::string>(width(), "0 vectors none", "also through another function");
    program[1].handed = {{2, 0, 1, 0, true, 8}};
    same<std::string>(width(), "none vectors none", "and eight are a double");
    program[1].handed = {{2, 0, 1, 8}}; program[2] = known(0); program[2].handed = {{3, 1, 0}}; program[3] = known(0b1);
    same<std::string>(width(), "0 vectors none", "what covers its lower half stays there on the whole way");
    // A parameter that is known only because another one lies behind it. The callee that reads it says how wide it is.
    program.clear();
    program[1] = known(0b10); program[1].passed = {{2, 0b1, 0, 0b1}};
    program[2] = known(0b1); program[2].own.single = 0b1;
    same<std::string>(width(), "0 vectors none", "four bytes behind a gap");
    same<std::string>(mask(resolved(1).read), "0,1", "are a parameter");
    program[2].own.single = 0;
    same<std::string>(width(), "none vectors none", "eight bytes there");
    program[2].own.single = 0b1; program[1].passed = {{2, 0b1, 0, 0b1}, {3, 0b1, 0, 0b1}}; program[3] = known(0b1);
    same<std::string>(width(), "none vectors none", "one of two callees reads more");
    program[1].passed = {{3, 0b1, 0, 0b1}, {2, 0b1, 0, 0b1}};
    same<std::string>(width(), "none vectors none", "also when it is asked first");
    program[1].passed = {{2, 0b1, 0, 0b1}};
    program[1].own.read = 0b11; program[1].passed = {{2, 0b1, 0, 0b1}};
    same<std::string>(width(), "none vectors none", "and what the function reads itself counts, too");
}

/// A declaration and a contract, as registers.
void knownPrototypes() {
    const auto registers = [](const std::string& declaration, Arch arch, const std::string& convention = {}) -> std::string {
        UserPrototype prototype;
        check(parseUserPrototype(declaration, &prototype).ok(), "the declaration " + declaration + " is read");
        const CalleeSignature own = declaredSignature(prototype, evidenceLayout(arch, false, convention), arch, {}).own;
        if (own.source == Known::kNone) return "nothing";
        return mask(own.read) + " single " + mask(own.single) + " stack " + std::to_string(own.stackWords) + (own.variadic ? " ..." : "");
    };
    same<std::string>(registers("int32_t(int32_t a, float b, double c, int64_t d)", Arch::kAArch64), "0,1,8,9 single 8 stack 0", "integers and floating point have their own registers");
    same<std::string>(registers("int32_t(int32_t a, uint64_t b)", Arch::kArm32), "0,2,3 single none stack 0", "a wide argument leaves r1 out");
    same<std::string>(registers("int32_t(char* a, ...)", Arch::kX86_64), "0 single none stack 0 ...", "the ellipsis is kept");
    same<std::string>(registers("int32_t(int32_t a, int32_t b)", Arch::kX86_32), "none single none stack 2", "x86-32 counts words");
    same<std::string>(registers("missing(missing a)", Arch::kAArch64), "nothing", "a type nobody knows");
    const auto hard = [](const std::string& declaration) {
        UserPrototype prototype;
        check(parseUserPrototype(declaration, &prototype).ok(), "the declaration " + declaration + " is read");
        const CalleeSignature own = declaredSignature(prototype, evidenceLayout(Arch::kArm32, false, "aapcs32-vfp"), Arch::kArm32, {}).own;
        return mask(own.read) + " with " + names(own.parts);
    };
    same<std::string>(hard("@aapcs32-vfp float(int32_t a, float b, double c, float d)"), "0,4 with s0 s1 d1", "with floating-point registers each number has its place in them");
    same<std::string>(hard("@aapcs32-vfp double(double a, double b, double c)"), "4,5 with d0 d1 d2", "two of them in one register");

    MemoryContract contract;
    contract.arguments = 2; contract.floating = 1; contract.floatingBytes = 4;
    const auto a64 = argumentLayout(Arch::kAArch64, false, "");
    CalleeSignature own = contractSignature(contract, a64).own;
    check(own.source == Known::kContract && own.read == 0x103 && own.single == 0x100 && own.stackWords == 0, "a contract counts registers of both kinds");
    own = contractSignature(contract, argumentLayout(Arch::kArm32, false, "")).own;
    check(own.source == Known::kNone, "floating point without registers for it is not counted");
    {
        const auto packed = argumentLayout(Arch::kArm32, false, "aapcs32-vfp");
        own = contractSignature(contract, packed).own;
        check(own.source == Known::kContract && own.read == 0x13 && names(own.parts) == "s0" && own.single == 0, "with floating-point registers a float is a part of one");
        MemoryContract doubles;
        doubles.floating = 3; doubles.floatingBytes = 8;
        own = contractSignature(doubles, packed).own;
        check(own.read == 0x30 && names(own.parts) == "d0 d1 d2", "three doubles lie in two");
        doubles.floating = 8;
        check(contractSignature(doubles, packed).own.source == Known::kContract, "all of them hold eight");
        doubles.floating = 9;
        check(contractSignature(doubles, packed).own.source == Known::kNone, "and no more");
    }
    contract.floating = 0;
    own = contractSignature(contract, argumentLayout(Arch::kX86_32, false, "")).own;
    check(own.source == Known::kContract && own.read == 0 && own.stackWords == 2, "on x86-32 it counts words");
    contract.arguments = 9;
    check(contractSignature(contract, a64).own.source == Known::kNone, "more than the registers hold");
    contract.arguments = 1; contract.returnsTwice = true;
    check(contractSignature(contract, a64).own.source == Known::kNone, "a function that returns twice says nothing about its arguments");
}

const char* name(ResultKind kind) {
    static const char* const names[] = {"unknown", "none", "integer", "narrow", "wide", "float", "double", "vector", "x87 float", "x87 double", "x87 extended", "never"};
    return names[static_cast<size_t>(kind)];
}
/// What a function without a declaration leaves for its caller, by what it calls returns.
std::string returned(IrFunction ir, const std::map<Address, ResultKind>& callees = {}, bool x87 = false) {
    SsaFunction body;
    SignatureFacts facts;
    const std::string convention = ir.arch == Arch::kRiscV64 ? "riscv64d" : "";
    expectResult(&ir, {floatingResultRegister(argumentLayout(ir.arch, ir.windowsAbi, convention)), x87 ? x86::x87Top() : Varnode{}});
    check(simplifyIr(&ir).ok() && buildSsa(ir, &body).ok() && body.verify().empty(), "the SSA of a body is built");
    readOwnSignature(body, convention, &facts);
    if (!check(facts.result.has_value(), "the evidence for a result is found")) return "missing";
    return name(resultKind(*facts.result, [&](Address target) {
        const auto found = callees.find(target);
        return found == callees.end() ? ResultKind::kUnknown : found->second;
    }));
}
std::string returned(const Code& code, const std::map<Address, ResultKind>& callees = {}, bool x87 = false) { return returned(code.code(), callees, x87); }
void results() {
    using Kind = ResultKind;
    const auto a64 = [](const std::function<void(Code&)>& body, const std::map<Address, Kind>& callees = {}) {
        Code code("aarch64");
        body(code);
        code.done();
        return returned(code, callees);
    };
    const Varnode v0 = Varnode::reg(arm64::kVn(0), 16), x0 = Varnode::reg(arm64::kXn(0), 8);
    const auto number = [&](Code& code, u8 bytes) {
        const Varnode value = code.temp(bytes), other = code.elsewhere(bytes);
        code.op(bytes == 4 ? MintOp::kFloatAdd : MintOp::kFloatMul, value, other, other);
        code.op(MintOp::kZeroExt, v0, value);
    };
    // The register itself.
    same<std::string>(a64([](Code& code) { code.store(code.elsewhere(), code.constant(1)); }), "none", "a register nobody wrote is no result");
    same<std::string>(a64([](Code& code) { code.reads(code.argument(0)); }), "none", "an argument that stays in it can be a leftover");
    same<std::string>(a64([&](Code& code) { code.op(MintOp::kAdd, x0, code.argument(1), code.constant(1)); }), "integer", "a computed value is one");
    same<std::string>(a64([&](Code& code) { code.op(MintOp::kCopy, x0, code.argument(3)); }), "integer", "so is an argument that is moved there");
    same<std::string>(a64([&](Code& code) { code.op(MintOp::kLoad, x0, code.argument(1)); code.store(x0, code.constant(1)); }), "integer", "and a value the function uses as well");
    // It can wait there while a function runs that leaves the register alone.
    const auto waits = [&](const std::string& arch, const std::function<void(Code&)>& before, bool left = true) {
        Code code(arch);
        before(code); code.to(kTarget); code.to(kTarget); code.done();
        IrFunction ir = code.code();
        for (IrInsn& insn : ir.insns) if (left && insn.op == MintOp::kCall && insn.a.offset == kTarget) insn.kept = keptRegisterBit(ir.arch, ir.windowsAbi, abiResultRegisters(ir.arch).front());
        return returned(ir, {{kTarget, Kind::kNone}, {kEarlier, Kind::kInteger}});
    };
    for (const std::string arch : {"aarch64", "arm32", "riscv64", "x86_64"}) {
        const auto first = [](const Code& code) { return abiResultRegisters(code.code().arch).front(); };
        const bool own = arch == "x86_64";  // Only results use the register.
        const std::string word = "integer";
        same<std::string>(waits(arch, [&](Code& code) { code.put(first(code)); }), word, "a value that is calculated in front of two calls on " + arch);
        same<std::string>(waits(arch, [&](Code& code) { code.put(first(code)); }, false), "none", "a call destroys it on " + arch);
        same<std::string>(waits(arch, [&](Code& code) { code.op(MintOp::kCopy, first(code), code.argument(3)); }), word, "an argument that is moved there on " + arch);
        same<std::string>(waits(arch, [&](Code& code) { code.op(MintOp::kCopy, first(code), code.constant(16)); }), word, "a number on " + arch);
        same<std::string>(waits(arch, [&](Code& code) { code.put(first(code)); code.reads(first(code)); }), own ? word : "none", "one that is read can be there for the call on " + arch);
        same<std::string>(waits(arch, [&](Code& code) { code.op(MintOp::kCopy, first(code), code.constant(3)); }), own ? "none" : word, "`al` counts vectors for a call on " + arch);
        same<std::string>(waits(arch, [&](Code& code) { code.op(MintOp::kCopy, first(code), code.constant(16)); code.reads(first(code)); }), "none", "a number that is read as well on " + arch);
        same<std::string>(waits(arch, [&](Code& code) { code.reads(code.argument(1)); }), "none", "what the caller left there on " + arch);
        same<std::string>(waits(arch, [&](Code& code) {
            const u32 other = code.reserve(), out = code.reserve();
            code.branch(code.elsewhere(1), other, out);
            code.enter(other); code.put(first(code)); code.jump(out);
            code.enter(out);
        }), "none", "a value on one way only on " + arch);
        same<std::string>(waits(arch, [&](Code& code) { code.to(kEarlier); }), "none", "the result of an earlier call can be left over on " + arch);
        same<std::string>(waits(arch, [&](Code& code) { code.op(MintOp::kIntrinsic); }), "none", "nobody knows what such an instruction leaves there on " + arch);
        same<std::string>(waits(arch, [&](Code& code) { code.op(MintOp::kUndefined, first(code)); }), "none", "a value that no one knows on " + arch);
        for (const bool moved : {false, true}) {
            // The instruction writes another register as well, which the function reads.
            const auto two = [&](Code& code) {
                const Varnode one = first(code), other = code.argument(3), source = code.elsewhere(), more = code.elsewhere();
                const size_t before = code.size();
                code.op(moved ? MintOp::kCopy : MintOp::kMul, one, source, moved ? Varnode{} : more);
                code.op(moved ? MintOp::kCopy : MintOp::kMulHiU, other, more, moved ? Varnode{} : source);
                code.one(code.size() - before);
                code.reads(other);
            };
            same<std::string>(waits(arch, two), own || moved ? word : "none", std::string(moved ? "what is moved there" : "half of a product") + " by an instruction with two results on " + arch);
        }
    }
    same<std::string>(waits("x86_64", [&](Code& code) { code.op(MintOp::kCopy, abiResultRegisters(Arch::kX86_64).front(), code.constant(8)); }), "none", "a call has up to eight vectors");
    same<std::string>(waits("x86_64", [&](Code& code) { code.op(MintOp::kCopy, abiResultRegisters(Arch::kX86_64).front(), code.constant(9)); }), "integer", "and not nine");
    // The same with a number, which can be there for the call.
    const auto numberWaits = [&](const std::string& arch, bool moved, bool reads) {
        Code code(arch);
        const ArgumentLayout layout = argumentLayout(code.code().arch, false, "");
        const Varnode unit = floatingResultRegister(layout), before = layout.units.at(layout.integers + 3), value = code.temp(8), other = code.elsewhere(8);
        code.op(MintOp::kFloatMul, value, other, other);
        if (!moved) code.op(MintOp::kZeroExt, unit, value);
        else { code.op(MintOp::kZeroExt, before, value); code.op(MintOp::kCopy, unit, before); }
        if (reads) code.reads(unit);
        code.to(kTarget); code.done();
        IrFunction ir = code.code();
        for (IrInsn& insn : ir.insns) if (insn.op == MintOp::kCall) insn.kept = keptRegisterBit(ir.arch, ir.windowsAbi, unit);
        return returned(ir, {{kTarget, Kind::kNone}});
    };
    for (const std::string arch : {"aarch64", "x86_64"}) {
        for (const bool moved : {false, true}) {
            same<std::string>(numberWaits(arch, moved, false), "double", std::string("a number ") + (moved ? "that is moved there " : "") + "waits for the return on " + arch);
            same<std::string>(numberWaits(arch, moved, true), "none", "one that is read can be there for the call on " + arch);
        }
    }
    const auto oneWay = [&](bool argument) {
        return a64([&](Code& code) {
            const u32 other = code.reserve(), out = code.reserve();
            const Varnode empty = code.temp(1);
            code.op(MintOp::kEqual, empty, argument ? code.argument(1) : code.elsewhere(), code.constant(0));
            code.branch(empty, other, out);
            code.enter(other); code.op(MintOp::kLoad, x0, code.constant(0x40000200)); code.store(x0, code.constant(1)); code.jump(out);
            code.enter(out);
        });
    };
    same<std::string>(oneWay(false), "none", "one way out leaves what the caller had there, and that is no argument");
    same<std::string>(oneWay(true), "integer", "with arguments it can be the first one");
    // The same with something else on the other way.
    const auto beside = [&](const std::string& arch, const std::function<void(Code&)>& body, const std::function<void(Code&)>& before = {}) {
        Code code(arch);
        const u32 other = code.reserve(), out = code.reserve();
        if (before) before(code);
        code.branch(code.elsewhere(1), other, out);
        code.enter(other); body(code); code.jump(out);
        code.enter(out); code.done();
        return returned(code);
    };
    same<std::string>(beside("aarch64", [&](Code& code) { code.op(MintOp::kCopy, x0, code.constant(5)); }), "integer", "a constant nobody else wants is a result");
    same<std::string>(beside("aarch64", [&](Code& code) { code.op(MintOp::kCopy, x0, code.constant(5)); code.store(code.elsewhere(), x0); }), "none", "one that is stored as well can be scratch data");
    same<std::string>(beside("aarch64", [&](Code& code) { code.op(MintOp::kCopy, x0, code.argument(3)); }), "integer", "nobody moves an argument there for nothing");
    // Whether an instruction reads the register is what counts, and not whether the same number is used somewhere.
    same<std::string>(beside("aarch64", [&](Code& code) { code.op(MintOp::kCopy, x0, code.constant(5)); code.store(code.elsewhere(), code.constant(5)); }), "integer", "the same number in another place says nothing");
    same<std::string>(beside("aarch64", [&](Code& code) { code.op(MintOp::kCopy, x0, code.constant(16)); const Varnode left = code.temp(); code.op(MintOp::kSub, left, x0, code.elsewhere()); code.reads(left); }), "none", "an instruction needed the number in a register");
    same<std::string>(beside("aarch64", [&](Code& code) { code.op(MintOp::kCopy, x0, code.constant(16)); const Varnode part = Varnode::reg(x0.offset, 4), left = code.temp(4); code.op(MintOp::kSub, left, part, code.elsewhere(4)); code.reads(left); }), "none", "also half of it");
    const auto rax = Varnode::reg(x86::kRax, 8);
    same<std::string>(beside("x86_64", [&](Code& code) { code.op(MintOp::kCopy, rax, code.argument(3)); }), "integer", "an argument in the register that only results use");
    same<std::string>(beside("x86_64", [&](Code& code) { code.op(MintOp::kCopy, rax, code.argument(3)); code.reads(code.load(rax)); }), "none", "an address that is moved there for a load");
    same<std::string>(beside("aarch64", [&](Code& code) {
        const u32 fill = code.reserve(), join = code.reserve();
        code.op(MintOp::kCopy, x0, code.constant(16));
        code.branch(code.elsewhere(1), fill, join);
        code.enter(fill); code.op(MintOp::kLoad, x0, code.constant(0x40000200)); code.jump(join);
        code.enter(join); code.reads(x0);
    }), "none", "behind a join");
    same<std::string>(beside("aarch64", [&](Code& code) {
        const u32 calls = code.reserve(), join = code.reserve();
        code.op(MintOp::kCopy, x0, code.constant(16));
        code.branch(code.elsewhere(1), calls, join);
        code.enter(calls); code.to(kTarget, {x0}); code.op(MintOp::kTrap);
        code.enter(join);
    }), "none", "or for a call");
    same<std::string>(a64([&](Code& code) { code.op(MintOp::kCopy, x0, code.constant(16)); code.reads(x0); }), "integer", "with a value on every way it can be a result as well");
    same<std::string>(a64([&](Code& code) { number(code, 8); code.op(MintOp::kCopy, x0, code.constant(16)); const Varnode left = code.temp(); code.op(MintOp::kSub, left, x0, code.elsewhere()); code.reads(left); }), "double", "but a number that is calculated comes first");
    same<std::string>(a64([&](Code& code) { number(code, 8); code.op(MintOp::kCopy, x0, code.constant(16)); }), "integer", "and behind a word that nobody reads");
    // `vld1.64 {d0, d1}, [r4]` also calculates where the upper half is. A store to the same place has done that, too.
    const auto loaded = [&](bool again) {
        return a64([&, again](Code& code) {
            const Varnode at = code.constant(0x40000200), first = code.temp(16);
            if (again) code.store(code.plus(at, 8), code.elsewhere());
            const Varnode upper = code.load(code.plus(at, 8), 8);
            code.lanes(MintOp::kVectorInsert, first, 8, v0, code.load(at, 8), code.constant(0, 1));
            code.lanes(MintOp::kVectorInsert, v0, 8, first, upper, code.constant(1, 1));
            code.one(5);
        });
    };
    same<std::string>(loaded(false), "vector", "a vector that is loaded in halves");
    same<std::string>(loaded(true), "vector", "also when the address of one half was used before");
    // `ldr x0, [x1, #8]!` leaves the address in `x1`, where nobody reads it. The store in front of it has calculated it, too.
    same<std::string>(a64([&](Code& code) {
        number(code, 8);
        const Varnode at = code.constant(0x40000200);
        code.store(code.plus(at, 8), code.elsewhere());
        const Varnode next = code.plus(at, 8);
        code.op(MintOp::kLoad, x0, next);
        code.op(MintOp::kCopy, code.argument(1), next);
        code.one(3);
    }), "integer", "an address that nobody reads is not what the instruction is for");
    const auto scratch = [](Code& code) { const Varnode first = code.reg(abi(code.width() == 8 ? "x86_64" : "x86_32").result); code.op(MintOp::kLoad, first, code.constant(0x40000200)); code.store(first, code.constant(1)); };
    same<std::string>(beside("x86_32", scratch), "none", "x86-32 has no argument in it");
    same<std::string>(beside("x86_32", scratch, [](Code& code) { code.reads(ia32(0)); }), "integer", "unless the function reads one there");
    // The last call returned a number, and nobody needs it any more. In the register of a word it left nothing.
    const auto behindNumber = [&](const std::string& arch, Kind kind) {
        Code code(arch);
        const u32 other = code.reserve(), out = code.reserve();
        const Varnode word = code.reg(abi(arch).result);
        code.to(kTarget);
        const Varnode numbers = arch == "aarch64" ? v0 : Varnode::reg(x86::kXmmN(0), 16);
        if (arch == "x86_32") code.op(MintOp::kCopy, x86::x87Top(), Varnode::reg(x86::kStN(1), x86::kStSize));
        else { code.op(MintOp::kZeroExt, numbers, code.load(code.constant(0x40000300), 8)); code.one(2); code.store(code.constant(0x40000308), Varnode::reg(numbers.offset, 8)); }
        code.branch(code.elsewhere(1), other, out);
        code.enter(other); code.op(MintOp::kLoad, word, code.constant(0x40000200)); code.store(word, code.constant(1)); code.jump(out);
        code.enter(out); code.done();
        return returned(code, {{kTarget, kind}});
    };
    for (const std::string arch : {"aarch64", "x86_64"}) {
        for (const Kind kind : {Kind::kFloat, Kind::kDouble, Kind::kVector}) same<std::string>(behindNumber(arch, kind), "none", "a number leaves nothing in the register of a word on " + arch);
        same<std::string>(behindNumber(arch, Kind::kInteger), "integer", "a word does on " + arch);
        same<std::string>(behindNumber(arch, Kind::kUnknown), "integer", "and a function that nobody knows can on " + arch);
    }
    for (const Kind kind : {Kind::kX87Float, Kind::kX87Double, Kind::kX87Extended}) same<std::string>(behindNumber("x86_32", kind), "none", "nor does one on the x87 stack");
    {
        Code code("aarch64");
        const u32 never = code.reserve(), out = code.reserve();
        code.jump(out);
        code.enter(never); code.op(MintOp::kCopy, x0, code.constant(5)); code.jump(out);
        code.enter(out); code.done();
        same<std::string>(returned(code), "none", "code that nothing reaches returns nothing");
    }
    const auto unknownWay = [&](const std::string& arch) {
        Code code(arch);
        const u32 other = code.reserve(), out = code.reserve();
        code.branch(code.elsewhere(1), other, out);
        code.enter(other); code.op(MintOp::kBranchInd, {}, code.elsewhere());
        code.enter(out); code.done();
        return returned(code);
    };
    same<std::string>(unknownWay("aarch64"), "unknown", "code behind a jump to nobody knows where can use it, too");
    same<std::string>(unknownWay("x86_64"), "none", "but `rax` never holds one");
    {
        Code code("aarch64");
        const u32 out = code.reserve();
        code.leave(code.elsewhere(1), kTarget, out);
        code.enter(out); code.done();
        same<std::string>(returned(code), "unknown", "nor does anyone know what a branch into another function does");
        Code table("aarch64");
        const u32 first = table.reserve(), second = table.reserve();
        table.select({first, second});
        table.enter(first); table.store(table.elsewhere(), table.constant(1)); table.done();
        table.enter(second); table.done();
        same<std::string>(returned(table), "none", "a jump through a table that is known stays inside");
    }
    // What the last call left.
    const auto call = [&](Kind kind) { return a64([](Code& code) { code.to(kTarget); }, {{kTarget, kind}}); };
    same<std::string>(call(Kind::kNone), "none", "the last call returns nothing");
    same<std::string>(call(Kind::kInteger), "integer", "or a word");
    same<std::string>(call(Kind::kDouble), "double", "or a number");
    same<std::string>(call(Kind::kUnknown), "unknown", "or nobody knows");
    same<std::string>(a64([](Code& code) { code.to(kTarget); code.to(kSecond); }, {{kTarget, Kind::kInteger}, {kSecond, Kind::kNone}}), "none", "only the last one counts");
    same<std::string>(a64([](Code& code) { code.to(kTarget); code.store(code.elsewhere(), code.argument(0)); }, {{kTarget, Kind::kInteger}}), "integer", "also when its result is stored");
    // Two ways back: one behind a call, the other with a value the function has read itself.
    {
        Code code("arm32");
        code.to(kTarget);
        code.done();
        same<std::string>(returned(code, {{kTarget, Kind::kFloat}}) + " " + returned(code, {{kTarget, Kind::kDouble}}), "float double", "a function of the file can return a number in a register that the convention does not use");
    }
    // Two ways back: one behind a call, the other with a value the function has read itself.
    const auto ways = [&](Kind kind, bool second) {
        return a64([&](Code& code) {
            const u32 other = code.reserve(), out = code.reserve();
            if (!second) code.op(MintOp::kAnd, x0, code.argument(1), code.constant(1));
            const Varnode empty = code.temp(1);
            code.op(MintOp::kEqual, empty, second ? code.argument(1) : x0, code.constant(0));
            code.branch(empty, other, out);
            code.enter(other); code.to(kTarget); code.done();
            code.enter(out);
            if (second) code.to(kSecond);
        }, {{kTarget, kind}, {kSecond, Kind::kInteger}});
    };
    same<std::string>(ways(Kind::kNone, false), "none", "a flag in the register is no result when the other way has none");
    same<std::string>(ways(Kind::kInteger, false), "integer", "with a word on both ways it can be one");
    same<std::string>(ways(Kind::kUnknown, false), "integer", "also when nobody knows the other one");
    same<std::string>(ways(Kind::kNone, true), "none", "nor is what another function left");
    same<std::string>(ways(Kind::kInteger, true), "integer", "but two functions with a word can pass it on");
    // Code that runs on into the next function, as far as anyone knows.
    const auto runsOn = [&](Kind kind) {
        Code code("aarch64");
        code.reads(code.argument(1));
        return returned(code, {{code.code().blocks[0].end, kind}});
    };
    same<std::string>(runsOn(Kind::kInteger), "integer", "what follows the last block can have the result");
    same<std::string>(runsOn(Kind::kNone), "none", "or none");
    same<std::string>(runsOn(Kind::kUnknown), "unknown", "or is not known");
    for (const bool call : {true, false}) {
        Code code("aarch64");
        const u32 other = code.reserve(), out = code.reserve();
        code.branch(code.elsewhere(1), other, out);
        code.enter(other); if (call) code.to(kTarget); else code.op(MintOp::kIntrinsic);
        code.enter(out); code.op(MintOp::kAdd, x0, code.argument(1), code.constant(1)); code.done();
        same<std::string>(returned(code, {{code.code().blocks[other].end, Kind::kDouble}}), "integer",
                          call ? "a call with nothing behind it does not return" : "nor does an instruction without a model there");
    }
    // The floating-point register.
    same<std::string>(a64([&](Code& code) { number(code, 8); }), "double", "a number nobody reads is the result");
    same<std::string>(a64([&](Code& code) { number(code, 4); }), "float", "with its width");
    same<std::string>(a64([&](Code& code) { number(code, 8); code.reads(Varnode::reg(v0.offset, 8)); }), "none", "one that is stored is not");
    same<std::string>(a64([&](Code& code) { code.op(MintOp::kVectorLoad, v0, code.argument(0)); }), "vector", "a register that is filled as a whole holds a vector");
    same<std::string>(a64([&](Code& code) { code.op(MintOp::kVectorLoad, v0, code.argument(0)); code.op(MintOp::kVectorStore, {}, code.argument(1), v0); }), "none", "which can be copied as well");
    same<std::string>(a64([&](Code& code) {
        code.op(MintOp::kLoad, x0, code.argument(1));
        const Varnode value = code.load(x0);
        code.op(MintOp::kZeroExt, v0, value);
    }), "double", "the address of a loaded number is no second result");
    same<std::string>(a64([&](Code& code) { number(code, 8); code.op(MintOp::kAdd, x0, code.argument(1), code.constant(1)); }), "integer", "a word that only the caller can read comes first");
    const Varnode d0 = Varnode::reg(v0.offset, 8);
    same<std::string>(a64([&](Code& code) { code.to(kTarget); code.reads(d0); }, {{kTarget, Kind::kDouble}}), "none", "the number a call returned was wanted for memory");
    same<std::string>(a64([&](Code& code) { code.to(kTarget); code.reads(x0); }, {{kTarget, Kind::kDouble}}), "double", "but not when another register is stored");
    same<std::string>(a64([&](Code& code) {
        const u32 other = code.reserve(), out = code.reserve();
        code.to(kTarget);
        code.branch(code.elsewhere(1), other, out);
        code.enter(other); code.reads(d0); code.to(kSecond); code.op(MintOp::kTrap);
        code.enter(out);
    }, {{kTarget, Kind::kDouble}}), "double", "saving it on a way that does not return changes nothing");
    const auto maybeCalled = [&](bool argument) {
        return a64([&](Code& code) {
            const u32 other = code.reserve(), out = code.reserve();
            if (argument) code.reads(d0);
            code.branch(code.elsewhere(1), other, out);
            code.enter(other); code.to(kTarget); code.jump(out);
            code.enter(out);
        }, {{kTarget, Kind::kDouble}});
    };
    same<std::string>(maybeCalled(false), "none", "a way that leaves the register alone has no number for the caller");
    same<std::string>(maybeCalled(true), "double", "but it can hold the first argument");
    const auto constantNumber = [&](bool read) {
        return a64([&](Code& code) {
            code.op(MintOp::kCopy, v0, Varnode::constant(0x3ff0000000000000, 16));
            if (read) { const Varnode sum = code.temp(8); code.op(MintOp::kFloatAdd, sum, d0, code.elsewhere()); code.reads(sum); }
        });
    };
    same<std::string>(constantNumber(false), "double", "a constant that nobody reads is a result");
    same<std::string>(constantNumber(true), "none", "one that a sum needs is not");
    // `c ? a : b` leaves the first number where it came.
    const auto chosen = [&](bool read) {
        return a64([&](Code& code) {
            const u32 other = code.reserve(), out = code.reserve();
            code.branch(code.elsewhere(1), other, out);
            code.enter(other); code.op(MintOp::kCopy, v0, Varnode::reg(arm64::kVn(1), 16)); if (read) code.reads(d0); code.jump(out);
            code.enter(out);
        });
    };
    same<std::string>(chosen(false) + " " + chosen(true), "double none", "a copy is the result unless the function reads it");
    // A loop in which the number and a word are computed from each other, and one that counts.
    const auto loop = [&](bool both) {
        return a64([&](Code& code) {
            const u32 head = code.reserve(), out = code.reserve();
            const Varnode value = code.temp(8), wide = code.temp(8);
            code.jump(head);
            code.enter(head);
            code.op(MintOp::kIntToFloat, wide, both ? x0 : code.elsewhere());
            code.op(MintOp::kFloatAdd, value, both ? d0 : code.elsewhere(), wide);
            code.op(MintOp::kZeroExt, v0, value);
            code.op(MintOp::kFloatToInt, x0, d0);
            code.branch(code.elsewhere(1), head, out);
            code.enter(out);
        });
    };
    same<std::string>(loop(true) + " " + loop(false), "double integer", "a word that the number needs is no result, one that needs the number is");
    // `ldr d0, [x9], #8`. The same address was used before.
    same<std::string>(a64([&](Code& code) {
        const Varnode x9 = code.reg(arm64::kXn(9));
        code.op(MintOp::kCopy, x9, code.elsewhere());
        code.store(code.plus(x9, 8), code.elsewhere());
        code.op(MintOp::kZeroExt, v0, code.load(x9, 8));
        code.op(MintOp::kAdd, x9, x9, code.constant(8));
        code.one(3);
    }), "double", "an address that nobody reads any more is no reader");
    // How wide it is.
    const Varnode v1 = Varnode::reg(arm64::kVn(1), 16);
    const auto copied = [&](const std::function<void(Code&)>& body, Kind kind = Kind::kNone) {
        return a64([&](Code& code) {
            const u32 other = code.reserve(), out = code.reserve();
            code.branch(code.elsewhere(1), other, out);
            code.enter(other); body(code); code.done();
            code.enter(out); code.op(MintOp::kCopy, v0, v1);
        }, {{kTarget, kind}});
    };
    same<std::string>(copied([&](Code& code) { number(code, 8); }), "double", "a copy of a whole register is as wide as the number on the other way");
    same<std::string>(copied([&](Code& code) { number(code, 4); }), "float", "also when that is a short one");
    same<std::string>(copied([&](Code& code) { code.to(kTarget); }, Kind::kFloat), "float", "or comes out of a call");
    same<std::string>(a64([&](Code& code) { code.op(MintOp::kCopy, v0, v1); }), "double", "with nothing else to go by it is a double");
    same<std::string>(a64([&](Code& code) { code.reads(Varnode::reg(v1.offset, 4)); code.op(MintOp::kCopy, v0, v1); }), "float", "what else reads the register shows its width");
    const auto fixed = [&](u64 bits) { return a64([&](Code& code) { code.op(MintOp::kCopy, v0, Varnode::constant(bits, 16)); }); };
    same<std::string>(fixed(0x3f800000) + " " + fixed(0x3ff0000000000000) + " " + fixed(0), "float double double", "a constant shows how wide it is, but zero does not");
    same<std::string>(fixed(0xffffffff3f800000), "double", "ones above a float say so only on RISC-V");
    // A register is cleared as a whole, or by eight bytes, for a number of any width.
    const auto cleared = [&](u8 bytes, const std::function<void(Code&)>& clear) {
        return a64([&](Code& code) {
            const u32 other = code.reserve(), out = code.reserve();
            code.branch(code.elsewhere(1), other, out);
            code.enter(other); clear(code); code.done();
            code.enter(out); number(code, bytes);
        });
    };
    const auto itself = [&](Code& code) { code.op(MintOp::kXor, v0, v0, v0); };
    const auto extended = [&](Code& code) { code.op(MintOp::kZeroExt, v0, code.constant(0)); };
    same<std::string>(cleared(4, itself) + " " + cleared(8, itself) + " " + cleared(4, extended) + " " + cleared(8, extended), "float double float double", "a cleared register does not say how wide the number is");
    same<std::string>(cleared(4, [&](Code& code) { code.op(MintOp::kZeroExt, v0, code.constant(1)); }), "double", "eight bytes that are no zero do");
    same<std::string>(cleared(4, [&](Code& code) { code.lanes(MintOp::kVectorCmpEq, v0, 4, v0, v0); }), "vector", "a register that is filled with ones is no number");
    same<std::string>(cleared(8, [&](Code& code) { code.op(MintOp::kXor, v0, v1, Varnode::reg(arm64::kVn(2), 16)); }), "vector", "two registers that are mixed are a vector");
    const Varnode v8 = Varnode::reg(arm64::kVn(8), 16);
    const auto saved = [&](Kind kind, bool compared) {
        return a64([&](Code& code) {
            code.to(kTarget); code.op(MintOp::kCopy, v8, v0);
            if (compared) code.reads(Varnode::reg(v0.offset, 4));
            code.to(kSecond); code.op(MintOp::kCopy, v0, v8);
        }, {{kTarget, kind}, {kSecond, Kind::kNone}});
    };
    same<std::string>(saved(Kind::kFloat, false) + " " + saved(Kind::kDouble, false) + " " + saved(Kind::kVector, false), "float double vector", "a value that was saved behind a call is as wide as the callee says");
    same<std::string>(saved(Kind::kUnknown, false) + " " + saved(Kind::kUnknown, true), "double float", "or as wide as what else reads it");
    same<std::string>(a64([&](Code& code) { code.to(kTarget); code.op(MintOp::kCopy, v0, v1); }, {{kTarget, Kind::kFloat}}), "float", "the second number of a callee is as wide as the first");
    same<std::string>(a64([&](Code& code) { code.op(MintOp::kIntrinsic); code.op(MintOp::kCopy, v0, v1); }), "vector", "an instruction without a model can fill a register");
    same<std::string>(a64([&](Code& code) {
        const u32 other = code.reserve(), out = code.reserve();
        code.branch(code.elsewhere(1), other, out);
        code.enter(other); code.to(kTarget); code.op(MintOp::kCopy, v8, v0); code.to(kSecond); code.op(MintOp::kCopy, v0, v8); code.jump(out);
        code.enter(out);
    }, {{kTarget, Kind::kFloat}}), "float", "also when another way leaves the register alone");
    // Another way ends behind a call.
    const auto behind = [&](const std::function<void(Code&)>& body, Kind last) {
        return a64([&](Code& code) {
            const u32 other = code.reserve(), out = code.reserve();
            code.branch(code.elsewhere(1), other, out);
            code.enter(other); body(code); code.done();
            code.enter(out); code.to(kSecond);
        }, {{kTarget, Kind::kDouble}, {kSecond, last}});
    };
    const auto calls = [](Code& code) { code.to(kTarget); };
    const auto copies = [&](Code& code) { code.op(MintOp::kCopy, v0, v1); };
    same<std::string>(behind(calls, Kind::kNone) + " " + behind(copies, Kind::kNone), "none none", "where that has no result, the number of another call and a copy are scratch data");
    same<std::string>(behind([&](Code& code) { number(code, 8); }, Kind::kNone), "double", "unless nobody but the caller can want the number");
    same<std::string>(behind(calls, Kind::kInteger) + " " + behind(copies, Kind::kUnknown), "double double", "a word in the other register says nothing about it");
    const auto halves = [&](unsigned count) {
        return a64([&](Code& code) {
            const Varnode low = code.temp(16);
            code.lanes(MintOp::kVectorInsert, count == 1 ? v0 : low, 4, v1, code.elsewhere(4), code.constant(0, 1));
            if (count == 2) code.lanes(MintOp::kVectorInsert, v0, 4, low, code.elsewhere(4), code.constant(1, 1));
            if (count == 3) code.lanes(MintOp::kVectorInsert, v0, 4, low, code.elsewhere(4), code.constant(2, 1));
        });
    };
    same<std::string>(halves(1) + " " + halves(2) + " " + halves(3), "float double vector", "two words next to each other are a double");
    const auto joined = [&](bool whole) {
        return a64([&](Code& code) {
            const u32 other = code.reserve(), more = code.reserve(), out = code.reserve();
            const Varnode value = code.temp(8), from = code.elsewhere(8);
            code.branch(code.elsewhere(1), other, more);
            code.enter(other); code.op(MintOp::kFloatAdd, value, from, from); code.op(MintOp::kZeroExt, v1, value); code.jump(out);
            code.enter(more); if (whole) code.op(MintOp::kVectorLoad, v1, code.constant(0x40000500)); else code.op(MintOp::kCopy, v1, Varnode::constant(0, 16)); code.jump(out);
            code.enter(out); code.op(MintOp::kCopy, v0, v1);
        });
    };
    same<std::string>(joined(false) + " " + joined(true), "double vector", "one of two values that is a vector makes it one");
    {
        const Varnode fa0 = floatingResultRegister(argumentLayout(Arch::kRiscV64, false, "riscv64d"));
        const auto boxed = [&](u64 above) {
            Code code("riscv64");
            const Varnode single = code.elsewhere(4), wide = code.temp(8);
            code.op(MintOp::kZeroExt, wide, single);
            code.op(MintOp::kOr, fa0, wide, code.constant(above));
            code.done();
            return returned(code);
        };
        same<std::string>(boxed(~u64{0} << 32) + " " + boxed(1), "float double", "RISC-V fills the register with ones around a float");
        // A sum that starts with this number.
        const auto starting = [&](u64 start) {
            Code code("riscv64");
            const u32 other = code.reserve(), out = code.reserve();
            const Varnode wide = code.temp(8);
            code.branch(code.elsewhere(1), other, out);
            code.enter(other); code.op(MintOp::kCopy, fa0, code.constant(start)); code.done();
            code.enter(out);
            code.op(MintOp::kZeroExt, wide, code.elsewhere(4));
            code.op(MintOp::kOr, fa0, wide, code.constant(~u64{0} << 32));
            code.done();
            return returned(code);
        };
        same<std::string>(starting(~u64{0} << 32) + " " + starting(0) + " " + starting(0xffffffff3f800000) + " " + starting(0x3ff0000000000000), "float float float double", "also around a constant");
    }
    // `push rax` makes room for a call, `pop rax` takes it away again.
    const auto aligned = [](const std::string& arch, Kind kind) {
        Code code(arch);
        const Varnode rax = Varnode::reg(x86::kRax, code.width());
        code.push(rax);
        code.to(kTarget);
        code.pop(rax);
        code.done();
        return returned(code, {{kTarget, kind}});
    };
    for (const bool room : {false, true}) {
        Code code("x86_64");
        const Varnode rax = Varnode::reg(x86::kRax, 8);
        if (room) code.push(rax);
        code.push(code.elsewhere());
        code.to(kTarget);
        code.pop(rax);
        code.done();
        same<std::string>(returned(code), "integer", room ? "the word behind that room is another one" : "`push` and `pop` can also move a result");
    }
    same<std::string>(aligned("x86_64", Kind::kInteger), "none", "a register that gets the word of the caller back holds no result");
    same<std::string>(aligned("x86_64", Kind::kDouble), "double", "but the floating-point one can");
    same<std::string>(aligned("x86_32", Kind::kInteger), "none", "the same on x86-32");
    same<std::string>(aligned("x86_32", Kind::kX87Double), "x87 double", "but a number stays on the x87 stack");
    same<std::string>(aligned("x86_32", Kind::kUnknown), "unknown", "or can be there");
    // One way ends behind a function that nobody knows, which can have left a number there.
    const auto beside87 = [&](bool named, const std::function<void(Code&)>& other) {
        Code code("x86_32");
        const u32 way = code.reserve(), out = code.reserve();
        code.branch(code.elsewhere(1), way, out);
        code.enter(way); code.to(kTarget); code.done();
        code.enter(out); other(code); code.done();
        return returned(code, {{kSecond, Kind::kNone}}, named);
    };
    const auto drops = [](Code& code) { code.to(kSecond); code.op(MintOp::kCopy, x86::x87Top(), Varnode::reg(x86::kStN(1), x86::kStSize)); };
    same<std::string>(beside87(false, [](Code&) {}) + " " + beside87(true, [](Code&) {}), "none none", "when another way leaves the stack as it was, there is none");
    same<std::string>(beside87(true, drops), "none", "or drops what lies on it");
    same<std::string>(beside87(true, [](Code& code) { code.to(kSecond); }), "unknown", "two calls say nothing about it");
    {
        Code code("x86_32");
        const u32 way = code.reserve(), out = code.reserve();
        code.branch(code.elsewhere(1), way, out);
        code.enter(way); code.to(kSecond); code.done();
        code.enter(out); code.reads(code.elsewhere());
        same<std::string>(returned(code, {{kSecond, Kind::kNone}}), "none", "code that runs on into such a function has what the other ways have");
    }
    {
        Code code("x86_32");
        code.op(MintOp::kCopy, ia32(0), code.constant(5));
        code.op(MintOp::kIntrinsic);
        code.done();
        same<std::string>(returned(code), "integer", "an instruction without a model can have computed the word");
    }

    // `push 5; pop rax`, with the stack in use behind it.
    same<std::string>(beside("x86_64", [](Code& code) {
        code.push(code.elsewhere());
        code.pop(Varnode::reg(x86::kRax, 8));
        code.store(code.local(-8), code.constant(1));
    }), "integer", "that the stack pointer is read says nothing about the register");

    // Through several functions.
    std::map<Address, ResultEvidence> program;
    std::map<Address, Kind> declared;
    const auto resolved = [&](Address address) {
        return resolveResult(address, [&](Address at) -> ResultSource {
            const auto code = program.find(at);
            const auto known = declared.find(at);
            return {known == declared.end() ? Kind::kUnknown : known->second, code == program.end() ? nullptr : &code->second};
        });
    };
    const auto body = [&](Address at) -> ResultEvidence& {
        program[at] = {};
        program[at].returns = true;
        return program[at];
    };
    body(1).calls = {{0, 2}};
    body(2).tails = {{0, 3}};
    check(resolved(1) == Kind::kUnknown, "nobody looked at the last function");
    declared[3] = Kind::kNone;
    check(resolved(1) == Kind::kNone, "its declaration answers for all of them");
    body(3).moved = true;
    check(resolved(1) == Kind::kInteger, "and so does its code");
    body(3).calls = {{0, 1}, {0, 3}};
    check(resolved(1) == Kind::kNever, "a circle has no way back to the caller");
    program[2].open = true;
    check(resolved(1) == Kind::kUnknown, "a way into unknown code can have one");
    program.clear();
    body(1).written = true;
    program[1].calls = {{0, 1}};
    check(resolved(1) == Kind::kInteger, "a function that calls itself says nothing against its own result");
    program[1].calls = {{0, 2}};
    body(2).tails = {{0, 1}};
    check(resolved(1) == Kind::kInteger && resolved(2) == Kind::kInteger, "nor does one that leads back to it");
    program[2].absent = true;
    check(resolved(1) == Kind::kNone && resolved(2) == Kind::kNone, "unless that one has a way without a result");
    program.clear();
    for (Address n = 1; n <= 400; ++n) body(n).calls = {{0, n + 1}};
    body(401).computed = true;
    check(resolved(1) == Kind::kUnknown && resolved(180) == Kind::kInteger, "a long chain is not followed to its end");
    program[1].calls = {{0, kNoAddress}};
    check(resolved(1) == Kind::kUnknown, "a pointer can name any function");
    // `return fail();` with a `fail` that ends the program.
    program.clear();
    program[3] = {};
    check(resolved(3) == Kind::kNever, "a function without a way back has no result");
    body(1).tails = {{0, 3}};
    check(resolved(1) == Kind::kNever, "and one that only ends there does not come back either");
    program[1].calls = {{0, 2}};
    body(2).computed = true;
    check(resolved(1) == Kind::kInteger, "it says nothing against the result of the other way");
    body(2).absent = true;
    check(resolved(1) == Kind::kNone, "nor for one");
    program[3].open = true;
    check(resolved(3) == Kind::kUnknown, "code that is not known can come back");

    const auto contracted = [](Arch arch, const std::string& convention = {}) {
        using Returns = MemoryContract::Returns;
        std::string out;
        for (Returns returns : {Returns::kUnknown, Returns::kNothing, Returns::kWord, Returns::kFloat, Returns::kDouble, Returns::kEightBytes}) {
            MemoryContract contract;
            contract.returns = returns;
            out += (out.empty() ? "" : " ") + std::string(name(contractSignature(contract, argumentLayout(arch, false, convention)).returned));
        }
        return out;
    };
    same<std::string>(contracted(Arch::kAArch64), "unknown none narrow float double narrow", "a contract names the result");
    same<std::string>(contracted(Arch::kArm32), "unknown none narrow narrow wide wide", "where numbers travel in integer registers, `double` fills two");
    same<std::string>(contracted(Arch::kArm32, "aapcs32-vfp"), "unknown none narrow float double wide", "elsewhere only `long long` does");
    same<std::string>(contracted(Arch::kX86_32), "unknown none narrow x87 float x87 double wide", "x86-32 has the x87 stack for them");
}

/// The other register of an integer result: `long long` on a 32-bit processor, two words elsewhere.
void wideResults() {
    using Kind = ResultKind;
    const auto second = [](const std::string& arch, const std::function<void(Code&)>& body) {
        Code code(arch);
        body(code);
        code.done();
        const SecondResult found = secondResult(code.code());
        std::string out = found.written ? "written" : "open";
        if (found.absent) out += " absent";
        for (const SecondResult::Call& call : found.calls) out += call.both ? ", call" : ", earlier call";
        return out;
    };
    for (const std::string arch : {"arm32", "thumb", "aarch64", "riscv64"}) {
        same<std::string>(second(arch, [](Code& code) { code.put({0, 1}); }), "written", "both registers are computed for the caller on " + arch);
        same<std::string>(second(arch, [](Code& code) { code.put({0}); }), "open", "an argument can come back in the second one on " + arch);
        same<std::string>(second(arch, [](Code& code) { code.put({0}); code.op(MintOp::kCopy, code.argument(1), code.argument(0)); }), "open", "a copy of the first one is a leftover on " + arch);
        same<std::string>(second(arch, [](Code& code) { code.put({1}); code.reads(code.argument(1)); code.put({0}); }), "open", "a value the function uses can be scratch data on " + arch);
        same<std::string>(second(arch, [](Code& code) { code.to(kTarget); }), "open, call", "a call can leave both on " + arch);
        same<std::string>(second(arch, [](Code& code) { code.to(kTarget); code.put({0}); }), "open, earlier call", "or one that nobody asked for on " + arch);
        same<std::string>(second(arch, [](Code& code) {
            const u32 other = code.reserve(), out = code.reserve();
            code.put({0, 1});
            code.branch(code.elsewhere(1), other, out);
            code.enter(other); code.to(kTarget); code.jump(out);
            code.enter(out);
        }), "open, call", "a value in front of a call can be its argument on " + arch);
        same<std::string>(second(arch, [](Code& code) {
            code.op(MintOp::kLoad, code.argument(0), code.constant(0x40000200));
            code.op(MintOp::kLoad, code.argument(1), code.constant(0x40000200 + code.width()));
            code.one(2);
        }), "written", "one instruction can load both on " + arch);
        same<std::string>(second(arch, [](Code& code) { code.put({0}); code.pop(code.argument(1)); }), "open", "a word taken from the stack only moves it on " + arch);
        same<std::string>(second(arch, [](Code& code) { code.put({0, 1}); code.choose(code.argument(1), code.elsewhere(1), code.elsewhere()); }), "written", "a condition can leave the value alone on " + arch);
    }
    // `umull r0, r1, r2, r3`, and the same with the halves the other way round.
    const auto product = [](unsigned low, unsigned high) {
        return [=](Code& code) {
            const Varnode a = code.temp(8), b = code.temp(8), whole = code.temp(8), upper = code.temp(8);
            code.op(MintOp::kZeroExt, a, code.argument(2));
            code.op(MintOp::kZeroExt, b, code.argument(3));
            code.op(MintOp::kMul, whole, a, b);
            code.op(MintOp::kTrunc, code.argument(low), whole);
            code.op(MintOp::kShrU, upper, whole, code.constant(32));
            code.op(MintOp::kTrunc, code.argument(high), upper);
            code.one(6);
        };
    };
    same<std::string>(second("arm32", product(0, 1)), "written", "a product fills both");
    same<std::string>(second("arm32", product(1, 0)), "open", "its lower half is not the upper half of a result");
    // `vmov r0, r1, d16`. The instruction is there for a number of eight bytes, or for one half of it.
    same<std::string>(second("arm32", [](Code& code) { code.halves(code.argument(0), code.argument(1)); }), "written", "a number comes back in both");
    same<std::string>(second("arm32", [](Code& code) {
        code.halves(code.argument(0), code.argument(1));
        code.op(MintOp::kAdd, code.argument(0), code.argument(0), code.constant(1));
    }), "open", "a half that is only calculated with leaves the other one behind");
    const Varnode r0 = Varnode::reg(arm32::kRn(0), 4), r1 = Varnode::reg(arm32::kRn(1), 4), r2 = Varnode::reg(arm32::kRn(2), 4), r4 = Varnode::reg(arm32::kRn(4), 4);
    same<std::string>(second("arm32", [&](Code& code) { code.halves(r2, r1); code.op(MintOp::kCopy, r0, r2); }), "written", "the first half can take another way");
    same<std::string>(second("arm32", [&](Code& code) { code.halves(r2, r1); code.reads(r2); code.op(MintOp::kCopy, r0, r4); }), "open", "but it has to arrive");
    same<std::string>(second("arm32", [&](Code& code) { code.halves(r2, r1); code.op(MintOp::kAdd, r0, r2, code.constant(1)); }), "open", "as it was");
    same<std::string>(second("arm32", [&](Code& code) { code.halves(r2, r1); code.put(r2); code.op(MintOp::kCopy, r0, r2); }), "open", "and not another value");
    same<std::string>(second("arm32", [&](Code& code) { code.frame(); code.together({r0, r1}, code.sp(), true); }), "written", "one instruction loads both and frees the stack");
    same<std::string>(second("arm32", [&](Code& code) { code.frame(); code.together({r0, r1, r4}, code.sp(), true); }), "open", "a pop can free it with registers that nobody wants");
    same<std::string>(second("arm32", [&](Code& code) { code.together({r2, r1}, r4); code.op(MintOp::kAdd, r0, r2, code.constant(1)); }), "written", "nobody loads the second one for nothing");

    const Varnode rax = Varnode::reg(x86::kRax, 8), rdx = Varnode::reg(x86::kRdx, 8);
    same<std::string>(second("x86_64", [&](Code& code) { code.put(rax); }), "open absent", "x86-64 has the third argument in it, and that does not come back");
    same<std::string>(second("x86_64", [&](Code& code) { code.put(rax); code.put(rdx); }), "written", "a second word does");
    same<std::string>(second("windows64", [&](Code& code) { code.put(rax); code.put(rdx); }), "open absent", "Windows has no second register");
    same<std::string>(second("x86_32", [](Code& code) { code.put(ia32(0)); }), "open absent", "x86-32 has nothing in `edx`");
    same<std::string>(second("x86_32", [](Code& code) { code.put(ia32(0)); code.put(ia32(2)); }), "written", "unless the function puts it there");
    same<std::string>(second("x86_32", [](Code& code) { code.to(kTarget); }), "open, call", "or a call does");
    const auto own = [](Code& code, unsigned target, unsigned word) { code.op(MintOp::kLoad, ia32(target), code.plus(code.sp(), code.firstWord() + 4 * i64(word))); };
    same<std::string>(second("x86_32", [&](Code& code) { own(code, 0, 0); own(code, 2, 1); }), "written", "both halves of an argument come back");
    same<std::string>(second("x86_32", [&](Code& code) { code.put(ia32(0)); own(code, 2, 1); }), "open", "code without optimization loads one that nobody wants");

    // What it comes to.
    const auto kind = [](const SecondResult& found, Kind callee = Kind::kUnknown) -> std::string {
        ResultEvidence evidence;
        evidence.returns = evidence.computed = true;
        evidence.second = found;
        return name(resultKind(evidence, [&](Address) { return callee; }));
    };
    const SecondResult both{false, false, {{kTarget, true}}}, earlier{false, false, {{kTarget, false}}};
    same<std::string>(kind({}), "integer", "nothing is known about the second register");
    same<std::string>(kind({true, false, {}}) + " " + kind({false, true, {}}) + " " + kind({true, true, {}}), "wide narrow narrow", "one way back without it is enough");
    same<std::string>(kind(both, Kind::kWide) + " " + kind(both, Kind::kNarrow) + " " + kind(both, Kind::kInteger) + " " + kind(both), "wide narrow integer integer", "the last call answers for it");
    same<std::string>(kind(earlier, Kind::kWide) + " " + kind(earlier, Kind::kNarrow) + " " + kind(both, Kind::kNever), "integer narrow integer", "one that left the first register does not");
    std::map<Address, ResultEvidence> program;
    for (Address at : {1, 2}) program[at].returns = true;
    program[1].tails = {{0, 2}};
    program[2].computed = program[2].second.written = true;
    check(resolveResult(1, [&](Address at) -> ResultSource { return {Kind::kUnknown, &program[at]}; }) == Kind::kWide, "a jump to a function hands on both");

    const auto declared = [](const std::string& text, Arch arch) {
        UserPrototype prototype;
        check(parseUserPrototype(text, &prototype).ok(), "the declaration " + text + " is read");
        return std::string(name(declaredSignature(prototype, argumentLayout(arch, false, {}), arch, {}).returned));
    };
    same<std::string>(declared("uint64_t(uint32_t a)", Arch::kArm32) + " " + declared("uint32_t(uint32_t a)", Arch::kArm32) + " " + declared("double(uint32_t a)", Arch::kArm32), "wide narrow wide", "a declaration says how many registers it takes");
    same<std::string>(declared("uint64_t(uint32_t a)", Arch::kAArch64) + " " + declared("uint64_t(uint32_t a)", Arch::kX86_32), "narrow wide", "on every target");

    // The caller reads both behind the call.
    const auto expected = [](const std::string& arch, Kind kind) {
        Code code(arch);
        code.to(kTarget);
        code.done();
        IrFunction ir = code.code();
        CallSignatureOptions options;
        options.results = [&](Address) { return kind; };
        inferCallSignatures(&ir, options);
        std::string out;
        for (const Varnode& unit : ir.declaredResult) out += (out.empty() ? "" : " ") + registerName(ir.arch, unit.offset, unit.size);
        return out;
    };
    same<std::string>(expected("arm32", Kind::kWide) + ", " + expected("arm32", Kind::kInteger), "r0 r1, r0", "a wide result has two registers");
    same<std::string>(expected("x86_64", Kind::kWide) + ", " + expected("x86_64", Kind::kNarrow), "rax rdx, rax", "on x86-64, too");
}

/// Names of the registers in a mask of kept_registers.h, without the flags.
std::string units(const Code& code, u64 bits) {
    const IrFunction ir = code.write();
    const auto all = abiCallerSavedRegisters(ir.arch, ir.windowsAbi);
    std::string out;
    if ((bits & (all.size() >= 64 ? ~u64{0} : (u64{1} << all.size()) - 1)) == (u64{1} << all.size()) - 1) return "all";
    for (size_t n = 0; n < all.size(); ++n) if ((bits >> n & 1) && all[n].size > 1) out += (out.empty() ? "" : " ") + registerName(ir.arch, all[n].offset, all[n].size);
    return out.empty() ? "none" : out;
}

/// What a call leaves alone although its convention does not promise that, and who relies on it.
void keptRegisters() {
    const Varnode rax = Varnode::reg(x86::kRax, 8), rcx = Varnode::reg(x86::kRcx, 8), rdx = Varnode::reg(x86::kRdx, 8), xmm0 = Varnode::reg(x86::kXmmN(0), 16);
    // Compares its argument. The other way out stores something and calls another function.
    const auto check1 = [&](bool ends) {
        Code code("windows64");
        const u32 failed = code.reserve(), out = code.reserve();
        const Varnode wrong = code.temp(1);
        code.op(MintOp::kNotEqual, wrong, rcx, code.elsewhere());
        code.branch(wrong, failed, out);
        code.enter(failed); code.store(code.constant(0x40000300), rdx); code.put(rax); code.to(kSecond);
        if (ends) code.op(MintOp::kTrap); else code.done();
        code.enter(out); code.op(MintOp::kAdd, rcx, rcx, code.constant(16)); code.done();
        return code;
    };
    const auto text = [](const Code& code) {
        const RegisterEffects known = registerEffects(code.code());
        std::string out = "writes " + units(code, known.written) + ", reads " + units(code, known.read) + (known.acts ? ", acts" : "") + (known.stops ? ", stops" : "");
        for (Address callee : known.callees) out += callee == kSecond ? ", second" : callee == kTarget ? ", target" : ", other";
        return out;
    };
    same<std::string>(text(check1(true)), "writes rcx, reads rcx, stops", "a way that ends the program leaves nothing to the caller");
    same<std::string>(text(check1(false)), "writes rax rcx, reads rcx rdx, acts, second", "one that comes back does");
    const auto body = [&](const std::function<void(Code&)>& write) { Code code("windows64"); write(code); code.done(); return text(code); };
    same<std::string>(body([&](Code& code) { code.op(MintOp::kIntrinsic); }), "writes all, reads all, acts", "nobody knows what an instruction without a model does");
    same<std::string>(body([&](Code& code) { code.op(MintOp::kCallInd, {}, code.elsewhere()); }), "writes all, reads all, acts", "or an unknown function");
    same<std::string>(body([&](Code& code) { code.to(kTarget); code.put(xmm0); }), "writes xmm0, reads none, target", "a known one answers for itself");
    for (const MintOp op : {MintOp::kXor, MintOp::kVectorCmpEq}) {
        same<std::string>(body([&](Code& code) { code.lanes(op, xmm0, 4, xmm0, xmm0); }), "writes xmm0, reads none", "a register that is filled with itself is not read");
        same<std::string>(body([&](Code& code) { code.lanes(op, xmm0, 4, xmm0, Varnode::reg(x86::kXmmN(1), 16)); }), "writes xmm0, reads xmm0 xmm1", "one that is mixed with another is");
    }
    same<std::string>(body([&](Code& code) { code.op(MintOp::kXor, rax, rcx, rdx); }), "writes rax, reads rcx rdx", "two others are");
    // `xor ecx, ecx` names the lower half only, and fills all of the register.
    const auto halves = [&](MintOp op, const Varnode& left, const Varnode& right) {
        return body([&](Code& code) {
            const Varnode low = code.temp(4);
            code.op(op, low, Varnode::reg(left.offset, 4), Varnode::reg(right.offset, 4));
            code.op(MintOp::kZeroExt, rcx, low);
            code.one(2);
        });
    };
    same<std::string>(halves(MintOp::kXor, rcx, rcx), "writes rcx, reads none", "nor is one that is filled by its lower half");
    same<std::string>(halves(MintOp::kXor, rcx, rdx), "writes rcx, reads rcx rdx", "two halves are read");
    same<std::string>(halves(MintOp::kXor, rdx, rdx), "writes rcx, reads none", "whichever register gets the zero");
    same<std::string>(halves(MintOp::kAdd, rcx, rcx), "writes rcx, reads rcx", "and so is one that is added to itself");
    same<std::string>(body([&](Code& code) {
        const Varnode one = code.temp(4), other = code.temp(4), low = code.temp(4);
        code.op(MintOp::kTrunc, code.temp(4), rdx);
        code.op(MintOp::kTrunc, one, rcx); code.op(MintOp::kTrunc, other, rcx);
        code.op(MintOp::kXor, low, one, other);
        code.op(MintOp::kZeroExt, rcx, low);
        code.one(4);
    }), "writes rcx, reads rdx", "a half that the instruction in front takes is another matter");
    for (const bool left : {true, false}) same<std::string>(body([&](Code& code) {
        const Varnode one = code.temp(4), other = code.temp(4), low = code.temp(4), five = Varnode::constant(5, 4);
        code.op(MintOp::kTrunc, one, rcx); code.op(MintOp::kTrunc, other, rcx);
        code.op(MintOp::kXor, low, left ? five : one, left ? other : five);
        code.op(MintOp::kZeroExt, rcx, low);
        code.one(4);
    }), "writes rcx, reads rcx", "taken twice, but only one of the halves is used");
    {
        Code code("windows64");
        code.op(MintOp::kBranch, {}, code.constant(kTarget));
        same<std::string>(text(code), "writes none, reads none, target", "so does one it jumps to");
        Code open("windows64");
        open.reads(rcx);
        const IrFunction ir = open.code();
        const RegisterEffects known = registerEffects(ir);
        check(!known.stops && known.callees == std::vector<Address>{ir.blocks[0].end}, "and code that it runs on into");
        Code other("windows64");
        other.op(MintOp::kBranchInd, {}, other.elsewhere());
        same<std::string>(text(other), "writes all, reads all, acts", "but not a jump to nobody knows where");
        Code tail("windows64");
        tail.op(MintOp::kTailCall, {}, tail.constant(kTarget));
        same<std::string>(text(tail), "writes none, reads none, target", "a jump that was found to be a call counts as well");
        Code branch("windows64");
        const u32 out = branch.reserve();
        branch.leave(branch.elsewhere(1), kTarget, out);
        branch.enter(out); branch.done();
        same<std::string>(text(branch), "writes none, reads none, target", "and one that depends on something");
        Code part("windows64");
        part.op(MintOp::kCopy, Varnode::reg(x86::kRcx + 1, 1), part.constant(1, 1));
        part.done();
        check(registerEffects(part.write()).written == keptRegisterBit(Arch::kX86_64, true, rcx), "a part of a register is that register");
    }

    // A check of two numbers. The other way out gives the first argument to a function that ends the program.
    const auto limit = [&](bool moved) {
        Code code("aarch64");
        const u32 failed = code.reserve(), out = code.reserve();
        const Varnode wrong = code.temp(1);
        code.op(MintOp::kNotEqual, wrong, code.argument(1), code.argument(2));
        code.branch(wrong, failed, out);
        code.enter(failed);
        if (moved) code.put(code.argument(0));
        code.to(kSecond); code.op(MintOp::kTrap);
        code.enter(out); code.done();
        return registerEffects(code.code());
    };
    const auto bit = [&](unsigned n) { return keptRegisterBit(Arch::kAArch64, false, Code("aarch64").argument(n)); };
    const RegisterEffects limits = limit(false);
    check(limits.needed == (bit(1) | bit(2)) && limits.stops && !limits.acts, "a check needs what it compares");
    check(limits.passed.size() == 1 && limits.passed[0].callee == kSecond && (limits.passed[0].registers & bit(0)) != 0, "and passes on what it does not touch");
    check((limit(true).passed.at(0).registers & bit(0)) == 0, "but not what it wrote itself");
    {
        Code code("aarch64");
        code.op(MintOp::kXor, code.argument(3), code.argument(3), code.argument(3)); code.done();
        check(registerEffects(code.code()).needed == 0, "a cleared argument is not needed");
    }
    {
        Code code("aarch64");
        code.to(kTarget); code.to(kSecond); code.done();
        const RegisterEffects calls = registerEffects(code.code());
        check(calls.passed.size() == 1 && calls.passed[0].callee == kTarget, "nor what a call can have changed");
    }

    // Through several functions.
    std::map<Address, RegisterEffects> program;
    const auto effects = [&](u64 written, u64 read, bool acts, bool stops, std::vector<Address> callees) { RegisterEffects out; out.written = written; out.read = read; out.acts = acts; out.stops = stops; out.callees = std::move(callees); return out; };
    const auto follow = [&](u64 always, u64 ifCheck) {
        const CallEffect known = resolveCallEffect(1, always, ifCheck, [&](Address at) { const auto found = program.find(at); return found == program.end() ? RegisterEffects{} : found->second; });
        return std::to_string(known.kept) + (known.checks ? " check" : "") + (known.unread != 0 ? " unread " + std::to_string(known.unread) : "");
    };
    program[1] = effects(1, 0, false, true, {});
    same<std::string>(follow(7, 24), "30 check", "a check keeps what it does not write");
    program[1].read = 8;
    same<std::string>(follow(7, 24), "22 check", "its argument is no result");
    program[1].stops = false;
    same<std::string>(follow(7, 24), "6 unread 16", "a function that always comes back is no check");
    program[1] = effects(1, 0, false, true, {2});
    program[2] = effects(2, 0, true, false, {1});
    same<std::string>(follow(7, 24), "4 unread 24", "what it calls can store something, and calls it again");
    program[2].read = 16;
    same<std::string>(follow(7, 24), "4 unread 8", "a register that somebody in there reads was an argument");
    program[1].written = 7;
    same<std::string>(follow(7, 24), "0 unread 8", "nothing else has to be left");
    program[1].written = 1;
    program[2].callees = {3};
    same<std::string>(follow(7, 24), "0", "a function nobody looked at can write everything");
    for (Address n = 1; n <= 200; ++n) program[n] = effects(0, 0, false, true, {n + 1});
    program[201] = effects(0, 0, false, true, {});
    same<std::string>(follow(7, 24), "0", "a long chain is not followed to its end");

    program.clear();
    program[1] = effects(0, 0, false, true, {});
    program[1].passed = {{2, 8}};
    same<std::string>(follow(7, 24), "31 check", "nobody knows whether the code that ends the program needs an argument");
    program[2] = effects(0, 0, true, true, {});
    program[2].needed = 8;
    same<std::string>(follow(7, 24), "31", "an argument that is passed on is no result, but it stays in its register");
    program[2].needed = 16;
    program[2].passed = {{3, 24}, {2, 24}};
    program[3] = effects(0, 0, true, true, {});
    program[3].needed = 16;
    same<std::string>(follow(7, 24), "31 check", "only what the check passes on counts");
    program[3].needed = 8;
    same<std::string>(follow(7, 24), "31", "also through another function");
    for (Address n = 2; n <= 200; ++n) program[n] = effects(0, 0, true, true, {}), program[n].passed = {{n + 1, 8}};
    program[201] = effects(0, 0, true, true, {}), program[201].needed = 8;
    same<std::string>(follow(7, 24), "31 check", "but not through a long chain");

    // The caller. Its effects are asked for, and the callee keeps all it is asked about.
    struct Kept { std::string kept, result, passed; };
    const auto caller = [&](const std::string& arch, bool checks, const std::function<void(Code&)>& write, u32 reads0 = 0, ResultKind comes = ResultKind::kUnknown, bool unread = false) {
        Code code(arch);
        write(code);
        code.done();
        IrFunction ir = code.code();
        CallSignatureOptions options;
        options.callees = [&](Address) { return reads(reads0); };
        options.effects = [&](Address, u64 always, u64 ifCheck) { return CallEffect{checks ? always | ifCheck : always, checks, unread ? ifCheck : 0}; };
        if (comes != ResultKind::kUnknown) options.results = [&](Address) { return comes; };
        SignatureFacts facts;
        const CallSignatures all = inferCallSignatures(&ir, options, &facts);
        Kept out;
        for (const IrInsn& insn : ir.insns) if (insn.op == MintOp::kCall) {
            out.kept += (out.kept.empty() ? "" : ", ") + units(code, insn.kept);
            const auto found = all.calls.find(insn.address);
            out.passed = ::text(found == all.calls.end() ? nullptr : &found->second);
        }
        SsaFunction body;
        check(simplifyIr(&ir).ok() && buildSsa(ir, &body).ok() && body.verify().empty(), "the SSA of a caller is built");
        readOwnSignature(body, {}, &facts);
        out.result = name(resultKind(*facts.result, [](Address) { return ResultKind::kNone; }));
        // A register that was kept still has its value behind the call.
        for (const SsaInsn& insn : body.insns) for (SsaId id : insn.clobbers) check(!checks || body.values[id].storage != rax, "a kept register is not destroyed");
        return out;
    };
    const auto value = [&](Code& code) { code.put(rax); code.op(MintOp::kCopy, rcx, code.elsewhere()); code.to(kTarget); };
    Kept shown = caller("windows64", true, value, 1);
    same<std::string>(shown.kept + ", " + shown.result + ", " + shown.passed, "rax xmm0, narrow, (uint64_t)", "a check leaves the result of its caller alone");
    const auto pair = [](Code& code) { code.put(ia32(0)); code.put(ia32(2)); code.to(kTarget); };
    shown = caller("x86_32", true, pair, 1);
    same<std::string>(shown.kept + ", " + shown.result, "eax edx xmm0 st0, wide", "and both halves of a wide one");
    shown = caller("windows64", false, value, 1);
    same<std::string>(shown.kept + ", " + shown.result, "none, none", "another function has a result of its own");
    const auto number = [&](Code& code) {
        const Varnode real = code.temp(8);
        code.op(MintOp::kFloatAdd, real, code.elsewhere(), code.elsewhere());
        code.op(MintOp::kZeroExt, xmm0, real);
        code.op(MintOp::kCopy, rcx, code.elsewhere());
        code.to(kTarget);
    };
    shown = caller("windows64", true, number, 1);
    same<std::string>(shown.result + ", " + shown.passed, "double, (uint64_t)", "a floating-point result is no argument of the check");
    const auto behindToo = [&](Code& code) { code.put(rdx); code.to(kTarget); code.reads(rdx); };
    shown = caller("windows64", false, behindToo, 0, ResultKind::kUnknown, true);
    same<std::string>(shown.kept + ", " + shown.passed, "rax rdx xmm0, ()", "a register that is read behind the call was not written for it");
    shown = caller("windows64", false, behindToo);
    same<std::string>(shown.kept + ", " + shown.passed, "rdx, (uint64_t, uint64_t)", "unless the code of the callee reads it as well");
    shown = caller("windows64", false, [&](Code& code) { code.to(kTarget); code.to(kSecond); code.reads(Varnode::reg(x86::kGpr(8), 8)); });
    same<std::string>(shown.kept, "r8, r8", "it can come through several calls");
    shown = caller("windows64", false, [&](Code& code) { code.put(rdx); code.to(kTarget); code.put(rdx); code.reads(rdx); });
    same<std::string>(shown.kept, "none", "one that is written again did not have to");
    shown = caller("windows64", false, [&](Code& code) { code.put(rdx); code.to(kTarget); code.op(MintOp::kXor, rdx, rdx, rdx); code.reads(rdx); });
    same<std::string>(shown.kept + ", " + shown.passed, "none, (uint64_t, uint64_t)", "neither did one that is cleared, so its value was written for the call");
    shown = caller("windows64", false, [&](Code& code) {
        const u32 loop = code.reserve(), out = code.reserve();
        code.put(rdx); code.jump(loop);
        code.enter(loop); code.reads(rdx); code.to(kTarget); code.branch(code.elsewhere(1), loop, out);
        code.enter(out);
    });
    same<std::string>(shown.kept, "rdx", "the next turn of a loop can read it");
    const auto three = [](Code& code) { code.put({0, 1, 2}); code.to(kTarget); for (unsigned n = 0; n < 3; ++n) code.reads(code.argument(n)); };
    same<std::string>(caller("aarch64", false, three, 7).kept, "x0 x1 x2", "whoever reads a register that the callee leaves alone reads what was there");
    same<std::string>(caller("aarch64", false, three, 7, ResultKind::kInteger).kept, "x1 x2", "a function that leaves its first argument alone can return it");
    same<std::string>(caller("aarch64", false, three, 7, ResultKind::kWide).kept, "x2", "and so it can with two of them");
    same<std::string>(caller("arm32", false, three, 1, ResultKind::kWide).kept, "r2", "a wide result takes two registers there");
    same<std::string>(caller("arm32", false, three, 1, ResultKind::kNarrow).kept, "r1 r2", "and a narrow one takes the first of them");
    // Nobody in the callee touches the register. Its value waits for the return, or it is what the callee returns.
    const auto waiting = [&](Code& code) { code.put(rax); code.to(kTarget); };
    shown = caller("windows64", false, waiting, 0, ResultKind::kUnknown, true);
    same<std::string>(shown.kept + ", " + shown.result, "rax xmm0, narrow", "a result waits while another function runs");
    same<std::string>(caller("windows64", false, waiting).kept, "none", "when nothing in there reads it");
    const auto first = [](Code& code) { code.put({0}); code.to(kTarget); };
    same<std::string>(caller("aarch64", false, first, 1, ResultKind::kInteger, true).kept, "none", "but not behind one that has a result itself");
    same<std::string>(caller("aarch64", false, three, 7, ResultKind::kInteger, true).kept, "x1 x2", "also when it is read there");
    const auto real = [](Code& code) { code.to(kTarget); code.reads(Varnode::reg(arm64::kVn(0), 16)); };
    same<std::string>(caller("aarch64", false, real, 0, ResultKind::kInteger).kept, "q0", "a number is still there behind a function that returns a word");
    same<std::string>(caller("aarch64", false, real, 0, ResultKind::kDouble).kept, "none", "and not behind one that returns a number");
    // Functions with a declaration. The code of each of them reads two registers and leaves all of them alone.
    const auto declared = [&](const std::string& prototype, const std::function<void(Code&)>& write) {
        Code code("aarch64");
        write(code);
        code.done();
        IrFunction ir = code.code();
        CallSignatureOptions options;
        options.callees = [](Address) { return reads(0b11); };
        options.results = [](Address) { return ResultKind::kNone; };
        options.effects = [](Address, u64 always, u64) { return CallEffect{always, false}; };
        options.prototypes = [&](Address target) {
            UserPrototype found;
            if (target == kTarget) check(parseUserPrototype(prototype, &found).ok(), "the declaration " + prototype + " is read");
            return found;
        };
        bindKeptRegisters(&ir, options);
        for (const IrInsn& insn : ir.insns) if (insn.op == MintOp::kCall) return units(code, insn.kept);
        return std::string();
    };
    const auto behind = [](Code& code) { code.to(kTarget); for (const unsigned n : {0u, 1u}) code.reads(code.argument(n)); code.reads(Varnode::reg(arm64::kVn(0), 16)); };
    same<std::string>(declared("void(int32_t a)", behind), "x0 x1 q0", "a declaration without a result");
    same<std::string>(declared("int32_t(int32_t a)", behind), "x1 q0", "one with a word");
    same<std::string>(declared("double(int32_t a)", behind), "x0 x1", "one with a number");
    same<std::string>(declared("nobody_knows(int32_t a)", behind), "none", "one with a type that nobody knows");
    const auto inFront = [](Code& code) { code.to(kSecond); code.to(kTarget, {code.argument(0)}); };
    same<std::string>(declared("void(int32_t a)", inFront), "x0", "a declaration says which registers wait for the function");
    same<std::string>(declared("void(int32_t a, int32_t b)", [](Code& code) { code.to(kTarget); code.to(kSecond); }), "x0 x1", "and otherwise its code does");
    // `there`: the code that handles an exception reads the register, too.
    const auto thrown = [&](bool there) {
        Code code("windows64");
        const u32 pad = code.reserve(), out = code.reserve(), after = code.reserve();
        const Varnode third = code.argument(2), fourth = code.argument(3);
        code.put({2, 3}); code.to(kTarget); code.protect(pad); code.jump(out);
        code.enter(pad); code.thrown(2); if (there) code.reads(third); code.jump(after);
        code.enter(out); code.reads(third); code.reads(fourth); code.jump(after);
        code.enter(after); code.done();
        IrFunction ir = code.code();
        bindKeptRegisters(&ir, {}, {{}, {}, [](Address, u64 always, u64) { return CallEffect{always, false}; }});
        for (const IrInsn& insn : ir.insns) if (insn.op == MintOp::kCall) return units(code, insn.kept);
        return std::string();
    };
    same<std::string>(thrown(false), "r8 r9", "a call that can throw keeps what the code behind it reads");
    same<std::string>(thrown(true), "r9", "the unwinder does not bring it back");
    // The same with a number that waits for the return.
    const auto numberWaits = [&](bool returns) {
        Code code("aarch64");
        const u32 pad = code.reserve(), out = code.reserve();
        code.to(kTarget); code.protect(pad); code.jump(out);
        code.enter(pad); code.thrown(2); if (returns) code.done(); else code.op(MintOp::kTrap);
        code.enter(out); code.done();
        IrFunction ir = code.code();
        bindKeptRegisters(&ir, {Varnode::reg(arm64::kVn(0), 16)}, {{}, {}, [](Address, u64 always, u64 ifCheck) { return CallEffect{always, false, ifCheck}; }});
        for (const IrInsn& insn : ir.insns) if (insn.op == MintOp::kCall) return units(code, insn.kept);
        return std::string();
    };
    same<std::string>(numberWaits(false), "q0", "a result waits while a function runs that can throw");
    same<std::string>(numberWaits(true), "none", "but not when the code that handles the exception returns, too");

    // The number that guards the frame is no result.
    const auto mixed = [](Code& code, Varnode address) {
        const Varnode first = code.reg(x86::kRax);
        code.op(MintOp::kXor, first, code.load(code.constant(0x40000400)), address);
        code.store(code.local(-8), first);
    };
    const auto compared = [](Code& code, u64 thread, i64 offset) {
        const Varnode first = code.reg(x86::kRax);
        code.op(MintOp::kSub, first, code.load(code.local(-16)), code.load(code.plus(code.reg(thread), offset)));
        code.store(code.local(-8), first);
    };
    const auto guard = [](const std::string& arch, const std::function<void(Code&)>& body) { Code code(arch); body(code); code.done(); return returned(code); };
    same<std::string>(guard("x86_64", [&](Code& code) { mixed(code, code.sp()); }), "none", "a number mixed with the address of the frame");
    same<std::string>(guard("x86_64", [&](Code& code) { mixed(code, code.local(-64)); }), "none", "wherever in the frame that is");
    same<std::string>(guard("x86_64", [&](Code& code) { mixed(code, code.elsewhere()); }), "integer", "one mixed with something else is a value");
    same<std::string>(guard("x86_64", [&](Code& code) {
        code.op(MintOp::kXor, code.reg(x86::kRax), code.load(code.elsewhere()), code.local(-8));
    }), "integer", "and so is another number mixed with the address of the frame, as in a seed");
    same<std::string>(guard("x86_64", [&](Code& code) {
        code.op(MintOp::kXor, code.reg(x86::kRax), code.load(code.constant(0x40000400)), code.local(-8));
    }), "integer", "or a word of the program that the frame does not keep");
    same<std::string>(guard("x86_64", [&](Code& code) { compared(code, x86::kFsBase, 0x28); }), "none", "or compared with the word of the thread");
    same<std::string>(guard("x86_32", [&](Code& code) { compared(code, x86::kGsBase, 0x14); }), "none", "which has another place on x86-32");
    same<std::string>(guard("x86_64", [&](Code& code) { compared(code, x86::kFsBase, 0x30); }), "integer", "another variable of the thread is one");
    same<std::string>(guard("x86_64", [&](Code& code) {
        const u32 other = code.reserve(), out = code.reserve();
        code.branch(code.elsewhere(1), other, out);
        code.enter(other); code.op(MintOp::kLoad, rax, code.constant(0x40000200)); code.store(rax, code.constant(1)); code.done();
        code.enter(out); mixed(code, code.sp());
    }), "none", "a way back with the guard has no result, so the other one has none");
    {
        // A check that needs the register itself does not leave a result in it.
        Code code("windows64");
        code.put(rax); code.to(kTarget); code.done();
        IrFunction ir = code.code();
        for (IrInsn& insn : ir.insns) if (insn.op == MintOp::kCall) insn.checks = true, insn.kept = keptRegisterBit(Arch::kX86_64, true, xmm0);
        same<std::string>(returned(ir, {{kTarget, ResultKind::kNone}}), "none", "what a check destroys is gone");
    }
}

/// What the body of a function reads of its own arguments.
struct Own { CalleeSignature signature; std::vector<SignatureFacts::Pushed> pushed; std::vector<SignatureFacts::Handed> handed; FunctionPrototypeEvidence evidence; std::vector<FunctionPrototypeEvidence::HandedPart> handedParts;
             std::vector<SignatureFacts::HandedStack> handedStack; };
Own own(IrFunction ir, const std::string& convention = {}, const FormatCalls& formats = {}) {
    SsaFunction body;
    SignatureFacts facts;
    check(simplifyIr(&ir).ok() && buildSsa(ir, &body).ok() && body.verify().empty(), "the SSA of a body is built");
    // The last three registers of a library call can hold something.
    if (formats.arguments) for (const IrInsn& insn : ir.insns) if (insn.op == MintOp::kCall && insn.a.isConstant() && insn.a.offset == kTarget) facts.unnamed.push_back({insn.address, 0b11100000});
    readOwnSignature(body, convention, &facts, formats);
    Own out{facts.own, facts.pushed, facts.handed, {}, facts.handedParts, facts.handedStack};
    InterproceduralPrototypeReport report;
    InterproceduralPrototypeOptions options;
    options.convention = evidenceLayout(body.arch, body.windowsAbi, convention).convention;
    check(inferInterproceduralPrototypes({&body}, {}, {}, &report, options).ok() && !report.functions.empty(), "the evidence of a body is found");
    if (!report.functions.empty()) out.evidence = report.functions[0];
    return out;
}
Own own(const Code& code, const std::string& convention = {}, const FormatCalls& formats = {}) { return own(code.code(), convention, formats); }
void ownArguments() {
    {
        Code code("aarch64");
        code.reads(code.argument(0)); code.reads(code.argument(2));
        code.done();
        const Own found = own(code);
        same<std::string>(mask(found.signature.read), "0,2", "used registers are read");
        check(!found.signature.keeps && found.signature.stackWords == 0 && !found.signature.more, "from no frame and no stack");
    }
    // The entry value stays in the register of the result, or a result is computed from it.
    const auto returning = [](const std::function<void(Code&)>& body) {
        Code code("aarch64");
        code.reads(code.argument(1));
        body(code);
        code.done();
        return mask(own(code).signature.read);
    };
    same<std::string>(returning([](Code&) {}), "1", "what lies in x0 at the return can be a leftover");
    same<std::string>(returning([](Code& code) { code.op(MintOp::kAdd, code.argument(0), code.argument(0), code.constant(1)); }), "0,1", "a value computed from it is a result");
    same<std::string>(returning([](Code& code) { code.op(MintOp::kCopy, code.argument(0), code.argument(3)); }), "1,3", "another register moved there is one too");
    same<std::string>(returning([](Code& code) {
        const u32 other = code.reserve(), out = code.reserve();
        code.branch(code.elsewhere(1), other, out);
        code.enter(other); code.op(MintOp::kCopy, code.argument(0), code.argument(4)); code.jump(out);
        code.enter(out);
    }), "1,4", "one way leaves x0 alone, the other fills it");
    // Then x0 is an argument if a caller reads the result.
    const auto back = [](const std::string& name, const std::function<void(Code&)>& body, const std::string& convention = {}) {
        Code code(name);
        body(code);
        code.done();
        const CalleeSignature found = own(code, convention).signature;
        return mask(found.passedBack & ~found.read) + " read " + mask(found.read);
    };
    same<std::string>(back("aarch64", [](Code&) {}), "0,1,8 read none", "an empty function hands everything back");
    same<std::string>(back("aarch64", [](Code& code) { code.put({0}); }), "1,8 read none", "a result of its own is not handed back");
    same<std::string>(back("aarch64", [](Code& code) { code.to(kSecond); }), "none read none", "a call leaves nothing behind");
    const auto oneWay = [](Code& code) {
        const u32 other = code.reserve(), out = code.reserve();
        code.branch(code.elsewhere(1), other, out);
        code.enter(other); code.put({0}); code.jump(out);
        code.enter(out);
    };
    same<std::string>(back("aarch64", oneWay), "0,1,8 read none", "one way that leaves x0 alone is enough");
    const auto chosen = [](Code& code) { code.choose(code.argument(0), code.elsewhere(1), code.elsewhere()); };
    same<std::string>(back("aarch64", chosen), "1,8 read 0", "a select names its old value");
    same<std::string>(back("arm32", chosen), "0,1,4 read none", "an ARM instruction with a condition does not");
    same<std::string>(back("x86_64", [](Code&) {}), "2,6 read none", "x86-64 returns in rdx and xmm0, which are arguments too");
    const auto vfp = [](unsigned half) { return Varnode::reg(arm32::kV0 + half * 8, 8); };
    same<std::string>(back("arm32", [](Code&) {}, "aapcs32-vfp"), "0,1,4 read none", "so does q0 with floating-point registers");
    same<std::string>(back("arm32", [&](Code& code) { code.put(vfp(0)); }, "aapcs32-vfp"), "0,1 read none", "but not when it holds another value");
    same<std::string>(back("arm32", [&](Code& code) { code.op(MintOp::kFloatAdd, vfp(0), vfp(0), vfp(1)); }, "aapcs32-vfp"), "0,1 read 4", "a sum of its parts is a result");
    same<std::string>(back("arm32", [](Code& code) { code.op(MintOp::kCopy, Varnode::reg(arm32::kV0, 4), code.elsewhere(4)); }, "aapcs32-vfp"), "0,1 read none", "a float leaves the other half of d0 alone");
    // `return (uint8_t)x`. Moving x0 into itself is no use, and extending its lower part is one.
    same<std::string>(returning([](Code& code) { code.op(MintOp::kZeroExt, code.argument(0), Varnode::reg(arm64::kXn(0), 1)); }), "0,1", "a parameter made narrower is a result");
    same<std::string>(returning([](Code& code) { code.op(MintOp::kCopy, code.argument(0), code.argument(0)); }), "1", "an instruction that changes nothing is no use");
    {
        // `if (flag) x2 = ...; ... if (!flag) use(x2)` reads x2. With the same test it does not.
        const auto again = [](bool sameTest) {
            Code code("aarch64");
            const u32 fill = code.reserve(), middle = code.reserve(), use = code.reserve(), out = code.reserve();
            const Varnode flag = code.temp(1), second = code.temp(1);
            code.op(MintOp::kEqual, flag, code.argument(0), code.constant(0));
            code.branch(flag, fill, middle);
            code.enter(fill); code.put({2}); code.jump(middle);
            code.enter(middle);
            code.op(sameTest ? MintOp::kEqual : MintOp::kNotEqual, second, code.argument(0), code.constant(0));
            code.branch(second, use, out);
            code.enter(use); code.reads(code.argument(2)); code.jump(out);
            code.enter(out); code.done();
            return mask(own(code).signature.read);
        };
        same<std::string>(again(true), "0", "the entry value never gets to its use");
        same<std::string>(again(false), "0,2", "here it does");
        const auto selected = [](bool opposite) {
            Code code("aarch64");
            const Varnode flag = code.temp(1), other = code.temp(1), first = code.temp(), last = code.temp();
            code.op(MintOp::kEqual, flag, code.argument(0), code.constant(0));
            code.op(opposite ? MintOp::kNotEqual : MintOp::kEqual, other, code.argument(0), code.constant(0));
            code.select(first, flag, code.argument(2), code.constant(9));
            code.select(last, other, first, code.constant(8));
            code.reads(last);
            code.done();
            return mask(own(code).signature.read);
        };
        same<std::string>(selected(false), "0,2", "chosen twice by the same condition");
        same<std::string>(selected(true), "0", "chosen by a condition and by its opposite");
    }
    // Unoptimized code puts its parameters into the frame.
    {
        Code code("aarch64");
        code.op(MintOp::kSub, code.sp(), code.sp(), code.constant(32));
        for (unsigned n : {0u, 1u}) code.store(code.plus(code.sp(), 8 + 8 * n), code.argument(n));
        code.reads(code.load(code.plus(code.sp(), 8))); code.reads(code.load(code.plus(code.sp(), 16)));
        code.op(MintOp::kAdd, code.sp(), code.sp(), code.constant(32));
        code.done();
        const Own found = own(code);
        same<std::string>(mask(found.signature.read), "0,1", "parameters in the frame are read");
        check(found.signature.keeps, "and all of them lie there");
    }
    // Floating point: the width of the value, not of the register.
    {
        Code code("aarch64");
        const Varnode sum = code.temp(4), wide = code.temp(8);
        code.op(MintOp::kFloatAdd, sum, Varnode::reg(arm64::kVn(0), 4), code.elsewhere(4));
        code.op(MintOp::kFloatAdd, wide, Varnode::reg(arm64::kVn(1), 8), code.elsewhere(8));
        code.reads(sum); code.reads(wide);
        code.done();
        const Own found = own(code);
        same<std::string>(mask(found.signature.read), "8,9", "floating-point registers are read");
        same<std::string>(mask(found.signature.single), "8", "one of them as four bytes");
    }
    // A bit scan can leave its register as it was. Only a value that was put there for that is used.
    {
        const auto scanning = [](u8 size, const std::function<void(Code&, Varnode)>& before) {
            Code code("x86_64");
            const Varnode rcx = code.argument(3);
            before(code, rcx);
            code.scan(rcx, size);
            code.reads(rcx);
            code.done();
            return mask(own(code).signature.read);
        };
        const auto nothing = [](Code&, Varnode) {};
        same<std::string>(scanning(8, nothing), "none", "what the caller left in the register of a bit scan");
        same<std::string>(scanning(4, nothing), "none", "the same for half of it");
        same<std::string>(scanning(4, [](Code& code, Varnode rcx) { code.op(MintOp::kCopy, Varnode::reg(rcx.offset, 1), code.elsewhere(1)); }), "none", "and around a byte written into it");
        same<std::string>(scanning(4, [](Code& code, Varnode rcx) {
            const Varnode upper = code.temp(4), lower = code.temp(4), both = code.temp(4);
            code.op(MintOp::kAnd, upper, Varnode::reg(rcx.offset, 4), code.constant(0xffffff00, 4));
            code.op(MintOp::kZeroExt, lower, code.elsewhere(1));
            code.op(MintOp::kOr, both, upper, lower);
            code.op(MintOp::kZeroExt, rcx, both);
        }), "none", "also when both are put together in 32 bits");
        same<std::string>(scanning(4, [](Code& code, Varnode rcx) { code.reads(Varnode::reg(x86::kFlagCf, 1)); code.reads(rcx); }), "3", "unless it is read before");
        same<std::string>(scanning(8, [](Code& code, Varnode rcx) { code.op(MintOp::kCopy, rcx, code.argument(1)); }), "1", "another parameter moved there is used");
        same<std::string>(scanning(4, [](Code& code, Varnode rcx) {
            const u32 fill = code.reserve(), out = code.reserve();
            code.branch(code.elsewhere(1), fill, out);
            code.enter(fill); code.op(MintOp::kAdd, rcx, code.argument(1), code.constant(1)); code.jump(out);
            code.enter(out);
        }), "1", "or computed from one on some way");
        same<std::string>(scanning(8, [](Code& code, Varnode rcx) { code.op(MintOp::kAdd, rcx, rcx, code.constant(1)); }), "3", "so is a value computed there");
        same<std::string>(scanning(4, [](Code& code, Varnode rcx) { code.op(MintOp::kZeroExt, rcx, Varnode::reg(rcx.offset, 4)); }), "3", "and its lower half extended for that");
        same<std::string>(scanning(8, [](Code& code, Varnode rcx) { code.reads(rcx); }), "3", "and a register that is read elsewhere too");
        {
            Code code("x86_64");
            code.choose(code.argument(3), code.elsewhere(1), code.elsewhere());
            code.reads(code.argument(3));
            code.done();
            same<std::string>(mask(own(code).signature.read), "3", "a conditional move alone does use the old value");
        }
        {
            // The flags behind the scan are used, so their definition stays between it and the register.
            Code code("x86_64");
            const Varnode rcx = code.argument(3);
            code.scan(rcx, 8);
            code.reads(rcx); code.reads(Varnode::reg(x86::kFlagCf, 1));
            code.done();
            same<std::string>(mask(own(code).signature.read), "none", "flags are not the register of the scan");
        }
        Code loop("x86_64");
        const Varnode rcx = loop.argument(3);
        const u32 body = loop.reserve(), out = loop.reserve();
        loop.jump(body);
        loop.enter(body); loop.scan(rcx, 8); loop.reads(rcx); loop.branch(loop.elsewhere(1), body, out);
        loop.enter(out); loop.done();
        same<std::string>(mask(own(loop).signature.read), "none", "in a loop the scan meets its own result");
    }
    // Two scalars in one vector register are still two scalars.
    {
        const auto packed = [](const std::function<Varnode(Code&, Varnode, Varnode)>& together) {
            Code code("x86_64");
            code.reads(together(code, Varnode::reg(x86::kXmmN(0), 16), Varnode::reg(x86::kXmmN(1), 16)));
            code.done();
            const CalleeSignature found = own(code).signature;
            return mask(found.read) + " vectors " + mask(found.vectors) + " single " + mask(found.single);
        };
        const auto shuffled = [&](const std::vector<unsigned>& indices) { return packed([&](Code& code, Varnode a, Varnode b) { return code.shuffle(a, b, indices); }); };
        same<std::string>(shuffled({0, 1, 2, 3, 4, 5, 6, 7, 16, 17, 18, 19, 20, 21, 22, 23}), "6,7 vectors none single none", "unpcklpd takes the lower halves");
        same<std::string>(shuffled({0, 1, 2, 3, 16, 17, 18, 19, 0, 1, 2, 3, 16, 17, 18, 19}), "6,7 vectors none single 6,7", "unpcklps can take four bytes of each");
        same<std::string>(shuffled({8, 9, 10, 11, 12, 13, 14, 15, 24, 25, 26, 27, 28, 29, 30, 31}), "6,7 vectors 6,7 single none", "unpckhpd takes the upper halves");
        same<std::string>(shuffled({0, 1, 2, 3, 4, 5, 6, 7, 255, 255, 255, 255, 255, 255, 255, 255}), "6 vectors none single none", "zeros come from neither");
        same<std::string>(packed([](Code& code, Varnode a, Varnode b) { const Varnode out = code.temp(16); code.lanes(MintOp::kVectorShuffle, out, 1, a, b, code.elsewhere(16)); return out; }),
                          "6,7 vectors 6,7 single none", "an unknown choice can take everything");
        const auto permuted = [&](u64 control) { return packed([control](Code& code, Varnode a, Varnode) { const Varnode out = code.temp(16); code.lanes(MintOp::kVectorPermute, out, 4, a, code.constant(control, 1)); return out; }); };
        same<std::string>(permuted(0x44), "6 vectors none single none", "pshufd of the lower half");
        same<std::string>(permuted(0x00), "6 vectors none single 6", "of the first lane");
        same<std::string>(permuted(0xee), "6 vectors 6 single none", "of the upper half");
        const auto added = [&](unsigned lane) {
            return packed([lane](Code& code, Varnode a, Varnode b) {
                const Varnode sum = code.temp(16), moved = code.temp(16), out = code.temp(8);
                code.lanes(MintOp::kVectorAdd, sum, 8, a, b);
                code.lanes(MintOp::kVectorShl, moved, 8, sum, code.constant(3, 1));
                code.lanes(MintOp::kVectorExtract, out, 8, moved, code.constant(lane, 1));
                return out;
            });
        };
        same<std::string>(added(0), "6,7 vectors none single none", "the first lane of a sum needs the first lanes");
        same<std::string>(added(1), "6,7 vectors 6,7 single none", "the second lane needs the others");
        const auto blended = [&](unsigned lane, unsigned bytes = 4) {
            return packed([lane, bytes](Code& code, Varnode a, Varnode b) {
                const Varnode chosen = code.temp(16), out = code.temp(4);
                code.lanes(MintOp::kVectorSelect, chosen, bytes, a, code.elsewhere(16), b);
                code.lanes(MintOp::kVectorExtract, out, 4, chosen, code.constant(lane, 1));
                return out;
            });
        };
        same<std::string>(blended(0), "6,7 vectors none single 6,7", "a choice by a mask reads one lane of each");
        same<std::string>(blended(3), "6,7 vectors 6,7 single none", "in the upper half, too");
        same<std::string>(blended(0, 8), "6,7 vectors none single 6", "the whole lane of the mask decides about a part of it");
    }
    // What a call gets of a floating-point parameter. The call does not say how wide the number is.
    {
        const Varnode first = Varnode::reg(x86::kXmmN(0), 16), second = Varnode::reg(x86::kXmmN(1), 16);
        const auto given = [&](const std::function<void(Code&)>& body) {
            Code code("x86_64");
            body(code);
            code.to(kTarget, {first});
            code.done();
            const Own found = own(code);
            std::string out = mask(found.signature.read) + " single " + mask(found.signature.single);
            for (const auto& item : found.handed) out += ", " + std::to_string(item.from) + " in " + std::to_string(item.to) + (item.over != 0 ? " behind " + std::to_string(item.over) : "") + (item.most != 16 ? " of " + std::to_string(item.most) : "");
            return out;
        };
        same<std::string>(given([&](Code& code) { code.op(MintOp::kCopy, first, second); }), "7 single 7, 7 in 6, 7 in 7", "a parameter in another register");
        same<std::string>(given([](Code&) {}), "6 single 6, 6 in 6", "in its own");
        same<std::string>(given([&](Code& code) { code.put(first); }), "none single none", "a value of the function itself");
        const auto written = [&](u8 bytes) {
            return given([&, bytes](Code& code) {
                const Varnode number = code.temp(bytes);
                code.lanes(MintOp::kVectorExtract, number, bytes, second, code.constant(0, 1));
                code.lanes(MintOp::kVectorInsert, first, bytes, first, number, code.constant(0, 1));
            });
        };
        same<std::string>(written(4), "7 single 7, 6 in 6 behind 4, 7 in 6 of 4", "a number of four bytes leaves the rest of the register");
        same<std::string>(written(8), "7 single 7, 6 in 6 behind 8, 7 in 6 of 8", "so does one of eight");
        same<std::string>(given([&](Code& code) {
            const u32 other = code.reserve(), out = code.reserve();
            code.branch(code.elsewhere(1), other, out);
            code.enter(other); code.put(first); code.jump(out);
            code.enter(out);
        }), "6 single 6, 6 in 6", "a parameter on one way");
        same<std::string>(given([&](Code& code) { code.op(MintOp::kAnd, first, second, code.elsewhere(16)); }), "7 single 7, 7 in 6", "a number without its sign has as many bytes");
        same<std::string>(given([&](Code& code) { code.op(MintOp::kXor, first, first, code.elsewhere(16)); }), "6 single 6, 6 in 6", "so has one with the other sign");
        // A number that waits in the frame. Only compilers for AArch64 save as many bytes as it has.
        const auto waits = [](const std::string& name, u8 size, bool given) {
            Code code(name);
            const u64 number = name == "x86_64" ? x86::kXmmN(0) : arm64::kVn(0);
            code.op(MintOp::kSub, code.sp(), code.sp(), code.constant(32));
            const Varnode slot = code.local(16);
            code.store(slot, Varnode::reg(number, size));
            if (given) code.op(MintOp::kCopy, code.argument(0), slot);
            code.to(kSecond, given ? std::vector<Varnode>{code.argument(0)} : std::vector<Varnode>{});
            if (size == 16) code.op(MintOp::kLoad, Varnode::reg(number, 16), slot);
            else code.op(MintOp::kZeroExt, Varnode::reg(number, 16), code.load(slot, size));
            code.to(kTarget, {Varnode::reg(number, 16)});
            code.op(MintOp::kAdd, code.sp(), code.sp(), code.constant(32));
            code.done();
            const Own found = own(code);
            std::string out = mask(found.signature.read) + " single " + mask(found.signature.single) + " vectors " + mask(found.signature.vectors);
            for (const auto& item : found.handed) if (item.target == kTarget) out += (item.whole ? ", whole" : ", handed on") + (item.most != 16 ? " of " + std::to_string(item.most) : "");
            return out;
        };
        same<std::string>(waits("aarch64", 16, false), "8 single 8 vectors none, whole", "all sixteen bytes");
        same<std::string>(waits("aarch64", 8, false), "8 single none vectors none, handed on of 8", "a double");
        same<std::string>(waits("aarch64", 4, false), "8 single 8 vectors none, handed on of 4", "a float");
        same<std::string>(waits("x86_64", 16, false), "6 single 6 vectors none, handed on", "x86 saves the whole register of any number");
        same<std::string>(waits("x86_64", 16, true), "6 single none vectors 6", "somebody who has the address can read all of it");
    }
    // What is read of sixteen bytes in the frame.
    {
        const auto kept = [](const std::function<void(Code&, Varnode)>& body) {
            Code code("x86_64");
            code.op(MintOp::kSub, code.sp(), code.sp(), code.constant(64));
            const Varnode slot = code.local(32);
            code.store(slot, Varnode::reg(x86::kXmmN(0), 16));
            body(code, slot);
            code.op(MintOp::kAdd, code.sp(), code.sp(), code.constant(64));
            code.done();
            const CalleeSignature found = own(code).signature;
            return mask(found.read) + " single " + mask(found.single) + " vectors " + mask(found.vectors);
        };
        const auto lowest = [](Code& code, Varnode from, u8 size) { const Varnode out = code.temp(size); code.lanes(MintOp::kVectorExtract, out, size, from, code.constant(0, 1)); code.reads(out); };
        same<std::string>(kept([](Code&, Varnode) {}), "6 single none vectors none", "a number of any width that nobody reads back");
        same<std::string>(kept([](Code& code, Varnode slot) { code.reads(code.load(slot, 8)); }), "6 single none vectors none", "a double");
        same<std::string>(kept([](Code& code, Varnode slot) { code.reads(code.load(code.plus(slot, 8), 8)); }), "6 single none vectors 6", "the upper half");
        same<std::string>(kept([](Code& code, Varnode slot) { code.reads(code.load(slot, 16)); }), "6 single none vectors 6", "all of it");
        same<std::string>(kept([&](Code& code, Varnode slot) { lowest(code, code.load(slot, 16), 4); }), "6 single 6 vectors none", "a float that comes back in its register");
        same<std::string>(kept([&](Code& code, Varnode slot) {
            code.to(kSecond, {code.argument(0)});
            lowest(code, code.load(slot, 16), 4);
        }), "0,6 single 6 vectors none", "also behind a call");
        const auto given = [&](i64 offset) {
            return kept([&, offset](Code& code, Varnode slot) {
                code.op(MintOp::kCopy, code.argument(0), code.plus(slot, offset));
                code.to(kSecond, {code.argument(0)});
                lowest(code, code.load(slot, 16), 4);
            });
        };
        same<std::string>(given(-16), "6 single 6 vectors none", "a callee that got the address of something in front of it leaves it alone");
        same<std::string>(given(0), "6 single none vectors 6", "one that got its own address can read all of it");
        same<std::string>(kept([](Code& code, Varnode slot) {
            code.op(MintOp::kCopy, code.argument(0), slot);
            code.to(kSecond, {code.argument(0)});
        }), "6 single none vectors 6", "also when nobody else does");
    }
    // `stp q1, q0, [sp, #-32]!` and `ldp x8, x9, [sp, #16]`: a push that is read back in parts.
    {
        Code code("aarch64");
        const Varnode below = code.temp();
        code.op(MintOp::kSub, below, code.sp(), code.constant(32));
        code.op(MintOp::kCopy, code.sp(), below);
        code.store(below, Varnode::reg(arm64::kVn(1), 16));
        code.store(code.plus(below, 16), Varnode::reg(arm64::kVn(0), 16));
        code.one(5);
        code.reads(code.load(code.local(16), 8)); code.reads(code.load(code.local(24), 8));
        code.op(MintOp::kAdd, code.sp(), code.sp(), code.constant(32));
        code.done();
        const CalleeSignature found = own(code).signature;
        same<std::string>(mask(found.read) + " vectors " + mask(found.vectors), "8 vectors 8", "both halves of the number are read, and nothing of its neighbour");
    }
    // A number that is left in its register is no result next to an integer one.
    {
        const auto leftover = [](const std::function<void(Code&)>& result) {
            Code code("x86_64");
            const Varnode number = Varnode::reg(x86::kXmmN(0), 16), low = code.temp(4);
            code.op(MintOp::kAnd, number, number, code.elsewhere(16));
            code.lanes(MintOp::kVectorExtract, low, 4, number, code.constant(0, 1));
            code.reads(low);
            result(code);
            code.done();
            const CalleeSignature found = own(code).signature;
            return mask(found.read) + " single " + mask(found.single);
        };
        const Varnode rax = Varnode::reg(x86::kRax, 8), rbx = Varnode::reg(x86::kGpr(3), 8);
        same<std::string>(leftover([&](Code& code) { code.put(rax); }), "6 single 6", "a float behind a function that computes an integer");
        same<std::string>(leftover([&](Code& code) { code.op(MintOp::kCopy, rax, rbx); }), "6 single 6", "or moves one there");
        same<std::string>(leftover([](Code&) {}), "6 single 6", "without a result the code that reads the number knows how wide it is");
    }
    // RISC-V passes an unnamed double in an integer register, and that one takes all of it.
    {
        const auto real = [](bool moved) {
            Code code("riscv64");
            const Varnode number = Varnode::reg(riscv::kF0 + 10 * 8, 8);
            if (moved) code.op(MintOp::kCopy, code.argument(1), number);
            code.to(kTarget, {moved ? code.argument(1) : number});
            code.done();
            const CalleeSignature found = own(code, "riscv64d").signature;
            return mask(found.read) + " single " + mask(found.single);
        };
        same<std::string>(real(true), "8 single none", "the bits of a double in an integer register");
        same<std::string>(real(false), "8 single 8", "the call does not say how wide the number in its own register is");
        const auto copied = [](unsigned looked) {
            Code code("riscv64");
            const auto fa = [](unsigned n) { return Varnode::reg(riscv::kF0 + (10 + n) * 8, 8); };
            const Varnode upper = code.temp(), boxed = code.temp(1), low = code.temp(4), number = code.temp(4), wide = code.temp();
            code.op(MintOp::kShrU, upper, fa(looked), code.constant(32));
            code.op(MintOp::kEqual, boxed, upper, code.constant(0xffffffff));
            code.op(MintOp::kTrunc, low, fa(1));
            code.select(number, boxed, low, code.constant(0x7fc00000, 4));
            code.op(MintOp::kZeroExt, wide, number);
            code.op(MintOp::kOr, fa(0), wide, code.constant(0xffffffff00000000));
            code.to(kTarget, {fa(0)});
            code.done();
            return own(code, "riscv64d");
        };
        const auto widths = [](const Own& own) { return mask(own.signature.read) + " single " + mask(own.signature.single); };
        const Own found = copied(1);
        same<std::string>(widths(found), "9 single 9", "fmv.s copies four bytes");
        same<std::string>(widths(copied(2)), "9,10 single 9", "the upper half of another number is no look at this one");
        check(found.handed.size() == 1 && found.handed[0].from == 9 && found.handed[0].to == 8 && found.handed[0].most == 4, "and the call gets no more");
    }
    // ARM without floating-point arguments: a double comes in two registers and is moved into the upper half of a vector register.
    {
        Code code("arm32");
        const Varnode low = code.temp(8), high = code.temp(8), moved = code.temp(8), both = code.temp(8), upper = Varnode::reg(arm32::kV0 + 17 * 8, 8);
        code.op(MintOp::kZeroExt, low, code.argument(0));
        code.op(MintOp::kZeroExt, high, code.argument(1));
        code.op(MintOp::kShl, moved, high, code.constant(32, 1));
        code.op(MintOp::kOr, both, low, moved);
        code.op(MintOp::kCopy, upper, both);
        code.op(MintOp::kSub, code.sp(), code.sp(), code.constant(16));
        code.store(code.plus(code.sp(), 8), upper);
        code.reads(code.load(code.plus(code.sp(), 8), 8));
        code.op(MintOp::kAdd, code.sp(), code.sp(), code.constant(16));
        code.done();
        same<std::string>(mask(own(code).signature.read), "0,1", "both halves of the double are parameters");
    }
    // `movlhps xmm0, xmm1` joins two doubles.
    {
        Code code("x86_64");
        const Varnode both = code.temp(16);
        code.op(MintOp::kSub, code.sp(), code.sp(), code.constant(24));
        code.lanes(MintOp::kVectorInsert, both, 8, Varnode::reg(x86::kXmmN(0), 16), Varnode::reg(x86::kXmmN(1), 8), code.constant(1, 1));
        code.store(code.local(0), both);
        code.op(MintOp::kCopy, code.argument(0), code.sp());
        code.to(kSecond, {code.argument(0)});
        code.op(MintOp::kAdd, code.sp(), code.sp(), code.constant(24));
        code.done();
        same<std::string>(mask(own(code).signature.read), "6,7", "somebody who gets their address can read both");
    }
    // With floating-point registers: whether something of the caller is used, not what it is.
    {
        const auto used = [](const std::function<void(Code&, Varnode, Varnode)>& body, const std::string& convention) {
            Code code("arm32");
            body(code, Varnode::reg(arm32::kV0, 8), Varnode::reg(arm32::kV0 + 8, 8));
            code.done();
            return mask(own(code, convention).signature.read);
        };
        const auto second = [](Code& code, Varnode, Varnode d1) { code.reads(d1); };
        same<std::string>(used(second, "aapcs32-vfp"), "4", "d1 lies in q0");
        same<std::string>(used(second, ""), "4", "in the base convention only a function that its own file calls gets something there");
        same<std::string>(used([](Code& code, Varnode d0, Varnode) { code.put(d0); code.reads(d0); }, "aapcs32-vfp"), "none", "a register of its own is no argument");
        same<std::string>(used([](Code& code, Varnode d0, Varnode d1) { code.put(d0); code.reads(d1); }, "aapcs32-vfp"), "4", "the other half of a written register is");
    }
    // Words of the stack: how many, and whether that is all.
    const auto stack = [](const std::string& name, std::initializer_list<unsigned> words, bool address = false) {
        Code code(name);
        const i64 first = code.firstWord();
        for (unsigned n : words) code.reads(code.load(code.plus(code.sp(), first + n * code.width())));
        if (address) code.reads(code.plus(code.sp(), first));
        code.done();
        const CalleeSignature found = own(code).signature;
        return std::to_string(found.stackWords) + (found.more ? " more" : "");
    };
    same<std::string>(stack("aarch64", {0, 2}), "3", "words up to the last one");
    same<std::string>(stack("aarch64", {11}), "12", "also behind those the convention table lists");
    same<std::string>(stack("aarch64", {40}), "32 more", "an object lies there");
    same<std::string>(stack("aarch64", {0}, true), "0 more", "its address goes on, so nobody counts what lies there");
    same<std::string>(stack("x86_32", {0, 1}), "2", "x86-32 starts behind the return address");
    // A push for a call: an argument only if the callee wants it.
    {
        Code code("x86_32");
        code.push(code.constant(7));
        code.push(ia32(0));
        code.to(kSecond);
        code.op(MintOp::kAdd, code.sp(), code.sp(), code.constant(8));
        code.done();
        const Own found = own(code);
        same<std::string>(mask(found.signature.read), "none", "a push alone proves nothing");
        check(found.pushed.size() == 1 && found.pushed[0].target == kSecond && found.pushed[0].registers == 1 && found.pushed[0].word == 0, "it is a question to the callee");
    }
    // The same for a value that is computed from parameters.
    {
        const auto asked = [](const std::string& name, const std::function<Varnode(Code&)>& value) {
            Code code(name);
            code.push(value(code));
            code.to(kSecond);
            code.op(MintOp::kAdd, code.sp(), code.sp(), code.constant(code.width()));
            code.done();
            const Own found = own(code);
            std::string out = mask(found.signature.read) + ", asked";
            for (const auto& item : found.pushed) out += " " + mask(item.registers) + " in " + std::to_string(item.word);
            return out;
        };
        const auto made = [](Code& code, MintOp op, Varnode a, Varnode b, u8 size = 0) { const Varnode out = code.temp(size); code.op(op, out, a, b); return out; };
        const auto byte = [](Code& code, Varnode from) { const Varnode out = code.temp(1); code.op(MintOp::kTrunc, out, from); return out; };
        same<std::string>(asked("x86_64", [&](Code& code) { return made(code, MintOp::kAdd, code.argument(1), code.constant(1)); }), "none, asked 1 in 0", "a sum with a parameter");
        same<std::string>(asked("x86_32", [&](Code& code) { return made(code, MintOp::kAdd, ia32(0), code.constant(4)); }), "none, asked 0 in 0", "a sum with a register on 32-bit x86");
        same<std::string>(asked("x86_64", [&](Code& code) { return made(code, MintOp::kXor, code.argument(1), code.argument(2)); }), "none, asked 1 in 0 2 in 0", "two parameters");
        same<std::string>(asked("x86_64", [&](Code& code) { return made(code, MintOp::kXor, code.argument(1), code.argument(1)); }), "none, asked", "a register that is cleared");
        same<std::string>(asked("x86_32", [&](Code& code) { code.op(MintOp::kXor, ia32(0), ia32(0), ia32(0)); return ia32(0); }), "none, asked", "as compilers do it");
        const auto lowest = [&](Code& code, Varnode upper) {
            const Varnode low = code.temp();
            code.op(MintOp::kZeroExt, low, code.elsewhere(1));
            return made(code, MintOp::kOr, made(code, MintOp::kAnd, upper, code.constant(~u64{0xff})), low);
        };
        same<std::string>(asked("x86_64", [&](Code& code) { return lowest(code, code.argument(1)); }), "none, asked 1 in 0", "a register whose lowest byte is written keeps the others");
        same<std::string>(asked("x86_64", [&](Code& code) { return lowest(code, made(code, MintOp::kAnd, code.argument(1), code.constant(0xff))); }), "none, asked", "nothing is left of the only byte");
        same<std::string>(asked("x86_64", [&](Code& code) { const Varnode wide = code.temp(); code.op(MintOp::kZeroExt, wide, byte(code, code.argument(1))); return made(code, MintOp::kShrU, wide, code.constant(8)); }), "none, asked", "nor is it behind the byte");
        same<std::string>(asked("x86_64", [&](Code& code) { const Varnode wide = code.temp(); code.op(MintOp::kSignExt, wide, byte(code, code.argument(1))); return made(code, MintOp::kShrU, wide, code.constant(8)); }), "none, asked 1 in 0", "unless its sign is there");
        same<std::string>(asked("x86_64", [&](Code& code) { const Varnode out = code.temp(); code.select(out, code.elsewhere(1), code.argument(1), code.argument(3)); return out; }), "none, asked 1 in 0 3 in 0", "one of two");
        same<std::string>(asked("x86_64", [&](Code& code) {
            const u32 other = code.reserve(), out = code.reserve();
            const Varnode kept = code.reg(x86::kGpr(3));
            code.op(MintOp::kCopy, kept, code.argument(1));
            code.branch(code.elsewhere(1), other, out);
            code.enter(other); code.op(MintOp::kAdd, kept, code.argument(2), code.constant(9)); code.jump(out);
            code.enter(out);
            return kept;
        }), "none, asked 1 in 0 2 in 0", "another one on each way");
        same<std::string>(asked("x86_64", [&](Code& code) { return code.load(code.argument(1)); }), "1, asked", "an address is used by the load");
    }
    // `push %rcx` keeps the parameter, or only makes room for what a callee writes there. `popped` reads the word again.
    {
        const auto popped = [](bool given) {
            Code code("x86_64");
            code.push(code.argument(3));
            if (given) code.op(MintOp::kCopy, code.argument(0), code.sp());
            code.to(kTarget);
            code.reads(code.load(code.sp()));
            code.op(MintOp::kAdd, code.sp(), code.sp(), code.constant(8));
            code.done();
            return mask(own(code).signature.read);
        };
        same<std::string>(popped(false), "3", "a word that nobody else can reach is still there");
        same<std::string>(popped(true), "none", "a callee that gets its address can write another one");
    }
    // A variadic function saves its unnamed registers.
    {
        Code code("riscv64");
        code.op(MintOp::kSub, code.sp(), code.sp(), code.constant(64));
        for (unsigned n = 1; n < 8; ++n) code.store(code.plus(code.sp(), 8 * n), code.argument(n));
        code.reads(code.argument(0));
        code.reads(code.plus(code.sp(), 8));
        code.op(MintOp::kAdd, code.sp(), code.sp(), code.constant(64));
        code.done();
        const Own found = own(code);
        check(found.signature.variadic, "the save area is recognized");
        same<std::string>(mask(found.signature.read), "0", "only the named register is a parameter");
    }
    // x86-64 and AArch64 save the registers of the numbers, too. One of them can also wait in the frame alone.
    {
        const auto list = [](const std::string& name, const std::function<void(Code&, const std::function<void(unsigned, i64)>&, const std::function<void(unsigned, i64)>&)>& body) {
            Code code(name);
            const u64 numbers = name == "aarch64" ? arm64::kVn(0) : x86::kXmmN(0);
            code.op(MintOp::kSub, code.sp(), code.sp(), code.constant(256));
            const std::function<void(unsigned, i64)> word = [&](unsigned n, i64 at) { code.store(code.local(at), code.argument(n)); };
            const std::function<void(unsigned, i64)> number = [&](unsigned n, i64 at) { code.store(code.local(at), Varnode::reg(numbers + n * 16, 16)); };
            body(code, word, number);
            code.op(MintOp::kAdd, code.sp(), code.sp(), code.constant(256));
            code.done();
            const CalleeSignature found = own(code).signature;
            return mask(found.read) + (found.variadic ? " ..." : "");
        };
        same<std::string>(list("x86_64", [](Code& code, const auto& word, const auto& number) {
            for (unsigned n = 1; n < 6; ++n) word(n, 8 * n);
            for (unsigned n = 0; n < 8; ++n) number(n, 48 + 16 * n);
            code.reads(code.local(0));
        }), "0 ...", "the whole area of x86-64");
        same<std::string>(list("x86_64", [](Code& code, const auto& word, const auto& number) {
            word(5, 40); number(7, 160);
            code.reads(code.local(0));
        }), "0 ...", "the last register of each kind, as far apart as the area wants it");
        same<std::string>(list("x86_64", [](Code&, const auto& word, const auto& number) { word(5, 40); number(7, 144); }), "5,13", "in other places they are parameters that wait");
        same<std::string>(list("x86_64", [](Code&, const auto&, const auto& number) { number(7, 160); }), "13", "one alone does, too");
        same<std::string>(list("x86_64", [](Code& code, const auto&, const auto& number) { number(6, 144); number(7, 160); code.reads(code.local(0)); }), "0 ...", "two neighbours are an area");
        same<std::string>(list("x86_64", [](Code& code, const auto&, const auto& number) { number(6, 144); number(7, 160); code.reads(code.load(code.local(160), 16)); }), "12,13", "unless one of them is read back");
        same<std::string>(list("aarch64", [](Code& code, const auto& word, const auto& number) {
            for (unsigned n = 1; n < 8; ++n) word(n, 128 + 8 * n);
            for (unsigned n = 0; n < 8; ++n) number(n, 16 * n);
            code.reads(code.local(136));
        }), "0 ...", "the whole area of AArch64");
        same<std::string>(list("aarch64", [](Code& code, const auto& word, const auto& number) { word(7, 184); number(7, 112); code.reads(code.local(184)); }), "0 ...", "the last register of each kind has no fixed distance there");
        same<std::string>(list("aarch64", [](Code& code, const auto& word, const auto& number) {
            word(0, 8); word(1, 0);
            for (unsigned n = 2; n < 8; ++n) word(n, 128 + 8 * n);
            number(7, 112);
            code.reads(code.local(144));
        }), "0,1 ...", "the named ones wait in another place");
        same<std::string>(list("aarch64", [](Code& code, const auto& word, const auto& number) { word(7, 184); number(7, 112); code.reads(code.load(code.local(184))); }), "7,15", "one that is read back only waited");
        same<std::string>(list("aarch64", [](Code&, const auto&, const auto& number) { number(7, 112); }), "15", "and so did a number alone");
        // Windows for ARM64 passes unnamed numbers as words, so it saves only those, right below the arguments on the stack.
        same<std::string>(list("aarch64", [](Code& code, const auto& word, const auto&) { for (unsigned n = 1; n < 8; ++n) word(n, 192 + 8 * n); code.reads(code.local(200)); }), "0 ...", "the area of Windows for ARM64");
        same<std::string>(list("aarch64", [](Code&, const auto& word, const auto&) { word(7, 248); }), "7", "one register there is none");
        same<std::string>(list("aarch64", [](Code& code, const auto& word, const auto&) { word(6, 240); word(7, 248); code.reads(code.load(code.local(248))); }), "6,7", "neither are two of which the last is read back");
    }
    // Every function of Windows for x86-64 finds room for its four registers above the return address.
    {
        const auto home = [](std::initializer_list<unsigned> stored, const std::function<void(Code&)>& body) {
            Code code("windows64");
            for (unsigned n : stored) code.store(code.local(8 + 8 * n), code.argument(n));
            body(code);
            code.done();
            const CalleeSignature found = own(code).signature;
            return mask(found.read) + (found.variadic ? " ..." : "");
        };
        same<std::string>(home({0, 1, 2, 3}, [](Code&) {}), "0,1,2,3", "four that nobody reads again");
        same<std::string>(home({0, 1, 2, 3}, [](Code& code) { for (unsigned n = 0; n < 4; ++n) code.reads(code.load(code.local(8 + 8 * n))); }), "0,1,2,3", "four parameters, as they are without optimization");
        same<std::string>(home({0, 1, 2, 3}, [](Code& code) { code.reads(code.load(code.local(8))); code.reads(code.local(16)); }), "0 ...", "the address of the second one starts a list");
        same<std::string>(home({1, 2, 3}, [](Code& code) { code.reads(code.argument(0)); }), "0 ...", "three without the first are only stored for a list");
        same<std::string>(home({0, 1, 2, 3}, [](Code& code) { for (unsigned n = 0; n < 4; ++n) code.reads(code.load(code.local(8 + 8 * n))); code.reads(code.local(32)); }), "0,1,2,3", "the address of the last parameter is no list");
        same<std::string>(home({0, 1, 2, 3}, [](Code& code) { code.reads(code.load(code.local(32))); code.reads(code.local(32)); code.reads(code.local(40)); }), "0 ...", "its address and the one behind it are");
    }
    // The flags of a subtraction from the stack pointer tell nobody the address.
    {
        const auto below = [](bool kept) {
            Code code("x86_64");
            const Varnode left = code.temp(), zero = Varnode::reg(x86::kFlagZf, 1);
            code.push(code.argument(1));
            code.op(MintOp::kSub, left, code.sp(), code.constant(32));
            code.op(MintOp::kEqual, zero, left, code.constant(0));
            code.op(MintOp::kCopy, code.sp(), left);
            if (kept) code.reads(left);
            code.to(kSecond);
            code.reads(code.load(code.local(32)));
            code.reads(zero);
            code.op(MintOp::kAdd, code.sp(), code.sp(), code.constant(40));
            code.done();
            return mask(own(code).signature.read);
        };
        same<std::string>(below(false), "1", "a parameter that waits above it is still there");
        same<std::string>(below(true), "none", "an address that is kept is another matter");
    }
    // 32-bit x86 moves what it got to another register for a function that nobody knows yet.
    {
        const auto moved = [](bool put) {
            Code code("x86_32");
            code.op(MintOp::kCopy, ia32(1), ia32(2));
            if (put) code.put(ia32(2));
            code.to(kTarget);
            code.done();
            const Shown shown = infer(code);
            return inputs(shown) + " from " + mask(own(shown.ir).signature.read);
        };
        same<std::string>(moved(false), "ecx from 1", "nobody else reads it there");
        same<std::string>(moved(true), "edx ecx from 1", "the same with a value of its own next to it");
    }
    // C wants a name in front of the ellipsis, also where the body has no use for it.
    {
        Code code("riscv64");
        code.op(MintOp::kSub, code.sp(), code.sp(), code.constant(64));
        for (unsigned n = 1; n < 8; ++n) code.store(code.plus(code.sp(), 8 * n), code.argument(n));
        code.reads(code.plus(code.sp(), 8));
        code.op(MintOp::kAdd, code.sp(), code.sp(), code.constant(64));
        code.done();
        const CalleeSignature found = own(code).signature;
        same<std::string>(mask(found.read) + (found.variadic ? " variadic" : ""), "0 variadic", "a parameter that nobody reads");
    }
    // What an instruction without a model leaves in the frame pointer is no other address of the stack.
    {
        const auto framed = [](bool lost) {
            Code code("riscv64");
            const Varnode frame = code.reg(riscv::kXn(8));
            const u32 odd = code.reserve(), out = code.reserve();
            code.op(MintOp::kCopy, frame, code.sp());
            code.branch(code.elsewhere(1), odd, out);
            code.enter(odd);
            if (lost) code.op(MintOp::kIntrinsic); else code.op(MintOp::kCopy, frame, code.elsewhere());
            code.jump(out);
            code.enter(out); code.reads(code.load(code.plus(frame, 0)));
            code.done();
            return own(code).evidence.stackKept;
        };
        check(!framed(true), "the frame pointer is still the frame pointer");
        check(framed(false), "another value there hides what is read");
    }
}

/// An atomic instruction reads its address and its values also when nobody wants the number that it returns (BLK-98).
void atomicOperands() {
    const auto read = [](const std::string& name, MintOp operation, bool result) {
        Code code(name);
        const Varnode before = code.temp();
        code.op(operation, before, code.plus(code.argument(1), 8), operation == MintOp::kAtomicLoad ? Varnode{} : code.argument(2));
        if (operation == MintOp::kAtomicCompareExchange) code.third(code.argument(0));
        if (result) code.reads(before);
        code.done();
        return mask(own(code).signature.read);
    };
    for (const std::string name : {"aarch64", "x86_64", "windows64", "riscv64", "arm32"}) for (const bool result : {false, true}) {
        const std::string which = name + (result ? " with a reader of the result" : "");
        for (const MintOp operation : {MintOp::kAtomicAdd, MintOp::kAtomicExchange, MintOp::kAtomicOr, MintOp::kAtomicMinS})
            same<std::string>(read(name, operation, result), "1,2", "address and value of an atomic instruction, " + which);
        same<std::string>(read(name, MintOp::kAtomicLoad, result), "1", "the address of an atomic load, " + which);
        same<std::string>(read(name, MintOp::kAtomicCompareExchange, result), "0,1,2", "both values of a comparison, " + which);
    }
}

/// Several calls can get a value that nothing else reads. One of them does, so what it comes from is read (BLK-97).
void sharedValues() {
    // `prepare` fills the first argument. Then each way calls, or only one of them.
    const auto ways = [](const std::string& name, const std::function<void(Code&)>& prepare, Address other = kSecond, bool named = false) {
        Code code(name);
        const u32 first = code.reserve(), second = code.reserve(), out = code.reserve();
        const Varnode condition = code.elsewhere(1);
        prepare(code);
        code.branch(condition, first, second);
        code.enter(first); code.to(kTarget); code.jump(out);
        code.enter(second); if (other != 0) code.to(other); else code.put({0}); code.jump(out);
        code.enter(out); if (named) code.reads(code.argument(0)); code.done();
        return code;
    };
    const auto sum = [](Code& code) { code.op(MintOp::kAdd, code.argument(0), code.argument(0), code.argument(1)); };
    const auto moved = [](Code& code) { code.op(MintOp::kCopy, code.argument(0), code.argument(1)); };
    const auto narrow = [](Code& code) { code.op(MintOp::kSignExt, code.argument(0), Varnode::reg(code.argument(0).offset, 2)); };
    for (const std::string name : {"aarch64", "x86_64", "windows64", "riscv64", "arm32"}) {
        same<std::string>(readBy(ways(name, sum)), "0,1", "the sum that both ways need, " + name);
        same<std::string>(readBy(ways(name, moved)), "1", "a value that is only moved, " + name);
        same<std::string>(readBy(ways(name, narrow)), "0", "a value that is only extended, " + name);
        same<std::string>(readBy(ways(name, sum, 0)), "0,1", "one way goes past all calls, " + name);
        same<std::string>(readBy(ways(name, sum, kTarget), "reads"), "0,1", "both callees are known and read it, " + name);
        same<std::string>(readBy(ways(name, sum, kTarget), "reads nothing"), "none", "both callees are known and take nothing, " + name);
        same<std::string>(readBy(ways(name, [](Code&) {})), "none", "nothing is computed for them, " + name);
    }
    // One call behind the other. What the first one destroys does not reach the second.
    Code code("aarch64");
    code.op(MintOp::kAdd, code.argument(0), code.argument(0), code.argument(1));
    code.to(kSecond); code.to(kTarget); code.done();
    same<std::string>(readBy(code, "reads nothing"), "0,1", "the call right behind it gets the value");
}

void numberRegisters() {
    const std::string hard = "aapcs32-vfp";
    // What a body reads of them, and how wide it is. In the base convention the same registers are looked at.
    for (const std::string& convention : {hard, std::string{}}) {
        const auto used = [&](const std::function<void(Code&)>& body) {
            Code code("arm32");
            body(code);
            code.done();
            const CalleeSignature found = own(code, convention).signature;
            return names(found.parts) + (found.keeps ? " kept" : "");
        };
        const auto frame = [&](const std::function<void(Code&)>& body) {
            return used([&](Code& code) {
                code.op(MintOp::kSub, code.sp(), code.sp(), code.constant(16));
                body(code);
                code.op(MintOp::kAdd, code.sp(), code.sp(), code.constant(16));
            });
        };
        same<std::string>(used([](Code& code) { code.reads(s(1)); }), "s1", "four bytes are a float");
        same<std::string>(used([](Code& code) { code.reads(d(1)); }), "d1", "eight are a double");
        same<std::string>(used([](Code& code) { code.reads(q(1)); }), "q1", "a whole register is a vector");
        same<std::string>(used([](Code& code) { code.reads(s(0)); code.reads(s(1)); code.reads(s(6)); }), "s0 s1 s6", "neighbours stay apart when they are read apart");
        same<std::string>(used([](Code& code) { code.reads(s(2)); code.reads(d(1)); }), "d1", "the lower half of a double can be read alone, too");
        same<std::string>(used([](Code& code) { const Varnode sum = code.temp(16); code.lanes(MintOp::kVectorAdd, sum, 4, q(0), q(2)); code.reads(sum); }), "q0 q2", "the lanes of a sum come together");
        same<std::string>(used([](Code& code) {
            const Varnode sum = code.temp(16), lane = code.temp(4);
            code.lanes(MintOp::kVectorAdd, sum, 4, q(0), q(2));
            code.lanes(MintOp::kVectorExtract, lane, 4, sum, code.constant(1, 1));
            code.reads(lane);
        }), "s1 s9", "but only the lane that is used");
        same<std::string>(used([](Code& code) { const Varnode upper = code.temp(8), low = code.temp(4); code.op(MintOp::kShrU, upper, d(1), code.constant(32, 1)); code.op(MintOp::kTrunc, low, upper); code.reads(low); }), "s3", "the upper half of a register is another float");
        same<std::string>(used([](Code& code) { const Varnode both = code.temp(8); code.op(MintOp::kCopy, both, d(0)); code.op(MintOp::kCopy, d(3), both); code.reads(s(7)); }), "s1", "a float that was moved with its neighbour");
        same<std::string>(used([](Code& code) { const Varnode lane = code.temp(8); code.lanes(MintOp::kVectorExtract, lane, 8, q(1), code.constant(1, 1)); code.reads(lane); }), "d3", "the upper half of a vector register is a double");
        same<std::string>(used([](Code& code) {
            const u32 other = code.reserve(), out = code.reserve();
            code.branch(code.elsewhere(1), other, out);
            code.enter(other); code.op(MintOp::kCopy, d(0), d(1)); code.jump(out);
            code.enter(out); code.reads(d(0));
        }), "d0 d1", "one of two on each way");
        same<std::string>(used([](Code& code) { code.op(MintOp::kCopy, s(1), code.elsewhere(4)); code.reads(d(0)); }), "s0", "one half of it is new");
        same<std::string>(used([](Code& code) {
            const u32 other = code.reserve(), out = code.reserve();
            code.reads(s(0));
            code.branch(code.elsewhere(1), other, out);
            code.enter(other); code.put(s(2)); code.reads(s(2)); code.jump(out);
            code.enter(out); code.put(s(0)); code.to(kTarget);
        }), "s0", "a call can get another part from the caller on one way only, and the callee says whether it reads that");
        const auto left = [&](bool direct) {
            return used([direct](Code& code) {
                const u32 other = code.reserve(), out = code.reserve();
                code.branch(code.elsewhere(1), other, out);
                code.enter(other); code.put(s(2)); code.jump(out);
                code.enter(out); code.put(s(0));
                if (direct) code.to(kTarget, {q(0)}); else code.toComputed({q(0)});
            });
        };
        same<std::string>(left(true), "none", "also when it is known to get the register");
        same<std::string>(left(false), "s2", "nobody says it for a call through a pointer");
        same<std::string>(used([](Code& code) { code.put(d(0)); code.reads(d(0)); }), "none", "a number of its own is no argument");
        same<std::string>(used([](Code& code) { code.reads(d(8)); }), "none", "the caller keeps d8 for itself");
        same<std::string>(frame([](Code& code) { code.store(code.plus(code.sp(), 4), s(2)); code.reads(code.load(code.plus(code.sp(), 4), 4)); }), "s2 kept", "read back from the frame");
        same<std::string>(frame([](Code& code) { code.store(code.plus(code.sp(), 4), s(2)); code.reads(code.load(code.plus(code.sp(), 4), 4)); code.reads(s(4)); }), "s2 s4", "unoptimized code puts all of them there");
        same<std::string>(frame([](Code& code) { code.store(code.plus(code.sp(), 0), d(2)); code.reads(code.load(code.plus(code.sp(), 0), 8)); code.reads(code.argument(1)); }), "d2", "and the integers");
        // setjmp() stores the registers that belong to the caller. Among them the others are no arguments.
        same<std::string>(used([](Code& code) { for (unsigned n = 8; n < 16; ++n) code.store(code.plus(code.argument(0), n * 8), d(n)); }), "none", "registers that are saved for the caller");
        same<std::string>(used([](Code& code) { for (unsigned n = 0; n < 16; ++n) code.store(code.plus(code.argument(0), n * 8), d(n)); }), "none", "also when it saves all that there are");
        same<std::string>(used([](Code& code) {
            for (unsigned n = 8; n < 16; ++n) code.store(code.plus(code.argument(0), n * 8), d(n));
            const Varnode upper = code.temp(8);
            code.op(MintOp::kShrU, upper, d(1), code.constant(32, 1));
            code.store(code.argument(0), upper);
        }), "s3", "but a value that is computed from one is not saved");
    }
    // A number that comes back is an argument as well.
    const auto back = [&](const std::function<void(Code&)>& body) {
        Code code("arm32");
        body(code);
        code.done();
        return names(own(code, hard).signature.parts);
    };
    same<std::string>(back([](Code& code) { code.op(MintOp::kCopy, s(0), s(1)); }), "s1", "one that is moved to the place of the result");
    same<std::string>(back([](Code& code) { code.op(MintOp::kCopy, d(0), d(1)); }), "d1", "with its width");
    // What a call gets of them, in registers that the body names.
    const auto handed = [&](const std::function<void(Code&)>& body) {
        Code code("arm32");
        body(code);
        code.to(kTarget); code.done();
        std::string out;
        for (const auto& item : own(code, hard).handedParts) if (item.target == kTarget) out += (out.empty() ? "" : ", ") + std::to_string(item.from) + " in " + std::to_string(item.to);
        return out.empty() ? "nothing" : out;
    };
    same<std::string>(handed([](Code&) {}), "nothing", "the others are passed as they are");
    same<std::string>(handed([](Code& code) { code.reads(s(0)); }), "0 in 0, 1 in 1, 2 in 2, 3 in 3", "nothing has moved");
    same<std::string>(handed([](Code& code) { code.op(MintOp::kCopy, s(0), s(1)); }), "1 in 0, 1 in 1, 2 in 2, 3 in 3", "a moved float, and its neighbours in the same register");
    same<std::string>(handed([](Code& code) { code.op(MintOp::kCopy, q(0), q(1)); code.put(q(1)); }), "4 in 0, 5 in 1, 6 in 2, 7 in 3", "a whole register");
    same<std::string>(handed([](Code& code) { const Varnode lane = code.temp(8); code.lanes(MintOp::kVectorExtract, lane, 8, q(1), code.constant(1, 1)); code.op(MintOp::kCopy, d(0), lane); code.put(q(1)); }), "2 in 2, 3 in 3, 6 in 0, 7 in 1", "its upper half");
    same<std::string>(handed([](Code& code) { const Varnode kept = code.temp(4); code.op(MintOp::kCopy, kept, s(0)); code.op(MintOp::kCopy, s(0), s(1)); code.op(MintOp::kCopy, s(1), kept); }), "0 in 1, 1 in 0, 2 in 2, 3 in 3", "two that change places");
    same<std::string>(handed([](Code& code) { code.put(q(0)); }), "nothing", "a value of its own");
    same<std::string>(handed([](Code& code) {
        const u32 other = code.reserve(), out = code.reserve();
        code.branch(code.elsewhere(1), other, out);
        code.enter(other); code.op(MintOp::kCopy, d(0), d(2)); code.jump(out);
        code.enter(out); code.op(MintOp::kUndefined, q(1));
    }), "0 in 0, 1 in 1, 2 in 2, 3 in 3, 4 in 0, 5 in 1", "one way moves a number there, the other leaves the old one");
    same<std::string>(handed([](Code& code) {
        const u32 other = code.reserve(), out = code.reserve();
        code.branch(code.elsewhere(1), other, out);
        code.enter(other); code.op(MintOp::kCopy, d(0), d(2)); code.jump(out);
        code.enter(out); code.reads(s(0)); code.op(MintOp::kUndefined, q(1));
    }), "0 in 0, 1 in 1, 2 in 2, 3 in 3, 4 in 0, 5 in 1", "also when the function reads it behind both");
    same<std::string>(handed([](Code& code) {
        const u32 other = code.reserve(), out = code.reserve();
        code.branch(code.elsewhere(1), other, out);
        code.enter(other); code.op(MintOp::kCopy, q(1), q(0)); code.jump(out);
        code.enter(out);
    }), "0 in 0, 0 in 4, 1 in 1, 1 in 5, 2 in 2, 2 in 6, 3 in 3, 3 in 7", "one way moves it to a register that nothing else names");
    same<std::string>(handed([](Code& code) {
        code.op(MintOp::kSub, code.sp(), code.sp(), code.constant(16));
        code.store(code.plus(code.sp(), 8), d(1));
        code.to(kSecond);
        const Varnode again = code.load(code.plus(code.sp(), 8), 8);
        code.put(q(0));
        code.op(MintOp::kCopy, d(0), again);
        code.op(MintOp::kAdd, code.sp(), code.sp(), code.constant(16));
    }), "2 in 0, 3 in 1", "one that waited in the frame");
    {
        Code code("arm32");
        code.reads(s(0));
        code.toComputed(); code.done();
        check(own(code, hard).handedParts.empty(), "a call through a pointer names nobody who could be asked");
        same<std::string>(mask(infer(code).facts.own.open) + " " + mask(infer(code, {}, hard).facts.own.open), "0,1,2,3 0,1,2,3,4,5,6,7", "it gets numbers in registers only where the file says so");
    }
    // Answers for a chain of functions, part by part.
    std::map<Address, SignatureFacts> program;
    const auto facts = [&](Address address) { const auto found = program.find(address); return found == program.end() ? SignatureFacts{} : found->second; };
    const auto known = [](const std::string& names) { SignatureFacts out; out.own = takes(names); out.packed = true; return out; };
    const auto first = [&] { const CalleeSignature found = resolveCalleeSignature(1, facts); return names(found.parts) + " in " + mask(found.read) + " open " + mask(found.open); };
    program[1] = known("s0"); program[1].passed = {{2, 0b110000}};
    program[2] = known("s1 d3");
    same<std::string>(first(), "s0 s1 d3 in 4,5 open none", "registers that are passed as they are");
    program[1].passed = {{2, 0b010000}};
    same<std::string>(first(), "s0 s1 in 4 open none", "only the first of them");
    program[1].passed = {}; program[1].handedParts = {{2, 4, 6}, {2, 5, 7}};
    same<std::string>(first(), "s0 d2 in 4,5 open none", "a double that was moved");
    program[1].handedParts = {{2, 5, 7}};
    same<std::string>(first(), "s0 d2 in 4,5 open none", "half of a double stands for all of it");
    program[1].handedParts = {{2, 8, 1}};
    same<std::string>(first(), "s0 s8 in 4,6 open none", "a float");
    program[2] = known("q0");
    same<std::string>(first(), "s0 q2 in 4,6 open none", "a quarter of a vector");
    program[1].handedParts = {{2, 9, 1}};
    same<std::string>(first(), "s0 q2 in 4,6 open none", "whichever it is");
    program[1].handedParts = {{2, 0, 1}, {2, 1, 0}}; program[2] = known("s0"); program[2].handedParts = {{1, 0, 2}, {1, 1, 0}};
    same<std::string>(first(), "s0 s1 in 4 open none", "a circle of functions ends");
    program[2] = SignatureFacts{}; program[1].handedParts = {{2, 5, 0}}; program[1].passed = {{2, 0b1000000}};
    same<std::string>(first(), "s0 in 4 open 5,6", "a function nobody looked at can read them");
    program[2].own.foreign = true;
    same<std::string>(first(), "s0 in 4 open none", "one of another file has no registers of its own");
    program[2] = SignatureFacts{}; program[1].handedParts = {}; program[1].passed = {{2, 0b1000000, 0, 0, 0, true}};
    same<std::string>(first(), "s0 in 4 open none", "a number that waited while another function ran says nothing there");
    program[2] = known("s8");
    same<std::string>(first(), "s0 s8 in 4,6 open none", "but it is an argument of a function that reads it");
    program.clear();
    for (Address n = 1; n < 200; ++n) { program[n] = known(""); program[n].handedParts = {{n + 1, 3, 3}}; }
    same<std::string>(first(), "none in none open 4", "a chain without end stays open");
    // As parameters. C counts them in the order in which the convention gives them their places, so one that nobody reads is shown too.
    const auto shown = [&](const std::string& names, const std::string& convention, u32 integers = 0) {
        Code code("arm32");
        code.put({0});
        code.to(kTarget); code.done();
        return text(infer(code, takes(names, integers | 1), convention).last);
    };
    same<std::string>(shown("s0", hard), "(uint32_t, float)", "a float");
    same<std::string>(shown("d0", hard), "(uint32_t, double)", "a double");
    same<std::string>(shown("q0", hard), "(uint32_t, __uint128_t)", "a vector");
    same<std::string>(shown("s0 s1 d1", hard), "(uint32_t, float, float, double)", "each at its place");
    same<std::string>(shown("s0 d1", hard), "(uint32_t, float, double)", "a double leaves a place for a float free");
    same<std::string>(shown("d0 s2 d2 s3", hard), "(uint32_t, double, float, float, double)", "which later ones fill");
    same<std::string>(shown("s1", hard), "(uint32_t, float, float)", "a float that nobody reads in front of it");
    same<std::string>(shown("d2", hard), "(uint32_t, double, double, double)", "or two of the same width");
    same<std::string>(shown("s0 q1", hard), "(uint32_t, float, __uint128_t)", "a vector has a place of its own");
    same<std::string>(shown("s4 s5 s6 s7", hard), "(uint32_t, float, float, float, float, float, float, float, float)", "a declared function can have parameters it does not read");
    // The compiler itself passes nothing that nobody reads. So a free place in front says that a value is wider.
    same<std::string>(shown("s0 s4 s5 s6 s7", ""), "(uint32_t, float, __uint128_t)", "four floats would lie next to the first one");
    same<std::string>(shown("s0 s5", ""), "(uint32_t, float, __uint128_t)", "one lane of a vector");
    same<std::string>(shown("d0 d3", ""), "(uint32_t, double, __uint128_t)", "or its upper half");
    same<std::string>(shown("s0 s1 s2 s3", ""), "(uint32_t, float, float, float, float)", "without a free place they can be four floats");
    same<std::string>(shown("s1", ""), "(uint32_t, double)", "the upper half of a double, as its sign needs it");
    same<std::string>(shown("s0 s3", ""), "(uint32_t, float, double)", "behind a float");
    same<std::string>(shown("s0 s2", ""), "(uint32_t, float, double)", "or its lower half");
    same<std::string>(shown("s0 d1 s1", ""), "(uint32_t, float, float, double)", "a later float fills the place");
    same<std::string>(shown("s7", ""), "(uint32_t, float, float, float, float, float, float, float, float)", "nothing explains this one, so it is shown as in a declared function");
    // The header. A number that stays where it came is one when the function returns it.
    const auto header = [](ResultKind kind, const std::string& convention, const std::string& names = {}) {
        Code code("arm32");
        code.done();
        IrFunction ir = code.code();
        CalleeSignature own = takes(names);
        own.passedBack = 0b10001;
        CallSignatureOptions options;
        options.convention = convention;
        options.callees = [&](Address target) { return target == kEntry ? own : CalleeSignature{}; };
        options.results = [&](Address) { return kind; };
        const CallSignatures all = inferCallSignatures(&ir, options);
        return text(all.own ? &*all.own : nullptr);
    };
    for (const std::string& convention : {hard, std::string{}}) {
        same<std::string>(header(ResultKind::kFloat, convention), "(float)", "a float that comes back");
        same<std::string>(header(ResultKind::kDouble, convention), "(double)", "a double");
        same<std::string>(header(ResultKind::kVector, convention), "(__uint128_t)", "a vector");
        same<std::string>(header(ResultKind::kDouble, convention, "s2"), "(double, float)", "in front of another number");
        same<std::string>(header(ResultKind::kInteger, convention), "(uint32_t)", "an integer comes back in its own register");
        same<std::string>(header(ResultKind::kNone, convention), "()", "a function without a result hands nothing back");
    }
    {
        Code code("arm32");
        code.put({0}); code.put(d(0)); code.put(s(2));
        code.to(kTarget); code.done();
        same<std::string>(inputs(infer(code, takes("d0 s2", 1), hard)), "r0 q0", "the call gets the register that both lie in");
        same<std::string>(inputs(infer(code, takes("d0 s2", 1))), "r0 q0", "in the convention of the compiler, too");
        same<std::string>(infer(code, takes("d0 s2", 1)).last->prototype.callingConvention, hard, "which is named");
        same<std::string>(infer(code, reads(1)).last->prototype.callingConvention, "aapcs32", "where a callee uses it");
        same<std::string>(text(infer(code, reads(1)).last), "(uint32_t)", "a callee without numbers gets none");
        same<std::string>(text(infer(code, variadic(takes("d0", 1))).last), "(uint32_t |) perhaps more", "neither does one with a list of arguments");
    }
}

/// What a format says about the arguments behind it.
void formatTexts() {
    // "4" is a word of four bytes, "8" one of eight, "d" a double, and "s" an address of a text.
    const auto asked = [](const std::string& text, u8 word = 8, bool windows = false, bool scans = false) {
        const auto found = formatArguments('"' + text + '"', word, windows, scans);
        if (!found) return std::string("unknown");
        std::string out;
        for (size_t n = 0; n < found->parameters.size(); ++n) {
            const UserParameter& parameter = found->parameters[n];
            check(parameter.unnamed && !parameter.vector && parameter.name.empty(), "it stands behind the ellipsis");
            const bool text = std::count(found->texts.begin(), found->texts.end(), n) != 0;
            check(!text || parameter.type == (word == 8 ? "uint64_t" : "uint32_t"), "a text comes as its address");
            out += text ? "s" : parameter.type == "double" ? "d" : parameter.type == "uint64_t" ? "8" : parameter.type == "uint32_t" ? "4" : "?";
        }
        return out.empty() ? std::string("none") : out;
    };
    for (const char* text : {"", "plain", "100%%", "%m", "\\n\\\""}) same<std::string>(asked(text), "none", std::string("nothing follows ") + text);
    same<std::string>(asked("%d %i %u %x %X %o %c %hd %hhu"), "444444444", "what C widens to an int");
    same<std::string>(asked("%s and %p, %n"), "s88", "addresses");
    same<std::string>(asked("%s and %p, %n", 4), "s44", "addresses of 32 bits");
    same<std::string>(asked("%ls %S"), "88", "a text of wide characters is not shown as one");
    same<std::string>(asked("%f %F %e %E %g %G %a %A %lf"), "ddddddddd", "a float comes as a double");
    same<std::string>(asked("%lld %llu %jd %qd"), "8888", "eight bytes everywhere");
    same<std::string>(asked("%lld %llu %jd", 4), "888", "also on 32 bits");
    same<std::string>(asked("%ld %zu %td"), "888", "as wide as a word");
    same<std::string>(asked("%ld %zu %td", 4), "444", "as wide as a word of 32 bits");
    same<std::string>(asked("%ld %zu %lld %I64d %I32d", 8, true), "48884", "Windows keeps a long at four bytes");
    same<std::string>(asked("%*d %-*.*f %.*s %-08.3lx"), "4444d4s8", "a width or a precision can be an argument");
    same<std::string>(asked("%+5.2f%% of % d and %#x or %'d"), "d444", "signs in front of a conversion");
    same<std::string>(asked("\\033[0;3%sm"), "s", "a text with a color");
    for (const char* text : {"%", "%5", "%l", "%y", "%1$s", "%2$*1$d", "%Lf", "%d %", "%k%d"}) same<std::string>(asked(text), "unknown", std::string("nobody knows what follows ") + text);
    same<std::string>(asked("%d %s %lf %c %[a-z] %[^]]%[]x]%n", 8, false, true), "88888888", "what is read goes to addresses");
    same<std::string>(asked("%*d %hhd %*[0-9]%x", 4, false, true), "44", "and what is skipped goes nowhere");
    same<std::string>(asked("%[^]%d]%[]%s]", 8, false, true), "88", "what stands in a set is no conversion");
    same<std::string>(asked("%Lf", 8, false, true), "8", "a long double has an address like everything else");
    for (const char* text : {"%[a-z", "%[]", "%m", "%ms"}) same<std::string>(asked(text, 8, false, true), "unknown", std::string("nobody knows what is read by ") + text);
    for (const char* text : {"", "\"", "%d", "\"%d", "\"%d\" /* and 5 more characters */", "u\"%d\""})
        check(!formatArguments(text, 8, false, false), std::string("this is no whole text of bytes: ") + text);
    check(scansText("sscanf") && scansText("fscanf") && scansText("scanf") && !scansText("printf") && !scansText("snprintf") && !scansText(""), "functions that read a text");
}

/// Where a call of a function with a format finds its arguments.
MemoryContract printing(u8 arguments = 1, const char* symbol = "printf") {
    MemoryContract contract;
    contract.set = "test"; contract.symbol = symbol; contract.arguments = arguments; contract.variadic = true;
    return contract;
}
std::string places(const std::string& name, const std::string& literal, const MemoryContract& contract = printing(), bool onStack = false, const std::string& convention = {}) {
    const Abi& target = abi(name);
    ArgumentLayout layout = argumentLayout(target.arch, target.windows, convention);
    layout.unnamedOnStack = onStack;
    const auto model = formatCall(contract, literal.empty() ? nullptr : &literal, layout, target.arch, ByteOrder::kLittle);
    if (!model) return "unknown";
    std::string out;
    for (const AbiValue& parameter : model->parameters) for (const AbiStoragePiece& piece : parameter.pieces)
        out += (out.empty() ? "" : " ") + (piece.storage.valid() ? registerName(target.arch, piece.storage.offset, piece.storage.size) : "+" + std::to_string(piece.stackOffset));
    return out;
}
void formatCalls() {
    same<std::string>(places("aarch64", {}), "x0", "without a text only the named arguments are known");
    same<std::string>(places("aarch64", "\"%d %f %s\""), "x0 x1 q0 x2", "every kind has registers of its own");
    same<std::string>(places("aarch64", "\"%d %f %s\"", printing(), true), "x0 +0 +8 +16", "Apple passes them on the stack");
    same<std::string>(places("aarch64", "\"%d%d%d%d%d%d%d%d%f\""), "x0 x1 x2 x3 x4 x5 x6 x7 +0 q0", "behind the last register the stack follows");
    same<std::string>(places("riscv64", "\"%d %f %s\""), "a0 a1 a2 a3", "RISC-V has no register of the other kind for them");
    same<std::string>(places("arm32", "\"%d %lld %d\""), "r0 r1 r2 r3 +0", "an even register starts eight bytes");
    same<std::string>(places("arm32", "\"%lld\""), "r0 r2 r3", "and one is left out for that");
    same<std::string>(places("arm32", "\"%f\"", printing(), false, "aapcs32-vfp"), "r0 r2 r3", "a variadic call uses no floating-point registers");
    same<std::string>(places("x86_32", "\"%d %lld %f\""), "+4 +8 +12 +16 +20 +24", "32-bit x86 has everything on the stack");
    same<std::string>(places("x86_64", "\"%d %f\"", printing(3, "snprintf")), "rdi rsi rdx rcx xmm0", "the format is the last named argument");
    same<std::string>(places("aarch64", "\"%d %f\"", printing(2, "sscanf")), "x0 x1 x2 x3", "a function that reads gets addresses");
    same<std::string>(places("aarch64", "\"%y\""), "unknown", "a format that nobody knows");
    MemoryContract plain = printing();
    plain.variadic = false;
    same<std::string>(places("aarch64", "\"%d\"", plain) + " " + places("aarch64", "\"%d\"", printing(0)), "unknown unknown", "a function without an ellipsis has no format");
}

/// A parameter that only goes to such a call is one because the format asks for it.
void formattedParameters() {
    static const std::map<Address, std::string> texts = {
        {0x5000, "\"%d %d\""}, {0x5010, "\"%x %u\""}, {0x5020, "\"%d %s\""}, {0x5030, "\"nothing\""}, {0x5040, "\"%f\""}, {0x5050, "\"%d %d %d %d %d %d %d %d\""}, {0x5060, "\"%lld\""}, {0x5070, "\"%c\""}};
    const auto known = [](const std::string& name, bool onStack = false) {
        FormatCalls formats;
        formats.unnamedOnStack = onStack;
        formats.arguments = [name, onStack](Address target, const Address* format) -> std::optional<AbiModel> {
            const Abi& machine = abi(name);
            const auto text = format != nullptr ? texts.find(*format) : texts.end();
            if (target != kTarget || (format != nullptr && text == texts.end())) return std::nullopt;
            ArgumentLayout layout = argumentLayout(machine.arch, machine.windows, {});
            layout.unnamedOnStack = onStack;
            return formatCall(printing(), format != nullptr ? &text->second : nullptr, layout, machine.arch, ByteOrder::kLittle);
        };
        formats.fixedWord = [](Address address, u8, u64* value) { *value = 0x5000; return address == 0x6000; };
        return formats;
    };
    const auto found = [&](const std::string& name, const std::function<void(Code&)>& body, bool onStack = false) {
        Code code(name);
        body(code);
        code.done();
        const CalleeSignature one = own(code, {}, known(name, onStack)).signature;
        return mask(one.read) + " open " + mask(one.open);
    };
    const auto print = [](Code& code, Varnode format) { code.op(MintOp::kCopy, code.argument(0), format); code.to(kTarget); };
    same<std::string>(found("aarch64", [&](Code& code) { print(code, code.constant(0x5000)); }), "1,2 open none", "two integers are asked for");
    same<std::string>(found("aarch64", [&](Code& code) { print(code, code.constant(0x5030)); }), "none open none", "a plain text asks for nothing");
    same<std::string>(found("aarch64", [&](Code& code) { print(code, code.constant(0x7777)); }), "none open 5,6,7", "an unknown text can ask for anything");
    same<std::string>(found("aarch64", [&](Code& code) { print(code, code.elsewhere()); }), "none open 5,6,7", "so can one that is not known here");
    same<std::string>(found("aarch64", [&](Code& code) { code.to(kTarget); }), "none open 5,6,7", "or one that the caller passes");
    same<std::string>(found("aarch64", [&](Code& code) { print(code, code.constant(0x5040)); }), "8 open none", "a double comes in its own register");
    same<std::string>(found("aarch64", [&](Code& code) { print(code, code.constant(0x5050)); }), "none open 5,6,7", "the last one lies on the stack, where nothing was stored");
    same<std::string>(found("aarch64", [&](Code& code) { code.put({1}); print(code, code.constant(0x5000)); }), "2 open none", "a value of the function itself is no parameter");
    same<std::string>(found("aarch64", [&](Code& code) { code.op(MintOp::kAdd, code.argument(1), code.argument(4), code.constant(1)); print(code, code.constant(0x5000)); }), "2,4 open none", "a value computed from one is a use of it");
    same<std::string>(found("aarch64", [&](Code& code) { print(code, code.load(code.constant(0x6000))); }), "1,2 open none", "the address can lie in memory that nobody writes");
    const auto chosen = [&](Address one, Address other) {
        return found("aarch64", [&](Code& code) { const Varnode text = code.temp(); code.select(text, code.elsewhere(1), code.constant(one), code.constant(other)); print(code, text); });
    };
    same<std::string>(chosen(0x5000, 0x5010), "1,2 open none", "two texts that ask for the same");
    same<std::string>(chosen(0x5000, 0x5030), "none open 5,6,7", "two texts that do not");
    same<std::string>(found("aarch64", [&](Code& code) {
        const u32 other = code.reserve(), out = code.reserve(), start = code.reserve();
        code.branch(code.elsewhere(1), start, other);
        code.enter(start); code.op(MintOp::kCopy, code.argument(0), code.constant(0x5000)); code.jump(out);
        code.enter(other); code.op(MintOp::kCopy, code.argument(0), code.constant(0x5000)); code.put({1}); code.jump(out);
        code.enter(out); code.to(kTarget);
    }), "1,2 open none", "one way passes the parameter on, the other a value of its own");
    same<std::string>(found("aarch64", [&](Code& code) {
        const u32 other = code.reserve(), out = code.reserve();
        code.branch(code.elsewhere(1), other, out);
        code.enter(other); code.op(MintOp::kAdd, code.argument(1), code.argument(4), code.constant(1)); code.jump(out);
        code.enter(out); print(code, code.constant(0x5000));
    }), "1,2,4 open none", "and what the other way writes there can come from another parameter");
    same<std::string>(found("aarch64", [&](Code& code) {
        const u32 other = code.reserve(), out = code.reserve();
        code.branch(code.elsewhere(1), other, out);
        code.enter(other); code.op(MintOp::kCopy, code.argument(0), code.constant(0x5000)); code.jump(out);
        code.enter(out); code.to(kTarget);
    }), "none open 5,6,7", "a text that only one way names");
    // 32-bit x86 and Apple: the words in front of the call.
    const auto pushed = [](i64 room, const std::function<void(Code&)>& body) {
        return [=](Code& code) {
            code.op(MintOp::kSub, code.sp(), code.sp(), code.constant(static_cast<u64>(room)));
            body(code);
            code.to(kTarget);
            code.op(MintOp::kAdd, code.sp(), code.sp(), code.constant(static_cast<u64>(room)));
        };
    };
    const auto stackWords = [&](const std::string& name, const std::function<void(Code&)>& body, bool onStack = false) {
        Code code(name);
        body(code);
        code.done();
        const CalleeSignature one = own(code, {}, known(name, onStack)).signature;
        return mask(one.read) + " and " + std::to_string(one.stackWords) + " words";
    };
    same<std::string>(stackWords("aarch64", pushed(32, [](Code& code) {
        code.op(MintOp::kCopy, code.argument(0), code.constant(0x5000)); code.store(code.plus(code.sp(), 0), code.argument(3)); code.store(code.plus(code.sp(), 8), code.argument(4)); }), true), "3,4 and 0 words", "Apple: what is stored for the format is passed");
    same<std::string>(stackWords("aarch64", pushed(32, [](Code& code) {
        code.op(MintOp::kCopy, code.argument(0), code.constant(0x5000)); code.store(code.plus(code.sp(), 0), code.argument(3)); }), true), "3 and 0 words", "a value that is only stored is used, too");
    same<std::string>(found("aarch64", pushed(32, [](Code& code) {
        code.op(MintOp::kCopy, code.argument(0), code.constant(0x5000)); code.store(code.plus(code.sp(), 0), code.elsewhere()); }), true), "none open 5,6,7", "a word that is missing leaves the call open");
    // The word is eight bytes, and every way to the call has to store all of it. Storing a parameter is a use of it, whatever the format says.
    const auto word = [&](const std::function<void(Code&)>& body) {
        return found("aarch64", pushed(32, [&](Code& code) { body(code); code.op(MintOp::kCopy, code.argument(0), code.constant(0x5060)); }), true);
    };
    const auto low = [](const Code& code, unsigned n) { return Varnode::reg(code.argument(n).offset, 4); };
    same<std::string>(word([](Code& code) { code.store(code.sp(), code.argument(3)); }), "3 open none", "the word for the format");
    same<std::string>(word([](Code& code) { code.store(code.sp(), code.argument(3)); code.to(kSecond); }), "3 open 5,6,7", "another function can change what lies there");
    same<std::string>(word([&](Code& code) { code.store(code.sp(), low(code, 3)); }), "3 open 5,6,7", "half of it");
    same<std::string>(word([&](Code& code) { code.store(code.sp(), low(code, 3)); code.store(code.plus(code.sp(), 4), low(code, 4)); }), "3,4 open none", "both halves");
    for (const bool both : {false, true})
        same<std::string>(word([&](Code& code) {
            const u32 one = code.reserve(), other = code.reserve(), out = code.reserve();
            code.branch(code.elsewhere(1), one, other);
            code.enter(one); code.store(code.sp(), code.argument(3)); code.jump(out);
            code.enter(other); if (both) code.store(code.sp(), code.argument(4)); code.jump(out);
            code.enter(out);
        }), both ? "3,4 open none" : "3 open 5,6,7", both ? "each way stores a value of its own" : "one way stores nothing");
    // A format has named the argument, so nobody has to ask the callee for it.
    const auto asked = [&](Address format, bool framed) {
        Code code("x86_32");
        code.op(MintOp::kSub, code.sp(), code.sp(), code.constant(16));
        if (framed) code.store(code.sp(), ia32(0));
        code.push(framed ? code.load(code.sp()) : ia32(0));
        code.push(code.constant(format));
        code.to(kTarget);
        code.op(MintOp::kAdd, code.sp(), code.sp(), code.constant(24));
        code.done();
        std::string out;
        for (const auto& item : own(code, {}, known("x86_32")).pushed) out += (out.empty() ? "" : " ") + mask(item.registers) + " in word " + std::to_string(item.word);
        return out;
    };
    same<std::string>(asked(0x5070, false), "", "the format names it");
    same<std::string>(asked(0x7777, false), "0 in word 1", "an unknown format does not");
    same<std::string>(asked(0x7777, true), "0 in word 1", "a parameter that waits in the frame first");
    // The first word is the format, and the others come from the words of the function itself.
    const auto own32 = [](Code& code, unsigned n) { return code.load(code.plus(code.sp(), 16 + code.firstWord() + 4 * n)); };
    same<std::string>(stackWords("x86_32", pushed(16, [&](Code& code) {
        const Varnode value = own32(code, 2); code.store(code.plus(code.sp(), 0), code.constant(0x5070)); code.store(code.plus(code.sp(), 4), value); })), "none and 3 words", "32-bit x86: a word that is loaded for the format");
}

/// Where unnamed arguments are on the stack, a function that takes them only says where they start.
void lists() {
    const auto taking = [](const std::string& name, const std::function<void(Code&)>& body, bool onStack = false) {
        Code code(name);
        body(code);
        code.done();
        FormatCalls formats;
        formats.unnamedOnStack = onStack;
        const CalleeSignature found = own(code, {}, formats).signature;
        return std::to_string(found.stackWords) + (found.list ? " list" : "") + (found.more ? " more" : "") + (found.variadic ? " variadic" : "");
    };
    // The word n of the arguments, and its address.
    const auto word = [](Code& code, unsigned n) { return code.plus(code.sp(), code.firstWord() + n * code.width()); };
    same<std::string>(taking("x86_32", [&](Code& code) { code.reads(code.load(word(code, 0))); code.reads(word(code, 1)); }), "1 list more", "the address right behind the last word");
    same<std::string>(taking("x86_32", [&](Code& code) { code.reads(code.load(word(code, 0))); code.reads(word(code, 0)); }), "0 more", "the address of the only one");
    same<std::string>(taking("x86_32", [&](Code& code) { code.reads(code.load(word(code, 0))); code.reads(word(code, 2)); }), "1 more", "an address further behind");
    same<std::string>(taking("x86_32", [&](Code& code) { code.reads(code.load(word(code, 0))); }), "1", "no address");
    same<std::string>(taking("x86_32", [&](Code& code) { code.reads(word(code, 0)); }), "0 list more", "nothing named is read");
    same<std::string>(taking("aarch64", [&](Code& code) { code.reads(word(code, 0)); }, true), "0 list more", "Apple has the unnamed ones there");
    same<std::string>(taking("aarch64", [&](Code& code) { code.reads(word(code, 0)); }), "0 more", "the others have registers for them");
    CalleeSignature callee = reads(0, 1);
    callee.list = true;
    Code code("x86_32");
    code.to(kTarget);
    code.done();
    const Shown open = infer(code, callee);
    check(open.last != nullptr && open.last->list, "the call says that a list can follow");
    Code registers("aarch64");
    registers.put({0});
    registers.to(kTarget);
    registers.done();
    CalleeSignature behind = reads(0b1, 1);
    behind.list = true;
    const Shown hidden = infer(registers, behind, {}, {}, true);
    check(hidden.last != nullptr && !hidden.last->list && hidden.last->more, "not when the word in front of it cannot be shown");
    CalleeSignature removes = callee;
    removes.takes(4, false);
    check(!removes.list && callee.list, "a function that removes its arguments has a fixed number of them");
}

/// A function that ends with a jump leaves its stack arguments to the next one (BLK-96).
void jumps() {
    // What its code says: the target, and which of its words is the first one there.
    const auto left = [](const std::string& name, const std::function<void(Code&)>& body) {
        Code code(name);
        body(code);
        code.done();
        const Own found = own(code);
        std::string out;
        for (const auto& item : found.handedStack) out += (item.target == kNoAddress ? "unknown " : item.target == kTarget ? "target " : "second ") + std::to_string(item.word) + ", ";
        return out + (found.signature.more ? "more" : "no more");
    };
    const auto above = [](Code& code, unsigned bytes) { code.op(MintOp::kAdd, code.sp(), code.sp(), code.constant(bytes)); };
    // The return address is not there any more for the call that takes the place of a jump.
    for (const std::string name : {"x86_32", "x86_64", "windows64", "aarch64", "arm32", "riscv64"}) {
        const unsigned word = Code(name).width(), address = name == "x86_32" ? 4 : name == "x86_64" || name == "windows64" ? 8 : 0;
        const auto jump = [&](unsigned words, bool computed = false) {
            return left(name, [&](Code& code) {
                if (address + words * word != 0) above(code, address + words * word);
                if (computed) code.toComputed({code.sp()});
                else code.to(kTarget, {code.sp()});
            });
        };
        same<std::string>(jump(0), "target 0, no more", "all of them, on " + name);
        same<std::string>(jump(0, true), "unknown 0, no more", "for a function that a pointer names, on " + name);
        same<std::string>(jump(2), "target 2, no more", "without two that are taken off first, on " + name);
        same<std::string>(left(name, [&](Code& code) { code.frame(); code.to(kTarget, {code.sp()}); }), "no more", "a call from a frame gets none, on " + name);
        same<std::string>(left(name, [&](Code& code) {
            const u32 other = code.reserve(), out = code.reserve();
            if (address != 0) above(code, address);
            code.branch(code.elsewhere(1), other, out);
            code.enter(other); code.to(kSecond, {code.sp()}); code.done();
            code.enter(out); code.to(kTarget, {code.sp()});
        }), "target 0, second 0, no more", "two ways out, on " + name);
    }
    same<std::string>(left("x86_32", [&](Code& code) { code.push(code.elsewhere()); code.to(kTarget, {code.sp()}); }), "no more", "a pushed word is no parameter");
    same<std::string>(left("x86_32", [&](Code& code) { above(code, 6); code.to(kTarget, {code.sp()}); }), "more", "the middle of a word is no place for the next one");
    same<std::string>(left("aarch64", [&](Code& code) { code.op(MintOp::kCopy, code.argument(0), code.sp()); code.to(kTarget, {code.argument(0), code.sp()}); }), "target 0, more",
                      "the target can get their address, too");

    // Answers for a chain of functions.
    std::map<Address, SignatureFacts> program;
    std::vector<Address> asked;
    const auto facts = [&](Address address) { asked.push_back(address); const auto found = program.find(address); return found == program.end() ? SignatureFacts{} : found->second; };
    const auto words = [&](Address address = 1) {
        asked.clear();
        const CalleeSignature found = resolveCalleeSignature(address, facts);
        return std::to_string(found.stackWords) + (found.taken ? " taken" : "") + (found.list ? " list" : "") + (found.more ? " more" : "") + (found.openStack ? " open" : "");
    };
    const auto function = [](u32 stackWords, std::vector<SignatureFacts::HandedStack> onward = {}) {
        SignatureFacts out;
        out.own = reads(0, stackWords);
        out.handedStack = std::move(onward);
        return out;
    };
    program[2] = function(3);
    program[1] = function(0, {{2, 0}});
    same<std::string>(words(), "3", "what the target reads");
    program[1] = function(4, {{2, 0}});
    same<std::string>(words(), "4", "the function reads more itself");
    program[1] = function(1, {{2, 2}});
    same<std::string>(words(), "5", "the target begins with the third word");
    program[1] = function(0, {{2, 1}}); program[2] = function(1, {{3, 1}}); program[3] = function(2);
    same<std::string>(words(), "4", "one jump behind another");
    program[1] = function(0, {{2, 0}, {3, 0}});
    same<std::string>(words(), "3", "two ways, and the longer one counts");
    // In a circle.
    program[1] = function(1, {{2, 0}}); program[2] = function(2, {{1, 0}});
    same<std::string>(words(), "2", "two functions that jump to each other");
    check(asked.size() < 4, "are asked once");
    program[2] = function(2, {{1, 1}});
    check(words().find("open") != std::string::npos && asked.size() < 100, "a circle that takes a word off each time ends as well");
    // Nobody knows the target.
    program.clear();
    program[1] = function(0, {{77, 0}});
    same<std::string>(words(), "0 open", "a function nobody looked at");
    program[1] = function(2, {{kNoAddress, 0}});
    same<std::string>(words() + (asked.size() == 1 ? "" : " asked"), "2 open", "or one that a pointer names");
    program[1] = function(0, {{2, 0}}); program[2] = function(1); program[2].own.openStack = true;
    same<std::string>(words(), "1 open", "or the target does not know it itself");
    program[2] = function(1); program[2].own.variadic = true;
    same<std::string>(words(), "1 open", "nobody counts unnamed arguments");
    program[2] = function(1); program[1] = function(0, {{2, 0}, {77, 0}});
    same<std::string>(words(), "1 open", "one of two ways is enough");
    // An import of 32-bit Windows that takes its arguments off the stack.
    program[1] = function(0, {{77, 0, 3}});
    same<std::string>(words() + (asked.size() == 1 ? "" : " asked"), "3 taken", "the bytes say how many there are");
    program[1] = function(4, {{77, 0, 3}});
    same<std::string>(words(), "4", "a word that the function reads is proven by that");
    program[1] = function(1, {{77, 1, 3}});
    same<std::string>(words(), "4 taken", "behind the first word");
    program[1] = function(0, {{77, 0, 3}, {78, 0}});
    same<std::string>(words(), "3 taken open", "the other way stays unknown");
    // Unnamed arguments of a function that finds them on the stack.
    program[2] = function(1); program[2].own.more = program[2].own.list = true;
    program[1] = function(0, {{2, 0}});
    same<std::string>(words(), "1 list more", "the list of the target");
    program[1] = function(1, {{2, 1}});
    same<std::string>(words(), "2 list more", "that begins one word later here");
    program[1] = function(2, {{2, 0}});
    same<std::string>(words(), "2 more", "a word behind its beginning is read, so nobody knows where it begins");
    program[3] = function(2); program[3].own.more = program[3].own.list = true;
    program[1] = function(0, {{2, 0}, {3, 0}});
    same<std::string>(words(), "2 more", "two lists that begin at different places");
    program[2].own.list = false; program[1] = function(0, {{2, 0}});
    same<std::string>(words(), "1 more", "an address of the arguments that is no list");
    // Bounds.
    program.clear();
    for (Address n = 0; n < 200; ++n) program[100 + n] = function(0, {{101 + n, 0}});
    same<std::string>(words(100), "0 open", "a chain without end stays open");
    check(asked.size() < 100, "after a bounded number of questions");
    program[2] = function(3); program[1] = function(0, {{2, 30}});
    same<std::string>(words(), "32 more", "more words than are shown");
    program[1] = function(0, {{2, 33}});
    same<std::string>(words() + (asked.size() == 1 ? "" : " asked"), "0 open", "a place that is too far away");
    {
        CalleeSignature callee = reads(0, 1);
        callee.openStack = true;
        const auto after = [&](u32 bytes, bool all) { CalleeSignature out = callee; out.takes(bytes, all); return std::to_string(out.stackWords) + (out.openStack ? " open" : ""); };
        same<std::string>(after(12, true) + ", " + after(12, false) + ", " + after(0, true), "3, 3 open, 1 open", "a callee that takes its arguments off the stack takes all of them, on Windows");
        same<std::string>(after(6, true) + ", " + after(4 * 33, true), "1 open, 1 open", "half a word and too many of them say nothing");
    }

    // The calls of such a function, and its header.
    const auto shown = [](const std::string& name, u32 registers, u32 stackWords, bool open) {
        Code code(name);
        code.to(kTarget); code.done();
        CalleeSignature callee = reads(registers, stackWords);
        callee.openStack = open;
        IrFunction ir = code.code();
        CallSignatureOptions options;
        options.callees = [&](Address) { return callee; };
        const CallSignatures found = inferCallSignatures(&ir, options);
        const CallSignature* call = found.calls.empty() ? nullptr : &found.calls.begin()->second;
        const auto side = [](const CallSignature* signature) { return text(signature) + (signature != nullptr && signature->goesOn ? " and the stack" : ""); };
        return side(call) + (call != nullptr && call->source == Source::kSite ? " site" : "") + "; " + side(found.own ? &*found.own : nullptr) + (found.unknown ? " unknown" : "");
    };
    same<std::string>(shown("x86_32", 0, 0, true), "() and the stack site; () more and the stack", "nothing is known but that there can be some");
    same<std::string>(shown("x86_32", 0, 2, true), "(uint32_t, uint32_t) and the stack; (uint32_t, uint32_t) more and the stack", "two are known");
    same<std::string>(shown("x86_32", 0, 2, false), "(uint32_t, uint32_t); (uint32_t, uint32_t)", "there are no others");
    same<std::string>(shown("x86_64", 0b1, 0, true), "(uint64_t); (uint64_t)", "the registers have room for the second one");
    const std::string six = "(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t)", eight = "(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t)";
    same<std::string>(shown("x86_64", 0b111111, 0, true), six + " and the stack; " + six + " more and the stack", "they are full");
    same<std::string>(shown("aarch64", 0b11111111, 0, true), eight + " and the stack; " + eight + " more and the stack", "the same on AArch64");
    {
        // Nobody knows the function itself, such as a stub that leads to another library.
        const auto unknown = [](const std::function<void(CallSignatureOptions*)>& change) {
            Code code("aarch64");
            code.to(kTarget); code.done();
            IrFunction ir = code.code();
            CallSignatureOptions options;
            options.callees = [](Address) { return CalleeSignature{}; };
            change(&options);
            const CallSignatures found = inferCallSignatures(&ir, options);
            return found.unknown && !found.own;
        };
        check(unknown([](CallSignatureOptions*) {}), "nothing says which parameters it has");
        check(!unknown([](CallSignatureOptions* options) { options->callees = [](Address) { return reads(0); }; }), "its code says that it has none");
        check(!unknown([](CallSignatureOptions* options) { options->prototypes = [](Address) { UserPrototype out; parseUserPrototype("uint64_t()", &out); return out; }; }), "a declaration says it");
        check(!unknown([](CallSignatureOptions* options) { options->callees = {}; }), "nobody was asked");
    }
}

/// Names of locals that were saved before calls had arguments.
class Image {
public:
    Image() {
        auto directory = (std::filesystem::temp_directory_path() / "mint-call-signature-XXXXXX").string();
        check(mkdtemp(directory.data()) != nullptr, "a temporary directory is made");
        path_ = directory;
        const u32 code[] = {0xf81f0ffe,   // 1000: str x30, [sp, #-16]!
                            0xd28000a0,   //       mov x0, #5
                            0x94000006,   //       bl 0x1020, which gets x1 from the caller of this function
                            0x91000c00,   //       add x0, x0, #3
                            0xf84107fe,   // 1010: ldr x30, [sp], #16
                            0xd65f03c0,   //       ret
                            0xd503201f, 0xd503201f,
                            0x9b017c00,   // 1020: mul x0, x0, x1
                            0xd65f03c0};  //       ret
        std::vector<u8> bytes(0x300);
        elf::Ehdr header{};
        const u8 ident[] = {0x7f, 'E', 'L', 'F', 2, 1, 1};
        std::memcpy(header.ident, ident, sizeof(ident));
        header.type = elf::kEtDyn; header.machine = 183; header.version = 1; header.entry = 0x1000;
        header.phoff = sizeof(header); header.phentsize = sizeof(elf::Phdr); header.phnum = 1; header.ehsize = sizeof(header);
        elf::Phdr segment{};
        segment.type = elf::kPtLoad; segment.flags = elf::kPfR | elf::kPfX; segment.offset = 0x200;
        segment.vaddr = segment.paddr = 0x1000; segment.filesz = segment.memsz = 0x100; segment.align = 4;
        std::memcpy(bytes.data(), &header, sizeof(header));
        std::memcpy(bytes.data() + sizeof(header), &segment, sizeof(segment));
        std::memcpy(bytes.data() + 0x200, code, sizeof(code));
        std::ofstream(source(), std::ios::binary).write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    }
    ~Image() { std::error_code ignored; std::filesystem::remove_all(path_, ignored); }
    std::string source() const { return path_ / "caller.elf"; }
    std::string project() const { return path_ / "caller.mint"; }

private:
    std::filesystem::path path_;
};
void savedNames() {
    const Image image;
    Session session;
    check(session.openPath(image.source()).ok() && session.attachProject(image.project()).ok() && session.analyze().ok(), "the image is opened");
    const std::string call = "((uint64_t(*)(uint64_t, uint64_t))sub_1020)(0x5, a_x1)";
    check(session.decompiledCFor(0x1000).find("v8_x0 = " + call) != std::string::npos, "the call shows its arguments");
    // Written by version 0.9 for this image. The new use of x1 changes every number behind it.
    check(session.editAnnotation(0x1000, "locals", "MINTLOC1\nssa:ebbcea57910d67ec:a\tanswer\tuint64_t\n").ok(), "names saved by version 0.9 are read");
    Session later;
    check(later.openPath(image.source()).ok() && later.attachProject(image.project()).ok() && later.analyze().ok(), "the project is opened again");
    check(later.recoveryText().find("names: 1 variable name saved by Mint 0.9, 1 carried over\n") == 0, "the report counts the name");
    check(later.decompiledCFor(0x1000).find("answer = " + call) != std::string::npos, "the old name is still the result of the call");
    check(later.localVariablesText(0x1000).find("stale") == std::string::npos, "and nothing is called stale");
    // The same variable under its present identity is one record, not two.
    const std::string list = later.localVariablesText(0x1000);
    const size_t row = list.find("\tanswer\t"), start = row == std::string::npos ? 0 : list.rfind('\n', row) + 1;
    check(row != std::string::npos && later.editLocalVariable(0x1000, list.substr(start, row - start), "product", "uint64_t").ok(), "the variable is renamed");
    const std::string renamed = later.decompiledCFor(0x1000);
    check(renamed.find("product = " + call) != std::string::npos && renamed.find("answer") == std::string::npos, "and has only the new name");
}

/// The text of a call says what a register holds, also when no operand of the call names it.
void heldAtCalls() {
    UserPrototype two;
    check(parseUserPrototype("uint64_t(uint64_t first, uint64_t second)", &two).ok(), "the declaration is read");
    const auto second = [&](const IrFunction& ir) -> std::string {
        SsaFunction body;
        DecompileResult result;
        if (!check(buildSsa(ir, &body).ok() && body.verify().empty() && decompileSsa(body, &result, {}, {}, {}, [&](Address) { return two; }).ok(), "the text is written")) return "nothing";
        const std::string between = "), (uint64_t)(";  // The arguments of the last call.
        const size_t at = result.cSource.rfind(between);
        return at == std::string::npos ? result.cSource : result.cSource.substr(at + between.size(), result.cSource.find("));", at) - at - between.size());
    };
    // Block 0 branches to block 2 or goes on in block 1. Both come to the call in block 3.
    const auto ways = [&](const std::function<void(Code&, u32)>& write) {
        Code code("aarch64");
        for (u32 n = 1; n < 4; ++n) code.reserve();
        for (u32 n = 0; n < 4; ++n) {
            code.enter(n);
            write(code, n);
            if (n == 0) code.branch(code.elsewhere(1), 2, 1);
            else if (n < 3) code.jump(3);
        }
        code.to(kTarget);
        code.done();
        return code.write();
    };
    const auto puts = [&](const std::map<u32, u64>& values) {
        return second(ways([&](Code& code, u32 block) {
            if (const auto found = values.find(block); found != values.end()) code.op(MintOp::kCopy, code.argument(1), code.constant(found->second));
        }));
    };
    same<std::string>(puts({}), "second", "nobody writes the register");
    same<std::string>(puts({{0, 5}}), "0x5", "written in front of both ways");
    same<std::string>(puts({{0, 5}, {3, 6}}), "0x6", "written again in front of the call");
    same<std::string>(puts({{1, 5}, {2, 5}}), "0x5", "the same on both ways");
    same<std::string>(puts({{1, 5}, {2, 6}}), "op_undefined()", "another value on each way");
    for (const u32 block : {1u, 2u}) same<std::string>(puts({{block, 5}}), "op_undefined()", "written on one way only");
    // An instruction that Mint does not know can write every register, also one that nothing else in the function names.
    for (const u32 changed : {0u, 1u, 3u})
        same<std::string>(second(ways([&](Code& code, u32 block) { if (block == changed) code.op(MintOp::kIntrinsic); })), "op_undefined()", "an unknown instruction in block " + std::to_string(changed));

    // Only the handler of an exception leads to this call.
    Code code("aarch64");
    const u32 pad = code.reserve(), next = code.reserve(), last = code.reserve();
    code.to(kEarlier);
    code.protect(pad);
    code.enter(pad);
    code.op(MintOp::kCopy, code.argument(1), code.constant(5));
    code.branch(code.elsewhere(1), last, next);
    code.enter(next);
    code.to(kTarget);
    code.jump(last);
    code.enter(last);
    code.done();
    same<std::string>(second(code.write()), "0x5", "written by a handler");
}

}  // namespace

int main() {
    localConventions();
    layouts();
    pathConditions();
    writtenForCalls();
    shownSignatures();
    unnamedArguments();
    unknownCallees();
    leftovers();
    passedOn();
    knownPrototypes();
    ownArguments();
    atomicOperands();
    sharedValues();
    numberRegisters();
    formatTexts();
    formatCalls();
    formattedParameters();
    lists();
    jumps();
    results();
    wideResults();
    keptRegisters();
    savedNames();
    heldAtCalls();
    std::cout << "call signatures: " << checks << " checks, " << failures << " failures\n";
    return failures ? 1 : 0;
}
