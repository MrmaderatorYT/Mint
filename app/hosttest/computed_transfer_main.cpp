// A transfer Mint cannot follow must stay visible in pseudo-C. It never turns into a
// plain return, an empty block or a fall-through, and a default no path can take is
// shown as unreachable.
#include <algorithm>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

#include "mint/analysis/code_analyzer.h"
#include "mint/decompile/decompiler.h"
#include "mint/ir/lifter.h"
#include "mint/ir/registers.h"

using namespace mint;
namespace {
unsigned checks = 0, failures = 0;
bool check(bool condition, const std::string& label, const std::string& detail = {}) {
    ++checks;
    if (!condition) { ++failures; std::cerr << "FAIL computed transfer: " << label << '\n' << detail; }
    return condition;
}
bool has(const std::string& text, const std::string& part) { return text.find(part) != std::string::npos; }
size_t count(const std::string& text, const std::string& part) {
    size_t total = 0;
    for (size_t at = text.find(part); at != std::string::npos; at = text.find(part, at + part.size())) ++total;
    return total;
}
std::vector<u8> words(std::initializer_list<u32> values) {
    std::vector<u8> bytes;
    for (u32 value : values) for (unsigned n = 0; n < 4; ++n) bytes.push_back(u8(value >> (n * 8)));
    return bytes;
}

struct Output { std::string c; DecompileStatus status = DecompileStatus::kError; bool incomplete = false; };
Output decompile(Arch arch, const std::vector<u8>& bytes, const std::string& label, bool restore = false) {
    Output out;
    ElfImage image;
    if (!check(image.loadRaw(ByteView(bytes.data(), bytes.size()), arch, 0x1000, 0x1000, ByteOrder::kLittle).ok(),
               label + ": load")) return out;
    CodeAnalyzer analyzed, restored;
    CodeAnalyzer::Options options;
    options.linearSweepFallback = false;
    if (!check(analyzed.analyze(image, options).ok(), label + ": analyze")) return out;
    if (restore) {
        const auto status = restored.restore(image, options, analyzed.snapshot());
        if (!check(status.ok(), label + ": restore " + status.toString())) return out;
    }
    const Function* function = (restore ? restored : analyzed).functionAt(0x1000);
    Lifter lifter;
    IrFunction ir;
    DecompileResult result;
    if (!check(function && lifter.open(arch).ok() && lifter.liftFunction(*function, image.memory(), &ir).ok(),
               label + ": lift")) return out;
    const auto problems = ir.verify();
    check(problems.empty(), label + ": IR verifies", problems.empty() ? "" : problems.front() + "\n");
    const auto status = decompileIr(ir, &result);
    check(status.ok(), label + ": decompile " + status.toString());
    out.c = result.cSource;
    out.status = result.report.status;
    out.incomplete = function->incomplete;
    return out;
}

/// The skipped side of a conditional transfer continues; the taken side stops.
void conditionalTransfers() {
    const struct { const char* name; Arch arch; std::vector<u8> bytes; } cases[] = {
        // eor r1, r1, r2; cmp r0, #0; <transfer>; mov r0, #1; bx lr
        {"arm bxeq r1", Arch::kArm32, words({0xe0211002, 0xe3500000, 0x012fff11, 0xe3a00001, 0xe12fff1e})},
        {"arm moveq pc, r1", Arch::kArm32, words({0xe0211002, 0xe3500000, 0x01a0f001, 0xe3a00001, 0xe12fff1e})},
        // cmp r0, #3; <transfer>; mov r0, #1; bx lr
        {"arm ldrls pc", Arch::kArm32, words({0xe3500003, 0x979ff100, 0xe3a00001, 0xe12fff1e})},
    };
    for (const auto& item : cases) {
        const std::string label = item.name;
        const auto out = decompile(item.arch, item.bytes, label);
        check(out.incomplete && out.status == DecompileStatus::kPartial, label + ": stays partial", out.c);
        const auto test = out.c.find("if ("), stop = out.c.find("__builtin_trap();");
        check(test != std::string::npos && stop != std::string::npos && test < stop && has(out.c, "return 0x1"),
              label + ": the taken path stops, the skipped path goes on", out.c);
        check(out.c.find("if (op_undefined()") == std::string::npos, label + ": the real condition is kept", out.c);
    }
    // The caller has passed the pointer, so the jump is a call that ends the function: nothing of it is missing. Who has
    // not made a call of it yet still sees a transfer.
    for (const u32 transfer : {0x012fff11u, 0x01a0f001u}) {
        const auto out = decompile(Arch::kArm32, words({0xe3500000, transfer, 0xe3a00001, 0xe12fff1e}), "arm call through a pointer");
        check(!out.incomplete && out.status == DecompileStatus::kPartial && has(out.c, "Unresolved indirect transfer") && has(out.c, "return 0x1"),
              "arm call through a pointer: the function is whole", out.c);
    }
    const struct { const char* name; std::vector<u8> bytes; } returns[] = {
        {"arm bxeq lr", words({0xe3500000, 0x012fff1e, 0xe3a00001, 0xe12fff1e})},
        {"arm push; popne {r4, pc}", words({0xe92d4010, 0xe3500000, 0x18bd8010, 0xe3a00001, 0xe8bd8010})},
    };
    for (const auto& item : returns) {
        const std::string label = item.name;
        const auto out = decompile(Arch::kArm32, item.bytes, label);
        check(!out.incomplete && has(out.c, "if (") && !has(out.c, "__builtin_trap();") && !has(out.c, "if (op_undefined()"),
              label + ": both paths are kept", out.c);
        size_t count = 0;
        for (size_t at = out.c.find("return "); at != std::string::npos; at = out.c.find("return ", at + 1)) ++count;
        check(count >= 2 && has(out.c, "return 0x1;"), label + ": one path returns early, the other continues", out.c);
    }
}

/// Both targets of xbegin are known although the test has no model. The counted jumps have one.
void unmodelledConditions() {
    const struct { const char* name; std::vector<u8> bytes; const char* test; } cases[] = {
        {"x86 xbegin", {0xc7, 0xf8, 0x06, 0, 0, 0, 0xb8, 0x11, 0, 0, 0, 0xc3, 0xb8, 0x22, 0, 0, 0, 0xc3}, nullptr},
        {"x86 jrcxz", {0xe3, 0x06, 0xb8, 0x11, 0, 0, 0, 0xc3, 0xb8, 0x22, 0, 0, 0, 0xc3}, "if (a_rcx == 0x0)"},
        {"x86 jecxz", {0x67, 0xe3, 0x06, 0xb8, 0x11, 0, 0, 0, 0xc3, 0xb8, 0x22, 0, 0, 0, 0xc3}, "if ((uint32_t)a_rcx == 0x0)"},
        {"x86 loop", {0xe2, 0x06, 0xb8, 0x11, 0, 0, 0, 0xc3, 0xb8, 0x22, 0, 0, 0, 0xc3}, "if (a_rcx != 0x1)"},
        {"x86 loopne", {0xe0, 0x06, 0xb8, 0x11, 0, 0, 0, 0xc3, 0xb8, 0x22, 0, 0, 0, 0xc3}, "a_rcx != 0x1"},
        {"x86 loope", {0xe1, 0x06, 0xb8, 0x11, 0, 0, 0, 0xc3, 0xb8, 0x22, 0, 0, 0, 0xc3}, "a_rcx != 0x1"},
    };
    for (const auto& item : cases) {
        const std::string label = item.name;
        const auto out = decompile(Arch::kX86_64, item.bytes, label);
        check(out.status == (item.test ? DecompileStatus::kComplete : DecompileStatus::kPartial), label + (item.test ? ": has a model" : ": stays partial"), out.c);
        check(!item.test || has(out.c, item.test), label + ": shows its condition", out.c);
        check(has(out.c, "if (") && has(out.c, "return 0x11") && has(out.c, "return 0x22"),
              label + ": both targets stay reachable behind a test", out.c);
    }
    // iretq; mov eax, 0x11; ret
    const auto out = decompile(Arch::kX86_64, {0x48, 0xcf, 0xb8, 0x11, 0, 0, 0, 0xc3}, "x86 iretq");
    check(!has(out.c, "0x11") && has(out.c, "__builtin_trap();"), "x86 iretq: never falls through", out.c);
}

enum class Elsewhere { kNothing, kUnknownJump, kCallThroughPointer };
// adr x9, A; adr x10, B; cmp x0, #0; csel x9, x9, x10, eq; br x9; A; B
std::vector<u8> selection(Elsewhere elsewhere, bool otherFunction, bool countdown = false) {
    std::vector<u8> bytes(0x34);
    const auto put = [&](size_t at, u32 value) { std::memcpy(bytes.data() + at, &value, 4); };
    for (size_t at = 0; at < 0x10; at += 4) put(at, 0xd503201f);  // nop
    if (elsewhere == Elsewhere::kUnknownJump) put(0, 0xca030042);  // eor x2, x2, x3
    if (elsewhere != Elsewhere::kNothing) {
        put(4, 0xb5000061);  // cbnz x1, 1010
        put(8, 0xd61f0040);  // br x2
    }
    const auto adr = [](u32 from, u32 to, u32 reg) { return 0x10000000u | (((to - from) >> 2) << 5) | reg; };
    const u32 first = countdown ? 0 : 0x10;
    put(first, adr(first, 0x24, 9)); put(first + 4, adr(first + 4, 0x2c, 10));
    if (countdown) {
        put(0x08, 0xd2c2000b);  // mov x11, #0x100000000000, so far that no analysis walks down to zero
        put(0x0c, 0xd100056b);  // sub x11, x11, #1
        put(0x10, 0xb5ffffeb);  // cbnz x11, 100c
        put(0x14, 0xd503201f);  // nop
    }
    put(0x18, 0xf100001f);  // cmp x0, #0
    put(0x1c, 0x9a8a0129);  // csel x9, x9, x10, eq
    put(0x20, 0xd61f0120);  // br x9
    put(0x24, 0xd2800220); put(0x28, 0xd65f03c0);  // mov x0, #0x11; ret
    put(0x2c, 0xd2800440); put(0x30, 0xd65f03c0);  // mov x0, #0x22; ret
    if (otherFunction) put(0, 0x9400000b);         // bl 102c
    return bytes;
}
void provenTargetSets() {
    for (bool restore : {false, true}) {
        const std::string mode = restore ? " after restore" : "";
        auto out = decompile(Arch::kAArch64, selection(Elsewhere::kNothing, false), "closed target set" + mode, restore);
        check(!out.incomplete && has(out.c, "case 0x1024ULL") && has(out.c, "case 0x102cULL"),
              "closed target set" + mode + ": both targets are cases", out.c);
        check(has(out.c, "__builtin_unreachable();") && !has(out.c, "__builtin_trap();") &&
              !has(out.c, "Unresolved indirect transfer") && out.status == DecompileStatus::kComplete,
              "closed target set" + mode + ": the invented default is unreachable", out.c);
        // The numbers of a loop that counts down never settle by themselves. That must not cost the jump its proof.
        out = decompile(Arch::kAArch64, selection(Elsewhere::kNothing, false, true), "loop that counts down" + mode, restore);
        check(!out.incomplete && out.status == DecompileStatus::kComplete && has(out.c, "case 0x1024ULL") && has(out.c, "case 0x102cULL") &&
              has(out.c, "__builtin_unreachable();") && !has(out.c, "__builtin_trap();"),
              "loop that counts down" + mode + ": the target set is still proved", out.c);
        out = decompile(Arch::kAArch64, selection(Elsewhere::kUnknownJump, false), "open function" + mode, restore);
        check(out.incomplete && !has(out.c, "__builtin_unreachable();") && count(out.c, "__builtin_trap();") == 2,
              "open function" + mode + ": neither transfer claims a proved set", out.c);
        out = decompile(Arch::kAArch64, selection(Elsewhere::kCallThroughPointer, false), "call through a pointer" + mode, restore);
        check(!out.incomplete && has(out.c, "__builtin_unreachable();") && has(out.c, "case 0x1024ULL") && has(out.c, "case 0x102cULL"),
              "call through a pointer" + mode + ": it leaves the other set proved", out.c);
        out = decompile(Arch::kAArch64, selection(Elsewhere::kNothing, true), "target in another function" + mode, restore);
        check(has(out.c, "case 0x1024ULL") && has(out.c, "case 0x102cULL") && has(out.c, "return 0x22"),
              "target in another function" + mode + ": the shared body stays a case", out.c);
    }
}

/// Beyond the AST block limit the labelled CFG is emitted directly.
void labelledFallback() {
    for (unsigned mode = 0; mode < 3; ++mode) {
        const std::string label = mode == 0 ? "labelled indexed switch" : mode == 1 ? "labelled candidate targets"
                                                                                   : "labelled unresolved transfer";
        IrFunction ir;
        ir.arch = Arch::kAArch64; ir.entry = 0x1000; ir.name = "wide";
        constexpr u32 kBlocks = 4200;
        const auto add = [&](IrBlock& block, IrInsn insn) {
            insn.address = block.start; ir.insns.push_back(std::move(insn)); ++block.insnCount;
        };
        for (u32 id = 0; id < kBlocks; ++id) {
            IrBlock block;
            block.id = id; block.start = 0x1000 + id * 4; block.end = block.start + 4;
            block.firstInsn = u32(ir.insns.size());
            IrInsn insn;
            if (id == 0) {
                insn.op = MintOp::kBranchInd; insn.a = Varnode::reg(arm64::kXn(9), 8);
                if (mode == 0) { insn.b = Varnode::reg(arm64::kXn(8), 8); insn.switchCases = {{0, 0x1004}, {1, 0x1008}, {2, 0x1004}}; }
                if (mode != 2) block.successors = {1, 2};
            } else if (id * 2 + 2 < kBlocks) {
                // A shallow tree: only the block count matters here.
                insn.op = MintOp::kCondBranch; insn.a = Varnode::reg(arm64::kFlagZ, 1);
                insn.b = Varnode::constant(0x1000 + (id * 2 + 1) * 4, 8);
                block.successors = {id * 2 + 1, id * 2 + 2};
            } else {
                insn.op = MintOp::kReturn; insn.a = Varnode::reg(arm64::kXn(30), 8);
            }
            add(block, insn);
            ir.blocks.push_back(block);
        }
        for (const auto& block : ir.blocks) for (u32 next : block.successors) ir.blocks[next].predecessors.push_back(block.id);
        DecompileResult result;
        const auto status = decompileIr(ir, &result);
        if (!check(status.ok(), label + ": decompile " + status.toString())) continue;
        const auto head = result.cSource.substr(0, result.cSource.find("block_1:;"));
        check(has(result.cSource, "original labelled CFG retained"), label + ": uses the labelled form");
        if (mode == 0) check(has(head, "case 0ULL:") && has(head, "case 2ULL:") && has(head, "goto block_2;") &&
                             has(head, "__builtin_unreachable();") && !has(head, "__builtin_trap();"),
                             label + ": keeps every case and an unreachable default", head);
        if (mode == 1) check(has(head, "case 0x1004ULL:") && has(head, "goto block_2;") && has(head, "__builtin_trap();"),
                             label + ": keeps known targets and traps on the rest", head);
        if (mode == 2) check(!has(head, "goto") && has(head, "transfer target") && has(head, "__builtin_trap();"),
                             label + ": names the target and stops", head);
    }
}
}  // namespace

int main() {
    conditionalTransfers();
    unmodelledConditions();
    provenTargetSets();
    labelledFallback();
    std::cout << checks << " computed transfer checks, " << failures << " failures\n";
    return failures ? 1 : 0;
}
