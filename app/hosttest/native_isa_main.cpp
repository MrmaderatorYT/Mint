#include <cstring>
#include <functional>
#include <iostream>
#include <vector>

#include "mint/analysis/code_analyzer.h"
#include "mint/decompile/decompiler.h"
#include "mint/interp/emulator.h"
#include "mint/ir/lifter.h"
#include "mint/ir/registers.h"

namespace {
using namespace mint;
int checks = 0, failures = 0;
bool expect(bool condition, const std::string& description) {
    ++checks;
    if (!condition) { ++failures; std::cerr << "FAIL " << description << '\n'; }
    return condition;
}
std::vector<u8> words(std::initializer_list<u32> instructions) {
    std::vector<u8> bytes;
    for (u32 word : instructions) for (unsigned n = 0; n < 4; ++n) bytes.push_back(static_cast<u8>(word >> (n * 8)));
    return bytes;
}
std::vector<u8> halves(const std::vector<u16>& instructions) {
    std::vector<u8> bytes;
    for (u16 word : instructions) { bytes.push_back(static_cast<u8>(word)); bytes.push_back(static_cast<u8>(word >> 8)); }
    return bytes;
}
using Initialize = std::function<void(InterpState&)>;
void run(Arch architecture, const std::vector<u8>& bytes, u64 expected, const std::string& label,
         const Initialize& initialize = {}, unsigned expectedIntrinsics = 0, bool checkC = true) {
    ElfImage image;
    if (!expect(image.loadRaw(ByteView(bytes.data(), bytes.size()), architecture, 0x1000, 0x1000).ok(), label + " raw import")) return;
    CodeAnalyzer analyzer; CodeAnalyzer::Options options; options.linearSweepFallback = false;
    if (!expect(analyzer.analyze(image, options).ok() && analyzer.functionAt(0x1000), label + " native function discovery")) return;
    Lifter lifter;
    if (!expect(lifter.open(architecture).ok(), label + " native lifter opens")) return;
    IrFunction function;
    if (!expect(lifter.liftFunction(*analyzer.functionAt(0x1000), image.memory(), &function).ok(), label + " full function lift")) return;
    const auto invalid = function.verify();
    if (!expect(invalid.empty(), label + " IR width/arity/CFG verification")) {
        for (const auto& error : invalid) std::cerr << error << '\n';
        std::cerr << function.toText(); return;
    }
    expect(function.intrinsicCount == expectedIntrinsics, label + " honest intrinsic coverage");
    const bool arm = architecture == Arch::kArm32 || architecture == Arch::kThumb;
    const u8 width = arm || architecture == Arch::kRiscV32 || architecture == Arch::kX86_32 ? 4 : 8;
    const u64 resultRegister = arm ? arm32::kRn(0) :
        (architecture == Arch::kX86_32 || architecture == Arch::kX86_64 ? x86::kRax : riscv::kXn(10));
    Emulator emulator(architecture);
    emulator.state().memory().map(image.memory(), InterpMemory::Outside::Scratch);
    if (arm) {
        emulator.state().setRegister(arm32::kLr, 0x8001, 4);
        emulator.state().setRegister(arm32::kSp, 0x4000, 4);
        emulator.state().setRegister(arm32::kFlagC, 1, 1);
    } else if (architecture == Arch::kRiscV32 || architecture == Arch::kRiscV64) {
        emulator.state().setRegister(riscv::kXn(1), 0x8000, width);
        emulator.state().setRegister(riscv::kSp, 0x4000, width);
    } else if (architecture == Arch::kX86_32 || architecture == Arch::kX86_64) {
        emulator.state().setRegister(x86::kRsp, 0x4000, width);
        emulator.state().memory().write(0x4000, InterpValue::concrete(0x8000, width), width);
    }
    if (initialize) initialize(emulator.state());
    InterpResult result;
    const auto status = emulator.run(function, InterpOptions{}, &result);
    if (expectedIntrinsics) {
        expect(!result.returned || emulator.state().registerValue(resultRegister, width).isUnknown(), label + " unsafe instruction cannot produce confident result");
    } else {
        const auto actual = emulator.state().registerValue(resultRegister, width);
        if (!expect(status.ok() && result.returned && actual.concreteLike() && actual.bits == expected,
                    label + " executable lifted semantics")) std::cerr << status.toString() << " " << result.stopReason << " actual=" << actual.toString() << '\n' << function.toText();
    }
    DecompileResult decompiled;
    expect(decompileIr(function, &decompiled).ok() && !decompiled.cSource.empty() && decompiled.cSource.find("return") != std::string::npos,
           label + " SSA/structuring/C emitter integration");
    if (checkC && !expectedIntrinsics)
        expect(decompiled.cSource.find("intrinsic") == std::string::npos, label + " supported scalar instructions do not become pseudo-intrinsics");
}

void armContracts() {
    run(Arch::kArm32,words({0xe3a00007,0xe2800005,0xe2400002,0xe12fff1e}),10,"ARM scalar arithmetic");
    run(Arch::kThumb,halves({0x2007,0x3005,0x3802,0x4770}),10,"Thumb scalar arithmetic");
    run(Arch::kArm32,words({0xe1d100d0,0xe12fff1e}),0xffffff80,"ARM signed byte load",[](InterpState& s){s.setRegister(arm32::kRn(1),0x3000,4);s.memory().writeByte(0x3000,0x80);});
    run(Arch::kThumb,halves({0x2007,0x6008,0x6808,0x3001,0x4770}),8,"Thumb load/store roundtrip",[](InterpState& s){s.setRegister(arm32::kRn(1),0x3000,4);});
    run(Arch::kThumb,halves({0xb510,0x2007,0xbd10}),7,"Thumb push/pop return",[](InterpState& s){s.setRegister(arm32::kRn(4),0x1234,4);});
    run(Arch::kArm32,words({0xe92d4010,0xe3a00007,0xe8bd8010}),7,"ARM push/pop return",[](InterpState& s){s.setRegister(arm32::kRn(4),0x1234,4);});
    for (u64 value : {u64{0},u64{1}}) {
        run(Arch::kArm32,words({0xe3500000,0x0a000002,0xe3a00007,0xe12fff1e,0xe1a00000,0xe3a00009,0xe12fff1e}),value?7:9,
            "ARM compare/conditional branch",[value](InterpState& s){s.setRegister(arm32::kRn(0),value,4);});
        run(Arch::kThumb,halves({0x2800,0xd001,0x2007,0x4770,0x2009,0x4770}),value?7:9,
            "Thumb compare/conditional branch",[value](InterpState& s){s.setRegister(arm32::kRn(0),value,4);});
    }
    for(u64 value:{u64{0},u64{3}}) {
        run(Arch::kThumb,halves({0x2800,0xbf08,0x2007,0x4770}),value?value:7,"Thumb IT register predication",[value](InterpState& s){s.setRegister(arm32::kRn(0),value,4);});
        run(Arch::kArm32,words({0xe3500000,0x03a00007,0xe12fff1e}),value?value:7,"ARM register predication",[value](InterpState& s){s.setRegister(arm32::kRn(0),value,4);});
        // ITE EQ: true/false mask must not flip after a narrow MOV sets flags.
        run(Arch::kThumb,halves({0x2800,0xbf0c,0x2007,0x2009,0x4770}),value?9:7,"Thumb ITE condition-mask and implicit flag suppression",[value](InterpState& s){s.setRegister(arm32::kRn(0),value,4);});
    }
    for (u64 value : {u64{0}, u64{3}}) {
        // r1 points to unmapped memory when the condition is false: the access must not happen.
        const auto setup = [value](InterpState& s) {
            s.setRegister(arm32::kRn(0), value, 4); s.setRegister(arm32::kRn(1), value ? 0xfffffff0 : 0x3000, 4);
            for (unsigned i = 0; i < 4; ++i) s.memory().writeByte(0x3000 + i, static_cast<u8>(0x11 * (i + 1)));
        };
        run(Arch::kThumb,halves({0x2800,0xbf08,0x6808,0x4770}),value?value:0x44332211,"Thumb IT predicated load",setup);
        run(Arch::kArm32,words({0xe3500000,0x05910000,0xe12fff1e}),value?value:0x44332211,"ARM predicated load",setup);
        // A predicated store followed by an unconditional load of the same word.
        const auto store = [value](InterpState& s) {
            s.setRegister(arm32::kRn(0), value, 4); s.setRegister(arm32::kRn(1), 0x3000, 4); s.setRegister(arm32::kRn(2), 0x55, 4);
            for (unsigned i = 0; i < 4; ++i) s.memory().writeByte(0x3000 + i, 0x11);
        };
        run(Arch::kThumb,halves({0x2800,0xbf08,0x600a,0x6808,0x4770}),value?0x11111111:0x55,"Thumb IT predicated store",store);
        run(Arch::kArm32,words({0xe3500000,0x05812000,0xe5910000,0xe12fff1e}),value?0x11111111:0x55,"ARM predicated store",store);
        // cmp r0,#0; bxeq lr / popeq {pc}: the exit is taken only on one path.
        run(Arch::kArm32,words({0xe3500000,0x012fff1e,0xe3a00009,0xe12fff1e}),value?9:0,"ARM conditional BX LR",[value](InterpState& s){s.setRegister(arm32::kRn(0),value,4);});
        run(Arch::kThumb,halves({0x2800,0xbf08,0x4770,0x2009,0x4770}),value?9:0,"Thumb IT conditional BX LR",[value](InterpState& s){s.setRegister(arm32::kRn(0),value,4);});
        run(Arch::kArm32,words({0xe52de004,0xe3500000,0x049df004,0xe3a00009,0xe49df004}),value?9:0,"ARM conditional return through a loaded PC",[value](InterpState& s){s.setRegister(arm32::kRn(0),value,4);});
    }
    run(Arch::kArm32,words({0xe1a00110,0xe12fff1e}),0,"ARM register shift over width",[](InterpState& s){s.setRegister(arm32::kRn(0),7,4);s.setRegister(arm32::kRn(1),33,4);});
    run(Arch::kThumb,halves({0xa001,0x4770}),0x1008,"Thumb ADR aligned PC value");
    // Every shift by a number, with the bit that goes to the carry. ADC adds it to the result.
    struct Shift { u32 arm; std::vector<u16> thumb; u32 result; bool carry; const char* name; };
    for (const Shift& shift : std::vector<Shift>{{0xe1b00081, {0x0048}, 0x00000246, true, "lsl #1"}, {0xe1b00f81, {0x07c8}, 0x80000000, true, "lsl #31"},
             {0xe1b000a1, {0x0848}, 0x40000091, true, "lsr #1"}, {0xe1b00221, {0x0908}, 0x08000012, false, "lsr #4"},
             {0xe1b00021, {0x0808}, 0, true, "lsr #32"}, {0xe1b00041, {0x1008}, 0xffffffff, true, "asr #32"}, {0xe1b00241, {0x1108}, 0xf8000012, false, "asr #4"},
             {0xe1b00fc1, {0x17c8}, 0xffffffff, false, "asr #31"}, {0xe1b00261, {0xea5f, 0x1031}, 0x38000012, false, "ror #4"},
             {0xe1b000e1, {0xea5f, 0x0071}, 0xc0000091, true, "ror #1"}, {0xe1b00061, {0xea5f, 0x0031}, 0xc0000091, true, "rrx"},
             {0xe1b00001, {0x0008}, 0x80000123, true, "no shift"}}) {
        const auto value = [](InterpState& s){s.setRegister(arm32::kRn(1),0x80000123,4);};
        auto thumb = shift.thumb;
        thumb.insert(thumb.end(), {0xf140, 0x0000, 0x4770});
        run(Arch::kArm32,words({shift.arm,0xe2a00000,0xe12fff1e}),static_cast<u32>(shift.result+shift.carry),std::string("ARM ")+shift.name,value);
        run(Arch::kThumb,halves(thumb),static_cast<u32>(shift.result+shift.carry),std::string("Thumb ")+shift.name,value);
    }
    // Constants whose rotation is not the shortest one. Every import stub of the Android linker starts with the first (BLK-34).
    run(Arch::kArm32,words({0xe28f0600,0xe12fff1e}),0x1008,"ARM add of #0, #12");
    run(Arch::kArm32,words({0xe3a00704,0xe12fff1e}),0x100000,"ARM move of #4, #14");
    run(Arch::kArm32,words({0xe3b00600,0xe2a00000,0xe12fff1e}),0,"ARM move of #0, #12 clears the carry");
    for (u64 value : {u64{0x100000}, u64{4}, u64{14}})
        run(Arch::kArm32,words({0xe3500704,0x03a00007,0xe12fff1e}),value==0x100000?7:value,"ARM compare with #4, #14",[value](InterpState& s){s.setRegister(arm32::kRn(0),value,4);});
    for (u64 value : {u64{0x80000000}, u64{0x80}, u64{8}})
        run(Arch::kArm32,words({0xe3100480,0x13a00009,0xe12fff1e}),value==0x80000000?9:value,"ARM test of #128, #8",[value](InterpState& s){s.setRegister(arm32::kRn(0),value,4);});
}

// The address of every form of a memory operand (BLK-24). RDX, RSI and RDI have bits that 32-bit addressing drops.
void x86Operands() {
    static constexpr u64 kFs = 0x700000, kGs = 0x710000, kMarker = 0x44332211;
    const auto setup = [](u64 address) {
        return [=](InterpState& s) {
            const u8 word = s.arch() == Arch::kX86_32 ? 4 : 8;
            const std::pair<u64, u64> registers[] = {{x86::kRbx, word == 4 ? 0x12345000 : 0x5000}, {x86::kRcx, 0x10}, {x86::kRdx, 0x300000020}, {x86::kRsi, 0x500005100},
                                                     {x86::kRdi, 0x9ffffff00}, {x86::kFsBase, kFs}, {x86::kGsBase, kGs}};
            for (const auto& [reg, value] : registers) s.setRegister(reg, word == 4 ? value & 0xffffffff : value, word);
            s.memory().write(address, InterpValue::concrete(kMarker, 4), 4);
        };
    };
    struct Form { const char* name; std::vector<u8> bytes; u64 address; };
    const auto load = [&](Arch arch, const Form& form) {
        auto bytes = form.bytes;
        bytes.push_back(0xc3);
        run(arch, bytes, kMarker, std::string("x86 mov eax, ") + form.name, setup(form.address));
    };
    for (const Form& form : std::vector<Form>{
             {"[rbx+riz*1]", {0x8b, 0x04, 0x23}, 0x5000}, {"[rbx+riz*8]", {0x8b, 0x04, 0xe3}, 0x5000}, {"[rbx+riz*1+0x10]", {0x8b, 0x44, 0x23, 0x10}, 0x5010},
             {"[rbx+rcx*8]", {0x8b, 0x04, 0xcb}, 0x5080}, {"[rcx*8+0x5000]", {0x8b, 0x04, 0xcd, 0, 0x50, 0, 0}, 0x5080}, {"[0x5000]", {0x8b, 0x04, 0x25, 0, 0x50, 0, 0}, 0x5000},
             {"[0xffffffffffffffe0]", {0x8b, 0x04, 0x25, 0xe0, 0xff, 0xff, 0xff}, 0xffffffffffffffe0}, {"[rip+0x100]", {0x8b, 0x05, 0, 1, 0, 0}, 0x1106},
             {"[esi]", {0x67, 0x8b, 0x06}, 0x5100}, {"[esi+eiz*1]", {0x67, 0x8b, 0x04, 0x26}, 0x5100}, {"[esi+edx*4]", {0x67, 0x8b, 0x04, 0x96}, 0x5180},
             {"[edx*4+0x5000]", {0x67, 0x8b, 0x04, 0x95, 0, 0x50, 0, 0}, 0x5080}, {"[edi+0x5200], over the end", {0x67, 0x8b, 0x87, 0, 0x52, 0, 0}, 0x5100},
             {"[edi+esi], over the end", {0x67, 0x8b, 0x04, 0x37}, 0x5000}, {"[0xffffffe0]", {0x67, 0x8b, 0x04, 0x25, 0xe0, 0xff, 0xff, 0xff}, 0xffffffe0},
             {"[eip+0x100]", {0x67, 0x8b, 0x05, 0, 1, 0, 0}, 0x1107}, {"fs:[0x28]", {0x64, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0}, kFs + 0x28},
             {"fs:[-0x20]", {0x64, 0x8b, 0x04, 0x25, 0xe0, 0xff, 0xff, 0xff}, kFs - 0x20}, {"gs:[0]", {0x65, 0x8b, 0x04, 0x25, 0, 0, 0, 0}, kGs},
             {"gs:[rbx+rcx*8]", {0x65, 0x8b, 0x04, 0xcb}, kGs + 0x5080}, {"fs:[rbx+8]", {0x64, 0x8b, 0x43, 0x08}, kFs + 0x5008},
             {"gs:[edx*8+0x1480]", {0x65, 0x67, 0x8b, 0x04, 0xd5, 0x80, 0x14, 0, 0}, kGs + 0x1580}, {"gs:[esi]", {0x65, 0x67, 0x8b, 0x06}, kGs + 0x5100},
             {"fs:[edi+0x5200], over the end", {0x64, 0x67, 0x8b, 0x87, 0, 0x52, 0, 0}, kFs + 0x5100}, {"ds:[rbx]", {0x3e, 0x8b, 0x03}, 0x5000}, {"cs:[rbx]", {0x2e, 0x8b, 0x03}, 0x5000}})
        load(Arch::kX86_64, form);
    for (const Form& form : std::vector<Form>{
             {"[ebx+eiz*1+0x10] in 32-bit code", {0x8b, 0x44, 0x23, 0x10}, 0x12345010}, {"fs:[0] in 32-bit code", {0x64, 0xa1, 0, 0, 0, 0}, kFs},
             {"gs:[0x14] in 32-bit code", {0x65, 0xa1, 0x14, 0, 0, 0}, kGs + 0x14}, {"es:[ebx]", {0x26, 0x8b, 0x03}, 0x12345000}, {"[bx]", {0x67, 0x8b, 0x07}, 0x5000},
             {"[bx+di+0x5200], over the end", {0x67, 0x8b, 0x81, 0, 0x52}, 0xa100}, {"[0x5000] of 16 bits", {0x67, 0x8b, 0x06, 0, 0x50}, 0x5000}, {"fs:[bx]", {0x64, 0x67, 0x8b, 0x07}, kFs + 0x5000}})
        load(Arch::kX86_32, form);
    // Only the source of a string instruction can have a segment.
    load(Arch::kX86_64, {"[rdi-4] behind movsd from fs:[rsi]", {0x64, 0xa5, 0x8b, 0x47, 0xfc}, kFs + 0x500005100});
    load(Arch::kX86_64, {"[rdi-4] behind rep movsb from gs:[rsi]", {0xb9, 4, 0, 0, 0, 0x65, 0xf3, 0xa4, 0x8b, 0x47, 0xfc}, kGs + 0x500005100});
    load(Arch::kX86_64, {"[rbx], loaded by lodsd from gs:[rsi]", {0x65, 0xad}, kGs + 0x500005100});

    // Written with one form and read with a plain one.
    const auto store = [&](const char* name, std::vector<u8> bytes, u32 address) {
        for (u8 byte : {0x8b, 0x04, 0x25}) bytes.push_back(byte);
        for (unsigned n = 0; n < 4; ++n) bytes.push_back(static_cast<u8>(address >> (n * 8)));
        bytes.push_back(0xc3);
        run(Arch::kX86_64, bytes, 0x20, std::string("x86 mov ") + name + ", edx", setup(address));
    };
    store("[rbx+riz*8]", {0x89, 0x14, 0xe3}, 0x5000); store("[esi]", {0x67, 0x89, 0x16}, 0x5100); store("[edi+0x5200]", {0x67, 0x89, 0x97, 0, 0x52, 0, 0}, 0x5100);
    store("fs:[0x28]", {0x64, 0x89, 0x14, 0x25, 0x28, 0, 0, 0}, kFs + 0x28); store("gs:[esi]", {0x65, 0x67, 0x89, 0x16}, kGs + 0x5100);

    // `lea` keeps the offset: no segment takes part.
    const auto computed = [&](const char* name, const std::vector<u8>& bytes, u64 value) { run(Arch::kX86_64, bytes, value, std::string("x86 lea ") + name, setup(0x5000)); };
    computed("rax, [rbx+riz*8]", {0x48, 0x8d, 0x04, 0xe3, 0xc3}, 0x5000); computed("eax, [edi+1]", {0x67, 0x8d, 0x47, 0x01, 0xc3}, 0xffffff01);
    computed("rax, [edi+esi]", {0x67, 0x48, 0x8d, 0x04, 0x37, 0xc3}, 0x5000); computed("rax, fs:[rbx+8]", {0x64, 0x48, 0x8d, 0x43, 0x08, 0xc3}, 0x5008);
    computed("eax, [rdi+rsi]", {0x8d, 0x04, 0x37, 0xc3}, 0x5000); computed("rax, [rdi+rsi]", {0x48, 0x8d, 0x04, 0x37, 0xc3}, 0xf00005000);

    // No model: one marked instruction, and IR that the verifier accepts.
    for (const auto& [name, bytes] : std::vector<std::pair<const char*, std::vector<u8>>>{
             {"scasb [edi]", {0x67, 0xae}}, {"fnstenv", {0xd9, 0x74, 0x24, 0xe0}}, {"fldenv", {0xd9, 0x64, 0x24, 0xe0}}, {"fnsave", {0xdd, 0x37}}, {"frstor", {0xdd, 0x27}},
             {"fxsave", {0x0f, 0xae, 0x07}}, {"fxrstor", {0x0f, 0xae, 0x0f}}, {"xsave", {0x0f, 0xae, 0x27}}, {"stmxcsr", {0x0f, 0xae, 0x1f}},
             {"fbld", {0xdf, 0x27}}, {"fbstp", {0xdf, 0x37}}, {"cmpxchg16b", {0xf0, 0x48, 0x0f, 0xc7, 0x0f}}, {"vmovups ymm", {0xc5, 0xfc, 0x10, 0x07}},
             {"enter 16, 1", {0xc8, 0x10, 0, 1}}, {"repne movsb", {0xf2, 0xa4}}, {"shld ax, cx, 20", {0x66, 0x0f, 0xa4, 0xc8, 0x14}}, {"vmovups zmm", {0x62, 0xf1, 0x7c, 0x48, 0x10, 0x07}}, {"mov eax, fs", {0x8c, 0xe0}}, {"mov fs, eax", {0x8e, 0xe0}}, {"push fs", {0x0f, 0xa0}}, {"pop gs", {0x0f, 0xa9}}}) {
        auto code = bytes;
        code.push_back(0xc3);
        run(Arch::kX86_64, code, 0, std::string("x86 ") + name, setup(0x5000), 1);
    }
}

/// `pushal` and `popal` only exist in 32-bit code, which the computers that run the other cases cannot execute.
void x86AllRegisters() {
    static constexpr u64 kPlaces[] = {x86::kRdi, x86::kRsi, x86::kRbp, x86::kRsp, x86::kRbx, x86::kRdx, x86::kRcx, x86::kRax};
    const auto setup = [](InterpState& s) { for (u64 place : kPlaces) if (place != x86::kRsp) s.setRegister(place, 0x1000 + place, 4); };
    for (u8 n = 0; n < 8; ++n) {
        const u8 at = static_cast<u8>(n * 4);
        if (kPlaces[n] != x86::kRsp) run(Arch::kX86_32, {0x60, 0x8b, 0x44, 0x24, at, 0x83, 0xc4, 0x20, 0xc3}, 0x1000 + kPlaces[n], "x86 pushal; mov eax, [esp+" + std::to_string(at) + "]", setup);
    }
    run(Arch::kX86_32, {0x60, 0x8b, 0x44, 0x24, 0x0c, 0x2b, 0xc4, 0x83, 0xc4, 0x20, 0xc3}, 32, "x86 pushal stores the stack pointer from before it", setup);
    // Each register is changed between the two, and the stack pointer that `pushal` stored as well.
    for (u8 n = 0; n < 8; ++n) {
        const u8 number = static_cast<u8>(7 - n);
        if (kPlaces[n] == x86::kRsp) continue;
        run(Arch::kX86_32, {0x60, 0xc7, 0x44, 0x24, 0x0c, 0, 0, 0, 0, 0x31, static_cast<u8>(0xc0 | number * 9), 0x61, 0x89, static_cast<u8>(0xc0 | number << 3), 0xc3}, 0x1000 + kPlaces[n],
            "x86 popal, register " + std::to_string(number), setup);
    }
}

/// `adcx` has the carry flag for itself and `adox` the overflow flag. Few processors that run the other cases know them.
void x86TwoCarries() {
    const struct { u32 left, right; bool in; u32 sum; bool out; } sums[] = {
        {5, 7, false, 12, false}, {5, 7, true, 13, false}, {0x7fffffff, 1, false, 0x80000000, false}, {0x80000000, 0x80000000, false, 0, true},
        {0xffffffff, 0, true, 0, true}, {0xffffffff, 1, false, 0, true}, {0xffffffff, 0xffffffff, true, 0xffffffff, true}, {0xfffffffe, 1, true, 0, true}};
    for (const bool other : {false, true}) {
        const std::string name = other ? "x86 adox" : "x86 adcx";
        const std::vector<u8> add{static_cast<u8>(other ? 0xf3 : 0x66), 0x0f, 0x38, 0xf6, 0xc1};  // eax, ecx
        const auto with = [&](std::initializer_list<u8> rest) { auto code = add; code.insert(code.end(), rest); return code; };
        const auto takesOwn = with({0x0f, static_cast<u8>(other ? 0x90 : 0x92), 0xc0, 0x0f, 0xb6, 0xc0, 0xc3});    // seto/setb al; movzx eax, al; ret
        const auto takesOther = with({0x0f, static_cast<u8>(other ? 0x92 : 0x90), 0xc0, 0x0f, 0xb6, 0xc0, 0xc3});
        for (const auto& row : sums) {
            const auto setup = [&](InterpState& s) {
                s.setRegister(x86::kRax, row.left, 8); s.setRegister(x86::kRcx, row.right, 8);
                s.setRegister(other ? x86::kFlagOf : x86::kFlagCf, row.in, 1); s.setRegister(other ? x86::kFlagCf : x86::kFlagOf, !row.in, 1);
            };
            const std::string label = name + " " + std::to_string(row.left) + " and " + std::to_string(row.right);
            run(Arch::kX86_64, with({0xc3}), row.sum, label, setup);
            run(Arch::kX86_64, takesOwn, row.out, label + ", the carry", setup);
            run(Arch::kX86_64, takesOther, !row.in, label + ", the other flag", setup);
        }
    }
}

/// How often operation `op` stands in the lifted code of a function, and what the code looks like around repeated instructions.
struct Lifted {
    IrFunction ir;
    unsigned count(MintOp op) const { unsigned n = 0; for (const IrInsn& insn : ir.insns) n += insn.op == op; return n; }
    bool readsDirection() const {
        const Varnode direction = Varnode::reg(x86::kFlagDf, 1);
        for (const IrInsn& insn : ir.insns) if (insn.a == direction || insn.b == direction || insn.c == direction) return true;
        return false;
    }
    /// The blocks that go back to themselves.
    std::vector<const IrBlock*> loops() const {
        std::vector<const IrBlock*> found;
        for (const IrBlock& block : ir.blocks) for (const u32 next : block.successors) if (next == block.id) found.push_back(&block);
        return found;
    }
};
Lifted liftX86(const std::vector<u8>& bytes, const std::string& label) {
    Lifted result; ElfImage image; CodeAnalyzer analyzer; Lifter lifter;
    CodeAnalyzer::Options options; options.linearSweepFallback = false;
    expect(image.loadRaw(ByteView(bytes.data(), bytes.size()), Arch::kX86_64, 0x1000, 0x1000).ok() && analyzer.analyze(image, options).ok() && analyzer.functionAt(0x1000) &&
           lifter.open(Arch::kX86_64).ok() && lifter.liftFunction(*analyzer.functionAt(0x1000), image.memory(), &result.ir).ok(), label + " lifts");
    const auto invalid = result.ir.verify();
    if (!expect(invalid.empty(), label + " is valid")) for (const auto& error : invalid) std::cerr << error << '\n';
    expect(result.ir.intrinsicCount == 0, label + " has a model");
    return result;
}

/// Instructions that repeat are a loop of one block, and the direction flag is known unless the program hides it.
void x86Strings() {
    const auto once = liftX86({0xaa, 0xc3}, "stosb");
    expect(once.loops().empty() && once.count(MintOp::kCondBranch) == 0, "stosb runs once");
    const auto counted = liftX86({0xf3, 0xaa, 0xc3}, "rep stosb");
    expect(counted.loops().size() == 1 && counted.count(MintOp::kCondBranch) == 2, "rep stosb tests the count before the first step and after each");
    expect(counted.loops().size() == 1 && counted.loops()[0]->start == 0x1000 && counted.loops()[0]->successors[0] == counted.loops()[0]->id, "rep stosb goes back to itself");
    const auto known = liftX86({0xb9, 4, 0, 0, 0, 0xf3, 0xab, 0xc3}, "mov ecx, 4; rep stosd");
    expect(known.loops().size() == 1 && known.count(MintOp::kCondBranch) == 1, "a count that is known not to be 0 needs no test");
    const auto none = liftX86({0xb9, 0, 0, 0, 0, 0xf3, 0xab, 0xc3}, "mov ecx, 0; rep stosd");
    expect(none.count(MintOp::kCondBranch) == 2, "a count of 0 keeps the test");
    const auto changed = liftX86({0xb9, 4, 0, 0, 0, 0x01, 0xc1, 0xf3, 0xab, 0xc3}, "mov ecx, 4; add ecx, eax; rep stosd");
    expect(changed.count(MintOp::kCondBranch) == 2, "a count that changes behind its constant keeps the test");
    const auto called = liftX86({0xb9, 4, 0, 0, 0, 0xff, 0xd0, 0xf3, 0xab, 0xc3}, "mov ecx, 4; call rax; rep stosd");
    expect(called.count(MintOp::kCondBranch) == 2, "a call between the constant and the instruction keeps the test");
    const auto part = liftX86({0xb1, 4, 0xf3, 0xaa, 0xc3}, "mov cl, 4; rep stosb");
    expect(part.count(MintOp::kCondBranch) == 2, "a constant in a part of the count keeps the test");

    const auto steps = [](const Lifted& code) {  // The constants that are added to a pointer.
        std::vector<i64> found;
        for (const IrInsn& insn : code.ir.insns) if (insn.op == MintOp::kCopy && insn.a.isConstant() && insn.a.size == 8 && insn.dest.isTemp()) found.push_back(static_cast<i64>(insn.a.offset));
        return found;
    };
    const auto direction = [&](const char* name, const std::vector<u8>& bytes, const std::vector<i64>& expected) {
        const auto code = liftX86(bytes, name);
        expect(code.readsDirection() == expected.empty(), std::string(name) + (expected.empty() ? ": the direction is open" : ": the direction is known"));
        if (!expected.empty()) expect(steps(code) == expected, std::string(name) + ": the pointers move the right way");
    };
    direction("movsb", {0xa4, 0xc3}, {1});
    direction("std; movsd; cld; movsd", {0xfd, 0xa5, 0xfc, 0xa5, 0xc3}, {-4, 4});
    direction("std; call rax; movsw", {0xfd, 0xff, 0xd0, 0x66, 0xa5, 0xc3}, {2});  // Every convention passes and returns it clear.
    direction("popfq; movsb", {0x9d, 0xa4, 0xc3}, {});
    direction("popfq; std; movsb", {0x9d, 0xfd, 0xa4, 0xfc, 0xc3}, {-1});
    direction("std on one of two ways", {0x85, 0xff, 0x74, 0x01, 0xfd, 0xa4, 0xfc, 0xc3}, {});
    direction("std on both ways", {0xfd, 0x85, 0xff, 0x74, 0x01, 0x90, 0xa4, 0xfc, 0xc3}, {-1});
    // std; again: movsb; dec ecx; jne again; cld; ret
    direction("std in front of a loop", {0xfd, 0xa4, 0xff, 0xc9, 0x75, 0xfb, 0xfc, 0xc3}, {-1});
    // again: movsb; std; dec ecx; jne again; cld; ret: the second round goes the other way.
    direction("std inside a loop", {0xa4, 0xfd, 0xff, 0xc9, 0x75, 0xfa, 0xfc, 0xc3}, {});
}

/// With `lock` a bit changes in one step that nobody can come between.
void x86LockedBits() {
    const struct { const char* name; u8 opcode, extension; MintOp atomic; } rows[] = {
        {"bts", 0xab, 5, MintOp::kAtomicOr}, {"btr", 0xb3, 6, MintOp::kAtomicAnd}, {"btc", 0xbb, 7, MintOp::kAtomicXor}};
    for (const auto& row : rows) {
        const std::string name = row.name;
        const auto plain = liftX86({0x0f, row.opcode, 0x07, 0xc3}, name + " [rdi], eax");
        expect(plain.count(row.atomic) == 0 && plain.count(MintOp::kStore) == 1, name + " reads and then writes");
        for (const auto& bytes : {std::vector<u8>{0xf0, 0x0f, row.opcode, 0x07, 0xc3}, std::vector<u8>{0xf0, 0x0f, 0xba, static_cast<u8>(row.extension << 3 | 7), 3, 0xc3}}) {
            const auto locked = liftX86(bytes, "lock " + name);
            expect(locked.count(row.atomic) == 1 && locked.count(MintOp::kStore) == 0, "lock " + name + " is one operation");
        }
    }
}

void riscvContracts(Arch architecture) {
    const u8 width=architecture==Arch::kRiscV32?4:8;
    const u64 mask=width==4?0xffffffff:~u64{0};
    run(architecture,words({0x00700513,0x00550513,0xffe50513,0x00008067}),10,"RISC-V scalar arithmetic");
    run(architecture,halves({0x451d,0x0515,0x1579,0x8082}),10,"RISC-V compressed scalar arithmetic");
    run(architecture,words({0x00700013,0x00900513,0x00008067}),9,"RISC-V x0 write is discarded");
    run(architecture,words({0x00058503,0x00008067}),mask-127,"RISC-V signed byte load",[width](InterpState& s){s.setRegister(riscv::kXn(11),0x3000,width);s.memory().writeByte(0x3000,0x80);});
    run(architecture,words({0x0005c503,0x00008067}),0x80,"RISC-V unsigned byte load",[width](InterpState& s){s.setRegister(riscv::kXn(11),0x3000,width);s.memory().writeByte(0x3000,0x80);});
    run(architecture,words({0x00a5a023,0x0005a503,0x00150513,0x00008067}),8,"RISC-V load/store roundtrip",[width](InterpState& s){s.setRegister(riscv::kXn(10),7,width);s.setRegister(riscv::kXn(11),0x3000,width);});
    run(architecture,words({0x02c5d533,0x00008067}),mask,"RISC-V unsigned division by zero",[width](InterpState& s){s.setRegister(riscv::kXn(11),42,width);s.setRegister(riscv::kXn(12),0,width);});
    run(architecture,words({0x02c5e533,0x00008067}),42,"RISC-V signed remainder by zero",[width](InterpState& s){s.setRegister(riscv::kXn(11),42,width);s.setRegister(riscv::kXn(12),0,width);});
    const u64 minimum=u64{1}<<(width*8-1);
    run(architecture,words({0x02c5c533,0x00008067}),minimum,"RISC-V signed division overflow",[width,minimum,mask](InterpState& s){s.setRegister(riscv::kXn(11),minimum,width);s.setRegister(riscv::kXn(12),mask,width);});
    for(u64 value:{u64{0},u64{1}})
        run(architecture,words({0x00050863,0x00700513,0x00008067,0x00000013,0x00900513,0x00008067}),value?7:9,
            "RISC-V conditional branch",[width,value](InterpState& s){s.setRegister(riscv::kXn(10),value,width);});
    if(width==8)run(architecture,words({0x0005051b,0x00008067}),0xffffffff80000000,"RV64 ADDIW sign-extends low word",[](InterpState& s){s.setRegister(riscv::kXn(10),0x1234567880000000,8);});
}

/// Zba, Zbb and Zbs against their definitions, with rd equal to a source as well.
void riscvBitManipulation(Arch architecture) {
    const bool wide = architecture == Arch::kRiscV64;
    const unsigned bits = wide ? 64 : 32;
    const u64 mask = wide ? ~u64{0} : 0xffffffff;
    const auto extend = [](u64 value, unsigned from) { return static_cast<u64>(static_cast<i64>(value << (64 - from)) >> (64 - from)); };
    const auto rotate = [](u64 value, unsigned count, unsigned width) {
        const u64 all = width == 64 ? ~u64{0} : (u64{1} << width) - 1;
        value &= all;
        count %= width;
        return count == 0 ? value : ((value >> count) | (value << (width - count))) & all;
    };
    const auto leading = [](u64 value, unsigned width) { unsigned n = 0; while (n < width && ((value >> (width - 1 - n)) & 1) == 0) ++n; return u64{n}; };
    const auto trailing = [](u64 value, unsigned width) { unsigned n = 0; while (n < width && ((value >> n) & 1) == 0) ++n; return u64{n}; };
    const auto population = [](u64 value, unsigned width) { u64 n = 0; for (unsigned i = 0; i < width; ++i) n += (value >> i) & 1; return n; };
    using Answer = std::function<u64(u64, u64)>;
    struct Case { const char* name; u32 word; Answer answer; };
    std::vector<Case> cases{
        {"sh1add", 0x20c5a533, [](u64 a, u64 b) { return (a << 1) + b; }}, {"sh2add", 0x20c5c533, [](u64 a, u64 b) { return (a << 2) + b; }},
        {"sh3add", 0x20c5e533, [](u64 a, u64 b) { return (a << 3) + b; }}, {"andn", 0x40c5f533, [](u64 a, u64 b) { return a & ~b; }},
        {"orn", 0x40c5e533, [](u64 a, u64 b) { return a | ~b; }}, {"xnor", 0x40c5c533, [](u64 a, u64 b) { return ~(a ^ b); }},
        {"max", 0x0ac5e533, [&](u64 a, u64 b) { return static_cast<i64>(extend(a, bits)) > static_cast<i64>(extend(b, bits)) ? a : b; }},
        {"min", 0x0ac5c533, [&](u64 a, u64 b) { return static_cast<i64>(extend(a, bits)) < static_cast<i64>(extend(b, bits)) ? a : b; }},
        {"maxu", 0x0ac5f533, [](u64 a, u64 b) { return a > b ? a : b; }}, {"minu", 0x0ac5d533, [](u64 a, u64 b) { return a < b ? a : b; }},
        {"rol", 0x60c59533, [&](u64 a, u64 b) { return rotate(a, bits - static_cast<unsigned>(b % bits), bits); }},
        {"ror", 0x60c5d533, [&](u64 a, u64 b) { return rotate(a, static_cast<unsigned>(b % bits), bits); }},
        {"rori", 0x6075d513, [&](u64 a, u64) { return rotate(a, 7, bits); }},
        {"bclr", 0x48c59533, [&](u64 a, u64 b) { return a & ~(u64{1} << (b % bits)); }}, {"bext", 0x48c5d533, [&](u64 a, u64 b) { return (a >> (b % bits)) & 1; }},
        {"binv", 0x68c59533, [&](u64 a, u64 b) { return a ^ (u64{1} << (b % bits)); }}, {"bset", 0x28c59533, [&](u64 a, u64 b) { return a | (u64{1} << (b % bits)); }},
        {"bclri", 0x49f59513, [](u64 a, u64) { return a & ~(u64{1} << 31); }}, {"bexti", 0x49f5d513, [](u64 a, u64) { return (a >> 31) & 1; }},
        {"binvi", 0x69f59513, [](u64 a, u64) { return a ^ (u64{1} << 31); }}, {"bseti", 0x29f59513, [](u64 a, u64) { return a | (u64{1} << 31); }},
        {"clz", 0x60059513, [&](u64 a, u64) { return leading(a, bits); }}, {"ctz", 0x60159513, [&](u64 a, u64) { return trailing(a, bits); }},
        {"cpop", 0x60259513, [&](u64 a, u64) { return population(a, bits); }}, {"sext.b", 0x60459513, [&](u64 a, u64) { return extend(a, 8); }},
        {"sext.h", 0x60559513, [&](u64 a, u64) { return extend(a, 16); }}, {"zext.h", wide ? 0x0805c53bu : 0x0805c533u, [](u64 a, u64) { return a & 0xffff; }},
        {"rev8", wide ? 0x6b85d513u : 0x6985d513u, [&](u64 a, u64) { u64 r = 0; for (unsigned i = 0; i < bits; i += 8) r |= ((a >> i) & 0xff) << (bits - 8 - i); return r; }},
    };
    if (wide) {
        const auto low = [](u64 value) { return value & 0xffffffff; };
        const std::vector<Case> words64{
            {"add.uw", 0x08c5853b, [low](u64 a, u64 b) { return low(a) + b; }}, {"sh1add.uw", 0x20c5a53b, [low](u64 a, u64 b) { return (low(a) << 1) + b; }},
            {"sh2add.uw", 0x20c5c53b, [low](u64 a, u64 b) { return (low(a) << 2) + b; }}, {"sh3add.uw", 0x20c5e53b, [low](u64 a, u64 b) { return (low(a) << 3) + b; }},
            {"slli.uw", 0x0895951b, [low](u64 a, u64) { return low(a) << 9; }},
            {"rolw", 0x60c5953b, [&](u64 a, u64 b) { return extend(rotate(a, 32 - static_cast<unsigned>(b % 32), 32), 32); }},
            {"rorw", 0x60c5d53b, [&](u64 a, u64 b) { return extend(rotate(a, static_cast<unsigned>(b % 32), 32), 32); }},
            {"roriw", 0x6075d51b, [&](u64 a, u64) { return extend(rotate(a, 7, 32), 32); }},
            {"clzw", 0x6005951b, [&](u64 a, u64) { return leading(a, 32); }}, {"ctzw", 0x6015951b, [&](u64 a, u64) { return trailing(a, 32); }},
            {"cpopw", 0x6025951b, [&](u64 a, u64) { return population(a, 32); }}, {"bseti 63", 0x2bf59513, [](u64 a, u64) { return a | (u64{1} << 63); }},
            {"bexti 63", 0x4bf5d513, [](u64 a, u64) { return a >> 63; }}, {"rori 41", 0x6295d513, [&](u64 a, u64) { return rotate(a, 41, 64); }},
        };
        cases.insert(cases.end(), words64.begin(), words64.end());
    }
    for (const Case& c : cases)
        for (const auto& [left, right] : std::vector<std::pair<u64, u64>>{{0, 0}, {0x8000000080000001, 1}, {0x0123456789abcdef, 0xffffffffffffffff}, {0xfffffffffffff880, 0x20}, {5, 63}})
            for (const bool alias : {false, true}) {
                const u32 word = alias ? (c.word & ~(u32{31} << 7)) | (u32{11} << 7) : c.word;  // rd = a1 = rs1
                const u64 a = left & mask, b = right & mask;
                run(architecture, alias ? words({word, 0x00058513, 0x00008067}) : words({word, 0x00008067}), c.answer(a, b) & mask, std::string("RISC-V ") + c.name,
                    [a, b, bits](InterpState& s) { s.setRegister(riscv::kXn(11), a, bits / 8); s.setRegister(riscv::kXn(12), b, bits / 8); });
            }
}

/// `blxeq r3`: the link register changes and the call happens only when Z is set.
void armConditionalCall(Arch architecture) {
    const auto bytes = architecture == Arch::kArm32 ? words({0xe3500000, 0x012fff33, 0xe3a00009, 0xe12fff1e})
                                                    : halves({0x2800, 0xbf08, 0x4798, 0x2009, 0x4770});
    ElfImage image; CodeAnalyzer analyzer; Lifter lifter; IrFunction function;
    CodeAnalyzer::Options analysis; analysis.linearSweepFallback = false;
    if (!expect(image.loadRaw(ByteView(bytes.data(), bytes.size()), architecture, 0x1000, 0x1000).ok() && analyzer.analyze(image, analysis).ok() && analyzer.functionAt(0x1000) &&
                lifter.open(architecture).ok() && lifter.liftFunction(*analyzer.functionAt(0x1000), image.memory(), &function).ok() && function.verify().empty() &&
                function.intrinsicCount == 0, "ARM conditional BLX lifts")) return;
    const u64 link = architecture == Arch::kArm32 ? 0x1008 : 0x1007;  // Thumb links with its mode bit.
    for (const bool taken : {false, true}) {
        Emulator emulator(architecture);
        emulator.state().setRegister(arm32::kRn(0), taken ? 0 : 1, 4);
        emulator.state().setRegister(arm32::kRn(3), 0x2469, 4);
        emulator.state().setRegister(arm32::kLr, 0x8001, 4);
        InterpOptions options; options.stopOnCall = true;
        InterpResult result;
        const bool ran = emulator.run(function, options, &result).ok();
        expect(ran && result.calls.size() == (taken ? 1u : 0u) && result.returned == !taken, "ARM conditional BLX calls only when its condition holds");
        expect(!taken || result.calls[0].target == 0x2468, "ARM BLX target drops the mode bit");
        expect(emulator.state().registerValue(arm32::kLr, 4).bits == (taken ? link : 0x8001), "ARM conditional BLX writes LR only when taken");
    }
}

/// `jalr ra, 0(ra)` jumps to the old ra and links the next instruction.
void riscvLinkAlias(Arch architecture) {
    const auto bytes = words({0x000080e7, 0x00008067});
    ElfImage image; CodeAnalyzer analyzer; Lifter lifter; IrFunction function;
    CodeAnalyzer::Options analysis; analysis.linearSweepFallback = false;
    if (!expect(image.loadRaw(ByteView(bytes.data(), bytes.size()), architecture, 0x1000, 0x1000).ok() && analyzer.analyze(image, analysis).ok() && analyzer.functionAt(0x1000) &&
                lifter.open(architecture).ok() && lifter.liftFunction(*analyzer.functionAt(0x1000), image.memory(), &function).ok(), "RISC-V jalr ra, ra lifts")) return;
    const u8 width = architecture == Arch::kRiscV32 ? 4 : 8;
    Emulator emulator(architecture);
    emulator.state().setRegister(riscv::kXn(1), 0x2468, width);
    InterpOptions options; options.stopOnCall = true;
    InterpResult result;
    expect(emulator.run(function, options, &result).ok() && result.calls.size() == 1 && result.calls[0].target == 0x2468, "RISC-V jalr reads the old ra as its target");
    expect(emulator.state().registerValue(riscv::kXn(1), width).bits == 0x1004, "RISC-V jalr links the next instruction");
}
}
int main(){
    armContracts(); armConditionalCall(Arch::kArm32); armConditionalCall(Arch::kThumb);
    x86Operands(); x86AllRegisters(); x86TwoCarries(); x86Strings(); x86LockedBits();
    for (Arch arch : {Arch::kRiscV32, Arch::kRiscV64}) { riscvContracts(arch); riscvBitManipulation(arch); riscvLinkAlias(arch); }
    std::cout<<"Native ISA lift/execute/decompile contracts: "<<checks<<" checks, "<<failures<<" failures\n";
    return failures?1:0;
}
