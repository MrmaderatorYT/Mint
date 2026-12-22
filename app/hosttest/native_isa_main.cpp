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
std::vector<u8> halves(std::initializer_list<u16> instructions) {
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
    emulator.state().memory().map(image.memory());
    if (arm) {
        emulator.state().setRegister(arm32::kLr, 0x8001, 4);
        emulator.state().setRegister(arm32::kSp, 0x4000, 4);
        emulator.state().setRegister(arm32::kFlagC, 1, 1);
    } else if (architecture == Arch::kRiscV32 || architecture == Arch::kRiscV64) {
        emulator.state().setRegister(riscv::kXn(1), 0x8000, width);
        emulator.state().setRegister(riscv::kSp, 0x4000, width);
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
    for (Arch arch : {Arch::kRiscV32, Arch::kRiscV64}) { riscvContracts(arch); riscvBitManipulation(arch); riscvLinkAlias(arch); }
    std::cout<<"Native ISA lift/execute/decompile contracts: "<<checks<<" checks, "<<failures<<" failures\n";
    return failures?1:0;
}
