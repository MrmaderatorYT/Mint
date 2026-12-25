#include "mint/loader/dex_code.h"

#include <algorithm>
#include <cstdio>

namespace mint {
namespace {

struct Opcode { u8 first; DexFormat format; const char* names; DexIndex kind = DexIndex::kNone; };

/// Opcodes in their order. The names of one row stand next to each other and have the same layout. Between the rows are
/// numbers that no instruction has.
constexpr Opcode kOpcodes[] = {
    {0x00, DexFormat::k10x, "nop"},
    {0x01, DexFormat::k12x, "move"},
    {0x02, DexFormat::k22x, "move/from16"},
    {0x03, DexFormat::k32x, "move/16"},
    {0x04, DexFormat::k12x, "move-wide"},
    {0x05, DexFormat::k22x, "move-wide/from16"},
    {0x06, DexFormat::k32x, "move-wide/16"},
    {0x07, DexFormat::k12x, "move-object"},
    {0x08, DexFormat::k22x, "move-object/from16"},
    {0x09, DexFormat::k32x, "move-object/16"},
    {0x0a, DexFormat::k11x, "move-result move-result-wide move-result-object move-exception"},
    {0x0e, DexFormat::k10x, "return-void"},
    {0x0f, DexFormat::k11x, "return return-wide return-object"},
    {0x12, DexFormat::k11n, "const/4"},
    {0x13, DexFormat::k21s, "const/16"},
    {0x14, DexFormat::k31i, "const"},
    {0x15, DexFormat::k21h, "const/high16"},
    {0x16, DexFormat::k21s, "const-wide/16"},
    {0x17, DexFormat::k31i, "const-wide/32"},
    {0x18, DexFormat::k51l, "const-wide"},
    {0x19, DexFormat::k21h, "const-wide/high16"},
    {0x1a, DexFormat::k21c, "const-string", DexIndex::kString},
    {0x1b, DexFormat::k31c, "const-string/jumbo", DexIndex::kString},
    {0x1c, DexFormat::k21c, "const-class", DexIndex::kType},
    {0x1d, DexFormat::k11x, "monitor-enter monitor-exit"},
    {0x1f, DexFormat::k21c, "check-cast", DexIndex::kType},
    {0x20, DexFormat::k22c, "instance-of", DexIndex::kType},
    {0x21, DexFormat::k12x, "array-length"},
    {0x22, DexFormat::k21c, "new-instance", DexIndex::kType},
    {0x23, DexFormat::k22c, "new-array", DexIndex::kType},
    {0x24, DexFormat::k35c, "filled-new-array", DexIndex::kType},
    {0x25, DexFormat::k3rc, "filled-new-array/range", DexIndex::kType},
    {0x26, DexFormat::k31t, "fill-array-data"},
    {0x27, DexFormat::k11x, "throw"},
    {0x28, DexFormat::k10t, "goto"},
    {0x29, DexFormat::k20t, "goto/16"},
    {0x2a, DexFormat::k30t, "goto/32"},
    {0x2b, DexFormat::k31t, "packed-switch sparse-switch"},
    {0x2d, DexFormat::k23x, "cmpl-float cmpg-float cmpl-double cmpg-double cmp-long"},
    {0x32, DexFormat::k22t, "if-eq if-ne if-lt if-ge if-gt if-le"},
    {0x38, DexFormat::k21t, "if-eqz if-nez if-ltz if-gez if-gtz if-lez"},
    {0x44, DexFormat::k23x, "aget aget-wide aget-object aget-boolean aget-byte aget-char aget-short "
                            "aput aput-wide aput-object aput-boolean aput-byte aput-char aput-short"},
    {0x52, DexFormat::k22c, "iget iget-wide iget-object iget-boolean iget-byte iget-char iget-short "
                            "iput iput-wide iput-object iput-boolean iput-byte iput-char iput-short", DexIndex::kField},
    {0x60, DexFormat::k21c, "sget sget-wide sget-object sget-boolean sget-byte sget-char sget-short "
                            "sput sput-wide sput-object sput-boolean sput-byte sput-char sput-short", DexIndex::kField},
    {0x6e, DexFormat::k35c, "invoke-virtual invoke-super invoke-direct invoke-static invoke-interface", DexIndex::kMethod},
    {0x74, DexFormat::k3rc, "invoke-virtual/range invoke-super/range invoke-direct/range invoke-static/range invoke-interface/range", DexIndex::kMethod},
    {0x7b, DexFormat::k12x, "neg-int not-int neg-long not-long neg-float neg-double int-to-long int-to-float int-to-double long-to-int "
                            "long-to-float long-to-double float-to-int float-to-long float-to-double double-to-int double-to-long "
                            "double-to-float int-to-byte int-to-char int-to-short"},
    {0x90, DexFormat::k23x, "add-int sub-int mul-int div-int rem-int and-int or-int xor-int shl-int shr-int ushr-int "
                            "add-long sub-long mul-long div-long rem-long and-long or-long xor-long shl-long shr-long ushr-long "
                            "add-float sub-float mul-float div-float rem-float add-double sub-double mul-double div-double rem-double"},
    {0xb0, DexFormat::k12x, "add-int/2addr sub-int/2addr mul-int/2addr div-int/2addr rem-int/2addr and-int/2addr or-int/2addr xor-int/2addr "
                            "shl-int/2addr shr-int/2addr ushr-int/2addr add-long/2addr sub-long/2addr mul-long/2addr div-long/2addr "
                            "rem-long/2addr and-long/2addr or-long/2addr xor-long/2addr shl-long/2addr shr-long/2addr ushr-long/2addr "
                            "add-float/2addr sub-float/2addr mul-float/2addr div-float/2addr rem-float/2addr add-double/2addr "
                            "sub-double/2addr mul-double/2addr div-double/2addr rem-double/2addr"},
    {0xd0, DexFormat::k22s, "add-int/lit16 rsub-int mul-int/lit16 div-int/lit16 rem-int/lit16 and-int/lit16 or-int/lit16 xor-int/lit16"},
    {0xd8, DexFormat::k22b, "add-int/lit8 rsub-int/lit8 mul-int/lit8 div-int/lit8 rem-int/lit8 and-int/lit8 or-int/lit8 xor-int/lit8 "
                            "shl-int/lit8 shr-int/lit8 ushr-int/lit8"},
    {0xfa, DexFormat::k45cc, "invoke-polymorphic", DexIndex::kMethod},
    {0xfb, DexFormat::k4rcc, "invoke-polymorphic/range", DexIndex::kMethod},
    {0xfc, DexFormat::k35c, "invoke-custom", DexIndex::kCallSite},
    {0xfd, DexFormat::k3rc, "invoke-custom/range", DexIndex::kCallSite},
    {0xfe, DexFormat::k21c, "const-method-handle", DexIndex::kMethodHandle},
    {0xff, DexFormat::k21c, "const-method-type", DexIndex::kProto},
};

u32 unitsOf(DexFormat format) {
    switch (format) {
        case DexFormat::k10x: case DexFormat::k12x: case DexFormat::k11n: case DexFormat::k11x: case DexFormat::k10t: return 1;
        case DexFormat::k20t: case DexFormat::k22x: case DexFormat::k21t: case DexFormat::k21s: case DexFormat::k21h: case DexFormat::k21c:
        case DexFormat::k23x: case DexFormat::k22b: case DexFormat::k22t: case DexFormat::k22s: case DexFormat::k22c: return 2;
        case DexFormat::k45cc: case DexFormat::k4rcc: return 4;
        case DexFormat::k51l: return 5;
        default: return 3;
    }
}

const DexInstruction& described(u8 opcode) {
    static std::vector<std::string> spelled(256);
    static const std::vector<DexInstruction> all = [] {
        std::vector<DexInstruction> table(256);
        for (u32 n = 0; n < 256; ++n) {
            char name[8];
            std::snprintf(name, sizeof(name), "op_%02x", n);
            spelled[n] = name;
            table[n].opcode = static_cast<u8>(n);
        }
        for (const Opcode& row : kOpcodes) {
            u32 at = row.first;
            const std::string names = row.names;
            for (size_t from = 0; from < names.size(); ++at) {
                const size_t to = std::min(names.find(' ', from), names.size());
                spelled[at] = names.substr(from, to - from);
                table[at].format = row.format;
                table[at].kind = row.kind;
                table[at].units = unitsOf(row.format);
                from = to + 1;
            }
        }
        for (u32 n = 0; n < 256; ++n) table[n].name = spelled[n].c_str();
        return table;
    }();
    return all[opcode];
}

/// The length of the data that starts here, or zero when it is none. Its first unit is a `nop` with a number.
u64 dataUnits(const std::vector<u16>& code, u32 unit) {
    const u16 kind = code[unit];
    if ((kind != 0x0100 && kind != 0x0200 && kind != 0x0300) || unit + 1 >= code.size()) return 0;
    const u64 size = code[unit + 1];
    if (kind == 0x0100) return size * 2 + 4;
    if (kind == 0x0200) return size * 4 + 2;
    if (unit + 3 >= code.size()) return 0;
    return (size * (code[unit + 2] | u64(code[unit + 3]) << 16) + 1) / 2 + 4;
}

std::string reg(u32 index) { return "v" + std::to_string(index); }
std::string literalText(i64 value) { return "#" + std::to_string(value); }

}  // namespace

size_t dexInstructionCount(const std::vector<u16>& code) {
    size_t count = 0;
    for (u64 unit = 0; unit < code.size(); ++count) {
        const u64 data = dataUnits(code, static_cast<u32>(unit));
        unit += data != 0 && data <= code.size() - unit ? data : described(static_cast<u8>(code[unit])).units;
    }
    return count;
}

bool dexInstructionAt(const std::vector<u16>& code, u32 unit, DexInstruction* out) {
    if (unit >= code.size()) return false;
    const u64 left = code.size() - unit;
    if (const u64 data = dataUnits(code, unit); data != 0 && data <= left) {
        *out = {};
        out->format = DexFormat::kData;
        out->name = code[unit] == 0x0100 ? "packed-switch-data" : code[unit] == 0x0200 ? "sparse-switch-data" : "array-data";
        out->units = static_cast<u32>(data);
        return true;
    }
    *out = described(static_cast<u8>(code[unit]));
    if (out->units > left) return false;
    const auto at = [&](u32 n) -> u32 { return code[unit + n]; };
    const auto word = [&](u32 n) -> u32 { return at(n) | at(n + 1) << 16; };
    const u32 high = at(0) >> 8;
    const auto leadsTo = [&](i64 distance) { out->target = i64(unit) + distance; };
    switch (out->format) {
        case DexFormat::k10x: case DexFormat::kData: break;
        case DexFormat::k12x: out->a = high & 15; out->b = high >> 4; break;
        case DexFormat::k11n: out->a = high & 15; out->literal = static_cast<i8>(high & 0xf0) >> 4; break;
        case DexFormat::k11x: out->a = high; break;
        case DexFormat::k10t: leadsTo(static_cast<i8>(high)); break;
        case DexFormat::k20t: leadsTo(static_cast<i16>(at(1))); break;
        case DexFormat::k30t: leadsTo(static_cast<i32>(word(1))); break;
        case DexFormat::k22x: out->a = high; out->b = at(1); break;
        case DexFormat::k32x: out->a = at(1); out->b = at(2); break;
        case DexFormat::k21t: out->a = high; leadsTo(static_cast<i16>(at(1))); break;
        case DexFormat::k22t: out->a = high & 15; out->b = high >> 4; leadsTo(static_cast<i16>(at(1))); break;
        case DexFormat::k31t: out->a = high; leadsTo(static_cast<i32>(word(1))); break;
        case DexFormat::k21s: out->a = high; out->literal = static_cast<i16>(at(1)); break;
        // The number is the upper end of the register, or of the pair of registers.
        case DexFormat::k21h: out->a = high; out->literal = out->opcode == 0x19 ? static_cast<i64>(u64(at(1)) << 48) : static_cast<i32>(at(1) << 16); break;
        case DexFormat::k31i: out->a = high; out->literal = static_cast<i32>(word(1)); break;
        case DexFormat::k51l: out->a = high; out->literal = static_cast<i64>(word(1) | u64(word(3)) << 32); break;
        case DexFormat::k22b: out->a = high; out->b = at(1) & 255; out->literal = static_cast<i8>(at(1) >> 8); break;
        case DexFormat::k22s: out->a = high & 15; out->b = high >> 4; out->literal = static_cast<i16>(at(1)); break;
        case DexFormat::k23x: out->a = high; out->b = at(1) & 255; out->c = at(1) >> 8; break;
        case DexFormat::k21c: out->a = high; out->index = at(1); break;
        case DexFormat::k31c: out->a = high; out->index = word(1); break;
        case DexFormat::k22c: out->a = high & 15; out->b = high >> 4; out->index = at(1); break;
        case DexFormat::k35c: case DexFormat::k45cc: {
            const u32 registers[] = {at(2) & 15, at(2) >> 4 & 15, at(2) >> 8 & 15, at(2) >> 12, high & 15};
            out->index = at(1);
            out->arguments.assign(registers, registers + std::min(high >> 4, 5u));
            break;
        }
        case DexFormat::k3rc: case DexFormat::k4rcc:
            out->index = at(1);
            for (u32 n = 0; n < high; ++n) out->arguments.push_back(at(2) + n);
            break;
    }
    return true;
}

bool dexSwitchCases(const std::vector<u16>& code, u32 unit, const DexInstruction& instruction, std::vector<std::pair<i32, u32>>* cases) {
    cases->clear();
    if (!instruction.isSwitch() || instruction.target < 0 || instruction.target >= static_cast<i64>(code.size())) return false;
    const u32 table = static_cast<u32>(instruction.target);
    const u64 length = dataUnits(code, table);
    if (code[table] != (instruction.opcode == 0x2b ? 0x0100 : 0x0200) || length == 0 || length > code.size() - table) return false;
    const auto word = [&](u32 at) { return static_cast<i32>(code[table + at] | u32(code[table + at + 1]) << 16); };
    const u32 count = code[table + 1];
    for (u32 n = 0; n < count; ++n) {
        const bool packed = instruction.opcode == 0x2b;
        const i64 target = i64(unit) + (packed ? word(4 + 2 * n) : word(2 + 2 * count + 2 * n));
        if (target < 0 || target >= static_cast<i64>(code.size())) return false;
        cases->push_back({packed ? static_cast<i32>(static_cast<u32>(word(2)) + n) : word(2 + 2 * n), static_cast<u32>(target)});
    }
    return true;
}

std::string dexInstructionText(const DexInstruction& i, u32 method) {
    static constexpr const char* kKinds[] = {"", "string@", "type@", "field@", "method@", "proto@", "call_site@", "method_handle@"};
    char target[24] = "?";
    if (i.target >= 0) std::snprintf(target, sizeof(target), "0x%llx", static_cast<unsigned long long>(dexCodeAddress(method, static_cast<u32>(i.target))));
    const std::string index = kKinds[static_cast<u8>(i.kind)] + std::to_string(i.index);
    const std::string name = i.name;
    std::string registers;
    for (u32 n : i.arguments) registers += (registers.empty() ? "" : ", ") + reg(n);
    switch (i.format) {
        case DexFormat::k10x: return name;
        case DexFormat::kData: return name + ", " + std::to_string(i.units) + " units";
        case DexFormat::k12x: case DexFormat::k22x: case DexFormat::k32x: return name + " " + reg(i.a) + ", " + reg(i.b);
        case DexFormat::k11n: case DexFormat::k21s: case DexFormat::k21h: case DexFormat::k31i: case DexFormat::k51l:
            return name + " " + reg(i.a) + ", " + literalText(i.literal);
        case DexFormat::k11x: return name + " " + reg(i.a);
        case DexFormat::k10t: case DexFormat::k20t: case DexFormat::k30t: return name + " " + target;
        case DexFormat::k21t: case DexFormat::k31t: return name + " " + reg(i.a) + ", " + target;
        case DexFormat::k22t: return name + " " + reg(i.a) + ", " + reg(i.b) + ", " + target;
        case DexFormat::k22b: case DexFormat::k22s: return name + " " + reg(i.a) + ", " + reg(i.b) + ", " + literalText(i.literal);
        case DexFormat::k23x: return name + " " + reg(i.a) + ", " + reg(i.b) + ", " + reg(i.c);
        case DexFormat::k21c: case DexFormat::k31c: return name + " " + reg(i.a) + ", " + index;
        case DexFormat::k22c: return name + " " + reg(i.a) + ", " + reg(i.b) + ", " + index;
        case DexFormat::k35c: case DexFormat::k3rc: case DexFormat::k45cc: case DexFormat::k4rcc: return name + " {" + registers + "}, " + index;
    }
    return name;
}

}  // namespace mint
