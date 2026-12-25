#pragma once

#include <string>
#include <utility>
#include <vector>

#include "mint/base/types.h"

namespace mint {

/// Where Mint shows a unit of a method. A DEX file has no addresses of its own. A method has room for kDexMethodUnits.
constexpr u32 kDexMethodUnits = 0x80000;
constexpr Address dexCodeAddress(u32 method, u32 unit) { return 0xd0000000ull + method * 0x00100000ull + unit * 2ull; }

/// The layout of an instruction, named as in the Dalvik documentation: the number of units, the number of registers and
/// a letter for the rest. `kData` is a table of a switch or the contents of an array between the instructions.
enum class DexFormat : u8 {
    k10x, k12x, k11n, k11x, k10t, k20t, k22x, k21t, k21s, k21h, k21c, k23x, k22b, k22t, k22s, k22c,
    k30t, k32x, k31i, k31t, k31c, k35c, k3rc, k45cc, k4rcc, k51l, kData
};

/// What the index of an instruction counts.
enum class DexIndex : u8 { kNone, kString, kType, kField, kMethod, kProto, kCallSite, kMethodHandle };

struct DexInstruction {
    u8 opcode = 0;
    DexFormat format = DexFormat::k10x;
    DexIndex kind = DexIndex::kNone;
    const char* name = "";
    u32 units = 1;  ///< Its length in units of 16 bits.
    u32 a = 0, b = 0, c = 0;  ///< Registers.
    std::vector<u32> arguments;  ///< The registers of a call or of a new array.
    i64 literal = 0;
    u32 index = 0;
    i64 target = -1;  ///< The unit that a branch leads to, or where the data of a switch or an array starts.

    bool isGoto() const { return opcode >= 0x28 && opcode <= 0x2a && format != DexFormat::kData; }
    bool isTest() const { return opcode >= 0x32 && opcode <= 0x3d; }
    bool isSwitch() const { return opcode == 0x2b || opcode == 0x2c; }
    bool isReturn() const { return opcode >= 0x0e && opcode <= 0x11; }
    /// An opcode without a meaning. Android refuses a method that has one.
    bool isUnused() const { return (opcode >= 0x3e && opcode <= 0x43) || opcode == 0x73 || opcode == 0x79 || opcode == 0x7a || (opcode >= 0xe3 && opcode <= 0xf9); }
    /// Nothing runs on behind it.
    bool ends() const { return isGoto() || isReturn() || opcode == 0x27 || isUnused(); }
};

/// How many instructions the code has, with the data between them.
size_t dexInstructionCount(const std::vector<u16>& code);

/// The instruction at a unit of the code. False behind the end, and when it is longer than the rest of the code.
bool dexInstructionAt(const std::vector<u16>& code, u32 unit, DexInstruction* out);

/// Every way out of a switch: the number and the unit where its code starts. False when the table is damaged.
bool dexSwitchCases(const std::vector<u16>& code, u32 unit, const DexInstruction& instruction, std::vector<std::pair<i32, u32>>* cases);

/// The instruction as text. A branch names the address that dexCodeAddress() gives its target in this method.
std::string dexInstructionText(const DexInstruction& instruction, u32 method);

}  // namespace mint
