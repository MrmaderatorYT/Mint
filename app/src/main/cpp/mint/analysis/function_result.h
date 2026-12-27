#pragma once

#include <functional>
#include <vector>

#include "mint/ir/call_arguments.h"
#include "mint/ssa/ssa_function.h"

namespace mint {

/// What a function leaves for its caller in the registers of a result.
enum class ResultKind : u8 {
    kUnknown,  ///< Code nobody looked at decides it.
    kNone,
    kInteger,  ///< A value in the integer register. What the second one holds can belong to it.
    kNarrow,   ///< The same, and the second register holds nothing for the caller.
    kWide,     ///< A value in both integer registers.
    kFloat,    ///< Four bytes in the floating-point register.
    kDouble,   ///< Eight.
    kVector,   ///< All sixteen.
    kX87Float,     ///< Four bytes of a number on top of the x87 stack, where 32-bit x86 returns them.
    kX87Double,    ///< Eight.
    kX87Extended,  ///< The whole register: a `long double`, also of 64-bit code outside Windows.
    kNever,    ///< It does not come back, so nobody learns anything about a result.
};
inline bool noResult(ResultKind kind) { return kind == ResultKind::kNone || kind == ResultKind::kNever; }
inline bool integerResult(ResultKind kind) {
    return kind == ResultKind::kInteger || kind == ResultKind::kNarrow || kind == ResultKind::kWide;
}
/// Bytes of a result in the floating-point register, or zero.
inline u8 floatingBytes(ResultKind kind) {
    return kind == ResultKind::kFloat ? 4 : kind == ResultKind::kDouble ? 8 : kind == ResultKind::kVector ? 16 : 0;
}

/// Bytes of a result on top of the x87 stack, or zero.
inline u8 x87Bytes(ResultKind kind) {
    return kind == ResultKind::kX87Float ? 4 : kind == ResultKind::kX87Double ? 8 : kind == ResultKind::kX87Extended ? 10 : 0;
}

/// Who wrote the result registers last on the paths to a return. A copy that SSA removed counts
/// too: `mov x0, x19` sets a result, also when x19 still holds an argument.
struct ResultEvidence {
    /// A call, or a jump to another function, whose own result can be the one of this function.
    struct Exit {
        u32 instruction = 0;
        Address target = kNoAddress;  ///< kNoAddress: not a known function.
        bool moved = false;           ///< Only a value that was copied there comes from it. The path to the return is another one.
        bool number = false;          ///< The function reads a number that the call left in a register of its own.
    };
    bool returns = false;     ///< A path leads back to the caller.
    bool computed = false;    ///< The function computes a value for the integer register, and only its caller can read it.
    bool moved = false;       ///< It copies another register there.
    bool written = false;     ///< It writes the register in another way. That can just be scratch data.
    bool absent = false;      ///< A path returns with nothing for the caller in the register: with what that had there itself.
    bool open = false;        ///< It also ends in code that is not known.
    bool separate = false;    ///< The convention returns floating-point values in a register of their own.
    bool local = false;       ///< Only a function that its own file calls does that. The convention has no such register.
    u8 floating = 0;          ///< Bytes of a value in that register that only the caller can read. 1: a scalar of any width.
    u8 floatingMoved = 0;     ///< The same for a copy of another register. The function itself can have read that, too.
    bool floatingCounted = false;  ///< An integer for the caller is computed from what is there.
    std::vector<Exit> calls, tails;
    /// Calls that can have left a floating-point value: the last ones, and those a moved value comes from.
    std::vector<Exit> floatingCalls;
    /// The same for the top of the x87 stack. Whatever a function leaves there is for its caller, who has to take it off.
    u8 x87 = 0;
    std::vector<Exit> x87Calls;
    bool x87Absent = false;   ///< A path returns with nothing there. Then there is no number on the others, either.
    SecondResult second;      ///< The other integer register. Whoever has the instructions fills it in.
};

/// `floating` is the register of a floating-point result. It is invalid when the convention has none. `local`: see
/// ResultEvidence.
ResultEvidence resultEvidence(const SsaFunction& function, const Varnode& floating, bool local = false);

/// What the evidence comes to. `callee` answers for the functions in it. A result that only might be one is
/// reported, because `void` would hide it: kNone needs a way back to the caller without a value. That is one
/// that leaves the register alone, or one behind a callee that has no result.
ResultKind resultKind(const ResultEvidence& evidence, const std::function<ResultKind(Address)>& callee);

/// What is known about the result of one function: a statement, or evidence that names other functions.
struct ResultSource {
    ResultKind declared = ResultKind::kUnknown;
    const ResultEvidence* code = nullptr;  ///< Has to stay valid while the question is answered.
};
/// Follows the last calls of a function into their targets, through a bounded number of them.
ResultKind resolveResult(Address function, const std::function<ResultSource(Address)>& sources);

}  // namespace mint
