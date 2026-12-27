#pragma once

#include <functional>
#include <utility>
#include <vector>

#include "mint/ir/ir_function.h"

namespace mint {

/// What the code in front of a call says about a list of registers. Bit n stands for entry n.
struct CallRegisters {
    u32 instruction = 0;  ///< Index of the call.
    u32 written = 0;      ///< Written for this call and for nothing else.
    u32 copied = 0;       ///< The part of `written` that is a copy of another register a call destroys.
    u32 untouched = 0;    ///< Still holds its entry value on some path to the call.
    u32 waited = 0;       ///< The same for a path with other calls, which leave the register alone.
    u32 destroyed = 0;    ///< Holds what an earlier call left there on some path.
    u32 returned = 0;     ///< The same for the registers that can hold the result of a call.
    u32 used = 0;         ///< Holds a result of this call, because an instruction behind it reads one there.
    /// Writes of values that only calls read, with the registers. This call can get them, but another one can, too, or
    /// a path leads past all calls. So one of the calls behind such a write reads the value.
    std::vector<std::pair<u32, u32>> shared;
};

/// What the code in front of every call says about the arguments of that call.
///
/// A machine call does not name its arguments. A value in an argument register proves
/// little: it may be left over from an earlier computation. A value that nothing else can
/// read is different. Compilers do not compute what nobody uses, so the call uses it.
///
/// `registers` are at most 32 whole storage units that calls destroy, and the function is
/// normalized but not simplified: folding constants takes readers away from the values they
/// were put together from. Inputs already named in `callInputs` count as uses.
///
/// The search is bounded. What it did not look at is not reported. `leaves` answers for a called function, as
/// IrInsn::kept does for one call.
std::vector<CallRegisters> callRegisters(const IrFunction& function, const std::vector<Varnode>& registers, std::function<u64(Address)> leaves = {});

/// What stands in the second register of an integer result where a function returns. A number twice as
/// wide as a register fills both, and so does a small object.
struct SecondResult {
    /// A call that wrote the register last.
    struct Call {
        Address target = kNoAddress;  ///< kNoAddress: not a known function.
        bool both = false;            ///< The first register holds what it left there, too.
    };
    bool written = false;  ///< The function puts a value there, and only its caller can read it.
    bool absent = false;   ///< A path returns without one: with what the caller had there, which is no argument.
    std::vector<Call> calls;
};
/// `function` is as for callRegisters(). Every path is looked at.
SecondResult secondResult(const IrFunction& function);

}  // namespace mint
