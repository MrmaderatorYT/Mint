#pragma once

#include <functional>
#include <vector>

#include "mint/base/types.h"
#include "mint/ir/ir_function.h"

namespace mint {

/// True when a block without a successor that ends with `last` goes on in the code behind it, which is another
/// function then. A call there does not return, and an instruction without a model is one that stops.
inline bool runsOn(MintOp last) {
    return !isTerminator(last) && last != MintOp::kCall && last != MintOp::kCallInd && last != MintOp::kIntrinsic;
}

/// What a function does to the registers a calling convention lets it destroy. Code can rely on more than
/// the convention promises when it knows the function: the stack check of the Windows runtime is called
/// behind the instruction that sets the result, and a compiler that sees a function of the same file can
/// keep values in registers that one does not touch.
///
/// Bit n of a mask is register n of abiCallerSavedRegisters(). Only what can still come back counts: a
/// path into a function that ends the program leaves nothing to its caller.
struct RegisterEffects {
    u64 written = ~u64{0};         ///< Registers its own instructions write.
    u64 read = ~u64{0};            ///< Registers they read.
    bool acts = true;              ///< It stores something, or an instruction in it has no model.
    bool stops = false;            ///< It can also end the program.
    std::vector<Address> callees;  ///< Functions that do the rest: it calls them or ends in them.
    /// Argument registers its own instructions read before anything writes them. A way that ends the
    /// program counts here.
    u64 needed = 0;
    /// The functions it calls on any way, and the argument registers its caller filled that it did not
    /// touch before.
    struct Passed { Address callee; u64 registers; };
    std::vector<Passed> passed;
};
/// `function` is complete, and its paths end at the calls that do not return.
RegisterEffects registerEffects(const IrFunction& function);

/// What one call leaves alone, from the code of the callee and of all that it calls.
struct CallEffect {
    u64 kept = 0;
    /// The callee only comes back or ends the program, as a stack check does, and gets no argument in a
    /// register of `ifCheck`. Its caller continues as if there was no call, so a result can already be in
    /// its register.
    bool checks = false;
    u64 unread = 0;  ///< Registers of `ifCheck` that no function in it writes or reads, whatever else they do.
};
/// Follows a bounded number of functions. `effects` answers for one of them. The registers in `ifCheck`
/// are only of interest when the call turns out to be such a check, and when that does not read them.
CallEffect resolveCallEffect(Address function, u64 always, u64 ifCheck, const std::function<RegisterEffects(Address)>& effects);

/// What code knows about the functions that it calls.
struct CalleeRegisters {
    std::function<std::vector<Varnode>(Address)> arguments;  ///< The registers that one reads.
    std::function<std::vector<Varnode>(Address)> results;    ///< Those a result of it comes back in.
    std::function<CallEffect(Address, u64 always, u64 ifCheck)> effect;
};
/// Asks for the effect of every call that has something to lose, and notes the answer in the call. The
/// function is normalized, and its return reads `returned`. A callee that leaves a register of its result
/// alone returns its argument, so its caller reads a result there.
void bindKeptRegisters(IrFunction* function, const std::vector<Varnode>& returned, const CalleeRegisters& callees);

/// The bit of `unit` in such a mask, or zero.
u64 keptRegisterBit(Arch arch, bool windowsAbi, const Varnode& unit);

}  // namespace mint
