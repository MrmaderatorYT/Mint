#pragma once

#include <functional>

#include "mint/ir/ir_function.h"

namespace mint {

/// Rewrites a direct branch that leaves the body for another function's entry into
/// the call and return it stands for, on AArch64 and x86-64.
///
/// Required: on every path to the branch the stack pointer is back at its entry value,
/// and on AArch64 the link register is the entry one or was reloaded from this frame.
/// That is what an ordinary return relies on; the value of the reloaded slot is
/// trusted to the ABI exactly as it is for `ret`. Any other branch stays a branch, so
/// it is still reported as leaving the body. A proved kTailCall for which
/// `keepsTailCall` holds has a stronger contract and is left alone. Returns the
/// number rewritten.
unsigned lowerTailExits(IrFunction* function, const std::function<bool(Address)>& isEntry,
                        const std::function<bool(Address)>& keepsTailCall);

}  // namespace mint
