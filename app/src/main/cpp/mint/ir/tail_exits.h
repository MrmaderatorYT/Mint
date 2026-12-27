#pragma once

#include <functional>

#include "mint/ir/ir_function.h"

namespace mint {

/// Rewrites a direct branch that leaves the body for another function's entry into
/// the call and return it stands for, and so the end of a body that runs on into the next function.
///
/// Required: on every path to that place the stack pointer is back at its entry value,
/// and the link register, where there is one, is the entry one or was reloaded from this frame.
/// That is what an ordinary return relies on; the value of the reloaded slot is
/// trusted to the ABI exactly as it is for `ret`. Any other branch stays a branch, so
/// it is still reported as leaving the body. A proved kTailCall for which
/// `keepsTailCall` holds has a stronger contract and is left alone. `removedArguments`
/// gives the bytes that a callee takes off the stack, or -1 when nobody knows them.
/// A computed jump becomes a call through its pointer when `throughPointer` holds for its site.
/// Returns the number rewritten.
unsigned lowerTailExits(IrFunction* function, const std::function<bool(Address)>& isEntry,
                        const std::function<bool(Address)>& keepsTailCall,
                        const std::function<i64(Address)>& removedArguments = {},
                        const std::function<bool(Address)>& throughPointer = {});

/// Those of the jumps at `sites`, in ascending order, in front of which the frame is gone. Such a jump can
/// be a tail call. Any other one stays inside the function.
std::vector<Address> leavingJumps(const IrFunction& function, const std::vector<Address>& sites);
bool leavesFrame(const IrFunction& function, Address site);

/// Turns calls and jumps that load their target from the slot of an import into direct ones with
/// the address of the slot in the place of the target. Only the loader fills such a slot, so the
/// address stands for the import. `importSlot` gives the slot of a site, or kNoAddress. What the
/// code computed goes to `computedTargets`.
void bindImports(IrFunction* function, const std::function<Address(Address)>& importSlot);

/// Turns a computed jump that always leads to one place outside of the body into a direct one, as in
/// the pieces a linker writes for a target that is too far away. `target` gives that place for a
/// site, or kNoAddress.
void bindJumps(IrFunction* function, const std::function<Address(Address)>& target);

/// Gives a jump through a slot that no pass has turned into a call and a return its computed
/// target back: such a jump does not leave the frame the way a tail call does.
void unbindJumps(IrFunction* function);

}  // namespace mint
