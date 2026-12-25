#pragma once

#include <functional>

#include "mint/analysis/function.h"
#include "mint/ir/ir_function.h"
#include "mint/ir/lifter.h"
#include "mint/loader/memory_map.h"

// Windows wants every page of a large frame to be touched in order, and a helper of the compiler does that. On 32-bit
// x86 this helper, `__chkstk` or `_alloca_probe`, also lowers the stack pointer of its caller by the number in eax.
namespace mint {

/// Set when a function is such a helper: the stack pointer behind it is a multiple of this number. 0 for all others.
/// Most files do not name the helpers, so the code runs in the interpreter with a few sizes. `behindJump` gives the
/// answer for the function that this one ends with a jump to.
u8 stackRoom(const Function& function, const MemoryMap& memory, Lifter* lifter, const std::function<u8(Address)>& behindJump);

/// The same for an import by its name.
u8 stackRoomByName(const std::string& name);

/// Lowers the stack pointer behind the calls of these helpers. `roomOf` gives stackRoom() for a callee.
/// Returns the number of calls changed.
unsigned addStackRoom(IrFunction* function, const std::function<u8(Address)>& roomOf);

}  // namespace mint
