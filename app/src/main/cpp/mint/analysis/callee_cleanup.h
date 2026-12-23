#pragma once

#include <functional>
#include <vector>

#include "mint/analysis/code_map.h"
#include "mint/analysis/function.h"
#include "mint/ir/ir_function.h"
#include "mint/loader/memory_map.h"

// On 32-bit x86 a function can take its arguments off the stack itself: `ret 8` in
// stdcall code, `ret 4` for the hidden result pointer of the System V ABI. The caller
// goes on with a higher stack pointer than it called with.
namespace mint {

/// Sets Function::removedArguments from the return instructions of every body. A jump to
/// another function counts as the return of that function. A body whose exits disagree
/// keeps 0, and so does everything that is not 32-bit x86.
void deriveRemovedArguments(const CodeMap& code, const MemoryMap& memory, std::vector<Function>* functions);

/// Moves the stack pointer up behind every direct call to such a function, in an
/// instruction with the address of the call. Behind a protected call that is the first
/// one of the block that follows, as a landing pad starts with the frame of the call.
/// Returns the number of calls changed. Indirect calls and imports stay as they are.
unsigned addCalleeCleanup(IrFunction* function, const std::function<u32(Address)>& removedArguments);

}  // namespace mint
