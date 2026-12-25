#pragma once

#include <functional>
#include <vector>

#include "mint/analysis/code_map.h"
#include "mint/analysis/function.h"
#include "mint/analysis/stack_balance.h"
#include "mint/ir/ir_function.h"
#include "mint/loader/memory_map.h"

// On 32-bit x86 a function can take its arguments off the stack itself: `ret 8` in
// stdcall code, `ret 4` for the hidden result pointer of the System V ABI. The caller
// goes on with a higher stack pointer than it called with.
namespace mint {

class ElfImage;

/// Sets Function::stackRoom, and Function::removedArguments from the return instructions of every body. A jump to
/// another function counts as the return of that function. A body whose exits disagree, or
/// that has none, says nothing and keeps 0, and so does everything that is not 32-bit x86.
void deriveRemovedArguments(const CodeMap& code, const MemoryMap& memory, std::vector<Function>* functions);

/// What the name of an import on 32-bit Windows says about the bytes that it takes off the stack. `_name@8` takes 8.
/// `@name@8` has got up to 8 bytes of its arguments in registers. The C library lets the caller clean up, except for
/// functions of the compiler.
StackRemoval removalByName(const std::string& name, std::string library);

/// The callee at `target` and what its body or the name of the import says. `functionAt` gives the function
/// that starts at an address, or null. A stub, a thunk and the slot of an import are one callee.
CalleeStack calleeStack(const ElfImage& image, Address target, const std::function<const Function*(Address)>& functionAt);

/// Moves the stack pointer down behind the helpers of addStackRoom(), and
/// up behind every call whose callee removes its arguments, in an
/// instruction with the address of the call. Behind a protected call that is the first
/// one of the block that follows, as a landing pad starts with the frame of the call.
/// Where `callees` does not know the number, the code around the calls decides. A number that
/// it does not prove is an assumption, and IrInsn::stackBehind tells whether that matters.
/// On Windows `either` side of a call can clean up. `elsewhere` tells what the other callers of an unknown callee say.
/// The code of this function counts more than that. Returns the number of calls changed.
unsigned addCalleeCleanup(IrFunction* function, const CalleeStacks& callees, bool either, const std::function<StackRemoval(Address callee)>& elsewhere = {});

/// The bytes that addCalleeCleanup() has moved the stack pointer up by behind the call at this index of `block`.
u32 removedBehind(const IrFunction& function, const IrBlock& block, u32 call);

}  // namespace mint
