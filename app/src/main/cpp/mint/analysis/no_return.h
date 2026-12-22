#pragma once

#include <functional>
#include <string>
#include <vector>

#include "mint/analysis/code_map.h"
#include "mint/analysis/function.h"
#include "mint/ir/ir_function.h"
#include "mint/loader/elf_image.h"

namespace mint {

/// The declaration of an import that ends the calling path in every conforming ELF C
/// or C++ runtime, or null. Exact names only: a longer or decorated name is a
/// different function. The caller vouches that `name` comes from a dynamic import.
const char* noReturnImportPrototype(const std::string& name);

/// True for a direct call to the PLT stub of such an import: discovery stops there,
/// because what follows may be padding, a PLT or another function.
bool callEndsPath(const ElfImage& image, const InsnRecord& call);

/// Sets Function::noReturn on every function that has no reachable normal exit.
///
/// The proof is a greatest fixed point: every body starts as a candidate and loses
/// that when a return, an unknown transfer or the end of the recovered code can be
/// reached without passing a call to a remaining candidate. A PLT stub counts only
/// for an exact name whose ELF runtime contract is that it does not return. Unwinding
/// out of a function is not a normal return, and a landing pad is followed.
void deriveNoReturn(const CodeMap& code, std::vector<Function>* functions);

/// Ends a block at a call `noReturn` accepts, and turns a branch that leaves the body
/// for such a function into that call. Blocks only the removed path reached go away.
/// Returns the number of transfers changed. Predecessors are rebuilt.
unsigned endBlocksAtNoReturnCalls(IrFunction* function, const std::function<bool(Address)>& noReturn);

}  // namespace mint
