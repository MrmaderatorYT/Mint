#pragma once

#include <functional>
#include <string>
#include <unordered_map>
#include <vector>

#include "mint/analysis/code_map.h"
#include "mint/analysis/function.h"
#include "mint/ir/ir_function.h"
#include "mint/loader/elf_image.h"
#include "mint/ssa/ssa_function.h"

namespace mint {

/// The declaration of an import that ends the calling path in every conforming C or
/// C++ runtime, or null. Exact names only: a longer or decorated name is a
/// different function. The caller vouches that `name` comes from a dynamic import.
const char* noReturnImportPrototype(const std::string& name, bool windows = false);

/// True when the stub, thunk or loader slot at `address` belongs to such an import.
bool importNeverReturns(const ElfImage& image, Address address);

/// True when the call or jump at `transfer`, which reaches TerminateProcess, hands it the running
/// process: what GetCurrentProcess returned in front of it, or the constant that function returns.
/// It does not come back then. `slotOf` names the import slot an instruction takes its target from.
bool endsOwnProcess(const ElfImage& image, const SsaFunction& function, u32 transfer, const std::function<Address(u32)>& slotOf);

/// Sets Function::noReturn on every function that has no reachable normal exit, and Function::exitedTo
/// to the functions that the code of one runs on into, which a call that does not return prevents.
///
/// The proof is a greatest fixed point: every body starts as a candidate and loses
/// that when a return, an unknown transfer or the end of the recovered code can be
/// reached without passing a call to a remaining candidate. A PLT stub counts only
/// for an exact name whose ELF runtime contract is that it does not return. Unwinding
/// out of a function is not a normal return, and a landing pad is followed.
/// What the walk could not read counts only where a path reaches it.
/// `endsPath` holds for other transfers of a function that nothing comes back from, and `resumes`
/// for a trap that the program can go on behind. `definitions` has the function that a stub stands for.
using TransferTest = std::function<bool(const Function&, const InsnRecord&)>;
void deriveNoReturn(const CodeMap& code, std::vector<Function>* functions, const TransferTest& endsPath = {}, const TransferTest& resumes = {},
                    const std::unordered_map<Address, Address>& definitions = {});

/// True for a break point: a debugger goes on behind it, and so does the host of a semihosting call.
bool resumesAfterBreakpoint(const ElfImage& image, Arch arch, Address address, bool includeSemihosting = true);

/// Ends a block at a call `noReturn` accepts, given its target and its own address, and turns a
/// branch that leaves the body for such a function into that call. Blocks only the removed path
/// reached go away. Returns the number of transfers changed. Predecessors are rebuilt.
unsigned endBlocksAtNoReturnCalls(IrFunction* function, const std::function<bool(Address target, Address site)>& noReturn);

}  // namespace mint
