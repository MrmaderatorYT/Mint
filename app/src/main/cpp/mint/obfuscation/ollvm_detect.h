#pragma once

#include <string>
#include <vector>

#include "mint/ir/ir_function.h"

namespace mint {

enum class OllvmPattern : u8 { kOpaquePredicate, kFlattenedDispatcher, kSuspiciousDeadLoop };

struct OllvmFinding {
    OllvmPattern pattern = OllvmPattern::kOpaquePredicate;
    u32 block = 0;
    Address address = 0;
    u8 confidence = 0;
};

/// Shapes of control flow that flattening and opaque predicates leave behind. Ordinary interpreters and state
/// machines have the first of them as well, so none is a proof of obfuscation.
std::vector<OllvmFinding> detectOllvm(const IrFunction& function);
/// The comment in front of the pseudo-C that names them, or nothing.
std::string controlFlowComment(const std::vector<OllvmFinding>& findings);

/// Flattened code has one block that chooses the next step, and nearly every way out of it leads back there. A
/// switch outside of a loop goes on behind itself.
bool isFlattenedDispatcher(const IrFunction& function, const IrBlock& block);

/// Constant identities that are safe to simplify even when the surrounding
/// function is obfuscated. Returns the known predicate when one was found.
bool recoverOpaquePredicate(MintOp op, const Varnode& a, const Varnode& b, bool* result);

}  // namespace mint
