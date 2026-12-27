#pragma once

#include "mint/ssa/ssa_function.h"

namespace mint {

struct ControlFlowStructure {
    size_t loops = 0;     // Jumps back to a block that every way to the jump goes through.
    size_t switches = 0;  // Blocks with more than two successors.
};

/// Counts natural loops and switch-like blocks. A cycle that can be entered in several places is no natural loop.
ControlFlowStructure structureControlFlow(const SsaFunction& function);

}  // namespace mint
