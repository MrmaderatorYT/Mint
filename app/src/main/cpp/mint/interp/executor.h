#pragma once

#include <set>
#include <string>
#include <vector>

#include "mint/base/status.h"
#include "mint/interp/state.h"
#include "mint/ir/ir_function.h"

namespace mint {

struct InterpCall {
    Address target = kNoAddress;
    std::vector<InterpValue> arguments;
    Address address = 0;
};

struct InterpResult {
    bool returned = false;
    bool stoppedOnCall = false;
    bool hitUnknownBranch = false;
    bool hitCycleLimit = false;
    InterpValue returnValue = InterpValue::unknown();
    std::vector<InterpCall> calls;
    std::string stopReason;
    Address stopAddress = kNoAddress;   // Next instruction on budget exhaustion.
    Address faultAddress = kNoAddress;  // First rejected byte on a memory fault.
    u32 steps = 0;
    u32 skippedIntrinsics = 0;
    u32 resumedBreakpoints = 0;
};

struct InterpOptions {
    // One step per attempted IR op, or one per empty block. A stopping op
    // counts. No operation at or beyond the budget can change machine state.
    u32 maxSteps = 100000;
    bool stopOnCall = false;
    bool executeIntrinsics = false;
    // Explicit assumption: IEEE32/64 nearest-even, no FTZ/default-NaN/traps.
    // Disabled by default because target FPCR/MXCSR are not generally known.
    bool assumeDefaultFloatingPoint = false;
    // When set, collects the ids of the blocks that were entered.
    std::set<u32>* enteredBlocks = nullptr;
    u32 maxCalls = 4096;
    u32 maxTemporaries = 1u << 20;
    bool resumeBreakpoints = false;  // Assume the debugger resumes without edits.
    bool preserveTemporaries = false; // Only for fragments of the same activation.
};

Status executeIr(const IrFunction& function, InterpState* state,
                 const InterpOptions& options, InterpResult* result);

}  // namespace mint
