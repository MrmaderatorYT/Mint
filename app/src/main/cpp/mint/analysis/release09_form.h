#pragma once

#include <functional>
#include <map>
#include <string>

#include "mint/analysis/code_analyzer.h"
#include "mint/analysis/function.h"
#include "mint/loader/elf_image.h"
#include "mint/ssa/ssa_function.h"

namespace mint {

/// Calls `visit` with the shapes that Mint 0.9 can have given the function at `entry`, until it
/// returns true. `function` is the present function that holds this address; `entry` need not be
/// its first instruction.
///
/// A variable name saved by 0.9 carries a hash of the whole function as 0.9 saw it. Lift a shape with
/// LiftForm::kRelease09 and compare release09Guard(). 0.9 differed in these points:
/// - The taken side of `tbz` and `tbnz` was not followed.
/// - RISC-V bit manipulation did not decode, and ARM code that names pc behind a `pop` read as a return.
/// - Every pointer into code began a function, also one from a table of labels. On AArch64 an
///   instruction that sets up a frame did too, unless a branch led to it or a symbol covered it.
/// - `call next; pop` ended a function on 32-bit x86.
/// - `loop` of x86 did not jump.
/// - No call was known not to return, and neither were `udf` on AArch64, `trap` on ARM and `unimp` on RISC-V.
///   A function went on behind them, through padding, constants and code, up to the next address where a
///   function certainly begins.
/// - An exception edge left the first block of its range only.
/// - Fewer computed jumps, tail calls and switch cases were proven. Which ones is not known, so
///   there is a shape with and one without them.
void release09Shapes(const Function& function, Address entry, const CodeAnalyzer& analyzer, const ElfImage& image,
                     const std::function<bool(const Function&)>& visit);

/// True when 0.9 began another function at `at`, behind the first instructions of `function`: at the one
/// that makes the frame, or behind `call next` on 32-bit x86. The code of the function was shown there.
bool startedFunctionInRelease09(const Function& function, Address at, const ElfImage& image);

/// The hash of the whole function in the identities that 0.9 wrote for `shape`, which must have the form
/// LiftForm::kRelease09. A shape with another hash is not the function that 0.9 saw.
std::string release09Guard(const SsaFunction& shape);

/// The identities that 0.9 wrote for the variables of `shape`, and the present identity of each one that
/// `present`, the function that holds this code now, still has. 0.9 called a variable by the number of
/// its value.
std::map<std::string, std::string> release09Identities(const SsaFunction& shape, const SsaFunction& present);

/// True for an identity that 0.9 wrote.
bool isRelease09Identity(const std::string& identity);

}  // namespace mint
