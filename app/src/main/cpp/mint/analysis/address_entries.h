#pragma once

#include <string>
#include <vector>

#include "mint/analysis/code_map.h"
#include "mint/ir/ir_function.h"
#include "mint/loader/elf_image.h"
#include "mint/ssa/ssa_function.h"

// A callback, a handler or a table entry is often named by its address alone: no symbol, no call
// and no unwind entry leads to it. These are the two questions such an address raises: does the
// code around it use it like the address of a function, and do the bytes there read like one?
namespace mint {

/// An address of executable memory that a function computes and hands on.
struct HandedOnAddress {
    Address site = 0;     ///< The instruction that completes the address.
    Address pointer = 0;  ///< As a pointer holds it: a Thumb address has its low bit set.
};

/// The code addresses that a function stores, passes, returns or compares. An address that is only
/// a step of a longer computation, the base of a memory access or the target of a jump is none of
/// them. In an image the loader can move, a plain number is no address either: the value has to
/// come from the program counter or from a word the loader corrects. `ir` is the normalized
/// input of `ssa`, and `code` has its instructions.
std::vector<HandedOnAddress> handedOnAddresses(const ElfImage& image, const CodeMap& code,
                                               const IrFunction& ir, const SsaFunction& ssa);

/// True when the word that the relocation corrects holds an address once the image is loaded.
bool holdsPointer(const ElfImage& image, const ElfRelocation& relocation);

/// The tables of corrected words that `targets`, the targets of indirect jumps, are loaded from. Where the
/// index is not known, the table starts at the part of the address that is. Several ways can lead to that part
/// and do not have to agree: a table that is found only says that its words are not functions.
std::vector<Address> targetTables(const ElfImage& image, const SsaFunction& ssa, const std::vector<SsaId>& targets);

/// What shows that a body is not entered by a call: it uses a register that no caller fills or a
/// condition nobody set, or it returns to an address from a place where no caller leaves one.
/// Empty when nothing shows that, which is no proof of the opposite.
std::string entryContradiction(const SsaFunction& ssa);

}  // namespace mint
