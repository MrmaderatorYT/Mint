#pragma once

#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "mint/analysis/code_map.h"
#include "mint/analysis/reference_analysis.h"
#include "mint/ir/ir_function.h"
#include "mint/ir/stack_analysis.h"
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

/// True when that address is one of this image and the file gives it: no symbol and no function
/// that chooses the address takes part.
bool placesOwnAddress(const ElfImage& image, const ElfRelocation& relocation);

/// The bits of 1, 2, 4 or 8 bytes in memory that the program cannot write. Memory that is read-only only once the
/// loader is done does not count: code that runs early writes there too. False as well when the file does not say
/// what the loader puts there, as for the address of an import. An address of the image is the one it has in the
/// file, like every address that Mint shows.
bool fixedWord(const ElfImage& image, Address address, u8 size, u64* value);

/// The tables that `targets`, the targets of indirect jumps, are loaded from. Where the index is not known, the
/// table starts at the part of the address that is. Several ways can lead to that part and do not have to agree:
/// a table that is found only says that its words are not functions. A table starts with a word that the loader
/// corrects, or without `relocated` also with any other word that the program cannot write.
class TargetTables {
public:
    TargetTables(const ElfImage& image, const SsaFunction& ssa) : image_(image), ssa_(ssa), constants_(ssa, image) {}
    std::vector<Address> of(const std::vector<SsaId>& targets, bool relocated = true);
    /// The one number that the value holds on every way that is understood, also when it was kept in the frame.
    /// No proof: a way that is not understood is left out.
    bool assume(SsaId id, u64* number);

private:
    /// The values that a phi or a load from the frame can give.
    std::vector<SsaId> sources(const SsaValue& value);
    /// Adds up what is known of an address: one sum for every way, or none.
    SsaConstants::Values known(SsaId id, unsigned depth);
    /// True when the word at `address` is the address of code.
    bool leadsToCode(u64 address) const;

    const ElfImage& image_;
    const SsaFunction& ssa_;
    SsaConstants constants_;
    StackAnalysis stack_;
    enum class Frame { kUnread, kUnknown, kRead } frame_ = Frame::kUnread;
    std::unordered_map<SsaId, SsaConstants::Values> sums_;  ///< Of the merges in the address that is added up.
    std::unordered_map<SsaId, std::pair<bool, u64>> assumed_;
};

/// The addresses that the code of a function names. One that an address is only added up from is none of
/// them, such as the page of `adrp` and the first sums of a linker stub. Neither is a plain number in an image that the
/// loader can move, but every constant counts in another one.
std::vector<Address> namedAddresses(const ElfImage& image, const CodeMap& code, const IrFunction& ir, const SsaFunction& ssa);

/// The addresses that a program names, in order: those that its code makes in one instruction or in two close to each
/// other, the pointers that the loader corrects, the symbols, the tables of a PE header, and where sections and segments
/// end. The code counts them from the program counter, on 32-bit x86 from the global offset table, and RISC-V can write
/// them out. They are found in the bytes alone, so a few can be other numbers. Empty for ARM and Thumb, where the tables
/// lie in the code.
std::vector<Address> writtenAddresses(const ElfImage& image, const CodeMap& code);

/// What shows that a body is not entered by a call: it uses a register that no caller fills or a
/// condition nobody set, or it returns to an address from a place where no caller leaves one.
/// Empty when nothing shows that, which is no proof of the opposite.
std::string entryContradiction(const SsaFunction& ssa);

}  // namespace mint
