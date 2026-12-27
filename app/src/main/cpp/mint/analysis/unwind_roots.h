#pragma once

#include <map>
#include <string>
#include <vector>

#include "mint/base/byte_view.h"
#include "mint/base/status.h"
#include "mint/base/types.h"
#include "mint/loader/elf_image.h"

namespace mint {

struct UnwindFunctionRoot {
    Address entry = 0;
    Address fde = 0;
};

struct UnwindFrame {
    Address entry = 0;
    Address end = 0;  // Validated exclusive executable extent, not a CFG hull.
    Address fde = 0;
    Address cie = 0;
    Address lsda = 0;
    Address personality = 0; // May be zero for an unresolved dynamic import.
    bool signalFrame = false;
    // Bytes of call arguments on the stack from an address on, where that changes. The
    // unwinder drops them on its way into a pad. Read only for a frame with an LSDA.
    std::vector<std::pair<Address, u32>> pushedArguments;
};

/// Decodes the ELF EH-frame binary-search table in link-time address space.
/// Output is transactional: malformed/unsupported tables produce no roots.
/// Fixed-size/LEB128 absolute, PC-relative and header-data-relative pointers
/// (including indirect pointers) are supported. Each FDE/CIE record is checked
/// against file-backed mapped bytes before its executable entry is accepted.
Status parseEhFrameHeader(ByteView header, Address headerAddress,
                          const MemoryMap& memory, size_t pointerWidth,
                          size_t maxEntries,
                          std::vector<UnwindFunctionRoot>* out);

/// Bounded .eh_frame framing/CIE/FDE inventory. The EH CIE ID/backward link is
/// four bytes even for an extended-length record. Versions 1/3/4 and empty,
/// zL/zP/zR/zS/B/G augmentations are supported; CFI is not executed. Unknown
/// augmentations, unsupported base encodings or invalid executable extents are
/// excluded with notes. Malformed record framing fails transactionally.
Status parseEhFrameSection(ByteView section, Address sectionAddress,
                           const MemoryMap& memory, size_t pointerWidth,
                           size_t maxEntries, std::vector<UnwindFrame>* out,
                           std::vector<std::string>* notes = nullptr);
std::vector<UnwindFrame> collectUnwindFrames(
    const ElfImage& image, size_t maxEntries, std::vector<std::string>* warnings);

/// Header roots when available, otherwise validated .eh_frame FDE roots.
/// Malformed metadata is reported, never converted into guessed code roots.
std::vector<UnwindFunctionRoot> collectUnwindRoots(
    const ElfImage& image, size_t maxEntries, std::vector<std::string>* warnings);

/// One entry of the unwind table of a 32-bit ARM program, `.ARM.exidx`.
struct ArmUnwindEntry {
    Address start = 0;     ///< With the Thumb bit where the linker set it. Usually none tells ARM from Thumb.
    Address record = 0;    ///< Where the entry lies.
    bool unwinds = false;  ///< It says how to leave the function that starts there.
};
/// The entries in the order of their code. Linkers join neighbours that unwind alike, so a function can have none, and
/// no entry tells where its function ends. An entry that does not unwind can also only end the range of the one in
/// front of it. The last one is left out then, because every linker ends the table that way.
std::vector<ArmUnwindEntry> collectArmUnwindEntries(
    const ElfImage& image, size_t maxEntries, std::vector<std::string>* warnings);

/// ARM or Thumb, for code that only such an entry names. Functions next to each other come from the same file and have the
/// same mode. Where the one in front and the one behind differ, the bytes decide.
class ArmModes {
public:
    /// The mode of a function that something else names, too.
    void add(Address entry, Arch mode) { modes_[entry] = mode; }
    /// The address of the code at `start`, with the Thumb bit when its mode is Thumb.
    Address pointerTo(const ElfImage& image, Address start) const;

private:
    std::map<Address, Arch> modes_;
};

}  // namespace mint
