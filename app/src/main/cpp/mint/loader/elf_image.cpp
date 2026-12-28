#include "mint/loader/elf_image.h"
#include "mint/base/analysis_budget.h"
#include "mint/base/cancellation.h"
#include "mint/loader/elf_reader.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <limits>
#include <map>
#include <numeric>
#include <set>
#include <utility>

#include "mint/base/log.h"
#include "mint/disasm/disassembler.h"

namespace mint {

// This translation unit is entirely about ELF constants; qualifying every one of
// them would bury the logic.
using namespace elf;  // NOLINT(google-build-using-namespace)

namespace {

/// Bounds on how much structure we will believe from a file we did not build.
/// These are not correctness limits — they are the line past which a "library"
/// is an attempt to exhaust memory rather than something to analyse.
constexpr u64 kMaxSections = 65535;
constexpr u64 kMaxSegments = 4096;
constexpr u64 kMaxNeeded = 4096;
constexpr u64 kMaxInitializers = 65536;

bool relocationLimitReached(size_t used, std::vector<std::string>& warnings) {
    return !budget::elfRows(used, 1, budget::elfLimits().relocations, "ELF relocations", warnings);
}

u32 segmentFlagsToMemoryFlags(u32 pFlags) {
    u32 flags = 0;
    if ((pFlags & kPfR) != 0) flags |= kMemRead;
    if ((pFlags & kPfW) != 0) flags |= kMemWrite;
    if ((pFlags & kPfX) != 0) flags |= kMemExec;
    return flags;
}

/// Product-safe table check: `offset` may point into the file and `count`
/// records of `stride` bytes must fit after it. Written with a subtraction
/// before the division so the product never wraps.
bool tableFits(ByteView file, u64 offset, u64 stride, u64 count) {
    return stride != 0 && offset <= file.size() &&
           count <= (file.size() - offset) / stride;
}

std::string hexAddress(Address value) {
    char buffer[32];
    snprintf(buffer, sizeof(buffer), "%llx", static_cast<unsigned long long>(value));
    return std::string(buffer);
}

/// The names that `lld` and GNU `ld` give to an instruction which they move because of a fault of the Cortex-A53.
bool namesMovedCode(const std::string& name) {
    for (const char* start : {"__CortexA53843419_", "e843419@", "__erratum_835769_veneer_"})
        if (name.compare(0, std::strlen(start), start) == 0) return true;
    return false;
}

}  // namespace

void ElfImage::addWarning(std::string message) {
    // Cap it: a pathological file can otherwise generate a warning per entry and
    // the warning list becomes the memory-exhaustion vector the bounds above
    // were meant to close.
    if (warnings_.size() < 256) {
        warnings_.push_back(std::move(message));
    }
}

Status ElfImage::load(ByteView file) {
    *this = ElfImage();
    file=file.withByteOrder(ByteOrder::kLittle); // Container magic is a byte signature.
    originalFile_ = file;

    u32 magic = 0;
    if (!file.read(0, &magic)) {
        return Status::error(ErrorCode::kTruncated, "file is shorter than a container signature");
    }
    if ((magic & 0xffff) == 0x5a4d) return loadPe64(file);
    if (magic == 0xfeedfacf || magic == 0xfeedface) return loadMachO64(file);
    if (magic == 0xcafebabe || magic == 0xbebafeca || magic == 0xcafebabf || magic == 0xbfbafeca)
        return loadMachOFat(file);
    if (magic == 0xcffaedfe || magic == 0xcefaedfe) {
        return Status::error(ErrorCode::kUnsupported,
                             "big-endian Mach-O slices are unsupported");
    }
    if (magic != 0x464c457f) {
        return Status::error(ErrorCode::kBadFormat,
                             "unrecognised native container; raw import requires architecture, base and entry");
    }
    u8 elfClass = 0;
    if (file.read(elf::kEiClass, &elfClass) && elfClass == 1) return loadElf32(file);

    u8 order=0;file.read(elf::kEiData,&order);
    if(order!=1 && order!=2)return Status::error(ErrorCode::kBadFormat,"invalid ELF data encoding");
    file=file.withByteOrder(order==2?ByteOrder::kBig:ByteOrder::kLittle);
    originalFile_=file;memory_.setByteOrder(file.byteOrder());
    Status status = parseHeader(file);
    if (!status.ok()) return status;

    parseProgramHeaders(file);
    parseSectionHeaders(file);

    // The memory map must be complete before the dynamic table is read: every
    // pointer in that table is a virtual address that we resolve through the map.
    memory_.finalize();
    imageBase_ = memory_.minAddress();

    // An entry outside executable memory is a header that disagrees with its own
    // segments. PE and Mach-O refuse the load; ELF64 keeps the image because
    // zero is a legitimate entry for a shared library and the rest of the file
    // is still analysable, but the caller must be able to see the discrepancy
    // rather than discover that discovery started decoding data.
    if (entry_ != 0) {
        const MemorySegment* entrySegment = memory_.segmentAt(entry_);
        if (entrySegment == nullptr) {
            addWarning("entry point 0x" + hexAddress(entry_) + " is not mapped by any segment");
        } else if (!entrySegment->executable()) {
            addWarning("entry point 0x" + hexAddress(entry_) + " is in non-executable memory");
        }
    }

    // Order matters and is not obvious. Relocations need .dynsym to name their
    // symbols, and the pointer arrays need relocations because in a
    // position-independent image their contents are relocation addends rather
    // than file bytes. So: tags, symbols, relocations, then anything that
    // follows a stored pointer.
    readDynamicTable(file);
    parseSymbolTables(file);
    readSymbolVersions();
    parseRelocations(file);
    indexRelocations();
    resolvePointerArrays();
    reconstructPlt();
    indexSymbols();

    if (memory_.empty()) {
        return Status::error(ErrorCode::kBadFormat,
                            "no loadable segments; nothing to analyse");
    }

    collectDataInCode();
    loaded_ = true;
    MINT_LOGI("loaded ELF: %s, entry 0x%llx, %zu sections, %zu symbols, %zu relocs%s",
              archName(arch_), static_cast<unsigned long long>(entry_),
              sections_.size(), symbols_.size(), relocations_.size(),
              stripped_ ? ", stripped" : "");
    return Status::success();
}

Status ElfImage::loadDebugObject(ByteView file) {
    Status status = load(file);
    if (status.ok()) return status;
    u32 magic = 0; u8 order = 0; file.read(0, &magic); file.read(5, &order);
    if (magic != 0x464c457f || (order != 1 && order != 2) || arch_ == Arch::kUnknown || sections_.empty() ||
        (!findSection(".debug_info.dwo") && !findSection(".debug_info") && !findSection(".zdebug_info"))) return status;
    // A successful header/section parse with no PT_LOAD is expected for a DWO.
    // Other parse failures are not laundered into successful debug imports.
    if (status.code() != ErrorCode::kBadFormat ||
        (status.message().find("no loadable") == std::string::npos && status.message().find("no usable mapped") == std::string::npos)) return status;
    loaded_ = true; return Status::success();
}

const char* ElfImage::formatName() const {
    switch (format_) {
        case ImageFormat::kElf64: return "ELF64";
        case ImageFormat::kPe64: return pointerSize()==4?"PE32":"PE32+";
        case ImageFormat::kMachO64: return pointerSize() == 4 ? "Mach-O32" : "Mach-O64";
        case ImageFormat::kRaw: return "raw";
        case ImageFormat::kElf32: return "ELF32";
    }
    return "unknown";
}

u8 ElfImage::pointerSize() const {
    ArchitectureDescription description;
    return architectureDescription(arch_, &description) ? description.pointerSize : 8;
}

Address ElfImage::canonicalAddress(Address address) const {
    return arch_ == Arch::kArm32 || arch_ == Arch::kThumb ? address & ~Address{1} : address;
}

Arch ElfImage::architectureAt(Address address) const {
    if (arch_ != Arch::kArm32 && arch_ != Arch::kThumb) return arch_;
    if (address & 1) return Arch::kThumb;
    const auto upper = std::upper_bound(armModes_.begin(), armModes_.end(), address,
        [](Address value, const std::pair<Address, bool>& mode) { return value < mode.first; });
    return upper == armModes_.begin() ? arch_ : (std::prev(upper)->second ? Arch::kThumb : Arch::kArm32);
}

Status ElfImage::loadRaw(ByteView file, Arch architecture, Address base, Address entry, ByteOrder order) {
    *this = ElfImage();
    if ((order != ByteOrder::kLittle && order != ByteOrder::kBig) || (order == ByteOrder::kBig && architecture != Arch::kAArch64))
        return Status::error(ErrorCode::kUnsupported, "big-endian raw import requires AArch64");
    file = file.withByteOrder(order);
    memory_.setByteOrder(order);
    originalFile_ = file;
    ArchitectureDescription description;
    if (!architectureDescription(architecture, &description))
        return Status::error(ErrorCode::kUnsupported, "raw import requires a registered native architecture");
    if (file.empty() || file.size() > ~Address{0} - base) {
        return Status::error(ErrorCode::kBadFormat, "empty raw input or address range overflow");
    }
    const bool thumb = architecture == Arch::kThumb || (architecture == Arch::kArm32 && (entry & 1));
    const Address canonicalEntry = description.thumbAddressTag ? entry & ~Address{1} : entry;
    const unsigned alignment = thumb ? 2 : description.instructionAlignment;
    if ((description.thumbAddressTag && (base & 1)) || canonicalEntry < base || canonicalEntry - base >= file.size() ||
        (canonicalEntry % alignment) != 0 ||
        (description.pointerSize == 4 && (base >= (u64{1} << 32) || file.size() > (u64{1} << 32) - base))) {
        return Status::error(ErrorCode::kBadFormat, "raw entry is outside input or is unaligned");
    }
    format_ = ImageFormat::kRaw;
    arch_ = architecture;
    imageBase_ = base;
    entry_ = canonicalEntry;
    if (description.thumbAddressTag) armModes_.emplace_back(base, thumb);
    type_ = elf::kEtExec;
    memory_.addSegment(base, file.size(), file, kMemRead | kMemExec, "raw");
    memory_.finalize();
    ElfSection section;
    section.name = "raw";
    section.type = elf::kShtProgBits;
    section.flags = elf::kShfAlloc | elf::kShfExecInstr;
    section.addr = base;
    section.size = file.size();
    section.data = file;
    sections_.push_back(std::move(section));
    addWarning("raw import uses user-specified architecture and addresses; all input bytes are mapped read/execute");
    loaded_ = true;
    return Status::success();
}

Status ElfImage::parseHeader(ByteView file) {
    Ehdr header{};
    if (!readElfRecord(file, 0, &header)) {
        return Status::error(ErrorCode::kTruncated, "file smaller than an ELF header");
    }
    if (std::memcmp(header.ident, kMagic, sizeof(kMagic)) != 0) {
        return Status::error(ErrorCode::kBadFormat, "not an ELF file");
    }
    if (header.ident[kEiClass] != kElfClass64) {
        return Status::error(ErrorCode::kUnsupported,
                             "32-bit ELF; this engine analyses 64-bit images only");
    }
    if (file.byteOrder()==ByteOrder::kBig && header.machine!=kEmAArch64)
        return Status::error(ErrorCode::kUnsupported,"big-endian ELF64 currently requires AArch64");

    switch (header.machine) {
        case kEmAArch64: arch_ = Arch::kAArch64; break;
        case kEmX86_64: arch_ = Arch::kX86_64; break;
        case 243: arch_ = Arch::kRiscV64; break;
        default:
            return Status::error(
                ErrorCode::kUnsupported,
                "unsupported machine type " + std::to_string(header.machine));
    }

    type_ = header.type;
    elfFlags_ = header.flags;
    entry_ = header.entry;
    return Status::success();
}

void ElfImage::collectDataInCode() {
    std::vector<std::pair<Address, Address>> code, data;
    for (const ElfSection& section : sections_) {
        const MemorySegment* segment = memory_.segmentAt(section.addr);
        if (!section.allocated() || section.data.empty() || segment == nullptr || !segment->executable()) continue;
        const u64 offset = section.addr - segment->start;
        if (offset >= segment->data.size()) continue;
        const Address end = section.addr + std::min<u64>(section.data.size(), segment->data.size() - offset);
        (section.executable() ? code : data).emplace_back(section.addr, end);
    }
    std::sort(code.begin(), code.end());
    std::sort(data.begin(), data.end());
    // The loader does not read this table. What it calls is code, whatever the table says.
    std::set<Address> called;
    for (const auto* list : {&initializers_, &finalizers_}) for (const Address at : *list) called.insert(canonicalAddress(at));
    if (entry_ != 0) called.insert(canonicalAddress(entry_));
    Address codeEnd = 0;  // Of the sections with code that start in front of the current one.
    size_t next = 0;
    for (auto [start, end] : data) {
        for (; next < code.size() && code[next].first < end; ++next) codeEnd = std::max(codeEnd, code[next].second);
        // A file that calls the same bytes code and data says nothing about them.
        if (codeEnd > start) continue;
        if (const auto first = called.lower_bound(start); first != called.end() && *first < end) continue;
        if (!dataInCode_.empty() && start <= dataInCode_.back().second) dataInCode_.back().second = std::max(dataInCode_.back().second, end);
        else dataInCode_.emplace_back(start, end);
    }
}

bool ElfImage::holdsData(Address address) const {
    const MemorySegment* segment = memory_.segmentAt(address);
    if (segment == nullptr || !segment->executable()) return segment != nullptr;
    const auto next = std::upper_bound(dataInCode_.begin(), dataInCode_.end(), address, [](Address at, const auto& range) { return at < range.first; });
    return next != dataInCode_.begin() && address < std::prev(next)->second;
}

std::vector<MemorySegment> ElfImage::dataSegments() const {
    std::vector<MemorySegment> result;
    for (const MemorySegment& segment : memory_.segments()) {
        if (!segment.executable()) result.push_back(segment);
        else for (const auto& [first, last] : dataInCode_) {
            const Address start = std::max(first, segment.start), end = std::min(last, segment.end());
            if (start >= end) continue;
            MemorySegment part = segment;
            part.start = start;
            part.size = end - start;
            part.data = segment.data.subview(start - segment.start, part.size);
            result.push_back(std::move(part));
        }
    }
    return result;
}

std::string ElfImage::defaultCallingConvention() const {
    if(format_==ImageFormat::kPe64 && arch_==Arch::kX86_64)return "windows64";
    if((format_==ImageFormat::kElf32 || format_==ImageFormat::kElf64) && (arch_==Arch::kRiscV32 || arch_==Arch::kRiscV64)) {
        std::string convention=arch_==Arch::kRiscV32?"riscv32":"riscv64";
        if(elfFlags_&8)return convention+"e";
        switch(elfFlags_&6){case 2:return convention+"f";case 4:return convention+"d";case 6:return convention+"q";default:return convention;}
    }
    // EF_ARM_ABI_FLOAT_HARD is defined for EABI version 5. Without it nothing is claimed.
    if(format_==ImageFormat::kElf32 && (arch_==Arch::kArm32 || arch_==Arch::kThumb) && elfFlags_>>24==5 && (elfFlags_&0x400))return "aapcs32-vfp";
    return {};
}

void ElfImage::parseProgramHeaders(ByteView file) {
    Ehdr header{};
    if (!readElfRecord(file, 0, &header)) return;

    if (header.phnum == 0 || header.phoff == 0) {
        addWarning("no program headers; falling back to section table for memory layout");
        return;
    }
    if (header.phentsize < sizeof(Phdr)) {
        addWarning("program header entry size is too small; ignoring segment table");
        return;
    }
    const u64 count = std::min<u64>(header.phnum, kMaxSegments);
    // One check for the whole table keeps the per-entry reads simple: a table
    // that does not fit is worth a warning, and whatever prefix does fit is
    // still used.
    if (!tableFits(file, header.phoff, header.phentsize, count)) {
        addWarning("program header table is truncated");
    }

    // Walk by incrementing the cursor instead of computing phoff + i * phentsize.
    // A cursor that just satisfied a 56-byte read cannot wrap when advanced, so
    // the only way to leave the table is the failed read below — a phoff near
    // the end of the address space therefore costs the segment table, not a
    // bogus offset into the file.
    u64 offset = header.phoff;
    for (u64 i = 0; i < count; ++i, offset += header.phentsize) {
        Phdr segment{};
        if (!readElfRecord(file, offset, &segment)) break;
        if (segment.type == kPtGnuEhFrame) { ehFrameHeader_ = segment.vaddr; ehFrameHeaderSize_ = segment.filesz; }
        if (segment.type == kPtGnuRelro && segment.memsz <= ~segment.vaddr) loaderData_.push_back({segment.vaddr, segment.vaddr + segment.memsz});
        if (segment.type != kPtLoad) continue;
        if (segment.memsz == 0) continue;

        // Everything below is a value the file claims about itself. Each is
        // checked before it becomes part of the address space or a view; the
        // checks mirror the ELF32 loader rather than trusting the header.
        const std::string label = "load segment " + std::to_string(i);
        if (segment.filesz > segment.memsz) {
            addWarning(label + " claims more file bytes than memory; the excess is unreachable");
        }
        if (segment.vaddr + segment.memsz < segment.vaddr) {
            addWarning(label + " has a virtual range wrapping the address space; omitted");
            continue;
        }
        if (segment.align > 1 &&
            (((segment.align & (segment.align - 1)) != 0) ||
             (segment.vaddr % segment.align) != (segment.offset % segment.align))) {
            addWarning(label + " has an invalid p_align congruence; mapped as declared");
        }

        // filesz can exceed the real file when a header has been tampered with;
        // clamp so the segment's backing view never runs past the mapping.
        ByteView data = file.subview(segment.offset, segment.filesz);
        if (data.size() != segment.filesz) {
            data = file.from(segment.offset);
            addWarning("segment at 0x" + std::to_string(segment.vaddr) +
                       " claims more file bytes than the file contains; the mapped tail reads as zero");
        }

        if (!memory_.addSegment(segment.vaddr, segment.memsz, data,
                                segmentFlagsToMemoryFlags(segment.flags),
                                "seg" + std::to_string(i))) {
            addWarning(label + " was rejected by the address space; omitted");
        }
    }
}

void ElfImage::parseSectionHeaders(ByteView file) {
    Ehdr header{};
    if (!readElfRecord(file, 0, &header)) return;

    if (header.shnum == 0 || header.shoff == 0) {
        addWarning("section table absent (stripped or deliberately removed)");
        return;
    }
    if (header.shentsize < sizeof(Shdr)) {
        addWarning("section header entry size is too small; ignoring section table");
        return;
    }
    const u64 count = std::min<u64>(header.shnum, kMaxSections);
    if (!tableFits(file, header.shoff, header.shentsize, count)) {
        addWarning("section header table is truncated");
    }

    std::vector<Shdr> raw;
    raw.reserve(static_cast<size_t>(count));
    // Same incremental cursor as the segment table, for the same reason.
    u64 offset = header.shoff;
    for (u64 i = 0; i < count; ++i, offset += header.shentsize) {
        Shdr section{};
        if (!readElfRecord(file, offset, &section)) break;
        raw.push_back(section);
    }

    // Section names live in the section whose index the header points at. A
    // bogus shstrndx is a common trick, so a bad index costs names, not the load.
    ByteView shstrtab;
    if (header.shstrndx < raw.size()) {
        const Shdr& strings = raw[header.shstrndx];
        if (strings.type == kShtStrTab) {
            shstrtab = file.subview(strings.offset, strings.size);
        }
    }
    if (shstrtab.empty() && !raw.empty()) {
        addWarning("section name table is unusable; sections will be unnamed");
    }

    sections_.reserve(raw.size());
    for (const Shdr& section : raw) {
        ElfSection out;
        out.type = section.type;
        out.flags = section.flags;
        out.addr = section.addr;
        out.fileOffset = section.offset;
        out.size = section.size;
        out.entrySize = section.entsize;
        out.link = section.link;
        out.info = section.info;

        if (!shstrtab.empty()) {
            shstrtab.cString(section.name, &out.name, 256);
        }

        // SHT_NOBITS occupies address space only; anything else is file-backed.
        if (section.type != kShtNoBits) {
            out.data = file.subview(section.offset, section.size);
            if (out.data.size() != section.size && section.size != 0) {
                addWarning("section " + (out.name.empty() ? "<unnamed>" : out.name) +
                           " extends past the end of the file");
            }
        }
        sections_.push_back(std::move(out));
    }

    // A library with no PT_LOAD but a usable section table is unusual but
    // analysable: synthesise segments from the allocated sections. A section
    // whose bytes fall short of its declared size is skipped rather than mapped
    // as address space — a truncated header can otherwise claim gigabytes.
    if (memory_.empty()) {
        for (const ElfSection& section : sections_) {
            if (!section.allocated() || section.size == 0) continue;
            if (section.type != kShtNoBits && section.data.size() != section.size) {
                addWarning("truncated section " +
                           (section.name.empty() ? std::string("<unnamed>") : section.name) +
                           " is not used as memory layout");
                continue;
            }
            u32 flags = kMemRead;
            if ((section.flags & kShfWrite) != 0) flags |= kMemWrite;
            if ((section.flags & kShfExecInstr) != 0) flags |= kMemExec;
            memory_.addSegment(section.addr, section.size, section.data, flags,
                               section.name);
        }
    }
}

ByteView ElfImage::findDynamicView(ByteView file) const {
    // Prefer PT_DYNAMIC over .dynamic: the segment is what the runtime linker
    // actually reads, so it is the copy a protector has to keep honest.
    Ehdr header{};
    if (readElfRecord(file, 0, &header) && header.phnum != 0 &&
        header.phentsize >= sizeof(Phdr)) {
        const u64 count = std::min<u64>(header.phnum, kMaxSegments);
        u64 offset = header.phoff;
        for (u64 i = 0; i < count; ++i, offset += header.phentsize) {
            Phdr segment{};
            if (!readElfRecord(file, offset, &segment)) break;
            if (segment.type != kPtDynamic) continue;
            ByteView view = file.subview(segment.offset, segment.filesz);
            if (!view.empty()) return view;
        }
    }
    const ElfSection* section = findSection(".dynamic");
    if (section != nullptr) return section->data;
    return {};
}

void ElfImage::readDynamicTable(ByteView file) {
    ByteView dynamic = findDynamicView(file);
    if (dynamic.empty()) return;

    const u64 entries = dynamic.size() / sizeof(Dyn);
    dynamicEntries_.reserve(static_cast<size_t>(std::min<u64>(entries, 4096)));
    for (u64 i = 0; i < entries; ++i) {
        Dyn entry{};
        if (!readElfRecord(dynamic, i * sizeof(Dyn), &entry)) break;
        if (entry.tag == kDtNull) break;
        dynamicEntries_.push_back(entry);
        if (dynamicEntries_.size() >= 4096) {
            addWarning("dynamic table is implausibly long; truncated at 4096 entries");
            break;
        }
    }
    const std::vector<Dyn>& table = dynamicEntries_;

    for (const Dyn& entry : table) {
        switch (entry.tag) {
            case kDtStrTab: dynStrTabAddr_ = entry.value; break;
            case kDtStrSz: dynStrTabSize_ = entry.value; break;
            case kDtSymTab: dynSymTabAddr_ = entry.value; break;
            case kDtPltGot: pltGotAddr_ = entry.value; break;
            case kDtJmpRel: jmpRelAddr_ = entry.value; break;
            case kDtPltRelSz: pltRelSize_ = entry.value; break;
            case kDtPltRel: pltRelType_ = static_cast<i64>(entry.value); break;
            default: break;
        }
    }

    ByteView strings;
    if (dynStrTabAddr_ != 0 && dynStrTabSize_ != 0) {
        strings = memory_.viewAt(dynStrTabAddr_, dynStrTabSize_);
    }
    if (strings.empty()) {
        const ElfSection* section = findSection(".dynstr");
        if (section != nullptr) strings = section->data;
    }

    for (const Dyn& entry : table) {
        switch (entry.tag) {
            case kDtNeeded: {
                if (needed_.size() >= kMaxNeeded) break;
                std::string name;
                if (!strings.empty() && strings.cString(entry.value, &name, 512) &&
                    !name.empty()) {
                    needed_.push_back(std::move(name));
                }
                break;
            }
            case kDtSoName: {
                if (!strings.empty()) strings.cString(entry.value, &soname_, 512);
                break;
            }
            case kDtInit: {
                if (entry.value != 0) initializers_.push_back(entry.value);
                break;
            }
            case kDtFini: {
                if (entry.value != 0) finalizers_.push_back(entry.value);
                break;
            }
            default: break;
        }
    }

}

void ElfImage::indexRelocations() {
    relocationByOffset_.reserve(relocations_.size());
    for (size_t i = 0; i < relocations_.size(); ++i) {
        cancellation::poll(i);
        // Multiple records can name a slot. Keep the first recorded entry so
        // every consumer applies the same precedence.
        const auto placed = relocationByOffset_.emplace(relocations_[i].offset, i);
        if (placed.second) continue;
        const ElfRelocation& first = relocations_[placed.first->second];
        if (!relocations_[i].symbolName.empty() && (first.symbolName.empty() || first.symbolName != relocations_[i].symbolName ||
            first.library != relocations_[i].library)) contestedSlots_.insert(relocations_[i].offset);
    }
    relocationOrder_.resize(relocations_.size());
    std::iota(relocationOrder_.begin(), relocationOrder_.end(), 0u);
    size_t comparisons = 0;
    std::stable_sort(relocationOrder_.begin(), relocationOrder_.end(), [&](u32 a, u32 b) {
        cancellation::poll(++comparisons);
        return relocations_[a].offset < relocations_[b].offset;
    });
}

std::vector<const ElfRelocation*> ElfImage::relocationsIn(Address start, Address end) const {
    std::vector<const ElfRelocation*> result;
    auto next = std::lower_bound(relocationOrder_.begin(), relocationOrder_.end(), start,
                                 [&](u32 index, Address place) { return relocations_[index].offset < place; });
    for (; next != relocationOrder_.end() && relocations_[*next].offset < end; ++next) result.push_back(&relocations_[*next]);
    return result;
}

const ElfRelocation* ElfImage::relocationAt(Address address) const {
    const auto found = relocationByOffset_.find(address);
    return found == relocationByOffset_.end() ? nullptr : &relocations_[found->second];
}

bool ElfImage::importAt(Address slot, ImportBinding* out) const {
    return slotBinding(slot, kNoAddress, out);
}

bool ElfImage::slotBinding(Address slot, Address local, ImportBinding* out) const {
    const ElfRelocation* record = relocationAt(slot);
    if (out == nullptr || record == nullptr || record->symbolName.empty() || contestedSlots_.count(slot)) return false;
    if (!patchStorage_.empty()) {
        u64 original = 0, current = 0;
        if (!originalMemory_.readUnsigned(slot, pointerSize(), &original) || !memory_.readUnsigned(slot, pointerSize(), &current) ||
            original != current) return false;
    }
    ImportBinding result;
    result.name = record->symbolName;
    result.slot = slot;
    if (format_ == ImageFormat::kElf64 || format_ == ImageFormat::kElf32) {
        if (type_ == kEtRel || record->symbolIndex >= dynsymCount_) return false;
        const ElfSymbol& symbol = symbols_[dynsymBegin_ + record->symbolIndex];
        // An exported function called through its own slot can be this image's.
        if (symbol.name != record->symbolName) return false;
        if (local == kNoAddress) {
            if (!symbol.undefined) return false;
        } else if (symbol.undefined || !symbol.isFunction() || canonicalAddress(symbol.value) != local) return false;
        u32 jump = 0, global = 0, word = 0;
        switch (arch_) {
            case Arch::kAArch64: jump = kRAArch64JumpSlot; global = kRAArch64GlobDat; word = kRAArch64Abs64; break;
            case Arch::kX86_64: jump = kRX86_64JumpSlot; global = kRX86_64GlobDat; word = kRX86_64_64; break;
            case Arch::kX86_32: jump = 7; global = 6; word = 1; break;
            case Arch::kArm32: case Arch::kThumb: jump = 22; global = 21; word = 2; break;
            case Arch::kRiscV32: jump = 5; global = word = 1; break;
            case Arch::kRiscV64: jump = 5; global = word = 2; break;
            default: return false;
        }
        const bool pointer = record->type == jump || (record->type == global && global != word);
        result.variable = !pointer && !loaderFills(slot);
        if (!pointer && record->type != word) return false;
        // Without an addend field the slot of a pointer relocation holds the lazy binding helper.
        const bool implicit = record->source == ElfRelocation::Source::kRel && pointer;
        if (!implicit && record->addend != 0) return false;
        const auto version = neededVersions_.find(symbol.version);
        if (symbol.version != 0 && version != neededVersions_.end()) {
            result.library = version->second.first;
            result.version = version->second.second;
        }
    } else if (format_ == ImageFormat::kPe64 || format_ == ImageFormat::kMachO64) {
        if (record->symbolIndex >= symbols_.size() || !symbols_[record->symbolIndex].undefined || record->addend != 0) return false;
        if (record->library != 0 && record->library <= needed_.size()) result.library = needed_[record->library - 1];
        // A PE slot is in the import table.
        result.variable = format_ == ImageFormat::kMachO64 && !loaderFills(slot);
        if (format_ == ImageFormat::kPe64) {
            // The loader keeps imports as "library!name".
            if (result.library.empty() || result.name.size() <= result.library.size() + 1) return false;
            result.name.erase(0, result.library.size() + 1);
        }
    } else {
        return false;
    }
    *out = std::move(result);
    return true;
}

bool ElfImage::importBehind(Address slot, ImportBinding* out) const {
    ImportBinding found;
    if (out == nullptr || !importAt(slot, &found) || found.variable) return false;
    *out = std::move(found);
    return true;
}

bool ElfImage::fixedOnceLoaded(Address address, u64 size) const {
    const u64 last = address + (size - 1);
    if (size == 0 || last < address) return false;
    for (const auto& [start, end] : loaderData_) if (address >= start && last < end) return true;
    const MemorySegment* segment = memory_.segmentAt(address);
    return segment != nullptr && !segment->writable();
}

bool ElfImage::loaderFills(Address slot) const {
    if (fixedOnceLoaded(slot, pointerSize())) return true;
    // RISC-V has one relocation type for the global offset table and for a variable.
    const ElfSection* table = format_ == ImageFormat::kElf64 || format_ == ImageFormat::kElf32 ? findSection(".got") : nullptr;
    return table != nullptr && slot >= table->addr && slot - table->addr < table->size;
}

bool ElfImage::importedCallee(Address target, ImportBinding* out) const {
    Address slot = 0;
    u64 length = 0;
    target = canonicalAddress(target);
    if (const Address behind = linkerThunkTarget(target); behind != 0) target = behind;
    return stubSlot(target, &slot, &length) && importBehind(slot, out);
}

bool ElfImage::pltBinding(Address stub, ImportBinding* out) const {
    const auto name = pltStubs_.find(stub);
    Address slot = 0;
    u64 length = 0;
    ImportBinding binding;
    if (out == nullptr || name == pltStubs_.end() || !stubSlot(stub, &slot, &length, true) ||
        !slotBinding(slot, linkedFunction(stub), &binding) || binding.variable || binding.name != name->second) return false;
    *out = std::move(binding);
    return true;
}

Address ElfImage::linkedFunction(Address stub) const {
    const auto name = pltStubs_.find(stub);
    const ElfSymbol* symbol = name == pltStubs_.end() ? nullptr : findSymbol(name->second);
    return symbol == nullptr || symbol->undefined || symbol->value == 0 ? kNoAddress : canonicalAddress(symbol->value);
}

Address ElfImage::linkerThunkTarget(Address at) const {
    u8 code[16] = {};
    if ((arch_ != Arch::kArm32 && arch_ != Arch::kThumb) || !memory_.isExecutable(at) || !memory_.read(at, code, 12)) return 0;
    const auto half = [&](unsigned n) { return u32{code[n]} | u32{code[n + 1]} << 8; };
    const auto word = [&](unsigned n) { return half(n) | half(n + 2) << 16; };
    u32 target = 0;
    if ((half(0) & 0xfbf0) == 0xf240 && (half(2) & 0x8f00) == 0x0c00 && (half(4) & 0xfbf0) == 0xf2c0 && (half(6) & 0x8f00) == 0x0c00) {
        // movw ip, #low ; movt ip, #high ; [add ip, pc] ; bx ip
        const auto immediate = [&](unsigned n) { return (half(n) & 15) << 12 | (half(n) >> 10 & 1) << 11 | (half(n + 2) >> 12 & 7) << 8 | (half(n + 2) & 0xff); };
        target = immediate(4) << 16 | immediate(0);
        if (half(8) == 0x44fc && half(10) == 0x4760) target += static_cast<u32>(at) + 12;
        else if (half(8) != 0x4760) return 0;
    } else if ((at & 3) == 0 && (word(0) & 0xfff0f000) == 0xe300c000 && (word(4) & 0xfff0f000) == 0xe340c000) {
        const auto immediate = [&](unsigned n) { return (word(n) >> 4 & 0xf000) | (word(n) & 0xfff); };
        target = immediate(4) << 16 | immediate(0);
        if (word(8) == 0xe08cc00f && memory_.read(at + 12, code + 12, 4) && word(12) == 0xe12fff1c) target += static_cast<u32>(at) + 16;
        else if (word(8) != 0xe12fff1c) return 0;
    } else if ((at & 3) == 0 && word(0) == 0x46c04778) {
        return at + 4;  // bx pc ; nop
    }
    return target & ~u32{1};
}

std::string ElfImage::importName(Address address) const {
    if (const auto stub = pltStubs_.find(address); stub != pltStubs_.end()) return sourceName(stub->second);
    ImportBinding import;
    // PE has no list of its thunks.
    if (!importBehind(address, &import) && !(format_ == ImageFormat::kPe64 && importedCallee(address, &import))) return {};
    // An ordinal means nothing without its library.
    if (format_ == ImageFormat::kPe64 && import.name.rfind("ordinal_", 0) == 0) return import.library + "!" + import.name;
    return sourceName(import.name);
}

bool ElfImage::resolvePointer(Address at, Address* out) const {
    if (out == nullptr) return false;
    const bool is32 = pointerSize() == 4;
    auto readPointer = [&](const MemoryMap& memory, Address address, Address* value) {
        if (is32) { u32 narrow = 0; if (!memory.readInt(address, &narrow)) return false; *value = narrow; return true; }
        return memory.readInt(address, value);
    };
    if (!patchStorage_.empty()) {
        u64 original = 0, patched = 0;
        // A user patch changes the effective slot; the loader's on-disk
        // relocation addend must not override an explicitly edited pointer.
        if (readPointer(originalMemory_, at, &original) && readPointer(memory_, at, &patched) &&
            original != patched) {
            if (patched == 0 || patched == (is32 ? u64{0xffffffff} : ~u64{0})) return false;
            *out = patched;
            return true;
        }
    }
    if (const auto* record = relocationAt(at)) {
        const ElfRelocation& reloc = *record;

        // Mach-O chain/rebase words are encodings, not native pointer bytes.
        // Unresolved imported binds never fall through to their encoded value.
        if (reloc.source == ElfRelocation::Source::kContainerRebase) {
            *out = static_cast<Address>(reloc.addend);
            return *out != 0 && *out != kNoAddress;
        }

        // R_*_COPY asks for the contents of the imported object. The slot is that object, not a pointer.
        if ((arch_ == Arch::kAArch64 && reloc.type == 1024) ||
            ((arch_ == Arch::kX86_64 || arch_ == Arch::kX86_32) && reloc.type == 5) ||
            ((arch_ == Arch::kArm32 || arch_ == Arch::kThumb) && reloc.type == 20) ||
            ((arch_ == Arch::kRiscV32 || arch_ == Arch::kRiscV64) && reloc.type == 4)) return false;

        const bool isRelative =
            (arch_ == Arch::kAArch64 && (reloc.type == kRAArch64Relative || reloc.type == kRAArch64IRelative)) ||
            (arch_ == Arch::kX86_64 && (reloc.type == kRX86_64Relative || reloc.type == kRX86_64IRelative)) ||
            (arch_ == Arch::kX86_32 && (reloc.type == 8 || reloc.type == 42)) ||
            ((arch_ == Arch::kArm32 || arch_ == Arch::kThumb) && (reloc.type == 23 || reloc.type == 160)) ||
            ((arch_ == Arch::kRiscV32 || arch_ == Arch::kRiscV64) && (reloc.type == 3 || reloc.type == 58));
        if (isRelative) {
            // The link-time target is the addend. For RELR there is no addend
            // field at all, so the value has to come from the slot itself, which
            // for RELR is where the linker did store it.
            if (reloc.source == ElfRelocation::Source::kRelr) {
                u64 raw = 0;
                if (readPointer(memory_, at, &raw) && raw != 0) {
                    *out = raw;
                    return true;
                }
                return false;
            }
            if (reloc.addend != 0) {
                *out = is32 ? static_cast<u32>(reloc.addend) : static_cast<Address>(reloc.addend);
                return true;
            }
        }

        // A symbol-bound slot points at something the dynamic linker supplies.
        // If the symbol is defined in this image we can still name a target;
        // if it is an import there is no address here to follow.
        if (!reloc.symbolName.empty()) {
            const ElfSymbol* symbol = findSymbol(reloc.symbolName);
            if (symbol != nullptr && !symbol->undefined && symbol->value != 0) {
                *out = symbol->value + static_cast<Address>(reloc.addend);
                if (is32) *out = static_cast<u32>(*out);
                return true;
            }
            return false;
        }
        if (reloc.source == ElfRelocation::Source::kContainerBind) return false;
    }

    if (containerPointersEncoded_) return false;
    u64 raw = 0;
    if (!readPointer(memory_, at, &raw)) return false;
    if (raw == 0 || raw == (is32 ? u64{0xffffffff} : ~static_cast<u64>(0))) return false;
    *out = raw;
    return true;
}

void ElfImage::resolvePointerArrays() {
    const u64 width = pointerSize();
    // DT_INIT_ARRAY and friends hold function pointers. In a position-independent
    // image the slots are zero on disk and the addresses live in relocation
    // addends, so this has to go through resolvePointer() — reading the bytes
    // directly reports an empty initialiser list for almost every real Android
    // library, which is precisely the list a packer would want us to miss.
    auto readArray = [&](i64 addrTag, i64 sizeTag, std::vector<Address>* out) {
        Address arrayAddr = 0;
        u64 arraySize = 0;
        for (const Dyn& entry : dynamicEntries_) {
            if (entry.tag == addrTag) arrayAddr = entry.value;
            if (entry.tag == sizeTag) arraySize = entry.value;
        }
        if (arrayAddr == 0 || arraySize == 0) return;

        const u64 count = std::min<u64>(arraySize / width, kMaxInitializers);
        for (u64 i = 0; i < count; ++i) {
            cancellation::poll(i);
            Address target = 0;
            if (resolvePointer(arrayAddr + i * width, &target)) {
                out->push_back(target);
            }
        }
    };
    readArray(kDtPreInitArray, kDtPreInitArraySz, &initializers_);
    readArray(kDtInitArray, kDtInitArraySz, &initializers_);
    readArray(kDtFiniArray, kDtFiniArraySz, &finalizers_);

    // .init_array with no dynamic tag: happens in a static executable, and in
    // libraries whose dynamic table has been trimmed.
    if (initializers_.empty()) {
        const ElfSection* section = findSection(".init_array");
        if (section != nullptr && section->size != 0) {
            const u64 count =
                std::min<u64>(section->size / width, kMaxInitializers);
            for (u64 i = 0; i < count; ++i) {
                cancellation::poll(i);
                Address target = 0;
                if (resolvePointer(section->addr + i * width, &target)) {
                    initializers_.push_back(target);
                }
            }
        }
    }
}

void ElfImage::readSymbolTable(ByteView table, ByteView strings, bool fromDynsym) {
    if (table.empty()) return;

    const u64 count = budget::elfRows(symbols_.size(), table.size() / sizeof(Sym),
                                      budget::elfLimits().symbols, "ELF symbols", warnings_);

    for (u64 i = 0; i < count; ++i) {
        cancellation::poll(i);

        Sym entry{};
        if (!readElfRecord(table, i * sizeof(Sym), &entry)) break;

        ElfSymbol symbol;
        symbol.value = entry.value;
        symbol.size = entry.size;
        symbol.type = symbolType(entry.info);
        symbol.binding = symbolBinding(entry.info);
        symbol.visibility = symbolVisibility(entry.other);
        symbol.sectionIndex = entry.shndx;
        symbol.undefined = entry.shndx == kShnUndef;
        symbol.fromDynsym = fromDynsym;

        if (!strings.empty()) {
            strings.cString(entry.name, &symbol.name, 1024);
        }
        symbol.moved = namesMovedCode(symbol.name);

        // Index 0 is the reserved null symbol; STT_FILE and STT_SECTION carry no
        // code or data of their own. Keeping them would pad the function list
        // with entries the user cannot navigate to.
        if (i == 0 || symbol.type == kSttFile || symbol.type == kSttSection) {
            if (fromDynsym) {
                // .dynsym indices must stay dense: relocations reference symbols
                // by index, so a placeholder has to occupy the slot.
                symbols_.push_back(std::move(symbol));
            }
            continue;
        }
        symbols_.push_back(std::move(symbol));
    }
}

u64 ElfImage::hashedSymbolCount(Address sysvHash, Address gnuHash) const {
    u32 count = 0;
    const u64 limit = budget::elfLimits().symbols;
    if (sysvHash && memory_.readInt(sysvHash + 4, &count) && count) return count;
    u32 buckets = 0, first = 0, bloom = 0;
    if (!gnuHash || !memory_.readInt(gnuHash, &buckets) || !memory_.readInt(gnuHash + 4, &first) ||
        !memory_.readInt(gnuHash + 8, &bloom) || buckets > 1000000 || bloom > 1000000) return 0;
    if (first > limit) return first;
    const Address bucketTable = gnuHash + 16 + u64{bloom} * pointerSize();
    u32 last = 0;
    for (u32 i = 0; i < buckets; ++i) {
        u32 bucket = 0;
        if (!memory_.readInt(bucketTable + u64{i} * 4, &bucket)) return 0;
        last = std::max(last, bucket);
    }
    if (last == 0) return first;  // Imports only.
    if (last < first) return 0;
    for (u64 index = last; index < limit; ++index) {
        u32 chain = 0;
        if (!memory_.readInt(bucketTable + u64{buckets} * 4 + (index - first) * 4, &chain)) return 0;
        if (chain & 1) return index + 1;
    }
    return limit + 1;  // The chain extends beyond the symbol allowance.
}

void ElfImage::readSymbolVersions() {
    Address indices = 0, needs = 0;
    u64 count = 0;
    for (const Dyn& entry : dynamicEntries_) {
        if (entry.tag == kDtVerSym) indices = entry.value;
        if (entry.tag == kDtVerNeed) needs = entry.value;
        if (entry.tag == kDtVerNeedNum) count = entry.value;
    }
    if (indices == 0 || needs == 0 || count == 0 || dynsymCount_ == 0) return;
    const ByteView strings = memory_.viewAt(dynStrTabAddr_, dynStrTabSize_);
    // Both ELF classes use the same 16-byte records: a file with its chain of versions.
    std::unordered_map<u16, std::pair<std::string, std::string>> versions;
    std::unordered_set<u16> repeated;
    size_t records = 0;
    bool valid = count <= 4096 && !strings.empty();
    for (u64 file = 0; valid && file < count; ++file) {
        u16 revision = 0, amount = 0;
        u32 name = 0, first = 0, next = 0;
        std::string library;
        valid = memory_.readInt(needs, &revision) && revision == 1 && memory_.readInt(needs + 2, &amount) &&
                memory_.readInt(needs + 4, &name) && memory_.readInt(needs + 8, &first) && memory_.readInt(needs + 12, &next) &&
                strings.cString(name, &library, 512) && !library.empty() && first >= 16;
        Address at = needs + first;
        for (u16 n = 0; valid && n < amount; ++n) {
            u16 index = 0;
            u32 label = 0, following = 0;
            std::string version;
            valid = ++records <= 65536 && memory_.readInt(at + 6, &index) && memory_.readInt(at + 8, &label) &&
                    memory_.readInt(at + 12, &following) && strings.cString(label, &version, 512) && !version.empty();
            index &= 0x7fff;
            // Two requirements under one index say nothing about the symbols that use it.
            if (valid && index > 1 && !versions.emplace(index, std::make_pair(library, version)).second) repeated.insert(index);
            if (n + 1 < amount) { valid = valid && following >= 16; at += following; }
        }
        if (file + 1 < count) { valid = valid && next >= 16; needs += next; }
    }
    if (!valid) { addWarning("invalid ELF version requirements; imports keep no provider"); return; }
    for (const u16 index : repeated) versions.erase(index);
    for (size_t i = 0; i < dynsymCount_; ++i) {
        u16 index = 0;
        if (!memory_.readInt(indices + i * 2, &index)) { addWarning("truncated ELF symbol version table; imports keep no provider"); return; }
        if (versions.count(index & 0x7fff)) symbols_[dynsymBegin_ + i].version = index & 0x7fff;
    }
    neededVersions_ = std::move(versions);
}

void ElfImage::parseSymbolTables(ByteView file) {
    // .dynsym first, and contiguously, so relocation symbol indices map to
    // positions in symbols_ by simple addition.
    const ElfSection* dynsym = nullptr;
    const ElfSection* symtab = nullptr;
    for (const ElfSection& section : sections_) {
        if (section.type == kShtDynSym && dynsym == nullptr) dynsym = &section;
        if (section.type == kShtSymTab && symtab == nullptr) symtab = &section;
    }

    auto linkedStrings = [&](const ElfSection* section) -> ByteView {
        if (section == nullptr) return {};
        if (section->link < sections_.size()) {
            return sections_[section->link].data;
        }
        return {};
    };

    dynsymBegin_ = symbols_.size();
    if (dynsym != nullptr) {
        ByteView strings = linkedStrings(dynsym);
        if (strings.empty()) {
            const ElfSection* dynstr = findSection(".dynstr");
            if (dynstr != nullptr) strings = dynstr->data;
        }
        readSymbolTable(dynsym->data, strings, /*fromDynsym=*/true);
    } else if (dynSymTabAddr_ != 0 && dynStrTabAddr_ != 0) {
        // Section table gone. The dynamic segment gives the address of the symbol
        // table; its length is in the hash tables the dynamic linker uses. Without
        // them the gap to .dynstr bounds it, which is a heuristic and recorded as
        // one: linkers place version and hash tables there too.
        ByteView strings = memory_.viewAt(dynStrTabAddr_, dynStrTabSize_);
        Address sysvHash = 0, gnuHash = 0;
        for (const Dyn& entry : dynamicEntries_) {
            if (entry.tag == kDtHash) sysvHash = entry.value;
            if (entry.tag == kDtGnuHash) gnuHash = entry.value;
        }
        const u64 count = hashedSymbolCount(sysvHash, gnuHash);
        const auto allowed = budget::elfRows(symbols_.size(), count, budget::elfLimits().symbols, "ELF symbols", warnings_);
        ByteView counted = allowed ? memory_.viewAt(dynSymTabAddr_, allowed * sizeof(Sym)) : ByteView{};
        if (allowed && counted.size() == allowed * sizeof(Sym)) {
            readSymbolTable(counted, strings, /*fromDynsym=*/true);
        } else if (dynStrTabAddr_ > dynSymTabAddr_) {
            const u64 span = dynStrTabAddr_ - dynSymTabAddr_;
            ByteView table = memory_.viewAt(dynSymTabAddr_, span);
            addWarning(
                "section table missing; .dynsym size inferred from the gap to "
                ".dynstr");
            readSymbolTable(table, strings, /*fromDynsym=*/true);
        } else {
            addWarning("section table missing and .dynsym extent could not be inferred");
        }
    }
    dynsymCount_ = symbols_.size() - dynsymBegin_;

    if (symtab != nullptr) {
        stripped_ = false;
        readSymbolTable(symtab->data, linkedStrings(symtab), /*fromDynsym=*/false);
    }
}

void ElfImage::readRelaArray(ByteView data, ElfRelocation::Source source) {
    const u64 count = data.size() / sizeof(Rela);
    for (u64 i = 0; i < count; ++i) {
        cancellation::poll(i);
        if (relocationLimitReached(relocations_.size(), warnings_)) return;
        Rela entry{};
        if (!readElfRecord(data, i * sizeof(Rela), &entry)) return;

        ElfRelocation reloc;
        reloc.offset = entry.offset;
        reloc.type = relocType(entry.info);
        reloc.symbolIndex = relocSymbol(entry.info);
        reloc.addend = entry.addend;
        reloc.source = source;
        reloc.symbolName = dynamicSymbolName(reloc.symbolIndex);
        relocations_.push_back(std::move(reloc));
    }
}

void ElfImage::readRelArray(ByteView data, ElfRelocation::Source source) {
    const u64 count = data.size() / sizeof(Rel);
    for (u64 i = 0; i < count; ++i) {
        cancellation::poll(i);
        if (relocationLimitReached(relocations_.size(), warnings_)) return;
        Rel entry{};
        if (!readElfRecord(data, i * sizeof(Rel), &entry)) return;

        ElfRelocation reloc;
        reloc.offset = entry.offset;
        reloc.type = relocType(entry.info);
        reloc.symbolIndex = relocSymbol(entry.info);
        reloc.addend = 0;  // Implicit: stored at the patch site.
        reloc.source = source;
        reloc.symbolName = dynamicSymbolName(reloc.symbolIndex);
        relocations_.push_back(std::move(reloc));
    }
}

void ElfImage::readAndroidPackedRelocations(ByteView data) {
    // APS2: a group-compressed SLEB128 stream produced by the NDK linker to cut
    // relocation size. A loader that skips it sees a library with essentially no
    // relocations and resolves none of its imports, so this is not optional for
    // Android targets.
    if (data.size() < 4) return;
    u8 magic[4] = {};
    for (size_t i = 0; i < 4; ++i) {
        if (!data.byteAt(i, &magic[i])) return;
    }
    if (magic[0] != 'A' || magic[1] != 'P' || magic[2] != 'S' || magic[3] != '2') {
        addWarning("packed relocation section has an unrecognised encoding");
        return;
    }

    constexpr u64 kGroupedByInfo = 1;
    constexpr u64 kGroupedByOffsetDelta = 2;
    constexpr u64 kGroupedByAddend = 4;
    constexpr u64 kGroupHasAddend = 8;

    ByteCursor cursor(data, 4);
    const i64 totalCount = cursor.nextSleb128();
    const i64 firstOffset = cursor.nextSleb128();
    Address offset = static_cast<Address>(firstOffset);
    i64 addend = 0;

    if (!cursor.ok() || totalCount < 0 || firstOffset < 0) {
        addWarning("packed relocation header is malformed");
        return;
    }
    if (static_cast<u64>(totalCount) > budget::elfLimits().relocations) {
        budget::note(warnings_, "ELF relocations " + std::to_string(budget::elfLimits().relocations));
        return;
    }

    u64 emitted = 0;
    while (emitted < static_cast<u64>(totalCount) && cursor.ok()) {
        const i64 groupSize = cursor.nextSleb128();
        const u64 groupFlags = static_cast<u64>(cursor.nextSleb128());
        if (!cursor.ok() || groupSize <= 0 || (groupFlags & ~u64{15}) ||
            ((groupFlags & kGroupedByAddend) && !(groupFlags & kGroupHasAddend))) {
            addWarning("packed relocation group flags/size are malformed"); break;
        }
        if (static_cast<u64>(groupSize) > static_cast<u64>(totalCount) - emitted) {
            addWarning("packed relocation group overruns the declared count");
            break;
        }

        i64 groupOffsetDelta = 0;
        if ((groupFlags & kGroupedByOffsetDelta) != 0) {
            groupOffsetDelta = cursor.nextSleb128();
        }
        u64 groupInfo = 0;
        if ((groupFlags & kGroupedByInfo) != 0) {
            groupInfo = static_cast<u64>(cursor.nextSleb128());
        }
        i64 groupAddendDelta = 0;
        if ((groupFlags & kGroupedByAddend) != 0 && (groupFlags & kGroupHasAddend) != 0) {
            groupAddendDelta = cursor.nextSleb128();
        }

        for (i64 i = 0; i < groupSize && cursor.ok(); ++i) {
            cancellation::poll(emitted);
            const i64 delta = (groupFlags & kGroupedByOffsetDelta) ? groupOffsetDelta : cursor.nextSleb128();
            if ((delta >= 0 && offset > std::numeric_limits<Address>::max() - static_cast<u64>(delta)) ||
                (delta < 0 && offset < static_cast<u64>(-(delta + 1)) + 1)) {
                addWarning("packed relocation offset overflows"); return;
            }
            offset += static_cast<Address>(delta);

            const u64 info = (groupFlags & kGroupedByInfo) != 0
                                 ? groupInfo
                                 : static_cast<u64>(cursor.nextSleb128());

            if ((groupFlags & kGroupHasAddend) != 0) {
                const i64 deltaAddend = (groupFlags & kGroupedByAddend) ? groupAddendDelta : cursor.nextSleb128();
                if ((deltaAddend > 0 && addend > std::numeric_limits<i64>::max() - deltaAddend) ||
                    (deltaAddend < 0 && addend < std::numeric_limits<i64>::min() - deltaAddend)) {
                    addWarning("packed relocation addend overflows"); return;
                }
                addend += deltaAddend;
            } else {
                addend = 0;
            }

            if (!cursor.ok() || relocationLimitReached(relocations_.size(), warnings_)) return;
            if (format_ == ImageFormat::kElf32 && (offset > 0xffffffff || info > 0xffffffff)) {
                addWarning("packed ELF32 relocation address/info exceeds 32-bit width"); return;
            }

            ElfRelocation reloc;
            reloc.offset = offset;
            reloc.type = format_ == ImageFormat::kElf32 ? static_cast<u32>(info & 255) : relocType(info);
            reloc.symbolIndex = format_ == ImageFormat::kElf32 ? static_cast<u32>(info >> 8) : relocSymbol(info);
            reloc.addend = addend;
            if (format_ == ImageFormat::kElf32 && !(groupFlags & kGroupHasAddend)) {
                u32 implicit = 0;
                if (memory_.readInt(offset, &implicit)) reloc.addend = static_cast<i32>(implicit);
            }
            reloc.source = ElfRelocation::Source::kAndroidPacked;
            reloc.symbolName = dynamicSymbolName(reloc.symbolIndex);
            relocations_.push_back(std::move(reloc));
            ++emitted;
        }
    }

    if (!cursor.ok()) {
        addWarning("packed relocation stream ended mid-group");
    }
}

void ElfImage::readRelrRelocations(ByteView data) {
    // RELR encodes runs of relative relocations as a bitmap: an even entry is an
    // address, and each following odd entry's bits mark further words relative
    // to it. All of them are implicitly "add the load bias", so they carry no
    // symbol — but they do tell us which words hold pointers, which is what lets
    // the analyser tell a pointer table from data.
    const u64 count = data.size() / sizeof(u64);
    Address where = 0;
    constexpr u64 kBitmapWords = 63;

    for (u64 i = 0; i < count; ++i) {
        cancellation::poll(i);
        u64 entry = 0;
        if (!readElfRecord(data, i * sizeof(u64), &entry)) return;

        if ((entry & 1) == 0) {
            where = entry;
            if (relocationLimitReached(relocations_.size(), warnings_)) return;
            ElfRelocation reloc;
            reloc.offset = where;
            reloc.type = arch_ == Arch::kAArch64 ? kRAArch64Relative : (arch_ == Arch::kRiscV64 ? 3 : kRX86_64Relative);
            reloc.source = ElfRelocation::Source::kRelr;
            relocations_.push_back(std::move(reloc));
            // A handle near the top of the address space makes every later slot
            // wrap silently otherwise.
            if (where > ~Address{0} - kBitmapWords * sizeof(u64)) {
                addWarning("RELR handle runs past the address space; the remainder is unrepresentable");
                return;
            }
            where += sizeof(u64);
            continue;
        }

        if (where > ~Address{0} - kBitmapWords * sizeof(u64)) {
            addWarning("RELR bitmap runs past the address space; the remainder is unrepresentable");
            return;
        }
        Address bitmapBase = where;
        for (int bit = 1; bit < 64; ++bit) {
            if ((entry & (static_cast<u64>(1) << bit)) == 0) continue;
            if (relocationLimitReached(relocations_.size(), warnings_)) return;
            ElfRelocation reloc;
            reloc.offset = bitmapBase + static_cast<Address>(bit - 1) * sizeof(u64);
            reloc.type = arch_ == Arch::kAArch64 ? kRAArch64Relative : (arch_ == Arch::kRiscV64 ? 3 : kRX86_64Relative);
            reloc.source = ElfRelocation::Source::kRelr;
            relocations_.push_back(std::move(reloc));
        }
        where = bitmapBase + 63 * sizeof(u64);
    }
}

void ElfImage::parseRelocations(ByteView file) {
    bool sawAny = false;

    for (const ElfSection& section : sections_) {
        switch (section.type) {
            case kShtRela:
                readRelaArray(section.data, ElfRelocation::Source::kRela);
                sawAny = true;
                break;
            case kShtRel:
                readRelArray(section.data, ElfRelocation::Source::kRel);
                sawAny = true;
                break;
            case kShtAndroidRela:
            case kShtAndroidRel:
                readAndroidPackedRelocations(section.data);
                sawAny = true;
                break;
            case kShtRelr:
            case kShtAndroidRelr:
                readRelrRelocations(section.data);
                sawAny = true;
                break;
            default:
                break;
        }
    }

    if (sawAny) return;

    // No usable section table: fall back to the dynamic table's own pointers.
    // This is the normal path for a library whose sections were stripped.
    if (dynamicEntries_.empty()) return;

    Address relaAddr = 0, packedAddr = 0, relrAddr = 0;
    u64 relaSize = 0, packedSize = 0, relrSize = 0;

    for (const Dyn& entry : dynamicEntries_) {
        switch (entry.tag) {
            case kDtRela: relaAddr = entry.value; break;
            case kDtRelaSz: relaSize = entry.value; break;
            case kDtAndroidRela: packedAddr = entry.value; break;
            case kDtAndroidRelaSz: packedSize = entry.value; break;
            case kDtAndroidRel: packedAddr = entry.value; break;
            case kDtAndroidRelSz: packedSize = entry.value; break;
            case kDtRelr:
            case kDtAndroidRelr: relrAddr = entry.value; break;
            case kDtRelrSz:
            case kDtAndroidRelrSz: relrSize = entry.value; break;
            default: break;
        }
    }

    if (packedAddr != 0 && packedSize != 0) {
        readAndroidPackedRelocations(memory_.viewAt(packedAddr, packedSize));
    }
    if (relaAddr != 0 && relaSize != 0) {
        readRelaArray(memory_.viewAt(relaAddr, relaSize), ElfRelocation::Source::kRela);
    }
    if (relrAddr != 0 && relrSize != 0) {
        readRelrRelocations(memory_.viewAt(relrAddr, relrSize));
    }
    if (jmpRelAddr_ != 0 && pltRelSize_ != 0) {
        readRelaArray(memory_.viewAt(jmpRelAddr_, pltRelSize_),
                      ElfRelocation::Source::kRela);
    }
}

bool ElfImage::stubSlot(Address at, Address* slot, u64* length, bool checkAddress) const {
    if (arch_ == Arch::kX86_64 || arch_ == Arch::kX86_32) {
        u8 code[12] = {};  // The last stub may end the segment.
        if (!memory_.isExecutable(at) || (!memory_.read(at, code, sizeof code) && !memory_.read(at, code, 6))) return false;
        const u8 landing = arch_ == Arch::kX86_64 ? 0xfa : 0xfb;
        unsigned start = code[0] == 0xf3 && code[1] == 0x0f && code[2] == 0x1e && code[3] == landing ? 4 : 0;
        if (code[start] == 0xf2) ++start;  // MPX prefix of older linkers.
        if (code[start] != 0xff || (code[start + 1] != 0x25 && code[start + 1] != 0xa3)) return false;
        u32 field = 0;
        for (unsigned i = 0; i < 4; ++i) field |= u32{code[start + 2 + i]} << (i * 8);
        *length = format_ == ImageFormat::kMachO64 ? 6 : 16;
        if (arch_ == Arch::kX86_64) {
            if (code[start + 1] != 0x25) return false;
            *slot = at + start + 6 + static_cast<u64>(static_cast<i64>(static_cast<i32>(field)));
        } else {
            *slot = code[start + 1] == 0x25 ? field : static_cast<u32>(pltGotAddr_ + field);
        }
        return true;
    }
    u32 word[6] = {};
    if ((at & 3) || !memory_.isExecutable(at)) return false;
    for (unsigned i = 0; i < 6; ++i) {
        // Instructions are little-endian on every architecture here, whatever the data order.
        u8 bytes[4] = {};
        if (!memory_.read(at + i * 4, bytes, 4)) break;
        word[i] = u32{bytes[0]} | u32{bytes[1]} << 8 | u32{bytes[2]} << 16 | u32{bytes[3]} << 24;
    }
    if (arch_ == Arch::kAArch64) {
        // [bti c] ; adrp x16, page ; ldr x17, [x16, #low] ; add x16, x16, #low ; [autia1716] ; br x17
        const unsigned start = word[0] == 0xd503245f ? 1 : 0;
        const u32 page = word[start], load = word[start + 1], add = word[start + 2];
        if (format_ == ImageFormat::kMachO64 || format_ == ImageFormat::kPe64) {
            i64 distance = static_cast<i64>(((page >> 5) & 0x7ffff) << 2 | ((page >> 29) & 3));
            if (distance & 0x100000) distance -= 0x200000;
            const Address base = (at & ~Address{0xfff}) + (static_cast<u64>(distance) << 12);
            // adrp x16, page ; ldr x16, [x16, #low] ; br x16
            if ((page & 0x9f00001f) == 0x90000010 && (load & 0xffc003ff) == 0xf9400210 && add == 0xd61f0200) {
                *slot = base + ((load >> 10) & 0xfff) * 8; *length = 12; return true;
            }
            // arm64e: adrp x17, page ; add x17, x17, #low ; ldr x16, [x17] ; braa x16, x17
            if (format_ == ImageFormat::kMachO64 && (page & 0x9f00001f) == 0x90000011 && (load & 0xffc003ff) == 0x91000231 && add == 0xf9400230 && word[3] == 0xd71f0a11) {
                *slot = base + ((load >> 10) & 0xfff); *length = 16; return true;
            }
            return false;
        }
        if ((page & 0x9f00001f) != 0x90000010 || (load & 0xffc003ff) != 0xf9400211 || (add & 0xffc003ff) != 0x91000210) return false;
        // The load alone tells us where the jump goes. For equivalence the ADD must
        // also hand that very address to the resolver.
        if (checkAddress && ((add >> 10) & 0xfff) != ((load >> 10) & 0xfff) * 8) return false;
        const unsigned jump = word[start + 3] == 0xd503219f ? start + 4 : start + 3;
        if (jump > 5 || word[jump] != 0xd61f0220) return false;
        i64 pages = static_cast<i64>(((page >> 5) & 0x7ffff) << 2 | ((page >> 29) & 3));
        if (pages & 0x100000) pages -= 0x200000;
        *slot = (at + start * 4 & ~Address{0xfff}) + (static_cast<u64>(pages) << 12) + ((load >> 10) & 0xfff) * 8;
        *length = jump * 4 + 4 <= 16 ? 16 : 24;
        return true;
    }
    if (arch_ == Arch::kArm32 || arch_ == Arch::kThumb) {
        const auto rotated = [](u32 insn) { const u32 by = (insn >> 8 & 15) * 2, value = insn & 255; return by ? value >> by | value << (32 - by) : value; };
        if ((word[0] & 0xfffff000) == 0xe28fc000 && (word[1] & 0xfffff000) == 0xe28cc000 && (word[2] & 0xfffff000) == 0xe5bcf000) {
            *slot = static_cast<u32>(at + 8 + rotated(word[0]) + rotated(word[1]) + (word[2] & 0xfff));
            *length = word[3] == 0xd4d4d4d4 ? 16 : 12;
            return true;
        }
        if (word[0] == 0xe59fc004 && word[1] == 0xe08cc00f && word[2] == 0xe59cf000) {  // Out of range of the short form.
            u32 distance = 0;
            if (!memory_.readInt(at + 12, &distance)) return false;
            *slot = static_cast<u32>(at + 12 + distance);
            *length = 16;
            return true;
        }
        return false;
    }
    if (arch_ == Arch::kRiscV32 || arch_ == Arch::kRiscV64) {
        // auipc t3, high ; l[wd] t3, low(t3) ; jalr t1, t3 ; nop
        const u32 width = arch_ == Arch::kRiscV64 ? 3 : 2;
        if ((word[0] & 0xfff) != 0xe17 || (word[1] & 0xfffff) != (0xe03 | width << 12 | 28u << 15) || word[2] != 0x000e0367) return false;
        *slot = at + static_cast<u64>(static_cast<i64>(static_cast<i32>(word[0] & 0xfffff000))) + static_cast<u64>(static_cast<i64>(static_cast<i32>(word[1]) >> 20));
        if (arch_ == Arch::kRiscV32) *slot = static_cast<u32>(*slot);
        *length = 16;
        return true;
    }
    return false;
}

void ElfImage::reconstructPlt() {
    // A stub says itself which slot it jumps through, and the relocation of that slot
    // names the import. Sections only narrow where to look.
    const auto name = [&](Address at) {
        Address slot = 0;
        u64 length = 0;
        if (!stubSlot(at, &slot, &length)) return u64{0};
        const ElfRelocation* relocation = relocationAt(slot);
        if (relocation == nullptr || relocation->symbolName.empty()) return u64{0};
        if (pltStubs_.empty()) pltStride_ = length;
        pltStubs_.emplace(at, relocation->symbolName);
        return length;
    };
    const u64 step = format_ == ImageFormat::kMachO64 && arch_ != Arch::kAArch64 ? 2 : arch_ == Arch::kX86_64 || arch_ == Arch::kX86_32 ? 8 : 4;
    const auto search = [&](Address start, u64 size) {
        // Stubs are aligned, the first byte of a segment need not be.
        for (u64 at = (step - start % step) % step; at + (step == 2 ? 6 : 12) <= size;) {
            cancellation::tick();
            const u64 length = name(start + at);
            at += length ? length : step;
        }
    };
    if (sections_.empty()) {
        for (const MemorySegment& segment : memory_.segments()) if (segment.executable()) search(segment.start, segment.data.size());
    } else {
        for (const ElfSection& section : sections_)
            if (section.name.compare(0, 4, ".plt") == 0 || section.name == ".iplt" || section.name == "__TEXT,__stubs" || section.name == "__TEXT,__auth_stubs") search(section.addr, section.data.size());
    }
    if (!pltStubs_.empty()) return;

    const ElfSection* plt = findSection(".plt");
    if (plt == nullptr || plt->size == 0) return;

    // Stubs of an unknown shape. Only JUMP_SLOT relocations correspond to them, and they appear in the
    // same order as the stubs themselves. That ordering is the whole basis for
    // this recovery; a non-standard linker would break it, which is why the
    // result is advisory naming rather than anything analysis depends on.
    const u32 jumpSlot = arch_ == Arch::kAArch64 ? kRAArch64JumpSlot :
        (arch_ == Arch::kArm32 || arch_ == Arch::kThumb ? 22 :
         (arch_ == Arch::kRiscV32 || arch_ == Arch::kRiscV64 ? 5 : kRX86_64JumpSlot));

    std::vector<const ElfRelocation*> jumpSlots;
    for (const ElfRelocation& reloc : relocations_) {
        cancellation::tick();
        if (reloc.type == jumpSlot && !reloc.symbolName.empty()) {
            jumpSlots.push_back(&reloc);
        }
    }
    if (jumpSlots.empty()) return;

    // Stub size is not a constant per architecture, so it is solved for rather
    // than assumed. AArch64 uses 16-byte stubs normally but 24 when branch
    // target identification is enabled, which is the default in current NDKs —
    // guessing 16 there puts every recovered name at the wrong address, and the
    // result still looks plausible because the addresses stay inside .plt.
    //
    // The JUMP_SLOT count is known exactly, so the layout that divides the
    // section evenly is the layout the linker used.
    struct Layout {
        u64 header;
        u64 stride;
    };
    static const Layout kAArch64Layouts[] = {{32, 16}, {32, 24}, {0, 16}, {0, 24}};
    static const Layout kX86Layouts[] = {{16, 16}, {0, 16}};
    static const Layout kArmLayouts[] = {{20, 12}, {32, 16}};
    static const Layout kRiscVLayouts[] = {{32, 16}};

    const Layout* candidates = arch_ == Arch::kAArch64 ? kAArch64Layouts :
        (arch_ == Arch::kArm32 || arch_ == Arch::kThumb ? kArmLayouts :
         (arch_ == Arch::kRiscV32 || arch_ == Arch::kRiscV64 ? kRiscVLayouts : kX86Layouts));
    const size_t candidateCount = arch_ == Arch::kAArch64 ? std::size(kAArch64Layouts) :
        (arch_ == Arch::kArm32 || arch_ == Arch::kThumb ? std::size(kArmLayouts) :
         (arch_ == Arch::kRiscV32 || arch_ == Arch::kRiscV64 ? std::size(kRiscVLayouts) : std::size(kX86Layouts)));

    const u64 slots = jumpSlots.size();
    const Layout* chosen = nullptr;
    for (size_t i = 0; i < candidateCount; ++i) {
        if (candidates[i].header + slots * candidates[i].stride == plt->size) {
            chosen = &candidates[i];
            break;
        }
    }

    if (chosen == nullptr) {
        // No exact fit: the PLT holds something beyond plain JUMP_SLOT stubs, or
        // a non-standard linker produced it. Naming would be guesswork, and a
        // wrong name in a listing is worse than no name, so stop here and say so.
        addWarning(".plt is " + std::to_string(plt->size) + " bytes with " +
                   std::to_string(slots) +
                   " JUMP_SLOT relocations, which matches no known stub layout; "
                   "external call names were not recovered");
        return;
    }

    pltStride_ = chosen->stride;
    for (u64 i = 0; i < slots; ++i) {
        cancellation::poll(i);
        pltStubs_[plt->addr + chosen->header + i * chosen->stride] =
            jumpSlots[i]->symbolName;
    }
}

void ElfImage::keepStubModes() {
    std::map<Address, bool> changes;
    for (const auto& stub : pltStubs_) {
        Address slot = 0;
        u64 length = 0;
        if (architectureAt(stub.first) != Arch::kThumb || !stubSlot(stub.first, &slot, &length)) continue;
        // The end of one stub can be the start of the next.
        changes[stub.first] = false;
        changes.emplace(stub.first + length, architectureAt(stub.first + length) == Arch::kThumb);
    }
    if (changes.empty()) return;
    changes.insert(armModes_.begin(), armModes_.end());
    armModes_.assign(changes.begin(), changes.end());
}

void ElfImage::indexSymbols() {
    symbolByName_.reserve(symbols_.size());
    for (size_t i = 0; i < symbols_.size(); ++i) {
        cancellation::poll(i);
        const ElfSymbol& symbol = symbols_[i];
        if (symbol.name.empty()) continue;
        // First definition wins, and a defined symbol always beats an undefined
        // one of the same name — otherwise an import shadows the real function.
        auto existing = symbolByName_.find(symbol.name);
        if (existing == symbolByName_.end()) {
            symbolByName_.emplace(symbol.name, i);
        } else if (symbols_[existing->second].undefined && !symbol.undefined) {
            existing->second = i;
        }
    }
    buildAddressIndex();
}

void ElfImage::buildAddressIndex() {
    auto betterExact = [&](size_t candidate, size_t current) {
        const ElfSymbol& a = symbols_[candidate];
        const ElfSymbol& b = symbols_[current];
        if (a.isFunction() != b.isFunction()) return a.isFunction();
        if ((a.size != 0) != (b.size != 0)) return a.size != 0;
        return a.size > b.size;
    };

    addressIntervals_.clear();
    intervalPrefixMaxEnd_.clear();
    exactSymbolByAddress_.clear();
    addressIntervals_.reserve(symbols_.size());
    for (size_t i = 0; i < symbols_.size(); ++i) {
        cancellation::poll(i);
        const ElfSymbol& symbol = symbols_[i];
        if (symbol.undefined || symbol.name.empty() || symbol.value == 0 ||
            symbol.isMappingSymbol()) {
            continue;
        }
        auto exact = exactSymbolByAddress_.find(symbol.value);
        if (exact == exactSymbolByAddress_.end() || betterExact(i, exact->second)) {
            exactSymbolByAddress_[symbol.value] = i;
        }
        if (symbol.size == 0 || symbol.size > ~symbol.value) continue;
        const Address end = symbol.value + symbol.size;
        if (end <= symbol.value) continue;
        addressIntervals_.push_back(AddressInterval{symbol.value, end, i});
    }
    size_t comparisons = 0;
    std::sort(addressIntervals_.begin(), addressIntervals_.end(),
              [&](const AddressInterval& a, const AddressInterval& b) {
                  cancellation::poll(++comparisons);
                  if (a.start != b.start) return a.start < b.start;
                  if (a.end != b.end) return a.end < b.end;
                  return a.symbolIndex < b.symbolIndex;
              });
    intervalPrefixMaxEnd_.resize(addressIntervals_.size(), 0);
    Address maxEnd = 0;
    for (size_t i = 0; i < addressIntervals_.size(); ++i) {
        cancellation::poll(i);
        maxEnd = std::max(maxEnd, addressIntervals_[i].end);
        intervalPrefixMaxEnd_[i] = maxEnd;
    }
}

std::string ElfImage::dynamicSymbolName(u32 index) const {
    if (index == 0) return {};
    if (index >= dynsymCount_) return {};
    return symbols_[dynsymBegin_ + index].name;
}

Address ElfImage::offsetTable() const {
    const ElfSection* section = pltGotAddr_ == 0 ? findSection(".got.plt") : nullptr;
    return section != nullptr ? section->addr : pltGotAddr_;
}

const ElfSection* ElfImage::findSection(const std::string& name) const {
    for (const ElfSection& section : sections_) {
        if (section.name == name) return &section;
    }
    return nullptr;
}

const ElfSymbol* ElfImage::findSymbol(const std::string& name) const {
    auto it = symbolByName_.find(name);
    if (it == symbolByName_.end()) return nullptr;
    return &symbols_[it->second];
}

const ElfSymbol* ElfImage::symbolAt(Address address) const {
    const auto found = exactSymbolByAddress_.find(address);
    return found == exactSymbolByAddress_.end() ? nullptr : &symbols_[found->second];
}

std::string ElfImage::describeAddress(Address addr) const {
    auto stub = pltStubs_.find(addr);
    if (stub != pltStubs_.end()) return stub->second + "@plt";

    if (const ElfSymbol* exact = symbolAt(addr)) return exact->name;
    ImportBinding import;
    if (importBehind(addr, &import)) return relocationAt(addr)->symbolName;

    // The prefix maximum lets the backwards walk stop as soon as no earlier
    // interval can reach the queried address. In the normal ELF case symbols are
    // nearly disjoint, so this is one binary search plus a handful of cache-local
    // checks; aliases and nested symbols remain correct because the smallest range
    // wins.
    const auto upper = std::upper_bound(
        addressIntervals_.begin(), addressIntervals_.end(), addr,
        [](Address value, const AddressInterval& interval) { return value < interval.start; });
    const size_t first = static_cast<size_t>(upper - addressIntervals_.begin());
    const ElfSymbol* best = nullptr;
    for (size_t cursor = first; cursor != 0;) {
        --cursor;
        if (intervalPrefixMaxEnd_[cursor] <= addr) break;
        const AddressInterval& interval = addressIntervals_[cursor];
        if (interval.start > addr || addr >= interval.end) continue;
        const ElfSymbol& symbol = symbols_[interval.symbolIndex];
        if (best == nullptr || symbol.size < best->size ||
            (symbol.size == best->size && symbol.isFunction() && !best->isFunction())) {
            best = &symbol;
        }
    }
    if (best != nullptr) {
        return best->name + "+0x" + [&] {
            char buffer[32];
            snprintf(buffer, sizeof(buffer), "%llx",
                     static_cast<unsigned long long>(addr - best->value));
            return std::string(buffer);
        }();
    }
    return {};
}

}  // namespace mint
