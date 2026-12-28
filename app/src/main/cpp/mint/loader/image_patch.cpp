#include "mint/loader/elf_image.h"

#include <algorithm>
#include <cstdint>
#include <cstring>

namespace mint {
namespace {

/// Name for a table whose section carries none. A patch report that says only
/// "metadata" is useless; the user has to know which table is now stale.
std::string regionNameFor(const ElfSection& section) {
    const std::string& name = section.name;
    auto prefixed = [&name](const char* kind) {
        return name.empty() ? std::string(kind) : std::string(kind) + " " + name;
    };
    switch (section.type) {
        case elf::kShtSymTab:
        case elf::kShtDynSym: return prefixed("symbol table");
        case elf::kShtStrTab: return prefixed("string table");
        case elf::kShtRela:
        case elf::kShtRel:
        case elf::kShtRelr:
        case elf::kShtAndroidRel:
        case elf::kShtAndroidRela:
        case elf::kShtAndroidRelr: return prefixed("relocation table");
        case elf::kShtDynamic: return prefixed("dynamic table");
        case elf::kShtNote: return prefixed("note table");
        case elf::kShtHash:
        case elf::kShtGnuHash: return prefixed("hash table");
        default: break;
    }
    // Name-based classes cover the formats without a table section type, and
    // the unwind records that ELF also hides behind plain Progbits.
    static const char* const kUnwind[] = {"unwind", "eh_frame", "exidx", "extab",
                                          "gcc_except", ".pdata", ".xdata"};
    for (const char* needle : kUnwind) {
        if (name.find(needle) != std::string::npos) return prefixed("unwind table");
    }
    static const char* const kDebug[] = {".debug", ".zdebug", "__debug"};
    for (const char* needle : kDebug) {
        if (name.rfind(needle, 0) == 0) return prefixed("debug table");
    }
    if (name == "__LINKEDIT") return "linkedit tables";
    if (name == ".idata") return "import table";
    if (name == ".edata") return "export table";
    if (name == "__stubs" || name == "__got" || name == "__la_symbol_ptr" ||
        name == "__nl_symbol_ptr") return "stub table";
    return {};
}

}  // namespace

const std::vector<ContainerRegion>& ElfImage::metadataRegions() const {
    collectMetadataRegions();
    return metadataRegions_;
}

void ElfImage::collectMetadataRegions() const {
    if (metadataRegionsCollected_) return;
    metadataRegionsCollected_ = true;
    if (!loaded_) return;

    // Container file offsets, converted through the segment that maps them. A
    // table outside every segment cannot be reached by a patch, so it is not a
    // boundary the user can cross and is dropped here.
    const uintptr_t fileBase = reinterpret_cast<uintptr_t>(originalFile_.data());
    auto addFileRange = [&](u64 offset, u64 size, bool header, const std::string& name) {
        if (size == 0 || name.empty() || !originalFile_.covers(offset, size)) return;
        for (const MemorySegment& segment : memory_.segments()) {
            const uintptr_t backing = reinterpret_cast<uintptr_t>(segment.data.data());
            if (segment.data.empty() || backing < fileBase ||
                backing - fileBase > originalFile_.size()) {
                continue;  // A patched copy: this segment no longer describes the file.
            }
            const u64 window = backing - fileBase;
            const u64 low = std::max(offset, window);
            const u64 high = std::min(offset + size, window + segment.data.size());
            if (low >= high) continue;
            ContainerRegion region;
            region.start = segment.start + (low - window);
            region.end = region.start + (high - low);
            region.name = name;
            region.header = header;
            metadataRegions_.push_back(std::move(region));
        }
    };

    // The header itself. Its counts drive everything the loader built; a patch
    // there is allowed but must stay visible as a boundary.
    if (format_ == ImageFormat::kElf64) {
        u64 phoff = 0, shoff = 0;
        u16 phentsize = 0, phnum = 0, shentsize = 0, shnum = 0;
        if (originalFile_.read<u64>(0x20, &phoff) && originalFile_.read<u64>(0x28, &shoff) &&
            originalFile_.read<u16>(0x36, &phentsize) && originalFile_.read<u16>(0x38, &phnum) &&
            originalFile_.read<u16>(0x3a, &shentsize) && originalFile_.read<u16>(0x3c, &shnum)) {
            addFileRange(0, sizeof(elf::Ehdr), true, "ELF64 header");
            addFileRange(phoff, u64(phnum) * phentsize, true, "program header table");
            addFileRange(shoff, u64(shnum) * shentsize, true, "section header table");
        }
    } else if (format_ == ImageFormat::kElf32) {
        u32 phoff = 0, shoff = 0;
        u16 phentsize = 0, phnum = 0, shentsize = 0, shnum = 0;
        if (originalFile_.read<u32>(0x1c, &phoff) && originalFile_.read<u32>(0x20, &shoff) &&
            originalFile_.read<u16>(0x2a, &phentsize) && originalFile_.read<u16>(0x2c, &phnum) &&
            originalFile_.read<u16>(0x2e, &shentsize) && originalFile_.read<u16>(0x30, &shnum)) {
            addFileRange(0, 0x34, true, "ELF32 header");
            addFileRange(phoff, u64(phnum) * phentsize, true, "program header table");
            addFileRange(shoff, u64(shnum) * shentsize, true, "section header table");
        }
    } else if (format_ == ImageFormat::kPe64) {
        u64 first = ~u64{0};
        for (const ElfSection& section : sections_) {
            if (section.fileOffset) first = std::min(first, section.fileOffset);
        }
        if (first != ~u64{0}) addFileRange(0, first, true, "PE headers");
    } else if (format_ == ImageFormat::kMachO64) {
        u64 first = ~u64{0};
        for (const ElfSection& section : sections_) {
            if (section.fileOffset) first = std::min(first, section.fileOffset);
        }
        if (first != ~u64{0}) addFileRange(0, first, true, "Mach-O header and load commands");
    }

    // Parsed tables. A section header entry is metadata; the bytes it describes
    // are not, which is why only the table types above are recorded.
    for (const ElfSection& section : sections_) {
        if (section.type == elf::kShtNoBits || section.type == elf::kShtNull) continue;
        const std::string name = regionNameFor(section);
        if (name.empty()) continue;
        addFileRange(section.fileOffset, section.size, false, name);
    }

    // A file without section headers still tells the loader where the names are.
    const auto covered = [&](Address address) {
        return std::any_of(metadataRegions_.begin(), metadataRegions_.end(), [&](const ContainerRegion& region) { return address >= region.start && address < region.end; });
    };
    if (dynStrTabAddr_ != 0 && !covered(dynStrTabAddr_) && dynStrTabSize_ <= memory_.viewAt(dynStrTabAddr_, dynStrTabSize_).size())
        metadataRegions_.push_back({dynStrTabAddr_, dynStrTabAddr_ + dynStrTabSize_, "string table .dynstr", false});

    std::sort(metadataRegions_.begin(), metadataRegions_.end(),
              [](const ContainerRegion& a, const ContainerRegion& b) {
                  return a.start != b.start ? a.start < b.start : a.end < b.end;
              });
}

bool ElfImage::fileOffsetAt(Address address, size_t length, u64* offset) const {
    if (offset == nullptr || length == 0 || length > ~Address{0} - address) return false;
    const MemoryMap& baseline = patchStorage_.empty() ? memory_ : originalMemory_;
    const MemorySegment* match = nullptr;
    for (const MemorySegment& segment : baseline.segments()) {
        if (address < segment.end() && segment.start < address + length) {
            if (match != nullptr) return false;
            match = &segment;
        }
    }
    if (match == nullptr || address < match->start || address - match->start > match->data.size() ||
        length > match->data.size() - (address - match->start)) return false;
    const uintptr_t input = reinterpret_cast<uintptr_t>(originalFile_.data());
    const uintptr_t backing = reinterpret_cast<uintptr_t>(match->data.data());
    if (backing < input || backing - input > originalFile_.size()) return false;
    const u64 at = static_cast<u64>(backing - input) + address - match->start;
    if (!originalFile_.covers(at, length)) return false;
    *offset = at;
    return true;
}

Status ElfImage::applyPatch(Address address, ByteView bytes) {
    u64 ignored = 0;
    if (!loaded_ || bytes.empty() || bytes.size() > 4096 ||
        !fileOffsetAt(address, bytes.size(), &ignored)) {
        return Status::error(ErrorCode::kBadFormat,
                             "patch must fit in one uniquely mapped, file-backed segment (1..4096 bytes)");
    }
    const MemorySegment* segment = memory_.segmentAt(address);
    if (segment == nullptr) return Status::error(ErrorCode::kBadFormat, "patch address is not mapped");
    // Classify against the original container before anything moves: the
    // regions are captured from the pristine mapping on first use.
    const PatchBoundary boundary = classifyPatch(metadataRegions(), address, bytes.size());
    // First edit owns a segment copy. Later edits reuse it unless a copied
    // ElfImage shares that storage; that case needs copy-on-write.
    std::shared_ptr<std::vector<u8>> storage;
    auto existing = patchStorage_.find(segment->start);
    if (existing != patchStorage_.end() && existing->second.use_count() == 1) storage = existing->second;
    else storage = std::make_shared<std::vector<u8>>(segment->data.data(),
                                                    segment->data.data() + segment->data.size());
    std::memmove(storage->data() + (address - segment->start), bytes.data(), bytes.size());
    if (patchStorage_.empty()) {
        originalMemory_ = memory_;
        originalSections_ = sections_;
    }
    const Address segmentStart = segment->start;
    MemoryMap patched;
    patched.setByteOrder(memory_.byteOrder());
    patched.setWindowsAbi(memory_.windowsAbi());
    if (!boundary.header && std::find(boundary.regions.begin(), boundary.regions.end(), "PE load configuration") == boundary.regions.end())
        patched.setGuardDispatchSlot(memory_.guardDispatchSlot());
    for (const MemorySegment& current : memory_.segments()) {
        const ByteView data = current.start == segmentStart
            ? ByteView(storage->data(), storage->size()) : current.data;
        patched.addSegment(current.start, current.size, data, current.flags, current.name);
    }
    patched.finalize();
    memory_ = std::move(patched);
    patchStorage_[segmentStart] = std::move(storage);
    for (ElfSection& section : sections_) {
        if (!section.allocated() || section.data.empty()) continue;
        ByteView backing = memory_.viewAt(section.addr, section.data.size());
        if (backing.size() == section.data.size()) section.data = backing;
    }
    // The mark is cumulative: undoing one table patch while another stays does
    // not make the loader metadata fresh again. resetPatches() clears all.
    if (boundary.header) patchedHeader_ = true;
    for (const std::string& region : boundary.regions) {
        if (std::find(patchedMetadata_.begin(), patchedMetadata_.end(), region) ==
            patchedMetadata_.end()) {
            patchedMetadata_.push_back(region);
        }
    }
    return Status::success();
}

void ElfImage::resetPatches() {
    patchedMetadata_.clear();
    patchedHeader_ = false;
    if (patchStorage_.empty()) return;
    memory_ = originalMemory_;
    sections_ = originalSections_;
    patchStorage_.clear();
    originalMemory_ = MemoryMap{};
    originalSections_.clear();
}
}  // namespace mint
