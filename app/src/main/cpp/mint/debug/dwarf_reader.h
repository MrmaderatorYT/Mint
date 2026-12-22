#pragma once

#include <string>
#include <vector>
#include <map>

#include "mint/base/byte_view.h"
#include "mint/base/status.h"
#include "mint/base/types.h"

namespace mint {
class ElfImage;

struct DwarfRange { Address low = 0, high = 0; };
struct DwarfLocation {
    enum class Kind { kUnknown, kAddress, kRegister, kFrameBaseOffset, kRegisterOffset, kValue, kComposite, kSymbolic };
    Kind kind = Kind::kUnknown;
    Address address = kNoAddress;
    u32 reg = 0;  // DWARF register numbering, not Capstone numbering.
    i64 offset = 0;
    std::string expression;
    struct Piece { u64 bitSize = 0, bitOffset = 0; std::string expression; bool available = false; };
    std::vector<Piece> pieces;
    bool needsRuntime = false;
};
struct DwarfFunction {
    u64 dieOffset = 0;
    Address entry = kNoAddress;
    std::string name, linkageName, prototype;
    std::string frameBaseExpression;
    DwarfLocation frameBase;
    std::vector<DwarfRange> ranges;
    bool declaration = false;
};
struct DwarfType {
    u64 dieOffset = 0;
    std::string name;
    // DataTypeManager DSL, empty when DWARF describes unsupported/ambiguous
    // storage. Do not turn an empty declaration into an invented opaque type.
    std::string declaration;
    u64 byteSize = 0;
    std::vector<std::string> bitfields{}; // Name, storage field and bits; the declaration holds the storage only.
};
struct DwarfVariable {
    u64 dieOffset = 0, scopeDie = 0;
    Address scope = kNoAddress;
    std::string name, type;
    bool parameter = false;
    DwarfLocation location;
    struct LocatedRange { DwarfRange range; DwarfLocation location; };
    std::vector<LocatedRange> locations;
};
/// A call that the compiler replaced with the body of the callee.
struct DwarfInlined {
    u64 dieOffset = 0;
    std::string name;
    Address scope = kNoAddress;  // Entry of the function that holds the code.
    unsigned depth = 0;          // 1 for a call written in that function, more inside another inlined body.
    std::vector<DwarfRange> ranges;
    std::string callFile;        // Empty and 0 when the producer left them out.
    u32 callLine = 0, callColumn = 0;
};
struct DwarfSourceRow {
    Address address = 0;
    std::string file;
    u32 line = 0, column = 0;
    bool endSequence = false;
};
// Identity evidence for one explicitly selected external debug object. A real
// mismatch is fatal even when the user acknowledges a missing ID: evidence
// present on one side only already counts as a mismatch, so an acknowledgement
// never repairs a foreign object.
struct DwarfIdentity {
    enum class Kind { kDebuglinkCrc, kBuildId, kSplitUnitId, kPdbGuidAge };
    enum class State { kMatched, kMismatched, kPrimaryOnly, kExternalOnly, kUnavailable };
    Kind kind = Kind::kDebuglinkCrc;
    State state = State::kUnavailable;
    // Short, path-free evidence excerpt (name or hex ID), already bounded.
    std::string detail;
};
const char* dwarfIdentityName(DwarfIdentity::Kind kind);
const char* dwarfIdentityStateName(DwarfIdentity::State state);

/// What a split unit takes from its skeleton unit: section bases, code base and line-table files.
struct DwarfSplitBase {
    u64 addresses = kNoAddress, ranges = 0;
    Address low = 0;
    std::vector<std::string> files;
};
struct DwarfReport {
    std::string format = "DWARF";
    size_t units = 0, dies = 0;
    u8 addressSize = 0;
    ByteOrder byteOrder=ByteOrder::kLittle;
    std::vector<u16> versions;
    std::vector<u8> offsetSizes;
    std::vector<DwarfFunction> functions;
    std::vector<DwarfType> types;
    std::vector<DwarfVariable> variables;
    std::vector<DwarfInlined> inlined;
    std::vector<DwarfSourceRow> sources;
    std::vector<std::string> warnings;
    bool partial = false;
    std::vector<u64> splitIds;
    std::map<u64, DwarfSplitBase> splitBases;
    // Empty for embedded-only reads. Present decisions, in evaluation order.
    std::vector<DwarfIdentity> identities;
    bool identityVerified = false;
};

// Section-view overload makes hostile-format tests independent of ELF parsing.
// Views must remain alive for the duration of readDwarf; the report owns all text.
struct DwarfSections {
    ByteView info, abbrev, strings, line, lineStrings, stringOffsets, addresses;
    ByteView ranges, rangeLists, locations, locationLists;
    bool split = false;
    u64 splitAddressesBase = kNoAddress;
    std::map<u64, DwarfSplitBase> splitBases;
};

// Bounded little/big-endian DWARF 2--5 reader (DWARF32/64 offsets), including zlib-compressed sections
// and explicitly identity-bound external/split objects. Source/typed-storage
// metadata and symbolic/composite locations are decoded without evaluating a
// runtime register file, CFA, memory load or historical entry value. Unhandled
// supplementary references/expressions remain explicitly partial. Struct/enum
// declarations require exact representable DataTypeManager storage layouts.
// Fatal malformed input never mutates the caller's existing report.
Status readDwarf(const ElfImage& image, DwarfReport* out);
// Explicit user-selected debug object. Evaluates every available identity
// (GNU debuglink CRC, ELF build-ID, split-unit ID) before combining sections and
// rejects a real mismatch even under allowUnverified; one-sided evidence is a
// mismatch. Never follows a host path. The decision is recorded in
// DwarfReport::identities.
Status readDwarf(const ElfImage& image, const ElfImage& externalDebug, DwarfReport* out, bool allowUnverified = false);
Status readDwarf(const DwarfSections& sections, DwarfReport* out);
std::string dwarfReportText(const DwarfReport& report);

}  // namespace mint
