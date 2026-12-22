#pragma once

#include <string>
#include <vector>

#include "mint/base/types.h"

namespace mint {

class ElfImage;
// A construction table serves a base while an object of another class is built. It never
// describes the finished class, so it is a kind of its own.
enum class CxxMetadataKind { kVtable, kConstructionVtable, kTypeInfo, kTypeName };

struct CxxVtableSlot {
    Address address = 0;
    Address target = kNoAddress;
    std::string symbol;
    bool executable = false;
    // Itanium thunks name the change of `this` before the call. A virtual one adds the value of a
    // word before the address point; it is known only when that word lies inside this table.
    bool adjusts = false, covariant = false;
    i64 thisOffset = 0, vcallOffset = 0;
    bool adjustmentResolved = false;
    i64 thisAdjustment = 0;
};

struct CxxBaseClass {
    Address typeInfo = kNoAddress;
    std::string name;
    i64 offset = 0;
    bool isVirtual = false;
    bool isPublic = false;
    bool virtualOffsetResolved = false;
    i64 objectOffset = 0;
    // Microsoft PMD components are retained rather than misinterpreted as an
    // Itanium vtable-relative virtual-base displacement.
    bool usesPmd = false;
    i32 vbptrOffset = -1, vbtableOffset = 0;
    bool ambiguous = false;
};

struct CxxVtableAddressPoint {
    Address header = 0, addressPoint = kNoAddress, typeInfo = kNoAddress;
    i64 offsetToTop = 0;
    std::vector<i64> prefixDisplacements;
    std::vector<CxxVtableSlot> slots;
    bool complete = false;
};

struct CxxMetadataRecord {
    CxxMetadataKind kind = CxxMetadataKind::kTypeInfo;
    Address address = 0;
    u64 size = 0;
    std::string symbol;       // Original linkage identity, never demangled.
    std::string display;
    std::string abiClass;
    std::string typeName;
    bool defined = false;
    bool complete = false;
    Address addressPoint = kNoAddress;
    Address typeInfo = kNoAddress;
    i64 offsetToTop = 0;
    std::vector<CxxVtableSlot> slots;
    std::vector<CxxBaseClass> bases;
    std::vector<CxxVtableAddressPoint> addressPoints;
    std::vector<std::string> notes;
};

struct CxxMetadataReport {
    std::vector<CxxMetadataRecord> records;
    bool truncated = false;
    std::vector<std::string> notes;
    struct Class {
        std::string name, linkage;
        Address typeInfo = kNoAddress, vtable = kNoAddress;
        std::vector<CxxBaseClass> bases;
        std::vector<CxxVtableAddressPoint> addressPoints;
        bool inheritanceComplete = false;
    };
    std::vector<Class> classes;
};

// Symbol/relocation-backed Itanium ABI inventory for ELF/Mach-O
// 32/64 native images. Separate primary/secondary address points, __si/__vmi
// RTTI and virtual-base object offsets require exact validating linkage/byte
// evidence. PE adds export/COL-backed Microsoft RTTI hierarchy/PMD evidence.
// No stripped-class heuristic or invented field size is implied.
// LSDA groups protected regions and their ordered landing-pad
// dispatch actions, not reconstructed source-level try/catch.
CxxMetadataReport inspectCxxMetadata(const ElfImage& image, size_t limit = 1024);
std::string cxxMetadataText(const ElfImage& image, size_t limit = 1024);

}  // namespace mint
