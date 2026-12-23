#pragma once

#include <map>
#include <vector>

#include "mint/base/status.h"
#include "mint/ssa/ssa_function.h"

namespace mint {
struct MemoryAnalysis;

enum class RecoveredTypeKind : u8 {
    kUnknown,
    kBoolean,
    kUnsignedInteger,
    kSignedInteger,
    kFloat,
    kPointer,
    kStruct,
};

struct RecoveredType {
    RecoveredTypeKind kind = RecoveredTypeKind::kUnknown;
    u8 width = 0;
    u32 structId = kNoValue;
};

struct TypeEvidenceOrigin {
    Address function=0, instruction=0;
    bool operator<(const TypeEvidenceOrigin& other) const {
        return function<other.function || (function==other.function && instruction<other.instruction);
    }
};
struct TypeCallEvidence {
    // A callee uses the object, a callee returns it, or a caller passes it to this function.
    enum class Kind:u8{kArgument,kResult,kCaller};
    Address target=0, site=0;
    u32 argument=0;
    SsaId base=kNoValue;
    i64 displacement=0;
    Kind kind=Kind::kArgument;
};

struct RecoveredField {
    i64 offset = 0; // From the pointer. Negative when the pointer lies inside the object.
    u8 width = 0;
    SsaId base = kNoValue;
    RecoveredType type;
    std::vector<TypeEvidenceOrigin> origins;
};

struct RecoveredStruct {
    SsaId base = kNoValue;
    std::vector<RecoveredField> fields;
    u64 size = 0; // Of the allocation the pointer comes from, when it is known.
};

struct RecoveredParameter {
    SsaId value = kNoValue;
    RecoveredType type;
};

struct TypeRecovery {
    std::vector<RecoveredType> values;
    std::vector<RecoveredStruct> structs;
    std::vector<RecoveredParameter> parameters;
    std::vector<TypeCallEvidence> callEvidence;
    std::vector<SsaId> conflictingLayouts;
    bool interproceduralLimited=false;
};

// False for a number or an index: an offset from it does not name a field.
bool mayHoldPointer(const SsaFunction& function, SsaId value);

// Names the pointer that an address is a fixed distance away from. Copies, constant offsets and
// loads of what one store left all lead to the same value, whichever way the code spells it.
class PointerBases {
public:
    // Without `memory`, or when it belongs to another function, only the instructions count.
    PointerBases(const SsaFunction& function, const MemoryAnalysis* memory);
    // False for numbers, indexed and absolute addresses and for the frame of the function. Where
    // null meets one other value, the object is the one of that value: `way` is the block it comes
    // through, or kNoValue.
    bool find(SsaId address, SsaId* base, i64* offset, u32* way = nullptr) const;
    // The value that a load is known to read.
    SsaId source(SsaId load) const { return load < sources_.size() ? sources_[load] : kNoValue; }

private:
    const SsaFunction& function_;
    const MemoryAnalysis* memory_;
    std::vector<SsaId> sources_;
    struct Meeting { SsaId value = kNoValue; u32 way = kNoValue; };
    std::map<SsaId, Meeting> nulls_;
};

/// Infers the useful, architecture-independent type facts available directly
/// from SSA operations: widths, booleans, pointer arithmetic and repeated loads
/// from one base. It deliberately reports hypotheses, not source-level certainty.
Status recoverTypes(const SsaFunction& function, TypeRecovery* out);
// Reuses a successful sidecar for this exact, unchanged SSA function.
Status recoverTypes(const SsaFunction& function,TypeRecovery* out,const MemoryAnalysis* memory);

}  // namespace mint
