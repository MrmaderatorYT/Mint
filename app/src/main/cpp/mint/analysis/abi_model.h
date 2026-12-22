#pragma once

#include <functional>
#include <string>
#include <vector>
#include "mint/analysis/user_prototype.h"
#include "mint/ir/varnode.h"
#include "mint/types/data_type_manager.h"

namespace mint {
enum class AbiStorageKind : u8 { kRegister, kStack, kIndirect };
struct AbiStoragePiece {
    AbiStorageKind kind=AbiStorageKind::kRegister;
    Varnode storage;
    // Callee entry SP offset (includes return address / Windows shadow space).
    i64 stackOffset=0;
    u64 valueOffset=0;
    u8 width=0;
    bool floating=false;
    bool nanBoxed=false; // Content bytes are 1-extended in the FP storage unit.
    u8 registerShift=0; // Least-significant content bit within the storage unit.
};
struct AbiValue {
    std::string type;
    std::vector<AbiStoragePiece> pieces;
    u64 size=0;
    bool indirect=false;
};
struct AbiModel {
    std::string convention;
    u8 pointerWidth=0;
    std::vector<AbiValue> parameters;
    AbiValue result;
    // Hidden result pointer, not a fabricated source-level argument.
    std::vector<AbiStoragePiece> hiddenResult;
    u64 stackBytes=0;
    u32 shadowBytes=0;
    bool variadic=false;
    std::vector<std::string> diagnostics;
    std::string toText() const;
};
using AbiTypeResolver=std::function<Status(const std::string&,DataTypeLayout*)>;
/// One argument position of a convention, before any type is applied.
///
/// `offset` is the register byte offset for `kRegister` and the caller SP offset
/// (including return address / shadow space) for `kStack`. The table exists so
/// that call-input binding proves a storage location against the same
/// convention model that assigns one, instead of a parallel register list that
/// can silently drift. `width` is the slot container width, not the value width.
struct AbiSlotLayout {
    AbiStorageKind kind=AbiStorageKind::kRegister;
    u64 offset=0;
    u8 width=0;
    bool floating=false; ///< Low bytes of a floating-point register.
};
/// Default convention name for an architecture, or a plugin-register marker.
Status defaultAbiConvention(Arch architecture,std::string* convention);
/// Register argument slots, plus a bounded tail of stack slots, for `convention`.
/// An empty convention selects the architecture default. Unsupported
/// architecture/convention pairs fail instead of returning a partial table.
Status abiArgumentSlots(Arch architecture,const std::string& convention,
                        std::vector<AbiSlotLayout>* slots);
/// Registers that carry scalar floating-point arguments, in order. Empty when the
/// convention has none. On `windows64` position n shares its place with integer position n.
Status abiFloatingSlots(Arch architecture,const std::string& convention,
                        std::vector<AbiSlotLayout>* slots);
Status buildAbiModel(Arch architecture,const UserPrototype& prototype,AbiModel* output,
                     const AbiTypeResolver& types={});
bool prototypeUsesSimpleIntegerRegisters(const UserPrototype& prototype,Arch architecture);
} // namespace mint
