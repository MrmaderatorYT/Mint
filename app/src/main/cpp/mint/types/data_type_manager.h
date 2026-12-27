#pragma once

#include <map>
#include <memory>
#include <string>
#include <vector>

#include "mint/base/status.h"
#include "mint/base/types.h"
#include "mint/types/type_provenance.h"

namespace mint {

struct DataTypeCompiled;

enum class DataTypeKind { kPrimitive, kPointer, kArray, kStruct, kUnion, kEnum };

struct DataTypeField {
    std::string name;
    std::string type;
    u64 offset = 0;
    u64 size = 0;
    u32 alignment = 1;
};

struct DataTypeEnumerator { std::string name; i64 value = 0; };

// Layout is ABI-neutral except for pointer size and the usual natural alignment
// (primitive alignment equals its size, aggregate alignment is its maximum).
// Bitfields, target-specific C++ ABI classes and incomplete types are not guessed.
struct DataTypeLayout {
    DataTypeKind kind = DataTypeKind::kPrimitive;
    std::string expression;
    u64 size = 0;
    u32 alignment = 1;
    bool isSigned = false;
    bool isFloating = false;
    bool packed = false;
    std::vector<DataTypeField> fields;
    std::vector<DataTypeEnumerator> enumerators;
    // Preserve array identity through typedef aliases for ABI flattening.
    std::string elementType;
    u64 elementCount = 0;
};

struct DataTypeDefinition {
    std::string name;
    std::string declaration;
    DataTypeLayout layout;
};

// A deliberately small, strict, one-line editor language. Examples:
//   Packet=struct{length:u32;bytes:u8[16];next:Packet*}
//   Wire=packed{tag:u8;value:u32}
//   Value=union{integer:u64;real:f64}
//   Sparse=struct{tag:u8;payload:u32@16}
//   Color=enum:i32{Red=-1;Green=2}
//   Handle=u64
// Names are case-sensitive ASCII identifiers. Arrays have a positive constant
// length. Explicit field offsets are decimal or 0x-prefixed. Enum values may be
// signed. Recursive pointers are legal; recursive by-value storage is rejected.
// All mutations and deserialization are atomic, including dependent validation.
//
// Every definition carries a provenance rank and a proof bound. A user
// declaration wins, then a supported authoritative debug fact, then analysis
// evidence, then a runtime observation, then a heuristic suggestion; a losing
// fact is kept and shown as a conflict with its reason. A debug fact the caller
// marks stale or unsupported still ranks as debug in the view but loses to
// analysis evidence, because a caveated fact is not a truth. A stored confidence
// number never changes the order or the bound.
class DataTypeManager {
public:
    explicit DataTypeManager(u8 pointerSize = 8) : pointerSize_(pointerSize) {}
    u8 pointerSize() const { return pointerSize_; }

    // User declaration: always wins, and replaces the user's own earlier one.
    Status define(const std::string& declaration);
    Status declare(const std::string& declaration, TypeProvenanceRank rank,
                   u8 caveats = kCaveatNone, u8 confidence = 0,
                   const std::vector<std::string>& dependencies = {});
    // Analysis evidence / runtime observation / heuristic suggestion. The fact is
    // recorded even when a higher-ranked definition already exists; it only
    // materialises into the library when no supported fact outranks it.
    // `confidence` is the producer's own estimate and is never a proof: two
    // heuristic facts at 100 still lose to analysis evidence at 0.
    Status propose(const std::string& declaration, TypeProvenanceRank rank,
                   u8 caveats = kCaveatNone, u8 confidence = 0,
                   const std::vector<std::string>& dependencies = {});
    // A value read from a running target: sampled, never proven. `dependencies`
    // name the run and address it was seen at.
    Status observe(const std::string& declaration, const std::vector<std::string>& dependencies,
                   u8 confidence = 0);
    // Records a fact that has no representable declaration, i.e. an unsupported
    // debug encoding. Keeps its rank and caveat visible without inventing a
    // layout.
    Status note(const std::string& subject, TypeProvenanceRank rank,
                u8 caveats = kCaveatNone, u8 confidence = 0,
                const std::vector<std::string>& dependencies = {});
    Status erase(const std::string& name);
    // Re-labels every fact, for a library that turns out to be imported
    // metadata. Re-derives the effective definitions afterwards.
    void restampProvenance(TypeProvenanceRank rank, bool reconcile = true);
    void caveatProvenance(u8 caveats);
    const TypeProvenance& provenance() const { return provenance_; }
    TypeProvenance& provenance() { return provenance_; }
    // Applies one parsed library on top of the current definitions (used to
    // combine user edits with imported debug types without a text round trip).
    Status mergeLibrary(const std::string& text);
    Status resolve(const std::string& expression, DataTypeLayout* out) const;
    std::vector<DataTypeDefinition> definitions() const;
    bool empty() const { return !compiled_ || definitions_.empty(); }
    // The same object as long as every definition is the same.
    std::shared_ptr<const void> content() const { return compiled_; }
    std::string declarationFor(const std::string& name) const;
    std::string renderDefinitions() const;
    // Self-contained GNU C11 header with explicit target layout assertions.
    // Rejects non-C names/recursive typedef aliases rather than misrepresenting
    // them. A cross compiler must use this library's target pointer width.
    Status cHeader(std::string* output) const;

    // Versioned ASCII format, sorted by name, independent of host endianness.
    // deserialize accepts forward references and validates the whole library.
    // Version 2 adds one rank record per fact; version 1 is read as an all-user
    // library so older projects keep loading.
    std::string serialize() const;
    Status deserialize(const std::string& text);
    static bool validName(const std::string& name);
    static constexpr size_t kMaxDefinitions = 4096;
    static constexpr size_t kMaxDeclarationBytes = 16384;
    static constexpr size_t kMaxLibraryBytes = 1024 * 1024;
    static constexpr u64 kMaxTypeBytes = 1024ULL * 1024 * 1024;

private:
    Status validate();
    // True when the subject still has a fact that may own the definition.
    void reconcile();
    u8 pointerSize_;
    std::map<std::string, std::string> definitions_;
    TypeProvenance provenance_;
    // Immutable parsed/layout cache, shared across snapshots. Mutation prepares
    // a new cache before publishing it, so const reads perform no hidden writes.
    std::shared_ptr<const DataTypeCompiled> compiled_;
};

}  // namespace mint
