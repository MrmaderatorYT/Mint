#pragma once
// Everything that an analysis of one function says, as bytes: two results are the same when these are.
// The structures are taken apart by name, so a new field does not compile here before it is compared.
#include "mint/ir/interprocedural_types.h"
#include "mint/ir/memory_analysis.h"
#include <cstdint>
#include <map>
#include <string>
#include <type_traits>
#include <vector>

namespace mint::testing {

class Everything {
public:
    std::string bytes;
    template <typename Number, typename = std::enable_if_t<std::is_arithmetic_v<Number> || std::is_enum_v<Number>>> Everything& operator<<(Number value) {
        const auto wide = static_cast<long long>(value);
        bytes.append(reinterpret_cast<const char*>(&wide), sizeof(wide));
        return *this;
    }
    // Which object it is, not what it holds.
    Everything& operator<<(const void* object) { return *this << reinterpret_cast<std::uintptr_t>(object); }
    template <typename Item> Everything& operator<<(const std::vector<Item>& items) {
        *this << items.size();
        for (const Item& item : items) *this << item;
        return *this;
    }
    template <typename Item, size_t kCount> Everything& operator<<(const std::array<Item, kCount>& items) {
        for (const Item& item : items) *this << item;
        return *this;
    }
    Everything& operator<<(const MemoryAddress& item) {
        const auto& [kind, base, absolute, offset, pointerWidth] = item;
        return *this << kind << base << absolute << offset << pointerWidth;
    }
    Everything& operator<<(const MemoryAccess& item) {
        const auto& [instruction, address, width, store, version, reachingStore, reachingPhi, value, invalidated, assumed] = item;
        return *this << instruction << address << width << store << version << reachingStore << reachingPhi << value << invalidated << assumed;
    }
    Everything& operator<<(const MemoryPhiEvidence& item) {
        const auto& [version, address, width, stores, agreed] = item;
        return *this << version << address << width << stores << agreed;
    }
    Everything& operator<<(const MemoryWriteEffect& item) {
        const auto& [address, width] = item;
        return *this << address << width;
    }
    Everything& operator<<(const MemoryCallResult& item) {
        const auto& [kind, value, argument, offset, sized, size] = item;
        return *this << kind << value << argument << offset << sized << size;
    }
    Everything& operator<<(const MemoryHandedWord& item) {
        const auto& [offset, width, values] = item;
        return *this << offset << width << values;
    }
    Everything& operator<<(const MemoryCallEffect& item) {
        const auto& [instruction, target, state, reason, writes, overlaps, contract, assumed, captured, result, handed] = item;
        return *this << instruction << target << state << reason << writes << overlaps << static_cast<const void*>(contract.get()) << assumed << captured << result << handed;
    }
    Everything& operator<<(const MemoryCallInputs& item) {
        const auto& [instruction, target, arguments, result, values, passed, reads] = item;
        return *this << instruction << target << arguments << result << values << passed << reads;
    }
    Everything& operator<<(const MemoryDependencyBinding& item) {
        const auto& [function, fingerprint] = item;
        return *this << static_cast<const void*>(function.get()) << fingerprint;
    }
    Everything& operator<<(const MemoryAnalysis& item) {
        const auto& [values, accesses, accessByInstruction, phis, calls, dependencies, exact, agreed, barriers, escaped, rejected, readOnly, selective, unknownWrites, unresolved,
                     convention, reachable, contracts, assumed, inputs, parameters, roundedStack, function, fingerprint] = item;
        *this << values << accesses << accessByInstruction << phis << calls << dependencies << exact << agreed << barriers << escaped << rejected << readOnly << selective << unknownWrites << unresolved;
        return *this << convention << reachable << contracts << assumed << inputs << parameters << roundedStack << static_cast<const void*>(function) << fingerprint;
    }
    Everything& operator<<(const RecoveredType& item) {
        const auto& [kind, width, structId] = item;
        return *this << kind << width << structId;
    }
    Everything& operator<<(const TypeEvidenceOrigin& item) {
        const auto& [function, instruction] = item;
        return *this << function << instruction;
    }
    Everything& operator<<(const TypeCallEvidence& item) {
        const auto& [target, site, argument, base, displacement, kind] = item;
        return *this << target << site << argument << base << displacement << kind;
    }
    Everything& operator<<(const RecoveredField& item) {
        const auto& [offset, width, base, type, origins] = item;
        return *this << offset << width << base << type << origins;
    }
    Everything& operator<<(const RecoveredStruct& item) {
        const auto& [base, fields, size] = item;
        return *this << base << fields << size;
    }
    Everything& operator<<(const RecoveredParameter& item) {
        const auto& [value, type] = item;
        return *this << value << type;
    }
    Everything& operator<<(const TypeRecovery& item) {
        const auto& [values, structs, parameters, callEvidence, conflicting, limited] = item;
        return *this << values << structs << parameters << callEvidence << conflicting << limited;
    }
    Everything& operator<<(const std::map<Address, MemoryBody>& items) {
        *this << items.size();
        for (const auto& [entry, body] : items) *this << entry << static_cast<const void*>(body.function.get()) << *body.memory;
        return *this;
    }
};
template <typename Result> std::string everything(const Result& result) { return (Everything() << result).bytes; }

}  // namespace mint::testing
