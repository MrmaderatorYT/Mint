#pragma once

#include <algorithm>
#include <charconv>
#include <cstdio>
#include <string>
#include <vector>

#include "mint/debug/debugger.h"
#include "mint/types/type_provenance.h"

namespace mint {

// A supplied sample only. This code neither queries nor mutates a target.
// The Session mapping identity is the digest of the explicitly selected file.
// Arbitrary module paths and protocol text do not belong in a project archive.
inline std::vector<std::string> observationDependencies(const DebuggerSnapshot& snapshot,
        DebuggerAddressMappingState mapping, Address address, i64 recordedMs) {
    const bool identified = snapshot.identityEstablished && snapshot.state != DebuggerState::kDisconnected &&
                            snapshot.state != DebuggerState::kExited;
    const bool mapped = identified && mapping == DebuggerAddressMappingState::kActive &&
                        snapshot.activeMappings && snapshot.imageId.size() == 64 &&
                        std::all_of(snapshot.imageId.begin(), snapshot.imageId.end(), [](char ch) {
                            return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
                        });
    char at[24];
    std::snprintf(at, sizeof(at), "%llx", static_cast<unsigned long long>(address));
    return {"run:" + std::to_string(snapshot.targetGeneration) + "@" + at,
            "status:observed",
            "target-module:" + (mapped ? snapshot.imageId : "unknown"),
            "target-pid:" + (identified && snapshot.processId ? std::to_string(snapshot.processId) : "unknown"),
            "time-unix-ms:" + (recordedMs > 0 ? std::to_string(recordedMs) : "unknown")};
}

// Offline validity check for an explicitly supplied sample and change range in
// the same session. Even an unaffected sample retains its sampled proof bound.
inline bool observationStillApplies(const TypeProvenanceFact& sample, const DebuggerSnapshot& snapshot,
        DebuggerAddressMappingState mapping, Address address, u64 extent, Address changed, u64 changedBytes) {
    if (sample.rank != TypeProvenanceRank::kRuntimeObservation || !extent ||
        extent > kNoAddress - address || changedBytes > kNoAddress - changed)
        return false;
    const auto expected = observationDependencies(snapshot, mapping, address, 0);
    if (sample.dependencies.size() != expected.size() || expected[2] == "target-module:unknown" ||
        expected[3] == "target-pid:unknown" ||
        !std::equal(expected.begin(), expected.end() - 1, sample.dependencies.begin())) return false;
    const auto& timestamp = sample.dependencies.back();
    constexpr size_t prefix = sizeof("time-unix-ms:") - 1;
    if (timestamp.compare(0, prefix, "time-unix-ms:") != 0 || timestamp.size() <= prefix ||
        timestamp[prefix] == '0')
        return false;
    i64 recordedMs = 0;
    const auto end = timestamp.data() + timestamp.size();
    const auto parsed = std::from_chars(timestamp.data() + prefix, end, recordedMs);
    if (parsed.ec != std::errc{} || parsed.ptr != end || recordedMs <= 0) return false;
    // Half-open ranges. Subtract the lower start rather than wrapping the end.
    return !changedBytes || (address <= changed ? changed - address >= extent : address - changed >= changedBytes);
}

}  // namespace mint
