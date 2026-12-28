#pragma once

#include <cstddef>
#include <string>
#include <vector>

#include "mint/base/status.h"

namespace mint {
class Session;
struct Completeness;

namespace budget {

// Limits are scoped to the resource that owns the allocation. A discovery
// pass and a per-function SSA build never spend each other's allowance.
struct Limits {
    size_t mappedBytes = size_t{3} << 30;
    size_t extractedBytes = size_t{256} << 20;
    size_t functions = 200000;
    size_t instructions = 4000000;
    size_t edges = 8000000;
    size_t ssaLinks = 4000000;
    size_t livenessBytes = size_t{96} << 20;
    size_t ssaIterations = 4096;
    size_t discoveryIterations = 24;
    size_t typeDepth = 16;
    size_t typeIterations = 64;
    size_t outputBytes = size_t{64} << 20;
};

inline constexpr Limits defaults{};
inline constexpr size_t dwarfBytes = size_t{128} << 20;
inline constexpr size_t machNamesBytes = size_t{16} << 20;
const Limits& limits();

struct ElfLimits {
    size_t symbols = 4000000;
    size_t relocations = 8000000;
};
ElfLimits& elfLimits();

// Tests lower the ceilings on one thread so boundary fixtures stay small.
class Scope {
public:
    explicit Scope(const Limits& limits);
    ~Scope();
    Scope(const Scope&) = delete;
    Scope& operator=(const Scope&) = delete;
private:
    Limits previous_;
};

struct Exceeded {
    const char* resource;
    size_t limit;
    Status status() const {
        return Status::error(ErrorCode::kTooLarge, std::string(resource) + " budget exhausted (limit " +
                             std::to_string(limit) + ")");
    }
};

class Counter {
public:
    Counter(const char* resource, size_t limit) : resource_(resource), limit_(limit) {}
    void charge(size_t amount = 1) {
        if (amount > limit_ - used_) throw Exceeded{resource_, limit_};
        used_ += amount;
    }
private:
    const char* resource_;
    size_t limit_;
    size_t used_ = 0;
};

// CFG construction is shared by fresh analysis, snapshot restore and edits.
// Only these owners install the aggregate meter and handle exhaustion.
class GraphScope {
public:
    GraphScope();
    ~GraphScope();
    GraphScope(const GraphScope&) = delete;
    GraphScope& operator=(const GraphScope&) = delete;
    static void charge(size_t count = 1);
private:
    Counter edges_;
    Counter* previous_;
};

// The warning list survives snapshot round trips. Reserve a slot even if
// ordinary diagnostics have reached their presentation cap.
inline constexpr const char* prefix = "Discovery budget exhausted: ";
inline void note(std::vector<std::string>& warnings, const std::string& detail) {
    const std::string message = prefix + detail;
    for (const auto& warning : warnings) if (warning == message) return;
    if (warnings.size() >= 256) warnings.pop_back();
    warnings.push_back(message);
}

// All tables of either ELF class share one allowance per image. Compressed
// relocation formats must also charge each expanded relocation.
inline size_t elfRows(size_t used, size_t requested, size_t limit, const char* resource,
                      std::vector<std::string>& warnings) {
    const size_t available = used < limit ? limit - used : 0;
    if (requested <= available) return requested;
    note(warnings, std::string(resource) + " " + std::to_string(limit));
    return available;
}

std::string exportJson(const Session& session, Completeness& outcome);

}  // namespace budget
}  // namespace mint
