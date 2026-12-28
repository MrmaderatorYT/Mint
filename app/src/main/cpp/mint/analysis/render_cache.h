#pragma once

#include <algorithm>
#include <map>
#include <string>
#include <utility>

#include "mint/base/types.h"
#include "mint/decompile/decompiler.h"

namespace mint {

// Automation may read a warm result. It neither promotes it nor admits a new one.
enum class RenderUse { kNavigation, kBackground };

inline u64 renderBytes(const std::string& text) {
    return sizeof(text) + text.capacity() + 1;
}

inline u64 renderBytes(const DecompileReport& report) {
    // Count the nested buffers too. An empty C body can have a large source map
    // or many diagnostics. Charging inline string capacity is conservative.
    const auto buffer = [](const std::string& text) -> u64 { return text.capacity() + 1; };
    const auto& scope = report.scope;
    u64 bytes = sizeof(report) + buffer(report.cSource) + buffer(scope.analysis) +
                buffer(scope.profile) + buffer(scope.cell) + buffer(scope.contract) +
                report.diagnostics.capacity() * sizeof(DecompileDiagnostic) +
                report.sourceRanges.capacity() * sizeof(DecompileSourceRange) +
                report.layouts.capacity() * sizeof(LayoutSuggestion);
    for (const auto& item : report.diagnostics) {
        bytes += buffer(item.reason) + buffer(item.analysis) + buffer(item.profile) +
                 buffer(item.cell) + buffer(item.contract);
    }
    for (const auto& layout : report.layouts) {
        bytes += buffer(layout.identity) + buffer(layout.pointer) + buffer(layout.name) +
                 buffer(layout.declaration) + layout.notes.capacity() * sizeof(std::string);
        for (const auto& note : layout.notes) bytes += buffer(note);
    }
    return bytes;
}

// Three independent, small LRU sets. An expensive CFG cannot evict the text
// under the cursor. Session serializes access, including invalidation and trim.
template<class Value>
class RenderCache {
public:
    // A boundary edit can move an address to a different owning function.
    using Key = std::pair<Address, Address>;
    static constexpr size_t kEntries = 64;
    static constexpr u64 kBytes = 4 * 1024 * 1024;

    const Value* get(Key key, u64 epoch, RenderUse use) {
        auto it = entries_.find(key);
        if (it == entries_.end() || it->second.epoch != epoch) return nullptr;
        if (use == RenderUse::kNavigation) it->second.used = ++clock_;
        return &it->second.value;
    }

    void put(Key key, u64 epoch, RenderUse use, const Value& value) {
        if (use == RenderUse::kBackground) return;
        entries_.erase(key);
        if (renderBytes(value) > kBytes) return;
        Entry candidate{epoch, ++clock_, 0, value};
        candidate.bytes = renderBytes(candidate.value);
        if (candidate.bytes > kBytes) return;
        u64 total = candidate.bytes;
        for (const auto& row : entries_) total += row.second.bytes;
        while (entries_.size() >= kEntries || total > kBytes) {
            auto oldest = std::min_element(entries_.begin(), entries_.end(),
                    [](const auto& a, const auto& b) { return a.second.used < b.second.used; });
            total -= oldest->second.bytes;
            entries_.erase(oldest);
        }
        entries_.emplace(key, std::move(candidate));
    }

    void erase(Key key) { entries_.erase(key); }
    void eraseOwners(const std::vector<Address>& sortedOwners) {
        for (auto it = entries_.begin(); it != entries_.end();) {
            if (std::binary_search(sortedOwners.begin(), sortedOwners.end(), it->first.second)) it = entries_.erase(it);
            else ++it;
        }
    }
    void clear() { entries_.clear(); clock_ = 0; }

private:
    struct Entry { u64 epoch, used, bytes; Value value; };
    std::map<Key, Entry> entries_;
    u64 clock_ = 0;
};

}  // namespace mint
