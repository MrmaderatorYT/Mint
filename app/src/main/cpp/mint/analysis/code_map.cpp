#include "mint/analysis/code_map.h"

#include <algorithm>

#include "mint/base/cancellation.h"

namespace mint {

bool CodeMap::insert(const InsnRecord& record) {
    if (finalized_) return false;
    if (!seen_.insert(record.address).second) return false;
    records_.push_back(record);
    return true;
}

bool CodeMap::contains(Address addr) const {
    if (!finalized_) return seen_.count(addr) != 0;
    return find(addr) != nullptr;
}

void CodeMap::finalize() {
    if (finalized_) return;
    // Millions of decoded records can make this the longest single step of discovery.
    size_t comparisons = 0;
    std::sort(records_.begin(), records_.end(),
              [&](const InsnRecord& a, const InsnRecord& b) {
                  cancellation::poll(comparisons++);
                  return a.address < b.address;
              });
    cancellation::checkpoint();
    records_.shrink_to_fit();

    // Release the discovery-time index; from here the sorted vector answers
    // everything.
    std::unordered_set<Address>().swap(seen_);
    finalized_ = true;
}

size_t CodeMap::lowerBound(Address addr) const {
    auto it = std::lower_bound(records_.begin(), records_.end(), addr,
                               [](const InsnRecord& record, Address value) {
                                   return record.address < value;
                               });
    return static_cast<size_t>(it - records_.begin());
}

void CodeMap::decide(Address jump, bool taken) {
    const size_t index = lowerBound(jump);
    if (index < records_.size() && records_[index].address == jump) records_[index].decide(taken);
}

const InsnRecord* CodeMap::find(Address addr) const {
    const size_t index = lowerBound(addr);
    if (index >= records_.size()) return nullptr;
    if (records_[index].address != addr) return nullptr;
    return &records_[index];
}

const InsnRecord* CodeMap::before(Address addr) const {
    constexpr Address kLongestInstruction = 24;
    const InsnRecord* result = nullptr;
    for (size_t n = lowerBound(addr); n-- != 0 && addr - records_[n].address <= kLongestInstruction;) {
        if (records_[n].next() != addr || !fallsThrough(records_[n].flow)) continue;
        if (result != nullptr) return nullptr;
        result = &records_[n];
    }
    return result;
}

const InsnRecord* CodeMap::covering(Address addr) const {
    const size_t index = lowerBound(addr);
    if (index < records_.size() && records_[index].address == addr) {
        return &records_[index];
    }
    if (index == 0) return nullptr;
    const InsnRecord& previous = records_[index - 1];
    if (addr < previous.next()) return &previous;
    return nullptr;
}

}  // namespace mint
