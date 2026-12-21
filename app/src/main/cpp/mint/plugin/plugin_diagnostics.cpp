#include "mint/plugin/plugin_diagnostics.h"

#include <deque>
#include <mutex>
#include <utility>

namespace mint {
namespace {
constexpr size_t kEntries = 32;
constexpr size_t kReasonLength = 192;

struct Record {
    std::mutex mutex;
    std::deque<std::string> entries;
    std::size_t total = 0;
};

Record& state() {
    static Record value;
    return value;
}
} // namespace

void notePluginRejection(const char* area, const std::string& reason) {
    // The same plugin defect repeats on every instruction of a function, so the
    // ring keeps the newest entries and the counter keeps the true volume.
    std::string entry = area ? area : "plugin";
    entry += ": ";
    entry += reason.size() > kReasonLength ? reason.substr(0, kReasonLength) + "..." : reason;
    Record& record = state();
    std::lock_guard<std::mutex> guard(record.mutex);
    ++record.total;
    record.entries.push_back(std::move(entry));
    while (record.entries.size() > kEntries) record.entries.pop_front();
}

std::string pluginRejectionText() {
    Record& record = state();
    std::lock_guard<std::mutex> guard(record.mutex);
    std::string text;
    for (const auto& entry : record.entries) {
        text += entry;
        text += '\n';
    }
    if (record.total > record.entries.size())
        text += "(" + std::to_string(record.total - record.entries.size()) + " earlier rejections dropped)\n";
    return text;
}

std::size_t pluginRejectionCount() {
    Record& record = state();
    std::lock_guard<std::mutex> guard(record.mutex);
    return record.total;
}

void clearPluginRejections() {
    Record& record = state();
    std::lock_guard<std::mutex> guard(record.mutex);
    record.entries.clear();
    record.total = 0;
}

} // namespace mint
