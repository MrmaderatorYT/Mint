#include "mint/analysis/program_format.h"

#include "mint/analysis/user_prototype.h"
#include "mint/base/cancellation.h"

namespace mint {
namespace program_format {
namespace {

// The record grammar never changed: every revision stores the same
// address/kind/value triple in the same layout. Only the per-value byte bound
// was raised, at 02 -> 03, when type libraries, local-binding tables and
// signature libraries started to carry whole-unit payloads (64 KiB then 1 MiB).
// A kind list per revision would be inventing history, so the list is shared.
constexpr Revision kRevisions[] = {
    {1, 64 * 1024, "MINTPR01"},
    {2, 64 * 1024, "MINTPR02"},
    {3, 1024 * 1024, "MINTPR03"},
    {4, 1024 * 1024, "MINTPR04"},
};

bool knownKind(const std::string& kind) {
    return kind == "name" || kind == "comment" || kind == "bookmark" || kind == "data" ||
           kind == "prototype" || kind == "type-library" || kind == "signature-library" ||
           kind == "function" || kind == "patch" || kind == "source" || kind == "locals";
}

Status bad(const Revision& revision, const std::string& message) {
    return Status::error(ErrorCode::kBadFormat, std::string(revision.header) + ": " + message);
}

// `State` after step N has to be legal at N+1 too, so every step re-checks the
// destination revision. The terminal check runs for a current header as well,
// which is what keeps a MINTPR04 file validated rather than trusted.
Status checkEach(const Revision& from, const Revision& to, const State& state) {
    for (const auto& entry : state) {
        cancellation::tick();
        const auto& kind = entry.first.second;
        const auto& value = entry.second;
        if (kind.size() > kMaxKind) return bad(from, "record kind exceeds 32 bytes");
        if (!knownKind(kind)) return bad(from, "unknown record kind '" + kind + "'");
        if (value.size() > from.maxValue)
            return bad(from, "record value exceeds the " + std::to_string(from.maxValue) + "-byte limit");
        if (value.size() > to.maxValue)
            return bad(to, "record value exceeds the " + std::to_string(to.maxValue) + "-byte limit");
        if (value.find('\0') != std::string::npos) return bad(from, "record value contains NUL");
        if (kind == "name" && !userIdentifier(value)) return bad(from, "invalid symbol name");
        if (kind == "prototype") {
            UserPrototype prototype;
            if (!parseUserPrototype(value, &prototype).ok()) return bad(from, "invalid prototype");
        }
    }
    return Status::success();
}

// One function per revision pair, so dropping a revision means removing one
// named function from the table below and nothing else.
Status step01to02(State* state) { return checkEach(*revision(1), *revision(2), *state); }
// The byte bound is the only field that changes here. The check is what carries
// it: a 64 KiB+ value may appear from MINTPR03 on, not before.
Status step02to03(State* state) { return checkEach(*revision(2), *revision(3), *state); }
Status step03to04(State* state) { return checkEach(*revision(3), *revision(4), *state); }

using Step = Status (*)(State*);
struct StepEntry {
    u8 from;
    Step step;
};
constexpr StepEntry kSteps[] = {{1, step01to02}, {2, step02to03}, {3, step03to04}};

}  // namespace

const Revision* revision(u8 version) {
    for (const auto& candidate : kRevisions)
        if (candidate.version == version) return &candidate;
    return nullptr;
}

const Revision* revision(const char header[8]) {
    for (const auto& candidate : kRevisions)
        if (std::string(header, 8) == candidate.header) return &candidate;
    return nullptr;
}

bool newer(const char header[8], u8* version) {
    *version = 0;
    if (std::string(header, 6) != "MINTPR") return false;
    u32 number = 0;
    bool digits = false;
    for (int i = 6; i < 8; ++i) {
        if (header[i] < '0' || header[i] > '9') return false;
        number = number * 10 + static_cast<u32>(header[i] - '0');
        digits = true;
    }
    if (!digits) return false;
    *version = static_cast<u8>(number > 255 ? 255 : number);
    return number > kCurrent;
}

Status check(const Revision& current, const State& state) {
    return checkEach(current, current, state);
}

Status migrate(State* state, u8 from, std::string* path) {
    if (!state) return Status::error(ErrorCode::kInternalError, "null project state");
    const auto* start = revision(from);
    if (!start) return Status::error(ErrorCode::kBadFormat, "unsupported project format revision");
    path->clear();
    for (u8 at = from; at < kCurrent; ++at) {
        const StepEntry* entry = nullptr;
        for (const auto& candidate : kSteps)
            if (candidate.from == at) entry = &candidate;
        if (!entry)
            return Status::error(ErrorCode::kInternalError,
                                 "no migration step from " + std::string(revision(at)->header));
        const auto status = entry->step(state);
        if (!status.ok()) return status;
        *path += revision(at)->header;
        *path += '>';
    }
    const auto status = check(*revision(kCurrent), *state);
    if (!status.ok()) return status;
    *path += revision(kCurrent)->header;
    return Status::success();
}

}  // namespace program_format
}  // namespace mint
