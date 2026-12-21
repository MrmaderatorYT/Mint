#pragma once

#include <map>
#include <string>
#include <utility>

#include "mint/base/status.h"
#include "mint/base/types.h"

namespace mint {
namespace program_format {

// One durable Program overlay record: address plus kind, with its value. The
// record grammar is the only thing that ever differed between revisions, so the
// migration chain below is written against this state instead of a reader.
using Key = std::pair<Address, std::string>;
using State = std::map<Key, std::string>;

// Every revision this build can read. A header above kCurrent is rejected
// without a rewrite; the format has no forward-compatible marker, so an unknown
// newer revision is never guessed.
constexpr u8 kOldest = 1;
constexpr u8 kCurrent = 4;
// Hard byte bound shared by every revision; the per-revision bound below is
// what migration actually enforces.
constexpr size_t kMaxValue = 1024 * 1024;
constexpr size_t kMaxKind = 32;

struct Revision {
    u8 version;
    u32 maxValue;
    const char* header;
};

// Null for an unknown revision or an 8-byte header that is not an overlay magic.
const Revision* revision(u8 version);
const Revision* revision(const char header[8]);

// True when the header is a Mint overlay numbered above kCurrent. `version`
// receives the parsed number (0 when it cannot be parsed).
bool newer(const char header[8], u8* version);

// Validate `state` as exactly what `revision` could have written: record
// grammar plus that revision's per-value bound. Reports the revision in the
// message so a rejected file names the version that rejected it.
Status check(const Revision& revision, const State& state);

// Walk `state` forward to kCurrent, one step function per revision, so a
// dropped or reordered step is visible in the diff and in `path`. Idempotent:
// the terminal check re-validates the current grammar and changes no bytes.
// The caller owns publication; a failure leaves `state` untouched and the file
// on disk as it was.
Status migrate(State* state, u8 from, std::string* path);

}  // namespace program_format
}  // namespace mint
