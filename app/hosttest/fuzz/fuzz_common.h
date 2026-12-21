#pragma once
// Shared plumbing for the coverage-guided parser and stateful fuzz targets.
//
// Every target is a plain libFuzzer entry point that only calls engine code. The
// helpers here exist so each target can state its own invariants: a violated
// invariant aborts with the check text, which libFuzzer keeps as a reproducer
// exactly like a sanitizer report. The observed input bytes are always the only
// state, so a crash re-runs identically.
//
// Time and memory limits are *not* declared here; they live with the campaign
// driver (driver.py, TARGETS) so a target, its seed set and its limits are
// reviewed in one place.

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <fcntl.h>
#include <unistd.h>

#include "mint/base/byte_view.h"

namespace mint {
namespace fuzz {

// Reports a violated harness invariant. libFuzzer turns SIGABRT into a
// reproducer, and the message names the check so triage starts from a cause.
[[noreturn]] inline void fail(const char* check) {
    std::fprintf(stderr, "FUZZ CHECK FAILED: %s\n", check);
    std::abort();
}
inline void check(bool value, const char* text) { if (!value) fail(text); }

// A few bytes of an input are consumed as a decision. Running out of bytes
// yields 0 rather than a separate length probe, so short inputs stay useful.
inline std::uint8_t take(const std::uint8_t* data, std::size_t size, std::size_t* at) {
    return *at < size ? data[(*at)++] : 0;
}

// Writes the input to a private temporary file, because the persistence and
// project paths are file based. The destructor always unlinks.
class TempFile {
public:
    explicit TempFile(ByteView bytes) {
        char pattern[] = "/tmp/mint-fuzz-XXXXXX";
        fd_ = ::mkstemp(pattern);
        check(fd_ >= 0, "create temporary input file");
        path_.assign(pattern);
        std::size_t offset = 0;
        while (offset < bytes.size()) {
            const auto count = ::write(fd_, bytes.data() + offset, bytes.size() - offset);
            if (count <= 0) fail("write temporary input file");
            offset += static_cast<std::size_t>(count);
        }
        ::close(fd_);
        fd_ = -1;
    }
    TempFile(const TempFile&) = delete;
    TempFile& operator=(const TempFile&) = delete;
    ~TempFile() { if (fd_ >= 0) ::close(fd_); if (!path_.empty()) ::unlink(path_.c_str()); }
    const std::string& path() const { return path_; }
    // Removes the file but keeps the name, so a Program opened on the path sees
    // the "new project" case instead of an empty existing file.
    void discard() { ::unlink(path_.c_str()); }
    // Reads the file back through a second temporary so a target can compare a
    // published artifact with what the engine believes it holds.
    std::string read() const {
        const int fd = ::open(path_.c_str(), O_RDONLY);
        if (fd < 0) return {};  // nothing published yet
        std::string out;
        char buffer[4096];
        for (;;) {
            const auto count = ::read(fd, buffer, sizeof buffer);
            if (count <= 0) break;
            out.append(buffer, static_cast<std::size_t>(count));
        }
        ::close(fd);
        return out;
    }
    void reset() { ::truncate(path_.c_str(), 0); }

private:
    int fd_ = -1;
    std::string path_;
};

// Reads a little-endian 32-bit value from a cursor, clamped to the input.
inline std::uint32_t number(const std::uint8_t* data, std::size_t size, std::size_t* at, std::uint32_t limit) {
    std::uint32_t value = 0;
    for (unsigned shift = 0; shift < 32 && *at < size; shift += 8) value |= static_cast<std::uint32_t>(data[(*at)++]) << shift;
    return limit ? value % limit : value;
}

// Reads a short ASCII token, stopping at a terminator or the remaining budget.
inline std::string token(const std::uint8_t* data, std::size_t size, std::size_t* at, std::size_t maximum) {
    std::string out;
    while (*at < size && out.size() < maximum) {
        const char c = static_cast<char>(data[(*at)++]);
        if (c == '\n' || c == '\0') break;
        out.push_back(c);
    }
    return out;
}

// Deterministic, seed-free pseudo-random stream for opcode selection. The same
// input must produce the same sequence under replay, so this is arithmetic over
// the input bytes rather than a seeded generator state.
class Pick {
public:
    Pick(const std::uint8_t* data, std::size_t size) : data_(data), size_(size) {}
    std::uint32_t next(std::uint32_t limit) {
        std::uint32_t value = 0;
        for (unsigned n = 0; n < 4; ++n, ++at_) value = (value << 8) ^ (at_ < size_ ? data_[at_] : 0x9e);
        value ^= value >> 13;
        value *= 0x5bd1e995u;
        return limit ? ((value ^ (value >> 15)) % limit) : value;
    }

private:
    const std::uint8_t* data_;
    std::size_t size_;
    std::size_t at_ = 0;
};

}  // namespace fuzz
}  // namespace mint
