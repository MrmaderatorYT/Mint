#pragma once

#include <atomic>
#include <cstddef>
#include <functional>

namespace mint::cancellation {

// A session lends its stop flag to synchronous work on the current thread.
// A probe can also observe a request made before Java has a session handle.
// Never retain it beyond the call or install it on unrelated worker threads.
using Probe = std::function<bool()>;
struct Stopped final {};

class Scope final {
public:
    explicit Scope(const std::atomic_bool& flag, const Probe& probe = {})
        : flag_(flag), probe_(probe), previous_(current_) { current_ = this; }
    Scope(const Scope&) = delete;
    Scope& operator=(const Scope&) = delete;
    ~Scope() { finish(); }

    // Stop polling before a transaction adopts its candidate.
    void finish() noexcept {
        if (current_ == this) current_ = previous_;
    }

    static bool requested() {
        const auto* active = current_;
        return active && (active->flag_.load(std::memory_order_relaxed) ||
                          (active->probe_ && active->probe_()));
    }

private:
    const std::atomic_bool& flag_;
    const Probe probe_;
    Scope* const previous_;
    inline static thread_local Scope* current_ = nullptr;
};

// Only Session's scoped, unwind-safe stages catch Stopped and translate it
// to kCancelled. Keep polling out of destructors and C callbacks.
inline void checkpoint() {
    if (Scope::requested()) throw Stopped{};
}

inline void poll(std::size_t index) {
    if ((index & 1023u) == 0) checkpoint();
}

// Byte offsets may be unaligned or non-monotonic. Count accesses instead.
inline void tick() {
    static thread_local unsigned accesses = 0;
    poll(++accesses);
}

}  // namespace mint::cancellation
