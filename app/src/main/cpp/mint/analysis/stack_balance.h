#pragma once

#include <deque>
#include <functional>
#include <map>
#include <utility>
#include <vector>

#include "mint/ir/ir_function.h"

// A call of a 32-bit x86 function does not say whether the callee takes its arguments off the stack, as
// WinAPI functions do, and on Linux those that return a structure. The code around the call can show it: all
// ways to a place have the same stack pointer there, a function returns with the one that it was entered
// with, and it takes the registers of its caller from the words where it has put them.
namespace mint {

/// The bytes that a callee takes off the stack lie between these bounds. They are whole words.
struct StackRemoval {
    static constexpr u32 kAny = 0x7ffffffc;
    u32 least = 0, most = kAny;
    static StackRemoval of(u32 bytes) { return {bytes, bytes}; }
    bool exact() const { return least == most; }
    /// Keeps what both allow. False, and no change, when that is nothing.
    bool narrow(const StackRemoval& other);
};

/// The callee at an address, and what is known about it without a look at the stack around its calls. Two
/// addresses can stand for one callee.
struct CalleeStack {
    Address callee = kNoAddress;
    StackRemoval removal;
    u8 room = 0;  ///< See Function::stackRoom.
};
using CalleeStacks = std::function<CalleeStack(Address target)>;

/// What the code of one function says about the callees whose removal is not known. The function is the one that
/// lifting gives: without addCalleeCleanup(), and before its registers are normalized.
class StackBalance {
public:
    /// On Windows `either` side of a call can clean up. Elsewhere the caller does, except for the address of a
    /// structure that is returned.
    StackBalance(const IrFunction& function, const CalleeStacks& callees, bool either);

    struct Unknown {
        /// One of them: the callee, or the address of a call through a pointer, which stands for itself.
        Address target = kNoAddress, site = kNoAddress;
        StackRemoval removal;
        /// The most likely number: what is on the stack for the first call, or nothing when the caller cleans up.
        u32 likely = 0;
        /// How much the first word for it looks like the address of a structure that it returns: 0 for a number, 1 for a
        /// word that nobody knows, 2 for a place on the stack.
        u8 structure = 2;
        /// The code leaves no other number.
        bool proven = false;
        /// Outside of Windows somebody takes the address of a structure, and nothing says that it is not another callee.
        bool guessed = false;
        /// A value that the function reads from the stack depends on a number that is not proven.
        bool read = false;
    };
    const std::vector<Unknown>& unknown() const { return unknown_; }
    /// The callee of the call at this address, or null when its removal was known from the start.
    const Unknown* calledAt(Address site) const;

    /// Adds what is known about a callee by now.
    void limit(Address target, const StackRemoval& removal);
    /// Narrows the bounds of every unknown callee by what the code says. False when no numbers fit. Then the
    /// function does something else with its stack, and nothing is proven.
    bool narrow();
    /// Takes the likely number for one callee after the other where the bounds still leave a choice.
    void assume();

private:
    friend class StackWalk;
    /// Unknown callees, each with a factor, in the order of their numbers. The first factor is above zero.
    using Terms = std::vector<std::pair<u32, i32>>;
    static constexpr i64 kFar = i64{1} << 40;
    struct Range { i64 least = -kFar, most = kFar; };
    /// Narrows by the sums with these callees, and by what follows from that.
    bool settle(std::deque<u32> changed);
    Terms open(const Terms& terms) const;

    bool either_;
    std::vector<Unknown> unknown_;
    std::map<Address, u32> calls_;        // By the address of the call.
    std::vector<std::pair<Terms, Range>> sums_;
    std::vector<std::vector<u32>> uses_;  // By callee: the sums with it.
    std::vector<Terms> reads_;            // What the places of loaded values depend on.
    bool whole_ = true;  // False when the function is too long to look at. Then nothing is proven, and everything can depend on it.
    bool fits_ = true;
};

}  // namespace mint
