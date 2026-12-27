#include "mint/analysis/stack_balance.h"

#include <algorithm>
#include <array>
#include <deque>
#include <numeric>
#include <set>
#include <tuple>

#include "mint/ir/registers.h"

namespace mint {
namespace {

constexpr u64 kFloor = ~u64{0};  // A register of its own: the stack pointer before the arguments of the next call.
constexpr std::array<u64, 4> kSaved{x86::kRbx, x86::kRbp, x86::kRsi, x86::kRdi};
constexpr size_t kMaxWork = 4000000, kMaxSums = 20000;

using Terms = std::vector<std::pair<u32, i32>>;

Terms combined(const Terms& a, const Terms& b, i32 factor) {
    Terms result;
    auto left = a.begin(), right = b.begin();
    while (left != a.end() || right != b.end()) {
        if (right == b.end() || (left != a.end() && left->first < right->first)) { result.push_back(*left++); continue; }
        const i32 value = right->second * factor + (left != a.end() && left->first == right->first ? (left++)->second : 0);
        if (value != 0) result.push_back({right->first, value});
        ++right;
    }
    return result;
}

/// A place on the stack: a distance to its base, and what unknown callees have taken off on the way.
struct Place {
    Address base = kNoAddress;  // The instruction that rounds the stack pointer. None for the one at entry.
    i64 distance = 0;
    Terms terms;
    bool operator==(const Place& other) const { return base == other.base && distance == other.distance && terms == other.terms; }
    bool operator<(const Place& other) const { return std::tie(distance, base, terms) < std::tie(other.distance, other.base, other.terms); }
};
/// The places behind the calls of one function start with the same callees, so a look at the length saves most of the work.
struct ShortFirst {
    bool operator()(const Terms& a, const Terms& b) const { return a.size() != b.size() ? a.size() < b.size() : a < b; }
};
using Words = std::map<Place, u8>;  // What a block has put on the stack, see Unknown::structure.

/// What a register holds: a place, the word that was read there, or what the caller had in a register.
struct Content {
    enum class Kind : u8 { kPlace, kWord, kCaller } kind = Kind::kPlace;
    Place place;  // For kCaller its distance is the register.
    bool operator==(const Content& other) const { return kind == other.kind && place == other.place; }
};
using Contents = std::map<u64, Content>;

}  // namespace

class StackWalk {
public:
    StackWalk(const IrFunction& function, bool either, StackBalance* balance)
        : f_(function), either_(either), out_(*balance), in_(function.blocks.size()), reached_(function.blocks.size(), 0) {}

    void run(const CalleeStacks& callees) {
        std::map<std::pair<bool, Address>, u32> numbers;
        for (const IrInsn& insn : f_.insns) {
            if (insn.op != MintOp::kCall && insn.op != MintOp::kCallInd) continue;
            const CalleeStack callee = insn.op == MintOp::kCall && insn.a.isConstant() ? callees(insn.a.offset) : CalleeStack{};
            if (callee.removal.exact()) { known_[insn.address] = callee.removal.least; continue; }
            const bool named = callee.callee != kNoAddress;
            const auto [found, added] = numbers.emplace(std::make_pair(named, named ? callee.callee : insn.address), static_cast<u32>(out_.unknown_.size()));
            if (added) out_.unknown_.push_back({named ? callee.callee : kNoAddress, named ? kNoAddress : insn.address, callee.removal});
            out_.calls_[insn.address] = found->second;
        }
        if (out_.unknown_.empty()) return;
        Contents entry;
        entry[x86::kRsp] = entry[kFloor] = {};
        for (const u64 name : kSaved) entry[name] = {Content::Kind::kCaller, {kNoAddress, static_cast<i64>(name), {}}};
        in_[0] = std::move(entry);
        reached_[0] = 1;
        const auto tooMuch = [&] {
            if (steps_ > kMaxWork) out_.whole_ = out_.fits_ = false;
            return !out_.whole_;
        };
        std::deque<u32> work{0};
        while (!work.empty()) {
            const IrBlock& block = f_.blocks[work.front()];
            work.pop_front();
            const Contents end = pass(block);
            if (tooMuch()) return;
            for (const u32 next : block.successors) if (join(next, end)) work.push_back(next);
            // The unwinder decides what a landing pad starts with.
            for (const ExceptionCfgEdge& edge : block.exceptionSuccessors) if (join(edge.target, {})) work.push_back(edge.target);
        }
        mode_ = Mode::kSaves;
        for (const IrBlock& block : f_.blocks) if (reached_[block.id]) pass(block);
        mode_ = Mode::kRelations;
        for (const IrBlock& block : f_.blocks) {
            if (!reached_[block.id]) continue;
            const Contents end = pass(block);
            if (tooMuch()) return;
            const auto top = end.find(x86::kRsp);
            if (top == end.end()) continue;
            for (const u32 next : block.successors)
                if (const auto to = in_[next].find(x86::kRsp); to != in_[next].end()) relate(top->second.place, to->second.place);
        }
        out_.sums_.assign(sums_.begin(), sums_.end());
        out_.reads_.assign(reads_.begin(), reads_.end());
    }

private:
    enum class Mode : u8 { kFind, kSaves, kRelations };

    bool join(u32 id, const Contents& contents) {
        if (id >= in_.size()) return false;
        if (!reached_[id]) { reached_[id] = 1; in_[id] = contents; return true; }
        bool changed = false;
        for (auto it = in_[id].begin(); it != in_[id].end();) {
            const auto other = contents.find(it->first);
            // All ways have one stack pointer there, so one that looks different is a relation, not a change.
            const bool stays = other != contents.end() && (it->first == x86::kRsp ? other->second.place.base == it->second.place.base : other->second == it->second);
            if (!stays) changed = true;
            it = stays ? std::next(it) : in_[id].erase(it);
        }
        return changed;
    }

    /// Goes through a block. What it says about the callees is written down in the last mode only.
    Contents pass(const IrBlock& block) {
        Contents registers = in_[block.id], temps;
        Words words;
        Address stored = kNoAddress, lowered = kNoAddress, moved = kNoAddress;
        bool saves = false;
        const auto finish = [&] {
            // An instruction that lowers the stack pointer and writes nothing there makes room for something else than arguments.
            if (lowered != kNoAddress && (stored != lowered || saves)) setFloor(&registers);
            if (moved != kNoAddress && mode_ == Mode::kRelations) above(registers);
            lowered = moved = kNoAddress;
            saves = false;
        };
        const auto read = [&](const Varnode& node) -> const Content* {
            if (node.size != 4 || !(node.isTemp() || node.isRegister())) return nullptr;
            const Contents& from = node.isTemp() ? temps : registers;
            const auto found = from.find(node.offset);
            return found == from.end() ? nullptr : &found->second;
        };
        const auto place = [&](const Varnode& node) -> const Place* {
            const Content* content = read(node);
            return content != nullptr && content->kind == Content::Kind::kPlace ? &content->place : nullptr;
        };
        for (u32 at = block.firstInsn; at < block.firstInsn + block.insnCount && steps_ <= kMaxWork; ++at) {
            const IrInsn& insn = f_.insns[at];
            ++steps_;
            if (moved != kNoAddress && moved != insn.address) finish();
            if (insn.op == MintOp::kIntrinsic) { registers.clear(); temps.clear(); continue; }
            if (insn.op == MintOp::kCall || insn.op == MintOp::kCallInd) { call(block, at, words, &registers); continue; }
            if (insn.op == MintOp::kReturn) {
                if (mode_ == Mode::kRelations) returned(read(insn.a), registers);
                continue;
            }
            if (insn.op == MintOp::kStore) {
                const Place* to = place(insn.a);
                const auto top = registers.find(x86::kRsp);
                if (to != nullptr && top != registers.end() && *to == top->second.place) stored = insn.address;
                const Content* value = read(insn.b);
                if (value != nullptr && value->kind == Content::Kind::kPlace) depends(value->place);
                if (to != nullptr) words[*to] = static_cast<u8>(value == nullptr ? !insn.b.isConstant() : value->kind == Content::Kind::kPlace ? 2 : value->kind == Content::Kind::kWord);
                saves = value != nullptr && value->kind == Content::Kind::kCaller;
                if (mode_ == Mode::kSaves && to != nullptr && saves) {
                    const auto [save, added] = saves_.emplace(static_cast<u64>(value->place.distance), *to);
                    if (!added && !(save->second == *to)) ambiguous_.push_back(save->first);
                }
                continue;
            }
            if (!insn.dest.valid()) continue;
            Content value;
            bool known = false;
            if (insn.op == MintOp::kCopy) {
                if (const Content* from = read(insn.a)) { value = *from; known = true; }
            } else if (insn.op == MintOp::kAdd || insn.op == MintOp::kSub) {
                const bool swapped = insn.op == MintOp::kAdd && insn.a.isConstant();
                const Varnode& by = swapped ? insn.a : insn.b;
                const Place* from = by.isConstant() && by.size == 4 ? place(swapped ? insn.b : insn.a) : nullptr;
                if (from != nullptr) {
                    value.place = *from;
                    const i64 distance = static_cast<i32>(static_cast<u32>(by.offset));
                    value.place.distance += insn.op == MintOp::kAdd ? distance : -distance;
                    known = value.place.distance > -(i64{1} << 31) && value.place.distance < i64{1} << 31;
                }
            } else if (insn.op == MintOp::kAnd && insn.b.isConstant() && place(insn.a) != nullptr) {
                const u32 rest = ~static_cast<u32>(insn.b.offset);
                known = (rest & (rest + 1)) == 0 && rest < 4096;
                value.place.base = insn.address;
            } else if (insn.op == MintOp::kLoad) {
                if (const Place* from = place(insn.a)) {
                    value.kind = Content::Kind::kWord;
                    value.place = *from;
                    known = true;
                    // What this block has put there itself is there, wherever that is.
                    if (words.count(*from) == 0 && used(block, at)) depends(*from);
                }
            }
            if (!insn.dest.isTemp() && !insn.dest.isRegister()) continue;
            Contents& into = insn.dest.isTemp() ? temps : registers;
            if (insn.dest.isTemp()) into.erase(insn.dest.offset);
            else for (auto it = into.lower_bound(insn.dest.offset & ~u64{7}); it != into.end() && it->first < insn.dest.offset + insn.dest.size;) it = into.erase(it);
            const bool top = insn.dest == Varnode::reg(x86::kRsp, 4);
            if (!known || insn.dest.size != 4 || (top && value.kind != Content::Kind::kPlace)) continue;
            Content& now = into[insn.dest.offset] = std::move(value);
            if (!top) continue;
            const auto floor = registers.find(kFloor);
            const bool lower = floor != registers.end() && floor->second.place.base == now.place.base && now.place.distance < floor->second.place.distance;
            if (lower) lowered = insn.address;
            else setFloor(&registers);
            moved = insn.address;
        }
        // The return address goes last.
        if (block.insnCount == 0 || f_.insns[block.firstInsn + block.insnCount - 1].op != MintOp::kReturn) finish();
        return registers;
    }

    static void setFloor(Contents* registers) {
        const auto top = registers->find(x86::kRsp);
        if (top == registers->end()) registers->erase(kFloor);
        else (*registers)[kFloor] = top->second;
    }

    /// Something that the function sees depends on what the callees in front of this place have taken.
    void depends(const Place& place) {
        if (mode_ == Mode::kRelations && !place.terms.empty()) reads_.insert(place.terms.front().second > 0 ? place.terms : combined({}, place.terms, -1));
    }

    void call(const IrBlock& block, u32 at, const Words& words, Contents* registers) {
        const IrInsn& insn = f_.insns[at];
        for (const u64 name : {x86::kRax, x86::kRcx, x86::kRdx})
            if (const auto held = registers->find(name); held != registers->end() && held->second.kind == Content::Kind::kPlace) depends(held->second.place);
        const auto floor = registers->find(kFloor);
        const Content before = floor == registers->end() ? Content{Content::Kind::kWord, {}} : floor->second;
        for (auto it = registers->begin(); it != registers->end();)
            it = it->first == x86::kRsp || std::count(kSaved.begin(), kSaved.end(), it->first) != 0 ? std::next(it) : registers->erase(it);
        const auto top = registers->find(x86::kRsp);
        const auto known = known_.find(insn.address);
        const u32 number = known == known_.end() ? out_.calls_.at(insn.address) : 0;
        if (known == known_.end() && mode_ == Mode::kRelations && likely_.insert(number).second) {
            const i64 pushed = top != registers->end() && before.kind == Content::Kind::kPlace && before.place.base == top->second.place.base &&
                               before.place.terms == top->second.place.terms ? before.place.distance - top->second.place.distance : 0;
            out_.unknown_[number].likely = likely(block, at, static_cast<u32>(std::max<i64>(pushed, 0)));
        }
        if (known == known_.end() && mode_ == Mode::kRelations) {
            const auto first = top == registers->end() ? words.end() : words.find(top->second.place);
            u8& structure = out_.unknown_[number].structure;  // It is one at every call.
            structure = std::min(structure, first == words.end() ? u8{1} : first->second);
        }
        if (top == registers->end()) return;
        if (known != known_.end()) top->second.place.distance += known->second;
        else top->second.place.terms = combined(top->second.place.terms, {{number, 1}}, 1);
        steps_ += top->second.place.terms.size();
        setFloor(registers);
        if (mode_ == Mode::kRelations) above(*registers);
    }

    /// What the code right behind a call does to the stack pointer: a caller that cleans up raises it, and one that
    /// goes on with a frame of a fixed size lowers it by what the callee has taken.
    u32 likely(const IrBlock& block, u32 at, u32 pushed) const {
        for (u32 next = at + 1; next < block.firstInsn + block.insnCount; ++next) {
            const IrInsn& insn = f_.insns[next];
            if (insn.op == MintOp::kCall || insn.op == MintOp::kCallInd || insn.op == MintOp::kReturn) break;
            if ((insn.op != MintOp::kAdd && insn.op != MintOp::kSub) || insn.a != Varnode::reg(x86::kRsp, 4) || !insn.b.isConstant() || insn.b.size != 4) continue;
            const i64 up = i64{static_cast<i32>(static_cast<u32>(insn.b.offset))} * (insn.op == MintOp::kAdd ? 1 : -1);
            bool moves = false, writes = false, more = false;
            u32 after = next + 1;
            for (; after < block.firstInsn + block.insnCount && f_.insns[after].address == insn.address; ++after) {
                moves |= f_.insns[after].dest == Varnode::reg(x86::kRsp, 4);
                writes |= f_.insns[after].op == MintOp::kStore;
            }
            if (!moves && insn.dest != Varnode::reg(x86::kRsp, 4)) continue;  // Only an address.
            if (writes) break;
            if (up > 0) return 0;
            // A gap in front of the arguments of the next call keeps the stack aligned.
            for (; after < block.firstInsn + block.insnCount && f_.insns[after].op != MintOp::kCall && f_.insns[after].op != MintOp::kCallInd; ++after)
                more |= f_.insns[after].dest == Varnode::reg(x86::kRsp, 4);
            if (!more && pushed == 0 && up % 4 == 0 && (either_ || up == -4)) return static_cast<u32>(-up);
            break;
        }
        return either_ ? pushed : 0;
    }

    /// False when the function does not read a loaded value again before the end of its block.
    bool used(const IrBlock& block, u32 at) const {
        Varnode held = f_.insns[at].dest;
        for (u32 next = at + 1; next < block.firstInsn + block.insnCount; ++next) {
            const IrInsn& insn = f_.insns[next];
            const auto reads = [&](const Varnode& node) { return node.isTemp() == held.isTemp() && node.isRegister() == held.isRegister() && node.offset == held.offset; };
            if (insn.op == MintOp::kCopy && reads(insn.a) && held.isTemp() && insn.dest.isRegister()) { held = insn.dest; continue; }
            if (reads(insn.a) || reads(insn.b) || reads(insn.c)) return true;
            if (held.isRegister() && (insn.op == MintOp::kCall || insn.op == MintOp::kCallInd || (insn.dest.isRegister() && insn.dest.offset == held.offset && insn.dest.size >= 4)))
                return std::count(kSaved.begin(), kSaved.end(), held.offset) != 0 && insn.dest.offset != held.offset;
        }
        return held.isRegister() && held.offset != x86::kRcx && held.offset != x86::kRdx;
    }

    void returned(const Content* target, const Contents& registers) {
        if (target != nullptr && target->kind == Content::Kind::kWord) relate(target->place, {});
        for (const u64 name : kSaved) {
            const auto held = registers.find(name);
            const auto save = saves_.find(name);
            if (held != registers.end() && held->second.kind == Content::Kind::kWord && save != saves_.end() &&
                std::count(ambiguous_.begin(), ambiguous_.end(), name) == 0) relate(held->second.place, save->second);
        }
    }

    /// The two places are the same. With `atMost` the first one is not above the second one.
    void relate(const Place& a, const Place& b, bool atMost = false) {
        if (a.base != b.base) return;
        Terms terms = combined(a.terms, b.terms, -1);
        i64 most = b.distance - a.distance, least = atMost ? -StackBalance::kFar : most;
        if (terms.empty()) { out_.fits_ = out_.fits_ && least <= 0 && most >= 0; return; }
        if (terms.front().second < 0) {
            terms = combined({}, terms, -1);
            std::swap(least, most);
            least = -least; most = -most;
        }
        if (sums_.size() >= kMaxSums) return;
        StackBalance::Range& range = sums_[std::move(terms)];
        range.least = std::max(range.least, least);
        range.most = std::min(range.most, most);
    }

    /// Whatever lies below the stack pointer is lost. So it stays below the return address, and below a saved register
    /// as long as the function uses that one itself.
    void above(const Contents& registers) {
        const auto top = registers.find(x86::kRsp);
        if (top == registers.end()) return;
        relate(top->second.place, {}, true);
        for (const auto& [name, place] : saves_) {
            const auto held = registers.find(name);
            if ((held == registers.end() || held->second.kind == Content::Kind::kPlace) && std::count(ambiguous_.begin(), ambiguous_.end(), name) == 0)
                relate(top->second.place, place, true);
        }
    }

    const IrFunction& f_;
    const bool either_;
    StackBalance& out_;
    Mode mode_ = Mode::kFind;
    size_t steps_ = 0;
    std::vector<Contents> in_;  // By block.
    std::vector<u8> reached_;
    std::map<u64, Place> saves_;  // Where the registers of the caller are put.
    std::vector<u64> ambiguous_;
    std::map<Address, u32> known_;  // By call: the bytes that a known callee takes.
    std::set<u32> likely_;
    std::map<Terms, StackBalance::Range, ShortFirst> sums_;
    std::set<Terms, ShortFirst> reads_;
};

bool StackRemoval::narrow(const StackRemoval& other) {
    const StackRemoval both{std::max(least, other.least), std::min(most, other.most)};
    if (both.least > both.most) return false;
    *this = both;
    return true;
}

StackBalance::StackBalance(const IrFunction& function, const CalleeStacks& callees, bool either) : either_(either) {
    if (function.arch == Arch::kX86_32 && !function.blocks.empty()) StackWalk(function, either, this).run(callees);
    uses_.resize(unknown_.size());
    for (u32 n = 0; n < sums_.size(); ++n) for (const auto& term : sums_[n].first) uses_[term.first].push_back(n);
}

const StackBalance::Unknown* StackBalance::calledAt(Address site) const {
    const auto found = calls_.find(site);
    return found == calls_.end() ? nullptr : &unknown_[found->second];
}

void StackBalance::limit(Address target, const StackRemoval& removal) {
    for (Unknown& unknown : unknown_) if (unknown.target == target && target != kNoAddress) unknown.removal.narrow(removal);
}

bool StackBalance::narrow() {
    std::deque<u32> all;
    for (u32 n = 0; n < unknown_.size(); ++n) { all.push_back(n); unknown_[n].read = !whole_; }
    const bool fits = fits_ && settle(std::move(all));
    std::set<Terms, ShortFirst> known;
    if (fits) {
        for (Unknown& unknown : unknown_) unknown.proven = unknown.removal.exact();
        // A sum that is known settles a place, although nobody knows the parts.
        for (const auto& [terms, range] : sums_) if (range.least == range.most) known.insert(open(terms));
    }
    for (const Terms& terms : reads_) {
        const Terms left = open(terms);
        if (known.count(left) == 0) for (const auto& term : left) unknown_[term.first].read = true;
    }
    return fits;
}

StackBalance::Terms StackBalance::open(const Terms& terms) const {
    Terms left;
    for (const auto& term : terms) if (!unknown_[term.first].proven) left.push_back(term);
    return left.empty() || left.front().second > 0 ? left : combined({}, left, -1);
}

bool StackBalance::settle(std::deque<u32> changed) {
    std::vector<StackRemoval> now;
    for (const Unknown& unknown : unknown_) now.push_back(unknown.removal);
    std::vector<u8> waits(unknown_.size(), 0);
    for (const u32 n : changed) waits[n] = 1;
    for (size_t work = 0; !changed.empty() && work < kMaxWork;) {
        const u32 callee = changed.front();
        changed.pop_front();
        waits[callee] = 0;
        for (const u32 use : uses_[callee]) {
            const auto& [terms, range] = sums_[use];
            work += terms.size();
            i64 low = 0, high = 0;
            for (const auto& [n, factor] : terms) {
                low += i64{factor} * (factor > 0 ? now[n].least : now[n].most);
                high += i64{factor} * (factor > 0 ? now[n].most : now[n].least);
            }
            if (low > range.most || high < range.least) return false;
            for (const auto& [n, factor] : terms) {
                // What the others leave for this one, in whole words.
                StackRemoval& removal = now[n];
                const i64 own = i64{factor} * (factor > 0 ? removal.least : removal.most), ownHigh = i64{factor} * (factor > 0 ? removal.most : removal.least);
                i64 from = range.least - (high - ownHigh), to = range.most - (low - own);
                if (factor < 0) { std::swap(from, to); from = -from; to = -to; }
                const i64 word = 4 * std::abs(i64{factor});
                const i64 first = std::max<i64>(removal.least, from <= 0 ? 0 : (from + word - 1) / word * 4);
                const i64 last = std::min<i64>(removal.most, to < 0 ? -1 : to / word * 4);
                if (first > last) return false;
                if (first == removal.least && last == removal.most) continue;
                removal = {static_cast<u32>(first), static_cast<u32>(last)};
                low += i64{factor} * (factor > 0 ? removal.least : removal.most) - own;
                high += i64{factor} * (factor > 0 ? removal.most : removal.least) - ownHigh;
                if (waits[n] == 0) { waits[n] = 1; changed.push_back(n); }
            }
        }
    }
    for (size_t n = 0; n < now.size(); ++n) unknown_[n].removal = now[n];
    return true;
}

void StackBalance::assume() {
    std::vector<u32> order(unknown_.size());
    std::iota(order.begin(), order.end(), 0);
    if (!either_) {
        // The caller cleans up there, and what is left over are addresses of returned structures. Those that hardly get one come first.
        std::stable_sort(order.begin(), order.end(), [&](u32 a, u32 b) { return unknown_[a].structure < unknown_[b].structure; });
        std::vector<Unknown> before = unknown_;
        for (Unknown& unknown : unknown_) unknown.removal.narrow({0, 4});
        if (!settle({order.begin(), order.end()})) unknown_ = std::move(before);
    }
    const std::vector<Unknown> bounds = unknown_;
    for (const u32 n : order) {
        const StackRemoval before = unknown_[n].removal;
        if (before.exact()) continue;
        for (const u32 bytes : {unknown_[n].likely, before.least}) {
            if (bytes < before.least || bytes > before.most) continue;
            unknown_[n].removal = {bytes, bytes};
            if (settle({n})) break;
            unknown_[n].removal = before;
        }
    }
    if (either_) return;
    const auto takes = [&](u32 n, bool any) { return !bounds[n].removal.exact() && unknown_[n].removal.exact() && (unknown_[n].removal.least != 0) == any; };
    for (const auto& [terms, range] : sums_)
        for (const auto& [taker, factor] : terms) if (takes(taker, true))
            for (const auto& [other, own] : terms)
                if (takes(other, false) && factor == own && unknown_[other].structure >= unknown_[taker].structure) unknown_[taker].guessed = unknown_[other].guessed = true;
}

}  // namespace mint
