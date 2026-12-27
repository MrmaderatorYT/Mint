// Random programs whose pointers have declared types. Objects contain other objects, begin with
// the fields of another type, or have a part that depends on a tag. The program text never touches
// a pointer in a way that its type does not explain, so a recovered layout can be compared with
// the types of all objects that reach the pointer:
//   - every field of a layout is a field of all these types, at the same distance and of the same
//     kind, or bytes that the program really touches as a part of a field or together with a
//     neighbour;
//   - layouts are contradicted only where a part of the object depends on a tag, and always when
//     two ways of one branch see that part differently;
//   - what a function shows about an argument or its result, and what all its callers show, arrives.
// The types of all pointers come from a fixed point over the whole program that shares no code
// with the analysis.
//
// Usage: mint_layout_propagation_oracle [programs per ABI] [seed] [ABI]
// MINT_ORACLE_TEXT=1 prints the SSA form of a program that fails.
#include "analysis_equality.h"
#include "layout_fixture.h"
#include <atomic>
#include <iostream>
#include <mutex>
#include <optional>
#include <random>
#include <set>
#include <thread>
#include <tuple>
using namespace mint;
using namespace mint::fixture;
namespace {

using Random = std::mt19937_64;
unsigned pick(Random& random, size_t count) { return static_cast<unsigned>(random() % count); }

// ---- Types ----

using Key = std::pair<i64, u8>;  // Offset and width.
using Keys = std::set<Key>;
enum class Kind : u8 { kNumber, kFraction, kPointer };
// A pointer that stands `shift` bytes behind the start of an object.
struct View {
    unsigned type = 0; i64 shift = 0;
    bool operator<(const View& o) const { return std::tie(type, shift) < std::tie(o.type, o.shift); }
    bool operator==(const View& o) const { return type == o.type && shift == o.shift; }
};
using Views = std::set<View>;
struct Member { Kind kind = Kind::kNumber; View target; bool operator==(const Member& o) const { return kind == o.kind && (kind != Kind::kPointer || target == o.target); } };
using Members = std::map<Key, Member>;
struct Type {
    Members members;                               // Those of the objects inside as well.
    std::vector<std::pair<i64, unsigned>> inside;  // Objects of other types in it, at every depth.
    std::vector<Members> variants;                 // A tag says which one is there.
    i64 size = 0;
    Keys loose;                                    // Parts of a field and neighbours that the program touches at once.
};
i64 aligned(i64 at, i64 to) { return (at + to - 1) / to * to; }
Keys moved(const Keys& keys, i64 by) { Keys out; for (const Key& key : keys) out.insert({key.first + by, key.second}); return out; }
Views moved(const Views& views, i64 by) { Views out; for (const View& view : views) out.insert({view.type, view.shift + by}); return out; }

struct Types {
    std::vector<Type> all;
    Types(u8 w, size_t count, Random& random) : all(count) {
        for (unsigned index = 0; index < count; ++index) {
            Type& type = all[index];
            i64 at = 0;
            std::vector<unsigned> earlier;
            for (unsigned n = 0; n < index; ++n) if (all[n].variants.empty() && all[n].members.size() < 16) earlier.push_back(n);
            const auto contain = [&](unsigned other, i64 offset) {
                for (const auto& member : all[other].members) type.members[{member.first.first + offset, member.first.second}] = member.second;
                type.inside.push_back({offset, other});
                for (const auto& deeper : all[other].inside) type.inside.push_back({offset + deeper.first, deeper.second});
                at = offset + all[other].size;
            };
            if (!earlier.empty() && pick(random, 3) == 0) contain(earlier[pick(random, earlier.size())], 0);
            for (unsigned n = 2 + pick(random, 4); n > 0; --n) {
                if (!earlier.empty() && pick(random, 5) == 0) { contain(earlier[pick(random, earlier.size())], aligned(at, 8)); continue; }
                const Kind kind = pick(random, 3) == 0 ? Kind::kPointer : pick(random, 5) == 0 ? Kind::kFraction : Kind::kNumber;
                const u8 width = kind == Kind::kPointer ? w : static_cast<u8>(kind == Kind::kFraction ? 4 << pick(random, 2) : 1 << pick(random, w == 8 ? 4 : 3));
                at = aligned(at + (pick(random, 6) ? 0 : w), width);
                type.members[{at, width}] = {kind, kind == Kind::kPointer ? View{pick(random, count), pick(random, 5) ? 0 : static_cast<i64>(w) * (1 + pick(random, 2))} : View{}};
                at += width;
            }
            if (pick(random, 3) == 0) {
                at = aligned(at, 8);
                const u8 half = static_cast<u8>(w / 2);
                type.variants = {{{{at, w}, {Kind::kPointer, {pick(random, count), 0}}}}, {{{at, half}, {}}, {{at + half, half}, {}}}, {{{at, 8}, {Kind::kFraction, {}}}}};
                type.variants.erase(type.variants.begin() + pick(random, 3));
                at += 8;
            }
            type.size = aligned(at, 8);
        }
    }
    bool variant(const Views& views) const { return std::any_of(views.begin(), views.end(), [&](const View& view) { return !all[view.type].variants.empty(); }); }
    // Fields that all these objects have, seen from the pointer.
    Members common(const Views& views) const {
        Members out;
        bool first = true;
        for (const View& view : views) {
            Members here;
            for (const auto& member : all[view.type].members) here[{member.first.first - view.shift, member.first.second}] = member.second;
            if (first) out = std::move(here);
            else for (auto it = out.begin(); it != out.end();) { const auto other = here.find(it->first); if (other != here.end() && other->second == it->second) ++it; else it = out.erase(it); }
            first = false;
        }
        return out;
    }
    // How far a pointer can move to stand where `target` asks for, whichever object it has.
    std::vector<i64> ways(const Views& from, const View& target) const {
        std::set<i64> out;
        bool first = true;
        for (const View& view : from) {
            std::set<i64> here;
            if (view.type == target.type) here.insert(target.shift - view.shift);
            for (const auto& part : all[view.type].inside) if (part.second == target.type) here.insert(part.first + target.shift - view.shift);
            if (first) out = here;
            else for (auto it = out.begin(); it != out.end();) it = here.count(*it) ? std::next(it) : out.erase(it);
            first = false;
        }
        return {out.begin(), out.end()};
    }
    // The program touches a part of this field alone.
    bool divided(const View& view, const Key& key) const {
        const auto& loose = all[view.type].loose;
        return std::any_of(loose.begin(), loose.end(), [&](const Key& part) { return part.second < key.second && part.first >= key.first + view.shift && part.first + part.second <= key.first + view.shift + key.second; });
    }
    // What the program does to an object it does to the object around it.
    void settle() {
        for (Type& type : all) for (const auto& part : type.inside) for (const Key& key : all[part.second].loose) type.loose.insert({key.first + part.first, key.second});
    }
};

// ---- Program text ----

// What the text says about one pointer value.
struct Base {
    enum class From : u8 { kParameter, kResult, kNew, kOther };
    From from = From::kOther;
    unsigned index = 0;  // Position of the parameter, or number of the call.
    Views views;
    Keys shown, always;  // Fields the function reaches through it, and those on every way.
    Keys caught;         // Those that a handler for an exception reaches. No other way leads there.
    unsigned forks = 0;  // Branches whose ways see different variants.
    // One of two pointers. It could run through an array, so a place in front of it is another object.
    bool several = false;
    bool leads(i64 shift) const { return !several || shift >= 0; }
};
struct Passed { int base = -1; i64 shift = 0; bool caught = false; };  // No base: a number, or null. Caught: returned by a handler.
struct Call { Address at = 0; Address copies = 0; unsigned target = 0; std::vector<Passed> arguments; bool untouched = false; };  // Untouched: the arguments of the function itself.
struct Origin { enum class From : u8 { kParameter, kResult, kViews, kStores }; From from; unsigned index = 0; Views views; std::vector<Address> stores; };
struct Function {
    Address entry = 0;
    std::vector<std::optional<View>> parameters;
    std::optional<View> result;
    std::vector<Base> bases;
    std::vector<Call> calls;
    std::vector<Passed> results;       // Returned pointers.
    std::optional<unsigned> tail;      // Call that returns in place of this function.
    std::optional<unsigned> relay;     // Does nothing but hand its arguments on to this function, by a jump or by a call.
    bool jumps = false;
    std::map<Address, Origin> origins; // Where pointers come from, by the instruction that makes them.
};
struct World { const Abi& abi; Types types; std::vector<Function> functions; Program program; };

class Author {
public:
    Author(World* world, Function* self, Random* random) : world_(*world), self_(*self), random_(*random), f(world->abi, self->entry), w_(world->abi.width) {
        for (unsigned& weight : weights_) if (chance(5) < 2) weight = 0;
    }
    std::shared_ptr<const SsaFunction> write(unsigned count) {
        if (self_.relay) return relay();
        for (unsigned n = 0; n < self_.parameters.size(); ++n) {
            // Code without optimization fetches an argument again and again, some of them for nothing.
            if (chance(4) == 0) { f.parameter(n); if (self_.parameters[n]) self_.origins[f.last()] = {Origin::From::kParameter, n, {}, {}}; }
            const Varnode value = f.parameter(n);
            if (!self_.parameters[n]) continue;
            self_.origins[f.last()] = {Origin::From::kParameter, n, {}, {}};
            pointers_.push_back(known(value, {*self_.parameters[n]}, Base::From::kParameter, n));
        }
        std::vector<unsigned> others;
        for (unsigned n = later(); n < world_.functions.size(); ++n) if (world_.functions[n].result == self_.result) others.push_back(n);
        // 32-bit x86 would need room for the arguments of the other function.
        const bool last = self_.result && world_.abi.arch != Arch::kX86_32 && !others.empty() && chance(3) == 0;
        if (last) f.keepLink();
        for (const unsigned n : {0u, 1u}) if (weights_[n ? 3 : 4]) f.keep(held(n), 6 + n);
        statements(count);
        if (chance(3) == 0) guarded();
        if (!self_.result) return f.finish();
        if (chance(3) == 0) f.leaveWith([&] {
            const size_t mark = pointers_.size();
            const Varnode value = chance(2) ? f.constant(0) : give();
            forget(mark); return value; });
        if (last) {
            call(others[chance(others.size())], true);
            self_.tail = static_cast<unsigned>(self_.calls.size() - 1);
            return f.finish(false);
        }
        f.give(give());
        return f.finish();
    }

private:
    struct Pointer { Varnode value; unsigned base = 0; i64 shift = 0; int slot = -1; Address stored = 0; bool maybe = false; };  // Maybe: null on some way.
    World& world_; Function& self_; Random& random_; Body f; const u8 w_;
    std::vector<Pointer> pointers_;
    unsigned depth_ = 0, slots_ = 0;
    bool walking_ = false, spared_ = false;  // Spared: another way through the function avoids this code.
    bool handling_ = false;
    unsigned weights_[10] = {8, 3, 5, 3, 2, 3, 3, 2, 3, 1};

    unsigned chance(size_t count) { return pick(random_, count); }
    Varnode held(unsigned n) const { return f.reg(world_.abi.saved[n]); }  // Survives calls.
    unsigned later() const { return static_cast<unsigned>(&self_ - world_.functions.data()) + 1; }
    Views views(const Pointer& p) const { return moved(self_.bases[p.base].views, p.shift); }
    Members reach(const Pointer& p) const { return world_.types.common(views(p)); }
    Pointer known(Varnode value, Views views, Base::From from = Base::From::kOther, unsigned index = 0) { self_.bases.push_back({from, index, std::move(views), {}, {}, {}, 0}); return {value, static_cast<unsigned>(self_.bases.size() - 1)}; }
    Pointer loaded(Varnode address, const View& view) { const Varnode value = f.load(address); self_.origins[f.last()] = {Origin::From::kViews, 0, {view}, {}}; return known(value, {view}); }
    Pointer global(unsigned type) { return loaded(f.constant(kGlobal + type * w_), {type, 0}); }
    Pointer move(const Pointer& p, i64 by) { return by ? Pointer{f.plus(p.value, by), p.base, p.shift + by, -1, 0, p.maybe} : p; }
    void forget(size_t mark) { pointers_.erase(pointers_.begin() + static_cast<std::ptrdiff_t>(mark), pointers_.end()); }
    // One that was put aside comes back from its stack slot.
    Pointer fetch(const Pointer& p) {
        if (p.slot < 0) return p;
        const Varnode value = f.load(f.slot(static_cast<unsigned>(p.slot)));
        self_.origins[f.last()] = {Origin::From::kStores, 0, {}, {p.stored}};
        return {value, p.base, p.shift, -1, 0, p.maybe};
    }
    Pointer any() {
        if (pointers_.empty()) pointers_.push_back(global(chance(world_.types.all.size())));
        return fetch(pointers_[chance(pointers_.size())]);
    }
    Pointer want(const View& target) {
        std::vector<std::pair<Pointer, i64>> found;
        for (const Pointer& p : pointers_) for (const i64 by : world_.types.ways(views(p), target)) found.push_back({p, by});
        if (found.empty() || chance(6) == 0) return move(global(target.type), target.shift);
        const auto& one = found[chance(found.size())];
        return move(fetch(one.first), one.second);
    }
    Varnode give() { const Pointer p = want(*self_.result); self_.results.push_back({static_cast<int>(p.base), p.shift, handling_}); return p.value; }
    void show(const Pointer& p, const Key& key) {
        Base& base = self_.bases[p.base];
        (handling_ ? base.caught : base.shown).insert({key.first + p.shift, key.second});
        if (!depth_ && !p.maybe) base.always.insert({key.first + p.shift, key.second});
    }
    void loosen(const Pointer& p, const Key& key) { for (const View& view : views(p)) world_.types.all[view.type].loose.insert({key.first + view.shift, key.second}); }

    std::shared_ptr<const SsaFunction> relay() {
        const Function& to = world_.functions[*self_.relay];
        Call made;
        made.target = *self_.relay; made.untouched = true;
        for (unsigned n = 0; n < to.parameters.size(); ++n) {
            made.arguments.push_back({});
            if (!to.parameters[n]) continue;
            made.arguments.back().base = static_cast<int>(self_.bases.size());
            self_.bases.push_back({Base::From::kParameter, n, {*to.parameters[n]}, {}, {}, {}, 0});
        }
        if (self_.result && chance(3) == 0) f.leaveWith([&] { return f.constant(0); });
        if (self_.jumps) f.tail(to.entry); else f.invoke(to.entry, {});
        made.at = f.last();
        self_.calls.push_back(made);
        if (self_.jumps && self_.result) self_.tail = 0;
        return f.finish(!self_.jumps);
    }
    void statements(unsigned count) {
        for (; count > 0; --count) {
            unsigned total = 0, n = 0;
            for (const unsigned weight : weights_) total += weight;
            for (unsigned at = total ? chance(total) : 0; at >= weights_[n] && n < 9; ++n) at -= weights_[n];
            switch (n) {
                case 0: access(any()); break;
                case 1: neighbours(any()); break;
                case 2: {
                    // A function that calls itself on every way never returns.
                    const unsigned first = spared_ ? 0 : later(), size = static_cast<unsigned>(world_.functions.size());
                    if (first < size) call(first + chance(size - first), false);
                    break;
                }
                case 3: merge(); break;
                case 4: walk(); break;
                case 5: if (depth_ < 2) inner([&] { f.either([&] { spare([&] { side(); }); }, [&] { side(); }); }); break;
                case 6: variant(); break;
                case 7: create(); break;
                case 8: if (slots_ < 4) aside(any()); break;
                default: noise(any()); break;
            }
        }
    }
    void inner(const std::function<void()>& code) { ++depth_; code(); --depth_; }
    void spare(const std::function<void()>& code) { const bool before = spared_; spared_ = true; code(); spared_ = before; }
    void side() { const size_t mark = pointers_.size(); statements(1 + chance(2)); forget(mark); }
    void access(const Pointer& p) {
        const Members all = reach(p);
        if (all.empty()) return;
        const auto one = std::next(all.begin(), chance(all.size()));
        const i64 at = one->first.first;
        const u8 width = one->first.second, half = static_cast<u8>(width / 2);
        show(p, one->first);
        if (one->second.kind == Kind::kPointer) {
            if (chance(3) == 0) { const Pointer value = want(one->second.target); f.store(f.plus(p.value, at), value.value); return; }
            const Pointer next = loaded(f.plus(p.value, at), one->second.target);
            pointers_.push_back(next);
            if (chance(2)) access(next);
        } else if (one->second.kind == Kind::kFraction) {
            if (chance(3)) f.real(p.value, at, width); else f.read(p.value, at, width);
        } else switch (chance(width > 1 ? 8 : 6)) {
            case 0: f.read(p.value, at, width); break;
            case 1: f.write(p.value, at, width); break;
            case 2: f.zero(p.value, at, width); break;
            case 3: f.ratio(p.value, at, width); break;
            case 4: f.share(p.value, at, width); break;
            case 5: f.copyField(p.value, at, width); break;
            // A part is only touched where the whole field is read.
            case 6: f.read(p.value, at, width); f.read(p.value, at, half); loosen(p, {at, half}); break;
            default: f.read(p.value, at, width); f.mark(p.value, at + half, half, at + half); loosen(p, {at + half, half}); break;
        }
    }
    // Copies or clears two fields at once.
    void neighbours(const Pointer& p) {
        const Members all = reach(p);
        std::vector<Key> found;
        for (const auto& first : all) {
            const auto second = all.lower_bound({first.first.first + first.first.second, 0});
            if (second == all.end() || first.second.kind != Kind::kNumber || second->second.kind != Kind::kNumber || second->first.first != first.first.first + first.first.second) continue;
            const unsigned total = first.first.second + second->first.second;
            if (total <= w_ && !(total & (total - 1))) found.push_back({first.first.first, static_cast<u8>(total)});
        }
        if (found.empty()) return;
        const Key key = found[chance(found.size())];
        if (chance(2)) f.zero(p.value, key.first, key.second); else f.copyField(p.value, key.first, key.second);
        loosen(p, key);
    }
    // A call that can throw. The handler looks at some of the objects and ends the function.
    void guarded() {
        const auto handler = [&] {
            const size_t mark = pointers_.size();
            handling_ = true;
            inner([&] { for (unsigned n = 1 + chance(2); n > 0; --n) access(any()); });
            const Varnode value = !self_.result || chance(2) ? f.constant(0) : give();
            handling_ = false;
            forget(mark);
            f.leave(value);
        };
        const unsigned size = static_cast<unsigned>(world_.functions.size());
        if (later() < size && chance(3)) call(later() + chance(size - later()), false, handler);
        else f.guard(kLibrary, {any().value, f.constant(1)}, handler);
    }
    void call(unsigned target, bool last, const std::function<void()>& handler = {}) {
        const Function& to = world_.functions[target];
        Call made;
        made.target = target;
        std::vector<Varnode> values;
        for (const auto& parameter : to.parameters) {
            if (!parameter) { values.push_back(chance(2) ? f.constant(chance(100)) : f.computed(w_)); made.arguments.push_back({}); continue; }
            // Null, unless the function could return a pointer into that object: nobody goes on with one.
            if (!to.result && chance(6) == 0) { values.push_back(f.constant(0)); made.arguments.push_back({}); continue; }
            const Pointer p = want(*parameter);
            values.push_back(p.value); made.arguments.push_back({static_cast<int>(p.base), p.shift});
        }
        made.copies = f.last() + 2;
        if (handler) made.at = f.guard(to.entry, values, handler);
        else { if (last) f.leaveFor(to.entry, values); else f.invoke(to.entry, values); made.at = f.last(); }
        self_.calls.push_back(made);
        if (last || !to.result) return;
        const Varnode value = f.copy(f.reg(world_.abi.result));
        self_.origins[f.last()] = {Origin::From::kResult, static_cast<unsigned>(self_.calls.size() - 1), {}, {}};
        pointers_.push_back(known(value, {*to.result}, Base::From::kResult, static_cast<unsigned>(self_.calls.size() - 1)));
    }
    // Sets a register or a stack slot on two ways.
    Varnode joined(Varnode one, Varnode two, bool memory) {
        if (!memory) {
            f.either([&] { f.op(MintOp::kCopy, held(1), one); }, [&] { f.op(MintOp::kCopy, held(1), two); });
            return f.copy(held(1));
        }
        std::vector<Address> stores;
        f.either([&] { f.store(f.slot(5), one); stores.push_back(f.last()); }, [&] { f.store(f.slot(5), two); stores.push_back(f.last()); });
        const Varnode value = f.load(f.slot(5));
        self_.origins[f.last()] = {Origin::From::kStores, 0, {}, stores};
        return value;
    }
    // The pointer, or null on one way. In a register it still names the same object.
    void maybe(const Pointer& p) {
        const Varnode null = f.constant(0);
        const bool first = chance(2);
        const unsigned how = chance(3);
        Pointer again{f.temp(), p.base, p.shift, -1, 0, true};
        if (how == 0) f.choose(again.value, first ? null : p.value, first ? p.value : null);
        else again.value = joined(first ? null : p.value, first ? p.value : null, how == 2);
        pointers_.push_back(how == 2 ? known(again.value, views(p)) : again);
    }
    // A pointer that is one of two.
    void merge() {
        if (chance(3) == 0) { maybe(any()); return; }
        const Pointer a = any(), b = any();
        Views both = views(a);
        for (const View& view : views(b)) both.insert(view);
        if (world_.types.common(both).empty()) return;
        const unsigned how = chance(3);
        Varnode value = f.temp();
        if (how == 0) f.choose(value, a.value, b.value); else value = joined(a.value, b.value, how == 2);
        pointers_.push_back(known(value, both));
        self_.bases.back().several = true;
    }
    // Runs through a list.
    void walk() {
        if (walking_) return;
        const Pointer p = any();
        struct Link { Key key; View target; Views all; };
        std::vector<Link> links;
        for (const auto& member : reach(p)) if (member.second.kind == Kind::kPointer) {
            Views all = views(p);
            all.insert(member.second.target);
            const Members common = world_.types.common(all);
            const auto same = common.find(member.first);
            if (same != common.end() && same->second == member.second) links.push_back({member.first, member.second.target, all});
        }
        if (links.empty()) return;
        const Link link = links[chance(links.size())];
        f.op(MintOp::kCopy, held(0), p.value);
        walking_ = true;
        inner([&] { f.repeat([&] {
            const size_t mark = pointers_.size();
            const Pointer at = known(f.copy(held(0)), link.all);
            self_.bases.back().several = true;
            pointers_.push_back(at);
            spare([&] { statements(1 + chance(2)); });
            show(at, link.key);
            const Pointer next = loaded(f.plus(at.value, link.key.first), link.target);
            f.op(MintOp::kCopy, held(0), next.value);
            forget(mark);
        }); });
        walking_ = false;
    }
    void variant() {
        std::vector<Pointer> found;
        for (const Pointer& p : pointers_) if (views(p).size() == 1 && world_.types.variant(views(p))) found.push_back(p);
        if (found.empty()) return;
        const Pointer p = fetch(found[chance(found.size())]);
        const View view = *views(p).begin();
        const auto& all = world_.types.all[view.type].variants;
        const auto touch = [&](const Members& members) {
            for (const auto& member : members) {
                const i64 at = member.first.first - view.shift;
                if (member.second.kind == Kind::kPointer) f.follow(p.value, at);
                else if (member.second.kind == Kind::kFraction) f.real(p.value, at, member.first.second);
                else if (chance(2)) f.read(p.value, at, member.first.second); else f.write(p.value, at, member.first.second);
            }
        };
        f.either([&] { touch(all[0]); }, [&] { touch(all[1]); });
        ++self_.bases[p.base].forks;
    }
    void create() {
        const unsigned type = chance(world_.types.all.size());
        std::vector<std::pair<Key, Member>> links;
        for (const auto& member : world_.types.all[type].members) if (member.second.kind == Kind::kPointer) links.push_back(member);
        if (links.size() > 6) return;
        f.invoke(kAllocate, {f.constant(static_cast<u64>(world_.types.all[type].size))});
        const Varnode value = f.copy(f.reg(world_.abi.result));
        self_.origins[f.last()] = {Origin::From::kViews, 0, {{type, 0}}, {}};
        const Pointer made = known(value, {{type, 0}}, Base::From::kNew);
        // Nobody follows a pointer that was never written.
        for (const auto& link : links) { const Pointer to = want(link.second.target); f.store(f.plus(value, link.first.first), to.value); show(made, link.first); }
        pointers_.push_back(made);
        if (chance(2)) access(made);
    }
    void aside(const Pointer& p) {
        Pointer kept = p;
        kept.slot = static_cast<int>(slots_++);
        f.store(f.slot(static_cast<unsigned>(kept.slot)), p.value);
        kept.stored = f.last();
        pointers_.push_back(kept);
    }
    void noise(const Pointer& p) {
        switch (chance(world_.abi.arch == Arch::kX86_32 ? 2 : 3)) {
            case 0: f.invoke(kLibrary, {p.value, f.constant(1)}); break;
            case 1: f.invoke(kKeep, {p.value}); break;
            default: f.invoke(kOpaque, {p.value}); break;
        }
    }
};

// ---- Which objects reach a pointer ----

// Without a view it is a number, or a pointer that never has an object. Open: some objects come from
// functions that only call each other.
struct Objects { bool pointer = false; Views views; bool open = false; };
// A function that returns its argument returns another object to every caller. So the values of a
// function first name what was handed over, and the objects behind that come from the calls. A
// pointer that the function itself stored and loads again is the stored one, which can say more
// than the type of the field. The memory analysis names the store; it has a check of its own.
class Truth {
public:
    std::vector<std::vector<Objects>> values;      // By SSA value.
    std::vector<std::vector<Objects>> parameters;
    Truth(const World& world, const std::vector<Answer>& answers) : world_(world), answers_(answers), results_(world.functions.size()) {
        std::set<unsigned> called;
        for (const Function& function : world.functions) for (const Call& call : function.calls) called.insert(call.target);
        for (unsigned n = 0; n < world.functions.size(); ++n) {
            const Function& function = world.functions[n];
            values.emplace_back(ssa(n).values.size());
            places_.emplace_back();
            for (const SsaInsn& insn : ssa(n).insns) places_.back().insert({insn.address, &insn});
            parameters.emplace_back(function.parameters.size());
            // Without a caller the declaration is all there is.
            for (size_t k = 0; k < function.parameters.size(); ++k) if (const auto& declared = function.parameters[k]) parameters[n][k] = {true, called.count(n) ? Views{} : Views{*declared}};
            results_[n].pointer = function.result.has_value();
        }
        settle([&](unsigned n) { inside(n); });
        settle([&](unsigned n) {
            for (const Call& call : world.functions[n].calls) {
                const std::vector<Objects> given = handed(n, call);
                for (size_t k = 0; k < given.size(); ++k) add(parameters[call.target][k], known(given[k], parameters[n]));
            }
        });
        for (auto& all : parameters) for (Objects& parameter : all) parameter.open = parameter.pointer && parameter.views.empty();
        settle([&](unsigned n) {
            for (const Call& call : world.functions[n].calls) {
                const std::vector<Objects> given = handed(n, call);
                for (size_t k = 0; k < given.size(); ++k) if (Objects& to = parameters[call.target][k]; !to.open && known(given[k], parameters[n]).open) to.open = changed_ = true;
            }
        });
        for (unsigned n = 0; n < world.functions.size(); ++n) for (Objects& value : values[n]) value = known(value, parameters[n]);
    }

private:
    static constexpr unsigned kHanded = 1000;  // Such a type stands for the argument at this position.
    const World& world_;
    const std::vector<Answer>& answers_;
    std::vector<Objects> results_;
    std::vector<std::multimap<Address, const SsaInsn*>> places_;
    bool changed_ = false;

    const SsaFunction& ssa(unsigned n) const { return *world_.program.bodies.at(world_.functions[n].entry); }
    void settle(const std::function<void(unsigned)>& step) {
        unsigned round = 0;
        do {
            need(++round < 1000, "the types reach a fixed point");
            changed_ = false;
            for (unsigned n = 0; n < world_.functions.size(); ++n) step(n);
        } while (changed_);
    }
    void add(Objects& into, const Objects& from, i64 by = 0) {
        if (from.pointer && !into.pointer) into.pointer = changed_ = true;
        for (const View& view : Views(from.views)) changed_ |= into.views.insert({view.type, view.shift + by}).second;
    }
    static Objects known(const Objects& value, const std::vector<Objects>& handed) {
        Objects out{value.pointer, {}};
        for (const View& view : value.views) {
            if (view.type < kHanded) { out.views.insert(view); continue; }
            const Objects& from = handed.at(view.type - kHanded);
            for (const View& other : from.views) out.views.insert({other.type, other.shift + view.shift});
            out.open |= from.open;
        }
        return out;
    }
    const SsaInsn* find(unsigned n, Address at, std::initializer_list<MintOp> ops) const {
        const auto range = places_[n].equal_range(at);
        for (auto it = range.first; it != range.second; ++it) if (std::count(ops.begin(), ops.end(), it->second->op)) return it->second;
        throw std::runtime_error("an instruction of the text is missing in the SSA form");
    }
    Objects value(unsigned n, SsaId id) const { return id < values[n].size() ? values[n][id] : Objects{}; }
    // What this load can find when every way to it stores something there.
    std::vector<SsaId> stored(unsigned n, const SsaInsn* insn) const {
        const MemoryAnalysis& memory = answers_[n].memory;
        const u32 number = memory.accessByInstruction.at(static_cast<size_t>(insn - ssa(n).insns.data()));
        if (number >= memory.accesses.size()) return {};
        const MemoryAccess& access = memory.accesses[number];
        if (access.reachingValue != kNoValue) return {access.reachingValue};
        std::vector<SsaId> out;
        if (access.reachingPhi < memory.phis.size()) for (const u32 store : memory.phis[access.reachingPhi].stores) out.push_back(ssa(n).insns.at(store).use[1]);
        return out;
    }
    std::vector<Objects> handed(unsigned n, const Call& call) const {
        std::vector<Objects> out(call.arguments.size());
        for (size_t k = 0; k < out.size(); ++k) if (call.arguments[k].base >= 0) {
            if (call.untouched) out[k] = {true, {{kHanded + static_cast<unsigned>(k), 0}}};
            else out[k] = value(n, find(n, call.copies + 2 * k, {MintOp::kCopy})->use[0]);
        }
        return out;
    }
    void inside(unsigned n) {
        const Function& function = world_.functions[n];
        std::vector<Objects>& own = values[n];
        for (const auto& origin : function.origins) {
            Objects from{true, origin.second.views};
            if (origin.second.from == Origin::From::kParameter) from.views = {{kHanded + origin.second.index, 0}};
            if (origin.second.from == Origin::From::kResult) { const Call& call = function.calls[origin.second.index]; from = known(results_[call.target], handed(n, call)); }
            for (const Address store : origin.second.stores) for (const View& view : value(n, find(n, store, {MintOp::kStore})->use[1]).views) from.views.insert(view);
            const SsaInsn* insn = find(n, origin.first, {MintOp::kLoad, MintOp::kCopy});
            if (const auto known = insn->op == MintOp::kLoad ? stored(n, insn) : std::vector<SsaId>{}; !known.empty()) {
                from.views.clear();
                for (const SsaId id : known) { const Views more = value(n, id).views; from.views.insert(more.begin(), more.end()); }
            }
            add(own.at(insn->dest), from);
            if (insn->op == MintOp::kCopy) add(own.at(insn->use[0]), from);
        }
        for (const SsaInsn& insn : ssa(n).insns) {
            if (insn.op == MintOp::kCopy) add(own.at(insn.dest), value(n, insn.use[0]));
            if (insn.op == MintOp::kSelect) for (const unsigned use : {1u, 2u}) add(own.at(insn.dest), value(n, insn.use[use]));
            if (insn.op == MintOp::kAdd || insn.op == MintOp::kSub) for (const unsigned use : {0u, 1u}) {
                const SsaId other = insn.use[1 - use];
                if (other >= own.size() || ssa(n).values[other].def != SsaDef::kConstant || (use && insn.op == MintOp::kSub)) continue;
                const u64 raw = ssa(n).values[other].storage.offset;
                const i64 by = world_.abi.width == 8 ? static_cast<i64>(raw) : static_cast<i32>(static_cast<u32>(raw));
                add(own.at(insn.dest), value(n, insn.use[use]), insn.op == MintOp::kSub ? -by : by);
            }
        }
        for (const auto& phi : ssa(n).phis) for (const SsaId from : phi.args) add(own.at(phi.dest), value(n, from));
        if (!function.result) return;
        for (const auto& returned : ssa(n).returnValues) add(results_[n], value(n, returned.second));
        if (!function.tail) return;
        const Call& last = function.calls[*function.tail];
        const Objects result = known(results_[last.target], handed(n, last));
        for (const SsaId id : find(n, last.at, {MintOp::kCall})->clobbers) if (ssa(n).values[id].storage.isRegister() && ssa(n).values[id].storage.offset == world_.abi.result) add(own.at(id), result);
        add(results_[n], result);
    }
};

// ---- What has to arrive ----

// Least fixed points over the text: the fields that a function shows behind an argument and
// behind its result, and whether it sees a part that depends on a tag in two ways.
struct Expected {
    enum class Split : u8 { kNone, kMaybe, kSure };
    const World& world;
    std::vector<std::vector<Keys>> arguments;
    std::vector<std::vector<Split>> splits;
    std::vector<Keys> results;
    explicit Expected(const World& w) : world(w), results(w.functions.size()) {
        for (const Function& function : world.functions) { arguments.emplace_back(function.parameters.size()); splits.emplace_back(function.parameters.size(), Split::kNone); }
        // First where a function can see two kinds at all, then where it must.
        for (const bool sure : {false, true}) for (bool changed = true; changed;) {
            changed = false;
            const auto set = [&](auto& into, const auto& next) { if (into != next) { into = next; changed = true; } };
            for (unsigned n = 0; n < world.functions.size(); ++n) {
                const Function& function = world.functions[n];
                for (unsigned base = 0; base < function.bases.size(); ++base) if (function.bases[base].from == Base::From::kParameter) {
                    set(arguments[n][function.bases[base].index], reached(n, base));
                    set(splits[n][function.bases[base].index], split(n, base, sure));
                }
                set(results[n], returned(n));
            }
        }
    }
    // Through this value, by the function itself and by those it hands it to. A handler comes before
    // the call that returns in place of the function.
    Keys called(unsigned n, unsigned base, bool caught = false) const {
        Keys out;
        const Function& function = world.functions[n];
        for (const Call& call : function.calls) if (!caught || !function.tail || &call != &function.calls[*function.tail]) for (size_t k = 0; k < call.arguments.size(); ++k) if (call.arguments[k].base == static_cast<int>(base))
            for (const Key& key : moved(arguments[call.target][k], call.arguments[k].shift)) out.insert(key);
        const Base& from = world.functions[n].bases[base];
        if (from.from == Base::From::kResult) { const Keys& more = results[world.functions[n].calls[from.index].target]; out.insert(more.begin(), more.end()); }
        return out;
    }
    Keys reached(unsigned n, unsigned base, bool caught) const {
        Keys out = called(n, base, caught);
        const Base& own = world.functions[n].bases[base];
        out.insert(own.shown.begin(), own.shown.end());
        if (caught) out.insert(own.caught.begin(), own.caught.end());
        return out;
    }
    Keys reached(unsigned n, unsigned base) const { Keys out = reached(n, base, false), more = reached(n, base, true); out.insert(more.begin(), more.end()); return out; }
    Split split(unsigned n, unsigned base, bool sure = true) const {
        const Function& function = world.functions[n];
        unsigned events = 0;  // Also behind other pointers: they can have the same value.
        for (const Base& other : function.bases) events += other.forks;
        for (const Call& call : function.calls) for (size_t k = 0; k < call.arguments.size(); ++k) if (call.arguments[k].base >= 0) {
            const Split below = splits[call.target][k];
            events += below != Split::kNone;
            if (call.arguments[k].base != static_cast<int>(base)) continue;
            if (below == Split::kSure) return below;
        }
        return sure && function.bases[base].forks == 1 && events == 1 ? Split::kSure : events ? Split::kMaybe : Split::kNone;
    }
    // What all callers show behind an argument, whatever way they take. A function that only calls
    // itself has another caller somewhere.
    Keys given(unsigned n, unsigned position) const {
        std::optional<Keys> common;
        const auto& callers = world.program.callers;
        if (const auto known = callers.find(world.functions[n].entry); known == callers.end() || known->second == std::vector<Address>{known->first}) return {};
        for (unsigned from = 0; from < world.functions.size(); ++from) for (const Call& call : world.functions[from].calls) {
            if (call.target != n || call.arguments[position].base < 0) continue;
            const Passed& passed = call.arguments[position];
            const Base& base = world.functions[from].bases[static_cast<size_t>(passed.base)];
            if (from == n && base.from == Base::From::kParameter && base.index == position && !passed.shift) continue;
            join(&common, base.leads(passed.shift) ? moved(base.always, -passed.shift) : Keys{});
        }
        return common.value_or(Keys{});
    }

private:
    static void join(std::optional<Keys>* common, const Keys& next) {
        if (!*common) { *common = next; return; }
        for (auto it = (*common)->begin(); it != (*common)->end();) it = next.count(*it) ? std::next(it) : (*common)->erase(it);
    }
    Keys returned(unsigned n) const {
        const Function& function = world.functions[n];
        std::optional<Keys> common;
        for (const Passed& value : function.results) {
            const Base& base = function.bases[static_cast<size_t>(value.base)];
            // Its fields are those of the argument, not of a returned object.
            if (base.from == Base::From::kParameter) return {};
            if (base.from == Base::From::kResult && function.calls[base.index].target == n && !value.shift) continue;
            join(&common, base.leads(value.shift) ? moved(reached(n, static_cast<unsigned>(value.base), value.caught), -value.shift) : Keys{});
        }
        if (function.tail && function.calls[*function.tail].target != n) join(&common, results[function.calls[*function.tail].target]);
        Keys out = common.value_or(Keys{});
        // One way can touch a field as a whole and another one all of its parts.
        if (function.results.size() + function.tail.has_value() > 1) for (auto it = out.begin(); it != out.end();) it = world.types.divided(*function.result, *it) ? out.erase(it) : std::next(it);
        return out;
    }
};

// ---- Comparison ----

struct Statistics { size_t functions = 0, layouts = 0, fields = 0, foreign = 0, expected = 0, contradicted = 0, split = 0, evidence[3] = {}, strict = 0; };

std::string name(const View& view) { return "type " + std::to_string(view.type) + (view.shift ? "+" + std::to_string(view.shift) : ""); }
bool agrees(Kind kind, RecoveredTypeKind found) {
    switch (found) {
        case RecoveredTypeKind::kUnknown: return true;
        case RecoveredTypeKind::kPointer: return kind == Kind::kPointer;
        case RecoveredTypeKind::kFloat: return kind == Kind::kFraction;
        default: return kind == Kind::kNumber;
    }
}
// Nothing in the result contradicts the types of the program.
void sound(const World& world, const Truth& truth, unsigned n, const TypeRecovery& types, const MemoryAnalysis& memory) {
    // What callers leave in a register that is no argument of the function is not declared anywhere.
    const auto stray = [&](SsaId base) { const auto found = std::find(memory.parameters.begin(), memory.parameters.end(), base); return static_cast<size_t>(found - memory.parameters.begin()) >= world.functions[n].parameters.size() && found != memory.parameters.end(); };
    TypeRecovery local;
    need(recoverTypes(*world.program.bodies.at(world.functions[n].entry), &local, &memory).ok(), "the recovery inside of one function succeeds");
    for (const RecoveredStruct& layout : types.structs) {
        if (stray(layout.base)) continue;
        const std::string label = "v" + std::to_string(layout.base) + " with \"" + text(layout.fields) + "\"";
        const Views& views = truth.values[n].at(layout.base).views;
        need(truth.values[n].at(layout.base).pointer, label + " is no pointer to an object");
        for (const View& view : views) for (const RecoveredField& field : layout.fields) {
            const Type& type = world.types.all[view.type];
            const Key key{field.offset + view.shift, field.width};
            const auto has = [&](const Members& members) { const auto found = members.find(key); return found != members.end() && agrees(found->second.kind, field.type.kind); };
            need(has(type.members) || std::any_of(type.variants.begin(), type.variants.end(), has) || (type.loose.count(key) && agrees(Kind::kNumber, field.type.kind)),
                 label + ": " + name(view) + " has no field " + std::to_string(field.offset) + ":" + std::to_string(field.width) + " of kind " + std::to_string(static_cast<int>(field.type.kind)));
        }
        // What the function does itself is listed as it is, unless others say more about the object.
        const bool listed = std::any_of(local.structs.begin(), local.structs.end(), [&](const auto& own) { return own.base == layout.base && text(own.fields) == text(layout.fields); });
        for (size_t k = 1; !listed && k < layout.fields.size(); ++k) need(layout.fields[k - 1].offset + layout.fields[k - 1].width <= layout.fields[k].offset, label + ": fields overlap");
        if (layout.size && !truth.values[n].at(layout.base).open && !views.empty()) need(views.size() == 1 && static_cast<i64>(layout.size) == world.types.all[views.begin()->type].size, label + ": the size of the object");
    }
    for (const SsaId base : types.conflictingLayouts) if (const Objects& objects = truth.values[n].at(base); !objects.open && !objects.views.empty()) need(world.types.variant(objects.views), "v" + std::to_string(base) + ": the layout of an object without variants is contradicted");
    for (const TypeCallEvidence& item : types.callEvidence) {
        const bool above = item.kind == TypeCallEvidence::Kind::kCaller;
        bool found = false;
        for (unsigned from = 0; from < world.functions.size(); ++from) for (const Call& call : world.functions[from].calls)
            found |= call.at == item.site && world.functions[call.target].entry == item.target && (above ? call.target == n : from == n);
        need(found, "the evidence names a call that is not there");
        need(stray(item.base) || truth.values[n].at(item.base).pointer, "v" + std::to_string(item.base) + ": evidence for something that is no pointer");
    }
}

std::string checkProgram(const Abi& abi, u64 seed, Statistics* s) {
    Random random(seed);
    World world{abi, Types(abi.width, 3 + pick(random, 3), random), std::vector<Function>(2 + pick(random, 5)), Program(abi)};
    for (size_t n = world.functions.size(); n-- > 0;) {
        Function& function = world.functions[n];
        function.entry = 0x1000000 + n * 0x200000;
        if (const size_t others = world.functions.size() - 1 - n; others && pick(random, 6) == 0) {
            const Function& to = world.functions[*(function.relay = static_cast<unsigned>(n + 1 + pick(random, others)))];
            // A call on 32-bit x86 has to write its arguments again.
            function.jumps = abi.arguments.empty() || pick(random, 2);
            function.parameters = to.parameters;
            if (function.jumps) function.result = to.result;
            continue;
        }
        const auto view = [&] { return View{pick(random, world.types.all.size()), pick(random, 5) ? 0 : static_cast<i64>(abi.width)}; };
        for (unsigned k = 1 + pick(random, 3); k > 0; --k) function.parameters.push_back(pick(random, 5) ? std::optional<View>(view()) : std::nullopt);
        if (pick(random, 3)) function.result = view();
    }
    unsigned at = 0;
    try {
        for (Function& function : world.functions) world.program.bodies[function.entry] = Author(&world, &function, &random).write(2 + pick(random, 8));
        world.types.settle();
        for (const Function& function : world.functions) for (const Call& call : function.calls) {
            auto& callers = world.program.callers[world.functions[call.target].entry];
            if (!std::count(callers.begin(), callers.end(), function.entry)) callers.push_back(function.entry);
        }
        std::vector<Answer> answers;
        for (const Function& function : world.functions) { answers.push_back(recover(world.program, function.entry)); ++at; }
        // What is kept from other questions changes no answer, in any order.
        CalleeCache cache;
        Random order(seed);
        for (size_t k = 0; k < 2 * world.functions.size(); ++k) {
            at = pick(order, world.functions.size());
            const Answer again = recover(world.program, world.functions[at].entry, &cache);
            need(testing::everything(again.memory) == testing::everything(answers[at].memory) && testing::everything(again.types) == testing::everything(answers[at].types), "what is kept about callees changes the answer");
        }
        const Truth truth(world, answers);
        const Expected expected(world);
        for (at = 0; at < world.functions.size(); ++at) {
            const Function& function = world.functions[at];
            const Answer& answer = answers[at];
            const TypeRecovery& types = answer.types;
            sound(world, truth, at, types, answer.memory);
            need(!types.interproceduralLimited, "a small program reaches no limit");
            const auto arrives = [&](SsaId value, const Keys& own, const Keys& others, Expected::Split split, const std::string& label) {
                if (others.empty()) return;
                const auto& fact = answer.memory.values.at(value);
                const bool known = fact.kind == MemoryBaseKind::kSymbolic;
                const SsaId base = known ? fact.base : value;
                Keys all = own;
                all.insert(others.begin(), others.end());
                all = moved(all, known ? fact.offset : 0);
                if (split == Expected::Split::kSure) { need(answer.conflict(base), label + ": two kinds of objects without a contradiction"); ++s->split; }
                if (answer.conflict(base) || all.size() < 2) return;
                Keys found;
                if (const auto* layout = answer.layout(base)) for (const auto& field : layout->fields) found.insert({field.offset, field.width});
                // A field of which every part is touched alone can also be several fields.
                const auto parts = [&](const Key& key) { i64 at = key.first; for (const Key& part : found) if (part.first == at && at + part.second <= key.first + key.second) at += part.second; return at == key.first + key.second; };
                for (const Key& key : all) need(parts(key), label + " (v" + std::to_string(base) + " with \"" + answer.fields(base) + "\"): the field " + std::to_string(key.first) + ":" + std::to_string(key.second) + " did not arrive");
                s->expected += others.size();
            };
            for (unsigned base = 0; base < function.bases.size(); ++base) {
                const Base& from = function.bases[base];
                Keys others = expected.called(at, base), own = from.shown;
                own.insert(from.caught.begin(), from.caught.end());
                if (from.from == Base::From::kParameter) {
                    if (answer.parameter(from.index) == kNoValue) { need(function.relay || (others.empty() && own.empty()), "the memory model does not know parameter " + std::to_string(from.index)); continue; }
                    const bool handed = std::any_of(function.calls.begin(), function.calls.end(), [&](const Call& call) { return std::any_of(call.arguments.begin(), call.arguments.end(), [&](const Passed& passed) { return passed.base == static_cast<int>(base); }); });
                    const Views& objects = truth.parameters[at][from.index].views;
                    if ((handed || !own.empty()) && !truth.parameters[at][from.index].open && !objects.empty() && !world.types.variant(objects)) for (const Key& key : expected.given(at, from.index))
                        // One caller can touch a field as a whole and another one all of its parts.
                        if (std::none_of(objects.begin(), objects.end(), [&](const View& view) { return world.types.divided(view, key); })) others.insert(key);
                    arrives(answer.parameter(from.index), own, others, expected.split(at, base), "parameter " + std::to_string(from.index));
                } else if (from.from == Base::From::kResult) {
                    if (expected.reached(at, base).empty() || own.empty()) continue;
                    const Address call = function.calls[from.index].at;
                    const auto input = std::find_if(answer.memory.inputs.begin(), answer.memory.inputs.end(), [&](const auto& item) { return answer.function->insns.at(item.instruction).address == call; });
                    need(input != answer.memory.inputs.end() && input->result != kNoValue, "a call of the text is missing");
                    arrives(input->result, own, others, expected.split(at, base), "the result of call " + std::to_string(from.index));
                }
            }
            ++s->functions;
            s->layouts += types.structs.size();
            s->contradicted += types.conflictingLayouts.size();
            for (const auto& item : types.callEvidence) ++s->evidence[static_cast<size_t>(item.kind)];
            for (const auto& layout : types.structs) for (const auto& field : layout.fields) {
                ++s->fields;
                s->foreign += std::any_of(field.origins.begin(), field.origins.end(), [&](const auto& origin) { return origin.function != function.entry; });
            }
            if (abi.arch != Arch::kAArch64) continue;
            // The strict analysis says less, and nothing else.
            const auto find = [&](Address target) -> std::shared_ptr<const SsaFunction> { const auto found = world.program.bodies.find(target); return found == world.program.bodies.end() ? nullptr : found->second; };
            MemoryAnalysis memory;
            TypeRecovery strict;
            need(analyzeMemory(*answer.function, &memory).ok() && recoverInterproceduralTypes(*answer.function, &strict, &memory, find).ok(), "the strict analysis succeeds");
            try { sound(world, truth, at, strict, memory); } catch (const std::exception& error) { throw std::runtime_error(std::string("strict: ") + error.what()); }
            s->strict += strict.callEvidence.size();
        }
    } catch (const std::exception& error) {
        std::string out = "function " + std::to_string(at) + ": " + error.what() + "\n";
        for (size_t n = 0; n < world.types.all.size(); ++n) {
            out += "type " + std::to_string(n) + ":";
            const auto list = [&](const Members& members) { for (const auto& member : members) out += " " + std::to_string(member.first.first) + ":" + std::to_string(member.first.second) + (member.second.kind == Kind::kPointer ? "*" + name(member.second.target) : member.second.kind == Kind::kFraction ? "f" : ""); };
            list(world.types.all[n].members);
            for (const auto& variant : world.types.all[n].variants) { out += " |"; list(variant); }
            out += "\n";
        }
        if (std::getenv("MINT_ORACLE_TEXT")) for (const auto& body : world.program.bodies) { out += "---- " + std::to_string((body.first - 0x1000000) / 0x200000) + "\n" + body.second->toText(); }
        return out;
    }
    return {};
}

}  // namespace

int main(int argc, char** argv) {
    const size_t programs = argc > 1 ? std::strtoull(argv[1], nullptr, 0) : 400;
    const u64 seed = argc > 2 ? std::strtoull(argv[2], nullptr, 0) : 1;
    auto all = abis();
    if (argc > 3) all.erase(std::remove_if(all.begin(), all.end(), [&](const Abi& abi) { return abi.name != std::string(argv[3]); }), all.end());
    std::vector<Statistics> statistics(all.size());
    std::vector<std::string> failures(all.size());
    std::vector<std::thread> workers;
    std::atomic<bool> stop{false};
    for (size_t n = 0; n < all.size(); ++n) workers.emplace_back([&, n] {
        for (size_t k = 0; k < programs && !stop; ++k) {
            const std::string failure = checkProgram(all[n], (seed + k) * 1000003 + static_cast<u64>(all[n].name[0]) * 31 + all[n].saved[0], &statistics[n]);
            if (!failure.empty()) { failures[n] = "program " + std::to_string(seed + k) + ": " + failure; stop = true; }
        }
    });
    for (auto& worker : workers) worker.join();
    int status = 0;
    for (size_t n = 0; n < all.size(); ++n) {
        const Statistics& s = statistics[n];
        if (!failures[n].empty()) { std::cerr << all[n].name << ": " << failures[n] << '\n'; status = 1; continue; }
        std::cout << all[n].name << ": " << s.functions << " functions, " << s.layouts << " layouts with " << s.fields << " fields, " << s.foreign << " of them shown by other functions; " << s.expected << " fields had to arrive; evidence from arguments "
                  << s.evidence[0] << ", results " << s.evidence[1] << ", callers " << s.evidence[2] << (s.strict ? ", strict " + std::to_string(s.strict) : "") << "; contradicted " << s.contradicted << " (certain " << s.split << ")\n";
        // The comparison means nothing when there is nothing to compare.
        if (programs >= 100 && !stop && (s.foreign < programs || s.expected * 2 < programs || s.split * 100 < programs || std::any_of(std::begin(s.evidence), std::end(s.evidence), [&](size_t count) { return count * 6 < programs; }))) {
            std::cerr << all[n].name << ": too few layouts to test\n"; status = 1;
        }
    }
    if (status == 0) std::cout << "layout propagation oracle passed\n";
    return status;
}
