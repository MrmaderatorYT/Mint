#include "mint/ssa/ssa_reduce.h"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <map>

#include "mint/ir/ir_op.h"
#include "mint/ir/ir_simplify.h"
#include "mint/ir/memory_model.h"
#include "mint/ir/registers.h"
#include "mint/ssa/operand_bits.h"

namespace mint {
namespace {

bool marked(const std::vector<bool>& set, size_t id) { return id < set.size() && set[id]; }

class Reducer {
public:
    Reducer(SsaFunction& function, const std::vector<bool>& pinned, const FixedWord& fixed, const StoredValue& stored, const std::vector<bool>& floats)
        : f_(function), pinned_(pinned), fixed_(fixed), stored_(stored), floats_(floats) {
        for (SsaId id = 0; id < f_.values.size(); ++id)
            if (f_.values[id].def == SsaDef::kConstant && f_.values[id].storage.isConstant())
                constants_.emplace(std::make_pair(f_.values[id].storage.offset, f_.values[id].storage.size), id);
        numbers_ = std::any_of(f_.insns.begin(), f_.insns.end(), [](const SsaInsn& insn) { return comparesNumbers(insn.op); });
        lookAtBits();
    }

    Address run() {
        const Address rounded = otherRounding();
        // Operands are usually defined earlier, so one or two passes settle a function.
        for (unsigned pass = 0; pass < 6; ++pass) {
            bool changed = false;
            for (size_t index = 0; index < f_.insns.size(); ++index) {
                SsaInsn& insn = f_.insns[index];
                if (insn.dead || insn.dest == kNoValue) continue;
                if (!hasSideEffect(insn.op)) for (SsaId& use : insn.use) changed |= settle(use, insn.block);
                for (unsigned step = 0; step < 8 && reduce(insn); ++step) changed = true;
            }
            for (SsaPhi& phi : f_.phis) {
                const auto& from = f_.blocks[phi.block].predecessors;
                for (size_t edge = 0; edge < phi.args.size() && edge < from.size(); ++edge) changed |= settle(phi.args[edge], from[edge], phi.block);
            }
            if (!changed) break;
        }
        for (auto& [index, value] : f_.returnValues) settle(value, f_.insns[index].block);
        for (auto& entry : f_.abiReturnValues) settle(entry.value, f_.insns[entry.instruction].block);
        return rounded;
    }

private:
    SsaId source(SsaId id) const { return copySource(f_, id, pinned_); }
    u8 width(SsaId id) const { return id < f_.values.size() ? f_.values[id].storage.size : u8(0); }

    const SsaInsn* def(SsaId id) const {
        id = source(id);
        if (id >= f_.values.size() || marked(pinned_, id)) return nullptr;
        const SsaValue& value = f_.values[id];
        if (value.def != SsaDef::kInsn || value.defIndex >= f_.insns.size()) return nullptr;
        const SsaInsn& insn = f_.insns[value.defIndex];
        return insn.dest == id ? &insn : nullptr;
    }
    const SsaInsn* def(SsaId id, MintOp op) const {
        const SsaInsn* insn = def(id);
        return insn && insn->op == op ? insn : nullptr;
    }
    static u64 mask(unsigned bytes) { return bytes >= 8 ? ~u64{0} : (u64{1} << (bytes * 8)) - 1; }
    bool constant(SsaId id, u64* value) const {
        id = source(id);
        if (id >= f_.values.size() || f_.values[id].def != SsaDef::kConstant || !f_.values[id].storage.isConstant() ||
            width(id) == 0 || width(id) > 8) return false;
        *value = f_.values[id].storage.offset & mask(width(id));
        return true;
    }
    bool is(SsaId id, u64 expected) const {
        u64 value = 0;
        return constant(id, &value) && value == expected;
    }
    SsaId literal(u64 value, u8 size) {
        value &= mask(size);
        const auto found = constants_.find({value, size});
        if (found != constants_.end()) return found->second;
        SsaValue added;
        added.storage = Varnode::constant(value, size);
        added.def = SsaDef::kConstant;
        f_.values.push_back(added);
        return constants_[{value, size}] = static_cast<SsaId>(f_.values.size() - 1);
    }
    /// The same value, or the same pure computation of the same values.
    bool same(SsaId a, SsaId b, unsigned depth = 0) const {
        a = source(a);
        b = source(b);
        if (a == b) return a != kNoValue;
        if (a >= f_.values.size() || b >= f_.values.size() || width(a) != width(b)) return false;
        u64 left = 0, right = 0;
        if (constant(a, &left) || constant(b, &right)) return constant(a, &left) && constant(b, &right) && left == right;
        const SsaInsn *x = def(a), *y = def(b);
        if (depth > 3 || !x || !y || x->op != y->op || x->laneWidth != y->laneWidth || !repeatable(x->op)) return false;
        for (unsigned slot = 0; slot < 3; ++slot) {
            if (x->use[slot] == kNoValue && y->use[slot] == kNoValue) continue;
            if (!same(x->use[slot], y->use[slot], depth + 1)) return false;
        }
        return true;
    }
    static bool repeatable(MintOp op) {
        switch (op) {
            case MintOp::kZeroExt: case MintOp::kSignExt: case MintOp::kTrunc: case MintOp::kAdd: case MintOp::kSub:
            case MintOp::kAnd: case MintOp::kOr: case MintOp::kXor: case MintOp::kNot: case MintOp::kNeg:
            case MintOp::kShl: case MintOp::kShrU: case MintOp::kShrS: case MintOp::kVectorExtract: return true;
            default: return false;
        }
    }

    static bool comparison(MintOp op) {
        return op == MintOp::kEqual || op == MintOp::kNotEqual || op == MintOp::kLessU || op == MintOp::kLessS ||
               op == MintOp::kLessEqU || op == MintOp::kLessEqS;
    }
    /// The bits that can be set, as a mask.
    u64 possible(SsaId id, unsigned depth = 0) const {
        id = source(id);
        u64 value = 0;
        if (constant(id, &value)) return value;
        const u64 all = id < possible_.size() ? possible_[id] : mask(width(id));
        const SsaInsn* insn = def(id);
        if (!insn || depth > 6 || width(id) > 8) return all;
        return all & produced(*insn, width(id), [&](unsigned slot) { return possible(insn->use[slot], depth + 1); });
    }
    /// The same for the result of an instruction. `of` tells it for its operands.
    template <typename Operand>
    u64 produced(const SsaInsn& insn, u8 size, const Operand& of) const {
        const u64 all = mask(size);
        u64 value = 0;
        switch (insn.op) {
            case MintOp::kCopy: return width(insn.use[0]) == size ? of(0) : all;
            case MintOp::kZeroExt: case MintOp::kTrunc: return all & of(0);
            case MintOp::kAnd: return of(0) & of(1);
            case MintOp::kOr: case MintOp::kXor: return of(0) | of(1);
            case MintOp::kSelect: return of(1) | of(2);
            case MintOp::kShl:
                return constant(insn.use[1], &value) ? all & of(0) << value % (unsigned(size) * 8) : all;
            case MintOp::kShrU: {
                if (constant(insn.use[1], &value)) return of(0) >> value % (unsigned(size) * 8);
                const u64 before = of(0);  // Whatever moves down stays below the highest one.
                return before == 0 ? 0 : ~u64{0} >> __builtin_clzll(before);
            }
            case MintOp::kEqual: case MintOp::kNotEqual: case MintOp::kLessU: case MintOp::kLessS:
            case MintOp::kLessEqU: case MintOp::kLessEqS: case MintOp::kCarryAdd: case MintOp::kBorrowSub:
            case MintOp::kOverflowAdd: case MintOp::kOverflowSub:
            case MintOp::kFloatEqual: case MintOp::kFloatLess: case MintOp::kFloatUnordered:
                return 1;
            default: return all;
        }
    }
    /// Finds the bits of all values together, because they feed each other around a loop. It starts with none. No
    /// later change of an instruction changes them.
    void lookAtBits() {
        const auto whole = [&](SsaId id) { return width(id) > 8 ? ~u64{0} : mask(width(id)); };
        const auto found = [&](SsaId id) { return id < possible_.size() ? possible_[id] : ~u64{0}; };
        const auto open = [&](SsaId id) { return id < possible_.size() && width(id) <= 8 && !marked(pinned_, id); };
        possible_.resize(f_.values.size());
        for (SsaId id = 0; id < f_.values.size(); ++id) {
            u64 value = 0;
            possible_[id] = constant(id, &value) ? value : whole(id);
        }
        for (const SsaPhi& phi : f_.phis) if (open(phi.dest)) possible_[phi.dest] = 0;
        for (const SsaInsn& insn : f_.insns) if (open(insn.dest)) possible_[insn.dest] = 0;
        bool changed = true;
        for (unsigned round = 0; changed && round < 16; ++round) {
            changed = false;
            const auto grow = [&](SsaId id, u64 bits, bool widen) {
                if ((bits & ~possible_[id]) == 0) return;
                possible_[id] = widen ? whole(id) : possible_[id] | bits;
                changed = true;
            };
            for (const SsaBlock& block : f_.blocks) {
                for (u32 index : block.phis) {
                    const SsaPhi& phi = f_.phis[index];
                    if (open(phi.dest)) for (SsaId id : phi.args) grow(phi.dest, found(id), round >= 4);  // A shift in a loop adds bits one by one.
                }
                for (u32 index = block.firstInsn; index < block.firstInsn + block.insnCount; ++index) {
                    const SsaInsn& insn = f_.insns[index];
                    if (open(insn.dest)) grow(insn.dest, produced(insn, width(insn.dest), [&](unsigned slot) { return found(insn.use[slot]); }), false);
                }
            }
        }
        if (changed) for (SsaId id = 0; id < f_.values.size(); ++id) if (f_.values[id].def != SsaDef::kConstant) possible_[id] = whole(id);
    }
    /// An upper bound on the number of low bits that can be set.
    unsigned bits(SsaId id) const {
        const u64 set = possible(id);
        return set == 0 ? 0 : 64 - static_cast<unsigned>(__builtin_clzll(set));
    }

    static bool set(SsaInsn& insn, MintOp op, SsaId a, SsaId b = kNoValue) {
        insn.op = op;
        insn.use[0] = a;
        insn.use[1] = b;
        insn.use[2] = kNoValue;
        return true;
    }
    bool copy(SsaInsn& insn, SsaId from) {
        from = source(from);
        if (from == insn.dest || width(from) != width(insn.dest)) return false;
        return set(insn, MintOp::kCopy, from);
    }

    /// The comparison that is true exactly when `insn` is false.
    static bool invert(SsaInsn& insn, const SsaInsn& test) {
        switch (test.op) {
            case MintOp::kEqual: return set(insn, MintOp::kNotEqual, test.use[0], test.use[1]);
            case MintOp::kNotEqual: return set(insn, MintOp::kEqual, test.use[0], test.use[1]);
            case MintOp::kLessU: return set(insn, MintOp::kLessEqU, test.use[1], test.use[0]);
            case MintOp::kLessS: return set(insn, MintOp::kLessEqS, test.use[1], test.use[0]);
            case MintOp::kLessEqU: return set(insn, MintOp::kLessU, test.use[1], test.use[0]);
            case MintOp::kLessEqS: return set(insn, MintOp::kLessS, test.use[1], test.use[0]);
            default: return false;
        }
    }

    // ------------------------------------------------------------ choices that make no difference

    /// The value begins with `low`.
    bool begins(SsaId id, SsaId low) const {
        u64 whole = 0, start = 0;
        if (constant(id, &whole) && constant(low, &start)) return width(id) >= width(low) && (whole & mask(width(low))) == start;
        if (same(id, low)) return true;
        const SsaInsn *wide = def(id), *part = def(low, MintOp::kTrunc);
        return (wide && (wide->op == MintOp::kZeroExt || wide->op == MintOp::kSignExt) && same(wide->use[0], low)) || (part && same(part->use[0], id));
    }
    /// Where the condition holds, `a` and `b` have the same `size` low bytes. So it does not matter which one is
    /// chosen. A compare and exchange leaves such a choice behind.
    bool agree(SsaId condition, SsaId a, SsaId b, u8 size) const {
        const SsaInsn* equal = def(condition, MintOp::kEqual);
        if (!equal) return false;
        const SsaId x = equal->use[0], y = equal->use[1];
        if (width(x) == 0 || width(x) > 8 || ((possible(a) | possible(b)) & mask(size) & ~mask(width(x))) != 0) return false;
        return (begins(a, x) && begins(b, y)) || (begins(a, y) && begins(b, x));
    }

    /// 1 if `condition` holds where `known` is `truth`, 0 if it does not, and -1 if that says nothing about it.
    int follows(SsaId condition, SsaId known, bool truth) const {
        if (same(condition, known)) return truth;
        const SsaInsn *a = def(condition), *b = def(known);
        if (!a || !b || !comparison(a->op)) return -1;
        const auto matches = [&](const SsaInsn& test) {
            const bool either = test.op == MintOp::kEqual || test.op == MintOp::kNotEqual;
            return test.op == b->op && ((same(test.use[0], b->use[0]) && same(test.use[1], b->use[1])) ||
                                        (either && same(test.use[0], b->use[1]) && same(test.use[1], b->use[0])));
        };
        if (matches(*a)) return truth;
        SsaInsn opposite = *a;
        return invert(opposite, *a) && matches(opposite) ? !truth : -1;
    }
    /// The same for what the way to `block` has tested, and with `next` the edge from there to that block.
    int decided(SsaId condition, u32 block, u32 next) const {
        for (unsigned step = 0; step < 8; ++step) {
            const SsaBlock& at = f_.blocks[block];
            const bool thrown = std::any_of(at.exceptionSuccessors.begin(), at.exceptionSuccessors.end(), [&](const auto& edge) { return edge.target == next; });
            if (next != kNoValue && !thrown && at.insnCount != 0 && at.successors.size() == 2 && at.successors[0] != at.successors[1] &&
                (at.successors[0] == next || at.successors[1] == next)) {
                const SsaInsn& end = f_.insns[at.firstInsn + at.insnCount - 1];
                const int found = end.op == MintOp::kCondBranch ? follows(condition, end.use[0], at.successors[0] == next) : -1;
                if (found >= 0) return found;
            }
            if (at.predecessors.size() != 1) return -1;
            next = block;
            block = at.predecessors[0];
        }
        return -1;
    }
    /// Takes the side of a choice whose condition was tested on the way here.
    bool settle(SsaId& id, u32 block, u32 next = kNoValue) const {
        bool changed = false;
        for (unsigned depth = 0; depth < 4; ++depth) {
            const SsaInsn* choice = def(id, MintOp::kSelect);
            const int found = choice ? decided(choice->use[0], block, next) : -1;
            if (found < 0) break;
            id = choice->use[found ? 1 : 2];
            changed = true;
        }
        return changed;
    }

    // ------------------------------------------------------------ the registers of the x87

    /// The number of `id`, an x87 register, in a value of `size` bytes that holds it exactly.
    SsaId exact(SsaId id, u8 size) {
        const SsaInsn* wide = def(id, MintOp::kFloatConvert);
        if (width(id) != x86::kStSize || !wide) return kNoValue;
        const SsaId from = source(wide->use[0]);
        if (width(from) == size) return from;
        u64 number = 0;
        if (width(from) != 8 || size != 4 || !constant(from, &number)) return kNoValue;
        double precise;
        std::memcpy(&precise, &number, 8);
        const float single = static_cast<float>(precise);
        u32 bits;
        std::memcpy(&bits, &single, 4);
        return !std::isnan(precise) && static_cast<double>(single) == precise ? literal(bits, 4) : kNoValue;
    }
    /// Every number goes through a register with 64 digits there. One of memory comes out of it as it was, and an
    /// operation on two floats rounds to the same float: 64 digits are more than twice the 24 of a float and two.
    bool leavesX87(SsaInsn& insn, u8 size) {
        const SsaInsn* from = def(insn.use[0]);
        if (!from || width(insn.use[0]) != x86::kStSize) return false;
        const u8 before = width(from->use[0]);
        const SsaId first = exact(insn.use[0], size);
        if (first != kNoValue) return copy(insn, first);
        switch (from->op) {
            case MintOp::kFloatConvert: return set(insn, MintOp::kFloatConvert, from->use[0]);
            case MintOp::kIntToFloat: return set(insn, MintOp::kIntToFloat, from->use[0]);
            case MintOp::kFloatAbs: case MintOp::kFloatNeg: {
                const SsaId a = exact(from->use[0], size);
                return a != kNoValue && set(insn, from->op, a);
            }
            case MintOp::kFloatRound: {
                const SsaId a = exact(from->use[0], size);
                return a != kNoValue && set(insn, from->op, a, from->use[1]);
            }
            case MintOp::kFloatSqrt: {
                const SsaId a = size == 4 ? exact(from->use[0], 4) : kNoValue;
                return a != kNoValue && set(insn, from->op, a);
            }
            case MintOp::kSelect: {
                const SsaId test = from->use[0], a = exact(from->use[1], size), b = exact(from->use[2], size);
                if (a == kNoValue || b == kNoValue) return false;
                set(insn, MintOp::kSelect, test, a);
                insn.use[2] = b;
                return true;
            }
            case MintOp::kFloatAdd: case MintOp::kFloatSub: case MintOp::kFloatMul: case MintOp::kFloatDiv: {
                if (size != 4 || before != x86::kStSize) return false;
                const MintOp op = from->op;
                const SsaId a = exact(from->use[0], 4), b = exact(from->use[1], 4);
                return a != kNoValue && b != kNoValue && set(insn, op, a, b);
            }
            default: return false;
        }
    }
    bool toInteger(SsaInsn& insn, u8 size) {
        const SsaInsn* from = def(insn.use[0]);
        if (!from || width(insn.use[0]) != x86::kStSize) return false;
        if (from->op == MintOp::kFloatConvert) return set(insn, MintOp::kFloatToInt, from->use[0]);
        if (from->op == MintOp::kFloatRound) return is(from->use[1], 3) && set(insn, MintOp::kFloatToInt, from->use[0]);
        if (from->op != MintOp::kIntToFloat || width(from->use[0]) > size) return false;
        return width(from->use[0]) == size ? copy(insn, from->use[0]) : set(insn, MintOp::kSignExt, from->use[0]);
    }
    /// A value that stays in such a register.
    bool reduceX87(SsaInsn& insn) {
        if (insn.op == MintOp::kSelect) return same(insn.use[1], insn.use[2]) && copy(insn, insn.use[1]);
        if (insn.op != MintOp::kFloatRound) return false;
        if (def(insn.use[0], MintOp::kIntToFloat)) return copy(insn, insn.use[0]);
        Case any;
        const Partial mode = partial(insn.use[1], &any);
        if (mode.unknown != 0 || is(insn.use[1], mode.value)) return false;
        insn.use[1] = literal(mode.value, 1);
        return true;
    }

    /// True for an instruction that sets the control word. `other` is the rounding from there on: another one than
    /// to the nearest number of 64 digits, or one nobody knows. Windows starts a program with 53 digits.
    bool setsRounding(const SsaInsn& insn, bool* other) const {
        if (insn.dead || insn.dest >= f_.values.size() || !controlsLater(f_.arch, f_.values[insn.dest].storage)) return false;
        Case any;
        const Partial word = partial(insn.dest, &any);
        *other = ((word.value | word.unknown) & 0xc00) != 0 || ((word.unknown & 0x300) == 0 && (word.value & 0x300) != 0x300);
        return true;
    }
    /// Something behind the instruction works under the rounding that it sets: a calculation, or code elsewhere.
    bool roundingMatters(u32 index) const {
        const auto depends = [&](const SsaInsn& insn) {
            switch (insn.op) {
                case MintOp::kReturn: case MintOp::kTailCall: case MintOp::kCall: case MintOp::kCallInd: return true;
                case MintOp::kFloatConvert: return width(insn.use[0]) == x86::kStSize && width(insn.dest) < x86::kStSize;
                case MintOp::kFloatAdd: case MintOp::kFloatSub: case MintOp::kFloatMul: case MintOp::kFloatDiv: case MintOp::kFloatSqrt: return width(insn.dest) == x86::kStSize;
                default: return false;
            }
        };
        std::vector<u8> seen(f_.blocks.size(), 0);
        std::vector<std::pair<u32, u32>> pending{{f_.insns[index].block, index + 1}};  // A block, and where to start in it.
        while (!pending.empty()) {
            const auto [at, start] = pending.back();
            pending.pop_back();
            const SsaBlock& block = f_.blocks[at];
            bool other = true, set = false;
            for (u32 n = start; n < block.firstInsn + block.insnCount && !set; ++n) {
                if (depends(f_.insns[n])) return true;
                set = setsRounding(f_.insns[n], &other);
            }
            if (!set) for (u32 next : block.successors) if (next < seen.size() && !seen[next]) seen[next] = 1, pending.push_back({next, f_.blocks[next].firstInsn});
        }
        return false;
    }
    Address otherRounding() const {
        bool other = false;
        for (u32 n = 0; n < f_.insns.size(); ++n) if (setsRounding(f_.insns[n], &other) && other && roundingMatters(n)) return f_.insns[n].address;
        return kNoAddress;
    }

    // ------------------------------------------------------------ conditions on two numbers

    static bool comparesNumbers(MintOp op) { return op == MintOp::kFloatLess || op == MintOp::kFloatEqual || op == MintOp::kFloatUnordered; }

    /// A value of which only some bits are known. The others are zero in `value`.
    struct Partial { u64 value, unknown; };

    /// What a comparison of x with y can say: x is less than y (0), equal (1) or greater (2), or one of them is
    /// no number (3).
    struct Case {
        SsaId x = kNoValue, y = kNoValue;
        unsigned outcome = 0;
        std::vector<std::pair<SsaId, Partial>> seen;
    };
    /// The bits of `id` in this case.
    Partial partial(SsaId id, Case* in) const {
        const u64 all = mask(width(id));
        u64 number = 0;
        if (constant(id, &number)) return {number, 0};
        id = source(id);
        for (const auto& [known, bits] : in->seen) if (known == id) return bits;
        if (in->seen.size() >= 64) return {0, all};
        const size_t place = in->seen.size();
        in->seen.push_back({id, {0, all}});
        const Partial bits = calculated(id, all, in);
        in->seen[place].second = bits;
        return bits;
    }
    Partial calculated(SsaId id, u64 all, Case* in) const {
        u64 number = 0;
        const SsaInsn* insn = def(id);
        // A program starts with a control word that rounds to the nearest number.
        if (id < f_.values.size() && f_.values[id].def == SsaDef::kEntry && f_.values[id].storage == Varnode::reg(x86::kFpuControl, 2) &&
            (f_.arch == Arch::kX86_32 || f_.arch == Arch::kX86_64)) return {0, all & ~u64{0xc00}};
        if (!insn || width(id) == 0 || width(id) > 8) return {0, all};
        const auto of = [&](unsigned slot) { return partial(insn->use[slot], in); };
        if (comparesNumbers(insn->op)) {
            const bool straight = same(insn->use[0], in->x) && same(insn->use[1], in->y);
            if (!straight && !(same(insn->use[0], in->y) && same(insn->use[1], in->x))) return {0, all};
            return {in->outcome == (insn->op == MintOp::kFloatLess ? (straight ? 0u : 2u) : insn->op == MintOp::kFloatEqual ? 1u : 3u), 0};
        }
        switch (insn->op) {
            case MintOp::kZeroExt: return of(0);
            case MintOp::kTrunc: { const Partial a = of(0); return {a.value & all, a.unknown & all}; }
            case MintOp::kNot: { const Partial a = of(0); return {~a.value & ~a.unknown & all, a.unknown}; }
            case MintOp::kAnd: {
                const Partial a = of(0), b = of(1);
                return {a.value & b.value, (a.unknown | b.unknown) & (a.value | a.unknown) & (b.value | b.unknown)};
            }
            case MintOp::kOr: {
                const Partial a = of(0), b = of(1);
                return {a.value | b.value, (a.unknown | b.unknown) & ~(a.value | b.value)};
            }
            case MintOp::kXor: {
                const Partial a = of(0), b = of(1);
                return {(a.value ^ b.value) & ~(a.unknown | b.unknown), a.unknown | b.unknown};
            }
            case MintOp::kShl: case MintOp::kShrU: {
                if (!constant(insn->use[1], &number)) return {0, all};
                const Partial a = of(0);
                number %= unsigned(width(id)) * 8;
                if (insn->op == MintOp::kShl) return {a.value << number & all, a.unknown << number & all};
                return {a.value >> number, a.unknown >> number};
            }
            case MintOp::kEqual: case MintOp::kNotEqual: {
                const Partial a = of(0), b = of(1);
                const u64 unknown = a.unknown | b.unknown;
                if ((a.value ^ b.value) & ~unknown) return {insn->op == MintOp::kNotEqual, 0};
                return unknown ? Partial{0, 1} : Partial{insn->op == MintOp::kEqual, 0};
            }
            case MintOp::kPopCount: {
                const Partial a = of(0);
                return a.unknown ? Partial{0, all} : Partial{static_cast<u64>(__builtin_popcountll(a.value)), 0};
            }
            case MintOp::kLoad: {
                const SsaId stored = stored_ ? stored_(static_cast<u32>(insn - f_.insns.data())) : kNoValue;
                return stored < f_.values.size() && width(stored) == width(id) ? partial(stored, in) : Partial{0, all};
            }
            default: return {0, all};
        }
    }
    /// The outcomes that make `id` true, as a set of bits, or false when something else has a say in it.
    bool outcomes(SsaId id, SsaId x, SsaId y, unsigned* set) const {
        *set = 0;
        for (unsigned outcome = 0; outcome < 4; ++outcome) {
            Case in{x, y, outcome, {}};
            const Partial value = partial(id, &in);
            if (value.unknown != 0 || value.value > 1) return false;
            *set |= static_cast<unsigned>(value.value) << outcome;
        }
        return true;
    }
    /// A condition put together from the codes of one comparison. It is one of a few relations, however the
    /// processor hands the codes over: in its flags, or in the status word of the x87 next to bits nobody knows.
    bool relation(SsaInsn& insn) {
        switch (insn.op) {
            case MintOp::kAnd: case MintOp::kOr: case MintOp::kXor: case MintOp::kEqual: case MintOp::kNotEqual: case MintOp::kTrunc: break;
            default: return false;
        }
        std::vector<SsaId> below, tests;
        const auto look = [&](SsaId id) {
            id = source(id);
            if (id != kNoValue && below.size() < 64 && std::find(below.begin(), below.end(), id) == below.end()) below.push_back(id);
        };
        look(insn.use[0]);
        if (insn.op != MintOp::kTrunc) look(insn.use[1]);
        const SsaInsn* comparison = nullptr;
        for (size_t n = 0; n < below.size(); ++n) {
            const SsaInsn* part = def(below[n]);
            if (!part || width(below[n]) > 8) continue;
            if (width(below[n]) == 1 && tests.size() < 12) tests.push_back(below[n]);
            if (comparesNumbers(part->op)) { if (!comparison) comparison = part; continue; }
            if (part->op == MintOp::kLoad || hasSideEffect(part->op) || isTerminator(part->op)) continue;
            for (unsigned slot = 0; slot < 2; ++slot) look(part->use[slot]);
        }
        unsigned wanted = 0;
        if (!comparison) return false;
        const SsaId x = comparison->use[0], y = comparison->use[1];
        if (!outcomes(insn.dest, x, y, &wanted)) return false;
        const auto become = [&](MintOp op, SsaId a, SsaId b) {
            return !(insn.op == op && insn.use[0] == a && insn.use[1] == b) && set(insn, op, a, b);
        };
        if (wanted == 0 || wanted == 15) return copy(insn, literal(wanted != 0, 1));
        if (wanted == 1) return become(MintOp::kFloatLess, x, y);
        if (wanted == 2) return become(MintOp::kFloatEqual, x, y);
        if (wanted == 4) return become(MintOp::kFloatLess, y, x);
        if (wanted == 8) return become(MintOp::kFloatUnordered, x, y);
        // Three of four are the opposite of the last one. The rest are two tests that stand there already.
        std::vector<std::pair<unsigned, SsaId>> known;
        for (SsaId id : tests) if (unsigned set = 0; outcomes(id, x, y, &set)) known.push_back({set, id});
        for (const auto& [set, id] : known) if (set == wanted) return copy(insn, id);
        for (const auto& [set, id] : known) if (set == (~wanted & 15)) return become(MintOp::kEqual, id, literal(0, 1));
        for (const auto& [left, a] : known) for (const auto& [right, b] : known)
            if ((left | right) == wanted) return !(insn.op == MintOp::kOr && insn.use[0] != kNoValue) && become(MintOp::kOr, a, b);
        return false;
    }

    bool reduce(SsaInsn& insn) {
        const u8 size = width(insn.dest);
        if (size == x86::kStSize) return reduceX87(insn);
        // `xorps xmm0, xmm0` and `pcmpeqd xmm0, xmm0`. No constant is as wide as that.
        if (size == 16 && fillsRegister(insn.op) && same(insn.use[0], insn.use[1])) {
            const bool ones = insn.op == MintOp::kVectorCmpEq;
            insn.laneWidth = ones ? 8 : 0;
            return set(insn, ones ? MintOp::kVectorSplat : MintOp::kZeroExt, literal(ones ? ~u64{0} : 0, 8));
        }
        if (size == 0 || size > 8) return false;
        if (numbers_ && size == 1 && relation(insn)) return true;
        const SsaId a = insn.use[0], b = insn.use[1];
        u64 value = 0, other = 0;
        // An address put together from two constants is one address.
        const unsigned sources = opInfo(insn.op).sources;
        if (insn.op != MintOp::kCopy && sources >= 1 && sources <= 2 && constant(a, &value) && (sources == 1 || constant(b, &other)) &&
            foldConstants(insn.op, size, width(a), value, other, &value)) return copy(insn, literal(value, size));
        switch (insn.op) {
            case MintOp::kLoad: return fixed_ && constant(a, &value) && fixed_(value, size, &other) && copy(insn, literal(other, size));
            case MintOp::kTrunc: return truncation(insn, a, size);
            case MintOp::kVectorExtract: return width(a) == 16 && insn.laneWidth == size && constant(b, &value) && value < 16u / size && part(insn, a, static_cast<unsigned>(value) * size, size);
            case MintOp::kZeroExt: {
                if (constant(a, &value)) return copy(insn, literal(value, size));
                if (const SsaInsn* inner = def(a, MintOp::kZeroExt)) return set(insn, MintOp::kZeroExt, inner->use[0]);
                const SsaInsn* inner = def(a, MintOp::kTrunc);
                return inner && width(inner->use[0]) == size && bits(inner->use[0]) <= unsigned(width(a)) * 8 && copy(insn, inner->use[0]);
            }
            case MintOp::kSignExt: {
                const SsaInsn* inner = def(a, MintOp::kSignExt);
                return inner && set(insn, MintOp::kSignExt, inner->use[0]);
            }
            case MintOp::kAdd:
                if (is(a, 0)) return copy(insn, b);
                return is(b, 0) && copy(insn, a);
            case MintOp::kSub:
                if (same(a, b)) return copy(insn, literal(0, size));
                return is(b, 0) && copy(insn, a);
            case MintOp::kXor:
                if (same(a, b)) return copy(insn, literal(0, size));
                if (is(a, 0)) return copy(insn, b);
                return is(b, 0) && copy(insn, a);
            case MintOp::kShl: case MintOp::kShrU: case MintOp::kShrS:
                if (!constant(b, &value)) return false;
                return value % (unsigned(size) * 8) == 0 ? copy(insn, a) : insn.op == MintOp::kShrU && upper(insn, a, value, size);
            case MintOp::kAnd:
                if (same(a, b)) return copy(insn, a);
                if (is(a, 0) || is(b, 0)) return copy(insn, literal(0, size));
                for (const auto& [kept, of] : {std::make_pair(b, a), std::make_pair(a, b)}) {
                    if (!constant(kept, &value)) continue;
                    if ((possible(of) & value) == 0) return copy(insn, literal(0, size));
                    if ((possible(of) & ~value) == 0) return copy(insn, of);
                    const SsaInsn* parts = def(of, MintOp::kOr);
                    if (parts == nullptr) parts = def(of, MintOp::kXor);
                    // A part that has no bits there is not in the result.
                    for (unsigned slot = 0; parts != nullptr && slot < 2; ++slot)
                        if ((possible(parts->use[slot]) & value) == 0) return set(insn, MintOp::kAnd, parts->use[1 - slot], kept);
                }
                return joined(insn, a, b, MintOp::kNotEqual, MintOp::kLessEqU, MintOp::kLessU, MintOp::kLessEqS, MintOp::kLessS);
            case MintOp::kOr:
                if (same(a, b) || is(b, 0)) return copy(insn, a);
                if (is(a, 0)) return copy(insn, b);
                // RISC-V copies a number as its sign and the rest of it.
                if (const SsaInsn *left = def(a, MintOp::kAnd), *right = def(b, MintOp::kAnd); left && right && constant(left->use[1], &value) &&
                    constant(right->use[1], &other) && (value | other) == mask(size) && same(left->use[0], right->use[0])) return copy(insn, left->use[0]);
                return joined(insn, a, b, MintOp::kEqual, MintOp::kLessU, MintOp::kLessEqU, MintOp::kLessS, MintOp::kLessEqS);
            case MintOp::kSelect: {
                if (constant(a, &value)) return copy(insn, value != 0 ? b : insn.use[2]);
                if (same(b, insn.use[2])) return copy(insn, b);
                if (agree(a, b, insn.use[2], size)) return copy(insn, insn.use[2]);
                if (!is(b, 1) || !is(insn.use[2], 0) || bits(a) > 1) return false;
                return size == width(a) ? copy(insn, a) : size > width(a) && set(insn, MintOp::kZeroExt, a);
            }
            case MintOp::kBorrowSub: return set(insn, MintOp::kLessU, a, b);
            case MintOp::kCarryAdd:
                if (!constant(b, &value)) return false;
                if (value == 0) return copy(insn, literal(0, size));
                return set(insn, MintOp::kLessEqU, literal(~value + 1, width(b)), a);
            case MintOp::kOverflowAdd: case MintOp::kOverflowSub:
                return is(b, 0) && copy(insn, literal(0, size));
            case MintOp::kFloatConvert: return leavesX87(insn, size);
            case MintOp::kFloatToInt: return toInteger(insn, size);
            case MintOp::kFloatLess: case MintOp::kFloatEqual: case MintOp::kFloatUnordered:
                for (u8 narrow : {u8(4), u8(8)}) {
                    const SsaId x = exact(a, narrow), y = x == kNoValue ? x : exact(b, narrow);
                    if (y != kNoValue) return set(insn, insn.op, x, y);
                }
                return false;
            case MintOp::kLessU: case MintOp::kLessEqU: return narrowed(insn, a, b);
            case MintOp::kEqual: case MintOp::kNotEqual: return equality(insn, a, b, size);
            default: return false;
        }
    }

    /// The value without its low `count` bits. RISC-V keeps a `float` under 32 ones and looks at them before each use.
    bool upper(SsaInsn& insn, SsaId a, u64 count, u8 size) {
        if (count >= unsigned(size) * 8) return false;
        u64 value = 0;
        if (const SsaInsn* parts = def(a, MintOp::kOr))
            if (constant(parts->use[1], &value) && possible(parts->use[0]) >> count == 0) return copy(insn, literal(value >> count, size));
        return count == 32 && size == 8 && holdsFloat(a) && copy(insn, literal(0xffffffff, size));
    }
    /// The same for a register of RISC-V, whichever way the value came there.
    bool holdsFloat(SsaId id) const {
        if (floats_.empty()) return false;
        std::vector<SsaId> pending{id}, seen;
        while (!pending.empty() && seen.size() < 64) {
            id = source(pending.back());
            pending.pop_back();
            if (marked(floats_, id) || std::find(seen.begin(), seen.end(), id) != seen.end()) continue;
            seen.push_back(id);
            u64 value = 0;
            const SsaInsn* insn = def(id);
            if (constant(id, &value) && value >> 32 == 0xffffffff) continue;
            if (insn && insn->op == MintOp::kOr && constant(insn->use[1], &value) && value >> 32 == 0xffffffff) continue;
            if (id >= f_.values.size() || marked(pinned_, id) || f_.values[id].def != SsaDef::kPhi) return false;
            const auto& from = f_.phis[f_.values[id].defIndex].args;
            pending.insert(pending.end(), from.begin(), from.end());
        }
        return pending.empty();
    }

    static bool covers(u64 value, unsigned used) {
        const u64 needed = used >= 64 ? ~u64{0} : (u64{1} << used) - 1;
        return (value & needed) == needed;
    }

    bool truncation(SsaInsn& insn, SsaId a, u8 size) {
        u64 value = 0;
        if (constant(a, &value)) return copy(insn, literal(value, size));
        const SsaInsn* inner = def(a);
        if (width(a) == 16) {
            const bool shifted = inner && inner->op == MintOp::kShrU && constant(inner->use[1], &value) && value < 128 && value % 8 == 0;
            return shifted ? part(insn, inner->use[0], static_cast<unsigned>(value) / 8, size) : part(insn, a, 0, size);
        }
        if (!inner || width(a) > 8) return false;
        switch (inner->op) {
            case MintOp::kTrunc: return set(insn, MintOp::kTrunc, inner->use[0]);
            case MintOp::kZeroExt: case MintOp::kSignExt: {
                const u8 from = width(inner->use[0]);
                if (from == size) return copy(insn, inner->use[0]);
                return set(insn, from > size ? MintOp::kTrunc : inner->op, inner->use[0]);
            }
            case MintOp::kAnd:
                if (constant(inner->use[1], &value) && covers(value, unsigned(size) * 8)) return set(insn, MintOp::kTrunc, inner->use[0]);
                return constant(inner->use[0], &value) && covers(value, unsigned(size) * 8) && set(insn, MintOp::kTrunc, inner->use[1]);
            case MintOp::kOr:
                // A register field write: only one half reaches the bits that are kept.
                if (clear(inner->use[0], size)) return set(insn, MintOp::kTrunc, inner->use[1]);
                return clear(inner->use[1], size) && set(insn, MintOp::kTrunc, inner->use[0]);
            case MintOp::kSelect: return agree(inner->use[0], inner->use[1], inner->use[2], size) && set(insn, MintOp::kTrunc, inner->use[2]);
            case MintOp::kShrU:
                return size == 1 && is(inner->use[1], unsigned(width(a)) * 8 - 1) &&
                       set(insn, MintOp::kLessS, inner->use[0], literal(0, width(a)));
            default: return false;
        }
    }

    /// `insn` reads these bytes of a vector register. They are a number that was put there, or what the register held
    /// before something else was put beside them.
    bool part(SsaInsn& insn, SsaId from, unsigned at, u8 size) {
        const auto become = [&](MintOp op, SsaId a, SsaId b, u8 lane) {
            insn.laneWidth = lane;
            return set(insn, op, a, b);
        };
        u64 number = 0;
        SsaId whole = source(from);
        const SsaId before = whole;
        for (unsigned step = 0; step < 16; ++step) {
            const SsaInsn* inner = def(whole);
            if (!inner || width(whole) != 16) break;
            const bool insert = inner->op == MintOp::kVectorInsert;
            if (insert ? !constant(inner->use[2], &number) : inner->op != MintOp::kZeroExt) break;
            const SsaId value = inner->use[insert ? 1 : 0];
            const unsigned bytes = width(value), first = insert ? static_cast<unsigned>(number) * bytes : 0;
            if (first == at && bytes >= size) return become(bytes == size ? MintOp::kCopy : MintOp::kTrunc, value, kNoValue, 0);
            if (first < at + size && at < first + bytes) break;
            if (!insert) return become(MintOp::kCopy, literal(0, size), kNoValue, 0);
            whole = source(inner->use[0]);
        }
        if (whole == before) return false;
        if (at == 0) return become(MintOp::kTrunc, whole, kNoValue, 0);
        return at % size == 0 && become(MintOp::kVectorExtract, whole, literal(at / size, 1), size);
    }

    /// The low `size` bytes of the value are zero.
    bool clear(SsaId id, u8 size) const {
        u64 value = 0;
        if (constant(id, &value)) return (value & mask(size)) == 0;
        const SsaInsn* insn = def(id);
        if (!insn) return false;
        if (insn->op == MintOp::kAnd)
            return (constant(insn->use[0], &value) && (value & mask(size)) == 0) ||
                   (constant(insn->use[1], &value) && (value & mask(size)) == 0);
        return insn->op == MintOp::kShl && constant(insn->use[1], &value) && value < unsigned(width(id)) * 8 && value >= unsigned(size) * 8;
    }

    /// `x <= y && x != y`, `x < y || x == y` and their mirrored forms.
    bool joined(SsaInsn& insn, SsaId a, SsaId b, MintOp equality, MintOp fromU, MintOp toU, MintOp fromS, MintOp toS) {
        const SsaInsn *left = def(a), *right = def(b);
        if (!left || !right) return false;
        if (left->op == equality) std::swap(left, right);
        if (right->op != equality || (left->op != fromU && left->op != fromS)) return false;
        const SsaId x = left->use[0], y = left->use[1];
        if (!(same(x, right->use[0]) && same(y, right->use[1])) && !(same(x, right->use[1]) && same(y, right->use[0]))) return false;
        return set(insn, left->op == fromU ? toU : toS, x, y);
    }

    /// Compares two zero-extended values, or one and a constant that fits, at their own width.
    bool narrowed(SsaInsn& insn, SsaId a, SsaId b) {
        const SsaInsn *left = def(a, MintOp::kZeroExt), *right = def(b, MintOp::kZeroExt);
        u64 value = 0;
        if (left && right) return width(left->use[0]) == width(right->use[0]) && set(insn, insn.op, left->use[0], right->use[0]);
        if (left && constant(b, &value) && value <= mask(width(left->use[0]))) return set(insn, insn.op, left->use[0], literal(value, width(left->use[0])));
        return right && constant(a, &value) && value <= mask(width(right->use[0])) && set(insn, insn.op, literal(value, width(right->use[0])), right->use[0]);
    }

    /// The rounding mode of RISC-V that every function starts with. No other function changes it for this one, says the C
    /// standard, unless that is what it is for.
    bool roundsToNearest(SsaId id) const {
        id = source(id);
        if ((f_.arch != Arch::kRiscV64 && f_.arch != Arch::kRiscV32) || id >= f_.values.size()) return false;
        const Varnode mode = Varnode::reg(riscv::kFrm, 8);
        const auto sets = [&](const SsaInsn& insn) { return !insn.dead && insn.dest < f_.values.size() && f_.values[insn.dest].storage == mode; };
        return f_.values[id].storage == mode && (f_.values[id].def == SsaDef::kEntry || std::none_of(f_.insns.begin(), f_.insns.end(), sets));
    }

    bool equality(SsaInsn& insn, SsaId a, SsaId b, u8 size) {
        const bool equal = insn.op == MintOp::kEqual;
        u64 value = 0;
        if (same(a, b)) return copy(insn, literal(equal ? 1 : 0, size));
        if (constant(a, &value) && !constant(b, &value)) return set(insn, insn.op, b, a);
        if (constant(b, &value)) {
            if (value == 0 && roundsToNearest(a)) return copy(insn, literal(equal ? 1 : 0, size));
            if (value <= 1 && bits(a) <= 1 && size == 1 && width(a) == 1) {
                if (equal == (value == 1)) return copy(insn, a);
                if (const SsaInsn* test = def(a)) if (invert(insn, *test)) return true;
                if (value == 1) return set(insn, equal ? MintOp::kNotEqual : MintOp::kEqual, a, literal(0, 1));
            }
            const SsaInsn* inner = def(a);
            if (inner && inner->op == MintOp::kSub && value == 0) return set(insn, insn.op, inner->use[0], inner->use[1]);
            if (inner && inner->op == MintOp::kXor && value == 0) return set(insn, insn.op, inner->use[0], inner->use[1]);
            u64 added = 0;
            if (inner && inner->op == MintOp::kAdd && constant(inner->use[1], &added))
                return set(insn, insn.op, inner->use[0], literal(value - added, width(a)));
            return narrowed(insn, a, b);
        }
        return ordering(insn, a, b, equal) || ordering(insn, b, a, equal) || narrowed(insn, a, b);
    }

    /// The sign of a difference and its overflow together give the signed order.
    bool ordering(SsaInsn& insn, SsaId sign, SsaId overflow, bool equal) {
        const SsaInsn *negative = def(sign, MintOp::kLessS), *lost = def(overflow);
        if (!negative || !lost || !is(negative->use[1], 0)) return false;
        const SsaInsn* result = def(negative->use[0]);
        if (!result) return false;
        const SsaId x = result->use[0];
        SsaId y = result->use[1];
        if (!same(x, lost->use[0]) || !same(y, lost->use[1])) return false;
        if (lost->op == MintOp::kOverflowAdd && result->op == MintOp::kAdd) {
            u64 value = 0;  // x + c < 0 is x < -c, unless -c does not exist.
            if (!constant(y, &value) || value == (mask(width(y)) >> 1) + 1) return false;
            y = literal(~value + 1, width(y));
        } else if (lost->op != MintOp::kOverflowSub || result->op != MintOp::kSub) return false;
        return equal ? set(insn, MintOp::kLessEqS, y, x) : set(insn, MintOp::kLessS, x, y);
    }

    SsaFunction& f_;
    const std::vector<bool>& pinned_;
    const FixedWord& fixed_;
    const StoredValue& stored_;
    const std::vector<bool>& floats_;
    std::map<std::pair<u64, u8>, SsaId> constants_;
    std::vector<u64> possible_;  // The bits that can be set in each value.
    bool numbers_ = false;  // The function compares floating-point numbers.
};

}  // namespace

SsaId copySource(const SsaFunction& function, SsaId id, const std::vector<bool>& pinned) {
    for (size_t steps = 0; steps <= function.insns.size(); ++steps) {
        if (id >= function.values.size() || marked(pinned, id)) return id;
        const SsaValue& value = function.values[id];
        if (value.def != SsaDef::kInsn || value.defIndex >= function.insns.size()) return id;
        const SsaInsn& insn = function.insns[value.defIndex];
        if (insn.op != MintOp::kCopy || insn.dest != id || insn.use[0] >= function.values.size() ||
            function.values[insn.use[0]].storage.size != value.storage.size) return id;
        id = insn.use[0];
    }
    return id;
}

Address reduceForDisplay(SsaFunction* function, const std::vector<bool>& pinned, const FixedWord& fixed, const StoredValue& stored, const std::vector<bool>& floats) {
    return Reducer(*function, pinned, fixed, stored, floats).run();
}

void countUses(SsaFunction* function, const std::vector<bool>& pinned, const UseRoots& roots) {
    SsaFunction& f = *function;
    for (SsaValue& value : f.values) value.uses = 0;
    std::vector<bool> insnSeen(f.insns.size()), phiSeen(f.phis.size());
    std::vector<SsaId> pending;
    const auto read = [&](SsaId id) {
        id = copySource(f, id, pinned);
        if (id >= f.values.size()) return;
        if (f.values[id].uses++ == 0) pending.push_back(id);
    };
    const auto operands = [&](u32 index) {
        if (insnSeen[index]) return;
        insnSeen[index] = true;
        if (marked(roots.ignored, index)) return;
        for (unsigned slot = marked(roots.namedAddress, index) ? 1 : 0; slot < 3; ++slot) read(f.insns[index].use[slot]);
        for (SsaId id : f.insns[index].callInputs) read(id);
    };
    for (u32 index = 0; index < f.insns.size(); ++index) {
        const SsaInsn& insn = f.insns[index];
        if (insn.dead) continue;
        if (insn.op == MintOp::kLoad || insn.op == MintOp::kVectorLoad) {
            if (marked(roots.keptLoads, index)) read(insn.dest);
        } else if (hasSideEffect(insn.op) || isTerminator(insn.op)) operands(index);
    }
    for (SsaId id : roots.values) read(id);
    while (!pending.empty()) {
        const SsaValue value = f.values[pending.back()];
        pending.pop_back();
        if (value.def == SsaDef::kInsn && value.defIndex < f.insns.size()) operands(value.defIndex);
        else if (value.def == SsaDef::kPhi && value.defIndex < f.phis.size() && !phiSeen[value.defIndex]) {
            phiSeen[value.defIndex] = true;
            for (SsaId id : f.phis[value.defIndex].args) read(id);
        }
    }
}

namespace {

/// Whole registers that a function keeps in its frame, by the values that it loads from there. A compiler keeps all of a
/// register, also when only a small number is in it.
class KeptRegisters {
public:
    explicit KeptRegisters(const SsaFunction& f) : f_(f) {
        const auto whole = [&](const SsaInsn& insn) { return stores(insn) && insn.use[1] < f.values.size() && f.values[insn.use[1]].storage.size == 16; };
        if (std::none_of(f.insns.begin(), f.insns.end(), whole) || !memory::addressFacts(f, &facts_).ok()) return;
        for (u32 index = 0; index < f.insns.size(); ++index) if (whole(f.insns[index]) && inFrame(f.insns[index]))
            for (const SsaInsn& load : f.insns) {
                if (load.dead || (load.op != MintOp::kLoad && load.op != MintOp::kVectorLoad) || load.dest >= f.values.size() || !inFrame(load)) continue;
                const i64 at = offset(load) - offset(f.insns[index]);
                if (at <= -i64{f.values[load.dest].storage.size} || at >= 16) continue;
                again_[load.dest].push_back({f.insns[index].use[1], at * 8});
                kept_.insert(index);
            }
    }
    /// The function reads again what the instruction `index` keeps.
    bool contains(u32 index) const { return kept_.count(index) != 0; }
    /// The parts of such registers that are read with these bits of the value `id`.
    template <class Need>
    void read(SsaId id, OperandBits::Bits bits, Need need) const {
        const auto found = again_.find(id);
        if (found != again_.end()) for (const auto& [value, at] : found->second) need(value, at < 0 ? bits >> -at : bits << at);
    }

private:
    static bool stores(const SsaInsn& insn) { return !insn.dead && (insn.op == MintOp::kStore || insn.op == MintOp::kVectorStore); }
    bool inFrame(const SsaInsn& insn) const { return insn.use[0] < facts_.size() && facts_[insn.use[0]].kind == MemoryBaseKind::kEntryStack; }
    i64 offset(const SsaInsn& insn) const { return facts_[insn.use[0]].offset; }

    const SsaFunction& f_;
    std::vector<MemoryAddress> facts_;
    std::map<SsaId, std::vector<std::pair<SsaId, i64>>> again_;
    std::set<u32> kept_;
};

}  // namespace

std::vector<unsigned __int128> readBits(const SsaFunction& f, const std::vector<ReadValue>& values, const CallInputs& named) {
    using Bits = OperandBits::Bits;
    const OperandBits operands(f);
    std::vector<Bits> found(f.values.size());
    std::vector<SsaId> pending;
    const auto need = [&](SsaId id, Bits bits) {
        if (id >= found.size()) return;
        bits = found[id] | (bits & operands.full(id));
        if (bits == found[id]) return;
        found[id] = bits;
        pending.push_back(id);
    };
    const KeptRegisters kept(f);
    for (const ReadValue& entry : values) need(entry.value, entry.bits);
    for (u32 index = 0; index < f.insns.size(); ++index) {
        const SsaInsn& insn = f.insns[index];
        if (insn.dead || !hasSideEffect(insn.op)) continue;
        for (unsigned slot = 0; slot < 3; ++slot) if (slot != 1 || !kept.contains(index)) need(insn.use[slot], ~Bits{0});
        for (SsaId id : insn.callInputs) if (named.empty() || named.count({index, id}) == 0) need(id, ~u64{0});
    }
    while (!pending.empty()) {
        const SsaId id = pending.back();
        pending.pop_back();
        const SsaValue& value = f.values[id];
        kept.read(id, found[id], need);
        if (value.def == SsaDef::kPhi && value.defIndex < f.phis.size()) for (SsaId from : f.phis[value.defIndex].args) need(from, found[id]);
        if (value.def == SsaDef::kInsn && value.defIndex < f.insns.size() && f.insns[value.defIndex].dest == id) operands.read(f.insns[value.defIndex], found[id], need);
    }
    return found;
}

std::set<u64> possibleNumbers(const SsaFunction& function, SsaId root, const FixedWord& fixed, const StoredValues& stored, size_t most) {
    constexpr unsigned kDepth = 12, kSteps = 2000;
    using Numbers = std::set<u64>;
    unsigned steps = 0;
    const std::function<Numbers(SsaId, unsigned)> of = [&](SsaId id, unsigned depth) -> Numbers {
        if (id >= function.values.size() || depth > kDepth || ++steps > kSteps) return {};
        const SsaValue& value = function.values[id];
        const u64 mask = value.storage.size >= 8 ? ~u64{0} : (u64{1} << (value.storage.size * 8)) - 1;
        if (value.def == SsaDef::kConstant) return {value.storage.offset & mask};
        std::vector<SsaId> choices;
        Numbers found;
        if (value.def == SsaDef::kPhi && value.defIndex < function.phis.size()) {
            choices = function.phis[value.defIndex].args;
        } else if (value.def == SsaDef::kInsn && value.defIndex < function.insns.size() && function.insns[value.defIndex].dest == id) {
            const SsaInsn& insn = function.insns[value.defIndex];
            switch (insn.op) {
                case MintOp::kCopy: case MintOp::kTrunc: case MintOp::kZeroExt: choices = {insn.use[0]}; break;
                case MintOp::kSelect: choices = {insn.use[1], insn.use[2]}; break;
                case MintOp::kAdd: case MintOp::kSub:
                    for (const u64 a : of(insn.use[0], depth + 1))
                        for (const u64 b : of(insn.use[1], depth + 1)) found.insert((insn.op == MintOp::kAdd ? a + b : a - b) & mask);
                    break;
                case MintOp::kLoad: {
                    if (stored) choices = stored(value.defIndex);
                    if (!choices.empty()) break;
                    for (const u64 at : fixed ? of(insn.use[0], depth + 1) : Numbers{}) {
                        u64 word = 0;
                        if (!fixed(at, value.storage.size, &word)) return {};
                        found.insert(word & mask);
                    }
                    break;
                }
                default: break;
            }
        }
        for (const SsaId choice : choices) {
            const Numbers next = of(choice, depth + 1);
            if (next.empty()) return {};
            for (const u64 number : next) found.insert(number & mask);
        }
        return found.size() > most ? Numbers{} : found;
    };
    return of(root, 0);
}

}  // namespace mint
