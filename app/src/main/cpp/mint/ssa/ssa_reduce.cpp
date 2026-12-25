#include "mint/ssa/ssa_reduce.h"

#include <algorithm>
#include <map>

#include "mint/ir/ir_op.h"
#include "mint/ir/ir_simplify.h"

namespace mint {
namespace {

bool marked(const std::vector<bool>& set, size_t id) { return id < set.size() && set[id]; }

class Reducer {
public:
    Reducer(SsaFunction& function, const std::vector<bool>& pinned, const FixedWord& fixed) : f_(function), pinned_(pinned), fixed_(fixed) {
        for (SsaId id = 0; id < f_.values.size(); ++id)
            if (f_.values[id].def == SsaDef::kConstant && f_.values[id].storage.isConstant())
                constants_.emplace(std::make_pair(f_.values[id].storage.offset, f_.values[id].storage.size), id);
    }

    void run() {
        // Operands are usually defined earlier, so one or two passes settle a function.
        for (unsigned pass = 0; pass < 6; ++pass) {
            bool changed = false;
            for (size_t index = 0; index < f_.insns.size(); ++index) {
                if (f_.insns[index].dead || f_.insns[index].dest == kNoValue) continue;
                for (unsigned step = 0; step < 8 && reduce(f_.insns[index]); ++step) changed = true;
            }
            if (!changed) return;
        }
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
            case MintOp::kShl: case MintOp::kShrU: case MintOp::kShrS: return true;
            default: return false;
        }
    }

    static bool comparison(MintOp op) {
        return op == MintOp::kEqual || op == MintOp::kNotEqual || op == MintOp::kLessU || op == MintOp::kLessS ||
               op == MintOp::kLessEqU || op == MintOp::kLessEqS;
    }
    /// An upper bound on the number of low bits that can be set.
    unsigned bits(SsaId id, unsigned depth = 0) const {
        id = source(id);
        const unsigned full = unsigned(width(id)) * 8;
        u64 value = 0;
        if (constant(id, &value)) {
            unsigned used = 0;
            while (value) { ++used; value >>= 1; }
            return used;
        }
        const SsaInsn* insn = def(id);
        if (!insn || depth > 6) return full;
        const auto of = [&](unsigned slot) { return bits(insn->use[slot], depth + 1); };
        switch (insn->op) {
            case MintOp::kZeroExt: case MintOp::kTrunc: return std::min(full, of(0));
            case MintOp::kAnd: return std::min(of(0), of(1));
            case MintOp::kOr: case MintOp::kXor: return std::max(of(0), of(1));
            case MintOp::kSelect: return std::max(of(1), of(2));
            case MintOp::kShrU:
                if (!constant(insn->use[1], &value)) return of(0);
                value %= full;
                return of(0) > value ? of(0) - static_cast<unsigned>(value) : 0;
            case MintOp::kEqual: case MintOp::kNotEqual: case MintOp::kLessU: case MintOp::kLessS:
            case MintOp::kLessEqU: case MintOp::kLessEqS: case MintOp::kCarryAdd: case MintOp::kBorrowSub:
            case MintOp::kOverflowAdd: case MintOp::kOverflowSub:
            case MintOp::kFloatEqual: case MintOp::kFloatLess: case MintOp::kFloatUnordered:
                return 1;
            default: return full;
        }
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

    bool reduce(SsaInsn& insn) {
        const u8 size = width(insn.dest);
        if (size == 0 || size > 8) return false;
        const SsaId a = insn.use[0], b = insn.use[1];
        u64 value = 0, other = 0;
        // An address put together from two constants is one address.
        const unsigned sources = opInfo(insn.op).sources;
        if (insn.op != MintOp::kCopy && sources >= 1 && sources <= 2 && constant(a, &value) && (sources == 1 || constant(b, &other)) &&
            foldConstants(insn.op, size, width(a), value, other, &value)) return copy(insn, literal(value, size));
        switch (insn.op) {
            case MintOp::kLoad: return fixed_ && constant(a, &value) && fixed_(value, size, &other) && copy(insn, literal(other, size));
            case MintOp::kTrunc: return truncation(insn, a, size);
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
                return constant(b, &value) && value % (unsigned(size) * 8) == 0 && copy(insn, a);
            case MintOp::kAnd:
                if (same(a, b)) return copy(insn, a);
                if (is(a, 0) || is(b, 0)) return copy(insn, literal(0, size));
                if (constant(b, &value) && covers(value, bits(a))) return copy(insn, a);
                if (constant(a, &value) && covers(value, bits(b))) return copy(insn, b);
                return joined(insn, a, b, MintOp::kNotEqual, MintOp::kLessEqU, MintOp::kLessU, MintOp::kLessEqS, MintOp::kLessS);
            case MintOp::kOr:
                if (same(a, b) || is(b, 0)) return copy(insn, a);
                if (is(a, 0)) return copy(insn, b);
                return joined(insn, a, b, MintOp::kEqual, MintOp::kLessU, MintOp::kLessEqU, MintOp::kLessS, MintOp::kLessEqS);
            case MintOp::kSelect: {
                if (same(b, insn.use[2])) return copy(insn, b);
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
            case MintOp::kLessU: case MintOp::kLessEqU: return narrowed(insn, a, b);
            case MintOp::kEqual: case MintOp::kNotEqual: return equality(insn, a, b, size);
            default: return false;
        }
    }

    static bool covers(u64 value, unsigned used) {
        const u64 needed = used >= 64 ? ~u64{0} : (u64{1} << used) - 1;
        return (value & needed) == needed;
    }

    bool truncation(SsaInsn& insn, SsaId a, u8 size) {
        u64 value = 0;
        if (constant(a, &value)) return copy(insn, literal(value, size));
        const SsaInsn* inner = def(a);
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
            case MintOp::kShrU:
                return size == 1 && is(inner->use[1], unsigned(width(a)) * 8 - 1) &&
                       set(insn, MintOp::kLessS, inner->use[0], literal(0, width(a)));
            default: return false;
        }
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

    bool equality(SsaInsn& insn, SsaId a, SsaId b, u8 size) {
        const bool equal = insn.op == MintOp::kEqual;
        u64 value = 0;
        if (same(a, b)) return copy(insn, literal(equal ? 1 : 0, size));
        if (constant(a, &value) && !constant(b, &value)) return set(insn, insn.op, b, a);
        if (constant(b, &value)) {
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
    std::map<std::pair<u64, u8>, SsaId> constants_;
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

void reduceForDisplay(SsaFunction* function, const std::vector<bool>& pinned, const FixedWord& fixed) { Reducer(*function, pinned, fixed).run(); }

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

}  // namespace mint
