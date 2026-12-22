#include "mint/analysis/guarded_switch.h"

#include <algorithm>
#include <limits>

#include "mint/ir/registers.h"

namespace mint {
namespace {

constexpr unsigned kMaxDepth = 48;

/// `value == zero-extend(low bits of root)`.
struct Low {
    SsaId root = kNoValue;
    unsigned bits = 0;
};

/// An unsigned test. `whenTrue` tells which outcome implies `value <= bound`.
struct Range {
    Low value;
    u64 bound = 0;
    bool whenTrue = false;
    Address address = 0;
};

struct Guard {
    u32 from = 0, to = 0;
    Range range;
};

/// `value <= bound`. Either wherever `guard`'s edge dominates, or, for a phi whose
/// every argument is bounded on its own edge, wherever the phi is defined.
struct Fact {
    Low value;
    u64 bound = 0;
    const Guard* guard = nullptr;
    std::vector<const Guard*> evidence;
};

class Recovery {
public:
    Recovery(const ElfImage& image, const SsaFunction& function, const GuardedSwitchOptions& options)
        : image_(image), f_(function), o_(options), sig_(function.values.size(), kUnset) {}

    Status run(std::vector<GuardedSwitch>* output) {
        collectGuards();
        collectFacts();
        std::vector<GuardedSwitch> result;
        size_t sites = 0;
        for (const SsaBlock& block : f_.blocks) {
            if (!block.insnCount) continue;
            const SsaInsn& branch = f_.insns[block.firstInsn + block.insnCount - 1];
            if (branch.dead || branch.op != MintOp::kBranchInd) continue;
            if (++sites > o_.maxSites) return limit();
            GuardedSwitch found;
            const bool proven = recover(block, branch, &found);
            if (work_ >= o_.maxWork) return limit();
            if (proven) result.push_back(std::move(found));
        }
        *output = std::move(result);
        return Status::success();
    }

private:
    static constexpr u8 kUnset = 0xff, kActive = 0xfe;

    const ElfImage& image_;
    const SsaFunction& f_;
    const GuardedSwitchOptions& o_;
    std::vector<u8> sig_;
    std::vector<Guard> guards_;
    std::vector<Fact> facts_;
    size_t work_ = 0;

    // State of the evaluation in progress.
    Low bound_;
    u64 index_ = 0;
    std::vector<IndirectFlowDependency> reads_;
    const SsaInsn* load_ = nullptr;

    static Status limit() {
        return Status::error(ErrorCode::kTooLarge, "guarded switch recovery limit exceeded");
    }
    bool tick() { return work_ < o_.maxWork && ++work_ < o_.maxWork; }

    unsigned width(SsaId id) const { return id < f_.values.size() ? f_.values[id].storage.size : 0; }
    static u64 mask(unsigned bits) { return bits >= 64 ? ~u64{0} : (u64{1} << bits) - 1; }

    const SsaInsn* definition(SsaId id) const {
        if (id >= f_.values.size()) return nullptr;
        const SsaValue& value = f_.values[id];
        if (value.def != SsaDef::kInsn || value.defIndex >= f_.insns.size()) return nullptr;
        const SsaInsn& insn = f_.insns[value.defIndex];
        return insn.dest == id && !insn.dead ? &insn : nullptr;
    }
    bool constant(SsaId id, u64* out) const {
        for (unsigned depth = 0; depth < kMaxDepth; ++depth) {
            if (id >= f_.values.size()) return false;
            const SsaValue& value = f_.values[id];
            if (value.def == SsaDef::kConstant) {
                if (!value.storage.isConstant()) return false;
                *out = value.storage.offset & mask(value.storage.size * 8u);
                return true;
            }
            const SsaInsn* insn = definition(id);
            if (!insn || insn->op != MintOp::kCopy) return false;
            id = insn->use[0];
        }
        return false;
    }

    /// The one constant every path gives `id`. Clang hoists the table base out of
    /// a dispatch loop, which leaves phis that only carry it around.
    bool invariant(SsaId id, u64* out) {
        std::vector<SsaId> pending{id};
        std::vector<u32> visited;
        bool found = false;
        while (!pending.empty()) {
            const SsaId next = copied(pending.back());
            pending.pop_back();
            u64 literal = 0;
            if (constant(next, &literal)) {
                if (found && literal != *out) return false;
                *out = literal;
                found = true;
                continue;
            }
            if (next >= f_.values.size() || !tick()) return false;
            const SsaValue& value = f_.values[next];
            if (value.def != SsaDef::kPhi || value.defIndex >= f_.phis.size() ||
                f_.phis[value.defIndex].dest != next || f_.phis[value.defIndex].dead) return false;
            if (std::find(visited.begin(), visited.end(), value.defIndex) != visited.end()) continue;
            if (visited.size() >= kMaxDepth) return false;
            visited.push_back(value.defIndex);
            const auto& args = f_.phis[value.defIndex].args;
            pending.insert(pending.end(), args.begin(), args.end());
        }
        return found;
    }

    /// Upper bound on the significant low bits of a value. A phi cycle that only
    /// moves the value adds nothing, so an argument still being visited counts as 0.
    unsigned significant(SsaId id, unsigned depth = 0) {
        const unsigned full = width(id) * 8u;
        if (!full || full > 64) return 64;
        if (sig_[id] == kActive) return 0;
        if (sig_[id] != kUnset) return sig_[id];
        if (depth > kMaxDepth || !tick()) return full;
        const SsaValue& value = f_.values[id];
        unsigned bits = full;
        if (value.def == SsaDef::kConstant) {
            u64 literal = 0;
            if (constant(id, &literal)) {
                bits = 0;
                while (bits < 64 && (literal >> bits)) ++bits;
            }
            return sig_[id] = static_cast<u8>(bits);
        }
        sig_[id] = kActive;
        if (value.def == SsaDef::kPhi && value.defIndex < f_.phis.size() &&
            f_.phis[value.defIndex].dest == id && !f_.phis[value.defIndex].dead) {
            bits = 0;
            for (SsaId argument : f_.phis[value.defIndex].args)
                bits = std::max(bits, std::min(full, significant(argument, depth + 1)));
        } else if (const SsaInsn* insn = definition(id)) {
            if (insn->op == MintOp::kCopy || insn->op == MintOp::kZeroExt || insn->op == MintOp::kTrunc)
                bits = std::min(full, significant(insn->use[0], depth + 1));
            else if (insn->op == MintOp::kAnd)
                bits = std::min({full, significant(insn->use[0], depth + 1),
                                 significant(insn->use[1], depth + 1)});
        }
        // A result computed under an active phi may rest on that assumption, so only
        // the outermost value is memoized.
        sig_[id] = depth == 0 ? static_cast<u8>(bits) : kUnset;
        return bits;
    }

    Low low(SsaId id) const {
        Low result{id, width(id) * 8u};
        for (unsigned depth = 0; depth < kMaxDepth; ++depth) {
            const SsaInsn* insn = definition(result.root);
            if (!insn || (insn->op != MintOp::kCopy && insn->op != MintOp::kZeroExt &&
                          insn->op != MintOp::kTrunc)) break;
            const unsigned source = width(insn->use[0]) * 8u;
            if (!source || source > 64) break;
            result.root = insn->use[0];
            result.bits = std::min(result.bits, source);
        }
        return result;
    }
    bool same(const Low& a, const Low& b) {
        if (a.root == kNoValue || a.root != b.root) return false;
        if (a.bits == b.bits) return true;
        const unsigned bits = significant(a.root);
        return a.bits >= bits && b.bits >= bits;
    }

    // --- guards -----------------------------------------------------------------

    /// `Equal(x, 0)`, the lifter's boolean negation and zero test.
    bool isZeroTest(SsaId id, SsaId* tested, Address* address = nullptr) const {
        const SsaInsn* insn = definition(id);
        u64 zero = 1;
        if (!insn || insn->op != MintOp::kEqual || !constant(insn->use[1], &zero) || zero != 0) return false;
        *tested = insn->use[0];
        if (address) *address = insn->address;
        return true;
    }
    const SsaInsn* through(SsaId id) const {
        const SsaInsn* insn = definition(id);
        for (unsigned depth = 0; insn && insn->op == MintOp::kCopy && depth < kMaxDepth; ++depth)
            insn = definition(insn->use[0]);
        return insn;
    }
    /// The borrow of `x - c`, that is, unsigned `x < c`.
    bool borrow(SsaId id, SsaId* x, u64* c, Address* address) const {
        const SsaInsn* insn = through(id);
        if (!insn || insn->op != MintOp::kBorrowSub || !constant(insn->use[1], c)) return false;
        *x = insn->use[0];
        *address = insn->address;
        return true;
    }
    SsaId copied(SsaId id) const {
        for (unsigned depth = 0; depth < kMaxDepth; ++depth) {
            const SsaInsn* insn = definition(id);
            if (!insn || insn->op != MintOp::kCopy) break;
            id = insn->use[0];
        }
        return id;
    }
    bool parse(SsaId condition, Range* range) const {
        bool negated = false;
        condition = copied(condition);
        for (unsigned depth = 0; depth < kMaxDepth; ++depth) {
            SsaId x = kNoValue;
            u64 c = 0;
            Address address = 0;
            // lo / hs: x < c, or its negation.
            if (borrow(condition, &x, &c, &address)) {
                if (c == 0) return false;
                *range = Range{low(x), c - 1, !negated, address};
                return true;
            }
            const SsaInsn* insn = definition(condition);
            if (!insn) return false;
            if (insn->op == MintOp::kAnd) {
                // hi: !(x < c) && !(x - c == 0).
                for (unsigned side = 0; side < 2; ++side) {
                    SsaId carry = kNoValue, nonzero = kNoValue, difference = kNoValue;
                    if (!isZeroTest(copied(insn->use[side]), &carry) ||
                        !borrow(carry, &x, &c, &address) ||
                        !isZeroTest(copied(insn->use[1 - side]), &nonzero) ||
                        !isZeroTest(copied(nonzero), &difference)) continue;
                    const SsaInsn* sub = through(difference);
                    u64 other = 0;
                    if (!sub || sub->op != MintOp::kSub || sub->address != address ||
                        !constant(sub->use[1], &other) || other != c) continue;
                    // Each read of w0 is its own truncation of x0, so compare what they hold.
                    const Low compared = low(sub->use[0]), bounded = low(x);
                    if (compared.root != bounded.root || compared.bits != bounded.bits) continue;
                    *range = Range{low(x), c, negated, address};
                    return true;
                }
                return false;
            }
            SsaId inner = kNoValue;
            if (!isZeroTest(condition, &inner) || width(inner) != 1) return false;
            condition = copied(inner);
            negated = !negated;
        }
        return false;
    }
    void collectGuards() {
        for (const SsaBlock& block : f_.blocks) {
            if (!block.insnCount || block.successors.size() != 2) continue;
            const SsaInsn& branch = f_.insns[block.firstInsn + block.insnCount - 1];
            u64 target = 0;
            if (branch.dead || branch.op != MintOp::kCondBranch || !constant(branch.use[1], &target)) continue;
            u32 taken = kNoBlock, fall = kNoBlock;
            for (u32 next : block.successors) {
                if (next >= f_.blocks.size()) continue;
                if (f_.blocks[next].start == target) taken = next;
                else if (f_.blocks[next].start == block.end) fall = next;
            }
            Range range;
            if (taken == kNoBlock || fall == kNoBlock || taken == fall || !parse(branch.use[0], &range) ||
                range.bound >= 256) continue;
            guards_.push_back({block.id, range.whenTrue ? taken : fall, range});
        }
    }

    /// The best fact about `id` on the edge `from` -> `to`.
    bool boundedOnEdge(SsaId id, u32 from, u32 to, Fact* out) {
        u64 literal = 0;
        if (constant(id, &literal)) { *out = Fact{low(id), literal, nullptr, {}}; return true; }
        bool found = false;
        const Low value = low(id);
        for (const Fact& fact : facts_) {
            if ((found && fact.bound >= out->bound) || !same(value, fact.value)) continue;
            const Guard* guard = fact.guard;
            if (guard && !(guard->from == from && guard->to == to) &&
                reachable(from, guard->from, guard->to)) continue;
            *out = fact;
            found = true;
        }
        return found;
    }
    /// Loop rotation repeats the range test on every way into the dispatcher and
    /// joins the tested values in a phi, so no single guard dominates.
    void collectFacts() {
        for (const Guard& guard : guards_) facts_.push_back({guard.range.value, guard.range.bound, &guard, {&guard}});
        std::vector<u8> known(f_.phis.size(), 0);
        for (unsigned round = 0; round < 4; ++round) {
            const size_t before = facts_.size();
            for (size_t index = 0; index < f_.phis.size() && !facts_.empty(); ++index) {
                const SsaPhi& phi = f_.phis[index];
                if (known[index] || phi.dead || phi.block >= f_.blocks.size() || !tick()) continue;
                const auto& from = f_.blocks[phi.block].predecessors;
                if (from.size() < 2 || from.size() != phi.args.size() || !width(phi.dest)) continue;
                Fact joined{{phi.dest, width(phi.dest) * 8u}, 0, nullptr, {}};
                bool bounded = true;
                for (size_t n = 0; n < from.size() && bounded; ++n) {
                    Fact argument;
                    // Repeated predecessors make the edge of an argument ambiguous.
                    bounded = std::count(from.begin(), from.end(), from[n]) == 1 &&
                              boundedOnEdge(phi.args[n], from[n], phi.block, &argument) && argument.bound < 256;
                    joined.bound = std::max(joined.bound, argument.bound);
                    joined.evidence.insert(joined.evidence.end(), argument.evidence.begin(), argument.evidence.end());
                }
                if (!bounded || joined.evidence.empty()) continue;
                known[index] = 1;
                facts_.push_back(std::move(joined));
            }
            if (facts_.size() == before) break;
        }
    }

    bool reachable(u32 destination, u32 cutFrom = kNoBlock, u32 cutTo = kNoBlock) {
        std::vector<u8> seen(f_.blocks.size(), 0);
        std::vector<u32> pending{0};
        seen[0] = 1;
        while (!pending.empty()) {
            const u32 block = pending.back();
            pending.pop_back();
            if (block == destination) return true;
            const auto visit = [&](u32 next) {
                if (next < seen.size() && !seen[next]) { seen[next] = 1; pending.push_back(next); }
            };
            for (u32 next : f_.blocks[block].successors) {
                // An exhausted budget must not look like a proven cut.
                if (!tick()) return true;
                if (block != cutFrom || next != cutTo) visit(next);
            }
            for (const ExceptionCfgEdge& edge : f_.blocks[block].exceptionSuccessors) visit(edge.target);
        }
        return false;
    }

    // --- table ------------------------------------------------------------------

    bool readImmutable(Address address, unsigned size, u64* out) {
        if (!size || size > 8 || address > std::numeric_limits<Address>::max() - size) return false;
        const MemorySegment* segment = image_.memory().segmentAt(address);
        if (!segment || segment->writable() || !(segment->flags & kMemRead) ||
            image_.memory().viewAt(address, size).size() != size ||
            !image_.memory().readUnsigned(address, static_cast<u8>(size), out)) return false;
        reads_.push_back({address, address + size});
        return true;
    }

    bool evaluate(SsaId id, u64* out, bool useIndex, unsigned depth = 0) {
        const unsigned size = width(id);
        if (!size || size > 8 || depth > kMaxDepth || !tick()) return false;
        if (constant(id, out)) return true;
        if (useIndex && same(low(id), bound_)) {
            *out = index_ & mask(size * 8);
            return true;
        }
        const SsaInsn* insn = definition(id);
        if (!insn) return invariant(id, out);
        u64 a = 0, b = 0;
        if (!evaluate(insn->use[0], &a, useIndex, depth + 1)) return false;
        const unsigned input = width(insn->use[0]);
        switch (insn->op) {
            case MintOp::kCopy:
            case MintOp::kZeroExt:
            case MintOp::kTrunc: *out = a & mask(size * 8); return true;
            case MintOp::kSignExt: {
                const u64 sign = u64{1} << (input * 8 - 1);
                *out = ((a ^ sign) - sign) & mask(size * 8);
                return true;
            }
            case MintOp::kLoad:
                if (!readImmutable(a, size, out)) return false;
                if (load_ && load_ != insn) return false;
                load_ = insn;
                return true;
            case MintOp::kAdd: case MintOp::kSub: case MintOp::kMul: case MintOp::kAnd:
            case MintOp::kOr: case MintOp::kXor: case MintOp::kShl: case MintOp::kShrU: case MintOp::kShrS:
                return evaluate(insn->use[1], &b, useIndex, depth + 1) &&
                       foldIntegerBinary(insn->op, a, b, static_cast<u8>(input), static_cast<u8>(size), out);
            default: return false;
        }
    }

    /// The architectural index register of `ldr{b,h,sw,...} w, [xn, xm|wm, ...]`.
    /// The load must consume the guarded value itself, and the base must not depend
    /// on it, so the register captured by the lifter is the index and nothing else.
    bool selector(const SsaBlock& block, GuardedSwitch* result) {
        const u32 first = block.firstInsn, last = first + block.insnCount;
        const auto at = static_cast<size_t>(load_ - f_.insns.data());
        if (at < first || at >= last) return false;
        bool indexed = false;
        for (u32 i = first; i < last && !indexed; ++i) {
            if (f_.insns[i].dead || f_.insns[i].address != load_->address) continue;
            for (SsaId use : f_.insns[i].use) indexed |= use != kNoValue && same(low(use), bound_);
        }
        const SsaInsn* address = through(load_->use[0]);
        u64 base = 0;
        if (!indexed || !address || address->op != MintOp::kAdd || address->address != load_->address ||
            !evaluate(address->use[0], &base, false)) return false;
        u32 word = 0;
        // Load register (register offset), integer: size:111:0:00:opc:1:Rm:option:S:10:Rn:Rt.
        // Instructions are little-endian even in a big-endian image.
        const ByteView bytes = image_.memory().viewAt(load_->address, 4);
        if (bytes.size() != 4) return false;
        for (unsigned n = 0; n < 4; ++n) word |= u32{bytes.data()[n]} << (n * 8);
        if ((word & 0x3f200c00u) != 0x38200800u) return false;
        const unsigned rm = (word >> 16) & 31, option = (word >> 13) & 7;
        if (rm == 31 || (option != 2 && option != 3 && option != 6)) return false;
        result->jump.selectorAddress = load_->address;
        result->jump.selectorRegister = arm64::kXn(rm);
        result->jump.selectorWidth = option == 3 && bound_.bits > 32 ? 8 : 4;
        result->jump.table = base;
        return true;
    }

    bool recover(const SsaBlock& block, const SsaInsn& branch, GuardedSwitch* result) {
        if (!reachable(block.id)) return false;
        // The tightest guard wins: every one that dominates holds at the same time.
        std::vector<const Fact*> order;
        for (const Fact& fact : facts_) order.push_back(&fact);
        std::stable_sort(order.begin(), order.end(),
                         [](const Fact* a, const Fact* b) { return a->bound < b->bound; });
        for (const Fact* fact : order) {
            if (fact->bound < 1) continue;
            // Try the value first: it is cheaper than the reachability cut.
            bound_ = fact->value;
            index_ = 0;
            reads_.clear();
            load_ = nullptr;
            u64 target = 0;
            if (!evaluate(branch.use[0], &target, true) || !load_) continue;
            if (fact->guard && reachable(block.id, fact->guard->from, fact->guard->to)) continue;
            return table(block, branch, *fact, result);
        }
        return false;
    }

    bool table(const SsaBlock& block, const SsaInsn& branch, const Fact& fact, GuardedSwitch* result) {
        reads_.clear();
        GuardedSwitch prepared;
        prepared.jump.branch = branch.address;
        for (index_ = 0; index_ <= fact.bound; ++index_) {
            u64 target = 0;
            load_ = nullptr;
            if (!evaluate(branch.use[0], &target, true) || !load_ || (target & 3) ||
                !image_.memory().isExecutable(target)) return false;
            prepared.jump.switchCases.push_back({index_, target});
            prepared.jump.targets.push_back(target);
        }
        if (!selector(block, &prepared)) return false;
        std::sort(prepared.jump.targets.begin(), prepared.jump.targets.end());
        prepared.jump.targets.erase(std::unique(prepared.jump.targets.begin(), prepared.jump.targets.end()),
                                    prepared.jump.targets.end());
        if (prepared.jump.targets.size() < 2) return false;
        std::sort(reads_.begin(), reads_.end(), [](const auto& a, const auto& b) {
            return a.start != b.start ? a.start < b.start : a.end < b.end;
        });
        for (const IndirectFlowDependency& read : reads_) {
            auto& merged = prepared.dependencies;
            if (!merged.empty() && merged.back().end >= read.start)
                merged.back().end = std::max(merged.back().end, read.end);
            else merged.push_back(read);
        }
        // A runtime fixup may replace bytes the file shows. No relocation writes more
        // than 16 bytes, so anything that can reach the table disqualifies it.
        for (const auto& relocation : image_.relocations()) {
            if (!tick()) return false;
            for (const IndirectFlowDependency& read : prepared.dependencies)
                if (relocation.offset < read.end && relocation.offset + 16 > read.start) return false;
        }
        for (const Guard* guard : fact.evidence)
            prepared.dependencies.push_back({guard->range.address, f_.blocks[guard->from].end});
        prepared.dependencies.push_back({block.start, block.end});
        *result = std::move(prepared);
        return true;
    }
};

}  // namespace

Status recoverGuardedSwitches(const ElfImage& image, const SsaFunction& function,
                              std::vector<GuardedSwitch>* output, const GuardedSwitchOptions& options) {
    if (!output) return Status::error(ErrorCode::kBadFormat, "missing guarded switch output");
    if (function.arch != Arch::kAArch64 || image.memory().hasOverlaps())
        return Status::error(ErrorCode::kUnsupported, "guarded switch recovery requires unambiguous AArch64 code");
    if (function.blocks.empty() || function.blocks.size() > options.maxBlocks ||
        function.insns.size() > options.maxInstructions)
        return Status::error(ErrorCode::kTooLarge, "guarded switch function bounds exceeded");
    return Recovery(image, function, options).run(output);
}

}  // namespace mint
