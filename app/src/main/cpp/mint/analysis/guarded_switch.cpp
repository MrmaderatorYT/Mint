#include "mint/analysis/guarded_switch.h"

#include <algorithm>
#include <limits>

#include "mint/analysis/address_entries.h"
#include "mint/analysis/label_tables.h"
#include "mint/ir/memory_analysis.h"
#include "mint/ir/memory_model.h"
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
    Recovery(const ElfImage& image, const SsaFunction& function, const std::vector<SsaRegisterRead>& reads,
             const GuardedSwitchOptions& options)
        : image_(image), f_(function), registers_(reads), o_(options), sig_(function.values.size(), kUnset), calculated_(function.values.size()) {}

    Status run(std::vector<GuardedSwitch>* output) {
        std::vector<const SsaBlock*> open;
        for (const SsaBlock& block : f_.blocks) {
            if (!block.insnCount) continue;
            const SsaInsn& branch = f_.insns[block.firstInsn + block.insnCount - 1];
            if (!branch.dead && branch.op == MintOp::kBranchInd) open.push_back(&block);
        }
        if (open.size() > o_.maxSites) return limit();
        std::vector<GuardedSwitch> result;
        // Unoptimized code keeps the index in a stack slot between the test and the
        // dispatch, and position-independent code for 32-bit x86 the address of its
        // tables across calls. Only what is left open pays for the memory proof.
        for (const Loads loads : {Loads::kOpaque, Loads::kProven, Loads::kConvention}) {
            if (open.empty()) break;
            if (loads == Loads::kConvention && std::none_of(open.begin(), open.end(), [&](const SsaBlock* block) {
                    return waitsInFrame(f_.insns[block->firstInsn + block->insnCount - 1]); })) break;
            if (loads != Loads::kOpaque && !forwardLoads(loads == Loads::kConvention)) continue;
            collectGuards();
            collectFacts();
            std::vector<const SsaBlock*> left;
            for (const SsaBlock* block : open) {
                GuardedSwitch found;
                const bool proven = recover(*block, f_.insns[block->firstInsn + block->insnCount - 1], &found);
                if (work_ >= o_.maxWork) return limit();
                if (proven) result.push_back(std::move(found)); else left.push_back(block);
            }
            open = std::move(left);
        }
        *output = std::move(result);
        return Status::success();
    }

    std::vector<ResolvedIndirectJump> describe(const std::vector<ResolvedIndirectJump>& jumps,
                                               const std::function<bool(SsaId, u64*)>& assume) {
        std::vector<ResolvedIndirectJump> result;
        assume_ = &assume;
        for (const SsaBlock& block : f_.blocks) {
            const SsaInsn* last = block.insnCount ? &f_.insns[block.firstInsn + block.insnCount - 1] : nullptr;
            if (!last || last->dead || last->op != MintOp::kBranchInd) continue;
            for (const ResolvedIndirectJump& jump : jumps) {
                ResolvedIndirectJump found = jump;
                if (jump.branch == last->address && describe(block, &found)) result.push_back(std::move(found));
            }
        }
        return result;
    }

    bool distances(const OpenDistances& table, GuardedSwitch* result) {
        assume_ = &table.assume;
        for (const SsaBlock& block : f_.blocks) {
            const SsaInsn* last = block.insnCount ? &f_.insns[block.firstInsn + block.insnCount - 1] : nullptr;
            if (last && !last->dead && last->op == MintOp::kBranchInd && last->address == table.branch)
                return distances(block, *last, table, result);
        }
        return false;
    }

private:
    static constexpr u8 kUnset = 0xff, kActive = 0xfe;
    /// Which loads are taken for the value that was stored: none, those that the code proves, or also words of the
    /// own frame that wait there while a callee runs. No callee writes there that keeps the calling convention, and
    /// nothing else says that a register still holds its value behind a call.
    enum class Loads : u8 { kOpaque, kProven, kConvention };

    const ElfImage& image_;
    const SsaFunction& f_;
    const std::vector<SsaRegisterRead>& registers_;
    const GuardedSwitchOptions& o_;
    std::vector<u8> sig_;
    std::vector<SsaId> forwarded_;  ///< Per instruction: the stored value a load reads.
    std::vector<Guard> guards_;
    std::vector<Fact> facts_;
    size_t work_ = 0, reduceWork_ = 0;
    const std::function<bool(SsaId, u64*)>* assume_ = nullptr;  ///< Only for an open table, which is no proof.

    // State of the evaluation in progress.
    Low bound_;
    u64 index_ = 0;
    std::vector<IndirectFlowDependency> reads_;
    std::vector<const SsaInsn*> loads_;  ///< Distinct table loads, at most two.
    std::vector<std::pair<u32, u64>> calculated_;  ///< By value: the round that calculated it, and the result.
    u32 round_ = 1;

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
    /// The operand an instruction only passes on, or kNoValue.
    SsaId passed(const SsaInsn* insn) const {
        if (!insn) return kNoValue;
        if (insn->op == MintOp::kCopy) return insn->use[0];
        return forwarded_.empty() ? kNoValue : forwarded_[static_cast<size_t>(insn - f_.insns.data())];
    }
    /// True when the target depends on a word of the own frame, and no store is proven to have left it there.
    bool waitsInFrame(const SsaInsn& branch) const {
        const Varnode sp = Varnode::reg(memory::stackOffset(f_.arch), memory::pointerWidth(f_.arch));
        std::vector<SsaId> pending{branch.use[0]}, seen;
        while (!pending.empty() && seen.size() < 256) {
            const SsaId id = copied(pending.back());
            pending.pop_back();
            if (id >= f_.values.size() || std::find(seen.begin(), seen.end(), id) != seen.end()) continue;
            seen.push_back(id);
            const SsaValue& value = f_.values[id];
            if (value.def == SsaDef::kEntry && value.storage == sp) return true;
            if (value.def == SsaDef::kPhi && value.defIndex < f_.phis.size()) {
                const auto& args = f_.phis[value.defIndex].args;
                pending.insert(pending.end(), args.begin(), args.end());
            } else if (const SsaInsn* insn = definition(id)) {
                pending.insert(pending.end(), std::begin(insn->use), std::end(insn->use));
            }
        }
        return false;
    }
    bool forwardLoads(bool convention) {
        MemoryAnalysisOptions options;
        options.convention = convention;
        options.registerArguments = 3;
        options.allocations = false;
        MemoryAnalysis memory;
        if (!analyzeMemory(f_, &memory, options).ok()) return false;
        std::vector<SsaId> forwarded(f_.insns.size(), kNoValue);
        bool any = false;
        for (const MemoryAccess& access : memory.accesses) {
            const SsaInsn& insn = f_.insns[access.instruction];
            if (access.store || insn.op != MintOp::kLoad || insn.dead || access.reachingValue == kNoValue ||
                access.width != width(insn.dest) || width(access.reachingValue) != width(insn.dest)) continue;
            forwarded[access.instruction] = access.reachingValue;
            any = true;
        }
        if (!any || forwarded == forwarded_) return false;
        forwarded_ = std::move(forwarded);
        guards_.clear();
        facts_.clear();
        sig_.assign(f_.values.size(), kUnset);
        return true;
    }
    /// A literal, or a sum built from literals as `li` and `lui; addi` do.
    bool constant(SsaId id, u64* out, unsigned nested = 0) const {
        for (unsigned depth = 0; depth < kMaxDepth; ++depth) {
            if (id >= f_.values.size()) return false;
            const SsaValue& value = f_.values[id];
            if (value.def == SsaDef::kConstant) {
                if (!value.storage.isConstant()) return false;
                *out = value.storage.offset & mask(value.storage.size * 8u);
                return true;
            }
            const SsaInsn* insn = definition(id);
            if (!insn) return false;
            if (insn->op == MintOp::kAdd || insn->op == MintOp::kShl) {
                u64 a = 0, b = 0;
                return nested < 3 && constant(insn->use[0], &a, nested + 1) && constant(insn->use[1], &b, nested + 1) &&
                       foldIntegerBinary(insn->op, a, b, static_cast<u8>(width(insn->use[0])),
                                         static_cast<u8>(width(id)), out);
            }
            id = passed(insn);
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
            const SsaId source = passed(insn);
            if (source != kNoValue) bits = std::min(full, significant(source, depth + 1));
            else if (insn->op == MintOp::kZeroExt || insn->op == MintOp::kTrunc)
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
            SsaId next = passed(insn);
            if (next == kNoValue && insn && (insn->op == MintOp::kZeroExt || insn->op == MintOp::kTrunc)) next = insn->use[0];
            const unsigned source = width(next) * 8u;
            if (!source || source > 64) break;
            result.root = next;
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
    bool isZeroTest(SsaId id, SsaId* tested) const {
        const SsaInsn* insn = definition(id);
        u64 zero = 1;
        if (!insn || insn->op != MintOp::kEqual || !constant(insn->use[1], &zero) || zero != 0) return false;
        *tested = insn->use[0];
        return true;
    }
    const SsaInsn* through(SsaId id) const { return definition(copied(id)); }
    SsaId copied(SsaId id) const {
        for (unsigned depth = 0; depth < kMaxDepth; ++depth) {
            const SsaId source = passed(definition(id));
            if (source == kNoValue) break;
            id = source;
        }
        return id;
    }
    /// Removes boolean negations. A zero test of a difference is a result, not a negation.
    SsaId positive(SsaId id, bool* negated) const {
        id = copied(id);
        for (unsigned depth = 0; depth < kMaxDepth; ++depth) {
            SsaId inner = kNoValue;
            if (!isZeroTest(id, &inner) || width(inner) != 1) break;
            const SsaInsn* source = through(inner);
            if (!source || source->op == MintOp::kSub) break;
            id = copied(inner);
            *negated = !*negated;
        }
        return id;
    }
    /// An unsigned comparison with a constant, normalized to `x <= bound` or its negation.
    bool compare(SsaId id, Range* range) const {
        const SsaInsn* insn = definition(id);
        if (!insn) return false;
        u64 c = 0;
        const bool strict = insn->op == MintOp::kBorrowSub || insn->op == MintOp::kLessU;
        if (!strict && insn->op != MintOp::kLessEqU) return false;
        if (constant(insn->use[1], &c)) {  // x < c, x <= c
            if (strict && c == 0) return false;
            *range = Range{low(insn->use[0]), strict ? c - 1 : c, true, insn->address};
            return true;
        }
        if (constant(insn->use[0], &c)) {  // c < x, c <= x
            if (!strict && c == 0) return false;
            *range = Range{low(insn->use[1]), strict ? c : c - 1, false, insn->address};
            return true;
        }
        return false;
    }
    /// `x == c`, written as a zero test of the difference that also set the borrow.
    bool equals(SsaId id, const Range& range) const {
        SsaId difference = kNoValue;
        u64 c = 0;
        if (!isZeroTest(id, &difference)) return false;
        const SsaInsn* sub = through(difference);
        if (!sub || sub->op != MintOp::kSub || !constant(sub->use[1], &c) || c != range.bound + 1) return false;
        // Each read of w0 is its own truncation of x0, so compare what they hold.
        const Low compared = low(sub->use[0]);
        return compared.root == range.value.root && compared.bits == range.value.bits;
    }
    bool parse(SsaId condition, Range* range) const {
        bool negated = false;
        condition = positive(condition, &negated);
        if (compare(condition, range)) {
            range->whenTrue ^= negated;
            return true;
        }
        const SsaInsn* insn = definition(condition);
        if (!insn || (insn->op != MintOp::kAnd && insn->op != MintOp::kOr)) return false;
        // Above is !(x < c) && !(x == c). Below or equal is x < c || x == c.
        const bool above = insn->op == MintOp::kAnd;
        for (unsigned side = 0; side < 2; ++side) {
            bool less = false, same = false;
            const SsaId first = positive(insn->use[side], &less), second = positive(insn->use[1 - side], &same);
            if (less != above || same != above || !compare(first, range) || !range->whenTrue ||
                !equals(second, *range)) continue;
            ++range->bound;
            range->whenTrue = above == negated;
            return true;
        }
        return false;
    }
    void collectGuards() {
        for (const SsaBlock& block : f_.blocks) {
            if (!block.insnCount || block.successors.size() != 2) continue;
            const SsaInsn& branch = f_.insns[block.firstInsn + block.insnCount - 1];
            u64 target = 0;
            if (branch.dead || branch.op != MintOp::kCondBranch || !constant(branch.use[1], &target)) continue;
            // A guarded instruction splits its block, so the other side need not start at block.end.
            u32 taken = kNoBlock, fall = kNoBlock;
            for (u32 next : block.successors) {
                if (next >= f_.blocks.size()) continue;
                (f_.blocks[next].start == target ? taken : fall) = next;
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
        // `x & 7`, `x >> 29` and `x % 10` need no guard: the value is bounded where it is defined.
        for (const SsaInsn& insn : f_.insns) {
            u64 c = 0;
            if (insn.dead || insn.dest == kNoValue || !width(insn.dest) || width(insn.dest) > 8 ||
                (insn.op != MintOp::kAnd && insn.op != MintOp::kShrU && insn.op != MintOp::kRemU) ||
                !constant(insn.use[1], &c)) continue;
            const unsigned bits = width(insn.use[0]) * 8u;
            u64 bound = 0;
            if (insn.op == MintOp::kAnd) bound = (c & (c + 1)) == 0 ? c : 0;
            else if (insn.op == MintOp::kRemU) bound = c ? c - 1 : 0;
            else bound = c < bits ? mask(bits - static_cast<unsigned>(c)) : 0;
            if (bound >= 1 && bound < 256) facts_.push_back({low(insn.dest), bound, nullptr, {}});
        }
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

    // --- open table -------------------------------------------------------------

    bool describe(const SsaBlock& block, ResolvedIndirectJump* jump) {
        const SsaInsn& branch = f_.insns[block.firstInsn + block.insnCount - 1];
        const auto& cases = jump->switchCases;
        if (cases.empty() || cases.size() > 256) return false;
        std::vector<Low> tried;
        for (const SsaId id : slice(branch.use[0])) {
            bound_ = low(id);
            if (std::any_of(tried.begin(), tried.end(), [&](const Low& other) { return same(other, bound_); })) continue;
            tried.push_back(bound_);
            if (!std::all_of(cases.begin(), cases.end(), [&](const SwitchCaseTarget& item) {
                    u64 address = 0;
                    index_ = item.value;
                    reads_.clear();
                    return target(branch, &address) && address == item.target;
                })) continue;
            GuardedSwitch found;
            found.jump = *jump;
            found.jump.openEnded = true;
            if (!selector(block, cases.back().value, &found)) continue;
            *jump = std::move(found.jump);
            return true;
        }
        return false;
    }

    /// Empty bytes in front of something that starts at a multiple of 2, 4, 8 or 16 are no cases. They look like the
    /// distance to the first label, and another entry leads there, too.
    void dropFill(Address end, Address start, Address size, std::vector<SwitchCaseTarget>* cases) const {
        const Address space = std::min<Address>(16, end & (~end + 1));
        for (Address slot = end - size; end - slot < space && !cases->empty(); slot -= size) {
            const SwitchCaseTarget last = cases->back();
            u64 distance = 0;
            if (start + last.value * size != slot || !image_.memory().readUnsigned(slot, static_cast<u8>(size), &distance) || distance != 0 ||
                std::none_of(cases->begin(), std::prev(cases->end()), [&](const SwitchCaseTarget& item) { return item.target == last.target; })) return;
            cases->pop_back();
        }
    }

    /// The entries for index 0, 1, 2 ... of the value that is the index: with it the reads start at the table and go
    /// on without a gap.
    bool distances(const SsaBlock& block, const SsaInsn& branch, const OpenDistances& table, GuardedSwitch* result) {
        constexpr size_t kMostEntries = 256;
        std::vector<Low> tried;
        for (const SsaId id : slice(branch.use[0])) {
            bound_ = low(id);
            if (std::any_of(tried.begin(), tried.end(), [&](const Low& other) { return same(other, bound_); })) continue;
            tried.push_back(bound_);
            u64 first = 0;
            index_ = 0;
            reads_.clear();
            if (!target(branch, &first) || reads_.size() != 1) continue;
            const Address size = reads_[0].end - reads_[0].start;
            const Address start = table.inData ? reads_[0].start : size == 4 ? (table.start + 3) & ~Address{3} : table.start;
            GuardedSwitch found;
            ResolvedIndirectJump& jump = found.jump;
            Address slot = start, code = table.endOf(start);
            bool stops = false;  // The entry leads elsewhere.
            for (; slot < code && index_ <= kMostEntries && !(index_ != 0 && table.isCode(slot)); ++index_) {
                u64 address = 0;
                reads_.clear();
                stops = !target(branch, &address) || reads_.size() != 1 || reads_[0].start != slot || (address >= start && address < reads_[0].end);
                const OpenDistances::Place place = stops ? OpenDistances::Place::kElsewhere : table.placeAt(address);
                if ((stops = place == OpenDistances::Place::kElsewhere)) break;
                slot = reads_[0].end;
                if (place == OpenDistances::Place::kNothing) continue;
                if (address > start) code = std::min<Address>(code, address);
                jump.switchCases.push_back({index_, address});
                jump.targets.push_back(address);
            }
            if (work_ >= o_.maxWork) return false;
            std::sort(jump.targets.begin(), jump.targets.end());
            jump.targets.erase(std::unique(jump.targets.begin(), jump.targets.end()), jump.targets.end());
            // A byte fills up a table of bytes when their number is odd.
            if (jump.targets.size() < 2 || index_ > kMostEntries || (stops && size < 4 && (table.inData || size != 1 || slot + 1 != code))) continue;
            dropFill(slot, start, size, &jump.switchCases);
            // With the entry that ended the table. There is none where the segment ends, too.
            found.dependencies.push_back({start, std::min(slot + size, image_.memory().segmentAt(start)->end())});
            reads_.clear();
            const auto relocations = image_.relocationsIn(start - std::min<Address>(start, 15), slot);
            if (!std::all_of(relocations.begin(), relocations.end(), [&](const ElfRelocation* item) { return slides(*item, found.dependencies[0]); })) return false;
            jump.branch = branch.address;
            jump.table = start;
            jump.openEnded = true;
            (void)selector(block, jump.switchCases.back().value, &found);
            *result = std::move(found);
            return true;
        }
        return false;
    }

    // --- table ------------------------------------------------------------------

    /// The word that corrects a whole entry when the loader places the image, or null.
    const ElfRelocation* corrected(Address address, unsigned size) const {
        const ElfRelocation* relocation = size == image_.pointerSize() ? image_.relocationAt(address) : nullptr;
        return relocation && placesOwnAddress(image_, *relocation) ? relocation : nullptr;
    }
    bool readImmutable(Address address, unsigned size, u64* out) {
        if (!size || size > 8 || address > std::numeric_limits<Address>::max() - size) return false;
        const MemorySegment* segment = image_.memory().segmentAt(address);
        if (!segment || !image_.fixedOnceLoaded(address, size) || !(segment->flags & kMemRead) ||
            image_.memory().viewAt(address, size).size() != size ||
            !(corrected(address, size) ? image_.resolvePointer(address, out)
                                       : image_.memory().readUnsigned(address, static_cast<u8>(size), out))) return false;
        reads_.push_back({address, address + size});
        return true;
    }

    /// Starts a calculation for one index.
    void begin() {
        loads_.clear();
        ++round_;
    }
    /// A value that others share is calculated once.
    bool evaluate(SsaId id, u64* out, unsigned depth = 0) {
        const bool valid = id < calculated_.size();
        if (valid && calculated_[id].first == round_) {
            *out = calculated_[id].second;
            return true;
        }
        if (!compute(id, out, depth) && !(assume_ && (*assume_)(id, out))) return false;
        if (valid) calculated_[id] = {round_, *out};
        return true;
    }
    bool compute(SsaId id, u64* out, unsigned depth) {
        const unsigned size = width(id);
        if (!size || size > 8 || depth > kMaxDepth || !tick()) return false;
        if (constant(id, out)) return true;
        if (same(low(id), bound_)) {
            *out = index_ & mask(size * 8);
            return true;
        }
        const SsaInsn* insn = definition(id);
        if (!insn) return invariant(id, out);
        if (const SsaId source = passed(insn); source != kNoValue) return evaluate(source, out, depth + 1);
        u64 a = 0, b = 0;
        if (!evaluate(insn->use[0], &a, depth + 1)) return false;
        const unsigned input = width(insn->use[0]);
        switch (insn->op) {
            case MintOp::kZeroExt:
            case MintOp::kTrunc: *out = a & mask(size * 8); return true;
            case MintOp::kSignExt: {
                const u64 sign = u64{1} << (input * 8 - 1);
                *out = ((a ^ sign) - sign) & mask(size * 8);
                return true;
            }
            case MintOp::kLoad:
                if (!readImmutable(a, size, out)) return false;
                if (std::find(loads_.begin(), loads_.end(), insn) == loads_.end()) {
                    // A second level maps the index to a slot of the address table.
                    if (loads_.size() >= 2) return false;
                    loads_.push_back(insn);
                }
                return true;
            case MintOp::kNot: *out = ~a & mask(size * 8); return true;
            case MintOp::kSelect:
                // A predicated write before the dispatch depends on the guard's own condition.
                return evaluate(insn->use[a != 0 ? 1 : 2], out, depth + 1);
            case MintOp::kBorrowSub:
                if (!evaluate(insn->use[1], &b, depth + 1)) return false;
                *out = a < b;
                return true;
            case MintOp::kAdd: case MintOp::kSub: case MintOp::kMul: case MintOp::kAnd:
            case MintOp::kOr: case MintOp::kXor: case MintOp::kShl: case MintOp::kShrU: case MintOp::kShrS:
            case MintOp::kEqual: case MintOp::kNotEqual: case MintOp::kLessU: case MintOp::kLessEqU:
            case MintOp::kLessS: case MintOp::kLessEqS:
                return evaluate(insn->use[1], &b, depth + 1) &&
                       foldIntegerBinary(insn->op, a, b, static_cast<u8>(input), static_cast<u8>(size), out);
            default: return false;
        }
    }

    /// Where the lifter can copy the index: the last instruction of the dispatcher that
    /// reads a register whose low half is exactly the index, for every value the guard admits.
    bool selector(const SsaBlock& block, u64 bound, GuardedSwitch* result) {
        const unsigned word = f_.arch == Arch::kAArch64 || f_.arch == Arch::kX86_64 || f_.arch == Arch::kRiscV64 ? 8 : 4;
        for (auto read = registers_.rbegin(); read != registers_.rend(); ++read) {
            const unsigned held = width(read->value);
            if (read->block != block.id || read->address < block.start || read->address > result->jump.branch ||
                held != word || read->storage.size != word) continue;
            const unsigned bytes = bound_.bits > 32 ? held : 4;
            // The register that the guard tested. A caller can leave anything above a 32-bit parameter,
            // and the selector does not read that half either.
            Low part = low(read->value);
            part.bits = std::min(part.bits, bytes * 8);
            const bool tested = same(part, bound_);
            bool exact = true;
            for (index_ = 0; index_ <= bound && exact && !tested; ++index_) {
                u64 value = 0;
                begin();
                exact = evaluate(read->value, &value) && loads_.empty() && (value & mask(bytes * 8)) == index_;
            }
            if (!exact) continue;
            result->jump.selectorAddress = read->address;
            result->jump.selectorRegister = read->storage.offset;
            result->jump.selectorWidth = static_cast<u8>(bytes);
            return true;
        }
        return false;
    }

    /// Values the branch operand is computed from, without following phis.
    std::vector<SsaId> slice(SsaId id) {
        std::vector<SsaId> seen{id};
        for (size_t next = 0; next < seen.size() && seen.size() < 512 && tick(); ++next) {
            const SsaInsn* insn = definition(seen[next]);
            if (const SsaId source = passed(insn); source != kNoValue) {
                if (std::find(seen.begin(), seen.end(), source) == seen.end()) seen.push_back(source);
            } else if (insn) for (SsaId use : insn->use)
                if (use != kNoValue && std::find(seen.begin(), seen.end(), use) == seen.end()) seen.push_back(use);
        }
        return seen;
    }

    /// The branch target for the current index, with the mode bit checked and removed.
    bool target(const SsaInsn& branch, u64* out) {
        SsaId id = branch.use[0];
        const bool arm = f_.arch == Arch::kArm32 || f_.arch == Arch::kThumb;
        u64 clear = 0;
        const SsaInsn* insn = definition(id);
        const bool interworking = arm && insn && insn->op == MintOp::kAnd && constant(insn->use[1], &clear) &&
                                  clear == 0xfffffffeu;
        if (interworking) id = insn->use[0];
        begin();
        // Without a table the jump leads into a row of branches, or into the middle of an unrolled loop.
        if (!evaluate(id, out)) return false;
        // The case has to be decoded in the mode of the dispatcher.
        if (interworking && (*out & 1) != (f_.arch == Arch::kThumb ? 1u : 0u) &&
            (f_.arch != Arch::kThumb || !staysInThumb(image_, branch.address))) return false;
        if (interworking) *out &= ~u64{1};
        const unsigned align = f_.arch == Arch::kAArch64 || f_.arch == Arch::kArm32 ? 4
            : f_.arch == Arch::kThumb || f_.arch == Arch::kRiscV32 || f_.arch == Arch::kRiscV64 ? 2 : 1;
        return *out % align == 0 && image_.memory().isExecutable(*out);
    }

    /// What arithmetic leaves of a byte next to the table, such as `byte % 7`. The table then has a word for each
    /// value of that and not for each byte. Has its own budget: without this fact the byte still works.
    bool reduce(const Low& byte, const std::vector<SsaId>& used, Fact* fact) {
        std::swap(work_, reduceWork_);
        bool found = false;
        for (size_t n = 0; n < used.size() && !found; ++n) {
            const SsaInsn* insn = definition(used[n]);
            const Low value = low(used[n]);
            if (!insn || insn->op == MintOp::kLoad || insn->op == MintOp::kShl || same(value, byte)) continue;
            std::vector<u8> seen(255, 0);
            u64 most = 0;
            bound_ = byte;
            for (index_ = 0; index_ < 256 && most < seen.size(); ++index_) {
                u64 rest = 0;
                begin();
                if (!evaluate(used[n], &rest) || !loads_.empty()) rest = seen.size();
                if (rest < seen.size()) seen[rest] = 1;
                most = std::max(most, rest);
            }
            found = most >= 1 && most < seen.size() && std::count(seen.begin(), seen.end(), 1) == static_cast<std::ptrdiff_t>(most + 1);
            if (found) *fact = {value, most, nullptr, {}};
        }
        std::swap(work_, reduceWork_);
        return found;
    }

    bool recover(const SsaBlock& block, const SsaInsn& branch, GuardedSwitch* result) {
        if (!reachable(block.id)) return false;
        // The tightest guard wins: every one that dominates holds at the same time.
        const std::vector<SsaId> used = slice(branch.use[0]);
        std::vector<const Fact*> order;
        for (const Fact& fact : facts_)
            if (std::find(used.begin(), used.end(), fact.value.root) != used.end()) order.push_back(&fact);
        std::stable_sort(order.begin(), order.end(),
                         [](const Fact* a, const Fact* b) { return a->bound < b->bound; });
        // Behind the end of a table of distances other numbers follow that lead somewhere too.
        std::vector<Fact> bytes;
        if (isTableWord(f_, branch.use[0], image_.pointerSize())) for (const SsaId id : used) {
            const Low value = low(id);
            if (value.bits == 8 && std::none_of(bytes.begin(), bytes.end(), [&](const Fact& fact) { return same(fact.value, value); }))
                bytes.push_back({value, 255, nullptr, {}});
        }
        Fact rest;
        if (std::any_of(bytes.begin(), bytes.end(), [&](const Fact& fact) { return reduce(fact.value, used, &rest); }))
            bytes.insert(bytes.begin(), std::move(rest));
        for (const Fact& fact : bytes) order.push_back(&fact);
        std::vector<const Fact*> failed;
        for (const Fact* fact : order) {
            // A wider bound of the same value has the same cases and more.
            if (fact->bound < 1 || std::any_of(failed.begin(), failed.end(), [&](const Fact* other) {
                    return other->bound <= fact->bound && same(other->value, fact->value); })) continue;
            // Try the value first: it is cheaper than the reachability cut.
            bound_ = fact->value;
            index_ = 0;
            reads_.clear();
            u64 first = 0;
            if (!target(branch, &first)) continue;
            if (fact->guard && reachable(block.id, fact->guard->from, fact->guard->to)) continue;
            if (!table(block, branch, *fact, result)) { failed.push_back(fact); continue; }
            result->byteIndex = !bytes.empty() && fact >= &bytes.front() && fact <= &bytes.back();
            return true;
        }
        return false;
    }

    /// The loader moves a table entry together with the image, so the entry names the
    /// same code wherever the image is loaded. The correction must cover one whole entry
    /// or lie entirely outside the table.
    bool slides(const ElfRelocation& relocation, const IndirectFlowDependency& range) const {
        const unsigned size = relocation.type == 0x80000103u ? 4 : relocation.type == 0x8000010au ? 8
            : placesOwnAddress(image_, relocation) ? image_.pointerSize() : 0;
        if (!size) return false;
        if (relocation.offset + size <= range.start) return true;
        return std::any_of(reads_.begin(), reads_.end(), [&](const IndirectFlowDependency& read) {
            return read.start == relocation.offset && read.end == read.start + size;
        });
    }

    bool table(const SsaBlock& block, const SsaInsn& branch, const Fact& fact, GuardedSwitch* result) {
        reads_.clear();
        GuardedSwitch prepared;
        prepared.jump.branch = branch.address;
        for (index_ = 0; index_ <= fact.bound; ++index_) {
            u64 address = 0;
            if (!target(branch, &address)) return false;
            if (index_ == 0 && !reads_.empty()) prepared.jump.table = reads_.front().start;
            prepared.jump.switchCases.push_back({index_, address});
            prepared.jump.targets.push_back(address);
        }
        const std::vector<IndirectFlowDependency> tables = reads_;
        if (!selector(block, fact.bound, &prepared)) return false;
        reads_ = tables;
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
        for (const IndirectFlowDependency& read : prepared.dependencies)
            for (const ElfRelocation* relocation : image_.relocationsIn(read.start - std::min<Address>(read.start, 15), read.end))
                if (!tick() || !slides(*relocation, read)) return false;
        for (const Guard* guard : fact.evidence)
            prepared.dependencies.push_back({std::min(guard->range.address, f_.blocks[guard->from].start),
                                             f_.blocks[guard->from].end});
        prepared.dependencies.push_back({block.start, block.end});
        *result = std::move(prepared);
        return true;
    }
};

}  // namespace

Status recoverGuardedSwitches(const ElfImage& image, const SsaFunction& function,
                              const std::vector<SsaRegisterRead>& registers,
                              std::vector<GuardedSwitch>* output, const GuardedSwitchOptions& options) {
    if (!output) return Status::error(ErrorCode::kBadFormat, "missing guarded switch output");
    if (function.arch == Arch::kUnknown || function.arch == Arch::kDalvik || function.arch >= Arch::kPluginFirst ||
         image.memory().hasOverlaps())
        return Status::error(ErrorCode::kUnsupported, "guarded switch recovery requires unambiguous native code");
    if (function.blocks.empty() || function.blocks.size() > options.maxBlocks ||
        function.insns.size() > options.maxInstructions)
        return Status::error(ErrorCode::kTooLarge, "guarded switch function bounds exceeded");
    return Recovery(image, function, registers, options).run(output);
}

std::vector<ResolvedIndirectJump> indexOpenTables(const ElfImage& image, const SsaFunction& function,
                                                  const std::vector<SsaRegisterRead>& registers,
                                                  const std::vector<ResolvedIndirectJump>& jumps,
                                                  const std::function<bool(SsaId, u64*)>& assume) {
    if (function.blocks.empty() || image.memory().hasOverlaps()) return {};
    const GuardedSwitchOptions options;
    return Recovery(image, function, registers, options).describe(jumps, assume);
}

bool readOpenDistances(const ElfImage& image, const SsaFunction& function, const std::vector<SsaRegisterRead>& registers,
                       const OpenDistances& table, GuardedSwitch* output) {
    if (function.blocks.empty() || image.memory().hasOverlaps()) return false;
    const GuardedSwitchOptions options;
    return Recovery(image, function, registers, options).distances(table, output);
}

}  // namespace mint
