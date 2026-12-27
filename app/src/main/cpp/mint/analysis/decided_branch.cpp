#include "mint/analysis/decided_branch.h"

#include <algorithm>
#include <cstddef>
#include <utility>

#include "mint/ir/ir_simplify.h"
#include "mint/ir/registers.h"
#include "mint/ir/storage.h"

namespace mint {
namespace {

/// How many instructions are looked at, the jump included.
constexpr size_t kMostInstructions = 12;
/// How many independent questions an answer may leave open while it is looked for.
constexpr size_t kMostQuestions = 6;
/// No longer than so many of the longest instructions.
constexpr Address kLongestReach = kMostInstructions * 16;
/// Steps through the values of one jump. Straight code of this length needs far fewer.
constexpr size_t kMostWork = 4000;
/// An IT instruction of Thumb code makes up to four that follow it conditional.
constexpr size_t kItBlock = 4;

using Id = u32;
constexpr Id kNone = ~Id{0};

/// A value in straight code. Equal numbers stand for equal values.
struct Value {
    enum class Kind : u8 {
        kConstant,
        kRegister,  ///< What the register held before the code.
        kUnknown,   ///< A result that nothing is known about.
        kPart,      ///< Some bytes of `a`.
        kJoined,    ///< `a` with `b` above it.
        kComputed,
    };
    Kind kind = Kind::kUnknown;
    MintOp op = MintOp::kInvalid;
    u8 size = 0;
    Id a = kNone, b = kNone, c = kNone;
    u64 number = 0;  ///< The constant, the place of the register, or the first byte of the part.

    bool operator==(const Value& other) const {
        return kind == other.kind && op == other.op && size == other.size && a == other.a && b == other.b && c == other.c && number == other.number;
    }
};

u64 lowBytes(u64 value, u8 size) { return size >= 8 ? value : value & ((u64{1} << (size * 8)) - 1); }

/// A register that holds 0 or 1.
bool isFlag(Arch arch, u64 offset) {
    switch (arch) {
        case Arch::kAArch64: return offset >= arm64::kFlagN && offset <= arm64::kFlagV;
        case Arch::kArm32: case Arch::kThumb: return offset >= arm32::kFlagN && offset <= arm32::kFlagV;
        case Arch::kX86_32: case Arch::kX86_64: return offset >= x86::kFlagCf && offset <= x86::kFlagOf;
        default: return false;
    }
}

/// The values of a few instructions that run one after another. The last one is the jump in question. The
/// others are put in front of it one at a time, for as long as the answer needs them.
class StraightCode {
public:
    enum class Answer { kOpen, kNever, kNotTaken, kTaken };  ///< kNever: more code in front does not help.

    explicit StraightCode(Arch arch) : arch_(arch), builder_(&code_) { code_.arch = arch; }

    /// False when nothing can be said about the code any more.
    bool prepend(Lifter* lifter, const MemoryMap& memory, const InsnRecord& record) {
        const u32 first = static_cast<u32>(code_.insns.size());
        const ByteView bytes = memory.viewAt(record.address, record.size);
        if (bytes.size() != record.size || lifter->liftInstruction(record.address, bytes, &builder_) != record.size) return false;
        const u32 end = static_cast<u32>(code_.insns.size());
        for (u32 n = first; n < end; ++n) {
            const IrInsn& insn = code_.insns[n];
            if (insn.op == MintOp::kCondBranch && n + 1 == end && insn.b.isConstant()) continue;
            const OpEffects& effects = opEffects(insn.op);
            if (effects.control != ControlFlow::kFallsThrough || effects.registerWrite != Effect::kNone || effects.flagsWrite != Effect::kNone) return false;
        }
        steps_.push_back({first, end});
        return jumps(steps_.size() - 1) || steps_.size() > 1;
    }

    /// True when the instruction in front can change the answer.
    bool matters() const {
        const Step& step = steps_.back();
        for (u32 n = step.first; n < step.end; ++n) {
            const Varnode& dest = code_.insns[n].dest;
            if (dest.isRegister() && std::any_of(needed_.begin(), needed_.end(), [&](const Varnode& node) { return node.overlaps(dest); })) return true;
        }
        return jumps(steps_.size() - 1);
    }

    Answer answer() {
        values_.clear();
        results_.assign(code_.insns.size(), kNone);
        needed_.clear();
        work_ = 0;
        std::vector<Id> questions;
        const auto collect = [&](Id id) {
            if (std::find(questions.begin(), questions.end(), id) == questions.end()) questions.push_back(id);
            return false;
        };
        const Id wanted = condition(0);
        (void)holds(wanted, collect);
        const size_t own = questions.size();
        // The earlier jumps were not taken.
        std::vector<Id> passed;
        for (size_t step = 1; step < steps_.size(); ++step) {
            if (!jumps(step)) continue;
            const size_t before = questions.size();
            const Id id = condition(step);
            (void)holds(id, collect);
            if (questions.size() <= kMostQuestions) passed.push_back(id);
            else questions.resize(before);
        }
        if (own > kMostQuestions || work_ > kMostWork) return Answer::kNever;
        bool seen[2] = {false, false};
        for (u32 answers = 0; answers < u32{1} << questions.size(); ++answers) {
            const auto given = [&](Id id) { return (answers >> (std::find(questions.begin(), questions.end(), id) - questions.begin()) & 1) != 0; };
            if (std::none_of(passed.begin(), passed.end(), [&](Id id) { return holds(id, given); })) seen[holds(wanted, given)] = true;
        }
        if (work_ > kMostWork) return Answer::kNever;
        if (seen[0] != seen[1]) return seen[1] ? Answer::kTaken : Answer::kNotTaken;
        for (size_t n = 0; n < own; ++n) {
            std::vector<Varnode> registers;
            if (leaves(questions[n], &registers)) needed_.insert(needed_.end(), registers.begin(), registers.end());
        }
        return needed_.empty() ? Answer::kNever : Answer::kOpen;
    }

private:
    struct Step { u32 first, end; };

    bool jumps(size_t step) const {
        const Step& at = steps_[step];
        return at.first != at.end && code_.insns[at.end - 1].op == MintOp::kCondBranch;
    }
    Id condition(size_t step) { return before(code_.insns[steps_[step].end - 1].a, step, steps_[step].end - 1); }

    Id remember(const Value& value) {
        const auto known = std::find(values_.begin(), values_.end(), value);
        if (known != values_.end()) return static_cast<Id>(known - values_.begin());
        values_.push_back(value);
        return static_cast<Id>(values_.size() - 1);
    }
    Id make(Value::Kind kind, u8 size, u64 number, Id a = kNone, Id b = kNone) {
        Value value;
        value.kind = kind;
        value.size = size;
        value.number = number;
        value.a = a;
        value.b = b;
        return remember(value);
    }
    Id constant(u64 number, u8 size) { return make(Value::Kind::kConstant, size, lowBytes(number, size)); }
    bool isConstant(Id id) const { return values_[id].kind == Value::Kind::kConstant; }
    bool is(Id id, u64 number) const { return isConstant(id) && values_[id].number == number; }

    /// The value of an operand of operation `index`, which belongs to `step`.
    Id before(const Varnode& node, size_t step, u32 index) {
        if (node.isConstant()) return constant(node.offset, node.size);
        if (node.isRegister() && node.size <= 8 && canonicalUnit(arch_, node).size <= 8) return registerBefore(node.offset, node.size, step, index);
        if (node.isTemp())
            for (u32 n = index; n-- > steps_[step].first;)
                if (code_.insns[n].dest == node) return result(step, n);
        return make(Value::Kind::kUnknown, node.size, code_.insns.size() + ++unknown_);
    }
    Id registerBefore(u64 offset, u8 size, size_t step, u32 index) {
        for (; step < steps_.size(); ++step, index = step < steps_.size() ? steps_[step].end : 0)
            for (u32 n = index; n-- > steps_[step].first;) {
                const Varnode& dest = code_.insns[n].dest;
                if (!dest.overlaps(Varnode::reg(offset, size))) continue;
                // The bytes below and above come from earlier code.
                const u64 low = std::max(offset, dest.offset), high = std::min(offset + size, dest.offset + dest.size);
                Id value = part(result(step, n), static_cast<u8>(low - dest.offset), static_cast<u8>(high - low));
                if (low != offset) value = join(registerBefore(offset, static_cast<u8>(low - offset), step, n), value);
                if (high != offset + size) value = join(value, registerBefore(high, static_cast<u8>(offset + size - high), step, n));
                return value;
            }
        return make(Value::Kind::kRegister, size, offset);
    }
    Id result(size_t step, u32 index) {
        if (results_[index] == kNone) {
            const Id value = compute(step, index);
            results_[index] = value;
        }
        return results_[index];
    }
    Id compute(size_t step, u32 index) {
        const IrInsn& insn = code_.insns[index];
        const u8 size = insn.dest.size;
        const auto unknown = [&] { return make(Value::Kind::kUnknown, size, index); };
        if (size == 0 || size > 8) return unknown();
        const unsigned sources = opInfo(insn.op).sources;
        for (unsigned n = 0; n < sources; ++n) if (insn.source(n).size == 0 || insn.source(n).size > 8) return unknown();
        const auto source = [&](unsigned n) { return before(insn.source(n), step, index); };
        switch (insn.op) {
            case MintOp::kCopy: case MintOp::kTrunc: return insn.a.size < size ? unknown() : part(source(0), 0, size);
            case MintOp::kNeg: return compute(MintOp::kSub, size, constant(0, size), source(0));
            case MintOp::kNot: return compute(MintOp::kXor, size, source(0), constant(~u64{0}, size));
            case MintOp::kZeroExt: case MintOp::kSignExt: case MintOp::kPopCount:
                return compute(insn.op, size, source(0));
            case MintOp::kAdd: case MintOp::kSub: case MintOp::kMul: case MintOp::kAnd: case MintOp::kOr: case MintOp::kXor:
            case MintOp::kShl: case MintOp::kShrU: case MintOp::kShrS: case MintOp::kEqual: case MintOp::kNotEqual:
            case MintOp::kLessU: case MintOp::kLessS: case MintOp::kLessEqU: case MintOp::kLessEqS: {
                const Id a = source(0), b = source(1);
                return compute(insn.op, size, a, b);
            }
            case MintOp::kBorrowSub: {
                const Id a = source(0), b = source(1);
                return compute(MintOp::kLessU, size, a, b);
            }
            case MintOp::kCarryAdd: {
                const Id a = source(0), b = source(1);
                return compute(MintOp::kLessU, size, compute(MintOp::kAdd, values_[a].size, a, b), a);
            }
            case MintOp::kOverflowAdd: case MintOp::kOverflowSub: {
                // The operands of a sum have one sign and the sum the other. A difference overflows the other way round.
                const bool sum = insn.op == MintOp::kOverflowAdd;
                const Id a = source(0), b = source(1);
                const u8 width = values_[a].size;
                const Id total = compute(sum ? MintOp::kAdd : MintOp::kSub, width, a, b);
                const Id signs = compute(MintOp::kAnd, width, compute(MintOp::kXor, width, a, total), compute(MintOp::kXor, width, sum ? total : a, b));
                return compute(MintOp::kLessS, size, signs, constant(0, width));
            }
            case MintOp::kSelect: {
                const Id chosen = source(0), a = source(1), b = source(2);
                if (isConstant(chosen)) return is(chosen, 0) ? b : a;
                return a == b ? a : compute(MintOp::kSelect, size, chosen, a, b);
            }
            default: return unknown();
        }
    }
    /// One operation, with what follows from equal operands and from constants.
    Id compute(MintOp op, u8 size, Id a, Id b = kNone, Id c = kNone) {
        // There is only one form of every comparison, so its opposite has the same question in it.
        if (op == MintOp::kNotEqual || op == MintOp::kLessEqU || op == MintOp::kLessEqS) {
            const Id opposite = op == MintOp::kNotEqual ? compute(MintOp::kEqual, size, a, b)
                              : compute(op == MintOp::kLessEqU ? MintOp::kLessU : MintOp::kLessS, size, b, a);
            return compute(MintOp::kEqual, size, opposite, constant(0, size));
        }
        if (isConstant(a) && (b == kNone || isConstant(b)) && c == kNone) {
            const u64 first = values_[a].number;
            u64 number = 0;
            if (op == MintOp::kPopCount) {
                for (u64 rest = first; rest != 0; rest &= rest - 1) ++number;
                return constant(number, size);
            }
            if (foldConstants(op, size, values_[a].size, first, b == kNone ? 0 : values_[b].number, &number)) return constant(number, size);
        }
        const bool swaps = op == MintOp::kAdd || op == MintOp::kMul || op == MintOp::kAnd || op == MintOp::kOr || op == MintOp::kXor || op == MintOp::kEqual;
        if (swaps && (isConstant(a) || (!isConstant(b) && b < a))) std::swap(a, b);
        const bool zero = b != kNone && is(b, 0);
        const u64 ones = lowBytes(~u64{0}, size);
        switch (op) {
            case MintOp::kXor: case MintOp::kSub:
                if (a == b) return constant(0, size);
                if (zero) return a;
                if (op == MintOp::kXor && opposite(a, b)) return constant(ones, size);
                break;
            case MintOp::kAnd:
                if (a == b || is(b, ones)) return a;
                if (zero) return b;
                if (opposite(a, b)) return constant(0, size);
                break;
            case MintOp::kOr:
                if (a == b || zero) return a;
                if (is(b, ones)) return b;
                if (opposite(a, b)) return constant(ones, size);
                break;
            case MintOp::kAdd: case MintOp::kShl: case MintOp::kShrU: case MintOp::kShrS:
                if (zero) return a;
                break;
            case MintOp::kMul:
                if (zero) return b;
                if (is(b, 1)) return a;
                break;
            case MintOp::kEqual:
                if (a == b) return constant(1, size);
                if (opposite(a, b)) return constant(0, size);
                break;
            case MintOp::kLessU:
                if (a == b || zero) return constant(0, size);
                if (is(a, 0)) return compute(MintOp::kNotEqual, size, b, a);
                break;
            case MintOp::kLessS:
                if (a == b) return constant(0, size);
                break;
            default: break;
        }
        Value value;
        value.kind = Value::Kind::kComputed;
        value.op = op;
        value.size = size;
        value.a = a;
        value.b = b;
        value.c = c;
        return remember(value);
    }
    /// True when every bit of one is the other way round in the other.
    bool opposite(Id a, Id b) const {
        const auto turned = [&](Id from, Id to) {
            const Value& value = values_[to];
            return value.kind == Value::Kind::kComputed && value.op == MintOp::kXor && value.a == from && is(value.b, lowBytes(~u64{0}, value.size));
        };
        return a != kNone && b != kNone && (turned(a, b) || turned(b, a));
    }
    Id part(Id id, u8 from, u8 size) {
        const Value value = values_[id];
        if (from == 0 && size == value.size) return id;
        switch (value.kind) {
            case Value::Kind::kConstant: return constant(value.number >> (from * 8), size);
            case Value::Kind::kRegister: return make(Value::Kind::kRegister, size, value.number + from);
            case Value::Kind::kPart: return part(value.a, static_cast<u8>(value.number + from), size);
            case Value::Kind::kJoined: {
                const u8 low = values_[value.a].size;
                if (from + size <= low) return part(value.a, from, size);
                if (from >= low) return part(value.b, static_cast<u8>(from - low), size);
                break;
            }
            case Value::Kind::kComputed:
                if (value.op != MintOp::kZeroExt && value.op != MintOp::kSignExt) break;
                if (from + size <= values_[value.a].size) return part(value.a, from, size);
                if (value.op == MintOp::kZeroExt && from >= values_[value.a].size) return constant(0, size);
                break;
            default: break;
        }
        return make(Value::Kind::kPart, size, from, id);
    }
    Id join(Id low, Id high) {
        const u8 lowSize = values_[low].size, size = static_cast<u8>(lowSize + values_[high].size);
        if (isConstant(low) && isConstant(high)) return constant(values_[low].number | values_[high].number << (lowSize * 8), size);
        if (is(high, 0)) return compute(MintOp::kZeroExt, size, low);
        return make(Value::Kind::kJoined, size, 0, low, high);
    }

    /// True for a value that can only be 0 or 1.
    bool isTruth(Id id) {
        if (++work_ > kMostWork) return false;
        const Value value = values_[id];
        if (value.kind == Value::Kind::kConstant) return value.number <= 1;
        if (value.kind == Value::Kind::kRegister) return value.size == 1 && isFlag(arch_, value.number);
        if (value.kind == Value::Kind::kPart) return value.number == 0 && isTruth(value.a);
        if (value.kind != Value::Kind::kComputed) return false;
        switch (value.op) {
            case MintOp::kEqual: case MintOp::kLessU: case MintOp::kLessS: return true;
            case MintOp::kAnd: return isTruth(value.a) || isTruth(value.b);
            case MintOp::kOr: case MintOp::kXor: return isTruth(value.a) && isTruth(value.b);
            case MintOp::kZeroExt: return isTruth(value.a);
            case MintOp::kShrU: return is(value.b, value.size * 8 - 1);
            case MintOp::kSelect: return isTruth(value.b) && isTruth(value.c);
            default: return false;
        }
    }
    /// Whether a value is not zero. `question` answers that where nothing more is known.
    template <class Question>
    bool holds(Id id, const Question& question) {
        if (++work_ > kMostWork) return false;
        const Value value = values_[id];
        if (value.kind == Value::Kind::kConstant) return value.number != 0;
        if (value.kind == Value::Kind::kPart && isTruth(id)) return holds(value.a, question);
        if (value.kind != Value::Kind::kComputed) return question(id);
        const auto both = [&] { return isTruth(value.a) && isTruth(value.b); };
        const auto ask = [&](Id part) { return holds(part, question); };
        switch (value.op) {
            case MintOp::kEqual: {
                if (is(value.b, 0)) return !ask(value.a);
                if (!both()) break;
                const bool a = ask(value.a), b = ask(value.b);
                return a == b;
            }
            case MintOp::kAnd: case MintOp::kXor: {
                if (!both()) break;
                const bool a = ask(value.a), b = ask(value.b);
                return value.op == MintOp::kAnd ? a && b : a != b;
            }
            case MintOp::kOr: {
                const bool a = ask(value.a), b = ask(value.b);
                return a || b;
            }
            case MintOp::kZeroExt: case MintOp::kSignExt: return ask(value.a);
            case MintOp::kSelect: {
                const bool chosen = ask(value.a), a = ask(value.b), b = ask(value.c);
                return chosen ? a : b;
            }
            default: break;
        }
        return question(id);
    }
    /// The registers that a value depends on. False when it also depends on something unknown.
    bool leaves(Id id, std::vector<Varnode>* registers) {
        if (++work_ > kMostWork) return false;
        const Value value = values_[id];
        if (value.kind == Value::Kind::kUnknown) return false;
        if (value.kind == Value::Kind::kRegister) registers->push_back(Varnode::reg(value.number, value.size));
        for (const Id source : {value.a, value.b, value.c}) if (source != kNone && !leaves(source, registers)) return false;
        return true;
    }

    Arch arch_;
    IrFunction code_;
    IrBuilder builder_;
    std::vector<Step> steps_;  ///< The jump first.
    std::vector<Value> values_;
    std::vector<Id> results_;  ///< By operation.
    std::vector<Varnode> needed_;
    size_t work_ = 0, unknown_ = 0;
};

/// How many instructions behind it an IT instruction makes conditional. Any other instruction gives 0.
size_t itBlockLength(const MemoryMap& memory, const InsnRecord& record) {
    const ByteView bytes = memory.viewAt(record.address, 2);
    if (bytes.size() != 2 || bytes.data()[1] != 0xbf || (bytes.data()[0] & 0x0f) == 0) return 0;
    // The lowest bit that is set in the mask stands behind the last one.
    size_t length = kItBlock;
    for (unsigned mask = bytes.data()[0] & 0x0f; (mask & 1) == 0; mask >>= 1) --length;
    return length;
}

}  // namespace

class BranchJudge::Way {
public:
    Way(const InsnRecord& jump, const Previous& previous) : previous_(previous) { records_[0] = &jump; }

    const InsnRecord* at(size_t place) {
        for (; looked_ <= place; ++looked_)
            if (const InsnRecord* behind = records_[looked_ - 1]; behind != nullptr) records_[looked_] = previous_(*behind);
        return records_[place];
    }
    void note(Answer* answer) const {
        answer->looked = static_cast<u8>(looked_);
        for (size_t n = 0; n < looked_; ++n) answer->sizes[n] = size(n);
    }
    bool fits(const Answer& answer) {
        for (size_t n = 0; n < answer.looked; ++n) {
            at(n);
            if (size(n) != answer.sizes[n]) return false;
        }
        return true;
    }

private:
    u8 size(size_t place) const { return records_[place] == nullptr ? u8{0} : records_[place]->size; }

    const Previous& previous_;
    std::array<const InsnRecord*, kLongestWay> records_{};
    size_t looked_ = 1;
};

BranchJudge::Answer BranchJudge::judge(const MemoryMap& memory, Arch arch, Way* way) {
    static_assert(kLongestWay == kMostInstructions + kItBlock);
    Answer result;
    result.arch = arch;
    if ((!lifter_.ready() || lifter_.arch() != arch) && !lifter_.open(arch).ok()) return result;
    // An IT instruction further up can make this one conditional, which its own bytes do not say.
    const auto conditional = [&](size_t place) {
        for (size_t n = 0; arch == Arch::kThumb && n <= kItBlock; ++n) {
            const InsnRecord* at = way->at(place + n);
            if (at == nullptr) break;
            if (const size_t length = itBlockLength(memory, *at); length != 0 && n <= length) return true;
        }
        return false;
    };
    StraightCode code(arch);
    for (size_t n = 0; n < kMostInstructions && way->at(n) != nullptr; ++n) {
        if (conditional(n) || !code.prepend(&lifter_, memory, *way->at(n))) break;
        if (n != 0 && !code.matters()) continue;
        const StraightCode::Answer answer = code.answer();
        if (answer == StraightCode::Answer::kNever) break;
        if (answer == StraightCode::Answer::kOpen) continue;
        result.decided = true;
        result.taken = answer == StraightCode::Answer::kTaken;
        result.first = static_cast<u8>(n);
        break;
    }
    way->note(&result);
    return result;
}

bool BranchJudge::decide(const MemoryMap& memory, Arch arch, const InsnRecord& jump, const Previous& previous, DecidedBranch* result) {
    if (static_cast<u8>(arch) >= static_cast<u8>(Arch::kPluginFirst)) return false;
    Way way(jump, previous);
    Answer& answer = known_[jump.address];
    if (answer.arch != arch || !way.fits(answer)) answer = judge(memory, arch, &way);
    if (!answer.decided) return false;
    *result = {jump, way.at(answer.first)->address, answer.taken};
    return true;
}

std::vector<Address> restingOn(const DecidedBranches& branches, Address target) {
    std::vector<Address> result;
    for (auto at = branches.lower_bound(target); at != branches.end() && at->first - target < kLongestReach; ++at)
        if (at->second.first < target) result.push_back(at->first);
    return result;
}

void BranchWalk::add(InsnRecord* record) {
    if (!run_.empty() && (run_.back().flow != FlowKind::kNormal || run_.back().next() != record->address)) run_.clear();
    // Straight code can be long. One instruction more than its readers look at shows them that this is not all.
    if (run_.size() > 2 * kLongestRun) run_.erase(run_.begin(), run_.end() - static_cast<std::ptrdiff_t>(kLongestRun));
    run_.push_back(*record);
    if (record->flow != FlowKind::kCondJump || !record->hasKnownTarget()) return;
    DecidedBranch decision;
    if (judge_ != nullptr && open_.count(record->address) == 0 &&
        judge_->decide(memory_, arch_, *record, [this](const InsnRecord& at) { return previous(at); }, &decision)) {
        decided_.emplace(record->address, decision);
        record->decide(decision.taken);
        run_.back() = *record;
    } else {
        passed_.emplace(record->next(), *record);
    }
}

const InsnRecord* BranchWalk::previous(const InsnRecord& record) const {
    if (entered_.count(record.address) != 0) return nullptr;
    for (size_t n = run_.size(); n-- > 1;) if (run_[n].address == record.address) return &run_[n - 1];
    const auto jump = passed_.find(record.address);
    return jump == passed_.end() ? nullptr : &jump->second;
}

std::vector<DecidedBranch> BranchWalk::enter(Address target) {
    std::vector<DecidedBranch> both;
    std::vector<Address> entries{target};
    while (!entries.empty()) {
        const Address entry = entries.back();
        entries.pop_back();
        if (!entered_.insert(entry).second) continue;
        std::vector<Address> wrong = restingOn(decided_, entry);
        for (size_t n = 0; n < wrong.size(); ++n) {
            const auto found = decided_.find(wrong[n]);
            if (found == decided_.end()) continue;
            both.push_back(found->second);
            decided_.erase(found);
            const DecidedBranch& now = both.back();
            passed_.emplace(now.jump.next(), now.jump);
            if (!now.taken) entries.push_back(now.jump.target);
            // Straight code ends at a jump that goes both ways, so nothing behind it can rest on what is in front of it.
            const std::vector<Address> more = restingOn(decided_, now.jump.address);
            wrong.insert(wrong.end(), more.begin(), more.end());
        }
    }
    return both;
}

}  // namespace mint
