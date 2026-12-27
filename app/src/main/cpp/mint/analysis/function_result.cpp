#include "mint/analysis/function_result.h"

#include <algorithm>
#include <map>
#include <optional>
#include <unordered_set>

#include "mint/analysis/abi_model.h"
#include "mint/analysis/kept_registers.h"
#include "mint/ir/memory_model.h"
#include "mint/ir/registers.h"
#include "mint/ssa/ssa_reduce.h"

namespace mint {
namespace {

constexpr u32 kFromCaller = ~u32{0};
constexpr u8 kAnyWidth = 1;  // A scalar, and the code does not say how wide it is.
constexpr size_t kMaxFunctions = 256;  // Functions one result is followed through. An interpreter loop alone calls a hundred.

bool isCall(MintOp op) { return op == MintOp::kCall || op == MintOp::kCallInd; }

class Evidence {
public:
    Evidence(const SsaFunction& function, const Varnode& integer, const Varnode& floating, bool local)
        : f_(function), integer_(integer), floating_(floating), local_(local),
          integerBit_(keptRegisterBit(function.arch, function.windowsAbi, integer)),
          floatingBit_(keptRegisterBit(function.arch, function.windowsAbi, floating)),
          x86_(function.arch == Arch::kX86_64 || function.arch == Arch::kX86_32) {}

    ResultEvidence collect() {
        findBlocks();
        findReaders();
        for (const SsaInsn& insn : f_.insns) {
            if (insn.dead || !live(insn.block)) continue;
            if (insn.op == MintOp::kTailCall) out_.tails.push_back(exit(static_cast<u32>(&insn - f_.insns.data())));
            if (insn.op == MintOp::kBranchInd) out_.open |= !insn.targetsProven;
            if (insn.op == MintOp::kBranch || insn.op == MintOp::kCondBranch) out_.open |= !memory::internalBranch(f_, insn);
        }
        for (u32 at = 0; at < f_.blocks.size(); ++at) {
            const SsaBlock& block = f_.blocks[at];
            if (!live(at) || !block.successors.empty() || block.insnCount == 0) continue;
            const u32 last = block.firstInsn + block.insnCount - 1;
            if (runsOn(f_.insns[last].op)) out_.tails.push_back({last, block.end});
        }
        const std::vector<u32> integers = lastWrites(integer_);
        out_.separate = floating_.valid() && !local_;
        out_.local = local_;
        if (floating_.valid()) {
            std::vector<Range> way;
            const std::vector<u32> writers = lastWrites(floating_, &way);
            findCounted(writers, integers);
            for (const Range& range : way) for (u32 n = range.first; n < range.end; ++n)
                if ((f_.insns[n].op == MintOp::kStore || f_.insns[n].op == MintOp::kVectorStore) && !f_.insns[n].dead) stored_.insert(scalarFrom(f_.insns[n].use[1]));
            std::vector<SsaId> behind;
            for (u32 index : writers) if (index != kFromCaller && floating(index))
                for (SsaId id : f_.insns[f_.values[source(f_.insns[index].dest)].defIndex].use) behind.push_back(id);
            // A path that leaves the register alone has no result there either. Then a copy that the function reads itself is none.
            if (std::count(writers.begin(), writers.end(), kFromCaller) && !entryRead(floating_)) {
                out_.floatingCalls.clear();
                out_.floatingMoved = movedUnread_;
            }
            out_.floatingCalls.insert(out_.floatingCalls.end(), saved_.begin(), saved_.end());
            // The address such a value was loaded from is no second result.
            read(std::move(behind));
        }
        out_.returns = !integers.empty();
        for (u32 index : integers) integer(index);
        // Code that is not known can use an argument, too.
        out_.absent = guarded_ || (callers_ && !carriesArgument() && !(out_.open && f_.arch != Arch::kX86_64));
        if (x86_ && !f_.windowsAbi) x87();
        return std::move(out_);
    }

private:
    struct Range { u32 first, end; };  // Instructions of one block.

    bool live(u32 block) const { return block < live_.size() && live_[block] != 0; }
    SsaId source(SsaId id) const {
        static const std::vector<bool> none;
        return copySource(f_, id, none);
    }
    bool read(SsaId id) const { return id < read_.size() && read_[id] != 0; }
    ResultEvidence::Exit exit(u32 index) const {
        const SsaInsn& insn = f_.insns[index];
        const SsaId target = insn.op == MintOp::kCallInd ? kNoValue : insn.use[0];
        if (target >= f_.values.size() || f_.values[target].def != SsaDef::kConstant) return {index, kNoAddress};
        return {index, f_.values[target].storage.offset};
    }

    void findBlocks() {
        live_.assign(f_.blocks.size(), 0);
        if (live_.empty()) return;
        live_[0] = 1;
        std::vector<u32> pending{0};
        while (!pending.empty()) {
            const SsaBlock& block = f_.blocks[pending.back()];
            pending.pop_back();
            const auto go = [&](u32 next) {
                if (next >= live_.size() || live_[next]) return;
                live_[next] = 1;
                pending.push_back(next);
            };
            for (u32 next : block.successors) go(next);
            for (const ExceptionCfgEdge& edge : block.exceptionSuccessors) go(edge.target);
        }
    }

    /// Marks what an effect of the function depends on. That a value is returned does not count.
    void findReaders() {
        read_.assign(f_.values.size(), 0);
        std::vector<SsaId> roots;
        for (const SsaInsn& insn : f_.insns) {
            if (insn.dead || !live(insn.block)) continue;
            if (insn.dest != kNoValue && !hasSideEffect(insn.op)) continue;
            roots.insert(roots.end(), std::begin(insn.use), std::end(insn.use));
            roots.insert(roots.end(), insn.callInputs.begin(), insn.callInputs.end());
        }
        read(std::move(roots));
    }
    /// `xorps xmm0, xmm0` or `pcmpeqd xmm0, xmm0`: the result is the same, whatever the register held.
    bool fills(const SsaInsn& insn) const { return fillsRegister(insn.op) && source(insn.use[0]) == source(insn.use[1]); }
    /// The function reads these values, and what they are computed from.
    void read(std::vector<SsaId> pending) { follow(std::move(pending), &read_); }
    /// Marks values, and what they are computed from.
    void follow(std::vector<SsaId> pending, std::vector<u8>* seen) const {
        while (!pending.empty()) {
            const SsaId id = pending.back();
            pending.pop_back();
            if (id >= seen->size() || (*seen)[id]) continue;
            (*seen)[id] = 1;
            const SsaValue& value = f_.values[id];
            if (value.def == SsaDef::kPhi && value.defIndex < f_.phis.size())
                pending.insert(pending.end(), f_.phis[value.defIndex].args.begin(), f_.phis[value.defIndex].args.end());
            if (value.def == SsaDef::kInsn && value.defIndex < f_.insns.size() && f_.insns[value.defIndex].dest == id && !fills(f_.insns[value.defIndex]))
                for (SsaId operand : f_.insns[value.defIndex].use) pending.push_back(operand);
        }
    }

    /// An integer for the caller can be computed from the last number, as in a loop that counts. The number is no result
    /// then, unless it is computed from that integer, too.
    void findCounted(const std::vector<u32>& numbers, const std::vector<u32>& integers) {
        const auto value = [&](u32 index) { return index == kFromCaller || isCall(f_.insns[index].op) ? kNoValue : f_.insns[index].dest; };
        std::vector<SsaId> pending;
        std::vector<u8> behind(f_.values.size());
        for (u32 index : numbers) pending.push_back(value(index));
        follow(std::move(pending), &behind);
        pending.clear();
        for (u32 index : integers) if (const SsaId id = value(index); id < behind.size() && !behind[source(id)]) pending.push_back(id);
        counted_.assign(f_.values.size(), 0);
        follow(std::move(pending), &counted_);
    }

    /// A constant, or the sum of two: `lui a0, 16` and the rest in the load.
    bool constantAddress(SsaId id, u64* address) const {
        const auto constant = [&](SsaId value, u64* out) {
            value = source(value);
            if (value >= f_.values.size() || f_.values[value].def != SsaDef::kConstant) return false;
            *out = f_.values[value].storage.offset;
            return true;
        };
        if (constant(id, address)) return true;
        id = source(id);
        if (id >= f_.values.size() || f_.values[id].def != SsaDef::kInsn) return false;
        const SsaInsn& insn = f_.insns[f_.values[id].defIndex];
        u64 more = 0;
        if (insn.op != MintOp::kAdd || !constant(insn.use[0], address) || !constant(insn.use[1], &more)) return false;
        *address += more;
        if (f_.values[id].storage.size == 4) *address &= 0xffffffff;
        return true;
    }
    bool writes(const SsaInsn& insn, const Varnode& unit) const {
        // A check stands between the result and the return. It has no result itself.
        if (insn.op == MintOp::kCall && insn.checks && (!unit.valid() || leavesAlone(insn, unit))) return false;
        // Every convention lets a call destroy its result registers, and nobody knows what an intrinsic writes.
        if (isCall(insn.op) || insn.op == MintOp::kIntrinsic) return true;
        return insn.dest < f_.values.size() && f_.values[insn.dest].storage == unit;
    }
    bool leavesAlone(const SsaInsn& insn, const Varnode& unit) const { return (insn.kept & (unit == integer_ ? integerBit_ : floatingBit_)) != 0; }
    using Point = std::pair<u32, u32>;  // A block, and an instruction in it or its end.
    std::vector<Point> returns() const {
        std::vector<Point> found;
        for (u32 at = 0; at < f_.blocks.size(); ++at) {
            if (!live(at)) continue;
            const SsaBlock& block = f_.blocks[at];
            for (u32 n = block.firstInsn; n < block.firstInsn + block.insnCount && n < f_.insns.size(); ++n)
                if (f_.insns[n].op == MintOp::kReturn && !f_.insns[n].dead) found.push_back({at, n});
        }
        return found;
    }
    /// The last instructions that wrote `unit` in front of each return, and kFromCaller if there is none on a
    /// path. `way` gets what runs between them and the returns.
    std::vector<u32> lastWrites(const Varnode& unit, std::vector<Range>* way = nullptr) const {
        std::vector<u32> found = writesBefore(returns(), unit, false, way);
        // A result can wait in its register while a function runs that leaves that alone. The call wrote nothing then.
        std::vector<Point> calls;
        for (u32 index : found) if (index != kFromCaller && passesBy(f_.insns[index], unit)) calls.push_back({f_.insns[index].block, index});
        if (calls.empty()) return found;
        const std::vector<u32> waiting = writesBefore(calls, unit, true);
        if (!std::all_of(waiting.begin(), waiting.end(), [&](u32 index) { return index != kFromCaller && forCaller(f_.insns[index], index, unit); })) return found;
        for (const Point& call : calls) found.erase(std::find(found.begin(), found.end(), call.second));
        found.insert(found.end(), waiting.begin(), waiting.end());
        std::sort(found.begin(), found.end());
        found.erase(std::unique(found.begin(), found.end()), found.end());
        return found;
    }
    bool passesBy(const SsaInsn& insn, const Varnode& unit) const { return insn.op == MintOp::kCall && unit.valid() && leavesAlone(insn, unit); }
    /// What the instruction leaves in the register of a result was not put there for a function that is called behind it.
    bool forCaller(const SsaInsn& insn, u32 index, const Varnode& unit) const {
        if (isCall(insn.op) || insn.op == MintOp::kIntrinsic || insn.op == MintOp::kUndefined) return false;
        const SsaValue& value = f_.values[source(insn.dest)];
        const bool wide = f_.arch == Arch::kX86_64;
        // `al` counts the vector registers with arguments, also for a function that takes none. Nothing else is passed in `rax`.
        if (value.def == SsaDef::kConstant) return !insn.read && !(wide && value.storage.offset <= 8);
        if (wide && unit == integer_) return true;
        const bool here = value.def == SsaDef::kInsn && f_.insns[value.defIndex].address == insn.address;
        return here ? !readElsewhere(index) : !insn.read;
    }
    /// The same for the way to other places. `through`: over the calls that leave the register alone.
    std::vector<u32> writesBefore(std::vector<Point> pending, const Varnode& unit, bool through, std::vector<Range>* way = nullptr) const {
        std::vector<u32> found;
        std::vector<u8> seen(f_.blocks.size());
        while (!pending.empty()) {
            const auto [at, end] = pending.back();
            pending.pop_back();
            const SsaBlock& block = f_.blocks[at];
            u32 n = end;
            while (n > block.firstInsn && (!writes(f_.insns[n - 1], unit) || (through && passesBy(f_.insns[n - 1], unit)))) --n;
            if (way != nullptr) way->push_back({n, end});
            if (n > block.firstInsn) {
                found.push_back(n - 1);
                continue;
            }
            if (at == 0) found.push_back(kFromCaller);
            for (u32 previous : block.predecessors) {
                if (!live(previous) || seen[previous]) continue;
                seen[previous] = 1;
                pending.push_back({previous, f_.blocks[previous].firstInsn + f_.blocks[previous].insnCount});
            }
        }
        std::sort(found.begin(), found.end());
        found.erase(std::unique(found.begin(), found.end()), found.end());
        return found;
    }

    /// The machine instruction of `index` leaves something in a register that the rest of the function reads. An x86
    /// division leaves the quotient in `rax` also when only the remainder is wanted.
    bool readElsewhere(u32 index) const { return readElsewhere(index, read_); }
    bool readElsewhere(u32 index, const std::vector<u8>& marks) const {
        const Address address = f_.insns[index].address;
        u32 first = index, end = index + 1;
        while (first > 0 && f_.insns[first - 1].address == address && f_.insns[first - 1].block == f_.insns[index].block) --first;
        while (end < f_.insns.size() && f_.insns[end].address == address && f_.insns[end].block == f_.insns[index].block) ++end;
        SsaId stack = kNoValue;
        for (u32 n = first; n < end; ++n) if (isStackPointer(f_.insns[n].dest)) stack = source(f_.insns[n].dest);
        // What is no register, or is read by nobody, can still be the same value as an address in another instruction.
        const auto marked = [&](SsaId id) { return id < marks.size() && marks[id] != 0; };
        for (u32 n = first; n < end; ++n) {
            const SsaId id = f_.insns[n].dest;
            if (f_.insns[n].read && f_.values[id].storage.isRegister() && source(id) != stack && (marked(id) || marked(source(id)))) return true;
        }
        return false;
    }
    bool isStackPointer(SsaId id) const {
        return x86_ && id < f_.values.size() && f_.values[id].storage.isRegister() && f_.values[id].storage.offset == x86::kRsp;
    }

    /// The function reads a number that the call left in a register of its own.
    bool leavesNumber(const SsaInsn& call) {
        if (wanted_.empty()) wanted_ = readBits(f_, {});
        return std::any_of(call.clobbers.begin(), call.clobbers.end(), [&](SsaId id) {
            const Varnode& storage = f_.values[id].storage;
            return (storage == floating_ || (x86_ && storage == x86::x87Top())) && wanted_[id] != 0;
        });
    }

    void integer(u32 index) {
        if (index == kFromCaller) { callers_ = true; return; }
        const SsaInsn& insn = f_.insns[index];
        if (isCall(insn.op)) {
            out_.calls.push_back(exit(index));
            out_.calls.back().number = leavesNumber(insn);
            return;
        }
        if (insn.op == MintOp::kIntrinsic || insn.op == MintOp::kUndefined) { out_.written = true; return; }
        const SsaId id = source(insn.dest);
        const SsaValue& value = f_.values[id];
        if (value.def == SsaDef::kConstant) {
            // An instruction that needs the number in a register finds it there, too.
            (insn.read ? out_.written : out_.computed) = true;
        } else if (value.def != SsaDef::kInsn || f_.insns[value.defIndex].address != insn.address) {
            (insn.read ? out_.written : out_.moved) = true;
        } else if (restoresCaller(index, id)) {
            callers_ = true;
        } else if (guardsFrame(id)) {
            guarded_ = true;
        } else {
            (readElsewhere(index) ? out_.written : out_.computed) = true;
        }
    }

    /// An address in the frame of this function.
    const MemoryAddress* place(SsaId address) {
        if (addresses_.empty() && !memory::addressFacts(f_, &addresses_).ok()) return nullptr;
        if (address >= addresses_.size() || addresses_[address].kind != MemoryBaseKind::kEntryStack) return nullptr;
        return &addresses_[address];
    }

    /// The number that guards the stack frame. Windows mixes a word of the program with the address of the
    /// frame and keeps it there while the body runs, Linux compares it with a word of the thread behind the
    /// body. A function without a result can use its register for that.
    bool guardsFrame(SsaId id) {
        const SsaInsn& insn = f_.insns[f_.values[id].defIndex];
        if (!x86_ || insn.dest != id || (insn.op != MintOp::kXor && insn.op != MintOp::kSub)) return false;
        const auto loaded = [&](SsaId value) -> const SsaInsn* {
            value = source(value);
            if (value >= f_.values.size() || f_.values[value].def != SsaDef::kInsn) return nullptr;
            const SsaInsn& load = f_.insns[f_.values[value].defIndex];
            return load.op == MintOp::kLoad ? &load : nullptr;
        };
        const auto thread = [&](SsaId value) {
            const SsaInsn* load = loaded(value);
            if (load == nullptr) return false;
            const SsaValue& at = f_.values[source(load->use[0])];
            if (at.def != SsaDef::kInsn || f_.insns[at.defIndex].op != MintOp::kAdd) return false;
            const SsaValue& base = f_.values[source(f_.insns[at.defIndex].use[0])];
            const SsaValue& offset = f_.values[source(f_.insns[at.defIndex].use[1])];
            return base.def == SsaDef::kEntry && (base.storage.offset == x86::kFsBase || base.storage.offset == x86::kGsBase) &&
                   offset.def == SsaDef::kConstant && offset.storage.offset == (f_.arch == Arch::kX86_64 ? 0x28u : 0x14u);
        };
        const auto program = [&](SsaId value) {
            const SsaInsn* load = loaded(value);
            u64 at = 0;
            return load != nullptr && constantAddress(load->use[0], &at);
        };
        const auto mixes = [&](SsaId word, SsaId frame) { return program(word) && (isStackPointer(frame) || place(frame) != nullptr); };
        const auto keeps = [&](const SsaInsn& store) { return store.op == MintOp::kStore && !store.dead && source(store.use[1]) == id && place(store.use[0]) != nullptr; };
        return thread(insn.use[0]) || thread(insn.use[1]) ||
               (insn.op == MintOp::kXor && (mixes(insn.use[0], insn.use[1]) || mixes(insn.use[1], insn.use[0])) && std::any_of(f_.insns.begin(), f_.insns.end(), keeps));
    }

    /// Clang removes an alignment word from the stack with `pop rax` when `rax` holds no result. The word is
    /// the one that `push rax` made room for, whatever else was stored there since.
    bool restoresCaller(u32 index, SsaId id) {
        const SsaInsn& load = f_.insns[f_.values[id].defIndex];
        if (!x86_ || load.op != MintOp::kLoad || load.dest != id) return false;
        const auto sameInstruction = [&](const SsaInsn& other) { return other.address == load.address && isStackPointer(other.dest); };
        const auto near = f_.insns.begin() + index;
        if (!std::any_of(near - std::min<std::ptrdiff_t>(index, 8), near + std::min<std::ptrdiff_t>(f_.insns.end() - near, 8), sameInstruction)) return false;
        const MemoryAddress* slot = place(load.use[0]);
        return slot != nullptr && std::any_of(f_.insns.begin(), f_.insns.end(), [&](const SsaInsn& store) {
            if (store.op != MintOp::kStore || store.dead) return false;
            const SsaId saved = source(store.use[1]);
            if (saved >= f_.values.size() || f_.values[saved].def != SsaDef::kEntry || f_.values[saved].storage != integer_) return false;
            const MemoryAddress* at = place(store.use[0]);
            return at != nullptr && at->offset == slot->offset;
        });
    }

    bool entryRead(const Varnode& unit) const {
        for (SsaId id = 0; id < f_.values.size(); ++id)
            if (f_.values[id].def == SsaDef::kEntry && f_.values[id].storage == unit && read(id)) return true;
        return false;
    }
    /// What the caller had in the result register can be the first argument, and returning that is a result.
    /// Nothing says so, but the use of any argument shows that the function has one.
    bool carriesArgument() const {
        if (f_.arch == Arch::kX86_64) return false;
        if (f_.arch == Arch::kX86_32) return entryRead(integer_);
        std::vector<AbiSlotLayout> slots;
        if (!abiArgumentSlots(f_.arch, {}, &slots).ok()) return true;
        return std::any_of(slots.begin(), slots.end(), [&](const AbiSlotLayout& slot) {
            return slot.kind == AbiStorageKind::kRegister && !slot.floating && entryRead(Varnode::reg(slot.offset, slot.width));
        });
    }

    /// The instruction that left the register of a floating-point result `id` is a scalar out of.
    u32 scalarFrom(SsaId id) const {
        for (unsigned step = 0; step < 8; ++step) {
            id = source(id);
            if (id >= f_.values.size() || f_.values[id].def != SsaDef::kInsn) return kFromCaller;
            const u32 index = f_.values[id].defIndex;
            if (f_.insns[index].op != MintOp::kTrunc && f_.insns[index].op != MintOp::kVectorExtract) return f_.values[id].storage == floating_ ? index : kFromCaller;
            id = f_.insns[index].use[0];
        }
        return kFromCaller;
    }
    /// True when the instruction computes such a result.
    bool floating(u32 index) {
        const SsaInsn& insn = f_.insns[index];
        if (isCall(insn.op)) {
            // `p->x = g()` leaves the value in the register too. Nearly always that is all it does.
            if (stored_.count(index) != 0) return false;
            out_.floatingCalls.push_back(exit(index));
            return false;
        }
        if (insn.op == MintOp::kIntrinsic || insn.op == MintOp::kUndefined) return false;
        const SsaValue& value = f_.values[source(insn.dest)];
        const bool here = value.def == SsaDef::kInsn && f_.insns[value.defIndex].address == insn.address;
        if (value.def == SsaDef::kConstant ? insn.read : here && readElsewhere(index)) return false;
        if (here && readElsewhere(index, counted_)) {
            out_.floatingCounted = true;
            return false;
        }
        std::vector<SsaId> seen;
        const u8 bytes = scalar(insn.dest, &seen);
        u8& found = here || value.def == SsaDef::kConstant ? out_.floating : out_.floatingMoved;
        found = std::max(found, bytes != 0 ? bytes : f_.values[insn.dest].storage.size);
        if (!insn.read) movedUnread_ = std::max(movedUnread_, found);
        return value.def == SsaDef::kInsn;
    }
    /// The part of a whole register that other instructions read.
    u8 readPart(SsaId id) const {
        u8 width = kAnyWidth;
        for (const SsaInsn& insn : f_.insns)
            if (insn.op == MintOp::kTrunc && !insn.dead && insn.dest < f_.values.size() && source(insn.use[0]) == id) width = std::max(width, f_.values[insn.dest].storage.size);
        return width;
    }
    /// Bytes of the scalar in a floating-point register, or zero when it holds a vector.
    u8 scalar(SsaId id, std::vector<SsaId>* seen) {
        id = source(id);
        if (id >= f_.values.size() || seen->size() >= 64) return 0;
        if (std::find(seen->begin(), seen->end(), id) != seen->end()) return kAnyWidth;
        seen->push_back(id);
        const SsaValue& value = f_.values[id];
        if (value.def == SsaDef::kEntry) return readPart(id);
        if (value.def == SsaDef::kConstant) {
            const u64 bits = value.storage.offset, high = bits >> 32;
            const bool boxed = (f_.arch == Arch::kRiscV64 || f_.arch == Arch::kRiscV32) && high == 0xffffffff;
            return bits == 0 ? kAnyWidth : high != 0 && !boxed ? 8 : 4;
        }
        if (value.def == SsaDef::kPhi) {
            u8 width = kAnyWidth;
            for (SsaId argument : f_.phis[value.defIndex].args) {
                const u8 one = scalar(argument, seen);
                if (one == 0) return 0;
                width = std::max(width, one);
            }
            return width;
        }
        const SsaInsn& insn = f_.insns[value.defIndex];
        if (insn.dest != id) {
            if (!isCall(insn.op)) return 0;
            saved_.push_back(exit(value.defIndex));
            saved_.back().moved = true;
            return readPart(id);
        }
        const auto part = [&](SsaId operand) -> u8 {
            const u8 size = operand < f_.values.size() ? f_.values[operand].storage.size : u8(0);
            return size == 4 || size == 8 ? size : 0;
        };
        const auto constant = [&](SsaId operand, u64 expected) {
            operand = source(operand);
            return operand < f_.values.size() && f_.values[operand].def == SsaDef::kConstant && f_.values[operand].storage.offset == expected;
        };
        // A zero can be written wider than the number is.
        if ((insn.op == MintOp::kXor && fills(insn)) || (insn.op == MintOp::kZeroExt && constant(insn.use[0], 0))) return kAnyWidth;
        if (insn.op == MintOp::kZeroExt) return part(insn.use[0]);
        if (insn.op == MintOp::kVectorInsert) {
            // Two words can be the halves of one double, as `vmov d0, r0, r1` writes them.
            const u8 lane = part(insn.use[1]);
            return constant(insn.use[2], 0) ? lane : lane == 4 && constant(insn.use[2], 1) ? 8 : 0;
        }
        if (value.storage.size != 8) return 0;
        // RISC-V fills the upper half of the register with ones around a float.
        return insn.op == MintOp::kOr && (constant(insn.use[0], ~u64{0} << 32) || constant(insn.use[1], ~u64{0} << 32)) ? 4 : 8;
    }

    /// What the returns leave on top of the x87 stack.
    void x87() {
        std::vector<SsaId> pending, seen;
        bool named = false;
        for (const auto& returned : f_.abiReturnValues) {
            if (returned.storage.offset != x86::kSt0) continue;
            named = true;
            if (live(f_.insns[returned.instruction].block)) pending.push_back(returned.value);
        }
        // Where nothing names the register, the last call can have left a number in it.
        if (!named) for (u32 index : lastWrites({})) {
            if (index != kFromCaller) out_.x87Calls.push_back(exit(index));
            else out_.x87Absent = true;
        }
        while (!pending.empty()) {
            const SsaId id = source(pending.back());
            pending.pop_back();
            if (id >= f_.values.size() || std::find(seen.begin(), seen.end(), id) != seen.end()) continue;
            seen.push_back(id);
            const SsaValue& value = f_.values[id];
            if (value.def == SsaDef::kEntry) {
                out_.x87Absent = true;
                continue;
            }
            if (value.def == SsaDef::kPhi) {
                pending.insert(pending.end(), f_.phis[value.defIndex].args.begin(), f_.phis[value.defIndex].args.end());
                continue;
            }
            // A lower register of the stack that nobody filled moved up here.
            const bool below = value.storage.isRegister() && value.storage.offset != x86::kSt0;
            const SsaInsn* insn = value.def == SsaDef::kInsn ? &f_.insns[value.defIndex] : nullptr;
            if (below && insn != nullptr && (insn->dest != id || insn->op == MintOp::kUndefined)) {
                out_.x87Absent = true;
            } else if (insn != nullptr && insn->dest != id) {
                out_.x87Calls.push_back(exit(value.defIndex));
            } else {
                std::vector<SsaId> visited;
                out_.x87 = std::max(out_.x87, x87Width(id, &visited));
            }
        }
        // 64-bit code returns nothing else there than a `long double`.
        if (out_.x87 != 0 && f_.arch == Arch::kX86_64) out_.x87 = x86::kStSize;
    }
    /// How wide the number is that the code puts there. An exact constant does not say, and a sum has at least
    /// the bits of a `double`.
    u8 x87Width(SsaId id, std::vector<SsaId>* seen) const {
        id = source(id);
        if (id >= f_.values.size() || seen->size() >= 64 || std::find(seen->begin(), seen->end(), id) != seen->end()) return kAnyWidth;
        seen->push_back(id);
        const SsaValue& value = f_.values[id];
        u8 width = kAnyWidth;
        if (value.def == SsaDef::kPhi) for (SsaId argument : f_.phis[value.defIndex].args) width = std::max(width, x87Width(argument, seen));
        if (value.def != SsaDef::kInsn) return width;
        const SsaInsn& insn = f_.insns[value.defIndex];
        const SsaId from = source(insn.use[0]);
        if (insn.dest != id) return 8;
        switch (insn.op) {
            case MintOp::kLoad: return x87Kept(insn, value.storage.size, seen);
            case MintOp::kFloatConvert: return from < f_.values.size() && f_.values[from].def != SsaDef::kConstant ? f_.values[from].storage.size : kAnyWidth;
            case MintOp::kFloatAbs: case MintOp::kFloatNeg: return x87Width(from, seen);
            case MintOp::kSelect: return std::max(x87Width(insn.use[1], seen), x87Width(insn.use[2], seen));
            case MintOp::kFloatAdd: case MintOp::kFloatSub: case MintOp::kFloatMul: case MintOp::kFloatDiv:
                return std::max<u8>(8, std::max(x87Width(from, seen), x87Width(insn.use[1], seen)));
            case MintOp::kFloatSqrt: case MintOp::kFloatRound: return std::max<u8>(8, x87Width(from, seen));
            default: return 8;
        }
    }

    /// The whole register is kept in the frame while another function runs, whatever the number in it is.
    u8 x87Kept(const SsaInsn& load, u8 size, std::vector<SsaId>* seen) const {
        u8 width = 0;
        if (size == x86::kStSize) for (const SsaInsn& store : f_.insns)
            if (store.op == MintOp::kStore && !store.dead && distance(store.use[0]) == distance(load.use[0])) width = std::max(width, x87Width(store.use[1], seen));
        return width != 0 ? width : size;
    }
    /// An address as another value and the constant distance from it. The frame can be aligned.
    std::pair<SsaId, u32> distance(SsaId id) const {
        u32 bytes = 0;
        for (unsigned step = 0;; ++step) {
            id = source(id);
            if (step == 16 || id >= f_.values.size() || f_.values[id].def != SsaDef::kInsn) return {id, bytes};
            const SsaInsn& insn = f_.insns[f_.values[id].defIndex];
            const SsaId constant = source(insn.use[1]);
            if ((insn.op != MintOp::kAdd && insn.op != MintOp::kSub) || constant >= f_.values.size() || f_.values[constant].def != SsaDef::kConstant) return {id, bytes};
            const u32 more = static_cast<u32>(f_.values[constant].storage.offset);
            bytes += insn.op == MintOp::kAdd ? more : 0 - more;
            id = insn.use[0];
        }
    }

    const SsaFunction& f_;
    const Varnode integer_, floating_;
    const bool local_;                    // See ResultEvidence.
    const u64 integerBit_, floatingBit_;  // In the masks of kept registers.
    const bool x86_;
    ResultEvidence out_;
    bool callers_ = false;            // A path leaves what the caller had in the integer register.
    bool guarded_ = false;            // A path leaves the guard of the stack frame there.
    std::vector<u8> live_, read_;     // By block and by value.
    std::vector<u8> counted_;         // What an integer for the caller is computed from.
    std::vector<unsigned __int128> wanted_;  // The same as `read_`, by the bits of each value.
    std::vector<ResultEvidence::Exit> saved_;  // Calls that a moved floating-point value comes from.
    std::unordered_set<u32> stored_;           // Calls whose floating-point result is stored behind them.
    u8 movedUnread_ = 0;              // `floatingMoved`, of values that the function itself does not read.
    std::vector<MemoryAddress> addresses_;
};

/// The result of one function. There is no answer for one that does not come back, or that is being asked about already.
using Answer = std::function<std::optional<ResultKind>(Address)>;

/// How wide a value in the integer register is.
ResultKind integerKind(const ResultEvidence& evidence, const Answer& callee) {
    bool wide = evidence.second.written, narrow = evidence.second.absent;
    const auto add = [&](Address target, bool both) {
        const std::optional<ResultKind> kind = callee(target);
        if (!kind || *kind == ResultKind::kUnknown || *kind == ResultKind::kInteger) return;
        // Behind `g() | 1` the second register still holds what the call left there. So it does behind `g(); return 1`.
        if (*kind == ResultKind::kWide) wide |= both;
        else narrow = true;
    };
    for (const SecondResult::Call& call : evidence.second.calls) add(call.target, call.both);
    for (const ResultEvidence::Exit& exit : evidence.tails) add(exit.target, true);
    return narrow ? ResultKind::kNarrow : wide ? ResultKind::kWide : ResultKind::kInteger;
}

/// resultKind(), and no answer when all of it depends on such functions.
std::optional<ResultKind> combined(const ResultEvidence& evidence, const Answer& callee) {
    // Whoever ends by jumping to a function that never comes back learns nothing about its own result there.
    if (!evidence.returns && evidence.tails.empty() && !evidence.open) return std::nullopt;
    // A callee that nobody knows can have left a number on the x87 stack, where 32-bit code returns one.
    u8 x87 = evidence.x87;
    bool hidden = false;
    for (const auto* exits : {&evidence.x87Calls, &evidence.tails}) for (const auto& exit : *exits) {
        const ResultKind kind = callee(exit.target).value_or(ResultKind::kNone);
        x87 = std::max(x87, x87Bytes(kind));
        hidden |= kind == ResultKind::kUnknown && !evidence.separate && !evidence.x87Absent && exits == &evidence.x87Calls;
    }
    if (x87 != 0) return x87 == 4 ? ResultKind::kX87Float : x87 == x86::kStSize ? ResultKind::kX87Extended : ResultKind::kX87Double;
    if (evidence.computed) return integerKind(evidence, callee);
    // Without such a register the value of a callee is in an integer one.
    const auto ask = [&](const ResultEvidence::Exit& exit) {
        const std::optional<ResultKind> kind = callee(exit.target);
        // A function that nobody knows returns a number or a word, not both.
        if (kind == ResultKind::kUnknown && exit.number) return std::optional(ResultKind::kNone);
        return kind && floatingBytes(*kind) != 0 && !evidence.separate && !evidence.local ? std::optional(ResultKind::kUnknown) : kind;
    };
    u8 floating = evidence.floatingMoved;
    bool left = false;
    for (const auto* exits : {&evidence.floatingCalls, &evidence.tails}) for (const auto& exit : *exits) {
        const std::optional<ResultKind> kind = ask(exit);
        floating = std::max(floating, floatingBytes(kind.value_or(ResultKind::kNone)));
        left |= kind == ResultKind::kNone && !exit.moved;
    }
    // Behind a call that has no result there is no value for the caller. What the other ways left in the register
    // is scratch data then, unless nobody else can want it.
    floating = left && evidence.floating == 0 ? 0 : std::max(floating, evidence.floating);
    // A copy of a whole register does not say how wide the number is. Then the other ways do, and a `double` is most likely.
    if (floating != 0) return floating == 4 ? ResultKind::kFloat : floating == 16 ? ResultKind::kVector : ResultKind::kDouble;
    if (evidence.moved) return integerKind(evidence, callee);
    // Nobody computes one half of a result only. The other one can be an argument that comes back.
    bool nothing = evidence.absent, some = evidence.written || (evidence.second.written && !evidence.second.absent), unknown = evidence.open || hidden, circle = false;
    for (const auto* exits : {&evidence.calls, &evidence.tails}) for (const auto& exit : *exits) {
        const std::optional<ResultKind> kind = ask(exit);
        // The number that such a callee returns is in a register of its own, so this one holds nothing.
        nothing |= kind == ResultKind::kNone || (kind && (floatingBytes(*kind) != 0 || x87Bytes(*kind) != 0));
        some |= kind && integerResult(*kind);
        unknown |= kind == ResultKind::kUnknown;
        circle |= !kind;
    }
    // One way back to the caller without a value is enough. What the others leave is scratch data then.
    if (nothing && !hidden) return ResultKind::kNone;
    if (some) return integerKind(evidence, callee);
    if (unknown) return ResultKind::kUnknown;
    return circle && !nothing ? std::nullopt : std::optional(ResultKind::kNone);
}

}  // namespace

ResultEvidence resultEvidence(const SsaFunction& function, const Varnode& floating, bool local) {
    const std::vector<Varnode> registers = abiResultRegisters(function.arch);
    ResultEvidence none;
    none.returns = true;
    if (registers.empty() || function.blocks.empty()) return none;
    if (function.arch == Arch::kDalvik) {  // The instruction itself names the result there.
        none.computed = !function.returnValues.empty();
        return none;
    }
    return Evidence(function, registers.front(), floating, local).collect();
}

ResultKind resultKind(const ResultEvidence& evidence, const std::function<ResultKind(Address)>& callee) {
    return combined(evidence, [&](Address target) {
        const ResultKind kind = callee(target);
        return kind == ResultKind::kNever ? std::nullopt : std::optional(kind);
    }).value_or(ResultKind::kNever);
}

ResultKind resolveResult(Address function, const std::function<ResultSource(Address)>& sources) {
    std::map<Address, std::optional<ResultKind>> known;
    const Answer follow = [&](Address at) -> std::optional<ResultKind> {
        if (at == kNoAddress) return ResultKind::kUnknown;
        // A function that ends by calling itself says nothing about its result there.
        const auto [entry, added] = known.emplace(at, std::nullopt);
        if (!added) return entry->second;
        if (known.size() > kMaxFunctions) return entry->second = ResultKind::kUnknown;
        const ResultSource source = sources(at);
        return entry->second = source.code != nullptr ? combined(*source.code, follow) : source.declared;
    };
    return follow(function).value_or(ResultKind::kNever);
}

}  // namespace mint
