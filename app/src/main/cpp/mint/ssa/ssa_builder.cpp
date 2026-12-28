#include "mint/ssa/ssa_builder.h"

#include <algorithm>
#include <unordered_map>
#include <utility>
#include <vector>

#include "mint/base/cancellation.h"
#include "mint/base/analysis_budget.h"
#include "mint/ir/dominance.h"
#include "mint/ir/registers.h"
#include "mint/ir/storage.h"
#include "mint/plugin/architecture_bridge.h"

namespace mint {
namespace {

struct VarKey {
    Space space = Space::kInvalid;
    u64 offset = 0;
    u8 size = 0;

    bool operator==(const VarKey& other) const {
        return space == other.space && offset == other.offset && size == other.size;
    }
};

struct VarKeyHash {
    size_t operator()(const VarKey& key) const {
        size_t result = static_cast<size_t>(key.space);
        result = result * 1315423911u + static_cast<size_t>(key.offset);
        result = result * 1315423911u + key.size;
        return result;
    }
};

struct ConstantKey {
    u64 value = 0;
    u8 size = 0;

    bool operator==(const ConstantKey& other) const {
        return value == other.value && size == other.size;
    }
};

struct ConstantKeyHash {
    size_t operator()(const ConstantKey& key) const {
        return static_cast<size_t>(key.value ^ (key.value >> 32) ^
                                   (u64(key.size) * 0x9e3779b9u));
    }
};

/// The register a value is returned in, or an invalid varnode when the convention
/// for this architecture is not modelled.
Varnode resultRegister(Arch arch) {
    switch (arch) {
        case Arch::kAArch64: return Varnode::reg(arm64::kXn(0), 8);
        case Arch::kX86_64: return Varnode::reg(x86::kRax, 8);
        case Arch::kX86_32:return Varnode::reg(x86::kRax,4);
        case Arch::kArm32:case Arch::kThumb:return Varnode::reg(arm32::kRn(0),4);
        case Arch::kRiscV32:case Arch::kRiscV64:return Varnode::reg(riscv::kXn(10),arch==Arch::kRiscV32?4:8);
        default:{const auto candidates=abiResultRegisters(arch);return candidates.empty()?Varnode::invalid():candidates[0];}
    }
}

bool isCall(MintOp op) { return op == MintOp::kCall || op == MintOp::kCallInd; }
constexpr size_t kMaxIntrinsicClobbers = 1000000;

class Builder {
public:
    Builder(const IrFunction& input, SsaFunction* output, SsaBuildStats* stats,
            std::vector<SsaRegisterRead>* dispatchReads)
        : input_(input), output_(output), stats_(stats), dispatchReads_(dispatchReads) {}

    Status run();

private:
    const IrFunction& input_;
    SsaFunction* output_;
    SsaBuildStats localStats_;
    budget::Counter links_{"SSA links", budget::limits().ssaLinks};
    SsaBuildStats* stats_ = nullptr;
    std::vector<SsaRegisterRead>* dispatchReads_ = nullptr;

    Dominance dominance_;
    std::vector<VarKey> variables_;
    std::unordered_map<VarKey, u32, VarKeyHash> variableIds_;
    /// In front of the map: the first variable seen at each register and temporary.
    /// Nearly every operand has the width of that one.
    std::vector<u32> atRegister_, atTemporary_;
    /// Variables and the blocks that define them, in any order and with repeats.
    std::vector<std::pair<u32, u32>> definedIn_;
    std::vector<std::vector<u32>> phiVariables_;
    /// The value each variable has at this point of the walk, kNoValue before its first
    /// definition, and the values that later definitions replaced: leaving a subtree
    /// undoes exactly its own.
    std::vector<SsaId> current_;
    std::vector<std::pair<u32, SsaId>> replaced_;
    std::vector<SsaId> entryValues_;  // By variable.
    std::unordered_map<ConstantKey, SsaId, ConstantKeyHash> constants_;
    /// Variable indices a call destroys — only those the function mentions at all — and
    /// the bits that stand for them in IrInsn::kept.
    std::vector<u32> callerSaved_;
    std::vector<u64> callerSavedBits_;
    std::vector<u32> intrinsicClobbers_;
    /// Per block one bit for each variable, set when it is live on entry. Phis go only
    /// where a variable is live, which is what keeps the form from filling up with phis
    /// for values nobody reads.
    std::vector<u64> liveIn_;
    size_t words_ = 0;  // Of one block in `liveIn_`.
    static void mark(u64* bits, u32 variable) { bits[variable / 64] |= u64{1} << (variable % 64); }
    static bool marked(const u64* bits, u32 variable) { return bits[variable / 64] >> (variable % 64) & 1; }

    SsaBuildStats* statsOut();
    u32 variableFor(const Varnode& node, bool create);
    Status validateInput() const;
    SsaId newValue(const Varnode& storage, SsaDef def, u32 defIndex);
    SsaId constant(const Varnode& node);
    SsaId entryValue(u32 variable);
    SsaId currentValue(u32 variable, bool temporaryRead);
    SsaId read(const Varnode& node);
    Status collectClobbers();
    const std::vector<u32>& clobbers(MintOp op) const;
    /// True when `insn` is a call that leaves entry `n` of clobbers() alone.
    bool keeps(const IrInsn& insn, size_t n) const { return insn.op == MintOp::kCall && (insn.kept & callerSavedBits_[n]) != 0; }
    void computeVariableLiveness();
    void placePhis();
    void materializePhis();
    void define(u32 variable, SsaId value);
    void renameTree(u32 root, std::vector<u8>* visited);
    void renameBlock(u32 block);
    void fillPhiArgument(u32 from, u32 successor, u32 edgeOrdinal);
    void fillExceptionPhiArguments(u32 block, u32 position);
    void markReads();
    void simplifyAliases();
    void recalculateUses();

    SsaId findAlias(SsaId id, std::vector<SsaId>* parent) const;
};

SsaBuildStats* Builder::statsOut() { return stats_ != nullptr ? stats_ : &localStats_; }

Status Builder::validateInput() const {
    const std::vector<std::string> problems = input_.verify();
    if (!problems.empty()) {
        return Status::error(ErrorCode::kBadFormat,
                             "cannot build SSA from invalid IR: " + problems.front());
    }
    for (const IrInsn& insn : input_.insns) {
        auto check = [&](const Varnode& node) -> bool {
            if (!node.valid() || !node.isRegister()) return true;
            return accessIsWholeUnit(input_.arch, node.offset, node.size);
        };
        if (!check(insn.dest) || !check(insn.a) || !check(insn.b) || !check(insn.c) ||
            std::any_of(insn.callInputs.begin(),insn.callInputs.end(),[&](const auto& input){return !check(input);})) {
            return Status::error(
                ErrorCode::kBadFormat,
                "register access is not a whole storage unit; normalize before SSA");
        }
    }
    for (const Varnode& result : input_.declaredResult)
        if (!result.isRegister() || !accessIsWholeUnit(input_.arch, result.offset, result.size))
            return Status::error(ErrorCode::kBadFormat, "the declared result is not a whole storage unit");
    return Status::success();
}

u32 Builder::variableFor(const Varnode& node, bool create) {
    if (!node.valid() || node.isConstant()) return Dominance::kUnreachable;
    std::vector<u32>* first = node.isTemp() ? &atTemporary_ : node.isRegister() ? &atRegister_ : nullptr;
    if (first != nullptr && node.offset >= first->size()) first = nullptr;
    if (first != nullptr) {
        const u32 id = (*first)[node.offset];
        if (id != Dominance::kUnreachable && variables_[id].size == node.size) return id;
    }
    const VarKey key{node.space, node.offset, node.size};
    auto found = variableIds_.find(key);
    if (found != variableIds_.end()) return found->second;
    if (!create) return Dominance::kUnreachable;
    const u32 id = static_cast<u32>(variables_.size());
    variables_.push_back(key);
    variableIds_.emplace(key, id);
    if (first != nullptr && (*first)[node.offset] == Dominance::kUnreachable) (*first)[node.offset] = id;
    current_.push_back(kNoValue);
    entryValues_.push_back(kNoValue);
    return id;
}

SsaId Builder::newValue(const Varnode& storage, SsaDef def, u32 defIndex) {
    SsaValue value;
    value.storage = storage;
    value.def = def;
    value.defIndex = defIndex;
    output_->values.push_back(value);
    return static_cast<SsaId>(output_->values.size() - 1);
}

SsaId Builder::constant(const Varnode& node) {
    const ConstantKey key{node.offset, node.size};
    const auto found = constants_.find(key);
    if (found != constants_.end()) return found->second;
    const SsaId id = newValue(node, SsaDef::kConstant, 0);
    constants_.emplace(key, id);
    return id;
}

SsaId Builder::entryValue(u32 variable) {
    if (entryValues_[variable] != kNoValue) return entryValues_[variable];
    const VarKey& key = variables_[variable];
    const Varnode storage{key.space, key.size, key.offset};
    const SsaId id = newValue(storage, SsaDef::kEntry, 0);
    entryValues_[variable] = id;
    ++statsOut()->entryValues;
    return id;
}

SsaId Builder::currentValue(u32 variable, bool temporaryRead) {
    if (current_[variable] != kNoValue) return current_[variable];
    if (temporaryRead) ++statsOut()->undefinedTempReads;
    return entryValue(variable);
}

SsaId Builder::read(const Varnode& node) {
    if (!node.valid()) return kNoValue;
    if (node.isConstant()) return constant(node);
    const u32 variable = variableFor(node, true);
    return currentValue(variable, node.isTemp());
}

const std::vector<u32>& Builder::clobbers(MintOp op) const {
    return op == MintOp::kIntrinsic ? intrinsicClobbers_ : callerSaved_;
}

Status Builder::collectClobbers() {
    // Only registers the function already mentions are worth clobbering: a register
    // never read or written anywhere has no variable, and inventing one would place
    // phis for a value nothing can observe.
    const bool release09 = input_.form == LiftForm::kRelease09;  // Every vector register was lost then.
    const std::vector<Varnode> units = abiCallerSavedRegisters(input_.arch, input_.windowsAbi, release09);
    for (const Varnode& unit : units) {
        // AAPCS64 keeps the low 64 bits of v8 to v15. A caller that follows it never
        // reads the upper halves after a call, so the register survives as a whole.
        if (!release09 && input_.arch == Arch::kAArch64 && unit.size == 16 &&
            unit.offset >= arm64::kVn(8) && unit.offset <= arm64::kVn(15)) continue;
        const VarKey key{unit.space, unit.offset, unit.size};
        const auto found = variableIds_.find(key);
        if (found == variableIds_.end()) continue;
        const size_t bit = static_cast<size_t>(&unit - units.data());
        callerSaved_.push_back(found->second);
        callerSavedBits_.push_back(bit < 64 ? u64{1} << bit : 0);
    }
    // An instruction of Dalvik changes no other register than the one it names, and the lifter says so.
    if (input_.arch != Arch::kDalvik && std::any_of(input_.insns.begin(), input_.insns.end(),
            [](const auto& insn) { return insn.op == MintOp::kIntrinsic; })) {
        for (u32 id = 0; id < variables_.size(); ++id) {
            if (variables_[id].space == Space::kRegister) intrinsicClobbers_.push_back(id);
        }
    }
    if (callerSaved_.empty() && intrinsicClobbers_.empty()) return Status::success();

    // Include clobber definitions in phi placement so stale definitions on one
    // path cannot become the reaching value for all paths through a join.
    size_t remainingIntrinsicClobbers = kMaxIntrinsicClobbers;
    for (const IrBlock& block : input_.blocks) {
        bool hasCall = false, hasIntrinsic = false;
        for (u32 i = 0; i < block.insnCount; ++i) {
            const MintOp op = input_.insns[block.firstInsn + i].op;
            hasCall |= isCall(op);
            if (op != MintOp::kIntrinsic) continue;
            hasIntrinsic = true;
            if (remainingIntrinsicClobbers < intrinsicClobbers_.size())
                return Status::error(ErrorCode::kTooLarge, "intrinsic register clobbers exceed the SSA limit");
            remainingIntrinsicClobbers -= intrinsicClobbers_.size();
        }
        if (hasIntrinsic) {
            for (u32 variable : intrinsicClobbers_) definedIn_.push_back({variable, block.id});
        } else if (hasCall) {
            for (u32 variable : callerSaved_) definedIn_.push_back({variable, block.id});
        }
    }
    return Status::success();
}

void Builder::computeVariableLiveness() {
    const size_t blockCount = input_.blocks.size();
    words_ = (variables_.size() + 63) / 64;
    // live-in, exposed and killed are live together. Check by division
    // before forming either product, including on a 32-bit host.
    const size_t bytes = budget::limits().livenessBytes;
    if (blockCount && words_ > bytes / (3 * sizeof(u64)) / blockCount)
        throw budget::Exceeded{"SSA liveness bytes", bytes};
    // A single function with many temporaries can have a much larger liveness
    // matrix than its code. Touch the pages in bounded batches.
    const auto initialize = [&](std::vector<u64>& matrix) {
        const size_t total = blockCount * words_;
        matrix.reserve(total);
        while (matrix.size() < total) {
            cancellation::checkpoint();
            matrix.resize(matrix.size() + std::min<size_t>(65536, total - matrix.size()), 0);
        }
    };
    std::vector<u64> exposedBits, killedBits;
    initialize(liveIn_);
    initialize(exposedBits);
    initialize(killedBits);

    for (size_t b = 0; b < blockCount; ++b) {
        cancellation::poll(b);
        const IrBlock& block = input_.blocks[b];
        u64* const upwardExposed = exposedBits.data() + b * words_;
        u64* const killed = killedBits.data() + b * words_;
        for (u32 i = 0; i < block.insnCount; ++i) {
            const IrInsn& insn = input_.insns[block.firstInsn + i];
            for (unsigned slot = 0; slot < 3+insn.callInputs.size(); ++slot) {
                const Varnode& source = insn.source(slot);
                if (!source.valid() || source.isConstant()) continue;
                const u32 variable = variableFor(source, false);
                // Read before this block wrote it, so it must arrive from outside.
                if (variable != Dominance::kUnreachable && !marked(killed, variable)) {
                    mark(upwardExposed, variable);
                }
            }
            if (insn.op == MintOp::kReturn) {
                // A return reads the result register even though the instruction's
                // own operand is the link register. Without this the register looks
                // dead in the epilogue, pruned placement drops the phi that merges
                // the values the branches computed, and the function is reported as
                // returning nothing at all.
                for(const auto& result:abiResultRegisters(input_)) {
                    const u32 variable=variableFor(result,false);
                    if(variable!=Dominance::kUnreachable && !marked(killed,variable))mark(upwardExposed,variable);
                }
            }
            if (isCall(insn.op)) {
                // Later ABI rendering can ask for definitions not named by the
                // IR. In the presence of an intrinsic, keep possible call inputs
                // live at joins so the dominator's pre-clobber value cannot leak.
                for (u32 variable : intrinsicClobbers_) {
                    if (!marked(killed, variable)) mark(upwardExposed, variable);
                }
            }
            if (isCall(insn.op) || insn.op == MintOp::kIntrinsic) {
                const std::vector<u32>& defined = clobbers(insn.op);
                for (size_t n = 0; n < defined.size(); ++n) if (!keeps(insn, n)) mark(killed, defined[n]);
            }
            if (insn.dest.valid() && !insn.dest.isConstant()) {
                const u32 variable = variableFor(insn.dest, false);
                if (variable != Dominance::kUnreachable) mark(killed, variable);
            }
        }
    }

    // Backward fixed point. Reverse postorder reversed is close enough to optimal
    // ordering that this settles in a couple of rounds on real control flow.
    bool changed = true;
    std::vector<u64> out(words_);
    budget::Counter rounds("SSA liveness iterations", budget::limits().ssaIterations);
    while (changed) {
        rounds.charge();
        cancellation::checkpoint();
        changed = false;
        for (auto it = dominance_.rpo.rbegin(); it != dominance_.rpo.rend(); ++it) {
            cancellation::tick();
            const u32 b = *it;
            std::fill(out.begin(), out.end(), 0);
            const auto markLiveIn = [&](u32 successor) {
                if (successor >= blockCount) return;
                const u64* const live = liveIn_.data() + successor * words_;
                for (size_t w = 0; w < words_; ++w) out[w] |= live[w];
            };
            for (u32 successor : input_.blocks[b].successors) markLiveIn(successor);
            // A landing pad is entered from its protected call, so it is live-out
            // too. Without this the pruned placement drops the pad phi for exactly
            // the values the handler reads, and the pad then shows the value from
            // before the call as if the callee had not run.
            for (const ExceptionCfgEdge& edge : input_.blocks[b].exceptionSuccessors) markLiveIn(edge.target);
            for (size_t w = 0; w < words_; ++w) {
                const size_t at = b * words_ + w;
                const u64 live = liveIn_[at] | exposedBits[at] | (out[w] & ~killedBits[at]);
                changed |= live != liveIn_[at];
                liveIn_[at] = live;
            }
        }
    }
}

void Builder::placePhis() {
    const size_t blockCount = input_.blocks.size();
    phiVariables_.assign(blockCount, {});
    // Pruned SSA: without this test the textbook placement puts a phi at every frontier
    // of every definition, including for temporaries that never outlive the machine
    // instruction that made them. On a real library that was 422k phis, nearly all of
    // them joining values no instruction ever reads. Most variables are live on entry
    // nowhere and need no placement at all.
    std::vector<u64> somewhere(words_, 0);
    for (size_t at = 0; at < liveIn_.size(); ++at) {
        cancellation::poll(at);
        somewhere[at % words_] |= liveIn_[at];
    }
    definedIn_.erase(std::remove_if(definedIn_.begin(), definedIn_.end(),
        [&](const auto& item) { return !marked(somewhere.data(), item.first); }), definedIn_.end());
    std::sort(definedIn_.begin(), definedIn_.end());

    // The last variable a block was queued for, and got a phi for.
    std::vector<u32> queued(blockCount, Dominance::kUnreachable), joined(blockCount, Dominance::kUnreachable);
    std::vector<u32> worklist;
    for (size_t at = 0; at < definedIn_.size();) {
        const u32 variable = definedIn_[at].first;
        const auto queue = [&](u32 block) {
            if (queued[block] == variable) return;
            queued[block] = variable;
            worklist.push_back(block);
        };
        for (; at < definedIn_.size() && definedIn_[at].first == variable; ++at) queue(definedIn_[at].second);
        while (!worklist.empty()) {
            cancellation::tick();
            const u32 block = worklist.back();
            worklist.pop_back();
            for (u32 frontier : dominance_.frontier[block]) {
                cancellation::tick();
                if (joined[frontier] == variable || !marked(liveIn_.data() + frontier * words_, variable)) continue;
                links_.charge(dominance_.predecessors[frontier].size());
                joined[frontier] = variable;
                phiVariables_[frontier].push_back(variable);
                ++statsOut()->phisInserted;
                queue(frontier);
            }
        }
    }
}

void Builder::materializePhis() {
    for (u32 block = 0; block < phiVariables_.size(); ++block) {
        cancellation::poll(block);
        for (u32 variable : phiVariables_[block]) {
            cancellation::tick();
            const VarKey& key = variables_[variable];
            const Varnode storage{key.space, key.size, key.offset};
            const u32 phiIndex = static_cast<u32>(output_->phis.size());
            SsaPhi phi;
            phi.block = block;
            phi.args.assign(dominance_.predecessors[block].size(), kNoValue);
            phi.dest = newValue(storage, SsaDef::kPhi, phiIndex);
            output_->phis.push_back(std::move(phi));
            output_->blocks[block].phis.push_back(phiIndex);
        }
    }
}

void Builder::fillPhiArgument(u32 from, u32 successor, u32 edgeOrdinal) {
    if (successor >= output_->blocks.size()) return;
    const BlockLists::List predecessors = dominance_.predecessors[successor];
    size_t occurrence = 0;
    size_t slot = predecessors.size();
    for (size_t i = 0; i < predecessors.size(); ++i) {
        if (predecessors[i] != from) continue;
        if (occurrence++ == edgeOrdinal) {
            slot = i;
            break;
        }
    }
    if (slot >= predecessors.size()) return;

    // `materializePhis` made one phi for each of these variables, in this order.
    const std::vector<u32>& joined = phiVariables_[successor];
    for (size_t i = 0; i < joined.size(); ++i)
        output_->phis[output_->blocks[successor].phis[i]].args[slot] =
            currentValue(joined[i], variables_[joined[i]].space == Space::kTemp);
}

/// Landing pads are real predecessors, not a decoration: an LSDA call-site edge is
/// what lets the pad run, and it does so with the state of the protected call. The
/// phi arguments on that edge were the missing half of the edge, so a pad that
/// carries a phi looked unset to the verifier.
///
/// The values filled are the ones current at the throwing call, callee clobbers
/// included, because the callee may have advanced machine state before it threw.
/// `position` is where in the block that call stands, see unwindPosition().
void Builder::fillExceptionPhiArguments(u32 block, u32 position) {
    const IrBlock& source = input_.blocks[block];
    const std::vector<ExceptionCfgEdge>& edges = source.exceptionSuccessors;
    for (size_t edge = 0; edge < edges.size(); ++edge) {
        if (unwindPosition(input_.insns.data() + source.firstInsn, source.insnCount, edges[edge]) != position) continue;
        const u32 target = edges[edge].target;
        if (target >= input_.blocks.size()) continue;
        // `fillPhiArgument` counts occurrences of this block among the target's
        // predecessors, so the ordinal is this edge's position among *this block's*
        // edges to *this* target: static edges first, then earlier exception edges.
        // Same-static-and-exception target is routine (the call falls through into
        // its own handler), so the exception index alone would be off.
        u32 ordinal = 0;
        for (u32 successor : input_.blocks[block].successors) ordinal += successor == target ? 1 : 0;
        for (size_t prior = 0; prior < edge; ++prior)
            ordinal += edges[prior].target == target ? 1 : 0;
        fillPhiArgument(block, target, ordinal);
    }
}

void Builder::define(u32 variable, SsaId value) {
    replaced_.push_back({variable, current_[variable]});
    current_[variable] = value;
}

/// Preorder walk of the dominator tree. Iterative for the same reason `postorder` in
/// dominance.cpp is: a long chain of blocks is as deep as it is long, and the thread
/// analysis runs on has about a megabyte of stack.
void Builder::renameTree(u32 root, std::vector<u8>* visited) {
    struct Frame {
        u32 block;
        size_t nextChild;
        size_t definitions;  // Size of replaced_ before the block was renamed.
    };
    std::vector<Frame> pending;
    const auto enter = [&](u32 block) {
        if (block >= input_.blocks.size() || (*visited)[block] != 0) return;
        (*visited)[block] = 1;
        pending.push_back({block, 0, replaced_.size()});
        renameBlock(block);
    };
    enter(root);
    while (!pending.empty()) {
        Frame& frame = pending.back();
        const BlockLists::List children = dominance_.children[frame.block];
        if (frame.nextChild < children.size()) {
            enter(children[frame.nextChild++]);  // May reallocate `pending`.
            continue;
        }
        // The subtree is done: its definitions stop reaching anything else.
        while (replaced_.size() > frame.definitions) {
            current_[replaced_.back().first] = replaced_.back().second;
            replaced_.pop_back();
        }
        pending.pop_back();
    }
}

void Builder::renameBlock(u32 block) {
    // Phis are materialized for every block before renaming starts. This is important
    // for a DFS order: a predecessor can fill the incoming edge of a successor before
    // the successor itself is visited.
    for (size_t i = 0; i < phiVariables_[block].size(); ++i)
        define(phiVariables_[block][i], output_->phis[output_->blocks[block].phis[i]].dest);

    const IrBlock& inputBlock = input_.blocks[block];
    SsaBlock& outputBlock = output_->blocks[block];
    outputBlock.firstInsn = static_cast<u32>(output_->insns.size());
    const bool dispatches = dispatchReads_ != nullptr && inputBlock.insnCount != 0 &&
        input_.insns[inputBlock.firstInsn + inputBlock.insnCount - 1].op == MintOp::kBranchInd;
    for (u32 i = 0; i < inputBlock.insnCount; ++i) {
        cancellation::poll(inputBlock.firstInsn + i);
        const IrInsn& inputInsn = input_.insns[inputBlock.firstInsn + i];
        SsaInsn insn;
        insn.op = inputInsn.op;
        insn.address = inputInsn.address;
        insn.intrinsicId = inputInsn.intrinsicId;
        insn.laneWidth = inputInsn.laneWidth;
        insn.switchCases = inputInsn.switchCases;
        insn.targetsProven = inputInsn.targetsProven;
        insn.openEnded = inputInsn.openEnded;
        insn.block = block;
        for (unsigned slot = 0; slot < 3; ++slot) {
            const SsaId use = read(inputInsn.source(slot));
            insn.use[slot] = use;
            if (use != kNoValue) ++output_->values[use].uses;
            if (!dispatches || use == kNoValue || !inputInsn.source(slot).isRegister()) continue;
            // Only what the register held before the instruction started.
            const SsaValue& value = output_->values[use];
            if (value.def != SsaDef::kInsn || output_->insns[value.defIndex].address != inputInsn.address)
                dispatchReads_->push_back({block, inputInsn.address, inputInsn.source(slot), use});
        }
        for(const auto& input:inputInsn.callInputs){const auto use=read(input);insn.callInputs.push_back(use);if(use!=kNoValue)++output_->values[use].uses;}
        const u32 instructionIndex = static_cast<u32>(output_->insns.size());
        if (inputInsn.dest.valid() && !inputInsn.dest.isConstant()) {
            const u32 variable = variableFor(inputInsn.dest, true);
            const SsaId dest = newValue(inputInsn.dest, SsaDef::kInsn, instructionIndex);
            insn.dest = dest;
            define(variable, dest);
        }
        if (insn.op == MintOp::kReturn && input_.arch == Arch::kDalvik) {
            if (insn.use[0] != kNoValue) { output_->returnValues.push_back({instructionIndex, insn.use[0]}); ++output_->values[insn.use[0]].uses; }
        } else if (insn.op == MintOp::kReturn) {
            const Varnode result = resultRegister(input_.arch);
            const u32 variable =
                result.valid() ? variableFor(result, false) : Dominance::kUnreachable;
            if (variable != Dominance::kUnreachable) {
                const SsaId value = currentValue(variable, false);
                links_.charge();
                output_->returnValues.push_back({instructionIndex, value});
                ++output_->values[value].uses;
            }
            for(const auto& alternative:abiResultRegisters(input_)) {
                if(alternative==result)continue;
                const auto alternativeVariable=variableFor(alternative,false);
                if(alternativeVariable==Dominance::kUnreachable)continue;
                const auto value=currentValue(alternativeVariable,false);
                links_.charge();
                output_->abiReturnValues.push_back({instructionIndex,alternative,value});++output_->values[value].uses;
            }
        }
        if (isCall(insn.op) || insn.op == MintOp::kIntrinsic) {
            const auto& defined = clobbers(insn.op);
            insn.clobbers.reserve(defined.size());
            insn.kept = inputInsn.kept;
            insn.checks = inputInsn.checks;
            insn.stackBehind = inputInsn.stackBehind;
            for (size_t n = 0; n < defined.size(); ++n) {
                if (keeps(inputInsn, n)) continue;
                links_.charge();
                const u32 variable = defined[n];
                const VarKey& key = variables_[variable];
                const Varnode storage{key.space, key.size, key.offset};
                const SsaId value = newValue(storage, SsaDef::kInsn, instructionIndex);
                insn.clobbers.push_back(value);
                define(variable, value);
            }
        }
        // The exception edge leaves the call: its argument is the state at this
        // instruction, so it is filled here rather than at the end of the block.
        if (isCall(inputInsn.op)) fillExceptionPhiArguments(block, i);
        output_->insns.push_back(std::move(insn));
    }
    outputBlock.insnCount = static_cast<u32>(output_->insns.size()) - outputBlock.firstInsn;

    // A region without a decoded call keeps its edge, so the block-end state is the
    // closest remaining answer.
    fillExceptionPhiArguments(block, inputBlock.insnCount);

    for (size_t edge = 0; edge < inputBlock.successors.size(); ++edge) {
        const u32 successor = inputBlock.successors[edge];
        if (successor >= input_.blocks.size()) continue;
        size_t occurrence = 0;
        for (size_t prior = 0; prior < edge; ++prior) {
            if (inputBlock.successors[prior] == successor) ++occurrence;
        }
        fillPhiArgument(block, successor, static_cast<u32>(occurrence));
    }
}

SsaId Builder::findAlias(SsaId id, std::vector<SsaId>* parent) const {
    if (id == kNoValue || id >= parent->size()) return id;
    SsaId root = id;
    while ((*parent)[root] != root) root = (*parent)[root];
    while ((*parent)[id] != id) {
        const SsaId next = (*parent)[id];
        (*parent)[id] = root;
        id = next;
    }
    return root;
}

void Builder::markReads() {
    std::vector<SsaInsn>& insns = output_->insns;
    std::vector<bool> joined(output_->phis.size());
    std::vector<SsaId> pending;
    const auto read = [&](SsaId id) {
        if (id >= output_->values.size()) return;
        const SsaValue& value = output_->values[id];
        if (value.def == SsaDef::kInsn && insns[value.defIndex].dest == id) insns[value.defIndex].read = true;
        if (value.def != SsaDef::kPhi || joined[value.defIndex]) return;
        joined[value.defIndex] = true;
        const std::vector<SsaId>& args = output_->phis[value.defIndex].args;
        pending.insert(pending.end(), args.begin(), args.end());
    };
    for (const SsaInsn& insn : insns) {
        for (SsaId use : insn.use) read(use);
        for (SsaId use : insn.callInputs) read(use);
    }
    while (!pending.empty()) {
        const SsaId id = pending.back();
        pending.pop_back();
        read(id);
    }
}

void Builder::simplifyAliases() {
    std::vector<SsaId> parent(output_->values.size());
    for (SsaId i = 0; i < parent.size(); ++i) parent[i] = i;

    // A copy is a pure name change in SSA. It is safe to remove even when the
    // destination is a register: the machine-level partial-register semantics
    // have already been made explicit by normalizeRegisterAccesses().
    for (SsaInsn& insn : output_->insns) {
        if (insn.op != MintOp::kCopy || insn.dest == kNoValue || insn.use[0] == kNoValue) {
            continue;
        }
        parent[insn.dest] = findAlias(insn.use[0], &parent);
        // An opaque instruction may still observe the physical write even
        // after every explicit read has been rewritten to the source value.
        const Varnode& storage = output_->values[insn.dest].storage;
        insn.dead = (intrinsicClobbers_.empty() || !storage.isRegister()) && !controlsLater(input_.arch, storage);
    }

    bool changed = true;
    budget::Counter rounds("SSA alias iterations", budget::limits().ssaIterations);
    while (changed) {
        rounds.charge();
        cancellation::checkpoint();
        changed = false;
        for (SsaPhi& phi : output_->phis) {
            cancellation::tick();
            if (phi.dead || phi.dest == kNoValue) continue;
            SsaId replacement = kNoValue;
            bool allSame = true;
            for (SsaId arg : phi.args) {
                if (arg == kNoValue) {
                    allSame = false;
                    break;
                }
                const SsaId canonical = findAlias(arg, &parent);
                if (canonical == phi.dest) continue;
                if (replacement == kNoValue) replacement = canonical;
                if (replacement != canonical) {
                    allSame = false;
                    break;
                }
            }
            if (allSame && replacement != kNoValue) {
                parent[phi.dest] = findAlias(replacement, &parent);
                phi.dead = true;
                ++statsOut()->trivialPhisRemoved;
                changed = true;
            }
        }
    }

    for (SsaInsn& insn : output_->insns) {
        for (SsaId& use : insn.use) use = findAlias(use, &parent);
        for(auto& use:insn.callInputs)use=findAlias(use,&parent);
    }
    for (SsaPhi& phi : output_->phis) {
        for (SsaId& arg : phi.args) arg = findAlias(arg, &parent);
    }
    // Implicit ABI returns are uses as well. Point them at the same canonical
    // definition as ordinary operands before removing copy/phi aliases.
    for(auto& returned:output_->returnValues)returned.second=findAlias(returned.second,&parent);
    for(auto& returned:output_->abiReturnValues)returned.value=findAlias(returned.value,&parent);
    if(dispatchReads_)for(auto& item:*dispatchReads_)item.value=findAlias(item.value,&parent);
}

void Builder::recalculateUses() {
    for (SsaValue& value : output_->values) value.uses = 0;
    for (const SsaInsn& insn : output_->insns) {
        for (SsaId use : insn.use) {
            if (use != kNoValue && use < output_->values.size()) ++output_->values[use].uses;
        }
        for(auto use:insn.callInputs)if(use<output_->values.size())++output_->values[use].uses;
    }
    for (const SsaPhi& phi : output_->phis) {
        for (SsaId arg : phi.args) {
            if (arg != kNoValue && arg < output_->values.size()) ++output_->values[arg].uses;
        }
    }
    // A returned value is a use even though no instruction operand names it: the
    // caller reads it. Leaving it out here would undo the record the builder kept and
    // let dead-code elimination delete the definition the function exists to produce.
    for (const auto& entry : output_->returnValues) {
        if (entry.second != kNoValue && entry.second < output_->values.size()) {
            ++output_->values[entry.second].uses;
        }
    }
    for(const auto& entry:output_->abiReturnValues)if(entry.value<output_->values.size())++output_->values[entry.value].uses;
}

Status Builder::run() {
    if (output_ == nullptr) {
        return Status::error(ErrorCode::kInternalError, "no SSA output");
    }
    *output_ = SsaFunction();
    if (stats_ != nullptr) *stats_ = {};
    if (dispatchReads_ != nullptr) dispatchReads_->clear();
    const Status inputStatus = validateInput();
    if (!inputStatus.ok()) return inputStatus;

    output_->entry = input_.entry;
    output_->name = input_.name;
    output_->arch = input_.arch;
    output_->byteOrder = input_.byteOrder;
    output_->windowsAbi = input_.windowsAbi;
    output_->machineInsnCount = input_.machineInsnCount;
    output_->machineCode = input_.machineCode;
    output_->intrinsicCount = input_.intrinsicCount;
    output_->intrinsicNames = input_.intrinsicNames;
    output_->exceptionSupport = input_.exceptionSupport;
    output_->exceptionDiagnostic = input_.exceptionDiagnostic;
    output_->blocks.resize(input_.blocks.size());

    for (size_t i = 0; i < input_.blocks.size(); ++i) {
        const IrBlock& inBlock = input_.blocks[i];
        SsaBlock& outBlock = output_->blocks[i];
        outBlock.id = static_cast<u32>(i);
        outBlock.start = inBlock.start;
        outBlock.end = inBlock.end;
        outBlock.successors = inBlock.successors;
        outBlock.exceptionSuccessors = inBlock.exceptionSuccessors;
    }
    // Exception targets join the dominance graph so a landing pad is reachable:
    // without them every pad instruction would read as unreachable and any value
    // it uses would fail the dominance check. Static `successors` stays untouched.
    dominance_ = computeDominance(*output_);
    // In 0.9 a loop could begin there, and its form keeps that.
    if (input_.form == LiftForm::kCurrent && !dominance_.predecessors.empty() && !dominance_.predecessors[0].empty())
        return Status::error(ErrorCode::kBadFormat, "the entry block of the IR has a predecessor");
    for (size_t i = 0; i < output_->blocks.size(); ++i) {
        output_->blocks[i].predecessors.assign(dominance_.predecessors[i].begin(), dominance_.predecessors[i].end());
    }

    // No architecture that is built in has a larger register file; a plugin's uses the map.
    atRegister_.assign(1024, Dominance::kUnreachable);
    atTemporary_.assign(std::min<size_t>(input_.tempCount, 4 * input_.insns.size() + 64), Dominance::kUnreachable);
    definedIn_.reserve(input_.insns.size());
    for (const IrBlock& block : input_.blocks) {
        for (u32 i = 0; i < block.insnCount; ++i) {
            cancellation::poll(block.firstInsn + i);
            const IrInsn& insn = input_.insns[block.firstInsn + i];
            if (insn.dest.valid() && !insn.dest.isConstant()) definedIn_.push_back({variableFor(insn.dest, true), block.id});
            for (unsigned slot = 0; slot < 3+insn.callInputs.size(); ++slot) {
                if (insn.source(slot).valid()) links_.charge();
                if (insn.source(slot).valid() && !insn.source(slot).isConstant()) {
                    variableFor(insn.source(slot), true);
                }
            }
        }
    }
    // What a call leaves in the result register can be the result of this function.
    if (std::any_of(input_.insns.begin(), input_.insns.end(), [](const auto& insn) { return isCall(insn.op); }))
        for (const Varnode& result : input_.declaredResult) variableFor(result, true);
    const Status clobberStatus = collectClobbers();
    if (!clobberStatus.ok()) return clobberStatus;
    computeVariableLiveness();
    statsOut()->variables = static_cast<u32>(variables_.size());
    placePhis();
    materializePhis();

    output_->insns.reserve(input_.insns.size());
    std::vector<u8> visited(input_.blocks.size(), 0);
    if (!dominance_.rpo.empty()) renameTree(dominance_.rpo.front(), &visited);
    for (u32 block = 0; block < input_.blocks.size(); ++block) {
        if (!visited[block]) renameTree(block, &visited);
    }
    markReads();
    simplifyAliases();
    recalculateUses();
    statsOut()->values = static_cast<u32>(output_->values.size());
    return Status::success();
}

}  // namespace

Status buildSsa(const IrFunction& function, SsaFunction* out, SsaBuildStats* stats,
                std::vector<SsaRegisterRead>* dispatchReads) {
    Builder builder(function, out, stats, dispatchReads);
    try {
        return builder.run();
    } catch (const budget::Exceeded& excess) {
        *out = {};
        if (stats) *stats = {};
        if (dispatchReads) dispatchReads->clear();
        return excess.status();
    }
}

}  // namespace mint
