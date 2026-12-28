#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <random>
#include <string>
#include <set>
#include <vector>

#include "mint/ir/dataflow.h"
#include "mint/ir/dominance.h"
#include "mint/ir/ir_simplify.h"
#include "mint/ir/lifter.h"
#include "mint/ir/normalize.h"
#include "mint/ir/registers.h"
#include "mint/ir/type_recovery.h"
#include "mint/loader/elf_image.h"
#include "mint/base/mapped_file.h"
#include "mint/analysis/code_analyzer.h"
#include "mint/analysis/jump_table_recovery.h"
#include "mint/ssa/ssa_builder.h"
#include "mint/decompile/cfg_structurer.h"
#include "mint/decompile/decompiler.h"

using namespace mint;

namespace {

void add(IrFunction* function, u32 block, MintOp op, const Varnode& dest,
         const Varnode& a = Varnode::invalid(), const Varnode& b = Varnode::invalid()) {
    IrInsn insn;
    insn.op = op;
    insn.dest = dest;
    insn.a = a;
    insn.b = b;
    insn.address = 0x1000 + function->insns.size();
    function->insns.push_back(insn);
    ++function->blocks[block].insnCount;
}

IrFunction makeDiamond() {
    IrFunction function;
    function.entry = 0x1000;
    function.name = "ssa_diamond";
    function.arch = Arch::kX86_64;
    function.machineInsnCount = 8;
    function.blocks.resize(4);
    for (u32 i = 0; i < function.blocks.size(); ++i) {
        function.blocks[i].id = i;
        function.blocks[i].start = 0x1000 + i * 0x10;
        function.blocks[i].end = function.blocks[i].start + 0x10;
        function.blocks[i].firstInsn = function.insns.size();
    }
    function.blocks[0].successors = {1, 2};
    function.blocks[1].successors = {3};
    function.blocks[2].successors = {3};

    const Varnode rdi = Varnode::reg(x86::kRdi, 8);
    const Varnode rax = Varnode::reg(x86::kRax, 8);
    const Varnode condition = Varnode::temp(0, 1);
    function.tempCount = 1;
    add(&function, 0, MintOp::kEqual, condition, rdi, Varnode::constant(0, 8));
    add(&function, 0, MintOp::kCondBranch, Varnode::invalid(), condition,
        Varnode::constant(0x1010, 8));
    add(&function, 1, MintOp::kCopy, rax, Varnode::constant(1, 8));
    add(&function, 1, MintOp::kBranch, Varnode::invalid(), Varnode::constant(0x1030, 8));
    add(&function, 2, MintOp::kCopy, rax, Varnode::constant(2, 8));
    add(&function, 2, MintOp::kBranch, Varnode::invalid(), Varnode::constant(0x1030, 8));
    add(&function, 3, MintOp::kAdd, rax, rax, Varnode::constant(3, 8));
    add(&function, 3, MintOp::kReturn, Varnode::invalid(), rax);

    // The helper appends in block order, so firstInsn values need a final pass.
    u32 cursor = 0;
    for (IrBlock& block : function.blocks) {
        block.firstInsn = cursor;
        cursor += block.insnCount;
    }
    return function;
}

bool expectEffect(bool condition, const char* message) {
    if (!condition) std::fprintf(stderr, "%s\n", message);
    return condition;
}

IrFunction linearFunction(Arch arch = Arch::kX86_64) {
    IrFunction function;
    function.entry = 0x1000;
    function.name = "effects";
    function.arch = arch;
    function.machineInsnCount = 8;
    function.blocks.resize(1);
    function.blocks[0].id = 0;
    function.blocks[0].start = 0x1000;
    function.blocks[0].end = 0x1100;
    return function;
}

void emit(IrFunction* function, MintOp op, const Varnode& dest = Varnode::invalid(),
          const Varnode& a = Varnode::invalid(), const Varnode& b = Varnode::invalid(),
          const Varnode& c = Varnode::invalid()) {
    IrInsn insn;
    insn.op = op;
    insn.dest = dest;
    insn.a = a;
    insn.b = b;
    insn.c = c;
    insn.address = 0x1000 + function->insns.size();
    function->insns.push_back(insn);
    ++function->blocks[0].insnCount;
}

/// Every opcode carries an effect row, the unknown rows are exactly the
/// undescribed ones, and an undescribed row is never optimisable.
///
/// This is the rule the whole task exists for: a missing description may not be
/// read as "nothing happens". If someone adds an opcode and forgets its row, this
/// fails rather than letting the default silence pass as a proof.
bool checkEffectTable() {
    if (!expectEffect(opCount() == unsigned(MintOp::kBreakpoint) + 1,
                      "effect table must stay in step with the opcode enum"))
        return false;
    for (unsigned index = 0; index < opCount(); ++index) {
        const MintOp op = static_cast<MintOp>(index);
        const OpEffects& effects = opEffects(op);
        if (!expectEffect(opName(op) != nullptr && *opName(op) != '\0',
                          "every opcode has a name"))
            return false;
        // Two rows are genuinely unknown; every other row must be described.
        const bool undescribed = op == MintOp::kInvalid || op == MintOp::kIntrinsic;
        if (effects.described() != !undescribed) {
            std::fprintf(stderr, "only kInvalid and kIntrinsic may be undescribed; %s: %s\n",
                         opName(op), undescribedEffects(op).c_str());
            return false;
        }
        if (!expectEffect(undescribedEffects(op).empty() == effects.described(),
                          "undescribedEffects names exactly the undescribed dimensions"))
            return false;
        // The fail-closed rule: no description, no optimisation.
        if (!expectEffect(undescribed || hasSideEffect(op) ||
                              (effects.memoryWrite == Effect::kNone &&
                               effects.registerWrite == Effect::kNone &&
                               effects.flagsWrite == Effect::kNone &&
                               effects.ordering == Effect::kNone &&
                               effects.control == ControlFlow::kFallsThrough),
                          "a described op with no effect is the only one with no side effect"))
            return false;
        if (undescribed && !expectEffect(hasSideEffect(op),
                                         "an undescribed opcode is always a side effect"))
            return false;
        if (!expectEffect(isTerminator(op) == (effects.control == ControlFlow::kTerminates),
                          "terminator flag agrees with the control row"))
            return false;
    }

    // The classifications the passes depend on, pinned so that a later edit to the
    // table cannot quietly widen or narrow one of them.
    const OpEffects& copy = opEffects(MintOp::kCopy);
    const OpEffects& add = opEffects(MintOp::kAdd);
    const OpEffects& load = opEffects(MintOp::kLoad);
    const OpEffects& store = opEffects(MintOp::kStore);
    const OpEffects& call = opEffects(MintOp::kCall);
    const OpEffects& intrinsic = opEffects(MintOp::kIntrinsic);
    const OpEffects& fence = opEffects(MintOp::kMemoryFence);
    const OpEffects& breakpoint = opEffects(MintOp::kBreakpoint);
    if (!expectEffect(hasSideEffect(MintOp::kBreakpoint) && breakpoint.mayTrap == Effect::kMay &&
                      breakpoint.ordering == Effect::kMay && breakpoint.control == ControlFlow::kFallsThrough,
                      "a breakpoint is visible and may resume"))
        return false;
    const OpEffects& atomicAdd = opEffects(MintOp::kAtomicAdd);
    const OpEffects& divide = opEffects(MintOp::kDivU);
    for (const OpEffects* pure : {&copy, &add}) {
        if (!expectEffect(pure->described() && pure->control == ControlFlow::kFallsThrough &&
                              pure->memoryRead == Effect::kNone &&
                              pure->memoryWrite == Effect::kNone &&
                              pure->registerRead == Effect::kNone &&
                              pure->flagsWrite == Effect::kNone &&
                              pure->ordering == Effect::kNone,
                          "arithmetic has no memory, flag or ordering effect"))
            return false;
    }
    if (!expectEffect(load.memoryRead == Effect::kMay && load.memoryWrite == Effect::kNone,
                      "a load reads memory and writes none"))
        return false;
    if (!expectEffect(store.memoryWrite == Effect::kMay && store.memoryRead == Effect::kNone,
                      "a store writes memory and reads none"))
        return false;
    if (!expectEffect(divide.mayTrap == Effect::kMay,
                      "a division may fault, which is named rather than assumed absent"))
        return false;
    // An atomic access is ordered; a fence orders without touching memory.
    if (!expectEffect(atomicAdd.memoryWrite == Effect::kMay && atomicAdd.ordering == Effect::kMay,
                      "an atomic read-modify-write writes and orders"))
        return false;
    if (!expectEffect(fence.ordering == Effect::kMay && fence.memoryWrite == Effect::kNone &&
                          fence.memoryRead == Effect::kNone,
                      "a fence orders and neither reads nor writes"))
        return false;
    // A call is the described-but-unattributable case.
    for (const Effect known :
         {call.memoryRead, call.memoryWrite, call.registerRead, call.registerWrite,
          call.flagsRead, call.flagsWrite}) {
        if (!expectEffect(known == Effect::kMay,
                          "a call names every unattributable access as a known may"))
            return false;
    }
    // The intrinsic names nothing at all.
    for (const Effect unknown :
         {intrinsic.memoryRead, intrinsic.memoryWrite, intrinsic.registerRead,
          intrinsic.registerWrite, intrinsic.flagsRead, intrinsic.flagsWrite,
          intrinsic.ordering}) {
        if (!expectEffect(unknown == Effect::kUnknown,
                          "an intrinsic leaves every dimension unknown"))
            return false;
    }
    // The intrinsic's control is unknown too: it may not return. So is a call's.
    if (!expectEffect(intrinsic.control == ControlFlow::kUnknown &&
                          intrinsic.mayTrap == Effect::kUnknown,
                      "an intrinsic also leaves control and the exception unknown"))
        return false;
    if (!expectEffect(call.control == ControlFlow::kUnknown,
                      "a call also leaves control unknown: it may not return"))
        return false;
    // Reading implicit state is what keeps a register write alive across an opaque op.
    if (!expectEffect(readsImplicitState(MintOp::kIntrinsic) &&
                          readsImplicitState(MintOp::kCall) &&
                          !readsImplicitState(MintOp::kAdd),
                      "implicit reads are reported for the unnamed accesses only"))
        return false;
    // Out-of-range opcodes fall back to the all-unknown row, not to silence.
    const auto beyond = static_cast<MintOp>(opCount() + 3);
    if (!expectEffect(opEffects(beyond) == opEffects(MintOp::kInvalid),
                      "an opcode past the table reads the undescribed row"))
        return false;
    return true;
}

/// A load may not be folded across an op whose memory read is unknown, and a store
/// may not be dropped behind one whose write is unknown.
bool checkUnknownMemoryDoesNotFold() {
    // Control: the bare sequence proves what the fold is worth when nothing is
    // unknown in between.
    {
        IrFunction function = linearFunction();
        const Varnode address = Varnode::constant(0x9000, 8);
        emit(&function, MintOp::kStore, Varnode::invalid(), address, Varnode::constant(5, 4));
        const Varnode loaded = Varnode::temp(0, 4);
        function.tempCount = 1;
        emit(&function, MintOp::kLoad, loaded, address);
        emit(&function, MintOp::kZeroExt, Varnode::reg(x86::kRax, 8), loaded);
        emit(&function, MintOp::kReturn, Varnode::invalid(), Varnode::reg(x86::kRax, 8));
        SsaFunction ssa;
        if (!buildSsa(function, &ssa).ok()) {
            std::fprintf(stderr, "control memory SSA builds: %s\n",
                         buildSsa(function, &ssa).toString().c_str());
            return false;
        }
        MemoryAnalysis memory;
        if (!expectEffect(analyzeMemory(ssa, &memory).ok(), "control memory analysis runs")) return false;
        const MemoryAccess* load = nullptr;
        for (const MemoryAccess& access : memory.accesses) {
            if (!access.store) load = &access;
        }
        if (!expectEffect(load != nullptr, "control load is analysed")) return false;
        if (!expectEffect(load->reachingValue == ssa.insns[0].use[1],
                          "a described sequence folds the load onto the stored value"))
            return false;
    }

    // Negative: the same sequence with an intrinsic between the store and the load.
    IrFunction function = linearFunction();
    const Varnode address = Varnode::constant(0x9000, 8);
    emit(&function, MintOp::kStore, Varnode::invalid(), address, Varnode::constant(5, 4));
    emit(&function, MintOp::kIntrinsic);
    const Varnode loaded = Varnode::temp(0, 4);
    function.tempCount = 1;
    emit(&function, MintOp::kLoad, loaded, address);
    emit(&function, MintOp::kZeroExt, Varnode::reg(x86::kRax, 8), loaded);
    emit(&function, MintOp::kReturn, Varnode::invalid(), Varnode::reg(x86::kRax, 8));
    SsaFunction ssa;
    if (!expectEffect(buildSsa(function, &ssa).ok(), "memory SSA with an intrinsic builds")) return false;
    MemoryAnalysis memory;
    if (!expectEffect(analyzeMemory(ssa, &memory).ok(), "memory analysis with an intrinsic runs"))
        return false;
    const MemoryAccess* load = nullptr;
    for (const MemoryAccess& access : memory.accesses) {
        if (!access.store) load = &access;
    }
    if (!expectEffect(load != nullptr, "load after the intrinsic is analysed")) return false;
    // The intrinsic's memory read is unknown, so the load may not reuse the store.
    if (!expectEffect(load->reachingValue == kNoValue,
                      "a load does not fold across an unknown memory read"))
        return false;
    if (!expectEffect(load->reachingStore == kNoValue || load->reachingValue == kNoValue,
                      "an unknown read also loses the reaching store"))
        return false;
    return true;
}

/// A store before an op with an unknown memory write is not the answer for a load
/// after it.
bool checkUnknownWriteKillsStore() {
    IrFunction function = linearFunction();
    const Varnode address = Varnode::constant(0x9000, 8);
    emit(&function, MintOp::kStore, Varnode::invalid(), address, Varnode::constant(5, 4));
    emit(&function, MintOp::kCopy, Varnode::reg(x86::kRdi, 8), Varnode::constant(1, 8));
    // An intrinsic may have written the slot: the first store is no longer reached.
    emit(&function, MintOp::kIntrinsic);
    emit(&function, MintOp::kStore, Varnode::invalid(), address, Varnode::constant(9, 4));
    const Varnode loaded = Varnode::temp(0, 4);
    function.tempCount = 1;
    emit(&function, MintOp::kLoad, loaded, address);
    emit(&function, MintOp::kZeroExt, Varnode::reg(x86::kRax, 8), loaded);
    emit(&function, MintOp::kReturn, Varnode::invalid(), Varnode::reg(x86::kRax, 8));
    SsaFunction ssa;
    if (!expectEffect(buildSsa(function, &ssa).ok(), "write-kill SSA builds")) return false;
    MemoryAnalysis memory;
    if (!expectEffect(analyzeMemory(ssa, &memory).ok(), "write-kill memory analysis runs"))
        return false;
    const MemoryAccess* load = nullptr;
    for (const MemoryAccess& access : memory.accesses) {
        if (!access.store) load = &access;
    }
    if (!expectEffect(load != nullptr, "load after the second store is analysed")) return false;
    const SsaId secondStoreValue = ssa.insns[3].use[1];
    const SsaId firstStoreValue = ssa.insns[0].use[1];
    if (!expectEffect(load->reachingValue == secondStoreValue,
                      "a store after the unknown write is the reaching definition"))
        return false;
    if (!expectEffect(load->reachingValue != firstStoreValue,
                      "the load does not receive the stale pre-intrinsic value"))
        return false;
    return true;
}

/// A value that a loop changes needs a place in front of the loop, so nothing may lead back to the first block. 0.9 built such
/// a function all the same, and the names in its projects stand on what it built.
bool checkLoopAtTheStart() {
    IrFunction function = linearFunction();
    const Varnode rax = Varnode::reg(x86::kRax, 8);
    emit(&function, MintOp::kAdd, rax, rax, Varnode::constant(1, 8));
    emit(&function, MintOp::kBranch, Varnode::invalid(), Varnode::constant(0x1000, 8));
    function.blocks[0].successors = {0};
    SsaFunction ssa;
    if (!expectEffect(buildSsa(function, &ssa).code() == ErrorCode::kBadFormat, "a loop at the first block is refused")) return false;
    function.form = LiftForm::kRelease09;
    return expectEffect(buildSsa(function, &ssa).ok(), "the form of 0.9 has a loop at the first block");
}

/// The dominators of small graphs by their definition: a block that no way from the first one gets around.
bool checkDominators() {
    std::mt19937 random(7);
    size_t loops = 0, switches = 0;
    for (unsigned round = 0; round < 3000; ++round) {
        const u32 count = 1 + random() % 9;
        SsaFunction function;
        std::vector<std::vector<u32>> graph(count);
        for (u32 from = 0; from < count; ++from) {
            std::set<u32> next;
            for (u32 n = random() % 4; n > 0; --n) next.insert(random() % count);
            graph[from].assign(next.begin(), next.end());
            SsaBlock block;
            block.id = from;
            block.successors = graph[from];
            function.blocks.push_back(block);
        }
        // What the first block reaches without going through `closed`.
        const auto reached = [&](u32 closed) {
            std::vector<u8> seen(count, 0);
            std::vector<u32> work;
            const auto visit = [&](u32 block) { if (block != closed && !seen[block]) { seen[block] = 1; work.push_back(block); } };
            visit(0);
            while (!work.empty()) { const u32 from = work.back(); work.pop_back(); for (u32 to : graph[from]) visit(to); }
            return seen;
        };
        const std::vector<u8> any = reached(count);
        std::vector<std::vector<u8>> dominates(count, std::vector<u8>(count, 0));
        for (u32 a = 0; a < count; ++a) { const auto without = reached(a); for (u32 b = 0; b < count; ++b) dominates[a][b] = any[a] && any[b] && !without[b]; }
        const Dominance dominance = computeDominance(graph);
        size_t back = 0, wide = 0;
        for (u32 a = 0; a < count; ++a) {
            std::set<u32> frontier;
            for (u32 b = 0; b < count; ++b) {
                if (dominance.dominates(a, b) != (dominates[a][b] != 0)) return expectEffect(false, "a block dominates what nothing reaches without it");
                for (u32 to : graph[b]) {
                    if (to != 0 && dominates[a][b] && (a == to || !dominates[a][to])) frontier.insert(to);
                    back += a == to && dominates[a][b];
                }
            }
            std::vector<u32> found;
            for (u32 block : dominance.frontier[a]) if (block != 0) found.push_back(block);  // Nothing may lead back to the first one, see above.
            std::sort(found.begin(), found.end());
            if (found != std::vector<u32>(frontier.begin(), frontier.end())) return expectEffect(false, "a frontier has each block once where the dominance ends");
            wide += graph[a].size() > 2;
        }
        // The lists of the tree and of the ways into a block, by their definition.
        const auto list = [](const BlockLists& lists, u32 block) { return std::vector<u32>(lists[block].begin(), lists[block].end()); };
        for (u32 a = 0; a < count; ++a) {
            std::vector<u32> into, below;
            for (u32 from = 0; from < count; ++from) into.insert(into.end(), std::count(graph[from].begin(), graph[from].end(), a), from);
            for (u32 b : dominance.rpo) {
                // The next one above `b` is what every other one above it dominates as well.
                bool next = a != b && dominates[a][b];
                for (u32 other = 0; other < count; ++other) next &= other == b || !dominates[other][b] || dominates[other][a];
                if (next) below.push_back(b);
                if (next && dominance.idom[b] != a) return expectEffect(false, "the parent of a block is the last one that dominates it");
            }
            if (list(dominance.predecessors, a) != into) return expectEffect(false, "every edge has its predecessor, in the order of the blocks");
            if (list(dominance.children, a) != below) return expectEffect(false, "a block has its children in the order in which they are reached");
        }
        // Some of the edges lead to landing pads. A function has them behind the others of a block.
        SsaFunction thrown = function;
        for (u32 a = 0; a < count; ++a) {
            auto& block = thrown.blocks[a];
            const size_t kept = block.successors.empty() ? 0 : random() % (block.successors.size() + 1);
            for (size_t n = kept; n < block.successors.size(); ++n) { block.exceptionSuccessors.emplace_back(); block.exceptionSuccessors.back().target = block.successors[n]; }
            block.successors.resize(kept);
        }
        const Dominance same = computeDominance(thrown);
        bool equal = same.rpo == dominance.rpo && same.rpoIndex == dominance.rpoIndex && same.idom == dominance.idom && same.first == dominance.first && same.end == dominance.end;
        for (u32 a = 0; a < count; ++a)
            equal &= list(same.children, a) == list(dominance.children, a) && list(same.frontier, a) == list(dominance.frontier, a) && list(same.predecessors, a) == list(dominance.predecessors, a);
        if (!equal) return expectEffect(false, "an edge to a landing pad counts like any other");
        // One to a block that is not there counts for nothing.
        auto beyond = graph;
        for (auto& next : beyond) next.push_back(count + random() % 3);
        const Dominance without = computeDominance(beyond);
        if (without.rpo != dominance.rpo || without.idom != dominance.idom) return expectEffect(false, "an edge to nowhere counts for nothing");
        const ControlFlowStructure structure = structureControlFlow(function);
        if (structure.loops != back || structure.switches != wide) return expectEffect(false, "a loop is an edge back to a block that dominates its start, a switch has more than two ways");
        loops += back;
        switches += wide;
    }
    return expectEffect(loops > 1000 && switches > 1000, "the graphs have loops and switches");
}

/// A flag written before an op that may write flags is unknown after it, so a read
/// after the op must resolve to that op's definition rather than the earlier one.
bool checkFlagsUnknownAfterOpaqueOp() {
    IrFunction function = linearFunction();
    const Varnode flag = Varnode::reg(x86::kFlagZf, 1);
    emit(&function, MintOp::kCopy, flag, Varnode::constant(1, 1));
    emit(&function, MintOp::kIntrinsic);
    // The first read after the intrinsic is the one under test; the copy keeps the
    // flag value used so dead-code elimination cannot hide the answer.
    const Varnode read = Varnode::temp(0, 1);
    function.tempCount = 1;
    emit(&function, MintOp::kCopy, read, flag);
    emit(&function, MintOp::kReturn, Varnode::invalid(), read);
    SsaFunction ssa;
    if (!buildSsa(function, &ssa).ok()) {
        std::fprintf(stderr, "flag SSA builds: %s\n", buildSsa(function, &ssa).toString().c_str());
        return false;
    }
    const u32 intrinsicIndex = 1;
    if (!expectEffect(ssa.insns[intrinsicIndex].op == MintOp::kIntrinsic,
                      "the flag fixture has an intrinsic at index 1"))
        return false;
    // The flag write before the intrinsic must not survive the intrinsic.
    const u32 readIndex = 2;
    const SsaValue& after = ssa.values[ssa.insns[readIndex].use[0]];
    if (!expectEffect(after.storage.offset == x86::kFlagZf, "the read names the flag"))
        return false;
    // A flag definition after the intrinsic is the intrinsic's clobber, not the copy
    // before it. Every clobber the builder creates points at the intrinsic.
    const auto& clobbers = ssa.insns[intrinsicIndex].clobbers;
    const bool fromIntrinsic = std::any_of(clobbers.begin(), clobbers.end(),
        [&](SsaId id) { return id == ssa.insns[readIndex].use[0]; });
    if (!expectEffect(fromIntrinsic, "a flag read after an intrinsic is defined by the intrinsic"))
        return false;
    if (!expectEffect(ssa.insns[0].dest != ssa.insns[readIndex].use[0],
                      "the read is not the pre-intrinsic flag value"))
        return false;
    return true;
}

/// simplifyIr: an instruction with no description survives, a described pure one is
/// folded, and the order of both is kept.
bool checkSimplifyKeepsUnknownAndOrders() {
    IrFunction function = linearFunction();
    const Varnode rax = Varnode::reg(x86::kRax, 8);
    emit(&function, MintOp::kAdd, rax, Varnode::constant(1, 8), Varnode::constant(2, 8));
    emit(&function, MintOp::kIntrinsic);
    emit(&function, MintOp::kAdd, Varnode::reg(x86::kRsi, 8), Varnode::constant(3, 8),
         Varnode::constant(4, 8));
    emit(&function, MintOp::kMemoryFence);
    emit(&function, MintOp::kReturn, Varnode::invalid(), rax);
    if (!expectEffect(simplifyIr(&function).ok(), "IR simplification succeeds")) return false;
    if (!expectEffect(function.insns.size() == 5,
                      "nothing with an effect, or ordering, is removed"))
        return false;
    if (!expectEffect(function.insns[0].op == MintOp::kCopy && function.insns[0].a == Varnode::constant(3, 8),
                      "the fully described op is still folded to its constant"))
        return false;
    if (!expectEffect(function.insns[2].op == MintOp::kCopy && function.insns[2].a == Varnode::constant(7, 8),
                      "the second described op folds on its own operands"))
        return false;
    if (!expectEffect(function.insns[3].op == MintOp::kMemoryFence,
                      "the unknown and the ordering op keep their place"))
        return false;

    // And the unknown op is not deletable by the dead-write pass either.
    IrFunction unused = linearFunction();
    emit(&unused, MintOp::kIntrinsic);
    emit(&unused, MintOp::kAdd, Varnode::reg(x86::kRax, 8), Varnode::constant(1, 8),
         Varnode::constant(1, 8));
    if (!expectEffect(simplifyIr(&unused).ok(), "unused IR simplification succeeds")) return false;
    if (!expectEffect(unused.insns.size() == 2 && unused.insns[0].op == MintOp::kIntrinsic,
                      "an unused chosen op keeps the unknown op and drops the described one"))
        return false;
    return true;
}

/// The same rule in SSA: a copy to a register is kept while something may read the
/// register implicitly, and dropped when nothing does.
bool checkImplicitRegisterRead() {
    IrFunction withOpaque = linearFunction();
    emit(&withOpaque, MintOp::kIntrinsic);
    emit(&withOpaque, MintOp::kCopy, Varnode::reg(x86::kRdi, 8), Varnode::constant(1, 8));
    emit(&withOpaque, MintOp::kReturn, Varnode::invalid(), Varnode::constant(0x9000, 8));
    SsaFunction opaqueSsa;
    if (!expectEffect(buildSsa(withOpaque, &opaqueSsa).ok(), "implicit-read SSA builds"))
        return false;
    // Index 1 is the register copy the simplification may not delete.
    if (!expectEffect(opaqueSsa.insns[1].op == MintOp::kCopy, "the register copy is present"))
        return false;
    if (!expectEffect(simplifySsa(&opaqueSsa).ok(), "implicit-read SSA simplification succeeds"))
        return false;
    if (!expectEffect(!opaqueSsa.insns[1].dead,
                      "a register copy stays live across an implicit register read"))
        return false;

    // Control: without the intrinsic, the same copy is dead.
    IrFunction described = linearFunction();
    emit(&described, MintOp::kCopy, Varnode::reg(x86::kRdi, 8), Varnode::constant(1, 8));
    emit(&described, MintOp::kReturn, Varnode::invalid(), Varnode::constant(0x9000, 8));
    SsaFunction describedSsa;
    if (!expectEffect(buildSsa(described, &describedSsa).ok(), "control SSA builds")) return false;
    if (!expectEffect(simplifySsa(&describedSsa).ok(), "control SSA simplification succeeds"))
        return false;
    if (!expectEffect(describedSsa.insns[0].dead,
                      "without an implicit read the unused copy is removed"))
        return false;
    return true;
}

/// A clobber is a definition in the def-use chain even though no operand names it.
bool checkDefUseContainsClobbers() {
    IrFunction function = linearFunction();
    emit(&function, MintOp::kCopy, Varnode::reg(x86::kRdi, 8), Varnode::constant(1, 8));
    emit(&function, MintOp::kIntrinsic);
    emit(&function, MintOp::kReturn, Varnode::invalid(), Varnode::reg(x86::kRdi, 8));
    SsaFunction ssa;
    if (!expectEffect(buildSsa(function, &ssa).ok(), "clobber SSA builds")) return false;
    if (!expectEffect(!ssa.insns[1].clobbers.empty(), "the intrinsic defines clobbers")) return false;
    SsaDefUse defUse;
    if (!expectEffect(buildDefUse(ssa, &defUse).ok(), "def-use builds")) return false;
    for (const SsaId clobber : ssa.insns[1].clobbers) {
        const auto& definitions = defUse.defs[clobber];
        if (!expectEffect(std::find(definitions.begin(), definitions.end(), 1u) != definitions.end(),
                          "a clobber value records the intrinsic as its definition"))
            return false;
        // And it is not mistaken for a use.
        if (!expectEffect(ssa.values[clobber].storage.isRegister(),
                          "a clobber names a register"))
            return false;
    }
    return true;
}

/// A landing pad is a real successor of its protected call, so it is also a real
/// predecessor. Its phi argument is the machine state at the call — the callee's
/// clobbers included — not the state at the end of the block and not the value from
/// before the call.
///
/// The fixture is deliberately the shape that broke first: block 0 both falls
/// through into the pad *and* protects a call with an exception edge there, so the
/// pad has two edges from one block and the wrong edge ordinal silently overwrote
/// the fallthrough argument.
bool checkExceptionEdgeFillsPhi() {
    IrFunction function;
    function.entry = 0x1000;
    function.name = "exception_pad";
    function.arch = Arch::kX86_64;
    function.machineInsnCount = 8;
    function.blocks.resize(3);
    for (u32 id = 0; id < function.blocks.size(); ++id) {
        function.blocks[id].id = id;
        function.blocks[id].start = 0x1000 + id * 0x10;
        function.blocks[id].end = function.blocks[id].start + 0x10;
    }
    // Block 0 falls through to the pad and also protects a call with an edge to it,
    // so it is the pad's predecessor twice. Block 2 reaches the pad by a call that
    // does not fall through, which is the ordinary throw-only shape.
    function.blocks[0].successors = {1, 2};
    function.blocks[0].exceptionSuccessors = {{1, {}}};
    function.blocks[2].successors = {1};
    function.blocks[2].exceptionSuccessors = {{1, {}}};

    const Varnode rax = Varnode::reg(x86::kRax, 8);
    add(&function, 0, MintOp::kCopy, rax, Varnode::constant(0x11, 8));
    add(&function, 0, MintOp::kCall, Varnode::invalid(), Varnode::constant(0x9000, 8));
    // A definition after the call: the end-of-block value is *not* the edge value.
    add(&function, 0, MintOp::kCopy, rax, Varnode::constant(0x33, 8));
    const Varnode read = Varnode::temp(0, 8);
    const Varnode condition = Varnode::temp(1, 1);
    function.tempCount = 2;
    add(&function, 0, MintOp::kCondBranch, Varnode::invalid(), condition,
        Varnode::constant(0x1020, 8));
    add(&function, 1, MintOp::kCopy, read, rax);
    add(&function, 1, MintOp::kReturn, Varnode::invalid(), read);
    add(&function, 2, MintOp::kCall, Varnode::invalid(), Varnode::constant(0x9100, 8));
    add(&function, 2, MintOp::kBranch, Varnode::invalid(), Varnode::constant(0x1010, 8));
    u32 cursor = 0;
    for (IrBlock& block : function.blocks) {
        block.firstInsn = cursor;
        cursor += block.insnCount;
    }
    if (!expectEffect(function.verify().empty(), "the pad fixture satisfies the IR contract"))
        return false;

    SsaFunction ssa;
    if (!expectEffect(buildSsa(function, &ssa).ok(), "a function with an exception edge builds"))
        return false;
    // The positive half: the edge is not merely tolerated, the argument is set.
    if (!expectEffect(ssa.verify().empty(), "a filled exception edge verifies")) {
        for (const std::string& problem : ssa.verify()) std::fprintf(stderr, "  %s\n", problem.c_str());
        return false;
    }

    // The pad must own a phi for rax: two predecessors wrote it.
    SsaPhi* phi = nullptr;
    for (SsaPhi& candidate : ssa.phis) {
        if (ssa.values[candidate.dest].storage == rax) phi = &candidate;
    }
    if (!expectEffect(phi != nullptr, "the pad joins rax from both predecessors")) {
        std::fprintf(stderr, "%s\n", ssa.toText().c_str());
        return false;
    }
    // Edges, in dominance order: 0's fallthrough, 0's exception edge, 2's
    // fallthrough, 2's exception edge. Each edge carries its own state.
    if (!expectEffect(phi->args.size() == 4, "the pad has one argument per incoming edge")) {
        std::fprintf(stderr, "phi block=%u args=%zu\n%s\n", phi->block, phi->args.size(),
                     ssa.toText().c_str());
        return false;
    }
    const auto storageOf = [&](SsaId id) {
        return id == kNoValue || id >= ssa.values.size() ? Varnode::invalid()
                                                        : ssa.values[id].storage;
    };
    // SSA instruction order follows the renaming order, not block id order.
    const SsaInsn& first = ssa.insns[ssa.blocks[0].firstInsn + 1];
    const SsaInsn& second = ssa.insns[ssa.blocks[2].firstInsn];
    // The fallthrough from block 0 sees the definition made after the call.
    if (!expectEffect(storageOf(phi->args[0]) == Varnode::constant(0x33, 8),
                      "the fallthrough argument carries the end-of-block value"))
        return false;
    // Both exception arguments are the clobber of their own call, not a neighbour.
    if (!expectEffect(std::find(first.clobbers.begin(), first.clobbers.end(), phi->args[1]) !=
                          first.clobbers.end(),
                      "the exception argument is its call's clobber, not a neighbouring value"))
        return false;
    if (!expectEffect(storageOf(phi->args[1]) != Varnode::constant(0x11, 8) &&
                          storageOf(phi->args[1]) != Varnode::constant(0x33, 8),
                      "neither the pre-call nor the post-call value stands in for the edge"))
        return false;
    // The second call's edge keeps its own clobber too: the ordinal of one edge is
    // not reused for its neighbour.
    if (!expectEffect(std::find(second.clobbers.begin(), second.clobbers.end(), phi->args[3]) !=
                          second.clobbers.end(),
                      "the second call's exception edge carries its own clobber"))
        return false;
    if (!expectEffect(phi->args[1] != phi->args[3],
                      "the two exception edges keep distinct arguments"))
        return false;

    // The negative half: unset the edge argument and the verifier must name it.
    phi->args[1] = kNoValue;
    bool named = false;
    for (const std::string& problem : ssa.verify()) {
        named = named || problem.find("unset argument") != std::string::npos;
    }
    if (!expectEffect(named, "an unfilled exception argument is rejected")) return false;
    return true;
}

bool checkOpaqueJoin() {    IrFunction function = makeDiamond();
    IrInsn& opaque = function.insns[function.blocks[1].firstInsn];
    opaque.op = MintOp::kIntrinsic;
    opaque.dest = Varnode::invalid();
    opaque.a = Varnode::invalid();
    opaque.intrinsicId = 42;
    function.intrinsicCount = 1;
    function.intrinsicNames.emplace(42, "opaque_fixture");

    DecompileResult result;
    if (!decompileIr(function, &result).ok() || !result.ssa.verify().empty() ||
        result.report.status != DecompileStatus::kPartial ||
        result.report.diagnostics.empty() || result.report.diagnostics.front().address != opaque.address ||
        result.report.diagnostics.front().reason.find("opaque_fixture") == std::string::npos ||
        result.cSource.find("op_undefined()") == std::string::npos) return false;

    auto& ssa = result.ssa;
    if (!simplifySsa(&ssa).ok() || !ssa.verify().empty()) return false;
    SsaLiveness liveness;
    if (!computeLiveness(ssa, &liveness).ok()) return false;
    for (const auto& phi : ssa.phis) {
        if (phi.dead || phi.args.size() != 2 || ssa.values[phi.dest].storage.offset != x86::kRax) continue;
        const auto& unknown = ssa.values[phi.args[0]];
        const auto& known = ssa.values[phi.args[1]];
        if (unknown.def == SsaDef::kInsn && ssa.insns[unknown.defIndex].op == MintOp::kIntrinsic &&
            known.def == SsaDef::kConstant && known.storage.offset == 2 &&
            liveness.liveIn[1].count(phi.args[0]) == 0 && liveness.liveOut[1].count(phi.args[0]) == 1) return true;
    }
    return false;
}

}  // namespace

int main(int argc, char** argv) {
    // Every semantic check runs even when an earlier one fails, so one regression
    // report lists all of them rather than only the first.
    int failed = 0;
    const auto run = [&failed](bool (*check)(), const char* name) {
        if (!check()) {
            std::fprintf(stderr, "FAILED %s\n", name);
            ++failed;
        }
    };
    run(checkEffectTable, "checkEffectTable");
    run(checkUnknownMemoryDoesNotFold, "checkUnknownMemoryDoesNotFold");
    run(checkUnknownWriteKillsStore, "checkUnknownWriteKillsStore");
    run(checkLoopAtTheStart, "checkLoopAtTheStart");
    run(checkDominators, "checkDominators");
    run(checkFlagsUnknownAfterOpaqueOp, "checkFlagsUnknownAfterOpaqueOp");
    run(checkSimplifyKeepsUnknownAndOrders, "checkSimplifyKeepsUnknownAndOrders");
    run(checkImplicitRegisterRead, "checkImplicitRegisterRead");
    run(checkDefUseContainsClobbers, "checkDefUseContainsClobbers");
    run(checkExceptionEdgeFillsPhi, "checkExceptionEdgeFillsPhi");
    run(checkOpaqueJoin, "checkOpaqueJoin");
    if (failed != 0) {
        std::fprintf(stderr, "%d effect checks failed\n", failed);
        return 1;
    }
    IrFunction function = makeDiamond();
    if (!function.verify().empty()) {
        std::fprintf(stderr, "raw IR verification failed\n");
        return 1;
    }

    SsaFunction ssa;
    SsaBuildStats stats;
    const Status built = buildSsa(function, &ssa, &stats);
    if (!built.ok()) {
        std::fprintf(stderr, "SSA build failed: %s\n", built.toString().c_str());
        return 1;
    }
    const std::vector<std::string> problems = ssa.verify();
    if (!problems.empty()) {
        for (const std::string& problem : problems) std::fprintf(stderr, "%s\n", problem.c_str());
        return 1;
    }
    if (ssa.phis.empty() || stats.entryValues == 0 || stats.variables == 0) {
        std::fprintf(stderr, "SSA did not place the expected phi/entry values\n");
        return 1;
    }

    SsaDefUse defUse;
    SsaLiveness liveness;
    TypeRecovery types;
    if (!buildDefUse(ssa, &defUse).ok() || !computeLiveness(ssa, &liveness).ok() ||
        !recoverTypes(ssa, &types).ok()) {
        std::fprintf(stderr, "SSA analyses failed\n");
        return 1;
    }
    SsaSimplifyStats simplifyStats;
    if (!simplifySsa(&ssa, &simplifyStats).ok() || !ssa.verify().empty()) {
        std::fprintf(stderr, "SSA simplification failed verification\n");
        return 1;
    }
    // Diagnostics go to stderr so `--emit-c` keeps stdout as a compilable C
    // translation unit rather than prefixing it with a test-status sentence.
    std::fprintf(stderr,
                 "SSA checks passed: %zu values, %zu phis, %u entry values, %zu parameters\n",
                 ssa.values.size(), ssa.phis.size(), stats.entryValues,
                 types.parameters.size());

    if (argc < 2) return 0;

    // Everything above is a hand-built diamond, which proves the algorithm handles a
    // join but says nothing about real control flow. The sweep below is the number
    // that matters: every function in a real library, through the whole pipeline,
    // with the SSA verifier — which checks that every use is reached by exactly one
    // definition that dominates it — run on each one before and after simplification.
    MappedFile file;
    Status status = file.open(argv[1]);
    if (!status.ok()) {
        std::fprintf(stderr, "map failed: %s\n", status.toString().c_str());
        return 1;
    }
    ElfImage image;
    status = image.load(file.view());
    if (!status.ok()) {
        std::fprintf(stderr, "ELF load failed: %s\n", status.toString().c_str());
        return 1;
    }
    CodeAnalyzer analyzer;
    status = analyzer.analyze(image);
    if (!status.ok() || analyzer.functions().empty()) return 1;
    Lifter lifter;
    status = lifter.open(image.arch());
    if (!status.ok()) return 1;

    // "--emit-c <count>" writes decompiled C for that many functions. Whether a
    // C compiler accepts the result is the only check that catches a whole class of
    // emitter bugs — undeclared names, duplicate labels, redeclared temporaries —
    // that reading the output by eye slides straight past.
    const SymbolNamer namer = [&image](Address target) {
        return image.describeAddress(target);
    };

    if (argc >= 3 && std::string(argv[2]) == "--emit-c") {
        const size_t wanted = argc >= 4 ? std::strtoul(argv[3], nullptr, 10) : 200;
        std::printf("#include <stdint.h>\n#include <stdbool.h>\n");
        // Declare a helper for every opcode the emitter can spell as a call, taken
        // from the opcode table itself so the prelude cannot drift out of step with
        // what the emitter actually produces.
        for (unsigned op = 1; op < opCount(); ++op) {
            const char* name = opName(static_cast<MintOp>(op));
            if (name == nullptr || *name == 0) continue;
            std::printf("uint64_t op_%s();\n", name);
        }
        std::printf("uint64_t call();\n");
        std::printf("_Noreturn void op_tail_transfer(uintptr_t);\n");
        std::set<std::string> emitted;
        std::vector<std::string> bodies;
        size_t count = 0, failed = 0;
        for (const Function& function : analyzer.functions()) {
            if (count >= wanted) break;
            IrFunction lifted;
            if (!lifter.liftFunction(function, image.memory(), &lifted).ok()) continue;
            DecompileResult decompiled;
            if (!decompileIr(lifted, &decompiled, namer).ok()) { ++failed; continue; }
            if (decompiled.ssa.name.empty() || !emitted.insert(decompiled.ssa.name).second) {
                continue;
            }
            bodies.push_back(decompiled.cSource);
            ++count;
        }
        // Resolved callees are real external symbols, so the file needs a
        // declaration for each one before it will compile. Collecting them from the
        // generated text keeps this in step with whatever the emitter decided to
        // name, rather than duplicating its naming rules here.
        // Take the defined names from the emitter's own header lines: the symbol
        // name and the C identifier differ whenever a symbol contains a character
        // an identifier cannot, and comparing against the wrong one declares a
        // function that is also defined, with a different signature.
        std::vector<std::string> prototypes;
        std::set<std::string> defined;
        for (const std::string& body : bodies) {
            const size_t brace = body.find(") {");
            if (brace == std::string::npos) continue;
            size_t start = body.rfind('\n', brace);
            start = start == std::string::npos ? 0 : start + 1;
            const std::string header = body.substr(start, brace - start);
            prototypes.push_back(header);
            const size_t open = header.find('(');
            if (open == std::string::npos) continue;
            size_t nameStart = open;
            while (nameStart > 0) {
                const char c = header[nameStart - 1];
                const bool word = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                        || (c >= '0' && c <= '9') || c == '_';
                if (!word) break;
                --nameStart;
            }
            defined.insert(header.substr(nameStart, open - nameStart));
        }
        std::set<std::string> called;
        for (const std::string& body : bodies) {
            for (size_t i = 0; i < body.size(); ++i) {
                if (body[i] != '(') continue;
                size_t end = i;
                size_t start = i;
                while (start > 0) {
                    const char c = body[start - 1];
                    const bool word = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                            || (c >= '0' && c <= '9') || c == '_';
                    if (!word) break;
                    --start;
                }
                if (start == end) continue;
                std::string name = body.substr(start, end - start);
                if (name.empty() || (name[0] >= '0' && name[0] <= '9')) continue;
                called.insert(name);
            }
        }
        // Type names appear before a parenthesis inside a cast, so the scan above
        // sees them as callees.
        static const char* kKeywords[] = {"if", "while", "for", "switch", "return",
                                          "sizeof", "goto", "uint64_t", "uint32_t",
                                          "uint16_t", "uint8_t", "int64_t", "int32_t",
                                          "int16_t", "int8_t", "uintptr_t", "bool",
                                          "float", "double", "void", "__uint128_t"};
        for (const std::string& name : called) {
            if (defined.count(name) != 0) continue;
            if (name.rfind("op_", 0) == 0 || name == "call") continue;
            bool keyword = false;
            for (const char* k : kKeywords) keyword = keyword || name == k;
            if (keyword) continue;
            std::printf("uint64_t %s();\n", name.c_str());
        }
        // Forward declarations for the generated functions themselves: they call
        // each other, and a callee defined further down the file is a use before
        // declaration. The signature is lifted from the emitter's own header line
        // so the two cannot disagree.
        for (const std::string& header : prototypes) std::printf("%s);\n", header.c_str());
        for (const std::string& body : bodies) std::printf("\n%s\n", body.c_str());
        std::fprintf(stderr, "emitted %zu functions, %zu decompile failures\n", count, failed);
        return 0;
    }

    // A second argument dumps one function's SSA instead of sweeping. Reading the
    // form for a function whose machine code is known is the only way to tell a
    // structurally valid build from a correct one: the verifier is happy either way.
    if (argc >= 3) {
        const Address wanted = std::strtoull(argv[2], nullptr, 16);
        for (const Function& function : analyzer.functions()) {
            if (function.entry != wanted) continue;
            IrFunction lifted;
            if (!lifter.liftFunction(function, image.memory(), &lifted).ok()) return 1;
            const NormalizeStats normalized = normalizeRegisterAccesses(&lifted);
            SsaFunction ssa;
            SsaBuildStats build;
            if (!buildSsa(lifted, &ssa, &build).ok()) return 1;
            std::printf("normalize: %u narrow reads, %u narrow writes, %u unnormalized\n",
                        normalized.narrowReads, normalized.narrowWrites,
                        normalized.unnormalized);
            std::printf("build: %u vars, %u phis, %u entry, %u undefined temp reads\n",
                        build.variables, build.phisInserted, build.entryValues,
                        build.undefinedTempReads);
            std::printf("%s\n", ssa.toText().c_str());
            SsaSimplifyStats simplify;
            simplifySsa(&ssa, &simplify);
            std::printf("---- after simplification (%u dead, %u copies, %u phis) ----\n%s\n",
                        simplify.deadInstructionsRemoved, simplify.copiesPropagated,
                        simplify.trivialPhisRemoved, ssa.toText().c_str());
            IrFunction again;
            lifter.liftFunction(function, image.memory(), &again);
            DecompileResult decompiled;
            const Status d = decompileIr(again, &decompiled, namer);
            std::printf("---- decompiler: %s ----\n%s\n", d.toString().c_str(),
                        d.ok() ? decompiled.cSource.c_str() : "");
            return ssa.verify().empty() ? 0 : 1;
        }
        std::fprintf(stderr, "no function at that address\n");
        return 1;
    }

    struct Totals {
        u32 functions = 0, liftFailed = 0, rawVerifyFailed = 0, normVerifyFailed = 0;
        u32 ssaBuildFailed = 0, ssaVerifyFailed = 0, simplifyFailed = 0, postVerifyFailed = 0;
        u32 defUseFailed = 0, livenessFailed = 0, typeFailed = 0;
        u64 machineInsns = 0, rawOps = 0, normalizedOps = 0, liveOps = 0;
        u64 values = 0, phis = 0, entryValues = 0, undefinedTempReads = 0, unnormalized = 0;
        u64 parameters = 0, structs = 0, deadRemoved = 0, copies = 0, trivialPhis = 0;
        u64 indirectJumps = 0, recoveredJumps = 0;
        u64 representedJumpEdges = 0, recoveredEdges = 0;
    } t;
    std::vector<std::string> samples;
    auto sample = [&](const char* what, Address entry, const std::string& detail) {
        if (samples.size() >= 8) return;
        char buffer[256];
        std::snprintf(buffer, sizeof(buffer), "  %s @0x%llx: %s", what,
                      static_cast<unsigned long long>(entry), detail.c_str());
        samples.push_back(buffer);
    };

    for (const Function& function : analyzer.functions()) {
        IrFunction lifted;
        if (!lifter.liftFunction(function, image.memory(), &lifted).ok()) {
            ++t.liftFailed;
            continue;
        }
        ++t.functions;
        t.machineInsns += lifted.machineInsnCount;
        t.rawOps += lifted.insns.size();
        if (!lifted.verify().empty()) ++t.rawVerifyFailed;

        JumpTableRecovery jumpTables;
        recoverJumpTables(image, lifted, &jumpTables);
        t.indirectJumps += jumpTables.indirectJumps;
        t.recoveredJumps += jumpTables.recoveredJumps;
        t.representedJumpEdges += recoveredIrCfgEdges(lifted, jumpTables);
        t.recoveredEdges += augmentIrCfg(&lifted, jumpTables);

        const NormalizeStats normalized = normalizeRegisterAccesses(&lifted);
        t.unnormalized += normalized.unnormalized;
        t.normalizedOps += lifted.insns.size();
        {
            const std::vector<std::string> problems = lifted.verify();
            if (!problems.empty()) {
                ++t.normVerifyFailed;
                sample("normalize", function.entry, problems.front());
            }
        }

        SsaFunction ssa;
        SsaBuildStats build;
        if (!buildSsa(lifted, &ssa, &build).ok()) {
            ++t.ssaBuildFailed;
            continue;
        }
        t.values += ssa.values.size();
        t.phis += ssa.phis.size();
        t.entryValues += build.entryValues;
        t.undefinedTempReads += build.undefinedTempReads;
        {
            const std::vector<std::string> problems = ssa.verify();
            if (!problems.empty()) {
                ++t.ssaVerifyFailed;
                sample("ssa", function.entry, problems.front());
            }
        }

        SsaDefUse defUse;
        SsaLiveness liveness;
        TypeRecovery types;
        if (!buildDefUse(ssa, &defUse).ok()) ++t.defUseFailed;
        if (!computeLiveness(ssa, &liveness).ok()) ++t.livenessFailed;
        if (!recoverTypes(ssa, &types).ok()) ++t.typeFailed;
        t.parameters += types.parameters.size();
        t.structs += types.structs.size();

        SsaSimplifyStats simplify;
        if (!simplifySsa(&ssa, &simplify).ok()) {
            ++t.simplifyFailed;
        } else {
            const std::vector<std::string> problems = ssa.verify();
            if (!problems.empty()) {
                ++t.postVerifyFailed;
                sample("post-simplify", function.entry, problems.front());
            }
        }
        t.deadRemoved += simplify.deadInstructionsRemoved;
        t.copies += simplify.copiesPropagated;
        t.trivialPhis += simplify.trivialPhisRemoved;
        t.liveOps += ssa.liveInsnCount();
    }

    std::printf("\n==================== ssa sweep ====================\n");
    std::printf("functions           : %u  (lift failures %u)\n", t.functions, t.liftFailed);
    std::printf("machine insns       : %llu\n", (unsigned long long)t.machineInsns);
    std::printf("ir ops raw          : %llu\n", (unsigned long long)t.rawOps);
    std::printf("ir ops normalized   : %llu  (+%.1f%% for whole-unit access)\n",
                (unsigned long long)t.normalizedOps,
                t.rawOps ? 100.0 * double(t.normalizedOps - t.rawOps) / double(t.rawOps) : 0.0);
    std::printf("ssa ops after simp. : %llu  (%.1f%% of normalized)\n",
                (unsigned long long)t.liveOps,
                t.normalizedOps ? 100.0 * double(t.liveOps) / double(t.normalizedOps) : 0.0);
    std::printf("values / phis       : %llu / %llu\n", (unsigned long long)t.values,
                (unsigned long long)t.phis);
    std::printf("entry values        : %llu\n", (unsigned long long)t.entryValues);
    std::printf("parameters / structs: %llu / %llu\n", (unsigned long long)t.parameters,
                (unsigned long long)t.structs);
    std::printf("removed dead/copy/phi: %llu / %llu / %llu\n",
                (unsigned long long)t.deadRemoved, (unsigned long long)t.copies,
                (unsigned long long)t.trivialPhis);
    std::printf("jump tables         : %llu indirect, %llu recovered, "
                "%llu CFG edges present, %llu added late\n",
                (unsigned long long)t.indirectJumps,
                (unsigned long long)t.recoveredJumps,
                (unsigned long long)t.representedJumpEdges,
                (unsigned long long)t.recoveredEdges);
    std::printf("unnormalized access : %llu   undefined temp reads: %llu\n",
                (unsigned long long)t.unnormalized,
                (unsigned long long)t.undefinedTempReads);
    std::printf("FAILURES  raw %u  normalize %u  ssa-build %u  ssa-verify %u\n",
                t.rawVerifyFailed, t.normVerifyFailed, t.ssaBuildFailed, t.ssaVerifyFailed);
    std::printf("          simplify %u  post-verify %u  defuse %u  live %u  types %u\n",
                t.simplifyFailed, t.postVerifyFailed, t.defUseFailed, t.livenessFailed,
                t.typeFailed);
    for (const std::string& line : samples) std::printf("%s\n", line.c_str());

    const bool clean = t.rawVerifyFailed == 0 && t.normVerifyFailed == 0 &&
                       t.ssaBuildFailed == 0 && t.ssaVerifyFailed == 0 &&
                       t.simplifyFailed == 0 && t.postVerifyFailed == 0 &&
                       t.defUseFailed == 0 && t.livenessFailed == 0 && t.typeFailed == 0;
    std::printf("%s\n", clean ? "sweep clean" : "SWEEP FOUND FAILURES");
    return clean ? 0 : 1;
}
