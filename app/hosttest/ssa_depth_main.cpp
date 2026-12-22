// Deep dominator trees through SSA construction, on a thread as small as the one
// the application analyzes on. Synthetic IR only.
#include <pthread.h>

#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

#include "mint/decompile/decompiler.h"
#include "mint/ir/registers.h"
#include "mint/ssa/ssa_builder.h"

using namespace mint;
namespace {

// WorkspaceViewModel analyzes on a plain executor thread, which ART gives about
// 1 MB of stack.
constexpr size_t kWorkerStack = 1024 * 1024;
constexpr u32 kDeepChain = 20000;
// Just past the control-flow AST's own 4096 block budget.
constexpr u32 kDecompileChain = 4200;

void require(bool condition, const std::string& message) {
    if (condition) return;
    std::fprintf(stderr, "ssa depth: %s\n", message.c_str());
    std::exit(1);
}

void beginBlock(IrFunction* ir) {
    IrBlock block;
    block.id = static_cast<u32>(ir->blocks.size());
    block.start = 0x1000 + u64(block.id) * 0x10;
    block.end = block.start + 0x10;
    block.firstInsn = static_cast<u32>(ir->insns.size());
    ir->blocks.push_back(block);
}

void emit(IrFunction* ir, MintOp op, const Varnode& dest, const Varnode& a,
          const Varnode& b = Varnode::invalid()) {
    IrBlock& block = ir->blocks.back();
    IrInsn insn;
    insn.op = op;
    insn.dest = dest;
    insn.a = a;
    insn.b = b;
    insn.address = block.start + block.insnCount * 4;
    ir->insns.push_back(insn);
    ++block.insnCount;
}

IrFunction emptyFunction(const char* name) {
    IrFunction ir;
    ir.entry = 0x1000;
    ir.name = name;
    ir.arch = Arch::kX86_64;
    return ir;
}

Varnode target(u32 block) { return Varnode::constant(0x1000 + u64(block) * 0x10, 8); }

/// Every block writes rax and branches to the next; the last one returns. The write
/// adds one to `source`: rax makes each block read the previous one's result, rdi
/// keeps the blocks independent.
IrFunction chain(u32 count, u64 source) {
    IrFunction ir = emptyFunction("deep_chain");
    const Varnode rax = Varnode::reg(x86::kRax, 8);
    for (u32 i = 0; i < count; ++i) {
        beginBlock(&ir);
        emit(&ir, MintOp::kAdd, rax, Varnode::reg(source, 8), Varnode::constant(1, 8));
        if (i + 1 < count) {
            emit(&ir, MintOp::kBranch, Varnode::invalid(), target(i + 1));
            ir.blocks.back().successors = {i + 1};
        } else {
            emit(&ir, MintOp::kReturn, Varnode::invalid(), Varnode::constant(0x8000, 8));
        }
    }
    ir.machineInsnCount = static_cast<u32>(ir.insns.size());
    return ir;
}

void deepChain() {
    const IrFunction ir = chain(kDeepChain, x86::kRax);
    SsaFunction ssa;
    const Status status = buildSsa(ir, &ssa);
    require(status.ok(), "deep chain builds: " + status.toString());
    require(ssa.insns.size() == ir.insns.size(), "every instruction is renamed once");
    SsaId previous = kNoValue;
    for (u32 i = 0; i < kDeepChain; ++i) {
        const SsaBlock& block = ssa.blocks[i];
        require(block.firstInsn == i * 2 && block.insnCount == 2, "blocks are renamed in chain order");
        const SsaInsn& add = ssa.insns[block.firstInsn];
        require(add.block == i, "instruction keeps its block");
        if (i == 0) require(ssa.values[add.use[0]].def == SsaDef::kEntry, "first read is the entry value");
        else require(add.use[0] == previous && add.dest > previous, "each read reaches the previous block's write");
        previous = add.dest;
    }
    require(ssa.returnValues.size() == 1 && ssa.returnValues[0].second == previous,
            "the return observes the last write");
}

/// 0 -> {1, 2}, 1 -> 3 -> 5, 2 -> 4 -> 5. Each arm writes rax and its tail reads
/// it, so a definition left behind by the first arm would reach the second.
void siblingScopes() {
    IrFunction ir = emptyFunction("sibling_scopes");
    const Varnode rax = Varnode::reg(x86::kRax, 8), rdi = Varnode::reg(x86::kRdi, 8);
    const Varnode rcx = Varnode::reg(x86::kRcx, 8), none = Varnode::invalid();
    beginBlock(&ir);
    const Varnode condition = Varnode::temp(0, 1);
    ir.tempCount = 1;
    emit(&ir, MintOp::kEqual, condition, rdi, Varnode::constant(0, 8));
    emit(&ir, MintOp::kCondBranch, none, condition, target(1));
    ir.blocks.back().successors = {1, 2};
    for (u32 i = 1; i <= 4; ++i) {
        beginBlock(&ir);
        // Block 2 reads rax before writing it: that must be the entry value.
        if (i <= 2) emit(&ir, MintOp::kAdd, rcx, rax, Varnode::constant(i, 8));
        emit(&ir, MintOp::kAdd, rax, i <= 2 ? rcx : rax, Varnode::constant(i, 8));
        const u32 next = i <= 2 ? i + 2 : 5;
        emit(&ir, MintOp::kBranch, none, target(next));
        ir.blocks.back().successors = {next};
    }
    beginBlock(&ir);
    emit(&ir, MintOp::kReturn, none, Varnode::constant(0x8000, 8));
    ir.machineInsnCount = static_cast<u32>(ir.insns.size());

    SsaFunction ssa;
    const Status status = buildSsa(ir, &ssa);
    require(status.ok() && ssa.verify().empty(), "sibling scopes build: " + status.toString());
    for (u32 arm : {1u, 2u}) {
        const SsaInsn& first = ssa.insns[ssa.blocks[arm].firstInsn];
        const SsaInsn& write = ssa.insns[ssa.blocks[arm].firstInsn + 1];
        const SsaInsn& tail = ssa.insns[ssa.blocks[arm + 2].firstInsn];
        require(ssa.values[first.use[0]].def == SsaDef::kEntry, "an arm starts from the entry value");
        require(tail.use[0] == write.dest, "a tail reads its own arm's write");
    }
    const SsaPhi* join = nullptr;
    for (const SsaPhi& phi : ssa.phis) {
        if (phi.block == 5 && ssa.values[phi.dest].storage == rax) join = &phi;
    }
    require(join != nullptr && join->args.size() == 2, "the join merges both arms");
    for (size_t i = 0; i < 2; ++i) {
        const u32 from = ssa.blocks[5].predecessors[i];
        require(join->args[i] == ssa.insns[ssa.blocks[from].firstInsn].dest, "phi argument follows its edge");
    }
}

void deepDecompile() {
    // Independent blocks: this covers depth in blocks, not the depth of one emitted
    // expression, which is a separate property of the C emitter.
    DecompileResult result;
    const Status status = decompileIr(chain(kDecompileChain, x86::kRdi), &result);
    require(status.ok(), "deep chain decompiles: " + status.toString());
    require(result.ssa.blocks.size() == kDecompileChain, "SSA was built for the deep chain");
}

void* runAll(void*) {
    siblingScopes();
    deepChain();
    deepDecompile();
    return nullptr;
}

}  // namespace

int main() {
    pthread_attr_t attributes;
    pthread_t worker;
    require(pthread_attr_init(&attributes) == 0, "thread attributes");
    require(pthread_attr_setstacksize(&attributes, kWorkerStack) == 0, "1 MB worker stack");
    require(pthread_create(&worker, &attributes, runAll, nullptr) == 0, "worker thread");
    require(pthread_join(worker, nullptr) == 0, "worker finishes");
    std::puts("ssa depth: ok");
    return 0;
}
