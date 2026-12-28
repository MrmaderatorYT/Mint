// DYN-05. All instructions are synthetic MintIR. Calls have no host implementation.
#include "mint/interp/emulator.h"

#include <cstdlib>
#include <iostream>
#include <string>

using namespace mint;
namespace {
unsigned checks = 0;
void require(bool ok, const std::string& message) {
    ++checks;
    if (!ok) { std::cerr << "interpreter: " << message << '\n'; std::exit(1); }
}
constexpr Address entry = 0x1000, data = 0x2000, stack = 0x3000;
const Varnode rax = Varnode::reg(x86::kRax, 8), rdi = Varnode::reg(x86::kRdi, 8);
const Varnode rsp = Varnode::reg(x86::kRsp, 8), zf = Varnode::reg(x86::kFlagZf, 1);
Varnode imm(u64 bits, u8 width = 8) { return Varnode::constant(bits, width); }

struct Program {
    IrFunction ir;
    Program() { ir.arch = Arch::kX86_64; ir.entry = entry; block(); }
    void block() {
        IrBlock b;
        b.id = static_cast<u32>(ir.blocks.size());
        b.start = entry + 0x20 * b.id;
        b.end = b.start + 0x20;
        b.firstInsn = static_cast<u32>(ir.insns.size());
        ir.blocks.push_back(b);
    }
    IrInsn& op(MintOp code, Varnode dest = {}, Varnode a = {}, Varnode b = {}, Varnode c = {}) {
        IrBlock& block = ir.blocks.back();
        IrBuilder builder(&ir);
        builder.setAddress(block.start + 4 * block.insnCount++);
        builder.emit(code, dest, a, b, c);
        return ir.insns.back();
    }
    void ret() { op(MintOp::kReturn, {}, rax); }
    void verify() const {
        const auto errors = ir.verify();
        require(errors.empty(), errors.empty() ? "" : errors.front());
    }
};

InterpResult run(Emulator& machine, const Program& program, const std::string& reason, InterpOptions options = {}) {
    InterpResult result;
    const auto status = machine.run(program.ir, options, &result);
    require(status.ok() && result.stopReason == reason, "expected " + reason + ", got " + result.stopReason);
    require(result.returned == (reason == "return"), "only a return sets returned");
    require(result.hitCycleLimit == (reason == "step limit"), "only step exhaustion sets hitCycleLimit");
    return result;
}

void budgets() {
    Emulator machine(Arch::kX86_64);
    Program p;
    p.op(MintOp::kCopy, rax, imm(7));
    p.op(MintOp::kStore, {}, imm(data), rax);
    p.ret();
    p.verify();
    InterpOptions o;
    std::set<u32> entered;
    o.enteredBlocks = &entered;
    o.maxSteps = 0;
    auto result = run(machine, p, "step limit", o);
    require(!result.steps && result.stopAddress == entry && entered.empty() && machine.state().read(rax).isUnknown(), "zero budget stops before entry");
    o.maxSteps = 1;
    result = run(machine, p, "step limit", o);
    require(result.steps == 1 && result.stopAddress == entry + 4 && machine.state().read(rax).bits == 7 &&
            machine.state().memory().knownByteCount() == 0, "budget stops inside the first basic block before its store");
    o.maxSteps = 3;
    result = run(machine, p, "return", o);
    require(result.steps == 3 && result.stopAddress == entry + 8 && result.returnValue.bits == 7 &&
            machine.state().memory().read(data, 8).bits == 7, "exact budget completes the return");
    Program loop;
    loop.ir.blocks[0].successors = {0};
    loop.ir.blocks[0].predecessors = {0};
    require(run(machine, loop, "step limit", o).steps == 3, "empty block cycles consume steps");
    loop.op(MintOp::kBranch, {}, imm(entry));
    loop.verify();
    require(run(machine, loop, "step limit", o).steps == 3, "back edge consumes steps");
    Program temp;
    temp.op(MintOp::kCopy, Varnode::temp(0, 8), imm(1));
    temp.ir.tempCount = 1;
    temp.ret();
    temp.verify();
    o.maxTemporaries = 0;
    run(machine, temp, "temporary limit", o);
    require(machine.state().temporaries().empty(), "refuse an over-budget temporary before allocating");
    o.maxTemporaries = 1;
    run(machine, temp, "return", o);
    require(machine.state().read(Varnode::temp(0, 8)).bits == 1, "one temporary fits");
    temp.ir.insns[0].op = MintOp::kMemoryFence;
    temp.ir.insns[0].dest = temp.ir.insns[0].a = {};
    temp.ir.insns[1].a = Varnode::temp(0, 8);
    require(run(machine, temp, "return", o).returnValue.isUnknown(), "edited IR cannot observe an earlier run's temporary");
    temp.ir.blocks.front().firstInsn = ~u32(0);
    run(machine, temp, "invalid block");
    temp.ir.entry = 0x7777;
    run(machine, temp, "unresolved entry");
}

void branches() {
    Emulator machine(Arch::kX86_64);
    Program p;
    p.op(MintOp::kCondBranch, {}, zf, imm(entry + 0x40));
    p.ir.blocks[0].successors = {2, 1};
    for (unsigned n = 1; n <= 2; ++n) {
        p.block();
        p.ir.blocks[n].predecessors = {0};
        p.op(MintOp::kCopy, rax, imm(n));
        p.ret();
    }
    p.verify();
    auto result = run(machine, p, "unknown branch condition");
    require(result.hitUnknownBranch && result.steps == 1 && machine.state().read(rax).isUnknown(), "unknown condition does not guess a successor");
    for (u32 n : {0, 1}) {
        machine.state().setRegister(x86::kFlagZf, n, 1);
        require(run(machine, p, "return").returnValue.bits == 1 + n, "select the known successor");
    }
    p.ir.blocks[0].successors.back() = 77;
    machine.state().setRegister(x86::kFlagZf, 0, 1);
    run(machine, p, "invalid successor");
    Program indirect;
    indirect.op(MintOp::kBranchInd, {}, rdi);
    run(machine, indirect, "indirect branch");
}

// The map outlives neither its backing array nor this function.
void map(InterpMemory& memory, u32 flags = kMemRead, u32 codeFlags = kMemExec) {
    MemoryMap image;
    const u8 bytes[] = {1,2,3,4,5,6,7,8};
    require(image.addSegment(entry, 0x80, {}, codeFlags, "code") &&
            image.addSegment(data, 8, {bytes, sizeof(bytes)}, flags, "data") &&
            image.addSegment(data + 8, 8, {bytes, sizeof(bytes)}, kMemRead, "constant") &&
            image.addSegment(stack - 16, 24, {}, kMemRead | kMemWrite, "stack"), "map synthetic segments");
    image.finalize();
    memory.map(image);
}

void permissions() {
    Emulator machine(Arch::kX86_64);
    auto& state = machine.state();
    auto& memory = state.memory();
    map(memory);
    Program load;
    load.op(MintOp::kLoad, rax, imm(data));
    load.ret();
    load.verify();
    constexpr u64 value = 0x0807060504030201;
    require(run(machine, load, "return").returnValue.bits == value, "read-only bytes survive source lifetime");
    Program store;
    store.op(MintOp::kStore, {}, imm(data), imm(17));
    store.ret();
    store.verify();
    Emulator unbound;
    map(unbound.state().memory());
    run(unbound, store, "write denied");
    require(unbound.state().memory().mapped(), "binding architecture retains permissions");
    Emulator other(Arch::kAArch64);
    map(other.state().memory());
    run(other, store, "architecture mismatch");
    auto result = run(machine, store, "write denied");
    require(result.faultAddress == data && result.stopAddress == entry && memory.read(data, 8).bits == value, "read-only store stops without mutation");
    memory.writeByte(data, 0);
    require(memory.read(data, 8).bits == value, "direct writes respect mapped permissions");
    map(memory, kMemWrite);
    run(machine, store, "return");
    state.setRegister(x86::kRax, 55, 8);
    run(machine, load, "read denied");
    require(state.read(rax).bits == 55 && memory.read(data, 8).isUnknown(), "denied load preserves its destination");
    map(memory, kMemRead | kMemWrite, kMemRead);
    run(machine, store, "execute denied");
    require(memory.read(data, 8).bits == value, "non-executable source cannot modify data");
    map(memory, kMemRead | kMemWrite);
    run(machine, store, "return");
    require(run(machine, load, "return").returnValue.bits == 17, "writable remap takes effect");
    store.ir.insns[0].a = imm(data + 4);
    result = run(machine, store, "write denied");
    require(result.faultAddress == data + 8 && memory.read(data, 8).bits == 17, "cross-segment store preflights all bytes");
    load.ir.insns[0].a = imm(data + 12);
    require(run(machine, load, "unmapped memory").faultAddress == data + 16, "reject the first unmapped byte");
    load.ir.insns[0].a = rdi;
    run(machine, load, "unknown memory address");
    load.ir.insns[0].a = imm(~u64(0) - 2);
    run(machine, load, "memory address overflow");
    load.ir.insns[0].a = imm(0xfffffffe, 4);
    load.ir.arch = Arch::kX86_32;
    Emulator narrow(Arch::kX86_32);
    run(narrow, load, "memory address overflow");
    Program vector;
    vector.op(MintOp::kVectorStore, {}, imm(data), Varnode::reg(x86::kXmm0, 16));
    vector.ret();
    vector.verify();
    state.setRegisterWide(x86::kXmm0, 11, 22);
    run(machine, vector, "write denied");
    require(memory.read(data, 8).bits == 17, "denied vector store cannot write the first lane");
    Program atomic;
    atomic.op(MintOp::kAtomicAdd, rax, imm(data), imm(3));
    atomic.ret();
    atomic.verify();
    require(run(machine, atomic, "return").returnValue.bits == 17 && memory.read(data, 8).bits == 20, "atomic add returns old value and commits once");
    map(memory);
    run(machine, atomic, "write denied");
    require(memory.read(data, 8).bits == value && state.read(rax).bits == 17, "denied atomic has neither register nor byte effects");
    map(memory, kMemWrite);
    run(machine, atomic, "read denied");
    require(state.read(rax).bits == 17, "atomic also requires read permission");
}

void boundaries() {
    Emulator machine(Arch::kX86_64);
    auto& state = machine.state();
    map(state.memory());
    Program p;
    p.op(MintOp::kBreakpoint);
    p.op(MintOp::kCopy, rax, imm(7));
    p.ret();
    p.verify();
    run(machine, p, "breakpoint");
    InterpOptions opts;
    opts.resumeBreakpoints = true;
    require(run(machine, p, "return", opts).resumedBreakpoints == 1, "explicit debugger resume is observable");
    state.setRegister(x86::kRax, 3, 8);
    p.ir.insns.front().op = MintOp::kTrap;
    run(machine, p, "trap", opts);
    p.ir.insns.front().op = MintOp::kInvalid;
    run(machine, p, "unsupported operation", opts);
    p.ir.insns.front().op = static_cast<MintOp>(255);
    run(machine, p, "unsupported operation", opts);
    p.ir.insns.front().op = MintOp::kIntrinsic;
    run(machine, p, "unmodeled intrinsic", opts);
    require(state.read(rax).bits == 3 && state.memory().knownByteCount() == 16, "stops preserve the pre-effect state");
    opts.executeIntrinsics = true;
    state.setRegister(x86::kRdi, 42, 8);
    require(run(machine, p, "return", opts).skippedIntrinsics == 1 && state.memory().knownByteCount() == 0 &&
            state.read(rdi).isUnknown(), "explicit unknown-effect continuation records the gap and invalidates bytes and registers");
    Program call;
    call.op(MintOp::kCallInd, {}, rdi).callInputs = {rax};
    call.op(MintOp::kStore, {}, imm(data), imm(77));
    call.ret();
    call.verify();
    map(state.memory());
    state.setRegister(x86::kRdi, 0x8888, 8);
    opts.stopOnCall = true;
    auto result = run(machine, call, "call", opts);
    require(result.stoppedOnCall && result.calls.size() == 1 && result.calls[0].target == 0x8888 &&
            result.calls[0].arguments.size() == 1 && result.calls[0].arguments[0].bits == 7 &&
            state.memory().knownByteCount() == 16, "capture only declared inputs, before any external effect");
    opts.maxCalls = 0;
    require(run(machine, call, "call limit", opts).calls.empty() && state.read(rax).bits == 7, "no call event or clobber over budget");
    opts.maxCalls = 1;
    opts.stopOnCall = false;
    run(machine, call, "write denied", opts);
    require(state.read(rax).isUnknown() && !state.memory().knownByteCount(), "opaque calls forget bytes and volatile registers, not permissions");
    Program tail;
    tail.op(MintOp::kSub, rsp, rsp, imm(16));
    tail.op(MintOp::kStore, {}, rsp, imm(123));
    tail.op(MintOp::kAdd, rsp, rsp, imm(16));
    tail.op(MintOp::kTailCall, {}, imm(0x9000)).callInputs = {rsp};
    tail.verify();
    for (bool stop : {false, true}) {
        opts.stopOnCall = stop;
        state.setRegister(x86::kRsp, stack, 8);
        state.memory().write(stack, InterpValue::concrete(0x7777), 8);
        result = run(machine, tail, "tail transfer", opts);
        require(result.stoppedOnCall && result.calls.size() == 1 && result.calls[0].target == 0x9000 &&
                result.calls[0].arguments[0].bits == stack && state.read(rsp).bits == stack &&
                state.memory().read(stack, 8).bits == 0x7777 && state.memory().read(stack - 16, 8).bits == 123 &&
                state.memory().read(stack - 8, 8).isUnknown(), "tail transfer neither pushes nor pops a return slot");
    }
}
}  // namespace

int main() {
    budgets();
    branches();
    permissions();
    boundaries();
    std::cout << checks << " interpreter checks passed\n";
}
