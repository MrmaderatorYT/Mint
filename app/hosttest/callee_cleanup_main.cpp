// Functions of 32-bit x86 that take their arguments off the stack: how many bytes each
// removes, and where the caller moves its stack pointer. Bytes and IR are written by hand.
#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include "mint/analysis/callee_cleanup.h"
#include "mint/analysis/code_analyzer.h"
#include "mint/analysis/stack_room.h"
#include "mint/base/mapped_file.h"
#include "mint/ir/lifter.h"
#include "mint/loader/elf_image.h"
#include "mint/ir/registers.h"

using namespace mint;
namespace {

unsigned checks = 0;
void require(bool yes, const std::string& label) {
    ++checks;
    if (!yes) { std::cerr << "callee cleanup: " << label << '\n'; std::exit(1); }
}

// A program of functions 0x100 apart. Each instruction is given by its bytes and its flow.
struct Program {
    struct Body { std::vector<InsnRecord> insns; };
    std::vector<u8> bytes = std::vector<u8>(0x1000, 0xcc);
    CodeMap code;
    std::vector<Function> functions;
    static Address entry(size_t n) { return 0x1000 + n * 0x100; }

    Function& function(Arch arch = Arch::kX86_32) {
        Function f;
        f.entry = at_ = entry(functions.size());
        f.decodeArch = arch;
        functions.push_back(f);
        return functions.back();
    }
    void add(std::vector<u8> text, FlowKind flow, Address target = kNoAddress) {
        InsnRecord insn;
        insn.address = at_; insn.size = static_cast<u8>(text.size()); insn.flow = flow; insn.target = target;
        std::copy(text.begin(), text.end(), bytes.begin() + static_cast<long>(at_ - 0x1000));
        code.insert(insn);
        functions.back().instructions.push_back(at_);
        at_ += insn.size;
    }
    void other() { add({0x90}, FlowKind::kNormal); }
    void leave(unsigned removed = 0) { if (removed) add({0xc2, static_cast<u8>(removed), static_cast<u8>(removed >> 8)}, FlowKind::kReturn); else add({0xc3}, FlowKind::kReturn); }
    void jump(Address target) { add({0xe9, 0, 0, 0, 0}, FlowKind::kJump, target); }
    void branch(Address target) { add({0x74, 0}, FlowKind::kCondJump, target); }
    std::vector<unsigned> derive() {
        MemoryMap memory;
        require(memory.addSegment(0x1000, bytes.size(), ByteView(bytes.data(), bytes.size()), kMemRead | kMemExec, "text"), "the text is mapped");
        memory.finalize();
        code.finalize();
        deriveRemovedArguments(code, memory, &functions);
        std::vector<unsigned> result;
        for (const Function& f : functions) result.push_back(f.removedArguments);
        return result;
    }

private:
    Address at_ = 0;
};

void amounts() {
    using Amounts = std::vector<unsigned>;
    {
        Program p;
        p.function(); p.other(); p.leave();
        p.function(); p.other(); p.leave(8);
        p.function(); p.leave(0x1234);
        p.function(); p.add({0xf2, 0xc2, 0x0c, 0x00}, FlowKind::kReturn);  // Behind a prefix.
        p.function(); p.add({0xf3, 0xc3}, FlowKind::kReturn);
        p.function(); p.other(); p.jump(Program::entry(5));  // Never returns.
        p.function();  // Nothing decoded.
        p.functions[0].removedArguments = 77;
        require(p.derive() == Amounts{0, 8, 0x1234, 12, 0, 0, 0}, "the operand of the return counts");
        require(p.derive() == Amounts{0, 8, 0x1234, 12, 0, 0, 0}, "a second derivation says the same");
    }
    {
        Program p;
        p.function(); p.leave(8); p.leave(8);
        p.function(); p.leave(8); p.leave(4);
        p.function(); p.leave(8); p.leave();
        require(p.derive() == Amounts{8, 0, 0}, "returns that disagree prove nothing");
    }
    {
        // Jumps to another function return for it, in any order and through any number of them.
        Program p;
        p.function(); p.jump(Program::entry(1));
        p.function(); p.jump(Program::entry(2));
        p.function(); p.leave(8);
        p.function(); p.branch(Program::entry(2)); p.leave(8);
        p.function(); p.branch(Program::entry(2)); p.leave(4);
        p.function(); p.branch(Program::entry(5)); p.leave(4);           // To itself.
        p.function(); p.branch(Program::entry(6) + 2); p.leave(4);       // Inside.
        p.function(); p.jump(0x9000);                                    // Nobody knows where.
        p.function(); p.jump(kNoAddress);
        require(p.derive() == Amounts{8, 8, 8, 8, 0, 4, 4, 0, 0}, "a jump to another function is its return");
    }
    {
        Program p;
        p.function(); p.jump(Program::entry(1));
        p.function(); p.branch(Program::entry(0)); p.leave(8);
        p.function(); p.jump(Program::entry(3));
        p.function(); p.jump(Program::entry(2));
        p.function(); p.jump(Program::entry(5));  // Its target disagrees with itself.
        p.function(); p.leave(8); p.leave(4);
        require(p.derive() == Amounts{8, 8, 0, 0, 0, 0}, "functions that jump to each other agree or prove nothing");
    }
    {
        Program p;
        p.function(Arch::kX86_64); p.leave(8);
        p.function(); p.jump(Program::entry(0));
        p.function(Arch::kX86_64); p.jump(Program::entry(3));
        p.function(); p.leave(8);
        require(p.derive() == Amounts{0, 0, 0, 8}, "only 32-bit x86 has such callees");
    }
}

constexpr Address kPlain = 0x2000, kRemoves = 0x3000, kAlso = 0x4000, kOpen = 0x5000, kRoom = 0x6000, kRounds = 0x7000, kOther = 0x8000, kThird = 0x9000;
CalleeStack removedBy(Address target) {
    if (target == kOpen || target == kOther || target == kThird) return {target, {}};
    return {target, StackRemoval::of(target == kRemoves ? 8 : target == kAlso ? 4 : 0), static_cast<u8>(target == kRoom ? 1 : target == kRounds ? 16 : 0)};
}

struct Text {
    IrFunction ir;
    Text(Arch arch, size_t blocks) {
        ir.arch = arch; ir.entry = 0x1000;
        for (size_t n = 0; n < blocks; ++n) { IrBlock block; block.id = static_cast<u32>(n); ir.blocks.push_back(block); }
    }
    // Blocks are written in order.
    void add(u32 block, MintOp op, Varnode a = {}) {
        IrBlock& to = ir.blocks[block];
        if (!to.insnCount) to.firstInsn = static_cast<u32>(ir.insns.size());
        IrInsn insn;
        insn.op = op; insn.a = a; insn.address = 0x1000 + 4 * ir.insns.size();
        ir.insns.push_back(insn);
        ++to.insnCount;
    }
    void call(u32 block, Address target) { add(block, MintOp::kCall, Varnode::constant(target, 4)); }
    void set(u32 block, MintOp op, Varnode to, Varnode a, Varnode b = {}) { add(block, op, a); ir.insns.back().dest = to; ir.insns.back().b = b; }
    void push(u32 block) {
        const Varnode stack = Varnode::reg(x86::kRsp, 4);
        set(block, MintOp::kSub, stack, stack, Varnode::constant(4, 4));
        const Address address = ir.insns.back().address;
        add(block, MintOp::kStore, stack);
        ir.insns.back().b = Varnode::constant(5, 4);
        ir.insns.back().address = address;
    }
    void edge(u32 from, u32 to) { ir.blocks[from].successors.push_back(to); ir.blocks[to].predecessors.push_back(from); }
    void pad(u32 from, u32 to) { ExceptionCfgEdge edge; edge.target = to; ir.blocks[from].exceptionSuccessors.push_back(edge); ir.blocks[to].predecessors.push_back(from); }
    // One letter per operation: c a call, u a cleanup with its amount, i anything else.
    std::string shape() const {
        std::string out;
        for (const IrBlock& block : ir.blocks) {
            if (block.id) out += '|';
            for (u32 n = 0; n < block.insnCount; ++n) {
                const IrInsn& insn = ir.insns.at(block.firstInsn + n);
                if (insn.op == MintOp::kCall || insn.op == MintOp::kCallInd) out += 'c';
                else if (insn.op != MintOp::kAdd) out += 'i';
                else {
                    require(insn.dest == Varnode::reg(x86::kRsp, 4) && insn.a == insn.dest && insn.b.isConstant() && insn.b.size == 4, "a cleanup moves the stack pointer");
                    out += "u" + std::to_string(insn.b.offset);
                }
            }
        }
        return out;
    }
    void returns(u32 block) {
        const Varnode stack = Varnode::reg(x86::kRsp, 4), target = Varnode::temp(ir.tempCount++, 4);
        const Address address = 0x1000 + 4 * ir.insns.size();
        set(block, MintOp::kLoad, target, stack);
        set(block, MintOp::kAdd, stack, stack, Varnode::constant(4, 4));
        add(block, MintOp::kReturn, target);
        for (size_t n = ir.insns.size() - 3; n < ir.insns.size(); ++n) ir.insns[n].address = address;
    }
    unsigned lower(bool either = false) { return addCalleeCleanup(&ir, removedBy, either); }
    const IrInsn& at(MintOp op) const { return *std::find_if(ir.insns.begin(), ir.insns.end(), [&](const IrInsn& insn) { return insn.op == op; }); }
};

void callers() {
    {
        Text t(Arch::kX86_32, 2);
        t.add(0, MintOp::kMemoryFence); t.call(0, kRemoves); t.call(0, kPlain); t.call(0, kAlso);
        t.add(0, MintOp::kCallInd, Varnode::reg(x86::kRax, 4));
        t.call(1, kRemoves); t.add(1, MintOp::kMemoryFence); t.edge(0, 1);
        const Address first = t.ir.insns[1].address, last = t.ir.insns[5].address;
        require(t.lower() == 3 && t.shape() == "icu8ccu4c|cu8i", "behind every direct call to such a function: " + t.shape());
        require(t.ir.insns[2].address == first && t.ir.insns.at(t.ir.blocks[1].firstInsn + 1).address == last, "with the address of the call");
        require(t.ir.insns.size() == 10 && t.ir.blocks[1].firstInsn == 7, "the blocks cover the instructions");
    }
    for (Arch arch : {Arch::kX86_64, Arch::kArm32, Arch::kAArch64}) {
        Text t(arch, 1);
        t.call(0, kRemoves);
        require(t.lower() == 0 && t.shape() == "c", "other architectures stay as they are");
    }
    {
        Text t(Arch::kX86_32, 1);
        t.call(0, kPlain); t.add(0, MintOp::kMemoryFence);
        require(t.lower() == 0 && t.shape() == "ci", "nothing to do");
    }
    {
        // A landing pad starts with the frame of the call.
        Text t(Arch::kX86_32, 3);
        t.add(0, MintOp::kMemoryFence); t.call(0, kRemoves); t.add(1, MintOp::kMemoryFence); t.add(2, MintOp::kMemoryFence);
        t.edge(0, 1); t.pad(0, 2);
        const Address call = t.ir.insns[1].address;
        require(t.lower() == 1 && t.shape() == "ic|u8i|i", "behind a protected call in the next block: " + t.shape());
        require(t.ir.insns.at(t.ir.blocks[1].firstInsn).address == call, "that one has the address of the call as well");
    }
    {
        // The next block has another way in: the cleanup has to stay with the call.
        Text t(Arch::kX86_32, 4);
        t.call(0, kRemoves); t.add(1, MintOp::kMemoryFence); t.add(2, MintOp::kMemoryFence); t.add(3, MintOp::kMemoryFence);
        t.edge(0, 1); t.edge(3, 1); t.pad(0, 2);
        require(t.lower() == 1 && t.shape() == "cu8|i|i|i", "a join behind a protected call: " + t.shape());
    }
    {
        // A call in the middle of a protected block.
        Text t(Arch::kX86_32, 3);
        t.call(0, kRemoves); t.call(0, kAlso); t.add(1, MintOp::kMemoryFence); t.add(2, MintOp::kMemoryFence);
        t.edge(0, 1); t.pad(0, 2);
        require(t.lower() == 2 && t.shape() == "cu8c|u4i|i", "only the last call of a block has the edge: " + t.shape());
    }
}

// Nothing around these calls proves how many bytes the callee takes: the function does not return.
void assumptions() {
    const auto two = [](bool reads, bool either) {
        Text t(Arch::kX86_32, 1);
        t.push(0); t.push(0); t.call(0, kOpen);
        if (reads) t.set(0, MintOp::kLoad, Varnode::reg(x86::kRsi, 4), Varnode::reg(x86::kRsp, 4));
        t.add(0, MintOp::kTrap);
        t.lower(either);
        return t;
    };
    const auto bytes = [](const Text& t) { const auto shape = t.shape(); return shape.find("cu8") != std::string::npos ? 8 : shape.find("cu") == std::string::npos ? 0 : -1; };
    const Text unread = two(false, true), read = two(true, true), elsewhere = two(true, false);
    require(bytes(unread) == 8 && unread.at(MintOp::kCall).stackBehind == StackBehindCall::kAssumed, "on Windows a callee probably takes what is there for it: " + unread.shape());
    require(bytes(read) == 8 && read.at(MintOp::kCall).stackBehind == StackBehindCall::kOpen, "a value that depends on it is open: " + read.shape());
    require(bytes(elsewhere) == 0 && elsewhere.at(MintOp::kCall).stackBehind == StackBehindCall::kAssumed, "elsewhere the caller cleans up: " + elsewhere.shape());
    {
        Text t(Arch::kX86_32, 2);
        t.call(0, kRemoves);
        t.call(1, kRemoves); t.add(1, MintOp::kTrap); t.ir.insns.back().address = t.ir.insns[1].address;
        require(t.lower() == 0 && t.shape() == "c|ci", "nothing comes behind a call that does not return: " + t.shape());
    }
    {
        // Three calls of one callee and two of another one take 44 bytes. The two words in front of the first call are
        // likely for it, but nothing is left for the other one then.
        Text t(Arch::kX86_32, 1);
        const Varnode stack = Varnode::reg(x86::kRsp, 4);
        t.set(0, MintOp::kSub, stack, stack, Varnode::constant(36, 4));
        t.push(0); t.push(0);
        for (const Address callee : {kOpen, kOpen, kOpen, kOther, kOther}) t.call(0, callee);
        t.returns(0);
        t.lower(true);
        require(t.shape() == "iiiiicu4cu4cu4cu16cu16iu4i", "numbers that fit together: " + t.shape());
        require(t.at(MintOp::kCall).stackBehind != StackBehindCall::kKnown, "that is no proof");
    }
}

// Helpers like __chkstk lower the stack pointer of their caller by eax.
void rooms() {
    const Varnode stack = Varnode::reg(x86::kRsp, 4), eax = Varnode::reg(x86::kRax, 4), ecx = Varnode::reg(x86::kRcx, 4), edx = Varnode::reg(x86::kRdx, 4);
    const auto ops = [](const Text& t) {
        std::vector<MintOp> result;
        for (const IrInsn& insn : t.ir.insns) result.push_back(insn.op);
        return result;
    };
    using Ops = std::vector<MintOp>;
    {
        Text t(Arch::kX86_32, 1);
        t.set(0, MintOp::kCopy, eax, Varnode::constant(0x2000, 4)); t.call(0, kRoom); t.add(0, MintOp::kMemoryFence);
        require(t.lower() == 1 && ops(t) == Ops{MintOp::kCopy, MintOp::kCopy, MintOp::kCopy, MintOp::kCall, MintOp::kCopy, MintOp::kCopy, MintOp::kSub, MintOp::kMemoryFence}, "behind the call");
        const auto& i = t.ir.insns;
        require(i[6].dest == stack && i[6].a == stack && i[6].b == Varnode::constant(0x2000, 4) && i[6].address == i[3].address, "a fixed size stays one");
        require(i[4].dest == ecx && i[5].dest == edx && i[4].a == i[1].dest && i[5].a == i[2].dest && i[1].a == ecx && i[2].a == edx, "the helper keeps ecx and edx");
        require(t.ir.blocks[0].insnCount == i.size(), "the block covers them");
    }
    {
        Text t(Arch::kX86_32, 2);
        t.set(0, MintOp::kCopy, eax, Varnode::constant(0x2000, 4)); t.set(0, MintOp::kAdd, eax, eax, ecx); t.call(0, kRounds); t.call(1, kRemoves); t.add(1, MintOp::kMemoryFence); t.edge(0, 1);
        require(t.lower() == 2 && ops(t) == Ops{MintOp::kCopy, MintOp::kAdd, MintOp::kCopy, MintOp::kCopy, MintOp::kCopy, MintOp::kCall, MintOp::kCopy, MintOp::kCopy, MintOp::kSub, MintOp::kAnd,
                                               MintOp::kCall, MintOp::kAdd, MintOp::kMemoryFence}, "with a size from eax, and a cleanup");
        const auto& i = t.ir.insns;
        require(i[2].a == eax && i[8].b == i[2].dest && i[9].dest == stack && i[9].b == Varnode::constant(0xfffffff0, 4), "the size is what eax has at the call, and the place is rounded");
        require(t.ir.blocks[1].firstInsn == 10 && t.ir.blocks[1].insnCount == 3, "the next block follows");
    }
    {
        Text t(Arch::kX86_32, 1);
        t.set(0, MintOp::kCopy, eax, Varnode::constant(0x2000, 4)); t.call(0, kPlain); t.call(0, kRoom);
        require(t.lower() == 1 && t.ir.insns[2].op == MintOp::kCopy && t.ir.insns[2].a == eax, "another call changes eax");
    }
    {
        // Nothing may stand behind the last call of a protected block.
        Text t(Arch::kX86_32, 3);
        t.set(0, MintOp::kCopy, eax, Varnode::constant(0x2000, 4)); t.call(0, kRoom); t.add(1, MintOp::kMemoryFence); t.add(2, MintOp::kMemoryFence);
        t.edge(0, 1); t.pad(0, 2);
        require(t.lower() == 0 && t.shape() == "ic|i|i", "a protected call stays the end of its block: " + t.shape());
    }
    {
        Text t(Arch::kX86_64, 1);
        t.call(0, kRoom);
        require(t.lower() == 0 && t.ir.insns.size() == 1, "only 32-bit x86 has such helpers");
    }
    for (const auto& [name, multiple] : std::map<std::string, unsigned>{{"_chkstk", 1}, {"_alloca_probe", 1}, {"_alloca_probe_8", 8}, {"_alloca_probe_16", 16}, {"chkstk", 0}, {"_chkstk_2", 0}, {"", 0}, {"_", 0}})
        require(stackRoomByName(name) == multiple, "the name " + name);
}

void names() {
    constexpr u32 kAny = StackRemoval::kAny;
    struct { const char *name, *library; u32 least, most; } const table[] = {
        {"_take@8", "own.dll", 8, 8}, {"take@8", "own.dll", 8, 8}, {"_take@0", "own.dll", 0, 0},
        // Two arguments of one word each go into registers, but not one of two words.
        {"@fast@12", "own.dll", 4, 12}, {"@fast@8", "own.dll", 0, 8}, {"@fast@4", "own.dll", 0, 4},
        {"take", "own.dll", 0, kAny}, {"take@", "own.dll", 0, kAny}, {"take@8x", "own.dll", 0, kAny}, {"take@7", "own.dll", 0, kAny}, {"take@12345", "own.dll", 0, kAny},
        {"@8", "own.dll", 0, kAny}, {"vector@@16", "own.dll", 0, kAny}, {"?take@@YGHH@Z", "own.dll", 0, kAny}, {"", "own.dll", 0, kAny},
        // The C library, and what in it belongs to the compiler.
        {"puts", "msvcrt.dll", 0, 0}, {"puts", "MSVCR120.dll", 0, 0}, {"malloc", "ucrtbase.dll", 0, 0}, {"memcpy", "VCRUNTIME140.dll", 0, 0},
        {"puts", "api-ms-win-crt-stdio-l1-1-0.dll", 0, 0}, {"puts", "kernel32.dll", 0, kAny}, {"??2@YAPAXI@Z", "msvcrt.dll", 0, kAny}, {"ordinal_7", "msvcrt.dll", 0, kAny},
        {"__CxxCallUnwindDtor", "vcruntime140.dll", 0, kAny}, {"_longjmpex@8", "msvcrt.dll", 8, 8}};
    for (const auto& row : table) {
        const StackRemoval removal = removalByName(row.name, row.library);
        require(removal.least == row.least && removal.most == row.most, std::string("the name ") + row.name + " of " + row.library);
    }
}

// What proves the number of an unknown callee, each on its own.
void proofs() {
    const Varnode stack = Varnode::reg(x86::kRsp, 4), frame = Varnode::reg(x86::kRbp, 4), saved = Varnode::reg(x86::kRsi, 4);
    const auto push = [&](Text& t, u32 block, const Varnode& value) { t.push(block); t.ir.insns.back().b = value; };
    const auto pop = [&](Text& t, u32 block, const Varnode& to) {
        const Varnode value = Varnode::temp(t.ir.tempCount++, 4);
        t.set(block, MintOp::kLoad, value, stack);
        t.set(block, MintOp::kAdd, stack, stack, Varnode::constant(4, 4));
        t.set(block, MintOp::kCopy, to, value);
        for (size_t n = t.ir.insns.size() - 2; n < t.ir.insns.size(); ++n) t.ir.insns[n].address = t.ir.insns[t.ir.insns.size() - 3].address;
    };
    const auto known = [](const Text& t) { return t.at(MintOp::kCall).stackBehind == StackBehindCall::kKnown; };
    {
        Text t(Arch::kX86_32, 1);
        t.push(0); t.push(0); t.call(0, kOpen); t.returns(0);
        t.lower(true);
        require(known(t) && t.shape() == "iiiicu8iu4i", "the return address lies where the function was entered: " + t.shape());
    }
    {
        // The stack pointer comes back from ebp, but esi is taken from where it was put.
        Text t(Arch::kX86_32, 1);
        push(t, 0, frame); t.set(0, MintOp::kCopy, frame, stack); push(t, 0, saved); t.push(0); t.call(0, kOpen);
        pop(t, 0, saved); t.set(0, MintOp::kCopy, stack, frame); pop(t, 0, frame); t.returns(0);
        t.lower(true);
        require(known(t) && t.shape() == "iiiiiiicu4iu4iiiu4iiu4i", "a saved register is taken from its place: " + t.shape());
    }
    {
        // Only one of two ways to a place has the call.
        Text t(Arch::kX86_32, 3);
        t.add(0, MintOp::kMemoryFence); t.push(1); t.call(1, kOpen); t.add(2, MintOp::kTrap);
        t.edge(0, 1); t.edge(0, 2); t.edge(1, 2);
        t.lower(true);
        require(known(t) && t.shape() == "i|iicu4|i", "all ways to a place have one stack pointer: " + t.shape());
    }
    {
        // Two words are there, and the callee is called twice. So it does not take both.
        Text t(Arch::kX86_32, 1);
        t.push(0); t.push(0); t.call(0, kOpen); t.call(0, kOpen); t.add(0, MintOp::kTrap);
        t.lower(true);
        require(!known(t) && t.shape() == "iiiicci", "the return address of the function stays: " + t.shape());
    }
    {
        // Other callers settle what this function leaves open. Its own code counts more.
        for (const bool returns : {false, true}) {
            Text t(Arch::kX86_32, 1);
            t.push(0); t.push(0); t.call(0, kOpen);
            if (returns) t.returns(0); else t.add(0, MintOp::kTrap);
            addCalleeCleanup(&t.ir, removedBy, true, [](Address callee) { return callee == kOpen ? StackRemoval::of(4) : StackRemoval{}; });
            require(known(t) && t.shape() == (returns ? "iiiicu8iu4i" : "iiiicu4i"), "other callers: " + t.shape());
        }
    }
    {
        // Both callees together take eight bytes here. What other callers say about them does not fit to that.
        Text t(Arch::kX86_32, 1);
        t.push(0); t.call(0, kOpen); t.push(0); t.call(0, kOther); t.returns(0);
        addCalleeCleanup(&t.ir, removedBy, true, [](Address callee) { return StackRemoval::of(callee == kOpen ? 4 : 8); });
        require(!known(t) && t.shape() == "iicu4iicu4iu4i", "other callers that contradict the function: " + t.shape());
    }
    {
        // The function reads its stack behind two calls. Only the sum of the two counts for that, and it follows from the third callee.
        for (const bool settled : {false, true}) {
            Text t(Arch::kX86_32, 1);
            for (const Address callee : {kOpen, kOther, kThird}) {
                t.push(0); t.call(0, callee);
                if (callee == kOther) t.set(0, MintOp::kLoad, Varnode::reg(x86::kRsi, 4), stack);
            }
            t.returns(0);
            addCalleeCleanup(&t.ir, removedBy, true, [&](Address callee) { return settled && callee == kThird ? StackRemoval::of(4) : StackRemoval{}; });
            std::vector<StackBehindCall> behind;
            for (const IrInsn& insn : t.ir.insns) if (insn.op == MintOp::kCall) behind.push_back(insn.stackBehind);
            const auto first = settled ? StackBehindCall::kAssumed : StackBehindCall::kOpen, last = settled ? StackBehindCall::kKnown : StackBehindCall::kAssumed;
            require(behind == std::vector<StackBehindCall>{first, first, last}, "a sum that another caller settles: " + t.shape());
        }
    }
}

// Outside of Windows one of two callees has taken a word with it: the address of the structure that it returns.
void structures() {
    const Varnode stack = Varnode::reg(x86::kRsp, 4);
    enum class Word { kNumber, kAddress, kReplaced };  // The last one is an address until the function writes a number over it.
    const auto two = [&](Word first, Word second, bool reads, bool writes = false) {
        Text t(Arch::kX86_32, 1);
        const auto put = [&](Varnode value) { t.add(0, MintOp::kStore, stack); t.ir.insns.back().b = value; };
        const auto call = [&](Address callee, Word word) {
            const Varnode place = Varnode::temp(t.ir.tempCount++, 4);
            t.set(0, MintOp::kCopy, place, stack);
            t.push(0);
            if (word != Word::kNumber) t.ir.insns.back().b = place;
            if (word == Word::kReplaced) put(Varnode::constant(7, 4));
            t.call(0, callee);
        };
        t.set(0, MintOp::kSub, stack, stack, Varnode::constant(16, 4));
        call(kOpen, first);
        if (writes) put(Varnode::constant(9, 4));
        if (reads) t.set(0, MintOp::kLoad, Varnode::reg(x86::kRsi, 4), stack);
        call(kOther, second);
        t.set(0, MintOp::kAdd, stack, stack, Varnode::constant(20, 4));
        t.returns(0);
        t.lower(false);
        std::vector<StackBehindCall> behind;
        for (const IrInsn& insn : t.ir.insns) if (insn.op == MintOp::kCall) behind.push_back(insn.stackBehind);
        return std::make_pair(t.shape(), behind);
    };
    using Behind = std::vector<StackBehindCall>;
    const Behind assumed(2, StackBehindCall::kAssumed), open{StackBehindCall::kOpen, StackBehindCall::kAssumed};
    const Word number = Word::kNumber, address = Word::kAddress, replaced = Word::kReplaced;
    require(two(address, number, false) == std::make_pair(std::string("iiiicu4iiicu20iu4i"), assumed), "the first one gets an address: " + two(address, number, false).first);
    require(two(address, number, true) == std::make_pair(std::string("iiiicu4iiiicu20iu4i"), assumed), "what is read between them follows");
    require(two(number, address, true) == std::make_pair(std::string("iiiiciiiicu4u20iu4i"), assumed), "the second one gets an address: " + two(number, address, true).first);
    // Nothing tells which of them it is. That only matters when the function reads something in between, or passes an address on.
    require(two(number, number, false).second == assumed && two(number, number, true).second == open, "none of them gets an address");
    require(two(replaced, number, true).second == open && two(number, replaced, true).second == open, "a number has taken the place of the address");
    require(two(number, number, true, true).second == assumed, "it reads what it has put there itself");
    require(two(address, address, false).second == open, "both get one");
    {
        // Two words are missing, and nobody takes more than one.
        Text t(Arch::kX86_32, 1);
        t.push(0); t.call(0, kOpen); t.push(0); t.call(0, kOther); t.returns(0);
        t.lower(false);
        require(t.shape() == "iicu4iicu4iu4i", "each of them takes one word: " + t.shape());
    }
    // Every callee adds a term to the sums behind it. With too many of them nobody looks at the whole function.
    for (const bool longer : {false, true}) {
        Text t(Arch::kX86_32, 1);
        for (unsigned n = 0; n < (longer ? 2500 : 100); ++n) { t.push(0); t.add(0, MintOp::kCallInd, Varnode::reg(x86::kRax, 4)); }
        t.returns(0);
        t.lower(false);
        const auto wrong = [&](const IrInsn& insn) { return insn.op == MintOp::kCallInd && (insn.stackBehind == StackBehindCall::kOpen) != longer; };
        require(std::none_of(t.ir.insns.begin(), t.ir.insns.end(), wrong), longer ? "nothing is proven in a function that is too long" : "each of a hundred takes one word");
    }
}

// Every direct call of a compiled file, and what is known about its callee without a look at the code around it.
int list(const char* path) {
    MappedFile file;
    ElfImage image;
    CodeAnalyzer analyzer;
    if (!file.open(path).ok() || !image.load(file.view()).ok() || !analyzer.analyze(image, CodeAnalyzer::Options{}).ok()) { std::cerr << "not loaded\n"; return 1; }
    const auto known = [&](Address at) { return analyzer.functionAt(at); };
    for (const Function& function : analyzer.functions()) {
        Lifter lifter;
        IrFunction ir;
        if (!lifter.open(function.decodeArch).ok() || !lifter.liftFunction(function, image.memory(), &ir).ok()) continue;
        for (const IrInsn& insn : ir.insns) {
            if (insn.op != MintOp::kCall || !insn.a.isConstant()) continue;
            const CalleeStack callee = calleeStack(image, insn.a.offset, known);
            const Function* body = known(callee.callee);
            std::cout << function.name << '\t' << (body != nullptr ? body->name : "?") << '\t' << callee.removal.least << '\t' << callee.removal.most << '\n';
        }
    }
    return 0;
}

}  // namespace

int main(int count, char** arguments) {
    if (count == 2) return list(arguments[1]);
    names();
    amounts();
    callers();
    assumptions();
    proofs();
    structures();
    rooms();
    std::cout << "callee cleanup passed: " << checks << " checks\n";
}
