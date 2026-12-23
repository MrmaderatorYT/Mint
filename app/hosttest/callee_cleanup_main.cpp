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

constexpr Address kPlain = 0x2000, kRemoves = 0x3000, kAlso = 0x4000;
u32 removedBy(Address target) { return target == kRemoves ? 8 : target == kAlso ? 4 : 0; }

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
    unsigned lower() { return addCalleeCleanup(&ir, removedBy); }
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

}  // namespace

int main() {
    amounts();
    callers();
    std::cout << "callee cleanup passed: " << checks << " checks\n";
}
