#include "mint/analysis/callee_cleanup.h"

#include <algorithm>
#include <cctype>
#include <string>
#include <unordered_map>

#include "mint/analysis/stack_room.h"
#include "mint/ir/registers.h"
#include "mint/loader/elf_image.h"

namespace mint {
namespace {

constexpr i32 kNone = -1, kDisagree = -2;

// The operand of `ret imm16`, whatever prefixes stand in front of it.
i32 removedBy(const InsnRecord& insn, const MemoryMap& memory) {
    u8 bytes[3];
    if (insn.size < 3 || !memory.read(insn.next() - 3, bytes, 3) || bytes[0] != 0xc2) return 0;
    return bytes[1] | bytes[2] << 8;
}

bool meet(i32* into, i32 next) {
    if (next == kNone || *into == kDisagree || *into == next) return false;
    *into = *into == kNone ? next : kDisagree;
    return true;
}

}  // namespace

StackRemoval removalByName(const std::string& name, std::string library) {
    const size_t at = name.rfind('@');
    if (at != std::string::npos && at > 1 && name[at - 1] != '@' && name[0] != '?' && at + 1 < name.size() && name.size() - at <= 5 &&
        name.find_first_not_of("0123456789", at + 1) == std::string::npos) {
        const u32 bytes = static_cast<u32>(std::stoi(name.substr(at + 1)));
        if (bytes % 4 != 0) return {};
        return name[0] == '@' ? StackRemoval{bytes < 8 ? 0 : bytes - 8, bytes} : StackRemoval::of(bytes);
    }
    std::transform(library.begin(), library.end(), library.begin(), [](unsigned char letter) { return static_cast<char>(std::tolower(letter)); });
    const auto starts = [](const std::string& text, const char* with) { return text.rfind(with, 0) == 0; };
    const bool runtime = starts(library, "msvcr") || starts(library, "ucrtbase") || starts(library, "vcruntime") ||
                         starts(library, "api-ms-win-crt-") || starts(library, "crtdll");
    return runtime && !name.empty() && name[0] != '?' && !starts(name, "ordinal_") && !starts(name, "__CxxCallUnwind") ? StackRemoval::of(0) : StackRemoval{};
}

void deriveRemovedArguments(const CodeMap& code, const MemoryMap& memory, std::vector<Function>* functions) {
    std::unordered_map<Address, size_t> index;
    std::vector<i32> removed(functions->size(), kNone);
    std::vector<std::pair<size_t, size_t>> onward;
    for (size_t n = 0; n < functions->size(); ++n) {
        (*functions)[n].removedArguments = 0;
        (*functions)[n].removalKnown = false;
        if ((*functions)[n].decodeArch == Arch::kX86_32) index.emplace((*functions)[n].entry, n);
    }
    for (const auto& item : index) {
        const Function& function = (*functions)[item.second];
        for (Address address : function.instructions) {
            const InsnRecord* insn = code.find(address);
            if (insn == nullptr) continue;
            if (insn->flow == FlowKind::kReturn) meet(&removed[item.second], removedBy(*insn, memory));
            const bool jumps = insn->flow == FlowKind::kJump || insn->flow == FlowKind::kCondJump;
            const auto target = index.find(jumps ? insn->target : insn->flow == FlowKind::kIndirectJump ? function.leavesFor(address) : kNoAddress);
            if (target != index.end() && target->second != item.second) onward.push_back({item.second, target->second});
        }
    }
    // Every value changes twice at most.
    for (bool changed = true; changed;) {
        changed = false;
        for (const auto& [from, to] : onward) changed |= meet(&removed[from], removed[to]);
    }
    for (const auto& item : index) {
        (*functions)[item.second].removedArguments = static_cast<u16>(std::max(removed[item.second], 0));
        (*functions)[item.second].removalKnown = removed[item.second] >= 0;
    }
    // A helper that ends with a jump to another one comes behind it.
    Lifter lifter;
    for (const bool jumps : {false, true}) {
        for (const auto& item : index) {
            Function& function = (*functions)[item.second];
            if (!jumps) function.stackRoom = 0;
            if (function.stackRoom != 0) continue;
            function.stackRoom = stackRoom(function, memory, &lifter, [&](Address target) -> u8 {
                const auto helper = index.find(target);
                return jumps && helper != index.end() ? (*functions)[helper->second].stackRoom : 0;
            });
        }
    }
}

CalleeStack calleeStack(const ElfImage& image, Address target, const std::function<const Function*(Address)>& functionAt) {
    CalleeStack result{target, {}};
    const auto read = [&](Address address) {
        const Function* body = functionAt(address);
        if (body != nullptr) result.room = body->stackRoom;
        if (body != nullptr && (body->removalKnown || body->noReturn)) result.removal = StackRemoval::of(body->removedArguments);
        return result.removal.exact();
    };
    if (read(target)) return result;
    // A function of the file itself behind its linkage table. Another library can replace it, but not what its callers count on.
    if (const auto stub = image.pltStubs().find(target); stub != image.pltStubs().end()) {
        const ElfSymbol* symbol = image.findSymbol(stub->second);
        if (symbol != nullptr && !symbol->undefined && symbol->value != 0) {
            result.callee = image.canonicalAddress(symbol->value);
            read(result.callee);
            return result;
        }
    }
    ImportBinding import;
    if (!image.importBehind(target, &import) && !image.importedCallee(target, &import)) return result;
    result.callee = import.slot;
    if (image.format() != ImageFormat::kPe64) return result;
    result.room = stackRoomByName(import.name);
    result.removal = result.room != 0 ? StackRemoval::of(0) : removalByName(import.name, import.library);
    return result;
}

unsigned addCalleeCleanup(IrFunction* function, const CalleeStacks& callees, bool either, const std::function<StackRemoval(Address callee)>& elsewhere) {
    if (function->arch != Arch::kX86_32) return 0;
    unsigned changed = addStackRoom(function, [&](Address target) { return callees(target).room; });
    StackBalance balance(*function, callees, either);
    const bool fits = balance.narrow();
    if (elsewhere && fits) {
        StackBalance more = balance;
        for (const StackBalance::Unknown& callee : balance.unknown())
            if (!callee.proven && callee.target != kNoAddress) more.limit(callee.target, elsewhere(callee.target));
        if (more.narrow()) balance = std::move(more);
    }
    balance.assume();
    std::unordered_map<Address, u32> removed;
    for (IrInsn& insn : function->insns) {
        if (insn.op != MintOp::kCall && insn.op != MintOp::kCallInd) continue;
        u32 bytes = 0;
        if (const StackBalance::Unknown* callee = balance.calledAt(insn.address)) {
            bytes = callee->removal.exact() ? callee->removal.least : callee->likely;
            // Outside of Windows the convention tells the number, as long as the code allows it.
            insn.stackBehind = callee->proven ? StackBehindCall::kKnown : callee->read && (either || !fits || callee->guessed) ? StackBehindCall::kOpen : StackBehindCall::kAssumed;
        } else {
            bytes = callees(insn.a.offset).removal.least;
        }
        if (bytes != 0) removed[insn.address] = bytes;
    }
    if (removed.empty()) return changed;
    std::vector<std::vector<IrInsn>> bodies(function->blocks.size());
    for (const IrBlock& block : function->blocks) {
        for (u32 n = 0; n < block.insnCount; ++n) {
            const IrInsn& insn = function->insns[block.firstInsn + n];
            bodies[block.id].push_back(insn);
            const auto bytes = insn.op == MintOp::kCall || insn.op == MintOp::kCallInd ? removed.find(insn.address) : removed.end();
            if (bytes == removed.end()) continue;
            // Nothing comes behind a call that does not return, see endBlocksAtNoReturnCalls().
            if (n + 1 == block.insnCount ? block.successors.empty() : (&insn)[1].op == MintOp::kTrap && (&insn)[1].address == insn.address) continue;
            const u32 next = block.successors.size() == 1 ? block.successors[0] : kNoBlock;
            const bool guarded = n + 1 == block.insnCount && !block.exceptionSuccessors.empty() && next < bodies.size() && next != block.id &&
                                 function->blocks[next].predecessors.size() == 1;
            IrInsn cleanup;
            cleanup.op = MintOp::kAdd;
            cleanup.dest = cleanup.a = Varnode::reg(x86::kRsp, 4);
            cleanup.b = Varnode::constant(bytes->second, 4);
            cleanup.address = insn.address;
            auto& body = bodies[guarded ? next : block.id];
            body.insert(guarded ? body.begin() : body.end(), std::move(cleanup));
            ++changed;
        }
    }
    std::vector<IrInsn> insns;
    insns.reserve(function->insns.size() + changed);
    for (IrBlock& block : function->blocks) {
        block.firstInsn = static_cast<u32>(insns.size());
        block.insnCount = static_cast<u32>(bodies[block.id].size());
        insns.insert(insns.end(), bodies[block.id].begin(), bodies[block.id].end());
    }
    function->insns = std::move(insns);
    return changed;
}

u32 removedBehind(const IrFunction& function, const IrBlock& block, u32 call) {
    u32 next = call + 1;
    if (next == block.firstInsn + block.insnCount) {
        // See the landing pads in addCalleeCleanup().
        if (block.exceptionSuccessors.empty() || block.successors.size() != 1 || function.blocks[block.successors[0]].insnCount == 0) return 0;
        next = function.blocks[block.successors[0]].firstInsn;
    }
    const IrInsn& insn = function.insns[next];
    const Varnode stack = Varnode::reg(x86::kRsp, 4);
    return function.arch == Arch::kX86_32 && insn.op == MintOp::kAdd && insn.address == function.insns[call].address && insn.dest == stack && insn.a == stack &&
           insn.b.isConstant() ? static_cast<u32>(insn.b.offset) : 0;
}

}  // namespace mint
