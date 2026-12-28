#include "mint/analysis/no_return.h"

#include <algorithm>
#include <string>
#include <unordered_map>

#include "mint/base/cancellation.h"
#include "mint/ir/registers.h"
#include "mint/ir/stack_analysis.h"
#include "mint/ssa/ssa_reduce.h"

namespace mint {
namespace {

class Proof {
public:
    Proof(const CodeMap& code, const std::vector<Function>& functions, const TransferTest& endsPath, const TransferTest& resumes,
          const std::unordered_map<Address, Address>& definitions)
        : code_(code), endsPath_(endsPath), resumes_(resumes), definitions_(definitions) {
        for (size_t i = 0; i < functions.size(); ++i) index_.emplace(functions[i].entry, i);
        candidate_.assign(functions.size(), 1);
        std::unordered_map<size_t, std::vector<size_t>> users;
        std::vector<size_t> work(functions.size());
        for (size_t i = 0; i < functions.size(); ++i) {
            work[i] = i;
            const auto uses = [&](Address callee) {
                if (const auto found = index_.find(callee); found != index_.end()) users[found->second].push_back(i);
            };
            for (Address callee : functions[i].callees) uses(callee);
            if (const auto own = definitions_.find(functions[i].entry); own != definitions_.end()) uses(own->second);
        }
        while (!work.empty()) {
            cancellation::checkpoint();
            const size_t current = work.back();
            work.pop_back();
            if (!candidate_[current] || !returns(functions[current])) continue;
            candidate_[current] = 0;
            for (size_t user : users[current]) work.push_back(user);
        }
    }
    bool holds(size_t index) const { return candidate_[index] != 0; }

    /// The other functions that the code of `function` runs on into, in order.
    std::vector<Address> exits(const Function& function) const {
        std::vector<Address> result;
        walk(function, [&](const BasicBlock&, const InsnRecord* last, bool) {
            if (last != nullptr && fallsThrough(last->flow) && last->next() != function.entry && index_.count(last->next()) != 0 &&
                !std::binary_search(function.instructions.begin(), function.instructions.end(), last->next()))
                result.push_back(last->next());
            return true;
        });
        std::sort(result.begin(), result.end());
        result.erase(std::unique(result.begin(), result.end()), result.end());
        return result;
    }

private:
    bool ends(Address target) const {
        const auto found = index_.find(target);
        return found != index_.end() && candidate_[found->second] != 0;
    }

    /// Calls `reached` with every block whose end can run, the last instruction of it and whether that one
    /// stands right behind a call, until that is false.
    template <typename Reached>
    void walk(const Function& function, const Reached& reached) const {
        const auto& blocks = function.cfg.blocks();
        if (function.cfg.entry() >= blocks.size()) return;
        std::vector<u8> seen(blocks.size(), 0);
        std::vector<u32> stack{function.cfg.entry()};
        seen[stack.back()] = 1;
        const auto visit = [&](u32 block) {
            if (block < seen.size() && !seen[block]) { seen[block] = 1; stack.push_back(block); }
        };
        while (!stack.empty()) {
            cancellation::checkpoint();
            const BasicBlock& block = blocks[stack.back()];
            stack.pop_back();
            for (const ExceptionCfgEdge& edge : block.exceptionSuccessors) visit(edge.target);
            bool stopped = false, behindCall = false;
            const InsnRecord* last = nullptr;
            code_.follow(block.start, block.insnCount, [&](const InsnRecord& insn) {
                behindCall = last != nullptr && (last->flow == FlowKind::kCall || last->flow == FlowKind::kIndirectCall);
                last = &insn;
                // A linker writes a call of the instruction itself for a symbol that nobody defines.
                const bool known = insn.flow == FlowKind::kCall && insn.hasKnownTarget() && insn.target != insn.address;
                stopped = !insn.conditional && ((known && ends(insn.target)) || (endsPath_ && endsPath_(function, insn)));
                return !stopped;
            });
            if (stopped) continue;
            if (!reached(block, last, behindCall)) return;
            for (const CfgEdge& edge : block.successors) visit(edge.target);
        }
    }

    bool returns(const Function& function) const {
        if (function.origin == FunctionOrigin::kPltStub) {
            if (const auto own = definitions_.find(function.entry); own != definitions_.end()) return !ends(own->second);
            const std::string suffix = "@plt";
            const std::string& name = function.name;
            return name.size() <= suffix.size() || name.compare(name.size() - suffix.size(), suffix.size(), suffix) != 0 ||
                   noReturnImportPrototype(name.substr(0, name.size() - suffix.size())) == nullptr;
        }
        const auto& blocks = function.cfg.blocks();
        if (blocks.empty() || function.cfg.entry() >= blocks.size() ||
            function.exceptionSupport == ExceptionSupport::kUnreadable || function.cfg.unresolvedExceptionEdges() != 0)
            return true;
        // What is missing from the body matters only where a path leads to it: constants behind a call that does not
        // return are no code of the function, and they often read as an instruction that does not exist.
        std::unordered_map<Address, const ResolvedIndirectJump*> jumps;
        for (const ResolvedIndirectJump& jump : function.resolvedIndirectJumps) jumps.emplace(jump.branch, &jump);
        const auto leaves = [&](const BasicBlock& block, const InsnRecord* last, bool behindCall) {
            if (last == nullptr) return true;
            const auto has = [&](Address target) {
                return std::any_of(block.successors.begin(), block.successors.end(), [&](const CfgEdge& edge) {
                    return edge.target < blocks.size() && blocks[edge.target].start == target;
                });
            };
            switch (last->flow) {
                // Behind a call it is how a compiler marks one that does not come back.
                case FlowKind::kTrap: return !behindCall && resumes_ && resumes_(function, *last);
                case FlowKind::kJump: return !last->hasKnownTarget() || (!has(last->target) && !ends(last->target));
                case FlowKind::kCondJump: return !last->hasKnownTarget() || (!has(last->target) && !ends(last->target)) || !has(last->next());
                case FlowKind::kReturn: case FlowKind::kCondReturn: case FlowKind::kInvalid: return true;
                case FlowKind::kCondIndirectJump:
                    if (!has(last->next())) return true;
                    [[fallthrough]];
                case FlowKind::kIndirectJump: {
                    const auto found = jumps.find(last->address);
                    if (found == jumps.end() || found->second->openEnded || found->second->targets.empty()) return true;
                    const std::vector<Address>& targets = found->second->targets;
                    return std::any_of(targets.begin(), targets.end(), [&](Address target) { return !has(target) && !ends(target); });
                }
                default: return !has(last->next());
            }
        };
        bool result = false;
        walk(function, [&](const BasicBlock& block, const InsnRecord* last, bool behindCall) {
            result = leaves(block, last, behindCall);
            return !result;
        });
        return result;
    }

    const CodeMap& code_;
    const TransferTest& endsPath_;
    const TransferTest& resumes_;
    const std::unordered_map<Address, Address>& definitions_;
    std::unordered_map<Address, size_t> index_;
    std::vector<u8> candidate_;
};

std::vector<u8> reachableBlocks(const IrFunction& function) {
    std::vector<u8> seen(function.blocks.size(), 0);
    std::vector<u32> stack;
    const auto visit = [&](u32 block) {
        if (block < seen.size() && !seen[block]) { seen[block] = 1; stack.push_back(block); }
    };
    visit(0);
    while (!stack.empty()) {
        const IrBlock& block = function.blocks[stack.back()];
        stack.pop_back();
        for (u32 successor : block.successors) visit(successor);
        for (const ExceptionCfgEdge& edge : block.exceptionSuccessors) visit(edge.target);
    }
    return seen;
}

}  // namespace

const char* noReturnImportPrototype(const std::string& name, bool windows) {
    static const std::unordered_map<std::string, const char*> kImports = {
        {"abort", "void()"}, {"exit", "void(int32_t status)"}, {"_exit", "void(int32_t status)"},
        {"_Exit", "void(int32_t status)"}, {"quick_exit", "void(int32_t status)"}, {"pthread_exit", "void(void* value)"},
        {"longjmp", "void(void* buffer, int32_t value)"}, {"_longjmp", "void(void* buffer, int32_t value)"},
        {"siglongjmp", "void(void* buffer, int32_t value)"}, {"__stack_chk_fail", "void()"},
        {"__assert", "void(void* file, int32_t line, void* message)"},
        {"__assert2", "void(void* file, int32_t line, void* function, void* message)"},
        {"__assert_fail", "void(void* message, void* file, uint32_t line, void* function)"},
        {"__cxa_throw", "void(void* object, void* type, void* destructor)"}, {"__cxa_rethrow", "void()"},
        {"__cxa_bad_cast", "void()"}, {"__cxa_bad_typeid", "void()"}, {"__cxa_throw_bad_array_new_length", "void()"},
        {"__cxa_pure_virtual", "void()"}, {"_Unwind_Resume", "void(void* exception)"}, {"_ZSt9terminatev", "void()"},
        // They end the process with what `main` returns.
        {"__libc_init", "void(void* arguments, void* onexit, void* main, void* structors)"},
        {"__libc_start_main", "void(void* main, int32_t argc, void* argv, void* init, void* fini, void* rtld_fini, void* stack_end)"}};
    static const std::unordered_map<std::string, const char*> kWindows = {
        {"ExitProcess", "void(uint32_t code)"}, {"ExitThread", "void(uint32_t code)"},
        {"FreeLibraryAndExitThread", "void(void* library, uint32_t code)"},
        {"_CxxThrowException", "void(void* object, void* type)"}, {"terminate", "void()"},
        {"_invalid_parameter_noinfo_noreturn", "void()"}};
    if (const auto found = kImports.find(name); found != kImports.end()) return found->second;
    const auto found = windows ? kWindows.find(name) : kWindows.end();
    return found == kWindows.end() ? nullptr : found->second;
}

bool importNeverReturns(const ElfImage& image, Address address) {
    const std::string name = image.importName(address);
    return !name.empty() && noReturnImportPrototype(name, image.format() == ImageFormat::kPe64) != nullptr;
}

bool endsOwnProcess(const ElfImage& image, const SsaFunction& function, u32 transfer, const std::function<Address(u32)>& slotOf) {
    if (transfer >= function.insns.size() || function.insns[transfer].block >= function.blocks.size()) return false;
    const u32 first = function.blocks[function.insns[transfer].block].firstInsn;
    const auto names = [&](u32 index, const char* name) {
        const Address slot = slotOf(index);
        return slot != kNoAddress && image.importName(slot) == name;
    };
    if (image.format() != ImageFormat::kPe64 || !names(transfer, "TerminateProcess")) return false;
    // SSA drops the name of a copy, not the register the instruction wrote.
    const auto written = [&](const SsaInsn& insn) { return insn.dead && insn.op == MintOp::kCopy ? insn.use[0] : insn.dest; };
    const auto holds = [&](SsaId id, u64 offset) {
        return id < function.values.size() && function.values[id].storage.isRegister() && function.values[id].storage.offset == offset;
    };
    // The process is the first argument.
    SsaId process = kNoValue;
    if (function.arch == Arch::kX86_64) {
        for (u32 n = transfer; n > first && process == kNoValue; --n) {
            const SsaInsn& insn = function.insns[n - 1];
            if (std::any_of(insn.clobbers.begin(), insn.clobbers.end(), [&](SsaId id) { return holds(id, x86::kRcx); })) return false;
            if (holds(insn.dest, x86::kRcx)) process = written(insn);
        }
    } else if (function.arch == Arch::kX86_32) {
        StackAnalysis stack;
        if (!analyzeStackMemory(function, &stack).ok()) return false;
        const auto place = [&](SsaId id) { return id < stack.values.size() && stack.values[id].exact() ? &stack.values[id] : nullptr; };
        SsaId pointer = kNoValue;
        for (u32 n = transfer; n > first && pointer == kNoValue; --n)
            if (holds(function.insns[n - 1].dest, x86::kRsp)) pointer = written(function.insns[n - 1]);
        const auto* top = place(pointer);
        for (u32 n = transfer; top != nullptr && n > first && process == kNoValue; --n) {
            const SsaInsn& insn = function.insns[n - 1];
            if (insn.dead || (insn.op != MintOp::kStore && !hasSideEffect(insn.op))) continue;
            const auto* at = insn.op == MintOp::kStore ? place(insn.use[0]) : nullptr;
            if (at == nullptr || insn.use[1] >= function.values.size()) return false;
            if (at->offset == top->offset && function.values[insn.use[1]].storage.size == 4) process = insn.use[1];
            else if (at->offset < top->offset + 4 && at->offset + function.values[insn.use[1]].storage.size > top->offset) return false;
        }
    }
    static const std::vector<bool> none;
    process = process == kNoValue ? process : copySource(function, process, none);
    if (process >= function.values.size()) return false;
    const SsaValue& value = function.values[process];
    if (value.def == SsaDef::kConstant) return value.storage.offset == (value.storage.size >= 8 ? ~u64{0} : (u64{1} << (value.storage.size * 8)) - 1);
    return value.def == SsaDef::kInsn && value.storage.offset == x86::kRax && function.insns[value.defIndex].dest != process && names(value.defIndex, "GetCurrentProcess");
}

bool resumesAfterBreakpoint(const ElfImage& image, Arch arch, Address address, bool includeSemihosting) {
    const ByteView bytes = image.memory().viewAt(address, 8);
    u8 first = 0, second = 0, third = 0;
    u16 half = 0;
    u32 word = 0, next = 0;
    (void)bytes.read(0, &half); (void)bytes.read(0, &word); (void)bytes.read(4, &next);
    // `hlt` and `udf` behind the break point say that nothing comes back.
    switch (arch) {
        case Arch::kX86_32: case Arch::kX86_64:
            return bytes.read(0, &first) && first == 0xcc && !(bytes.read(1, &second) && bytes.read(2, &third) && second == 0x0f && third == 0x0b);
        case Arch::kAArch64:
            return (word == 0xd43e0000u && (next & 0xffe0001fu) != 0xd4400000u) ||
                   (includeSemihosting && word == 0xd45e0000u);
        case Arch::kArm32: return (word & 0x0ff000f0u) == 0x01200070u && (next & 0xfff000f0u) != 0xe7f000f0u;
        case Arch::kThumb: return (half & 0xff00u) == 0xbe00u && ((word >> 16) & 0xff00u) != 0xde00u;
        case Arch::kRiscV32: case Arch::kRiscV64: return word == 0x00100073u || half == 0x9002u;
        default: return false;
    }
}

void deriveNoReturn(const CodeMap& code, std::vector<Function>* functions, const TransferTest& endsPath, const TransferTest& resumes,
                    const std::unordered_map<Address, Address>& definitions) {
    const Proof proof(code, *functions, endsPath, resumes, definitions);
    for (size_t i = 0; i < functions->size(); ++i) {
        Function& function = (*functions)[i];
        function.noReturn = proof.holds(i);
        function.exitedTo = proof.exits(function);
    }
}

unsigned endBlocksAtNoReturnCalls(IrFunction* function, const std::function<bool(Address, Address)>& noReturn) {
    unsigned changed = 0;
    const std::vector<u8> before = reachableBlocks(*function);
    std::vector<std::vector<IrInsn>> bodies(function->blocks.size());
    for (size_t b = 0; b < bodies.size(); ++b) {
        IrBlock& block = function->blocks[b];
        for (u32 i = 0; i < block.insnCount; ++i) {
            IrInsn insn = function->insns[block.firstInsn + i];
            const bool leaves = (insn.op == MintOp::kBranch || insn.op == MintOp::kTailCall) && block.successors.empty();
            const bool ends = (insn.op == MintOp::kCall || leaves) && insn.a.isConstant() && noReturn(insn.a.offset, insn.address);
            if (ends) insn.op = MintOp::kCall;
            bodies[b].push_back(insn);
            if (!ends) continue;
            IrInsn stop;
            stop.op = MintOp::kTrap;
            stop.address = insn.address;
            bodies[b].push_back(stop);
            block.successors.clear();
            ++changed;
            break;
        }
    }
    if (changed == 0) return 0;
    const std::vector<u8> after = reachableBlocks(*function);
    std::vector<u32> renumbered(bodies.size(), kNoBlock);
    std::vector<IrBlock> blocks;
    std::vector<IrInsn> insns;
    for (size_t b = 0; b < bodies.size(); ++b) {
        if (before[b] && !after[b]) continue;
        IrBlock block = function->blocks[b];
        block.id = renumbered[b] = static_cast<u32>(blocks.size());
        block.firstInsn = static_cast<u32>(insns.size());
        block.insnCount = static_cast<u32>(bodies[b].size());
        block.predecessors.clear();
        insns.insert(insns.end(), bodies[b].begin(), bodies[b].end());
        blocks.push_back(std::move(block));
    }
    for (IrBlock& block : blocks) {
        for (u32& successor : block.successors) if (successor < renumbered.size()) successor = renumbered[successor];
        block.successors.erase(std::remove(block.successors.begin(), block.successors.end(), kNoBlock), block.successors.end());
        for (ExceptionCfgEdge& edge : block.exceptionSuccessors) if (edge.target < renumbered.size()) edge.target = renumbered[edge.target];
        for (u32 successor : block.successors) if (successor < blocks.size()) blocks[successor].predecessors.push_back(block.id);
    }
    function->blocks = std::move(blocks);
    function->insns = std::move(insns);
    return changed;
}

}  // namespace mint
