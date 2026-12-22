#include "mint/analysis/no_return.h"

#include <algorithm>
#include <string>
#include <unordered_map>

namespace mint {
namespace {

class Proof {
public:
    Proof(const CodeMap& code, const std::vector<Function>& functions) : code_(code) {
        for (size_t i = 0; i < functions.size(); ++i) index_.emplace(functions[i].entry, i);
        candidate_.assign(functions.size(), 1);
        std::unordered_map<size_t, std::vector<size_t>> users;
        std::vector<size_t> work(functions.size());
        for (size_t i = 0; i < functions.size(); ++i) {
            work[i] = i;
            for (Address callee : functions[i].callees)
                if (const auto found = index_.find(callee); found != index_.end()) users[found->second].push_back(i);
        }
        while (!work.empty()) {
            const size_t current = work.back();
            work.pop_back();
            if (!candidate_[current] || !returns(functions[current])) continue;
            candidate_[current] = 0;
            for (size_t user : users[current]) work.push_back(user);
        }
    }
    bool holds(size_t index) const { return candidate_[index] != 0; }

private:
    bool ends(Address target) const {
        const auto found = index_.find(target);
        return found != index_.end() && candidate_[found->second] != 0;
    }

    bool returns(const Function& function) const {
        if (function.origin == FunctionOrigin::kPltStub) {
            const std::string suffix = "@plt";
            const std::string& name = function.name;
            return name.size() <= suffix.size() || name.compare(name.size() - suffix.size(), suffix.size(), suffix) != 0 ||
                   noReturnImportPrototype(name.substr(0, name.size() - suffix.size())) == nullptr;
        }
        const auto& blocks = function.cfg.blocks();
        if (function.incomplete || function.undecodableSites != 0 || blocks.empty() || function.cfg.entry() >= blocks.size() ||
            function.exceptionSupport == ExceptionSupport::kUnreadable || function.cfg.unresolvedExceptionEdges() != 0)
            return true;
        std::vector<u8> seen(blocks.size(), 0);
        std::vector<u32> stack{function.cfg.entry()};
        seen[stack.back()] = 1;
        const auto visit = [&](u32 block) {
            if (block < seen.size() && !seen[block]) { seen[block] = 1; stack.push_back(block); }
        };
        while (!stack.empty()) {
            const BasicBlock& block = blocks[stack.back()];
            stack.pop_back();
            for (const ExceptionCfgEdge& edge : block.exceptionSuccessors) visit(edge.target);
            bool stopped = false;
            const InsnRecord* last = nullptr;
            for (u32 i = 0; i < block.insnCount && !stopped; ++i) {
                last = &code_.instructions()[block.firstInsn + i];
                stopped = last->flow == FlowKind::kCall && last->hasKnownTarget() && ends(last->target);
            }
            if (stopped) continue;
            if (last == nullptr) return true;
            const auto has = [&](Address target) {
                return std::any_of(block.successors.begin(), block.successors.end(), [&](const CfgEdge& edge) {
                    return edge.target < blocks.size() && blocks[edge.target].start == target;
                });
            };
            switch (last->flow) {
                case FlowKind::kTrap: continue;
                case FlowKind::kJump:
                    if (!last->hasKnownTarget() || (!has(last->target) && !ends(last->target))) return true;
                    break;
                case FlowKind::kCondJump:
                    if (!last->hasKnownTarget() || (!has(last->target) && !ends(last->target)) || !has(last->next())) return true;
                    break;
                case FlowKind::kReturn: case FlowKind::kCondReturn: case FlowKind::kInvalid: return true;
                case FlowKind::kIndirectJump: if (block.successors.empty()) return true; break;
                default: if (!has(last->next())) return true;
            }
            for (const CfgEdge& edge : block.successors) visit(edge.target);
        }
        return false;
    }

    const CodeMap& code_;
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

const char* noReturnImportPrototype(const std::string& name) {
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
        {"__cxa_pure_virtual", "void()"}, {"_Unwind_Resume", "void(void* exception)"}, {"_ZSt9terminatev", "void()"}};
    const auto found = kImports.find(name);
    return found == kImports.end() ? nullptr : found->second;
}

bool callEndsPath(const ElfImage& image, const InsnRecord& call) {
    if (call.flow != FlowKind::kCall || !call.hasKnownTarget()) return false;
    const auto stub = image.pltStubs().find(call.target);
    return stub != image.pltStubs().end() && noReturnImportPrototype(image.sourceName(stub->second)) != nullptr;
}

void deriveNoReturn(const CodeMap& code, std::vector<Function>* functions) {
    const Proof proof(code, *functions);
    for (size_t i = 0; i < functions->size(); ++i) (*functions)[i].noReturn = proof.holds(i);
}

unsigned endBlocksAtNoReturnCalls(IrFunction* function, const std::function<bool(Address)>& noReturn) {
    unsigned changed = 0;
    const std::vector<u8> before = reachableBlocks(*function);
    std::vector<std::vector<IrInsn>> bodies(function->blocks.size());
    for (size_t b = 0; b < bodies.size(); ++b) {
        IrBlock& block = function->blocks[b];
        for (u32 i = 0; i < block.insnCount; ++i) {
            IrInsn insn = function->insns[block.firstInsn + i];
            const bool leaves = insn.op == MintOp::kBranch && block.successors.empty();
            const bool ends = (insn.op == MintOp::kCall || leaves) && insn.a.isConstant() && noReturn(insn.a.offset);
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
