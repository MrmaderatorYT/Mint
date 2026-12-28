#include "mint/analysis/cfg.h"

#include <algorithm>
#include <cstdio>
#include <unordered_set>

#include "mint/analysis/code_map.h"
#include "mint/base/cancellation.h"
#include "mint/base/analysis_budget.h"

namespace mint {

const char* edgeKindName(EdgeKind kind) {
    switch (kind) {
        case EdgeKind::kFallthrough: return "fallthrough";
        case EdgeKind::kTaken: return "taken";
        case EdgeKind::kNotTaken: return "not-taken";
        case EdgeKind::kJump: return "jump";
        case EdgeKind::kResolvedIndirect: return "resolved-indirect";
    }
    return "?";
}

u32 ControlFlowGraph::blockAt(Address addr) const {
    auto it = blockByStart_.find(addr);
    return it == blockByStart_.end() ? kNoBlock : it->second;
}

std::string decidedJumpsText(const std::vector<DecidedJump>& jumps, size_t most) {
    std::string text;
    for (size_t n = 0; n < jumps.size() && n < most; ++n) {
        char jump[32];
        std::snprintf(jump, sizeof(jump), "0x%llx", static_cast<unsigned long long>(jumps[n].address));
        text += (n == 0 ? "" : ", ") + std::string(jump) + (jumps[n].taken ? " always" : " never");
    }
    return jumps.size() > most ? text + ", ..." : text;
}

const DecidedJump* ControlFlowGraph::decidedJumpAt(Address address) const {
    const auto found = std::lower_bound(decidedJumps_.begin(), decidedJumps_.end(), address,
        [](const DecidedJump& jump, Address value) { return jump.address < value; });
    return found != decidedJumps_.end() && found->address == address ? &*found : nullptr;
}

void ControlFlowGraph::addEdge(u32 from, u32 to, EdgeKind kind) {
    if (from >= blocks_.size() || to >= blocks_.size()) return;
    // Duplicate edges arise legitimately — a conditional branch whose target is
    // also its fall-through — but the decompiler wants one edge per successor
    // with the more specific kind, so collapse them.
    for (CfgEdge& edge : blocks_[from].successors) {
        if (edge.target == to) return;
    }
    budget::GraphScope::charge();
    blocks_[from].successors.push_back(CfgEdge{to, kind});
}

void ControlFlowGraph::computePredecessors() {
    for (BasicBlock& block : blocks_) block.predecessors.clear();
    for (const BasicBlock& block : blocks_) {
        for (const CfgEdge& edge : block.successors) {
            if (edge.target < blocks_.size()) {
                blocks_[edge.target].predecessors.push_back(block.id);
            }
        }
    }
}

ControlFlowGraph ControlFlowGraph::build(const CodeMap& code,
                                        std::vector<Address> addresses,
                                        Address entryAddress,
                                        const std::vector<ResolvedIndirectJump>&
                                            resolvedIndirects,
                                        const std::vector<ExceptionRegion>& exceptionRegions) {
    ControlFlowGraph cfg;
    if (addresses.empty()) return cfg;

    std::sort(addresses.begin(), addresses.end());
    addresses.erase(std::unique(addresses.begin(), addresses.end()), addresses.end());

    std::unordered_set<Address> owned;
    owned.reserve(addresses.size());
    for (size_t i = 0; i < addresses.size(); ++i) {
        cancellation::poll(i);
        owned.insert(addresses[i]);
    }

    // A leader starts a basic block. Four things make an address a leader: it is
    // the function entry, it is branched to, it follows an instruction that ends a
    // block, or it follows several instructions that overlap each other.
    //
    // Calls are not leaders. A call returns to the following instruction, so
    // splitting there would double the block count for no structural gain — the
    // decompiler treats a call as an expression, not a control transfer.
    std::unordered_set<Address> leaders;
    leaders.insert(entryAddress);
    for (const ResolvedIndirectJump& recovered : resolvedIndirects) {
        for (Address target : recovered.targets) {
            if (owned.count(target) != 0) leaders.insert(target);
        }
    }
    // A landing pad is entered by the runtime, never by a branch, so nothing in
    // the instruction stream would otherwise make its first address a leader and
    // it would be absorbed into the block before it.
    for (const ExceptionRegion& region : exceptionRegions) {
        if (owned.count(region.landingPad) != 0) leaders.insert(region.landingPad);
    }

    for (size_t i = 0; i < addresses.size(); ++i) {
        cancellation::poll(i);
        const InsnRecord* insn = code.find(addresses[i]);
        if (insn == nullptr) continue;
        if (insn->decided) cfg.decidedJumps_.push_back({insn->address, !insn->neverTaken()});

        // Two paths can decode the same bytes from different addresses and meet again:
        // `je 1f; lock; 1: cmpxchg [m], r` runs into the same instruction with the prefix
        // and without it. It cannot be in the middle of one of the two blocks.
        if (!terminatesBlock(insn->flow) && owned.count(insn->next()) != 0 && addresses[i + 1] != insn->next()) {
            leaders.insert(insn->next());
        }
        if (terminatesBlock(insn->flow)) {
            if (fallsThrough(insn->flow) && owned.count(insn->next()) != 0) {
                leaders.insert(insn->next());
            }
            // An unconditional branch's fall-through is not reachable, but the
            // address after it still starts a block if anything else reaches it —
            // which the branch-target pass below decides.
            if (!fallsThrough(insn->flow) && owned.count(insn->next()) != 0) {
                leaders.insert(insn->next());
            }
        }
        if (insn->hasKnownTarget() && owned.count(insn->target) != 0 &&
            (insn->flow == FlowKind::kJump || insn->flow == FlowKind::kCondJump)) {
            leaders.insert(insn->target);
        }
    }

    // Walk the sorted addresses, closing a block whenever the next address is a
    // leader or the current instruction ends one.
    std::vector<const InsnRecord*> lasts;  // The terminating instruction of each block.
    for (size_t i = 0; i < addresses.size();) {
        const Address start = addresses[i];
        const InsnRecord* first = code.find(start);
        if (first == nullptr) {
            ++i;
            continue;
        }

        BasicBlock block;
        block.id = static_cast<u32>(cfg.blocks_.size());
        block.start = start;

        size_t j = i;
        const InsnRecord* last = first;
        while (j < addresses.size()) {
            cancellation::poll(j);
            const InsnRecord* insn = code.find(addresses[j]);
            if (insn == nullptr) break;
            last = insn;
            ++j;

            if (terminatesBlock(insn->flow)) break;
            // Stop before the next leader, and also stop if the instruction
            // stream is not contiguous — a gap means the bytes between were never
            // decoded, so they are not part of this block.
            if (j < addresses.size() &&
                (leaders.count(addresses[j]) != 0 || addresses[j] != insn->next())) {
                break;
            }
        }

        block.insnCount = static_cast<u32>(j - i);
        block.end = last->next();
        block.terminator = last->flow;
        cfg.blockByStart_[start] = block.id;
        cfg.blocks_.push_back(std::move(block));
        lasts.push_back(last);
        i = j;
    }

    cfg.entry_ = cfg.blockAt(entryAddress);
    if (cfg.entry_ == kNoBlock && !cfg.blocks_.empty()) cfg.entry_ = 0;

    // Now that every block exists, wire the edges.
    for (BasicBlock& block : cfg.blocks_) {
        cancellation::poll(block.id);
        const InsnRecord* last = lasts[block.id];
        const u32 from = block.id;
        switch (last->flow) {
            case FlowKind::kCondJump: {
                const u32 taken = last->hasKnownTarget() ? cfg.blockAt(last->target)
                                                         : kNoBlock;
                const u32 notTaken = cfg.blockAt(last->next());
                if (taken != kNoBlock) cfg.addEdge(from, taken, EdgeKind::kTaken);
                if (notTaken != kNoBlock) {
                    cfg.addEdge(from, notTaken, EdgeKind::kNotTaken);
                }
                break;
            }
            case FlowKind::kJump: {
                if (last->hasKnownTarget()) {
                    const u32 target = cfg.blockAt(last->target);
                    if (target != kNoBlock) cfg.addEdge(from, target, EdgeKind::kJump);
                }
                break;
            }
            case FlowKind::kBreakpoint:
            case FlowKind::kNormal:
            case FlowKind::kCall:
            case FlowKind::kIndirectCall: {
                const u32 next = cfg.blockAt(last->next());
                if (next != kNoBlock) cfg.addEdge(from, next, EdgeKind::kFallthrough);
                break;
            }
            case FlowKind::kIndirectJump:
            case FlowKind::kCondIndirectJump: {
                for (const ResolvedIndirectJump& recovered : resolvedIndirects) {
                    if (recovered.branch != last->address) continue;
                    for (Address address : recovered.targets) {
                        const u32 target = cfg.blockAt(address);
                        if (target != kNoBlock) {
                            cfg.addEdge(from, target, EdgeKind::kResolvedIndirect);
                        }
                    }
                    break;
                }
                const u32 next = last->flow == FlowKind::kCondIndirectJump ? cfg.blockAt(last->next()) : kNoBlock;
                if (next != kNoBlock) cfg.addEdge(from, next, EdgeKind::kNotTaken);
                break;
            }
            case FlowKind::kCondReturn: {
                const u32 next = cfg.blockAt(last->next());
                if (next != kNoBlock) cfg.addEdge(from, next, EdgeKind::kNotTaken);
                break;
            }
            case FlowKind::kReturn:
            case FlowKind::kTrap:
            case FlowKind::kInvalid:
                // No statically known successor. Indirect jumps get their edges
                // later, once a jump table is recovered or the dispatcher is
                // emulated.
                break;
        }
    }

    // Exception edges are attached last: they need the final block ids, and they
    // never affect the static successors wired above.
    std::vector<Address> ends;  // The largest one so far, since blocks can overlap.
    if (!exceptionRegions.empty()) {
        for (const BasicBlock& block : cfg.blocks_) ends.push_back(ends.empty() ? block.end : std::max(ends.back(), block.end));
    }
    for (const ExceptionRegion& region : exceptionRegions) {
        const u32 to = cfg.blockAt(region.landingPad);
        // Every block with a call inside the protected range can unwind, so each of
        // them owns an edge: one call site routinely covers a whole `try` body with
        // branches in it. When no overlapping block holds a decoded call, the first
        // overlapping one keeps the edge. Blocks are not contiguous (a terminator or
        // a cut ends one), so a range can also start after its body ended — the LSDA
        // belongs to the unwind frame, not to the analysis cut. That falls back to
        // the last block before it, so the edge is kept instead of being dropped by
        // a body boundary the metadata never saw.
        const auto overlap = cfg.blocks_.begin() + (std::upper_bound(ends.begin(), ends.end(), region.start) - ends.begin());
        std::vector<std::pair<u32, std::vector<ExceptionCfgEdge::Call>>> sources;
        const auto pushed = [&](Address call) {
            u32 bytes = 0;
            for (const auto& [from, count] : region.pushedArguments) if (from <= call) bytes = count;
            return bytes;
        };
        for (auto block = overlap; block != cfg.blocks_.end() && block->start < region.end; ++block) {
            cancellation::checkpoint();
            code.follow(block->start, block->insnCount, [&](const InsnRecord& insn) {
                if (insn.address >= region.end) return false;
                if (insn.next() <= region.start) return true;
                if (insn.flow != FlowKind::kCall && insn.flow != FlowKind::kIndirectCall) return true;
                if (sources.empty() || sources.back().first != block->id) sources.push_back({block->id, {}});
                sources.back().second.push_back({insn.address, pushed(insn.address)});
                return true;
            });
        }
        if (sources.empty()) {
            if (overlap != cfg.blocks_.end() && overlap->start < region.end) {
                sources.push_back({overlap->id, {}});
            } else if (overlap != cfg.blocks_.begin()) {
                sources.push_back({(overlap - 1)->id, {}});
                ++cfg.fallbackExceptionEdges_;
            }
        }
        if (sources.empty() || to == kNoBlock) {
            ++cfg.unresolvedExceptionEdges_;
            continue;
        }
        for (const auto& [from, calls] : sources) {
            if (from == to) {
                ++cfg.unresolvedExceptionEdges_;
                continue;
            }
            cfg.blocks_[to].landingPad = true;
            bool duplicate = false;
            for (ExceptionCfgEdge& edge : cfg.blocks_[from].exceptionSuccessors) {
                if (edge.target != to) continue;
                duplicate = true;
                edge.actions.cleanup |= region.actions.cleanup;
                edge.actions.catchType |= region.actions.catchType;
                edge.actions.catchAll |= region.actions.catchAll;
                edge.actions.exceptionSpecification |= region.actions.exceptionSpecification;
                // An edge without calls stands for the whole block.
                if (calls.empty()) edge.calls.clear();
                else if (!edge.calls.empty()) edge.calls.insert(edge.calls.end(), calls.begin(), calls.end());
                break;
            }
            if (!duplicate) {
                budget::GraphScope::charge();
                cfg.blocks_[from].exceptionSuccessors.push_back(ExceptionCfgEdge{to, region.actions, calls});
                cfg.blocks_[to].exceptionPredecessors.push_back(from);
            }
        }
    }

    cfg.computePredecessors();
    return cfg;
}

size_t ControlFlowGraph::exceptionEdgeCount() const {
    size_t total = 0;
    for (const BasicBlock& block : blocks_) total += block.exceptionSuccessors.size();
    return total;
}

size_t ControlFlowGraph::edgeCount() const {
    size_t total = 0;
    for (const BasicBlock& block : blocks_) total += block.successors.size();
    return total;
}

std::vector<u32> ControlFlowGraph::exitBlocks() const {
    std::vector<u32> exits;
    for (const BasicBlock& block : blocks_) {
        if (block.successors.empty()) exits.push_back(block.id);
    }
    return exits;
}

std::vector<Address> detachEntryCuts(const CodeMap& code,
                                     const std::vector<Address>& addresses, Address entry,
                                     const std::vector<Address>& cut,
                                     const std::vector<ResolvedIndirectJump>& resolvedIndirects,
                                     std::vector<Address>* exits,
                                     const std::vector<Address>& exceptionRoots) {
    if (exits != nullptr) exits->clear();
    if (cut.empty() || addresses.empty()) return addresses;

    const std::unordered_set<Address> owned(addresses.begin(), addresses.end());
    const std::unordered_set<Address> cutSet(cut.begin(), cut.end());

    // Walk only the flow that stays inside this body. Reaching a cut ends the
    // walk there instead of continuing into the neighbour.
    std::unordered_set<Address> kept;
    std::vector<Address> work{entry};
    // Exceptional entries are reachable without any branch, so they are roots of
    // the membership question just as much as the function entry.
    for (auto root = exceptionRoots.rbegin(); root != exceptionRoots.rend(); ++root) {
        work.push_back(*root);
    }
    while (!work.empty()) {
        cancellation::checkpoint();
        const Address addr = work.back();
        work.pop_back();
        if (cutSet.count(addr) != 0 || owned.count(addr) == 0) continue;
        if (!kept.insert(addr).second) continue;

        const InsnRecord* insn = code.find(addr);
        if (insn == nullptr) continue;
        switch (insn->flow) {
            case FlowKind::kBreakpoint:
            case FlowKind::kNormal:
            case FlowKind::kCondReturn:
            case FlowKind::kCall:
            case FlowKind::kIndirectCall:
                work.push_back(insn->next());
                break;
            case FlowKind::kCondJump:
                work.push_back(insn->next());
                if (insn->hasKnownTarget()) work.push_back(insn->target);
                break;
            case FlowKind::kJump:
                if (insn->hasKnownTarget()) work.push_back(insn->target);
                break;
            case FlowKind::kCondIndirectJump:
                work.push_back(insn->next());
                [[fallthrough]];
            case FlowKind::kIndirectJump:
                for (const ResolvedIndirectJump& recovered : resolvedIndirects) {
                    if (recovered.branch != addr) continue;
                    for (Address target : recovered.targets) work.push_back(target);
                    break;
                }
                break;
            case FlowKind::kReturn:
            case FlowKind::kTrap:
            case FlowKind::kInvalid:
                break;
        }
    }

    std::vector<Address> result;
    result.reserve(addresses.size());
    std::vector<Address> fellInto;
    for (Address addr : addresses) {
        if (kept.count(addr) == 0) continue;
        result.push_back(addr);
        const InsnRecord* insn = code.find(addr);
        if (insn == nullptr || !fallsThrough(insn->flow)) continue;
        if (cutSet.count(insn->next()) != 0) fellInto.push_back(insn->next());
    }
    if (exits != nullptr) *exits = std::move(fellInto);
    return result;
}

}  // namespace mint
