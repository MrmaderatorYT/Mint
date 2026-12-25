#include "mint/decompile/control_flow_ast.h"

#include <algorithm>
#include <iomanip>
#include <map>
#include <set>
#include <sstream>

#include "mint/ir/dominance.h"

namespace mint {
namespace {

using Kind = ControlFlowAstKind;
constexpr size_t kMaxBlocks = 4096, kMaxEdges = 32768, kMaxNodes = 65536;
/// Deeper constructs are written side by side and joined with gotos.
constexpr unsigned kMaxNesting = 48;
constexpr unsigned kMaxAstDepth = 256;
/// Loops nest however deep they are; each level takes two AST levels.
constexpr unsigned kMaxPlacement = 120;
/// A longer tail that a loop exits to reads better after the loop.
constexpr size_t kMaxInlineExit = 8;
/// Operands one short-circuit condition may have.
constexpr unsigned kMaxOperands = 16;

Status bad(const std::string& text) { return Status::error(ErrorCode::kBadFormat, "control-flow AST: " + text); }
Status large() { return Status::error(ErrorCode::kTooLarge, "control-flow AST resource budget exceeded"); }
bool stops(MintOp op) { return op == MintOp::kReturn || op == MintOp::kTailCall || op == MintOp::kTrap; }

class Builder {
public:
    Builder(const SsaFunction& function, const ControlFlowAstFacts& facts, ControlFlowAst* out)
        : f_(function), facts_(facts), out_(*out) {}
    Status run();

private:
    struct Branch { u32 taken = kNoBlock, fall = kNoBlock, condition = kNoAstNode; unsigned operands = 1; };
    struct Item { u32 block, sequence; unsigned depth; };

    // --- nodes ----------------------------------------------------------------
    u32 node(Kind kind) {
        if (out_.nodes.size() >= kMaxNodes) { limited_ = true; return 0; }
        ControlFlowAstNode value;
        value.kind = kind;
        out_.nodes.push_back(std::move(value));
        return static_cast<u32>(out_.nodes.size() - 1);
    }
    u32 append(u32 parent, Kind kind) {
        const u32 id = node(kind);
        if (!limited_) out_.nodes[parent].children.push_back(id);
        return id;
    }
    u32 edge(u32 parent, u32 from, u32 target) {
        const u32 id = append(parent, Kind::kEdge);
        out_.nodes[id].from = from;
        out_.nodes[id].target = target;
        out_.nodes[id].copyFree = facts_.copyFree && facts_.copyFree(from, target);
        return id;
    }
    void jump(u32 parent, u32 from, u32 target) {
        const u32 id = append(parent, Kind::kGoto);
        out_.nodes[id].from = from;
        out_.nodes[id].target = target;
    }
    void block(u32 parent, u32 index) {
        if (out_.blockOwner[index] != kNoAstNode) { misplaced_ = true; return; }
        const u32 id = append(parent, Kind::kBlock);
        const SsaInsn* term = terminator(index);
        out_.nodes[id].block = index;
        out_.nodes[id].ends = graph_[index].empty() && term && stops(term->op);
        out_.nodes[id].statementFree = facts_.statementFree && facts_.statementFree(index);
        out_.blockOwner[index] = id;
    }
    void switchLabels(u32 id, const SsaInsn& term) {
        if (term.switchCases.empty()) return;
        auto& branch = out_.nodes[id];
        branch.indexedSwitch = true;
        branch.openEnded = term.openEnded;
        branch.condition.value = term.use[1];
        for (auto& arm : branch.arms)
            for (const auto& label : term.switchCases)
                if (label.target == arm.targetAddress) arm.caseValues.push_back(label.value);
    }

    // --- graph ----------------------------------------------------------------
    const SsaInsn* terminator(u32 id) const {
        const auto& b = f_.blocks[id];
        return b.insnCount ? &f_.insns[b.firstInsn + b.insnCount - 1] : nullptr;
    }
    bool conditional(u32 id) const {
        const SsaInsn* term = terminator(id);
        return term && term->op == MintOp::kCondBranch;
    }
    /// A computed jump with a choice of blocks to go to.
    bool dispatches(u32 id) const {
        const SsaInsn* term = terminator(id);
        return term && term->op == MintOp::kBranchInd && !f_.blocks[id].successors.empty() &&
            onlySuccessor(f_, f_.blocks[id], *term) == kNoBlock;
    }
    /// One present edge that is both the taken and the fall-through side.
    bool degenerate(u32 id) const {
        return graph_[id].size() == 1 && decidesNothing(f_, f_.blocks[id], *terminator(id));
    }
    /// The block whose own edge the edge `from` -> `target` of the merged graph is.
    u32 origin(u32 from, u32 target) const {
        const auto known = merged_.find({from, target});
        return known == merged_.end() ? from : known->second.front();
    }
    bool sameRegion(u32 a, u32 b) const { return region_[a] == region_[b]; }
    bool validate();
    void mergeConditions();
    u32 leaf(u32 id);
    void analyse();
    bool contains(u32 header, u32 id) const {
        for (u32 at = loop_[id]; at != kNoBlock; at = outer_[at]) if (at == header) return true;
        return false;
    }
    u32 parent(u32 id) const { return dom_.idom[id + 1] == 0 ? kNoBlock : dom_.idom[id + 1] - 1; }
    bool dominates(u32 a, u32 b) const { return enter_[a] <= enter_[b] && leave_[b] <= leave_[a]; }
    /// Only one place enters the block, back edges aside.
    bool nested(u32 id) const { return entries_[id] == 1; }

    // --- placement --------------------------------------------------------------
    void place(const Item& item);
    void branch(const Item& item, u32 sequence, unsigned depth, std::vector<u32> joins);
    u32 follow(const std::vector<u32>& joins) const;
    u32 entry(u32 id, u32 next) const;
    void resolve(u32 id, u32 next, u32 header, u32 exit);
    void shapeLoop(u32 id);
    void fallback(const std::string& reason);

    const SsaFunction& f_;
    const ControlFlowAstFacts& facts_;
    ControlFlowAst& out_;
    std::vector<std::vector<u32>> graph_, preds_;
    std::vector<Branch> branches_;
    std::vector<u8> absorbed_;
    std::map<std::pair<u32, u32>, std::vector<u32>> merged_;  ///< Edge to the original blocks it stands for.
    Dominance dom_;                       ///< Block b is node b + 1; node 0 enters every component.
    std::vector<u32> enter_, leave_, entries_;
    std::vector<u32> region_;             ///< Blocks reached from one entry without passing an earlier region.
    std::vector<u32> loop_, outer_;       ///< Innermost header per block, enclosing header per header.
    std::vector<std::vector<u32>> inside_, after_;  ///< Dominated joins, and what follows a loop.
    std::vector<Item> pending_;
    std::set<u32> continued_;
    bool limited_ = false, misplaced_ = false;
};

bool Builder::validate() {
    graph_.resize(f_.blocks.size());
    preds_.resize(f_.blocks.size());
    size_t edges = 0;
    std::vector<bool> owned(f_.insns.size(), false);
    for (u32 i = 0; i < f_.blocks.size(); ++i) {
        const auto& b = f_.blocks[i];
        if (b.id != i || b.firstInsn > f_.insns.size() || b.insnCount > f_.insns.size() - b.firstInsn) return false;
        std::set<u32> seen;
        for (u32 next : b.successors) {
            if (next >= f_.blocks.size() || !seen.insert(next).second || ++edges > kMaxEdges) return false;
            graph_[i].push_back(next);
            preds_[next].push_back(i);
        }
        for (u32 at = b.firstInsn; at < b.firstInsn + b.insnCount; ++at) {
            if (owned[at] || (at + 1 < b.firstInsn + b.insnCount && isTerminator(f_.insns[at].op))) return false;
            owned[at] = true;
        }
        const auto* term = terminator(i);
        if (!term) continue;
        const auto known = [&](SsaId id) { return id < f_.values.size(); };
        if ((term->op == MintOp::kCondBranch || term->op == MintOp::kBranchInd) && !known(term->use[0])) return false;
        if ((term->op == MintOp::kReturn || term->op == MintOp::kTailCall) && !b.successors.empty()) return false;
        if (term->op == MintOp::kTailCall &&
            (!known(term->use[0]) || f_.values[term->use[0]].def != SsaDef::kConstant)) return false;
        if (term->switchCases.empty()) continue;
        if (term->op != MintOp::kBranchInd || !known(term->use[1]) || term->switchCases.size() > 256) return false;
        const auto width = f_.values[term->use[1]].storage.size;
        if (!width || width > 8) return false;
        std::set<u64> values;
        std::set<Address> targets, expected;
        for (u32 next : b.successors) expected.insert(f_.blocks[next].start);
        for (const auto& arm : term->switchCases) {
            if (!values.insert(arm.value).second || (width < 8 && arm.value >> unsigned(width * 8))) return false;
            targets.insert(arm.target);
        }
        if (targets != expected) return false;
    }
    return std::find(owned.begin(), owned.end(), false) == owned.end();
}

u32 Builder::leaf(u32 id) {
    if (branches_[id].condition != kNoAstNode) return branches_[id].condition;
    AstConditionNode value;
    value.block = id;
    out_.conditions.push_back(value);
    return static_cast<u32>(out_.conditions.size() - 1);
}

/// `A` branches to `B` and `S`, and `B`, entered only from `A` and without statements,
/// branches to `T` and `S`: both tests form one condition that picks `T` or `S`.
void Builder::mergeConditions() {
    branches_.resize(graph_.size());
    absorbed_.assign(graph_.size(), 0);
    for (u32 id = 0; id < graph_.size(); ++id) {
        if (!conditional(id) || graph_[id].size() != 2) continue;
        branches_[id].taken = conditionalSuccessor(f_, f_.blocks[id], *terminator(id), true);
        branches_[id].fall = conditionalSuccessor(f_, f_.blocks[id], *terminator(id), false);
    }
    if (!facts_.statementFree || !facts_.copyFree || !facts_.sameCopies) return;
    // Later blocks first, so that a chain collapses from its end.
    for (u32 count = static_cast<u32>(graph_.size()); count-- > 0;) {
        const u32 a = count;
        for (bool changed = true; changed && branches_[a].taken != kNoBlock && !absorbed_[a];) {
            changed = false;
            for (const bool side : {true, false}) {
                Branch& head = branches_[a];
                const u32 b = side ? head.taken : head.fall, shared = side ? head.fall : head.taken;
                if (b == a || b == 0 || b == shared || absorbed_[b] || preds_[b].size() != 1 ||
                    branches_[b].taken == kNoBlock || !facts_.statementFree(b) || !facts_.copyFree(origin(a, b), b)) continue;
                const Branch& next = branches_[b];
                if (next.taken != shared && next.fall != shared) continue;
                const u32 other = next.taken == shared ? next.fall : next.taken;
                if (other == shared || other == b || head.operands + next.operands > kMaxOperands ||
                    !facts_.sameCopies(origin(a, shared), origin(b, shared), shared)) continue;
                const u32 left = leaf(a), right = leaf(b);
                // The second operand is `B goes to T` after an `A` that admits it, and
                // `B goes to S` after an `A` that would have gone there by itself.
                const bool negate = side ? next.taken == shared : next.taken != shared;
                if (negate) out_.conditions[right].negated = !out_.conditions[right].negated;
                AstConditionNode both;
                both.kind = side ? AstConditionNode::Kind::kAnd : AstConditionNode::Kind::kOr;
                both.left = left;
                both.right = right;
                out_.conditions.push_back(both);
                (side ? head.taken : head.fall) = other;
                head.condition = static_cast<u32>(out_.conditions.size() - 1);
                head.operands += next.operands;
                absorbed_[b] = 1;
                const auto entering = merged_.find({a, b});
                if (entering == merged_.end()) out_.conditionEdges.emplace_back(a, b);
                else {
                    for (u32 from : entering->second) out_.conditionEdges.emplace_back(from, b);
                    merged_.erase(entering);
                }
                // Edges leaving `B` are now edges of `A`.
                const auto inherit = [&](u32 target) {
                    std::vector<u32> from{b};
                    const auto known = merged_.find({b, target});
                    if (known != merged_.end()) { from = std::move(known->second); merged_.erase(known); }
                    auto& all = merged_[{a, target}];
                    if (all.empty() && target == shared) all.push_back(a);
                    all.insert(all.end(), from.begin(), from.end());
                    auto& in = preds_[target];
                    in.erase(std::remove(in.begin(), in.end(), b), in.end());
                    if (std::find(in.begin(), in.end(), a) == in.end()) in.push_back(a);
                };
                inherit(shared);
                inherit(other);
                graph_[a] = {head.taken, head.fall};
                graph_[b].clear();
                preds_[b].clear();
                changed = true;
                break;
            }
        }
    }
}

void Builder::analyse() {
    const u32 count = static_cast<u32>(graph_.size());
    std::vector<std::vector<u32>> successors(count + 1);
    region_.assign(count, kNoBlock);
    const auto enterAt = [&](u32 start) {
        std::vector<u32> work{start};
        region_[start] = start;
        successors[0].push_back(start + 1);
        while (!work.empty()) {
            const u32 at = work.back();
            work.pop_back();
            for (u32 next : graph_[at]) if (region_[next] == kNoBlock) { region_[next] = start; work.push_back(next); }
        }
    };
    // Landing pads and other blocks without a normal predecessor start components of
    // their own. A detached cycle has none, so its first block stands for it.
    enterAt(0);
    for (u32 id = 0; id < count; ++id) if (region_[id] == kNoBlock && !absorbed_[id] && preds_[id].empty()) enterAt(id);
    for (u32 id = 0; id < count; ++id) if (region_[id] == kNoBlock && !absorbed_[id]) enterAt(id);
    if (successors[0].size() > 1)
        out_.diagnostics.push_back(std::to_string(successors[0].size() - 1) +
            " region(s) without a normal predecessor are kept apart under their own labels.");
    // A handler that rejoins the function must not undo the structure it rejoins, so an
    // edge into an earlier region counts as a goto and nothing else.
    for (u32 id = 0; id < count; ++id)
        for (u32 next : graph_[id]) if (sameRegion(id, next)) successors[id + 1].push_back(next + 1);
    dom_ = computeDominance(successors);

    enter_.assign(count, 0);
    leave_.assign(count, 0);
    std::vector<std::pair<u32, size_t>> walk{{0, 0}};
    for (u32 clock = 0; !walk.empty();) {
        const u32 at = walk.back().first;
        if (walk.back().second < dom_.children[at].size()) {
            const u32 child = dom_.children[at][walk.back().second++];
            enter_[child - 1] = ++clock;
            walk.emplace_back(child, 0);
        } else {
            if (at) leave_[at - 1] = ++clock;
            walk.pop_back();
        }
    }

    // Natural loops, inner ones first. Two of them are nested or disjoint.
    entries_.assign(count, 0);
    loop_.assign(count, kNoBlock);
    outer_.assign(count, kNoBlock);
    std::vector<std::vector<u32>> latches(count);
    for (u32 id = 0; id < count; ++id) for (u32 next : graph_[id]) {
        if (!sameRegion(id, next)) continue;
        if (dominates(next, id)) latches[next].push_back(id);
        else {
            ++entries_[next];
            if (dom_.rpoIndex[next + 1] <= dom_.rpoIndex[id + 1]) ++out_.irreducibleEdges;
        }
    }
    for (auto at = dom_.rpo.rbegin(); at != dom_.rpo.rend(); ++at) {
        if (*at == 0 || latches[*at - 1].empty()) continue;
        const u32 header = *at - 1;
        std::vector<u32> work = latches[header];
        while (!work.empty()) {
            u32 member = work.back();
            work.pop_back();
            if (loop_[member] != kNoBlock) {
                // Step over an inner loop that is already known.
                member = loop_[member];
                while (outer_[member] != kNoBlock) member = outer_[member];
                if (member == header) continue;
                outer_[member] = header;
            } else {
                loop_[member] = header;
                if (member == header) continue;
            }
            for (u32 pred : preds_[member]) if (sameRegion(pred, member) && !dominates(member, pred)) work.push_back(pred);
        }
        loop_[header] = header;
    }
    if (out_.irreducibleEdges)
        out_.diagnostics.push_back(std::to_string(out_.irreducibleEdges) +
            " edge(s) enter a loop past its head; that region keeps labels and gotos.");

    // The one block that edges out of a dominated subtree reach, if they agree.
    constexpr u32 kNone = kNoBlock, kSeveral = kNoBlock - 1;
    std::vector<u32> leaving(count, kNone), size(count, 1);
    for (auto at = dom_.rpo.rbegin(); at != dom_.rpo.rend(); ++at) {
        if (*at == 0) continue;
        const u32 id = *at - 1;
        const auto reaches = [&](u32 target) {
            if (target == kNone || (target != kSeveral && sameRegion(id, target) && dominates(id, target))) return;
            leaving[id] = leaving[id] == kNone || leaving[id] == target ? target : kSeveral;
        };
        for (u32 next : graph_[id]) reaches(next);
        for (u32 child : dom_.children[*at]) {
            reaches(leaving[child - 1]);
            size[id] += size[child - 1];
        }
    }

    inside_.resize(count);
    after_.resize(count);
    std::vector<std::vector<u32>> exits(count);
    for (u32 at : dom_.rpo) {  // Reverse postorder keeps forward edges pointing down the page.
        if (at == 0 || parent(at - 1) == kNoBlock) continue;
        const u32 id = at - 1, owner = parent(id);
        u32 left = kNoBlock;
        for (u32 header = loop_[owner]; header != kNoBlock && !contains(header, id); header = outer_[header]) left = header;
        if (left == kNoBlock) inside_[owner].push_back(id); else exits[left].push_back(id);
    }
    for (u32 header = 0; header < count; ++header) {
        const auto& all = exits[header];
        // What ends the function, or only leads to where the loop leads, stays in the loop.
        const auto local = [&](u32 id, u32 target) {
            return nested(id) && size[id] <= kMaxInlineExit && (leaving[id] == kNone || leaving[id] == target);
        };
        // The way out of the loop test is where the loop leads; otherwise the last one.
        u32 main = kNoBlock;
        for (u32 id : all) if (!local(id, kNone)) main = id;
        for (u32 id : all) if (main == kNoBlock && parent(id) == header) main = id;
        if (main == kNoBlock && !all.empty()) main = all.back();
        for (u32 id : all)
            if (id != main && local(id, main)) inside_[parent(id)].push_back(id); else after_[header].push_back(id);
    }
}

/// Where the arms of a construct meet: the join most of them reach.
u32 Builder::follow(const std::vector<u32>& joins) const {
    u32 best = kNoBlock;
    for (u32 id : joins) if (best == kNoBlock || entries_[id] >= entries_[best]) best = id;
    return best;
}

void Builder::branch(const Item& item, u32 sequence, unsigned depth, std::vector<u32> joins) {
    const u32 at = item.block;
    const auto& next = graph_[at];
    const SsaInsn* term = terminator(at);
    const bool test = term && term->op == MintOp::kCondBranch && !degenerate(at);
    const bool dispatch = dispatches(at);
    std::map<u32, u32> arms;  // Successor to its sequence.
    const auto transfer = [&](u32 parent, u32 target) {
        const u32 id = edge(parent, origin(at, target), target);
        const auto all = merged_.find({at, target});
        if (all != merged_.end()) out_.nodes[id].alsoFrom.assign(all->second.begin() + 1, all->second.end());
        jump(parent, at, target);
    };
    if (test) {
        const u32 id = append(sequence, Kind::kIf);
        out_.nodes[id].block = at;
        out_.nodes[id].condition = {at, term->use[0]};
        out_.nodes[id].shortCircuit = branches_[at].condition;
        ++out_.ifCount;
        for (const bool taken : {true, false}) {
            const u32 target = next.size() == 2 ? (taken ? branches_[at].taken : branches_[at].fall)
                                                : conditionalSuccessor(f_, f_.blocks[at], *term, taken);
            const u32 body = node(Kind::kSequence);
            if (limited_) return;
            out_.nodes[id].children.push_back(body);
            if (target == kNoBlock) jump(body, at, kNoBlock); else { transfer(body, target); arms[target] = body; }
        }
    } else if (dispatch) {
        const u32 id = append(sequence, Kind::kSwitch);
        out_.nodes[id].block = at;
        out_.nodes[id].condition = {at, term->use[0]};
        ++out_.switchCount;
        for (u32 target : next) {
            const u32 body = node(Kind::kSequence);
            if (limited_) return;
            transfer(body, target);
            out_.nodes[id].arms.push_back({f_.blocks[target].start, target, body, {}});
            arms[target] = body;
        }
        switchLabels(id, *term);
    } else if (!next.empty()) transfer(sequence, next.front());
    else if (!term || !stops(term->op)) jump(sequence, at, kNoBlock);

    std::vector<std::pair<u32, u32>> inArm;
    std::vector<u32> below;
    const u32 meet = follow([&] {
        std::vector<u32> shared;
        for (u32 id : joins) if (!nested(id) || !arms.count(id)) shared.push_back(id);
        return shared;
    }());
    for (u32 id : joins) {
        const auto direct = arms.find(id);
        const bool deep = depth >= kMaxNesting;
        if (!deep && direct != arms.end() && (nested(id) || (dispatch && id != meet))) {
            inArm.emplace_back(id, direct->second);
            continue;
        }
        // A tail some cases share belongs to the last of them.
        u32 home = kNoAstNode, last = 0;
        if (!deep && dispatch && id != meet) for (const auto& arm : arms) if (nested(arm.first))
            for (u32 pred : preds_[id])
                if (sameRegion(pred, id) && dominates(arm.first, pred) && dom_.rpoIndex[pred + 1] >= last) {
                    last = dom_.rpoIndex[pred + 1];
                    home = arm.second;
                }
        if (home == kNoAstNode) below.push_back(id); else inArm.emplace_back(id, home);
    }
    // The last item pushed is placed first: arm bodies, then their tails, then the joins.
    for (auto id = below.rbegin(); id != below.rend(); ++id) pending_.push_back({*id, sequence, depth});
    for (const bool direct : {false, true})
        for (auto pair = inArm.rbegin(); pair != inArm.rend(); ++pair) {
            const auto arm = arms.find(pair->first);
            if ((arm != arms.end() && arm->second == pair->second) == direct)
                pending_.push_back({pair->first, pair->second, depth + 1});
        }
}

void Builder::place(const Item& item) {
    if (item.depth > kMaxPlacement) { misplaced_ = true; return; }
    u32 sequence = item.sequence;
    unsigned depth = item.depth;
    if (loop_[item.block] == item.block) {
        const u32 id = append(sequence, Kind::kLoop), body = node(Kind::kSequence);
        if (limited_) return;
        out_.nodes[id].block = item.block;
        out_.nodes[id].children.push_back(body);
        ++out_.loopCount;
        const auto& after = after_[item.block];
        for (auto next = after.rbegin(); next != after.rend(); ++next) pending_.push_back({*next, sequence, depth});
        sequence = body;
        ++depth;
    }
    block(sequence, item.block);
    if (limited_ || misplaced_) return;
    if (branches_[item.block].condition != kNoAstNode) {
        std::vector<u32> work{branches_[item.block].condition};
        while (!work.empty()) {
            const auto& at = out_.conditions[work.back()];
            work.pop_back();
            if (at.kind != AstConditionNode::Kind::kLeaf) { work.push_back(at.left); work.push_back(at.right); }
            // The kIf comes right after the block it belongs to.
            else if (at.block != item.block) out_.blockOwner[at.block] = static_cast<u32>(out_.nodes.size());
        }
    }
    branch(item, sequence, depth, inside_[item.block]);
}

/// The block reached by starting at a node, or `next` when the node is empty.
u32 Builder::entry(u32 id, u32 next) const {
    for (;;) {
        const auto& at = out_.nodes[id];
        if (at.kind == Kind::kBlock || at.kind == Kind::kLoop) return at.block;
        if (at.kind != Kind::kSequence) return kNoBlock;
        if (at.children.empty()) return next;
        id = at.children.front();
    }
}

/// Drops transfers the text already makes and names the rest. `next` is the block
/// that runs after the node, `header` what `continue` repeats, `exit` what `break` reaches.
void Builder::resolve(u32 id, u32 next, u32 header, u32 exit) {
    const Kind kind = out_.nodes[id].kind;
    if (kind == Kind::kSequence) {
        auto children = std::move(out_.nodes[id].children);
        std::vector<u32> kept;
        for (auto child = children.rbegin(); child != children.rend(); ++child) {
            auto& at = out_.nodes[*child];
            if (at.kind == Kind::kGoto) {
                if (at.target == kNoBlock) { /* a stop, not a transfer */ }
                else if (at.target == next) { at.target = kNoBlock; continue; }  // Dropped, so it needs no label.
                else if (at.target == header) { at.kind = Kind::kContinue; continued_.insert(header); }
                else if (at.target == exit) at.kind = Kind::kBreak;
                else ++out_.gotoCount;
            } else resolve(*child, next, header, exit);
            next = entry(*child, next);
            kept.push_back(*child);
        }
        std::reverse(kept.begin(), kept.end());
        out_.nodes[id].children = std::move(kept);
    } else if (kind == Kind::kIf) {
        for (size_t n = 0; n < out_.nodes[id].children.size(); ++n) resolve(out_.nodes[id].children[n], next, header, exit);
    } else if (kind == Kind::kSwitch) {
        out_.nodes[id].target = next;
        for (size_t n = 0; n < out_.nodes[id].arms.size(); ++n) resolve(out_.nodes[id].arms[n].body, next, header, next);
    } else if (kind == Kind::kLoop) {
        const u32 block = out_.nodes[id].block;
        out_.nodes[id].target = next;
        resolve(out_.nodes[id].children[0], block, block, next);
        shapeLoop(id);
    }
}

/// Recognizes the two forms whose test C can put in the loop statement.
void Builder::shapeLoop(u32 id) {
    const u32 exit = out_.nodes[id].target;
    const auto& body = out_.nodes[out_.nodes[id].children[0]].children;
    const auto leaves = [&](u32 arm) {
        const auto& children = out_.nodes[arm].children;
        return exit != kNoBlock && children.size() == 2 && out_.nodes[children[0]].kind == Kind::kEdge &&
            out_.nodes[children[0]].copyFree && out_.nodes[children[1]].kind == Kind::kBreak;
    };
    const auto empty = [&](u32 arm) {
        const auto& children = out_.nodes[arm].children;
        return children.size() == 1 && out_.nodes[children[0]].kind == Kind::kEdge && out_.nodes[children[0]].copyFree;
    };
    if (body.size() >= 2 && out_.nodes[body[1]].kind == Kind::kIf && facts_.statementFree &&
        facts_.statementFree(out_.nodes[id].block)) {
        const auto& arms = out_.nodes[body[1]].children;
        if (leaves(arms[0]) || leaves(arms[1])) { out_.nodes[id].headTest = true; return; }
    }
    if (body.size() >= 2 && out_.nodes[body.back()].kind == Kind::kIf && !continued_.count(out_.nodes[id].block)) {
        const auto& arms = out_.nodes[body.back()].children;
        if ((leaves(arms[0]) && empty(arms[1])) || (leaves(arms[1]) && empty(arms[0]))) out_.nodes[id].postTest = true;
    }
}

void Builder::fallback(const std::string& reason) {
    const bool exhausted = limited_;
    out_ = {};
    limited_ = misplaced_ = false;
    out_.diagnostics.push_back(reason);
    out_.budgetExhausted = exhausted;
    out_.blockOwner.assign(f_.blocks.size(), kNoAstNode);
    for (u32 id = 0; id < f_.blocks.size(); ++id) graph_[id] = f_.blocks[id].successors;
    out_.root = node(Kind::kFallback);
    const auto transfer = [&](u32 parent, u32 from, u32 target) {
        if (target != kNoBlock) edge(parent, from, target);
        jump(parent, from, target);
    };
    for (u32 index = 0; index < f_.blocks.size() && !limited_; ++index) {
        block(out_.root, index);
        const auto& next = graph_[index];
        const auto* term = terminator(index);
        if (term && stops(term->op)) continue;
        if (term && term->op == MintOp::kCondBranch && !degenerate(index)) {
            const u32 id = append(out_.root, Kind::kIf);
            out_.nodes[id].block = index;
            out_.nodes[id].condition = {index, term->use[0]};
            for (const bool taken : {true, false}) {
                const u32 body = node(Kind::kSequence);
                transfer(body, index, conditionalSuccessor(f_, f_.blocks[index], *term, taken));
                out_.nodes[id].children.push_back(body);
            }
        } else if (dispatches(index)) {
            const u32 id = append(out_.root, Kind::kSwitch);
            out_.nodes[id].block = index;
            out_.nodes[id].condition = {index, term->use[0]};
            for (u32 target : next) {
                const u32 body = node(Kind::kSequence);
                transfer(body, index, target);
                out_.nodes[id].arms.push_back({f_.blocks[target].start, target, body, {}});
            }
            switchLabels(id, *term);
        } else transfer(out_.root, index, next.empty() ? kNoBlock : next.front());
    }
}

Status Builder::run() {
    if (f_.blocks.empty()) return bad("empty function");
    if (f_.blocks.size() > kMaxBlocks || f_.insns.size() > 1000000) return large();
    if (!validate()) return bad("invalid block/instruction/edge ownership or control operand");
    for (u32 id = 0; id < graph_.size(); ++id) {
        const auto* term = terminator(id);
        const size_t limit = term && term->op == MintOp::kCondBranch ? 2 : term && term->op == MintOp::kBranchInd ? 256 : 1;
        if (graph_[id].size() <= limit) continue;
        fallback("A block has more successors than its last instruction names; original labelled control flow retained.");
        return limited_ ? large() : Status::success();
    }
    mergeConditions();
    analyse();
    out_.blockOwner.assign(f_.blocks.size(), kNoAstNode);
    out_.root = node(Kind::kSequence);
    const auto& roots = dom_.children[0];
    std::vector<u32> order(roots.begin(), roots.end());
    std::sort(order.begin(), order.end());
    for (auto root = order.rbegin(); root != order.rend(); ++root) pending_.push_back({*root - 1, out_.root, 0});
    while (!pending_.empty() && !limited_ && !misplaced_) {
        const Item item = pending_.back();
        pending_.pop_back();
        place(item);
    }
    if (limited_ || misplaced_ ||
        std::find(out_.blockOwner.begin(), out_.blockOwner.end(), kNoAstNode) != out_.blockOwner.end())
        fallback("Control flow could not be placed within the size limits; original labelled control flow retained.");
    else {
        resolve(out_.root, kNoBlock, kNoBlock, kNoBlock);
        out_.structured = true;
    }
    return limited_ ? large() : Status::success();
}

bool validateAst(const ControlFlowAst& ast) {
    if (ast.root >= ast.nodes.size() || ast.nodes.size() > kMaxNodes || ast.blockOwner.size() > kMaxBlocks) return false;
    const auto known = [&](u32 block) { return block < ast.blockOwner.size(); };
    std::vector<u8> state(ast.nodes.size(), 0), tested(ast.conditions.size(), 0);
    std::vector<bool> blocks(ast.blockOwner.size(), false);
    std::vector<std::pair<u32, unsigned>> pending{{ast.root, 0}};
    while (!pending.empty()) {
        const auto [id, depth] = pending.back();
        pending.pop_back();
        if (id >= ast.nodes.size() || depth > kMaxAstDepth || state[id]) return false;
        state[id] = 1;
        const auto& node = ast.nodes[id];
        switch (node.kind) {
            case Kind::kSequence: case Kind::kFallback: break;
            case Kind::kBlock:
                if (!known(node.block) || blocks[node.block] || ast.blockOwner[node.block] != id) return false;
                blocks[node.block] = true;
                break;
            case Kind::kIf: {
                if (node.children.size() != 2 || !known(node.condition.block)) return false;
                if (node.shortCircuit == kNoAstNode) break;
                std::vector<u32> operands{node.shortCircuit};
                while (!operands.empty()) {
                    const u32 at = operands.back();
                    operands.pop_back();
                    if (at >= ast.conditions.size() || tested[at]) return false;
                    tested[at] = 1;
                    const auto& test = ast.conditions[at];
                    if (test.kind != AstConditionNode::Kind::kLeaf) {
                        operands.push_back(test.left);
                        operands.push_back(test.right);
                    } else if (!known(test.block)) return false;
                    else if (test.block != node.condition.block) {
                        if (blocks[test.block] || ast.blockOwner[test.block] != id) return false;
                        blocks[test.block] = true;
                    }
                }
                break;
            }
            case Kind::kLoop:
                if (node.children.size() != 1 || !known(node.block)) return false;
                if (node.headTest || node.postTest) {
                    if (node.children[0] >= ast.nodes.size()) return false;
                    const auto& body = ast.nodes[node.children[0]].children;
                    if (body.size() < 2) return false;
                    const u32 test = node.headTest ? body[1] : body.back();
                    if (test >= ast.nodes.size() || ast.nodes[test].kind != Kind::kIf) return false;
                }
                break;
            case Kind::kEdge:
                if (!known(node.from) || !known(node.target)) return false;
                break;
            case Kind::kGoto: case Kind::kBreak: case Kind::kContinue:
                if (node.target != kNoBlock && !known(node.target)) return false;
                break;
            case Kind::kSwitch: {
                if (!known(node.condition.block) || node.arms.size() > 256 ||
                    (node.indexedSwitch && node.condition.value == kNoValue)) return false;
                std::set<Address> targets;
                std::set<u64> cases;
                for (const auto& arm : node.arms) {
                    if (!known(arm.target) || !targets.insert(arm.targetAddress).second ||
                        node.indexedSwitch == arm.caseValues.empty()) return false;
                    for (u64 value : arm.caseValues) if (!cases.insert(value).second || cases.size() > 256) return false;
                    pending.emplace_back(arm.body, depth + 1);
                }
                break;
            }
            default: return false;
        }
        for (u32 child : node.children) pending.emplace_back(child, depth + 1);
    }
    return std::find(blocks.begin(), blocks.end(), false) == blocks.end();
}

class Renderer {
public:
    Renderer(const ControlFlowAst& ast, std::ostream& out, const ControlFlowAstCallbacks& callbacks)
        : ast_(ast), out_(out), cb_(callbacks), labelled_(ast.blockOwner.size(), false) {
        for (const auto& node : ast.nodes)
            if (node.kind == Kind::kGoto && node.target != kNoBlock) labelled_[node.target] = true;
    }
    void node(u32 id, unsigned depth);

private:
    static std::string margin(unsigned depth) { return std::string(depth * 4, ' '); }
    void indented(unsigned depth, const std::function<void()>& write) {
        if (cb_.indent) cb_.indent(depth);
        write();
        if (cb_.indent) cb_.indent(1);
    }
    void children(u32 id, unsigned depth, size_t first = 0, size_t dropped = 0) {
        const auto& all = ast_.nodes[id].children;
        for (size_t n = first; n + dropped < all.size(); ++n) node(all[n], depth);
    }
    void block(u32 index, unsigned depth) {
        if (!ast_.structured || hasLabel(index))
            out_ << '\n' << cb_.label(index) << ":;\n";
        indented(depth, [&] { cb_.block(index); });
    }
    bool hasLabel(u32 block) const { return labelled_[block] || (cb_.keepLabel && cb_.keepLabel(block)); }
    /// The node renders nothing, and what comes behind it runs next.
    bool silent(u32 id) const {
        const auto& at = ast_.nodes[id];
        switch (at.kind) {
            case Kind::kEdge: return at.copyFree;
            case Kind::kBlock: return at.statementFree && !at.ends && !hasLabel(at.block);
            case Kind::kSequence: case Kind::kIf:
                return std::all_of(at.children.begin(), at.children.end(), [&](u32 child) { return silent(child); });
            default: return false;
        }
    }
    /// Control never runs past the end of the node.
    bool leaves(u32 id) const {
        const auto& at = ast_.nodes[id];
        switch (at.kind) {
            case Kind::kGoto: case Kind::kBreak: case Kind::kContinue: return true;
            case Kind::kBlock: return at.ends;
            case Kind::kIf: return leaves(at.children[0]) && leaves(at.children[1]);
            case Kind::kSequence: return !at.children.empty() && leaves(at.children.back());
            default: return false;
        }
    }
    size_t weight(u32 id) const {
        const auto& at = ast_.nodes[id];
        size_t total = 1;
        for (u32 child : at.children) total += weight(child);
        for (const auto& arm : at.arms) total += weight(arm.body);
        return total;
    }
    std::string test(u32 id, bool negated, bool operand = false) const;
    std::string condition(const ControlFlowAstNode& node, bool negated) const {
        if (node.shortCircuit != kNoAstNode) return test(node.shortCircuit, negated);
        return negated ? inverse(node.condition.block) : cb_.condition(node.condition.block);
    }
    std::string inverse(u32 block) const {
        return cb_.inverseCondition ? cb_.inverseCondition(block) : "!(" + cb_.condition(block) + ")";
    }
    void choice(const ControlFlowAstNode& node, unsigned depth);
    void loop(const ControlFlowAstNode& node, unsigned depth);
    void dispatch(const ControlFlowAstNode& node, unsigned depth);

    const ControlFlowAst& ast_;
    std::ostream& out_;
    const ControlFlowAstCallbacks& cb_;
    std::vector<bool> labelled_;
};

std::string Renderer::test(u32 id, bool negated, bool operand) const {
    const auto& at = ast_.conditions[id];
    negated ^= at.negated;
    if (at.kind == AstConditionNode::Kind::kLeaf) {
        const std::string text = negated ? inverse(at.block) : cb_.condition(at.block);
        return operand && (!negated || cb_.inverseCondition) ? "(" + text + ")" : text;
    }
    // De Morgan keeps the evaluation order and what is skipped.
    const bool conjunction = (at.kind == AstConditionNode::Kind::kAnd) != negated;
    const std::string left = test(at.left, negated, true), right = test(at.right, negated, true);
    const std::string text = left + (conjunction ? " && " : " || ") + right;
    return operand ? "(" + text + ")" : text;
}

void Renderer::choice(const ControlFlowAstNode& node, unsigned depth) {
    const auto indent = margin(depth);
    u32 first = node.children[0], second = node.children[1];
    bool negated = false;
    const auto swap = [&] { std::swap(first, second); negated = !negated; };
    if (!ast_.structured) { /* the fallback keeps both arms as they are */ }
    else if (silent(first) && silent(second)) return;  // Both ways go on behind it.
    else if (silent(first)) swap();
    else if (!silent(second) && leaves(second) && (!leaves(first) || weight(second) < weight(first))) swap();
    out_ << indent << "if (" << condition(node, negated) << ") {\n";
    this->node(first, depth + 1);
    if (ast_.structured && silent(second)) { out_ << indent << "}\n"; return; }
    if (ast_.structured && leaves(first)) {
        out_ << indent << "}\n";
        this->node(second, depth);
        return;
    }
    out_ << indent << "} else {\n";
    this->node(second, depth + 1);
    out_ << indent << "}\n";
}

void Renderer::loop(const ControlFlowAstNode& node, unsigned depth) {
    const auto indent = margin(depth);
    const u32 body = node.children[0];
    const auto& parts = ast_.nodes[body].children;
    const auto exits = [&](u32 arm) {
        const auto& children = ast_.nodes[arm].children;
        return !children.empty() && ast_.nodes[children.back()].kind == Kind::kBreak;
    };
    if (node.headTest) {
        // The head has no statements, so testing in the loop statement runs the same code.
        const auto& test = ast_.nodes[parts[1]];
        const bool stay = exits(test.children[0]);
        block(node.block, depth);
        out_ << indent << "while (" << condition(test, stay) << ") {\n";
        this->node(test.children[stay ? 1 : 0], depth + 1);
        children(body, depth + 1, 2);
        out_ << indent << "}\n";
        return;
    }
    out_ << indent << (node.postTest ? "do {\n" : "while (true) {\n");
    children(body, depth + 1, 0, node.postTest ? 1 : 0);
    if (node.postTest) {
        const auto& test = ast_.nodes[parts.back()];
        out_ << indent << "} while (" << condition(test, exits(test.children[0])) << ");\n";
    } else out_ << indent << "}\n";
}

void Renderer::dispatch(const ControlFlowAstNode& node, unsigned depth) {
    const auto indent = margin(depth);
    out_ << indent << "switch ((" << (node.indexedSwitch ? "uint64_t" : "uintptr_t") << ")("
         << (node.indexedSwitch ? cb_.value(node.condition.value) : cb_.indirectTarget(node.condition.block)) << ")) { /* "
         << (!node.indexedSwitch ? "computed target addresses, not case indices"
             : node.openEnded ? "table indices, not a proven list" : "proven table indices") << " */\n";
    for (const auto& arm : node.arms) {
        if (node.indexedSwitch) for (u64 value : arm.caseValues) out_ << indent << "case " << value << "ULL:\n";
        else out_ << indent << "case 0x" << std::hex << arm.targetAddress << std::dec << "ULL:\n";
        out_ << indent << "{\n";
        this->node(arm.body, depth + 1);
        if (!leaves(arm.body)) out_ << indent << "    break;\n";
        out_ << indent << "}\n";
    }
    out_ << indent << "default:\n";
    if (cb_.unresolved) cb_.unresolved(node.block, indent + "    ", true);
    else out_ << indent << "    goto unresolved_indirect;\n";
    out_ << indent << "}\n";
}

void Renderer::node(u32 id, unsigned depth) {
    const auto& at = ast_.nodes[id];
    const auto indent = margin(depth);
    switch (at.kind) {
        case Kind::kSequence: case Kind::kFallback: children(id, depth); break;
        case Kind::kBlock: block(at.block, depth); break;
        case Kind::kEdge: if (!at.copyFree) indented(depth, [&] { cb_.edge(at.from, at.target); }); break;
        case Kind::kIf: choice(at, depth); break;
        case Kind::kLoop: loop(at, depth); break;
        case Kind::kSwitch: dispatch(at, depth); break;
        case Kind::kContinue: out_ << indent << "continue;\n"; break;
        case Kind::kBreak: out_ << indent << "break;\n"; break;
        case Kind::kGoto:
            if (at.target != kNoBlock) out_ << indent << "goto " << cb_.label(at.target) << ";\n";
            else if (cb_.unresolved) cb_.unresolved(at.from, indent, false);
            else out_ << indent << "goto unresolved_indirect;\n";
            break;
    }
}

}  // namespace

u32 conditionalSuccessor(const SsaFunction& function, const SsaBlock& block,
                         const SsaInsn& term, bool taken) {
    if (block.successors.size() == 2) return block.successors[taken ? 0 : 1];
    if (block.successors.size() != 1) return kNoBlock;
    const u32 target = block.successors.front();
    if (target >= function.blocks.size()) return kNoBlock;
    const Address start = function.blocks[target].start;
    if (term.use[1] < function.values.size()) {
        const auto& value = function.values[term.use[1]];
        if (value.def == SsaDef::kConstant) {
            if (start == value.storage.offset) return taken ? target : kNoBlock;
        }
    }
    // What ARM code does under a condition has the address of its first instruction, which stands inside the block.
    return !taken && start >= block.start && start <= block.end ? target : kNoBlock;
}

bool decidesNothing(const SsaFunction& function, const SsaBlock& block, const SsaInsn& term) {
    if (term.op != MintOp::kCondBranch || block.successors.size() != 1) return false;
    const u32 next = conditionalSuccessor(function, block, term, true);
    return next != kNoBlock && function.blocks[next].start == block.end;
}

u32 onlySuccessor(const SsaFunction& function, const SsaBlock& block, const SsaInsn& term) {
    if (term.op != MintOp::kBranchInd || !term.switchCases.empty() || block.successors.size() != 1) return kNoBlock;
    const u32 next = block.successors.front();
    if (next >= function.blocks.size() || term.use[0] >= function.values.size()) return kNoBlock;
    const auto& target = function.values[term.use[0]];
    return term.targetsProven || (target.def == SsaDef::kConstant && target.storage.offset == function.blocks[next].start) ? next : kNoBlock;
}

Status buildControlFlowAst(const SsaFunction& function, ControlFlowAst* out, const ControlFlowAstFacts& facts) {
    if (!out) return bad("null AST output");
    ControlFlowAst candidate;
    const Status status = Builder(function, facts, &candidate).run();
    if (!status.ok()) return status;
    if (!validateAst(candidate)) return bad("internal AST ownership validation failed");
    std::set<std::pair<u32, u32>> actual, kept;
    for (const auto& block : function.blocks) for (u32 target : block.successors) actual.emplace(block.id, target);
    bool unique = true;
    const auto keep = [&](u32 from, u32 target) { unique &= kept.emplace(from, target).second; };
    for (const auto& edge : candidate.conditionEdges) keep(edge.first, edge.second);
    for (const auto& node : candidate.nodes) {
        if (node.kind != Kind::kEdge) continue;
        keep(node.from, node.target);
        for (u32 from : node.alsoFrom) keep(from, node.target);
    }
    if (!unique) return bad("AST duplicates an original edge");
    if (actual != kept) return bad("AST does not preserve every original edge exactly once");
    *out = std::move(candidate);
    return Status::success();
}

Status emitControlFlowAst(const ControlFlowAst& ast, std::ostream& out, const ControlFlowAstCallbacks& cb) {
    if (!validateAst(ast) || !cb.block || !cb.edge || !cb.condition || !cb.indirectTarget || !cb.label)
        return bad("invalid AST/callbacks");
    for (const auto& node : ast.nodes)
        if (node.indexedSwitch && !cb.value) return bad("missing table-index value callback");
    if (!ast.structured) out << "    /* AST fallback: original labelled CFG; no unproven nesting. */\n";
    Renderer(ast, out, cb).node(ast.root, 1);
    return Status::success();
}

std::string controlFlowAstText(const ControlFlowAst& ast) {
    const char* names[] = {"sequence", "block", "if", "loop", "switch-target", "edge", "break", "continue", "goto", "fallback"};
    std::ostringstream out;
    out << "control-flow AST " << (ast.structured ? "structured" : "fallback") << ": " << ast.ifCount << " if, "
        << ast.loopCount << " loop, " << ast.switchCount << " switch, " << ast.gotoCount << " goto\n";
    for (size_t id = 0; id < ast.nodes.size(); ++id) {
        const auto& node = ast.nodes[id];
        const auto kind = static_cast<unsigned>(node.kind);
        out << id << ' ' << (kind < 10 ? names[kind] : "invalid");
        if (node.block != kNoBlock) out << " block=" << node.block;
        if (node.from != kNoBlock) out << " from=" << node.from;
        if (node.target != kNoBlock) out << " target=" << node.target;
        out << '\n';
    }
    for (const auto& diagnostic : ast.diagnostics) out << "note: " << diagnostic << '\n';
    return out.str();
}

}  // namespace mint
