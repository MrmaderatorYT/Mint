#pragma once

#include <functional>
#include <ostream>
#include <string>
#include <utility>
#include <vector>

#include "mint/base/status.h"
#include "mint/analysis/cfg.h"
#include "mint/ssa/ssa_function.h"

namespace mint {
constexpr u32 kNoAstNode = ~u32(0);
enum class ControlFlowAstKind { kSequence, kBlock, kIf, kLoop, kSwitch, kEdge, kBreak, kContinue, kGoto, kFallback };
struct AstCondition { u32 block = kNoBlock; SsaId value = kNoValue; };
/// A short-circuit condition. `right` is evaluated only when `left` leaves the result open.
struct AstConditionNode {
    enum class Kind { kLeaf, kAnd, kOr } kind = Kind::kLeaf;
    u32 block = kNoBlock;                         ///< kLeaf: the block whose branch is tested.
    bool negated = false;                         ///< Applies to the leaf or to the whole operation.
    u32 left = kNoAstNode, right = kNoAstNode;    ///< Indices into ControlFlowAst::conditions.
};
struct AstSwitchArm { Address targetAddress = 0; u32 target = kNoBlock, body = kNoAstNode; std::vector<u64> caseValues; };
struct ControlFlowAstNode {
    ControlFlowAstKind kind = ControlFlowAstKind::kSequence;
    u32 block = kNoBlock, from = kNoBlock, target = kNoBlock;
    AstCondition condition;
    u32 shortCircuit = kNoAstNode;     ///< kIf: tested instead of `condition` when present.
    std::vector<u32> children;         ///< kIf: the arm for true, then the arm for false.
    std::vector<AstSwitchArm> arms;
    std::vector<u32> alsoFrom;         ///< kEdge: other blocks whose edge makes the same copies.
    bool copyFree = false;             ///< kEdge: known to make no copies.
    bool ends = false;                 ///< kBlock: control never continues past the block.
    bool statementFree = false;        ///< kBlock: known to render nothing but its branch.
    bool headTest = false;             ///< kLoop: `while (condition)` instead of `while (true)`.
    bool postTest = false;             ///< kLoop: `do ... while (condition)`.
    bool indexedSwitch = false;
    bool openEnded = false;  ///< Nothing proves that the index has only the values of the arms.
};
struct ControlFlowAst {
    u32 root = kNoAstNode;
    std::vector<ControlFlowAstNode> nodes;
    std::vector<AstConditionNode> conditions;
    /// Every original block owns exactly one kBlock, or is a later operand of the
    /// short-circuit kIf named here.
    std::vector<u32> blockOwner;
    std::vector<std::pair<u32, u32>> conditionEdges;  ///< Edges between operands of one condition.
    std::vector<std::string> diagnostics;
    bool structured = false;
    bool budgetExhausted = false;
    size_t ifCount = 0, loopCount = 0, switchCount = 0;
    size_t gotoCount = 0, irreducibleEdges = 0;
};

/// What the renderer knows about blocks and edges. Without it every block is taken to
/// have statements and every edge to have copies, and nothing is merged.
struct ControlFlowAstFacts {
    std::function<bool(u32)> statementFree;               ///< The block renders nothing but its branch.
    std::function<bool(u32, u32)> copyFree;               ///< The edge renders nothing.
    std::function<bool(u32, u32, u32)> sameCopies;        ///< (a, b, target): both edges copy the same values.
};

// Every block is placed once and every edge is kept once. Placement follows the
// dominator tree: a block entered from one place only is nested there, a join comes
// after the construct that dominates it, and what a loop exits to comes after the
// loop. Each edge then becomes an explicit transfer, and the transfer is dropped or
// written as break/continue only where the text already leads to the same block. A
// region that does not nest, an irreducible loop included, therefore keeps exact
// labels and gotos without affecting the rest of the function.
// Fatal invalid input never changes the output. Resource limits are explicit.
Status buildControlFlowAst(const SsaFunction&, ControlFlowAst* out, const ControlFlowAstFacts& facts = {});

struct ControlFlowAstCallbacks {
    // Emit instructions in original order, except branch/conditional/indirect
    // branch terminators. Keep returns/stores/calls/intrinsics and materialized
    // loads/assignments. The renderer writes the original label first.
    std::function<void(u32)> block;
    std::function<void(u32, u32)> edge; // Existing parallel phi-copy emitter.
    std::function<std::string(u32)> condition; // Original terminator use[0].
    /// The negation of `condition`; without it the renderer writes `!(condition)`.
    std::function<std::string(u32)> inverseCondition;
    std::function<std::string(u32)> indirectTarget;
    std::function<std::string(u32)> label;
    std::function<std::string(SsaId)> value; // Captured table index, when proved.
    // Optional terminal renderer, including a switch's defensive default.
    std::function<void(u32, const std::string&, bool)> unresolved;
    std::function<void(unsigned)> indent; // Optional: nesting of what block/edge write next.
    std::function<bool(u32)> keepLabel;   // Optional: labels needed by something besides a goto.
};

// In an incomplete CFG the only present edge need not be the taken edge.
u32 conditionalSuccessor(const SsaFunction&, const SsaBlock&, const SsaInsn&, bool taken);
/// Both ways of the conditional branch at the end of the block lead to the next one, so its condition decides nothing.
bool decidesNothing(const SsaFunction&, const SsaBlock&, const SsaInsn&);
/// The one block that a computed jump can go to, because its proof names no other or because its operand is
/// that address. It is written like a direct jump. kNoBlock for a choice and for a jump that is not proved.
u32 onlySuccessor(const SsaFunction&, const SsaBlock&, const SsaInsn&);
// Proven table mappings dispatch on the captured index and retain every case,
// including repeated targets. Other indirect flow dispatches on computed target
// addresses. Unmatched values stay unresolved. A label is written only for a block
// that a goto names.
Status emitControlFlowAst(const ControlFlowAst&, std::ostream&, const ControlFlowAstCallbacks&);
std::string controlFlowAstText(const ControlFlowAst&);
}  // namespace mint
