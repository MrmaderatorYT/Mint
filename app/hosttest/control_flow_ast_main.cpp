#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <unistd.h>
#include <vector>

#include "mint/decompile/control_flow_ast.h"
#include "mint/decompile/decompiler.h"
#include "mint/ir/normalize.h"
#include "mint/ir/ir_simplify.h"
#include "mint/ir/registers.h"
#include "mint/session.h"
#include "mint/ssa/ssa_builder.h"

using namespace mint;
namespace {
using Graph = std::vector<std::vector<u32>>;
size_t checks = 0;
std::ostringstream cFixtures;
void require(bool condition, const std::string& message) { ++checks; if (!condition) { std::cerr << "FAIL: " << message << '\n'; std::exit(1); } }
SsaFunction fixture(const Graph& graph, const std::set<u32>& switches = {}) {
    SsaFunction f; f.entry = 0x1000; f.arch = Arch::kAArch64; f.name = "ast_fixture";
    f.blocks.resize(graph.size());
    for (u32 id = 0; id < graph.size(); ++id) {
        auto& block = f.blocks[id]; block.id = id; block.start = 0x1000 + id * 0x20; block.end = block.start + 0x20; block.successors = graph[id]; block.firstInsn = f.insns.size();
        SsaValue marker; marker.storage = Varnode::constant(id + 1, 8); f.values.push_back(marker);
        SsaValue address; address.storage = Varnode::constant(0x5000, 8); f.values.push_back(address);
        SsaInsn store; store.op = MintOp::kStore; store.use[0] = f.values.size() - 1; store.use[1] = f.values.size() - 2; store.block = id; f.insns.push_back(store);
        SsaInsn term; term.block = id; term.address = block.start + 4;
        if (graph[id].empty()) term.op = MintOp::kReturn;
        else if (switches.count(id)) term.op = MintOp::kBranchInd;
        else if (graph[id].size() == 2) term.op = MintOp::kCondBranch;
        else term.op = MintOp::kBranch;
        if (term.op == MintOp::kCondBranch || term.op == MintOp::kBranchInd) { SsaValue condition; condition.def = SsaDef::kEntry; condition.storage = Varnode::temp(id, 8); condition.uses = 1; f.values.push_back(condition); term.use[0] = f.values.size() - 1; }
        f.insns.push_back(term); block.insnCount = 2;
    }
    for (auto& block : f.blocks) for (auto next : block.successors) f.blocks[next].predecessors.push_back(block.id);
    return f;
}
struct Trace { std::vector<u32> blocks; std::vector<std::pair<u32, u32>> edges; bool returned = false; };
struct Runtime {
    const SsaFunction& function;
    std::map<u32, unsigned> visits;
    Trace trace;
    std::function<bool(u32, unsigned)> predicate;
    std::function<unsigned(u32, unsigned)> selector;
    void block(u32 id) { require(trace.blocks.size() < 1000, "execution trace budget"); trace.blocks.push_back(id); ++visits[id]; }
    bool condition(u32 id) { return predicate ? predicate(id, visits[id]) : false; }
    unsigned target(u32 id) { return selector ? selector(id, visits[id]) : 0; }
};
Trace original(const SsaFunction& f, const std::function<bool(u32, unsigned)>& predicate, const std::function<unsigned(u32, unsigned)>& selector) {
    Runtime runtime{f, {}, {}, predicate, selector}; u32 current = 0;
    for (unsigned step = 0; step < 1000; ++step) {
        runtime.block(current); const auto& block = f.blocks[current]; const auto op = f.insns[block.firstInsn + block.insnCount - 1].op;
        if (op == MintOp::kReturn) { runtime.trace.returned = true; return runtime.trace; }
        u32 next = kNoBlock;
        if (op == MintOp::kCondBranch) next = block.successors[runtime.condition(current) ? 0 : 1];
        else if (op == MintOp::kBranchInd) {
            const auto index = runtime.target(current);const auto& term=f.insns[block.firstInsn+block.insnCount-1];
            if(term.switchCases.empty()){if (index >= block.successors.size()) return runtime.trace;next=block.successors[index];}
            else {const auto label=std::find_if(term.switchCases.begin(),term.switchCases.end(),[&](const auto& arm){return arm.value==index;});if(label==term.switchCases.end())return runtime.trace;for(auto target:block.successors)if(f.blocks[target].start==label->target)next=target;}
        }
        else if (!block.successors.empty()) next = block.successors.front();
        if (next == kNoBlock) return runtime.trace; runtime.trace.edges.emplace_back(current, next); current = next;
    }
    require(false, "original test CFG must terminate"); return {};
}
struct Flow { enum Kind { None, Go, Continue, Break, Return } kind = None; u32 target = kNoBlock; };
/// Whether the subtree holds the block, and so its label.
bool holds(const ControlFlowAst& ast, u32 id, u32 block) {
    const auto& node = ast.nodes[id];
    if (node.kind == ControlFlowAstKind::kBlock) return node.block == block;
    return std::any_of(node.children.begin(), node.children.end(), [&](u32 child) { return holds(ast, child, block); }) ||
        std::any_of(node.arms.begin(), node.arms.end(), [&](const auto& arm) { return holds(ast, arm.body, block); });
}
/// Tests operands left to right and stops as `&&` and `||` do. A later operand stands
/// for its whole block and for the edge into it.
bool evaluate(u32 id, u32 head, const ControlFlowAst& ast, Runtime& runtime) {
    const auto& test = ast.conditions[id];
    bool value = false;
    if (test.kind == AstConditionNode::Kind::kLeaf) {
        if (test.block != head) { runtime.trace.edges.emplace_back(runtime.trace.blocks.back(), test.block); runtime.block(test.block); }
        value = runtime.condition(test.block);
    } else {
        value = evaluate(test.left, head, ast, runtime);
        if (value == (test.kind == AstConditionNode::Kind::kAnd)) value = evaluate(test.right, head, ast, runtime);
    }
    return value != test.negated;
}
/// Runs one node. With `seek`, the run starts at that block's label inside the node.
Flow execute(u32 id, const ControlFlowAst& ast, Runtime& runtime, u32 seek = kNoBlock, unsigned depth = 0) {
    require(depth < 300, "AST interpreter depth"); const auto& node = ast.nodes[id];
    switch (node.kind) {
        case ControlFlowAstKind::kBlock: {
            runtime.block(node.block); const auto& block = runtime.function.blocks[node.block];
            if (runtime.function.insns[block.firstInsn + block.insnCount - 1].op == MintOp::kReturn) { runtime.trace.returned = true; return {Flow::Return, kNoBlock}; }
            return {};
        }
        case ControlFlowAstKind::kEdge: {
            const u32 last = runtime.trace.blocks.back();
            require(last == node.from || std::count(node.alsoFrom.begin(), node.alsoFrom.end(), last), "an edge is taken from a block it stands for");
            runtime.trace.edges.emplace_back(last, node.target); return {};
        }
        case ControlFlowAstKind::kIf: {
            if (seek != kNoBlock) return execute(node.children[holds(ast, node.children[0], seek) ? 0 : 1], ast, runtime, seek, depth + 1);
            const bool taken = node.shortCircuit == kNoAstNode ? runtime.condition(node.condition.block) : evaluate(node.shortCircuit, node.condition.block, ast, runtime);
            return execute(node.children[taken ? 0 : 1], ast, runtime, kNoBlock, depth + 1);
        }
        case ControlFlowAstKind::kSwitch: {
            Flow flow{Flow::Go, kNoBlock}; const auto index = seek == kNoBlock ? runtime.target(node.condition.block) : 0;
            for (size_t n = 0; n < node.arms.size(); ++n) {
                const auto& arm = node.arms[n];
                if (seek != kNoBlock ? !holds(ast, arm.body, seek) : node.indexedSwitch ? !std::count(arm.caseValues.begin(), arm.caseValues.end(), index) : n != index) continue;
                flow = execute(arm.body, ast, runtime, seek, depth + 1);
                if (flow.kind == Flow::Break) { require(flow.target == node.target, "break leaves the innermost switch"); return {}; }
                break;
            }
            return flow;
        }
        case ControlFlowAstKind::kGoto: return {Flow::Go, node.target};
        case ControlFlowAstKind::kBreak: return {Flow::Break, node.target};
        case ControlFlowAstKind::kContinue: return {Flow::Continue, node.target};
        case ControlFlowAstKind::kLoop:
            for (unsigned iteration = 0; iteration < 1000; ++iteration) {
                const auto flow = execute(node.children[0], ast, runtime, seek, depth + 1); seek = kNoBlock;
                if (flow.kind == Flow::Break) { require(flow.target == node.target, "break leaves the innermost loop"); return {}; }
                if (flow.kind == Flow::Continue) require(flow.target == node.block, "continue repeats the innermost loop");
                else if (flow.kind != Flow::None) return flow;
            }
            require(false, "test loop must terminate"); return {};
        case ControlFlowAstKind::kSequence: case ControlFlowAstKind::kFallback:
            for (auto child : node.children) {
                if (seek != kNoBlock && !holds(ast, child, seek)) continue;
                const auto flow = execute(child, ast, runtime, seek, depth + 1); seek = kNoBlock;
                if (flow.kind != Flow::None) return flow;
            }
            return {};
    }
    return {};
}
void equivalent(const SsaFunction& f, const ControlFlowAst& ast, std::function<bool(u32, unsigned)> predicate = {}, std::function<unsigned(u32, unsigned)> selector = {}) {
    const auto expected = original(f, predicate, selector); Runtime runtime{f, {}, {}, predicate, selector};
    for (u32 label = kNoBlock;;) {
        const auto flow = execute(ast.root, ast, runtime, label);
        if (flow.kind != Flow::Go || flow.target == kNoBlock) break;
        label = flow.target;
    }
    require(expected.blocks == runtime.trace.blocks, "original block statement/side-effect order preserved");
    require(expected.edges == runtime.trace.edges, "exact executed phi-copy edge order preserved");
    require(expected.returned == runtime.trace.returned, "return/unresolved termination preserved");
}
ControlFlowAst build(const SsaFunction& f, const ControlFlowAstFacts& facts = {}) {
    ControlFlowAst ast; const auto status = buildControlFlowAst(f, &ast, facts); require(status.ok(), "AST build: " + status.message());
    require(ast.blockOwner.size() == f.blocks.size(), "one ownership slot per block");
    std::set<std::pair<u32, u32>> actual, emitted;
    for (const auto& block : f.blocks) for (auto next : block.successors) actual.emplace(block.id, next);
    size_t blocks = 0; for (const auto& node : ast.nodes) { if (node.kind == ControlFlowAstKind::kBlock) ++blocks; if (node.kind == ControlFlowAstKind::kEdge) { require(emitted.emplace(node.from, node.target).second, "no duplicate original edge"); for (u32 from : node.alsoFrom) require(emitted.emplace(from, node.target).second, "no duplicate merged edge"); } }
    for (u32 id = 0; id < f.blocks.size(); ++id) blocks += ast.nodes[ast.blockOwner[id]].kind == ControlFlowAstKind::kIf;
    for (const auto& edge : ast.conditionEdges) { require(emitted.insert(edge).second, "an edge inside a condition is kept once"); }
    require(actual == emitted && blocks == f.blocks.size(), "every original block and edge exactly once"); return ast;
}
std::string render(const ControlFlowAst& ast) {
    std::ostringstream out; ControlFlowAstCallbacks cb;
    cb.block = [&](u32 id) { out << "    side_effect(" << id << ");\n"; };
    cb.edge = [&](u32 from, u32 target) { out << "    edge_copies(" << from << ',' << target << ");\n"; };
    cb.condition = [](u32 id) { return "condition_" + std::to_string(id); };
    cb.indirectTarget = [](u32 id) { return "target_" + std::to_string(id); };
    cb.label = [](u32 id) { return "L" + std::to_string(id); };
    cb.value = [](SsaId id) { return "index_value_" + std::to_string(id); };
    const auto status = emitControlFlowAst(ast, out, cb); require(status.ok(), "AST rendering: " + status.message()); return out.str();
}
size_t occurrences(const std::string& text,const std::string& needle){size_t count=0,at=0;while((at=text.find(needle,at))!=std::string::npos){++count;at+=needle.size();}return count;}
void indexedSwitches(){
    auto indexed=[](SsaFunction* f){
        auto& term=f->insns[f->blocks[0].firstInsn+f->blocks[0].insnCount-1];
        SsaValue index;index.def=SsaDef::kEntry;index.storage=Varnode::reg(arm64::kXn(0),8);index.uses=1;
        f->values.push_back(index);term.use[1]=f->values.size()-1;
        term.switchCases={{0,f->blocks[1].start},{1,f->blocks[2].start},{2,f->blocks[1].start}};
    };
    auto f=fixture({{1,2},{3},{3},{}},{0});indexed(&f);const auto ast=build(f);
    require(ast.structured&&ast.switchCount==1,"indexed switch structures unique targets despite duplicate case targets");
    const auto node=std::find_if(ast.nodes.begin(),ast.nodes.end(),[](const auto& n){return n.indexedSwitch;});
    require(node!=ast.nodes.end()&&node->arms.size()==2&&node->condition.value==f.insns[1].use[1]&&node->condition.value!=f.insns[1].use[0],"indexed AST uses exact selector rather than computed branch address");
    for(unsigned choice:{0u,1u,2u,99u})equivalent(f,ast,{},[=](u32,unsigned){return choice;});
    const auto text=render(ast);
    require(text.find("switch ((uint64_t)(index_value_")!=std::string::npos&&text.find("computed target addresses")==std::string::npos,"indexed renderer selects captured SSA value");
    require(text.find("case 0ULL:\n")<text.find("case 2ULL:\n")&&text.find("case 2ULL:\n")<text.find("edge_copies(0,1)"),"duplicate target labels share one arm body");
    require(occurrences(text,"edge_copies(0,1)")==1&&occurrences(text,"edge_copies(0,2)")==1&&occurrences(text,"side_effect(1)")==1,"duplicate labels never duplicate edge copies or target side effects");
    require(text.find("goto unresolved_indirect;")!=std::string::npos,"unmatched table indices remain unresolved");
    auto open=f;open.insns[1].openEnded=true;auto openText=render(build(open));
    require(openText.find("/* table indices, not a proven list */")!=std::string::npos&&openText.find("proven table indices")==std::string::npos,"a list without a proof is not called proven");
    openText.replace(openText.find("table indices, not a proven list"),32,"proven table indices");require(openText==text,"a list without a proof has the same cases");
    auto malformed=f;malformed.insns[1].switchCases[2].value=0;ControlFlowAst sentinel;sentinel.ifCount=99;
    require(!buildControlFlowAst(malformed,&sentinel).ok()&&sentinel.ifCount==99,"duplicate case value rejected without changing AST output");
    malformed=f;malformed.insns[1].switchCases[2].target=0x7777;
    require(!buildControlFlowAst(malformed,&sentinel).ok(),"case mapping outside original CFG rejected");
    malformed=f;malformed.insns[1].use[1]=kNoValue;
    require(!buildControlFlowAst(malformed,&sentinel).ok(),"missing captured index is never guessed");
    auto shared=fixture({{1,2},{2,3},{1,3},{}},{0});indexed(&shared);const auto fallback=build(shared);
    require(fallback.structured&&fallback.irreducibleEdges==1&&render(fallback).find("case 2ULL:")!=std::string::npos,"a switch into an irreducible cycle retains the proven index-to-target mapping");
    for(unsigned choice:{0u,1u,2u})equivalent(shared,fallback,[](u32,unsigned visit){return visit<2;},[=](u32,unsigned){return choice;});
    shared.insns[1].switchCases.clear();shared.insns[1].use[1]=kNoValue;const auto originalTarget=render(build(shared));
    require(originalTarget.find("switch ((uintptr_t)(target_0))")!=std::string::npos&&originalTarget.find("index_value_")==std::string::npos,"unproven labelled dispatch uses original computed branch target");

    IrFunction ir;ir.arch=Arch::kX86_64;ir.entry=0x1000;ir.name="indexed_phi_capture";ir.tempCount=1;ir.blocks.resize(4);
    const Graph graph={{1,2},{3},{3},{}};
    for(u32 id=0;id<4;++id){
        auto& block=ir.blocks[id];block.id=id;block.start=0x1000+id*0x20;block.end=block.start+0x20;block.firstInsn=ir.insns.size();block.successors=graph[id];
        auto add=[&](MintOp op,Varnode dest={},Varnode a={},Varnode b={}){IrInsn insn;insn.op=op;insn.dest=dest;insn.a=a;insn.b=b;insn.address=block.start+4*block.insnCount;ir.insns.push_back(insn);++block.insnCount;};
        if(!id){
            add(MintOp::kCopy,Varnode::temp(0,4),Varnode::reg(x86::kRdi,4));
            add(MintOp::kCopy,Varnode::reg(x86::kRdi,8),Varnode::reg(x86::kRsi,8));
            add(MintOp::kBranchInd,{},Varnode::reg(x86::kRdi,8),Varnode::temp(0,4));
            ir.insns.back().switchCases={{0,0x1020},{1,0x1040},{2,0x1020}};
        }else if(id<3){add(MintOp::kCopy,Varnode::reg(x86::kRax,8),Varnode::constant(id,8));add(MintOp::kBranch,{},Varnode::constant(0x1060,8));}
        else add(MintOp::kReturn,{},Varnode::constant(0x4000,8));
    }
    for(const auto& block:ir.blocks)for(auto next:block.successors)ir.blocks[next].predecessors.push_back(block.id);
    require(ir.verify().empty(),"captured narrow index IR verifies before normalization");normalizeRegisterAccesses(&ir);require(ir.verify().empty(),"captured narrow index normalizes with its mapping intact");
    require(simplifyIr(&ir).ok()&&ir.verify().empty(),"IR simplification preserves selector capture and case metadata");
    SsaFunction ssa;require(buildSsa(ir,&ssa).ok()&&ssa.verify().empty(),"captured narrow index SSA verifies");
    const auto term=std::find_if(ssa.insns.begin(),ssa.insns.end(),[](const auto& insn){return insn.op==MintOp::kBranchInd;});
    require(term!=ssa.insns.end()&&term->switchCases.size()==3&&term->use[0]!=term->use[1],"SSA aliases retain selector separately from overwritten target register");
    const auto index=term->use[1];require(index<ssa.values.size()&&ssa.values[index].def==SsaDef::kInsn&&ssa.insns[ssa.values[index].defIndex].op==MintOp::kTrunc,"normalized selector capture remains a live narrow SSA use");
    require(std::any_of(ssa.phis.begin(),ssa.phis.end(),[](const auto& phi){return !phi.dead;}),"indexed switch fixture retains a live join phi");
    const auto phiAst=build(ssa);const auto phiText=render(phiAst);
    require(occurrences(phiText,"edge_copies(0,1)")==1&&occurrences(phiText,"edge_copies(0,2)")==1&&occurrences(phiText,"edge_copies(1,3)")==1&&occurrences(phiText,"edge_copies(2,3)")==1,"all switch and join-phi copy edges are emitted exactly once");
    DecompileResult out;require(decompileSsa(ssa,&out).ok()&&out.cSource.find("proven table indices")!=std::string::npos,"captured selector and actual cases reach ordinary C emission");
    cFixtures<<out.cSource<<'\n';
}
void structured() {
    const auto nested = fixture({{4, 1}, {6}, {5}, {5}, {3, 2}, {6}, {}}); const auto nestedAst = build(nested);
    require(nestedAst.structured && nestedAst.ifCount == 2 && !nestedAst.loopCount, "non-contiguous nested if regions");
    for (unsigned choice = 0; choice < 4; ++choice) equivalent(nested, nestedAst, [=](u32 block, unsigned) { return block == 0 ? choice & 1 : choice & 2; });
    const auto nestedText = render(nestedAst); require(nestedText.find("goto L") == std::string::npos && nestedText.find("condition_4") != std::string::npos, "nested if has no unnecessary gotos/merged conditions");

    const auto whileLoop = fixture({{1}, {2, 5}, {3, 4}, {1}, {1}, {}}); const auto whileAst = build(whileLoop);
    require(whileAst.structured && whileAst.loopCount == 1 && whileAst.ifCount == 2, "multi-latch natural loop contains nested if");
    equivalent(whileLoop, whileAst, [](u32 block, unsigned visit) { return block == 1 ? visit <= 3 : visit % 2; });
    const auto loopText = render(whileAst); require(loopText.find("while (true)") < loopText.find("side_effect(1)"), "header side effects inside every loop iteration");
    require(loopText.find("break;") != std::string::npos && loopText.find("goto") == std::string::npos, "loop backedge and exit need no goto");

    const auto nestedLoop = fixture({{1}, {2, 6}, {3, 4}, {2}, {5}, {1}, {}}); const auto nestedLoopAst = build(nestedLoop);
    require(nestedLoopAst.structured && nestedLoopAst.loopCount == 2, "nested natural loop regions");
    equivalent(nestedLoop, nestedLoopAst, [](u32 block, unsigned visit) { return block == 1 ? visit <= 2 : visit % 3 != 0; });

    const auto postLoop = fixture({{1}, {2}, {1, 3}, {}}); const auto postAst = build(postLoop); require(postAst.structured && postAst.loopCount == 1, "post-tested loop preserved as explicit loop AST");
    equivalent(postLoop, postAst, [](u32, unsigned visit) { return visit < 4; });

    const auto self = fixture({{0, 1}, {}}); const auto selfAst = build(self); require(selfAst.structured && selfAst.loopCount == 1, "single-block loop"); equivalent(self, selfAst, [](u32, unsigned visit) { return visit < 4; });

    const auto dispatch = fixture({{3, 1, 2}, {4}, {4}, {4}, {}}, {0}); const auto dispatchAst = build(dispatch);
    require(dispatchAst.structured && dispatchAst.switchCount == 1, "computed-target switch AST"); for (unsigned choice = 0; choice < 4; ++choice) equivalent(dispatch, dispatchAst, {}, [=](u32, unsigned) { return choice; });
    const auto switchText = render(dispatchAst); require(switchText.find("switch ((uintptr_t)(target_0))") != std::string::npos && switchText.find("case 0x1060ULL") != std::string::npos && switchText.find("goto unresolved_indirect") != std::string::npos, "switch cases use actual target addresses and preserve unknown flow");

    const auto switchLoop = fixture({{1}, {2, 5}, {3, 5, 4}, {1}, {1}, {}}, {2}); const auto switchLoopAst = build(switchLoop);
    require(switchLoopAst.structured && switchLoopAst.loopCount == 1 && switchLoopAst.switchCount == 1, "switch nested in loop");
    for (unsigned choice = 0; choice < 3; ++choice) equivalent(switchLoop, switchLoopAst, [](u32, unsigned visit) { return visit < 4; }, [=](u32, unsigned) { return choice; });
    require(render(switchLoopAst).find("goto L5;") != std::string::npos, "loop exit nested in switch does not become wrong switch break");
    const auto indirectExit = fixture({{1}, {2, 6}, {3, 4, 5}, {1}, {6}, {1}, {}}, {2});
    const auto indirectExitAst = build(indirectExit); require(indirectExitAst.structured && indirectExitAst.gotoCount == 1, "a switch case that leaves the loop needs the only goto");
    for (unsigned choice = 0; choice < 3; ++choice) equivalent(indirectExit, indirectExitAst, [](u32, unsigned visit) { return visit < 4; }, [=](u32, unsigned) { return choice; });
}
void fallbacks() {
    const auto irreducible = fixture({{1, 2}, {2, 3}, {1, 3}, {}}); const auto ast = build(irreducible);
    require(ast.structured && ast.irreducibleEdges == 1 && ast.gotoCount && !ast.diagnostics.empty(), "a two-entry cycle keeps its edges as gotos and says so");
    equivalent(irreducible, ast, [](u32 block, unsigned visit) { return block == 0 || visit < 3; }); require(render(ast).find("goto L") != std::string::npos, "an irreducible edge is written as a goto");
    const auto exits = fixture({{1}, {2, 4}, {1, 3}, {}, {}}); const auto exitsAst = build(exits); require(exitsAst.structured && !exitsAst.gotoCount && render(exitsAst).find("goto") == std::string::npos, "a loop with two exits needs no goto");
    equivalent(exits, exitsAst, [](u32 block, unsigned visit) { return block == 1 || visit < 2; });
    const auto unreachable = fixture({{}, {}}); const auto unreachableAst = build(unreachable); require(unreachableAst.structured && !unreachableAst.diagnostics.empty() && unreachableAst.blockOwner.size() == 2, "unreachable original blocks retained"); equivalent(unreachable, unreachableAst);
    auto malformed = fixture({{1}, {}}); malformed.blocks[0].successors = {17}; ControlFlowAst sentinel; sentinel.ifCount = 99;
    require(!buildControlFlowAst(malformed, &sentinel).ok() && sentinel.ifCount == 99, "invalid CFG leaves output untouched");
    malformed = fixture({{1}, {}}); malformed.blocks[1].firstInsn = malformed.blocks[0].firstInsn; require(!buildControlFlowAst(malformed, &sentinel).ok(), "overlapping instruction ownership rejected");
    malformed = fixture({{1, 2}, {}, {}}); malformed.insns[1].use[0] = kNoValue; require(!buildControlFlowAst(malformed, &sentinel).ok(), "missing condition is never guessed");
    auto corrupt = ast; corrupt.nodes[corrupt.root].children.push_back(corrupt.root); std::ostringstream unchanged; unchanged << "sentinel"; ControlFlowAstCallbacks callbacks;
    callbacks.block = [](u32) {}; callbacks.edge = [](u32, u32) {}; callbacks.condition = callbacks.indirectTarget = callbacks.label = [](u32) { return "x"; };
    require(!emitControlFlowAst(corrupt, unchanged, callbacks).ok() && unchanged.str() == "sentinel", "cyclic AST rejected before any output/callback");
    const auto text = controlFlowAstText(ast); require(text.find("note: 1 edge(s) enter a loop past its head") != std::string::npos && text.find("from=") != std::string::npos, "AST diagnostic rendering");
    SsaFunction enormous; enormous.blocks.resize(4097); require(buildControlFlowAst(enormous, &sentinel).code() == ErrorCode::kTooLarge, "block resource cap");
}
/// Facts under which blocks 1.. have no statements and no edge copies anything.
ControlFlowAstFacts bare(std::set<u32> withStatements = {}) {
    ControlFlowAstFacts facts;
    facts.statementFree = [=](u32 block) { return !withStatements.count(block); };
    facts.copyFree = [](u32, u32) { return true; };
    facts.sameCopies = [](u32, u32, u32) { return true; };
    return facts;
}
void shapes() {
    const auto all = [](const SsaFunction& f, const ControlFlowAst& ast) {
        for (unsigned bits = 0; bits < 64; ++bits) equivalent(f, ast, [=](u32 block, unsigned visit) { return visit < 4 && (bits >> (block % 6)) & 1; }, [=](u32, unsigned) { return bits % 3; });
    };
    // if (0 && 1 && 2) 3; else 4; 5.
    const auto conjunction = fixture({{1, 4}, {2, 4}, {3, 4}, {5}, {5}, {}}); const auto both = build(conjunction, bare({0, 3, 4, 5}));
    auto text = render(both); all(conjunction, both);
    require(both.ifCount == 1 && both.conditionEdges.size() == 2 && text.find("(condition_0) && ((condition_1) && (condition_2))") != std::string::npos && text.find("goto") == std::string::npos, "three tests form one conjunction");
    // if (0 || 1) 2; 3. The second operand is not skipped when the first is false.
    const auto disjunction = fixture({{2, 1}, {2, 3}, {3}, {}}); const auto either = build(disjunction, bare({0, 2, 3}));
    text = render(either); all(disjunction, either);
    require(either.ifCount == 1 && text.find("if ((condition_0) || (condition_1)) {") != std::string::npos && text.find("goto") == std::string::npos, "a disjunction has one arm");
    const auto separate = build(disjunction, bare({0, 1, 2, 3})); all(disjunction, separate);
    require(separate.ifCount == 2 && separate.conditionEdges.empty(), "a test with statements before it is never merged");
    auto differs = bare({0, 2, 3}); differs.sameCopies = [](u32, u32, u32) { return false; };
    require(build(disjunction, differs).ifCount == 2, "edges that copy different values are never merged");
    const auto entered = fixture({{2, 1}, {2, 3}, {1, 3}, {}});
    require(build(entered, bare({0, 2, 3})).ifCount == 3, "a test entered from elsewhere is never merged");

    const auto whileLoop = fixture({{1}, {2, 3}, {1}, {}}); const auto whileAst = build(whileLoop, bare({0, 2, 3})); all(whileLoop, whileAst);
    require(render(whileAst).find("while (condition_1) {") != std::string::npos, "a test without statements heads the loop");
    const auto doLoop = fixture({{1}, {1, 2}, {}}); const auto doAst = build(doLoop, bare({0, 1, 2})); all(doLoop, doAst);
    text = render(doAst); require(text.find("do {") != std::string::npos && text.find("} while (condition_1);") != std::string::npos, "a test at the end closes the loop");

    // A loop left by a return in its body, by its test and by a break to the same place.
    const auto search = fixture({{1}, {2, 6}, {3, 4}, {}, {6, 5}, {1}, {}}); const auto searchAst = build(search); all(search, searchAst);
    text = render(searchAst); require(searchAst.structured && !searchAst.gotoCount && occurrences(text, "break;") == 2, "early return, break and loop test together");
    // Cases 1 and 2 share block 4 before the common end 5.
    const auto tail = fixture({{1, 2, 3}, {4}, {4}, {5}, {5}, {}}, {0}); const auto tailAst = build(tail); all(tail, tailAst);
    require(tailAst.structured && tailAst.gotoCount == 1, "a shared case tail is written once and reached by one goto");
    // The end of an inner loop repeats the outer one.
    const auto outer = fixture({{1}, {2, 5}, {3, 1}, {4, 2}, {5}, {}}); const auto outerAst = build(outer); all(outer, outerAst);
    require(outerAst.structured && outerAst.loopCount == 2 && outerAst.gotoCount <= 1, "nested loops with an exit through both");
    // The cycle 2-3 has two entries. The loop around block 5 keeps its form.
    const auto partly = fixture({{1, 5}, {2, 3}, {3}, {2, 5}, {}, {5, 4}}); const auto partlyAst = build(partly); all(partly, partlyAst);
    require(partlyAst.structured && partlyAst.irreducibleEdges == 1 && partlyAst.loopCount == 1, "an irreducible region does not undo the loop beside it");
    // Block 4 has no predecessor and rejoins the loop, as a handler does.
    const auto rejoin = fixture({{1}, {2, 3}, {1}, {}, {2}}); const auto rejoinAst = build(rejoin); all(rejoin, rejoinAst);
    require(rejoinAst.loopCount == 1 && rejoinAst.gotoCount == 1 && !rejoinAst.irreducibleEdges, "a detached block that rejoins a loop leaves the loop intact");

    // Deep nesting is cut with gotos, not by giving the function up.
    Graph ladder; for (u32 n = 0; n < 299; ++n) ladder.push_back({n + 1, 300}); ladder.push_back({300}); ladder.push_back({});
    const auto deep = fixture(ladder); const auto deepAst = build(deep);
    require(deepAst.structured && !deepAst.budgetExhausted, "300 nested tests stay structured");
    for (unsigned stop : {0u, 47u, 48u, 49u, 298u, 400u}) equivalent(deep, deepAst, [=](u32 block, unsigned) { return block != stop; });
}

/// Random graphs, irreducible ones included, as C whose trace must equal a direct walk.
/// Statement-free tests, edges without copies and edges with equal copies are all marked,
/// so every rewriting the emitter may do takes part.
void randomGraphs(std::ostream& out, unsigned functions) {
    u64 state = 0x9e3779b97f4a7c15ULL;
    const auto random = [&](u32 limit) { state ^= state << 13; state ^= state >> 7; state ^= state << 17; return static_cast<u32>((state >> 20) % limit); };
    const auto mix = [](u32 a, u32 b, u32 c) { u32 h = a * 2654435761u + b * 40503u + c * 2246822519u; h ^= h >> 15; h *= 2246822519u; return h ^ h >> 13; };
    constexpr u32 kEvents = 120;
    out << "#include <setjmp.h>\n#include <stdbool.h>\n#include <stdint.h>\n#include <stdio.h>\nstatic jmp_buf end; static int failed; static uint32_t seed, count, hash, visits[64];\n"
           "static uint32_t mix(uint32_t a, uint32_t b, uint32_t c) { uint32_t h = a * 2654435761u + b * 40503u + c * 2246822519u; h ^= h >> 15; h *= 2246822519u; return h ^ h >> 13; }\n"
           "static void event(uint32_t kind, uint32_t value) { hash = mix(hash, kind, value); if (++count == " << kEvents << ") longjmp(end, 1); }\n"
           "static uint32_t choose(uint32_t block) { event(2, block); return mix(seed, block, visits[block]++); }\n"
           "static void check(unsigned id, void (*run)(void), uint32_t s, uint32_t h, uint32_t n) { seed = s; count = hash = 0; for (int i = 0; i < 64; ++i) visits[i] = 0;\n"
           "    if (!setjmp(end)) run(); if (hash != h || count != n) { printf(\"graph %u seed %u: trace differs\\n\", id, s); failed = 1; } }\n";
    std::ostringstream calls; size_t gotos = 0, merged = 0, irreducible = 0, loops = 0;
    for (unsigned id = 0; id < functions; ++id) {
        const u32 size = 2 + random(id % 10 == 0 ? 40 : 14); Graph graph(size); std::set<u32> switches;
        for (u32 n = 0; n < size; ++n) {
            const u32 kind = random(10), wanted = kind == 0 ? 0 : kind < 3 ? 1 : kind < 9 ? 2 : 3;
            for (u32 k = 0; k < wanted; ++k) {
                // Mostly forward and near, as compiled code is.
                const u32 next = random(5) ? std::min(size - 1, n + 1 + random(4)) : random(size);
                if (!std::count(graph[n].begin(), graph[n].end(), next)) graph[n].push_back(next);
            }
            if (graph[n].size() == 3) switches.insert(n);
        }
        auto f = fixture(graph, switches);
        std::set<u32> indexed;
        for (u32 n : switches) if (random(2)) {
            auto& term = f.insns[f.blocks[n].firstInsn + 1]; SsaValue index; index.def = SsaDef::kEntry; index.storage = Varnode::temp(900 + n, 8); index.uses = 1;
            f.values.push_back(index); term.use[1] = f.values.size() - 1; indexed.insert(n);
            for (u32 k = 0; k < 4; ++k) term.switchCases.push_back({k, f.blocks[graph[n][k % 3]].start});
        }
        const auto copies = [&](u32 from, u32 target) { const u32 value = mix(id, from, target) % 8; return value < 5 ? 0u : value < 7 ? 1u : 2u; };
        const auto isFree = [&](u32 block) { return graph[block].size() == 2 && mix(id, block, 77) % 4 != 0; };
        ControlFlowAstFacts facts;
        facts.statementFree = isFree;
        facts.copyFree = [&](u32 from, u32 target) { return copies(from, target) == 0; };
        facts.sameCopies = [&](u32 a, u32 b, u32 target) { return copies(a, target) == copies(b, target); };
        const auto ast = build(f, facts);
        require(ast.structured, "every random graph is structured");
        gotos += ast.gotoCount; merged += ast.conditionEdges.size(); irreducible += ast.irreducibleEdges != 0; loops += ast.loopCount;
        ControlFlowAstCallbacks cb;
        cb.block = [&](u32 block) { if (isFree(block)) return; out << "    event(1, " << block << ");\n"; if (graph[block].empty()) out << "    return;\n"; };
        cb.edge = [&](u32 from, u32 target) { out << "    event(3, " << copies(from, target) * 64 + target << ");\n"; };
        cb.condition = [&](u32 block) { return "choose(" + std::to_string(block) + ") & 1"; };
        cb.indirectTarget = [&](u32 block) {
            std::string text = "(const uintptr_t[]){"; for (u32 next : graph[block]) text += std::to_string(f.blocks[next].start) + ",";
            return text + "}[choose(" + std::to_string(block) + ") % 3]";
        };
        cb.value = [&](SsaId value) { for (u32 n : indexed) if (f.insns[f.blocks[n].firstInsn + 1].use[1] == value) return "choose(" + std::to_string(n) + ") % 4"; return std::string("bad"); };
        cb.label = [](u32 block) { return "L" + std::to_string(block); };
        out << "static void g" << id << "(void) {\n";
        const auto unresolved = [&](u32, const std::string& indent, bool) { out << indent << "event(9, 9);\n"; };
        cb.unresolved = unresolved;
        require(emitControlFlowAst(ast, out, cb).ok(), "random graph rendered"); out << "}\n";
        for (u32 seed = 1; seed <= 6; ++seed) {
            u32 hash = 0, count = 0; std::vector<u32> visits(size, 0); bool stopped = false;
            const auto event = [&](u32 kind, u32 value) { if (stopped) return; hash = mix(hash, kind, value); stopped = ++count == kEvents; };
            for (u32 at = 0; !stopped;) {
                if (!isFree(at)) event(1, at);
                if (graph[at].empty() || stopped) break;
                u32 next = graph[at][0];
                if (graph[at].size() > 1) {
                    event(2, at); const u32 value = mix(seed, at, visits[at]++);
                    next = graph[at].size() == 2 ? graph[at][value & 1 ? 0 : 1] : graph[at][indexed.count(at) ? value % 4 % 3 : value % 3];
                }
                if (copies(at, next)) event(3, copies(at, next) * 64 + next);
                at = next;
            }
            calls << "    check(" << id << ", g" << id << ", " << seed << "u, " << hash << "u, " << count << "u);\n";
        }
    }
    out << "int main(void) {\n" << calls.str() << "    return failed;\n}\n";
    std::cout << functions << " random graphs: " << merged << " merged tests, " << loops << " loops, " << irreducible << " with irreducible regions, " << gotos << " gotos\n";
    require(merged > functions / 20 && irreducible > functions / 20 && loops > functions / 4 && gotos, "random graphs cover merged tests, loops and irreducible regions");
}
void native(Arch arch) {
    const Graph graphs[] = {{{4, 1}, {6}, {5}, {5}, {3, 2}, {6}, {}}, {{1}, {2, 5}, {3, 4}, {1}, {1}, {}}, {{3, 1, 2}, {4}, {4}, {4}, {}}};
    for (unsigned shape = 0; shape < 3; ++shape) {
        IrFunction ir; ir.arch = arch; ir.entry = 0x1000; ir.name = "native_ast_" + std::to_string(static_cast<unsigned>(arch)) + "_" + std::to_string(shape); ir.blocks.resize(graphs[shape].size()); u64 temporary = 0;
        const auto result = Varnode::reg(arch == Arch::kAArch64 ? arm64::kXn(0) : x86::kRax, 8);
        for (u32 id = 0; id < ir.blocks.size(); ++id) {
            auto& block = ir.blocks[id]; block.id = id; block.start = 0x1000 + id * 0x20; block.end = block.start + 0x20; block.successors = graphs[shape][id]; block.firstInsn = ir.insns.size();
            auto add = [&](MintOp op, Varnode dest = Varnode::invalid(), Varnode a = Varnode::invalid(), Varnode b = Varnode::invalid()) { IrInsn value; value.op = op; value.dest = dest; value.a = a; value.b = b; value.address = block.start + block.insnCount * 4; ir.insns.push_back(value); ++block.insnCount; };
            if (!id) add(MintOp::kCopy, result, Varnode::constant(1, 8));
            else if (block.successors.size() == 1) add(MintOp::kAdd, result, result, Varnode::constant(id + 1, 8));
            add(MintOp::kStore, Varnode::invalid(), Varnode::constant(0x5000, 8), Varnode::constant(id + 1, 8));
            if (block.successors.empty()) { add(MintOp::kStore, Varnode::invalid(), Varnode::constant(0x7000, 8), result); add(MintOp::kReturn, Varnode::invalid(), arch == Arch::kAArch64 ? Varnode::reg(arm64::kXn(30), 8) : Varnode::constant(0x4000, 8)); }
            else if (shape == 2 && id == 0) { auto target = Varnode::temp(temporary++, 8); add(MintOp::kLoad, target, Varnode::constant(0x6000, 8)); add(MintOp::kBranchInd, Varnode::invalid(), target); }
            else if (block.successors.size() == 2) { auto condition = Varnode::temp(temporary++, 1); add(MintOp::kLoad, condition, Varnode::constant(0x6000 + id, 8)); add(MintOp::kCondBranch, Varnode::invalid(), condition, Varnode::constant(0x1000 + block.successors[0] * 0x20, 8)); }
            else add(MintOp::kBranch, Varnode::invalid(), Varnode::constant(0x1000 + block.successors[0] * 0x20, 8));
        }
        ir.tempCount = temporary; for (const auto& block : ir.blocks) for (auto next : block.successors) ir.blocks[next].predecessors.push_back(block.id);
        require(ir.verify().empty(), "native IR fixture verifies"); normalizeRegisterAccesses(&ir); SsaFunction ssa; SsaBuildStats stats; const auto status = buildSsa(ir, &ssa, &stats);
        require(status.ok() && ssa.verify().empty(), "native SSA fixture verifies: " + status.message()); const auto ast = build(ssa); require(ast.structured, "native SSA nested if/loop/switch structured");
        require(std::any_of(ssa.phis.begin(), ssa.phis.end(), [](const SsaPhi& phi) { return !phi.dead; }), "native fixture retains live loop/join phi values");
        DecompileResult decompiled; require(decompileSsa(ssa, &decompiled).ok() && !decompiled.cSource.empty(), "native SSA goes through decompiler");
        cFixtures << decompiled.cSource << '\n';
    }
}
IrFunction singleBlock(Arch arch, const std::string& name) {
    IrFunction ir; ir.arch = arch; ir.entry = 0x1000; ir.name = name;
    IrBlock block; block.id = 0; block.start = 0x1000; block.end = 0x2000; ir.blocks.push_back(block); return ir;
}
void instruction(IrFunction& ir, MintOp op, Varnode dest = Varnode::invalid(), Varnode a = Varnode::invalid(), Varnode b = Varnode::invalid()) {
    IrInsn insn; insn.op = op; insn.dest = dest; insn.a = a; insn.b = b; insn.address = 0x1000 + ir.insns.size() * 4; ir.insns.push_back(insn); ++ir.blocks[0].insnCount;
}
void decompileReport() {
    DecompileReport capped;
    for (unsigned i = 0; i < 32; ++i)
        capped.note(DecompileStatus::kPartial, "partial reason " + std::to_string(i));
    capped.noteFailure(Status::error(ErrorCode::kTooLarge, "stronger reason"), "decompiler");
    require(capped.diagnostics.size() == 32 && capped.status == DecompileStatus::kBudgetExhausted &&
            capped.text().find("budget-exhausted: decompiler: too-large: stronger reason") != std::string::npos,
            "the diagnostic cap preserves the reason for an escalated outcome");

    auto ir = singleBlock(Arch::kAArch64, "partial_transfer");
    ir.blocks[0].end = 0x1004;
    instruction(ir, MintOp::kBranchInd, {}, Varnode::reg(arm64::kXn(0), 8));
    DecompileResult result;
    require(decompileIr(ir, &result).ok(), "decompile unresolved transfer");
    require(result.report.status == DecompileStatus::kPartial, "unresolved transfer produces partial status");
    require(std::any_of(result.report.diagnostics.begin(), result.report.diagnostics.end(), [](const auto& item) {
        return item.address == 0x1000 && item.analysis == "cfg" && item.action == DecompileAction::kInspectCfg;
    }), "unresolved transfer names its stage, address and safe action");
    require(result.cSource.find("return 0;") == std::string::npos &&
            result.cSource.find("transfer target") != std::string::npos &&
            result.cSource.find("__builtin_trap();") != std::string::npos,
            "computed target remains visible and never returns a fabricated value");

    ir = singleBlock(Arch::kAArch64, "defined_zero");
    ir.blocks[0].end = 0x1008;
    instruction(ir, MintOp::kCopy, Varnode::reg(arm64::kXn(0), 8), Varnode::constant(0, 8));
    instruction(ir, MintOp::kReturn, {}, Varnode::reg(arm64::kXn(30), 8));
    require(decompileIr(ir, &result).ok() && result.report.status == DecompileStatus::kComplete &&
            result.cSource.find("return 0x0;") != std::string::npos,
            "real return zero survives complete decompilation");
    result.report.sourcePrefixBytes = 10;
    result.report.cSource = "/* tag */\n" + result.cSource;
    std::string anchors;
    const auto displayed = result.report.text(&anchors);
    const auto returnAt = displayed.find("return 0x0;");
    const auto returnLine = static_cast<size_t>(std::count(displayed.begin(), displayed.begin() + returnAt, '\n'));
    std::istringstream rows(anchors);
    std::string row;
    bool exact = false, whole = false;
    while (std::getline(rows, row)) {
        std::istringstream fields(row);
        size_t first, last;
        Address start, end;
        std::string kind;
        require(bool(fields >> first >> last >> std::hex >> start >> end), "source map row is well formed");
        fields >> kind;
        require(first <= returnLine && returnLine <= last, "source range matches the displayed line after headers");
        if (kind.empty()) { require(first == last && start == 0x1004 && end == 0x1008, "the return line names its own instruction"); exact = true; }
        else { require(kind == "block" && start == 0x1000 && end == 0x1008, "the block row carries the machine block range"); whole = true; }
    }
    require(exact && whole, "a folded return has an exact row and a block row");

    // If only the fallthrough was recovered, the taken path must still stop.
    ir = singleBlock(Arch::kAArch64, "partial_conditional");
    ir.blocks[0].end = 0x1008;
    ir.tempCount = 1;
    const auto condition = Varnode::temp(0, 1);
    instruction(ir, MintOp::kEqual, condition, Varnode::reg(arm64::kXn(0), 8),
                Varnode::constant(0, 8));
    instruction(ir, MintOp::kCondBranch, {}, condition, Varnode::constant(0x2000, 8));
    ir.blocks[0].successors = {1};
    IrBlock fall;
    fall.id = 1;
    fall.start = 0x1008;
    fall.end = 0x100c;
    fall.firstInsn = 2;
    fall.insnCount = 1;
    fall.predecessors = {0};
    ir.blocks.push_back(fall);
    IrInsn ret;
    ret.op = MintOp::kReturn;
    ret.a = Varnode::reg(arm64::kXn(30), 8);
    ret.address = 0x1008;
    ir.insns.push_back(ret);
    require(decompileIr(ir, &result).ok() && result.report.status == DecompileStatus::kPartial,
            "missing taken branch produces partial status");
    const auto stop = result.cSource.find("__builtin_trap();");
    const auto test = result.cSource.find("    if (");
    const auto returned = result.cSource.find("return", stop);
    require(test < stop && returned != std::string::npos && result.cSource.find("}", stop) < returned &&
                result.cSource.find("return") == returned,
            "only the fallthrough goes to the recovered successor");
}

void recount(SsaFunction& function);
void fallbackDiagnostics() {
    auto check = [](const DecompileReport& report, Address address, const char* stage,
                    DecompileAction action, const char* reason) {
        return std::any_of(report.diagnostics.begin(), report.diagnostics.end(), [&](const auto& item) {
            return item.address == address && item.analysis == stage && item.action == action &&
                   item.reason.find(reason) != std::string::npos;
        });
    };
    const auto link = Varnode::reg(arm64::kXn(30), 8);
    auto opaque = singleBlock(Arch::kAArch64, "fallback_opcode");
    instruction(opaque, MintOp::kIntrinsic);
    opaque.insns.back().intrinsicId = 123;
    opaque.intrinsicCount = 1;
    opaque.intrinsicNames[123] = "fixture_opcode";
    instruction(opaque, MintOp::kReturn, {}, link);
    DecompileResult result;
    require(decompileIr(opaque, &result).ok() && result.report.status == DecompileStatus::kPartial &&
            check(result.report, 0x1000, "ir", DecompileAction::kInspectListing, "fixture_opcode"),
            "opaque opcode retains mnemonic, address, lifting stage and listing action");

    UserPrototype declaration;
    require(parseUserPrototype("void(uint64_t value)", &declaration).ok(), "fallback callee prototype");
    const auto prototypes = [&](Address target) { return target == 0x3000 ? declaration : UserPrototype{}; };
    auto argument = singleBlock(Arch::kAArch64, "fallback_argument");
    instruction(argument, MintOp::kCall, {}, Varnode::constant(0x3000, 8));
    instruction(argument, MintOp::kReturn, {}, link);
    require(decompileIr(argument, &result, {}, {}, {}, prototypes).ok() &&
            result.cSource.find("(uint64_t a_x0)") != std::string::npos &&
            result.cSource.find("(uint64_t)(a_x0))") != std::string::npos,
            "a register the callee reads and nobody wrote is the caller's own parameter");
    UserPrototype nothing;
    require(parseUserPrototype("void(void)", &nothing).ok(), "fallback caller prototype");
    require(decompileIr(argument, &result, {}, {}, {}, [&](Address target) { return target == argument.entry ? nothing : prototypes(target); }).ok() &&
            result.report.status == DecompileStatus::kPartial &&
            check(result.report, 0x1000, "abi", DecompileAction::kReviewPrototype, "Call argument 1") &&
            result.cSource.find("op_undefined()") != std::string::npos,
            "an authoritative signature with no reaching value reports the unproven call argument");
    auto after = singleBlock(Arch::kAArch64, "fallback_clobbered");
    instruction(after, MintOp::kCall, {}, Varnode::constant(0x4000, 8));
    instruction(after, MintOp::kCall, {}, Varnode::constant(0x3000, 8));
    instruction(after, MintOp::kReturn, {}, link);
    UserPrototype silent;
    require(parseUserPrototype("void(void)", &silent).ok(), "fallback silent prototype");
    require(decompileIr(after, &result, {}, {}, {}, [&](Address target) { return target == 0x4000 ? silent : prototypes(target); }).ok() &&
            result.report.status == DecompileStatus::kPartial && result.cSource.find("op_undefined()") != std::string::npos,
            "what an earlier call left in the register is not an argument");
    argument = singleBlock(Arch::kAArch64, "bound_argument");
    instruction(argument, MintOp::kCopy, Varnode::reg(arm64::kXn(0), 8), Varnode::constant(42, 8));
    instruction(argument, MintOp::kCall, {}, Varnode::constant(0x3000, 8));
    instruction(argument, MintOp::kReturn, {}, link);
    require(decompileIr(argument, &result, {}, {}, {}, prototypes).ok() &&
            !check(result.report, 0x1004, "abi", DecompileAction::kReviewPrototype, "Call argument 1"),
            "a proven reaching value needs no call-argument fallback");

    auto oversized = fixture(Graph(4097));
    recount(oversized);
    require(decompileSsa(oversized, &result).ok() && result.report.status == DecompileStatus::kBudgetExhausted &&
            check(result.report, oversized.entry, "ast", DecompileAction::kUseListingOrIr, "Control-flow structuring") &&
            result.report.text().find("action=use-listing-or-ir") != std::string::npos,
            "the AST budget refusal retains its stage, entry and safe action in the rendered report");
}
void identity(Arch arch) {
    auto ir = singleBlock(arch, "identity_" + std::to_string(static_cast<unsigned>(arch)));
    const auto incoming = Varnode::reg(arch == Arch::kAArch64 ? arm64::kXn(0) : x86::kRdi, 8);
    const auto result = Varnode::reg(arch == Arch::kAArch64 ? arm64::kXn(0) : x86::kRax, 8);
    instruction(ir, MintOp::kCopy, result, incoming);
    instruction(ir, MintOp::kReturn, Varnode::invalid(), arch == Arch::kAArch64 ? Varnode::reg(arm64::kXn(30), 8) : Varnode::constant(0x4000, 8));
    UserPrototype prototype; require(parseUserPrototype("uint64_t(uint64_t input)", &prototype).ok(), "identity prototype");
    DecompileResult declared, heuristic;
    require(decompileIr(ir, &declared, {}, {}, {}, [&](Address) { return prototype; }).ok(), "declared identity decompilation");
    require(declared.ssa.verify().empty(), "identity canonical return SSA verifies");
    require(declared.cSource.find("return (uint64_t)(input);") != std::string::npos, "authoritative identity returns the entry parameter, not zero");
    require(decompileIr(ir, &heuristic).ok() && heuristic.cSource.find("uint64_t identity_") != std::string::npos &&
            heuristic.cSource.find(arch == Arch::kAArch64 ? "return a_x0;" : "return a_rdi;") != std::string::npos, "what a function copies into the result register is its result");
    auto untouched = singleBlock(arch, "untouched");
    instruction(untouched, MintOp::kStore, {}, Varnode::constant(0x7000, 8), Varnode::constant(1, 8));
    instruction(untouched, MintOp::kReturn, Varnode::invalid(), arch == Arch::kAArch64 ? Varnode::reg(arm64::kXn(30), 8) : Varnode::constant(0x4000, 8));
    require(decompileIr(untouched, &heuristic).ok() && heuristic.cSource.find("void untouched(void)") != std::string::npos, "a result register nobody wrote does not invent a result");
    cFixtures << declared.cSource << '\n';
}
void narrowReturn(Arch arch) {
    auto ir = singleBlock(arch, "narrow_return_" + std::to_string(static_cast<unsigned>(arch)));
    const auto result = Varnode::reg(arch == Arch::kArm32 ? arm32::kRn(0) : riscv::kXn(10), 4);
    const auto link = Varnode::reg(arch == Arch::kArm32 ? arm32::kLr : riscv::kXn(1), 4);
    instruction(ir, MintOp::kCopy, result, Varnode::constant(123, 4)); instruction(ir, MintOp::kReturn, Varnode::invalid(), link);
    DecompileResult out; require(decompileIr(ir, &out).ok() && out.ssa.verify().empty(), "32-bit return SSA verifies");
    require(out.cSource.find("uint32_t narrow_return_") != std::string::npos, "inferred return width respects native32-bit ABI"); cFixtures << out.cSource << '\n';
}
void declaredFields() {
    DataTypeManager types;
    require(types.define("Record=struct{tag:u8;payload:u64@8}").ok(), "declared exact field layout");
    require(types.define("Wire=packed{tag:u8;payload:u64@8}").ok(), "packed layout fixture");
    require(types.define("FloatRecord=struct{tag:u8;payload:f64@8}").ok(), "float layout fixture");
    require(types.define("PointerRecord=struct{tag:u8;payload:u64*@8}").ok(), "pointer layout fixture");
    auto ir = singleBlock(Arch::kAArch64, "typed_fields"); ir.tempCount = 6;
    const auto base = Varnode::reg(arm64::kXn(0), 8), address = Varnode::temp(0, 8), first = Varnode::temp(1, 8), second = Varnode::temp(2, 8);
    instruction(ir, MintOp::kAdd, address, base, Varnode::constant(8, 8));
    instruction(ir, MintOp::kLoad, first, address);
    instruction(ir, MintOp::kStore, Varnode::invalid(), address, Varnode::constant(42, 8));
    instruction(ir, MintOp::kLoad, second, address);
    instruction(ir, MintOp::kAdd, base, first, second);
    instruction(ir, MintOp::kReturn, Varnode::invalid(), Varnode::reg(arm64::kXn(30), 8));
    auto decompile = [&](const IrFunction& input, const std::string& name, bool resolver = true) {
        UserPrototype prototype; require(parseUserPrototype("uint64_t(" + name + "* object)", &prototype).ok(), "named pointer prototype");
        DecompileResult out; const auto status = decompileIr(input, &out, {}, {}, {}, [&](Address) { return prototype; },
            resolver ? TypeLayoutResolver([&](const std::string& expression, DataTypeLayout* layout) { return types.resolve(expression, layout); }) : TypeLayoutResolver{});
        require(status.ok() && out.ssa.verify().empty(), "declared field SSA/decompilation: " + status.message()); return out.cSource;
    };
    const auto typed = decompile(ir, "Record"); const auto field = "((Record*)(uintptr_t)object)->payload";
    auto firstLoad = typed.find(field), store = typed.find(field, firstLoad + 1), secondLoad = typed.find(field, store + 1);
    require(firstLoad != std::string::npos && store != std::string::npos && secondLoad != std::string::npos && typed.find(field, secondLoad + 1) == std::string::npos,
            "two materialized exact field loads retain original intervening store order");
    require(decompile(ir, "Record", false).find("->payload") == std::string::npos, "no resolver means no authoritative field binding");
    require(decompile(ir, "Wire").find("->payload") == std::string::npos, "packed fields remain raw rather than guessing alignment");
    require(decompile(ir, "FloatRecord").find("->payload") == std::string::npos, "floating representation fields remain raw");
    require(decompile(ir, "PointerRecord").find("->payload") == std::string::npos, "pointer representation fields remain raw");
    auto mixed = singleBlock(Arch::kAArch64, "mixed_field_widths"); mixed.tempCount = 4;
    instruction(mixed, MintOp::kAdd, address, base, Varnode::constant(8, 8));
    instruction(mixed, MintOp::kLoad, first, address);
    instruction(mixed, MintOp::kLoad, Varnode::temp(2, 4), address);
    instruction(mixed, MintOp::kZeroExt, Varnode::temp(3, 8), Varnode::temp(2, 4));
    instruction(mixed, MintOp::kAdd, base, first, Varnode::temp(3, 8));
    instruction(mixed, MintOp::kReturn, Varnode::invalid(), Varnode::reg(arm64::kXn(30), 8));
    require(decompile(mixed, "Record").find("->payload") == std::string::npos, "all accesses of a shared SSA address must have exact declared width");
    std::string header; require(types.cHeader(&header).ok(), "exact declared C header fixture"); cFixtures << header << typed << '\n';
}
void executableLoop() {
    // The body changes the next header's limit. Hoisting that load would execute
    // three iterations rather than two; live loop and nested-join phis also
    // determine the result and observable payload store.
    const Graph graph = {{1}, {2, 6}, {3, 4}, {5}, {5}, {1}, {}};
    IrFunction ir; ir.arch = Arch::kAArch64; ir.entry = 0x1000; ir.name = "generated_loop_semantics"; ir.blocks.resize(graph.size()); ir.tempCount = 8;
    const auto parameter = Varnode::reg(arm64::kXn(0), 8), count = Varnode::reg(arm64::kXn(1), 8), selected = Varnode::reg(arm64::kXn(2), 8);
    const auto base = Varnode::temp(0, 8), limit = Varnode::temp(1, 8), condition = Varnode::temp(2, 1);
    const auto selectorAddress = Varnode::temp(3, 8), selector = Varnode::temp(4, 8), selectorCondition = Varnode::temp(5, 1), payload = Varnode::temp(6, 8), nextLimit = Varnode::temp(7, 8);
    for (u32 id = 0; id < graph.size(); ++id) {
        auto& block = ir.blocks[id]; block.id = id; block.start = 0x1000 + id * 0x40; block.end = block.start + 0x40; block.firstInsn = ir.insns.size(); block.successors = graph[id];
        auto add = [&](MintOp op, Varnode dest = Varnode::invalid(), Varnode a = Varnode::invalid(), Varnode b = Varnode::invalid()) { IrInsn insn; insn.op = op; insn.dest = dest; insn.a = a; insn.b = b; insn.address = block.start + block.insnCount * 4; ir.insns.push_back(insn); ++block.insnCount; };
        if (!id) { add(MintOp::kCopy, base, parameter); add(MintOp::kCopy, count, Varnode::constant(0, 8)); }
        if (id == 1) { add(MintOp::kLoad, limit, base); add(MintOp::kLessU, condition, count, limit); }
        if (id == 2) { add(MintOp::kAdd, selectorAddress, base, Varnode::constant(8, 8)); add(MintOp::kLoad, selector, selectorAddress); add(MintOp::kNotEqual, selectorCondition, selector, Varnode::constant(0, 8)); }
        if (id == 3 || id == 4) add(MintOp::kAdd, selected, count, Varnode::constant(id == 3 ? 10 : 20, 8));
        if (id == 5) { add(MintOp::kAdd, payload, base, Varnode::constant(16, 8)); add(MintOp::kStore, Varnode::invalid(), payload, selected); add(MintOp::kAdd, count, count, Varnode::constant(1, 8)); add(MintOp::kSub, nextLimit, limit, Varnode::constant(1, 8)); add(MintOp::kStore, Varnode::invalid(), base, nextLimit); }
        if (id == 6) { add(MintOp::kCopy, parameter, count); add(MintOp::kReturn, Varnode::invalid(), Varnode::reg(arm64::kXn(30), 8)); }
        else if (block.successors.size() == 2) add(MintOp::kCondBranch, Varnode::invalid(), id == 1 ? condition : selectorCondition, Varnode::constant(0x1000 + block.successors[0] * 0x40, 8));
        else add(MintOp::kBranch, Varnode::invalid(), Varnode::constant(0x1000 + block.successors[0] * 0x40, 8));
    }
    for (const auto& block : ir.blocks) for (auto next : block.successors) ir.blocks[next].predecessors.push_back(block.id);
    require(ir.verify().empty(), "executable phi/header-load IR verifies");
    UserPrototype prototype; require(parseUserPrototype("uint64_t(uint64_t* memory)", &prototype).ok(), "executable fixture prototype");
    DecompileResult out; require(decompileIr(ir, &out, {}, {}, {}, [&](Address) { return prototype; }).ok() && out.ssa.verify().empty(), "executable phi/header-load SSA verifies");
    require(build(out.ssa).structured && std::count_if(out.ssa.phis.begin(), out.ssa.phis.end(), [](const SsaPhi& phi) { return !phi.dead; }) >= 2, "executable fixture has structured loop and live loop/join phis");
    cFixtures << out.cSource << '\n';
}

/// Six distinguishable outcomes, per analysis and per contract cell.
///
/// The pairs asserted here are the ones that historically collapsed: a budget
/// stop or a cancellation surfacing as "error", an unsupported profile surfacing
/// as a partial result, and a later complete sub-analysis upgrading an earlier
/// partial one into a global "complete".
void completenessStates() {
    CompletenessScope scope;
    scope.analysis = "decompile";
    scope.profile = "elf64-x64";
    scope.cell = "elf64_scalar_decompile";
    scope.contract = "production";

    const auto outcome = [&](ErrorCode code) {
        DecompileReport report;
        report.stampScope(scope);
        report.noteFailure(Status::error(code, "fixture failure"), "decompiler");
        return report;
    };
    const auto token = [](const DecompileReport& report) {
        return std::string(decompileStatusName(report.verdict().state));
    };

    DecompileReport clean;
    clean.stampScope(scope);
    require(token(clean) == "complete" && clean.usable() &&
            clean.verdict().cell == "elf64_scalar_decompile" &&
            clean.verdict().profile == "elf64-x64" &&
            clean.verdict().contract == "production" &&
            clean.verdict().reason == "no limitation recorded" &&
            clean.completions().size() == 1,
            "a clean report is one complete verdict carrying its analysis and cell");
    require(clean.text().rfind("/* Decompilation status: complete */\n", 0) == 0,
            "the machine-readable status line stays first and unchanged");

    const auto budget = outcome(ErrorCode::kTooLarge);
    const auto unsupported = outcome(ErrorCode::kUnsupported);
    const auto cancelled = outcome(ErrorCode::kCancelled);
    const auto broken = outcome(ErrorCode::kNotFound);
    const auto partial = outcome(ErrorCode::kIoError);
    (void)partial;

    require(token(budget) == "budget-exhausted" && budget.status == DecompileStatus::kBudgetExhausted &&
            !budget.usable(),
            "a resource refusal is budget-exhausted, not error");
    require(token(unsupported) == "unsupported" &&
            unsupported.status == DecompileStatus::kUnsupported && !unsupported.usable(),
            "an unsupported input is unsupported and not a usable partial");
    require(token(cancelled) == "cancelled" && cancelled.status == DecompileStatus::kCancelled,
            "a cooperative stop stays cancelled");
    require(token(broken) == "error" && broken.usable() == false,
            "a malformed or missing input is error");
    require(std::string(decompileStatusName(DecompileStatus::kComplete)) == "complete" &&
            std::string(decompileStatusName(DecompileStatus::kPartial)) == "partial",
            "the two usable tokens are spelled as the export contract spells them");
    require(decompileStatusUsable(DecompileStatus::kComplete) &&
            decompileStatusUsable(DecompileStatus::kPartial) &&
            !decompileStatusUsable(DecompileStatus::kBudgetExhausted) &&
            !decompileStatusUsable(DecompileStatus::kCancelled) &&
            !decompileStatusUsable(DecompileStatus::kUnsupported) &&
            !decompileStatusUsable(DecompileStatus::kError),
            "only complete and partial publish text");

    // Scope rule: a complete ABI sub-analysis does not upgrade a partial decompile.
    DecompileReport mixed;
    mixed.stampScope(scope);
    mixed.note(DecompileStatus::kPartial, "computed call target", 0x1010, "decompile");
    mixed.note(DecompileStatus::kComplete, "prototype evidence converged", 0x1010, "abi");
    require(mixed.status == DecompileStatus::kPartial && token(mixed) == "partial",
            "a later complete sub-analysis never upgrades a partial verdict");
    require(mixed.completions().size() == 2 &&
            mixed.completions()[0].analysis == "decompile" &&
            mixed.completions()[0].state == DecompileStatus::kPartial &&
            mixed.completions()[1].analysis == "abi" &&
            mixed.completions()[1].state == DecompileStatus::kComplete,
            "both pairs survive grouping, worst first, each with its own analysis");
    require(mixed.text().find("[analysis=decompile profile=elf64-x64 cell=elf64_scalar_decompile contract=production]") !=
            std::string::npos,
            "the rendered reason names its analysis, cell, profile and contract");
    require(mixed.text().find("completed: abi") == std::string::npos,
            "a complete sub-analysis keeps its own row instead of absorbing the status line");

    // Nor does a complete result elsewhere hide a worse state in another analysis.
    mixed.note(DecompileStatus::kBudgetExhausted, "structuring budget", 0x1020, "decompile");
    require(mixed.status == DecompileStatus::kBudgetExhausted &&
            mixed.verdict().state == DecompileStatus::kBudgetExhausted &&
            mixed.verdict().reason == "structuring budget",
            "the worst pair wins the verdict and supplies its reason");

    // Same analysis, same reason: one row, escalated in place.
    DecompileReport repeated;
    repeated.stampScope(scope);
    repeated.note(DecompileStatus::kPartial, "undecodable bytes", 0x1030, "discovery");
    const size_t before = repeated.diagnostics.size();
    repeated.note(DecompileStatus::kBudgetExhausted, "undecodable bytes", 0x1030, "discovery");
    require(repeated.diagnostics.size() == before && repeated.status == DecompileStatus::kBudgetExhausted,
            "a repeated limitation escalates its own row instead of duplicating it");

    // An unlisted scope is explicit, never borrowed from a neighbour.
    DecompileReport unlisted;
    unlisted.noteFailure(Status::error(ErrorCode::kUnsupported, "no decoder"), "decompiler");
    require(unlisted.verdict().cell == "unlisted" && unlisted.verdict().profile == "unlisted" &&
            unlisted.verdict().contract == "unlisted",
            "a report without a scope reports unlisted rather than inheriting one");
}
/// The hand-built fixtures here never maintain operand counters; the SSA verifier
/// cross-checks them, so they are recounted before a fixture is used as "valid".
void recount(SsaFunction& function) {
    for (auto& value : function.values) value.uses = 0;
    for (const auto& insn : function.insns)
        for (SsaId use : insn.use) if (use != kNoValue) ++function.values[use].uses;
    for (const auto& phi : function.phis)
        for (SsaId argument : phi.args) if (argument != kNoValue) ++function.values[argument].uses;
}

/// Every boundary of loader → … → AST has to reject its own breakage without
/// publishing pseudo-C. The positive half is the control: a clean function must
/// pass all of them, or the checks would be free noise.
void stageBoundaries() {
    auto clean = singleBlock(Arch::kAArch64, "stage_clean");
    instruction(clean, MintOp::kCopy, Varnode::reg(arm64::kXn(0), 8), Varnode::constant(42, 8));
    instruction(clean, MintOp::kReturn, Varnode::invalid(), Varnode::reg(arm64::kXn(30), 8));
    UserPrototype prototype;
    require(parseUserPrototype("uint64_t(void)", &prototype).ok(), "stage fixture prototype");
    const PrototypeResolver declared = [&](Address) { return prototype; };
    require(clean.verify().empty(), "clean stage fixture verifies");

    DecompileResult passed;
    auto status = decompileIr(clean, &passed, {}, {}, {}, declared);
    require(status.ok(), "a clean function passes every boundary: " + status.message());
    require(passed.report.diagnostics.empty() && passed.report.status == DecompileStatus::kComplete &&
            passed.report.usable() && !passed.cSource.empty(),
            "a clean function records no stage rejection and publishes C");
    cFixtures << passed.cSource << '\n';

    // A rejection has to be inspectable afterwards: no C, not usable, the stage in
    // the row, the safer level named. `published` is that whole statement.
    const auto published = [](DecompileResult& result, const char* stage, const char* detail,
                              const IrFunction* lower) {
        require(!result.report.usable(), result.report.verdict().reason + std::string(": must not publish"));
        require(result.cSource.empty(), result.report.verdict().reason + std::string(": still emitted C"));
        require(!result.report.diagnostics.empty() &&
                result.report.verdict().analysis == stage,
                std::string("rejection is attributed to ") + stage);
        require(result.report.verdict().reason.find(detail) != std::string::npos,
                std::string("rejection names the finding: ") + result.report.verdict().reason);
        require(result.report.verdict().reason.find("remains available") != std::string::npos,
                "rejection names the safer lower level that survives");
        if (lower != nullptr) require(!lower->toText().empty(), "the lower level still renders");
    };

    // The loader and discovery live outside the decompiler, so their rejections are
    // asserted against a Session: what matters is the same statement in Session
    // terms — refused, named, and no pseudo-C invented for it.
    const std::string scratch = "/private/tmp/mint-stage-boundary-XXXXXX";
    const auto temporary = [&](const std::string& contents) {
        std::string path = scratch;
        const int fd = mkstemp(path.data());
        require(fd >= 0, "stage boundary fixture file");
        require(contents.empty() ||
                    ::write(fd, contents.data(), contents.size()) == static_cast<ssize_t>(contents.size()),
                "stage boundary fixture write");
        ::close(fd);
        return path;
    };

    // Loader: bytes no container loader can map never reach discovery at all, and
    // the reason is the loader's own rather than a downstream guess.
    const std::string garbage = temporary("this is not an executable container\n");
    Session unloadable;
    const Status loadStatus = unloadable.openPath(garbage);
    require(!loadStatus.ok(), "unloadable bytes are rejected at the loader boundary");
    require(!loadStatus.message().empty(), "the loader rejection carries a reason");
    require(!unloadable.analyzed(), "a rejected load leaves nothing analysed");
    const DecompileReport loadReport = unloadable.decompileReportFor(0x1000);
    require(!loadReport.usable() && loadReport.cSource.empty(),
            "a rejected load publishes no pseudo-C");
    require(loadReport.verdict().reason.find("analysis is unavailable") != std::string::npos,
            "a rejected load names the missing analysis, not a decompiler fault");
    std::remove(garbage.c_str());

    // Discovery: an address discovery never proved a function for is refused by
    // name. The raw import itself succeeds, so this is the discovery gate and not
    // the loader one.
    const std::string oneInsn("\xc0\x03\x5f\xd6", 4);  // ret
    const std::string raw = temporary(oneInsn);
    Session discovered;
    require(discovered.openRawPath(raw, Arch::kAArch64, 0x1000, 0x1000).ok(),
            "the discovery fixture raw-imports");
    require(discovered.analyze().ok(), "the discovery fixture analyses");
    require(discovered.analyzer().functionAt(0x1000) != nullptr,
            "discovery proves the fixture entry");
    const DecompileReport unproven = discovered.decompileReportFor(0x9000);
    require(!unproven.usable() && unproven.cSource.empty(),
            "an unproven address publishes no pseudo-C");
    require(unproven.verdict().reason.find("no analyzed function") != std::string::npos,
            "an unproven address names discovery as the stage that did not prove it");
    std::remove(raw.c_str());

    // IR: an out-of-range successor is a lifter defect, caught before any pass
    // consumes it.
    auto dangling = singleBlock(Arch::kAArch64, "stage_dangling");
    instruction(dangling, MintOp::kReturn, Varnode::invalid(), Varnode::reg(arm64::kXn(30), 8));
    dangling.blocks[0].successors = {7};
    require(!dangling.verify().empty(), "dangling successor breaks the IR contract");
    DecompileResult danglingResult;
    require(!decompileIr(dangling, &danglingResult, {}, {}, {}, declared).ok(),
            "invalid IR is rejected at its own boundary");
    published(danglingResult, "ir", "out-of-range successor", &dangling);

    // Normalized IR: a register field spanning two storage units survives
    // normalization unchanged, so it is the normalized postcondition that has to
    // name it rather than a generic SSA failure.
    auto spanning = singleBlock(Arch::kAArch64, "stage_spanning");
    spanning.tempCount = 1;
    instruction(spanning, MintOp::kCopy, Varnode::temp(0, 12), Varnode::reg(arm64::kXn(0), 12));
    instruction(spanning, MintOp::kCopy, Varnode::reg(arm64::kXn(1), 12), Varnode::temp(0, 12));
    instruction(spanning, MintOp::kReturn, Varnode::invalid(), Varnode::reg(arm64::kXn(30), 8));
    require(spanning.verify().empty(), "spanning register access still satisfies the IR contract");
    DecompileResult spanningResult;
    require(!decompileIr(spanning, &spanningResult, {}, {}, {}, declared).ok(),
            "an unnormalizable access is rejected at the normalized boundary");
    published(spanningResult, "normalized-ir", "whole storage unit", &spanning);

    // Exception edges carry their own relation, so they get their own negative: a
    // landing pad the CFG points outside the block list is refused at the gate that
    // first sees the relation — the IR contract — and never reaches SSA.
    auto orphanPad = singleBlock(Arch::kAArch64, "stage_orphan_pad");
    instruction(orphanPad, MintOp::kReturn, Varnode::invalid(), Varnode::reg(arm64::kXn(30), 8));
    orphanPad.blocks[0].exceptionSuccessors = {{9, {}}};
    require(!orphanPad.verify().empty(), "an out-of-range pad target breaks the IR contract");
    DecompileResult orphanResult;
    require(!decompileIr(orphanPad, &orphanResult, {}, {}, {}, declared).ok(),
            "an out-of-range pad target is rejected at the IR boundary");
    published(orphanResult, "ir", "out-of-range exception successor", &orphanPad);

    // The same relation, but one the IR gate cannot see: a pad phi left unfilled is
    // what the SSA verifier caught when the builder did not extend phi arguments
    // across exception edges. This is the exact shape of the original defect, so it
    // is also the fixture that keeps the SSA gate honest about it.
    auto pad = singleBlock(Arch::kAArch64, "stage_pad");
    pad.blocks.resize(3);
    for (u32 id = 1; id < pad.blocks.size(); ++id) {
        pad.blocks[id].id = id;
        pad.blocks[id].start = 0x1000 + id * 0x10;
        pad.blocks[id].end = pad.blocks[id].start + 0x10;
    }
    pad.blocks[0].end = 0x1010;
    // Two blocks protect a call with an edge to the pad, and both also reach it by
    // a static edge, so the pad really joins four values and needs a phi. A
    // definition after the first call keeps the fallthrough value distinct from the
    // exception one.
    pad.blocks[0].successors = {1, 2};
    pad.blocks[0].exceptionSuccessors = {{1, {}}};
    pad.blocks[2].successors = {1};
    pad.blocks[2].exceptionSuccessors = {{1, {}}};
    pad.tempCount = 1;
    instruction(pad, MintOp::kCopy, Varnode::reg(arm64::kXn(0), 8), Varnode::constant(7, 8));
    instruction(pad, MintOp::kCall, Varnode::invalid(), Varnode::constant(0x9000, 8));
    instruction(pad, MintOp::kCopy, Varnode::reg(arm64::kXn(0), 8), Varnode::constant(9, 8));
    instruction(pad, MintOp::kCondBranch, Varnode::invalid(), Varnode::temp(0, 1),
                Varnode::constant(0x1020, 8));
    instruction(pad, MintOp::kCopy, Varnode::reg(arm64::kXn(1), 8), Varnode::reg(arm64::kXn(0), 8));
    instruction(pad, MintOp::kReturn, Varnode::invalid(), Varnode::reg(arm64::kXn(30), 8));
    instruction(pad, MintOp::kCall, Varnode::invalid(), Varnode::constant(0x9100, 8));
    instruction(pad, MintOp::kBranch, Varnode::invalid(), Varnode::constant(0x1010, 8));
    // `instruction` counts into block 0, so the real split is set here.
    pad.blocks[0].insnCount = 4;
    pad.blocks[1].firstInsn = 4;
    pad.blocks[1].insnCount = 2;
    pad.blocks[2].firstInsn = 6;
    pad.blocks[2].insnCount = 2;
    require(pad.verify().empty(), "the pad fixture satisfies the IR contract");

    // Positive half: a pad the builder fills reaches C. Without this the negative
    // below could be satisfied by rejecting every function that throws.
    DecompileResult padResult;
    require(decompileIr(pad, &padResult, {}, {}, {}, declared).ok(),
            "a filled pad passes every boundary");
    bool padRejected = false;
    for (const auto& diagnostic : padResult.report.diagnostics) {
        padRejected = padRejected ||
            diagnostic.reason.find("boundary") != std::string::npos;
    }
    require(!padRejected && padResult.report.usable() && !padResult.cSource.empty(),
            "a filled pad records no stage rejection and publishes C");
    cFixtures << padResult.cSource << '\n';

    // Negative half: unfill one phi argument, exactly as the builder left it before
    // the fix, and the SSA gate has to reject, name the edge, and keep the raw IR.
    SsaFunction unfilled;
    require(buildSsa(pad, &unfilled).ok(), "the pad fixture builds as SSA");
    const auto unset = [](SsaFunction& function) {
        for (SsaPhi& phi : function.phis) {
            for (size_t slot = 0; slot < phi.args.size(); ++slot) {
                if (slot == 1 && phi.block == 1) {
                    phi.args[slot] = kNoValue;
                    return true;
                }
            }
        }
        return false;
    };
    require(unset(unfilled), "the pad phi has an exception argument to unset");
    require(!unfilled.verify().empty(), "an unset pad argument breaks the SSA contract");
    DecompileResult unfilledResult;
    const auto unfilledStatus = decompileSsa(unfilled, &unfilledResult, {}, {}, {}, declared);
    require(!unfilledStatus.ok() && unfilledStatus.code() == ErrorCode::kBadFormat,
            "an unfilled pad argument is rejected as bad format");
    require(unfilledResult.cSource.empty(), "no C is published for an unfilled pad argument");
    require(unfilledResult.report.verdict().analysis == "ssa" &&
                unfilledResult.report.verdict().reason.rfind("ssa boundary: ", 0) == 0,
            "the rejection is attributed to the ssa boundary");
    require(unfilledResult.report.verdict().reason.find("raw IR listing") != std::string::npos,
            "the rejection names the raw IR listing as the safer level");
    require(unfilledResult.report.verdict().reason.find("edge from block 0") != std::string::npos,
            "the rejection names the edge the argument is missing from");


    // SSA: a use that names no value would emit a plausible but wrong operand.
    auto ssa = fixture({{}});
    recount(ssa);
    require(ssa.verify().empty(), "stage SSA fixture starts valid");
    ssa.insns[1].use[0] = static_cast<SsaId>(ssa.values.size() + 4);
    require(!ssa.verify().empty(), "dangling SSA use breaks the dominance contract");
    DecompileResult ssaResult;
    require(!decompileSsa(ssa, &ssaResult, {}, {}, {}, declared).ok(),
            "invalid SSA is rejected at the SSA boundary");
    require(ssaResult.cSource.empty() && ssaResult.ssa.values.size() == ssa.values.size(),
            "no C is published and the rejected SSA stays inspectable in the result");
    published(ssaResult, "ssa", "invalid use", nullptr);
    require(ssaResult.ssa.toText().find("block 0") != std::string::npos,
            "the rejected SSA still renders as a listing");

    // AST: SSA that verifies but duplicates an original edge passes the SSA
    // contract and fails the structurer's ownership contract. The exact labelled
    // CFG is the safe output, and no half-written AST may precede it.
    auto duplicated = fixture({{1, 1}, {}});
    recount(duplicated);
    require(duplicated.verify().empty(), "duplicate edge still verifies as SSA");
    DecompileResult astResult;
    const auto astStatus = decompileSsa(duplicated, &astResult, {}, {}, {}, declared);
    require(astStatus.ok(), "AST rejection does not fail the decompilation: " + astStatus.message());
    require(astResult.report.status == DecompileStatus::kPartial && astResult.report.usable(),
            "a labelled-CFG fallback stays usable partial output");
    require(astResult.report.verdict().analysis == "ast" &&
            astResult.report.verdict().reason.find("AST rejected") != std::string::npos &&
            astResult.report.verdict().reason.find("labelled CFG emitted instead") != std::string::npos,
            "the fallback states the stage and the safer representation");
    require(!astResult.cSource.empty() &&
            std::count(astResult.cSource.begin(), astResult.cSource.end(), '\n') > 0 &&
            astResult.cSource.find("original labelled CFG retained") != std::string::npos,
            "the fallback is the exact labelled CFG, not an empty shell");
    const auto label = astResult.cSource.find("block_1:;");
    require(label != std::string::npos &&
            astResult.cSource.find("block_1:;", label + 1) == std::string::npos,
            "no partial AST text precedes the fallback");
    cFixtures << astResult.cSource << '\n';

    // Property: whatever the verdict, an accepted result has verified SSA and a
    // rejected one has no pseudo-C. Nothing in between is publishable.
    const IrFunction* shapes[] = {&clean, &dangling, &spanning};
    for (const IrFunction* shape : shapes) {
        DecompileResult result;
        const auto verdict = decompileIr(*shape, &result, {}, {}, {}, declared);
        require(verdict.ok() ? result.ssa.verify().empty() && result.report.usable()
                             : !result.report.usable() && result.cSource.empty(),
                std::string("verdict and published output agree for ") + shape->name);
    }
}
}  // namespace
int main(int argc, char** argv) {    cFixtures << "#include <stdint.h>\n#include <stdbool.h>\n#include <stddef.h>\nuint64_t op_undefined();\nuint64_t call(uintptr_t);\n";
    structured(); fallbacks(); shapes(); indexedSwitches(); native(Arch::kAArch64); native(Arch::kX86_64); identity(Arch::kAArch64); identity(Arch::kX86_64); narrowReturn(Arch::kArm32); narrowReturn(Arch::kRiscV32); declaredFields(); executableLoop(); decompileReport(); fallbackDiagnostics(); completenessStates(); stageBoundaries();
    cFixtures << "\n#ifdef MINT_AST_GENERATED_MAIN\nuint64_t op_undefined(void) { return 0; }\nuint64_t call(uintptr_t address) { (void)address; return 0; }\nint main(void) {\n"
        "    uint64_t memory[3] = {3, 1, 0};\n"
        "    if (stage_clean() != 42) return 6;\n    (void)stage_pad();\n"
        "    if (generated_loop_semantics(memory) != 2 || memory[0] != 1 || memory[2] != 11) return 1;\n"
        "    memory[0] = 3; memory[1] = 0; memory[2] = 0;\n"
        "    if (generated_loop_semantics(memory) != 2 || memory[0] != 1 || memory[2] != 21) return 2;\n"
        "    Record object = {0}; object.payload = 7;\n"
        "    if (typed_fields(&object) != 49 || object.payload != 42) return 3;\n"
        "    if (identity_1(123) != 123 || identity_2(456) != 456) return 4;\n"
        "    if (indexed_phi_capture(0, 99) != 1 || indexed_phi_capture(2, 99) != 1 || indexed_phi_capture(1, 99) != 2) return 5;\n"
        "    return 0;\n}\n#endif\n";
    if (argc == 3 && std::string(argv[1]) == "--emit-c") { std::ofstream output(argv[2], std::ios::binary); output << cFixtures.str(); require(output.good(), "write owned C syntax-verification fixture"); }
    else if (argc == 3 && std::string(argv[1]) == "--random-c") { std::ofstream output(argv[2], std::ios::binary); randomGraphs(output, 3000); require(output.good(), "write random graphs"); }
    else require(argc == 1, "usage: mint_control_flow_ast_test [--emit-c|--random-c output.c]");
    std::cout << "Control-flow AST: " << checks << " checks; passed\n";
}
