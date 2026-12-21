#pragma once

// The class-by-class comparison of one Program revision.
//
// `program_cache_main.cpp` owns the contract it encodes and the substitution
// negatives that prove each class can move; the stateful suite reuses the same
// blocks so both suites fail on the same defect instead of on two drifting
// definitions of "equal". A class is compared whole, never as a count: a remapped
// case table keeps its target set, so a count or set assertion would miss it.
//
// The check function is a parameter so each suite keeps its own failure counter
// and message prefix.

#include "mint/session.h"
#include "program_fresh_oracle.h"

#include <sstream>
#include <string>
#include <vector>

namespace mint::testing {

// One snapshot per compared class. `case mapping` is separate from `edges` so a
// changed case->target mapping is not hidden behind an unchanged edge set, and
// `summaries` is separate from `types` so an ABI fact is not hidden behind the
// type library it derives from.
struct Facts {
    static constexpr size_t kCount = 8;
    std::string membership, modes, edges, cases, callgraph, summaries, types, pseudoc;
    std::string* at(size_t index) {
        return const_cast<std::string*>(static_cast<const Facts*>(this)->at(index));
    }
    const std::string* at(size_t index) const {
        switch (index) {
            case 0: return &membership;
            case 1: return &modes;
            case 2: return &edges;
            case 3: return &cases;
            case 4: return &callgraph;
            case 5: return &summaries;
            case 6: return &types;
            default: return &pseudoc;
        }
    }
    static const char* name(size_t index) {
        static const char* names[kCount] = {"function membership and extents", "decode modes and entry evidence",
                                            "CFG edges and predecessors", "switch case mapping",
                                            "callees, callers and xrefs", "summaries and prototypes",
                                            "types and type bindings", "pseudo-C and IR facts"};
        return names[index];
    }
};

inline Facts facts(Session& session) {
    Facts result;
    const auto& analyzer = session.analyzer();
    std::ostringstream membership, modes, edges, cases, callgraph, summaries, types, pseudoc;
    const auto& stats = analyzer.stats();
    // Every block opens with its own label so a failure never reports an empty
    // first line for both sides.
    membership << "membership\nstats "  << stats.instructions << ' ' << stats.functions << ' ' << stats.blocks << ' '
               << stats.edges << ' ' << stats.indirectJumps << ' ' << stats.undecodableSites << ' '
               << stats.incompleteFunctions << ' ' << stats.functionsFromSweep << ' '
               << stats.reachedInstructionLimit;
    modes << "modes";
    edges << "edges";
    cases << "cases";
    callgraph << "callgraph";
    summaries << "summaries";
    types << "types";
    pseudoc << "pseudoc";
    for (const auto& function : analyzer.functions()) {
        membership << "\nfn " << function.entry << ' ' << function.name << ' ' << unsigned(function.origin)
                   << ' ' << function.lowAddress << ' ' << function.highAddress << ' ' << function.incomplete
                   << ' ' << unsigned(function.entryEvidence) << ' ' << unsigned(function.exceptionSupport);
        for (Address address : function.instructions) membership << ' ' << address;
        for (Address address : function.exitedTo) membership << " exit " << address;
        for (const auto& tail : function.tailCalls) membership << " tail " << tail.branch << ':' << tail.target;
        modes << "\nfn " << function.entry << " arch " << unsigned(function.decodeArch) << ' '
              << unsigned(session.image().architectureAt(function.entry));
        for (const auto& recovered : function.resolvedIndirectJumps) {
            cases << "\nsite " << recovered.branch << ' ' << recovered.table << ' ' << recovered.selectorAddress
                  << ' ' << recovered.selectorRegister << ' ' << unsigned(recovered.selectorWidth);
            for (Address target : recovered.targets) cases << " target " << target;
            for (const auto& arm : recovered.switchCases) cases << " case " << arm.value << "->" << arm.target;
        }
        const auto& graph = function.cfg;
        edges << "\ncfg " << graph.entry();
        for (const auto& block : graph.blocks()) {
            edges << "\nblock " << block.id << ' ' << block.start << ' ' << block.end << ' '
                  << unsigned(block.terminator) << ' ' << block.insnCount;
            for (const auto& edge : block.successors) edges << " ->" << edge.target << ':' << unsigned(edge.kind);
            for (u32 predecessor : block.predecessors) edges << " <-" << predecessor;
            for (const auto& edge : block.exceptionSuccessors)
                edges << " eh" << edge.target << ':' << unsigned(edge.actions.cleanup) <<
                    unsigned(edge.actions.catchType) << unsigned(edge.actions.catchAll) <<
                    unsigned(edge.actions.exceptionSpecification);
            for (u32 predecessor : block.exceptionPredecessors) edges << " eh<-" << predecessor;
        }
        edges << '\n' << session.cfgTextFor(function.entry);
        for (Address callee : function.callees) callgraph << "\ncallee " << function.entry << ' ' << callee;
        for (Address caller : analyzer.callersOf(function.entry)) callgraph << "\ncaller " << function.entry << ' ' << caller;
        callgraph << "\nrefs " << function.entry << ' ' << session.referencesText(function.entry);
        summaries << "\nabi " << function.entry << ' ' << session.abiText(function.entry);
        types << "\nlocals " << function.entry << ' ' << session.localVariablesText(function.entry);
        std::string anchors;
        pseudoc << "\nir " << function.entry << '\n' << session.irTextFor(function.entry)
                << "\nc " << function.entry << '\n' << session.decompileReportFor(function.entry).text(&anchors)
                << "\nanchors " << function.entry << '\n' << anchors;
    }
    for (const auto& reference : session.program().references())
        callgraph << "\nreference " << reference.from << ' ' << reference.to << ' ' << reference.kind;
    summaries << "\ninterprocedural\n" << session.interproceduralText();
    types << "\ntypes\n" << session.program().types().serialize();
    for (const auto& insn : analyzer.code().instructions()) {
        DecodedInsn decoded;
        modes << "\ninsn " << insn.address << ' ' << insn.target << ' ' << unsigned(insn.size) << ' '
              << unsigned(insn.flow) << ' ' << unsigned(session.image().architectureAt(insn.address));
        if (session.renderInstruction(insn.address, &decoded)) modes << ' ' << decoded.text();
    }
    const Address base = session.image().imageBase();
    for (const auto& row : session.programListing(base, 4096))
        pseudoc << "\nrow " << row.address << ' ' << row.size << ' ' << unsigned(row.flow) << ' '
                << row.target << ' ' << row.text << ' ' << row.comment;
    result.membership = membership.str();
    result.modes = modes.str();
    result.edges = edges.str();
    result.cases = cases.str();
    result.callgraph = callgraph.str();
    result.summaries = summaries.str();
    result.types = types.str();
    result.pseudoc = pseudoc.str();
    return result;
}

inline std::vector<std::string> differingClasses(const Facts& actual, const Facts& expected, std::string* first) {
    std::vector<std::string> classes;
    for (size_t index = 0; index < Facts::kCount; ++index) {
        const auto difference = firstSnapshotDifference(*actual.at(index), *expected.at(index));
        if (difference.empty()) continue;
        classes.emplace_back(Facts::name(index));
        if (first->empty()) *first = std::string(Facts::name(index)) + "\n" + difference;
    }
    return classes;
}

template <typename Check>
bool sameFacts(const Facts& actual, const Facts& expected, const std::string& description, Check check) {
    std::string first;
    const auto classes = differingClasses(actual, expected, &first);
    if (classes.empty()) return check(true, description);
    std::string joined;
    for (const auto& item : classes) joined += (joined.empty() ? "" : ", ") + item;
    return check(false, description + " — differs in " + joined + "\n" + first);
}

} // namespace mint::testing
