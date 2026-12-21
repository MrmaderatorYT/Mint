#include "mint/types/data_type_manager.h"
#include "mint/analysis/demangle.h"

#include <cstdlib>
#include <iostream>
#include <string>

using namespace mint;

namespace {
unsigned checks = 0;
void check(bool condition, const std::string& message) {
    ++checks;
    if (!condition) { std::cerr << "FAIL: " << message << '\n'; std::exit(1); }
}
void accepted(DataTypeManager& types, const std::string& declaration) {
    auto s = types.define(declaration);
    check(s.ok(), declaration + ": " + s.toString());
}
void rejected(DataTypeManager& types, const std::string& declaration) {
    const auto before = types.serialize();
    check(!types.define(declaration).ok(), "reject " + declaration);
    check(types.serialize() == before, "failed definition is atomic");
}
DataTypeLayout layout(const DataTypeManager& types, const std::string& expression) {
    DataTypeLayout out;
    const auto s = types.resolve(expression, &out);
    check(s.ok(), "resolve " + expression + ": " + s.toString());
    return out;
}
}

int main(int argc,char** argv) {
    if(argc==2 && std::string(argv[1])=="--emit-header") {
        DataTypeManager library;check(library.deserialize("MINT_TYPES 1 8\nNode=struct{value:i32;next:Node*}\nWire=packed{tag:u8;payload:u32}\nSparse=struct{tag:u8;payload:u32@16}\nWords=u16[3]\nArrayPointer=Words*\nNodePointer=Node*\nPair=struct{node:Node;other:Node*}\nValue=union{number:u64;words:u16[4]}\nColor=enum:i32{Red=-1;Green=2}\n").ok(),"header library");
        std::string header;check(library.cHeader(&header).ok(),"header export");std::cout<<header;return 0;
    }
    DataTypeManager types;
    check(layout(types, "u8").size == 1, "u8");
    check(layout(types, "u64").alignment == 8, "u64 alignment");
    check(layout(types, "pointer").size == 8, "pointer builtin");
    check(layout(types, "void*").size == 8, "void pointer");
    check(layout(DataTypeManager(4), "u32*").size == 4, "32-bit pointers");
    DataTypeLayout out;
    check(!DataTypeManager(3).resolve("u8", &out).ok(), "invalid target pointer width");
    accepted(types, "Packet = struct { length:u32; bytes:u8[16]; next:Packet* }");
    auto packet = layout(types, "Packet");
    check(packet.size == 32 && packet.alignment == 8, "Packet layout padding");
    check(packet.fields.size() == 3 && packet.fields[2].offset == 24, "recursive pointer layout");
    accepted(types, "Wire=packed{tag:u8;value:u32}");
    auto wire = layout(types, "Wire");
    check(wire.size == 5 && wire.alignment == 1 && wire.fields[1].offset == 1, "packed wire layout");
    accepted(types, "Value=union{integer:u64;real:f64;raw:u8[3]}");
    auto value = layout(types, "Value");
    check(value.size == 8 && value.alignment == 8 && value.fields[2].offset == 0, "union layout");
    accepted(types, "Sparse=struct{tag:u8;payload:u32@0x10}");
    check(layout(types, "Sparse").size == 20, "explicit field offset");
    accepted(types, "Color=enum:i8{Red=-128;Green=127}");
    auto color = layout(types, "Color");
    check(color.size == 1 && color.isSigned && color.enumerators[0].value == -128, "signed enum");
    accepted(types, "Handle=u64");
    check(layout(types, "Handle[4]").size == 32, "array alias");
    check(layout(types, "u8*[4]").size == 32, "pointer array");
    check(layout(types, "u8[4]*").size == 8, "array pointer");
    check(layout(types, "Packet[3]").size == 96, "aggregate array");
    accepted(types, "Links=struct{first:Packet*;last:Packet*}");
    const auto before = types.serialize();
    check(!types.erase("Packet").ok() && types.serialize() == before, "referenced type cannot be erased");
    check(types.erase("Links").ok(), "erase unreferenced type");
    rejected(types, "Bad=struct{self:Bad}");
    rejected(types, "Bad=struct{x:void}");
    rejected(types, "Bad=void[2]");
    rejected(types, "Bad=void[2]*");
    rejected(types, "Bad=struct{x:void}*");
    rejected(types, "Bad=struct{x:u32;y:u8@1}*");
    rejected(types, "Bad=struct{x:u32;y:u32@2}");
    rejected(types, "Bad=union{x:u32@4}");
    rejected(types, "Bad=struct{x:u32;x:u32}");
    rejected(types, "Bad=enum:u8{Min=-1}");
    rejected(types, "Bad=enum:i8{High=128}");
    rejected(types, "Bad=enum:f32{X=1}");
    rejected(types, "Bad=enum:Color{X=1}");
    rejected(types, "Bad=enum:u8{X=1;X=2}");
    rejected(types, "Bad=struct{}");
    rejected(types, "Bad=enum:u8{}");
    rejected(types, "Bad=u64[1073741824]");
    rejected(types, "Bad=u8[18446744073709551616]");
    rejected(types, "Bad=u8[0]");
    rejected(types, "Bad=Missing*");
    rejected(types, "u64=u8");
    rejected(types, "Bad=u8;garbage");
    rejected(types, "Bad=enum:i64{X=-9223372036854775809}");
    accepted(types, "Min=enum:i64{X=-9223372036854775808}");
    accepted(types, "Item=u32");
    accepted(types, "ItemContainer=struct{one:Item;tail:u8@4}");
    rejected(types, "Item=u64");
    check(layout(types, "Item").size == 4, "replacement validates existing dependent layouts");

    DataTypeManager restored;
    check(restored.deserialize(types.serialize()).ok(), "roundtrip deserialize");
    check(restored.serialize() == types.serialize(), "canonical deterministic roundtrip");
    check(restored.declarationFor("Packet") == "Packet=struct{length:u32;bytes:u8[16];next:Packet*}", "canonical declaration");
    check(restored.renderDefinitions().find("+0x18 next: Packet*") != std::string::npos, "field display");
    const auto persisted = restored.serialize();
    check(!restored.deserialize("MINT_TYPES 1 8\nA=B\nB=A\n").ok(), "cross-definition by-value cycle");
    check(restored.serialize() == persisted, "failed deserialize is atomic");
    check(!restored.deserialize("MINT_TYPES 1 8\nA=u8\nA=u16\n").ok(), "duplicate persistence entry");
    check(restored.deserialize("MINT_TYPES 2 8\n").ok(), "version 2 accepted");
    check(!restored.deserialize("MINT_TYPES 1 4\n").ok(), "pointer width mismatch rejected");
    check(!restored.deserialize("MINT_TYPES 1 8\nA=u8").ok(), "truncated declaration rejected");
    check(restored.deserialize("MINT_TYPES 1 8\nA=struct{b:B*}\nB=struct{a:A*}\n").ok(), "forward recursive pointer references");
    check(layout(restored, "A").size == 8, "forward reference layout");
    std::string header;check(restored.cHeader(&header).ok(),"mutually recursive aggregate C header");
    check(header.find("offsetof(A, b)")!=std::string::npos,"header exact offset assertions");
    DataTypeManager cyclic;check(cyclic.define("Alias=Alias*").ok(),"recursive pointer alias valid DTM");
    header="unchanged";check(!cyclic.cHeader(&header).ok() && header=="unchanged","unrepresentable C alias export is atomic");
    std::string depth = "u8";
    for (unsigned i = 0; i < 65; ++i) depth += '*';
    check(!types.resolve(depth, &out).ok(), "bounded suffix nesting");
    check(!types.define(std::string(16385, 'A')).ok(), "declaration byte budget");
    check(!types.deserialize(std::string(1024 * 1024 + 1, 'A')).ok(), "library byte budget");

    // Provenance: the rank order is fixed and a suppressed fact is kept, so an
    // override is a recorded conflict rather than a silent replacement.
    // The renderer prints a header naming every rank, so a "heuristic" search
    // has to look at fact lines only: two spaces, then a label.
    const auto factLines = [](const std::string& view) {
        std::string lines;
        size_t at = 0;
        while (at < view.size()) {
            const auto end = view.find('\n', at);
            const auto line = view.substr(at, end == std::string::npos ? std::string::npos : end - at);
            if (line.size() > 2 && line[0] == ' ' && line[1] == ' ' && line[2] != ' ') lines += line + '\n';
            if (end == std::string::npos) break;
            at = end + 1;
        }
        return lines;
    };
    {
        DataTypeManager ranked;
        auto factOf = [&](const std::string& subject) { return ranked.provenance().effective(subject); };
        check(ranked.declare("Node=struct{a:u32}", TypeProvenanceRank::kDebugFact).ok(), "debug fact recorded");
        check(ranked.provenance().facts().size() == 1 && factOf("Node")->rank == TypeProvenanceRank::kDebugFact,
              "debug fact is the only evidence");
        check(ranked.define("Node=struct{a:u64}").ok(), "user declaration overrides a debug fact");
        check(layout(ranked, "Node").size == 8, "user layout wins over the debug fact");
        const auto* debug = factOf("Node");
        check(debug != nullptr && debug->rank == TypeProvenanceRank::kUserDeclaration &&
              debug->expression == "struct{a:u64}", "user declaration is effective");
        const auto overridden = ranked.provenance().facts();
        check(overridden.size() == 2, "the overridden debug fact is kept, not overwritten");
        const auto* suppressed = overridden[0].rank == TypeProvenanceRank::kDebugFact ? &overridden[0] : &overridden[1];
        check(suppressed->rank == TypeProvenanceRank::kDebugFact && suppressed->expression == "struct{a:u32}",
              "the debug value is still retrievable with its own rank");
        const auto conflicts = ranked.provenance().conflicts();
        check(conflicts.size() == 1 && conflicts[0].subject == "Node" && !conflicts[0].tied &&
              conflicts[0].suppressed.size() == 1, "the override is reported as a rank conflict");
        const auto view = ranked.renderDefinitions();
        check(view.find("winner  user declaration: Node=struct{a:u64}") != std::string::npos &&
              view.find("conflict  authoritative debug fact: Node=struct{a:u32}") != std::string::npos,
              "both values and their ranks are rendered");

        // Stale imported metadata keeps the debug label but loses to analysis.
        DataTypeManager stale;
        check(stale.declare("Packet=struct{tag:u8}", TypeProvenanceRank::kDebugFact, kCaveatStaleImport).ok(),
              "stale debug fact recorded");
        check(layout(stale, "Packet").size == 1, "a lone caveated fact still resolves");
        check(stale.propose("Packet=struct{tag:u8;value:u32}", TypeProvenanceRank::kAnalysisEvidence).ok(),
              "analysis evidence against a stale debug fact");
        check(layout(stale, "Packet").size == 8, "analysis evidence beats a stale debug fact");
        const auto staleView = stale.renderDefinitions();
        check(staleView.find("winner  analysis evidence: Packet=struct{tag:u8;value:u32}") != std::string::npos &&
              staleView.find("conflict  authoritative debug fact, stale import: Packet=struct{tag:u8}") !=
                  std::string::npos,
              "a stale fact keeps the debug label and its caveat while losing");
        const auto staleLines = factLines(staleView);
        check(staleLines.find("heuristic") == std::string::npos &&
              staleLines.find("analysis evidence: Packet=struct{tag:u8;value:u32}") != std::string::npos,
              "analysis evidence is never rendered as a debug or heuristic fact");

        // A supported debug fact still beats analysis evidence.
        DataTypeManager supported;
        check(supported.declare("Packet=struct{tag:u8}", TypeProvenanceRank::kDebugFact).ok(), "supported debug fact");
        check(supported.propose("Packet=struct{tag:u8;value:u32}", TypeProvenanceRank::kAnalysisEvidence).ok(),
              "analysis evidence against a supported debug fact");
        check(layout(supported, "Packet").size == 1, "a supported debug fact beats analysis evidence");

        // Two facts of the same rank that disagree are a tie, not a pick.
        DataTypeManager tied;
        check(tied.propose("Item=u32", TypeProvenanceRank::kAnalysisEvidence).ok(), "first analysis evidence");
        check(tied.propose("Item=u64", TypeProvenanceRank::kAnalysisEvidence).ok(), "second analysis evidence");
        const auto tie = tied.provenance().conflicts();
        check(tie.size() == 1 && tie[0].tied && tie[0].suppressed.size() == 1, "same-rank disagreement is a tie");
        check(tied.renderDefinitions().find("equal rank and different value") != std::string::npos,
              "the tie is shown instead of being resolved silently");
        check(layout(tied, "Item").size == 4, "an insertion-order winner keeps the library usable");

        // Heuristic is the lowest rank and never borrows the debug label.
        DataTypeManager guessed;
        check(guessed.propose("Handle=u64", TypeProvenanceRank::kHeuristicSuggestion).ok(), "heuristic suggestion");
        const auto guess = guessed.renderDefinitions();
        check(factLines(guess).find("heuristic suggestion: Handle=u64") != std::string::npos &&
              factLines(guess).find("debug") == std::string::npos,
              "a heuristic is never rendered as a debug fact");
        check(guessed.declare("Handle=u32", TypeProvenanceRank::kAnalysisEvidence).ok(), "analysis over heuristic");
        check(layout(guessed, "Handle").size == 4, "analysis evidence beats a heuristic suggestion");

        // An unsupported debug encoding is a fact with a caveat, not a heuristic.
        DataTypeManager unsupported;
        check(unsupported.note("Opaque", TypeProvenanceRank::kDebugFact, kCaveatUnsupportedEncoding).ok(),
              "unsupported debug encoding recorded without an invented layout");
        check(unsupported.declarationFor("Opaque").empty() && unsupported.provenance().facts().size() == 1,
              "an unsupported fact carries no declaration");
        const auto* opaque = unsupported.provenance().effective("Opaque");
        check(opaque != nullptr && opaque->rank == TypeProvenanceRank::kDebugFact &&
              (opaque->caveats & kCaveatUnsupportedEncoding), "an unsupported fact keeps the debug label");
        check(unsupported.renderDefinitions().find("authoritative debug fact, unsupported encoding: Opaque=<unsupported>") !=
                  std::string::npos,
              "the unsupported encoding is shown with its caveat");
        check(factLines(unsupported.renderDefinitions()).find("heuristic") == std::string::npos,
              "an unsupported encoding does not silently become a heuristic suggestion");
        check(unsupported.propose("Opaque=u8", TypeProvenanceRank::kHeuristicSuggestion).ok(), "heuristic under an unsupported fact");
        check(unsupported.provenance().facts().size() == 2 && unsupported.declarationFor("Opaque").empty(),
              "the unsupported fact still owns the name, so no layout is invented under it");

        // Ranks survive serialization; the loser comes back with its rank.
        const auto persistedRanks = ranked.serialize();
        check(persistedRanks.rfind("MINT_TYPES 3 8\n", 0) == 0, "ranked library uses the version 3 format");
        DataTypeManager reread;
        check(reread.deserialize(persistedRanks).ok(), "ranked library roundtrip");
        const auto restoredRanks = reread.provenance().facts();
        check(restoredRanks.size() == 2 && reread.provenance().conflicts().size() == 1,
              "the conflict survives the roundtrip");
        check(reread.declarationFor("Node") == "Node=struct{a:u64}", "the winning rank survives the roundtrip");
        const auto* restoredDebug = restoredRanks[0].rank == TypeProvenanceRank::kDebugFact ? &restoredRanks[0] : &restoredRanks[1];
        check(restoredDebug->rank == TypeProvenanceRank::kDebugFact && restoredDebug->expression == "struct{a:u32}",
              "the suppressed rank and its value survive the roundtrip");
        DataTypeManager rereadUnsupported;
        check(rereadUnsupported.deserialize(unsupported.serialize()).ok() &&
              rereadUnsupported.provenance().effective("Opaque")->caveats == kCaveatUnsupportedEncoding,
              "the unsupported caveat survives the roundtrip");
        DataTypeManager rereadTie;
        check(rereadTie.deserialize(tied.serialize()).ok() && rereadTie.provenance().conflicts()[0].tied,
              "the same-rank tie survives the roundtrip");
        // Erasing forgets the name and its facts, so it cannot come back.
        check(ranked.erase("Node").ok() && ranked.provenance().effective("Node") == nullptr &&
              ranked.declarationFor("Node").empty(), "erase drops the name and every fact of it");
        // A debug fact alone serializes as the ranked format too: the library
        // must not silently relabel imported evidence as a user declaration.
        check(reread.serialize() == persistedRanks, "re-serialization is stable");
        DataTypeManager plain;
        check(plain.define("Solo=u8").ok() && plain.serialize().rfind("MINT_TYPES 1 8\n", 0) == 0,
              "a plain user library keeps the version 1 format");
        check(!ranked.provenance().add("Bad=Name", "u8", TypeProvenanceRank::kDebugFact).ok(),
              "a subject may not contain the '=' separator");
        TypeProvenance records;
        check(!records.add("Empty", "", TypeProvenanceRank::kDebugFact).ok(),
              "an unsupported debug fact needs the unsupported caveat to carry no expression");
        check(records.add("Empty", "", TypeProvenanceRank::kDebugFact, kCaveatUnsupportedEncoding).ok(),
              "an unsupported debug fact may carry no expression");
    }

    // CORE-05: origin, proof bound, dependencies and conflict reason are kept
    // apart, and a confidence number never becomes an argument. Each case is a
    // semantic question: what wins, what bound the winner carries, and why the
    // loser lost.
    {
        // A heuristic sure of itself still loses to evidence with no confidence
        // at all, and stays suggestive rather than borrowing a proof bound.
        DataTypeManager contested;
        check(contested.propose("Handle=u64", TypeProvenanceRank::kHeuristicSuggestion, kCaveatNone, 100).ok(),
              "heuristic suggestion at full confidence");
        const auto* guessFact = contested.provenance().effective("Handle");
        check(guessFact != nullptr && guessFact->confidence == 100 &&
              guessFact->bound() == TypeProofBound::kSuggestive && !contested.provenance().proven("Handle"),
              "confidence 100 does not promote a heuristic to proof");
        check(contested.propose("Handle=u32", TypeProvenanceRank::kAnalysisEvidence, kCaveatNone, 0).ok(),
              "analysis evidence at zero confidence");
        check(layout(contested, "Handle").size == 4, "zero-confidence analysis evidence beats a certain heuristic");
        const auto* winFact = contested.provenance().effective("Handle");
        check(winFact != nullptr && winFact->rank == TypeProvenanceRank::kAnalysisEvidence &&
              winFact->bound() == TypeProofBound::kProven && contested.provenance().proven("Handle"),
              "the winning analysis fact is bound-proven");
        const auto* loserFact = &contested.provenance().facts()[contested.provenance().facts()[0].rank ==
                                                                      TypeProvenanceRank::kHeuristicSuggestion
                                                                  ? 0 : 1];
        check(loserFact->rank == TypeProvenanceRank::kHeuristicSuggestion &&
              loserFact->bound() == TypeProofBound::kSuggestive && loserFact->confidence == 100,
              "the suppressed heuristic keeps its own confidence and suggestive bound");
        const auto guessConflict = contested.provenance().conflicts();
        check(guessConflict.size() == 1 && guessConflict[0].reasons.size() == 1 &&
              guessConflict[0].reasons[0] == TypeProvenanceReason::kOutranked && !guessConflict[0].tied,
              "the heuristic loses for the recorded reason 'outranked'");
        const auto guessView = contested.renderDefinitions();
        check(guessView.find("conflict  heuristic suggestion: Handle=u64 [suggestive] (outranked by a stronger "
                             "origin) confidence 100/100") != std::string::npos,
              "the view states the lowering reason and the confidence that did not help");

        // A runtime observation is a sample: it beats a guess and loses to
        // analysis evidence, and it never reports itself as proven.
        DataTypeManager observed;
        check(observed.observe("Header=struct{tag:u32}", {"run:3@0x4000"}, 90).ok(),
              "runtime observation recorded with its run and address");
        const auto* sample = observed.provenance().effective("Header");
        check(sample != nullptr && sample->rank == TypeProvenanceRank::kRuntimeObservation &&
              sample->bound() == TypeProofBound::kSampled && !observed.provenance().proven("Header"),
              "one observed run is sampled, not proven");
        check(sample->dependencies == std::vector<std::string>{"run:3@0x4000"},
              "the observation keeps the generation and address it came from");
        check(observed.propose("Guess=u32", TypeProvenanceRank::kHeuristicSuggestion, kCaveatNone, 100).ok(),
              "heuristic next to an observation");
        check(observed.provenance().conflicts().empty(), "observation and heuristic describe different subjects");
        const auto observedView = observed.renderDefinitions();
        check(observedView.find("runtime observation: Header=struct{tag:u32} [sampled]") != std::string::npos &&
              observedView.find("depends on run:3@0x4000") != std::string::npos,
              "a sampled fact is rendered as sampled and names its dependency");
        check(observed.propose("Header=struct{tag:u32;value:u64}", TypeProvenanceRank::kAnalysisEvidence).ok(),
              "analysis evidence against the observation");
        check(layout(observed, "Header").size == 16 && observed.provenance().proven("Header"),
              "all-path analysis evidence beats a single observation");
        const auto observationConflict = observed.provenance().conflicts();
        check(observationConflict.size() == 1 && observationConflict[0].reasons.size() == 1 &&
              observationConflict[0].reasons[0] == TypeProvenanceReason::kOutranked,
              "the observation loses for the recorded reason 'outranked'");

        // A caveat at equal rank is its own reason, distinct from a rank loss and
        // from a tie: the origin classes are equal, the metadata is not as good.
        DataTypeManager caveated;
        check(caveated.declare("Record=struct{a:u8}", TypeProvenanceRank::kDebugFact).ok(),
              "supported debug fact");
        check(caveated.declare("Record=struct{a:u8;b:u8}", TypeProvenanceRank::kDebugFact,
                               kCaveatStaleImport).ok(),
              "stale debug fact of the same rank");
        const auto caveatConflict = caveated.provenance().conflicts();
        check(caveatConflict.size() == 1 && !caveatConflict[0].tied && caveatConflict[0].reasons.size() == 1 &&
              caveatConflict[0].reasons[0] == TypeProvenanceReason::kCaveated,
              "the caveat, not the rank, is the recorded reason");
        check(layout(caveated, "Record").size == 1, "the supported debug fact wins over the caveated one");

        // Two proven facts of one rank with different values are a tie, and a tie
        // is contested, so `proven` is false even though both facts are proven.
        DataTypeManager equal;
        check(equal.propose("Item=u32", TypeProvenanceRank::kAnalysisEvidence).ok(), "first analysis fact");
        check(equal.provenance().proven("Item"), "a lone proven fact is proven");
        check(equal.propose("Item=u64", TypeProvenanceRank::kAnalysisEvidence).ok(), "second analysis fact");
        const auto tieConflict = equal.provenance().conflicts();
        check(tieConflict.size() == 1 && tieConflict[0].tied && tieConflict[0].reasons.size() == 1 &&
              tieConflict[0].reasons[0] == TypeProvenanceReason::kEqualRank,
              "an equal-rank disagreement records 'equal rank'");
        check(!equal.provenance().proven("Item"), "a contested subject is not reported as proven");
        check(equal.provenance().bound("Item") == TypeProofBound::kProven &&
              equal.provenance().bound("Absent") == TypeProofBound::kSuggestive,
              "the bound stays a property of the fact while absence is suggestive");

        // Evidence accumulates on a repeated identical fact: dependencies merge
        // sorted and deduplicated instead of the second sighting being dropped.
        DataTypeManager repeated;
        check(repeated.propose("Node=u64", TypeProvenanceRank::kAnalysisEvidence, kCaveatNone, 10,
                               {"0x401000:ssa", "0x400f00:ssa"}).ok(), "analysis fact with two dependencies");
        check(repeated.propose("Node=u64", TypeProvenanceRank::kAnalysisEvidence, kCaveatNone, 70,
                               {"0x400f00:ssa", "0x402000:ssa"}).ok(), "same fact from a second site");
        check(repeated.provenance().facts().size() == 1, "an identical fact is not duplicated");
        check(repeated.provenance().effective("Node")->dependencies ==
                  std::vector<std::string>({"0x400f00:ssa", "0x401000:ssa", "0x402000:ssa"}),
              "dependencies merge sorted and deduplicated");
        check(repeated.provenance().effective("Node")->confidence == 70,
              "the higher confidence of the two sightings is kept");

        // Version 3 carries rank, caveat, confidence and dependencies, and the
        // older versions stay readable so existing projects keep loading.
        const auto boundsWire = repeated.serialize();
        check(boundsWire.rfind("MINT_TYPES 3 8\n", 0) == 0, "a fact with evidence uses the version 3 format");
        check(boundsWire.find("A;c70;d0x400f00:ssa,0x401000:ssa,0x402000:ssa Node=u64") != std::string::npos,
              "the record states confidence and dependencies");
        DataTypeManager boundsReread;
        check(boundsReread.deserialize(boundsWire).ok() &&
              boundsReread.provenance().effective("Node")->confidence == 70 &&
              boundsReread.provenance().effective("Node")->dependencies.size() == 3,
              "version 3 roundtrip keeps confidence and dependencies");
        DataTypeManager versionTwo;
        check(versionTwo.deserialize("MINT_TYPES 2 8\nA Item=u32\nD Packet=struct{tag:u8}\n").ok() &&
              versionTwo.provenance().facts().size() == 2 &&
              versionTwo.provenance().effective("Item")->confidence == 0 &&
              versionTwo.provenance().effective("Item")->dependencies.empty(),
              "a version 2 record still parses with default bound evidence");
        DataTypeManager versionOne;
        check(versionOne.deserialize("MINT_TYPES 1 8\nSolo=u8\n").ok() &&
              versionOne.provenance().effective("Solo")->rank == TypeProvenanceRank::kUserDeclaration,
              "a version 1 library is still all user declarations");

        // Negative validation: bad evidence is refused, and a refused record
        // leaves the library as it was.
        TypeProvenance invalid;
        check(!invalid.add("High", "u8", TypeProvenanceRank::kAnalysisEvidence, kCaveatNone, 101).ok(),
              "confidence above 100 is rejected");
        check(invalid.add("High", "u8", TypeProvenanceRank::kAnalysisEvidence, kCaveatNone, 100).ok(),
              "confidence exactly 100 is accepted");
        std::vector<std::string> wideDependencies;
        for (unsigned i = 0; i < 9; ++i) wideDependencies.push_back("dep" + std::to_string(i));
        check(!invalid.add("Wide", "u8", TypeProvenanceRank::kAnalysisEvidence, kCaveatNone, 0,
                           wideDependencies).ok(),
              "more than eight distinct dependencies is rejected");
        check(!invalid.add("Long", "u8", TypeProvenanceRank::kAnalysisEvidence, kCaveatNone, 0,
                           {std::string(97, 'd')}).ok(),
              "a dependency over 96 bytes is rejected");
        check(!invalid.add("Comma", "u8", TypeProvenanceRank::kAnalysisEvidence, kCaveatNone, 0,
                           {"a,b"}).ok(),
              "a dependency containing the record separator is rejected");
        check(invalid.facts().size() == 1, "rejected facts do not enter the store");
        DataTypeManager invalidWire;
        const auto beforeInvalid = invalidWire.serialize();
        check(!invalidWire.deserialize("MINT_TYPES 3 8\nA;c150 Bad=u8\n").ok() &&
              invalidWire.serialize() == beforeInvalid,
              "a broken version 3 record leaves the library untouched");
        check(!invalidWire.deserialize("MINT_TYPES 3 8\nA;d Bad=u8\n").ok(),
              "an empty dependency list is rejected");
    }

    check(demangleSymbol("_ZN3Foo3barEi") == "Foo::bar(int)", "C++ demangle");    check(demangleSymbol("_ZTV3Foo") == "vtable for Foo", "vtable symbol display");
    check(demangleSymbol("_ZTI3Foo") == "typeinfo for Foo", "RTTI symbol display");
    check(demangleSymbol("_Zinvalid") == "_Zinvalid", "invalid demangle fallback");
    check(demangleSymbol("malloc") == "malloc", "ordinary symbol unchanged");
    const std::string longSymbol = "_Z" + std::string(4097, 'A');
    check(demangleSymbol(longSymbol) == longSymbol, "demangle input budget");
    std::cout << "types/demangle checks: " << checks << " passed\n";
}
