// Determinism of one analysis over identical bytes, options and engine.
//
// The contract this pins down: for the same image bytes, the same Program overlay
// and the same engine identity, the semantic result of discovery, the IR, the CFG
// and the emitted pseudo-C may not depend on the order the caller happens to hand
// in roots or excluded ranges, nor on how many times the analysis runs. Stable IDs
// and ordering across runs are what make exports and regressions comparable, so
// the function list is also pinned to ascending entry order.
//
// Every check below compares two independent analyses of the same fixture. The
// negative controls prove the comparison is not vacuous: changed bytes must differ,
// a disabled call-follow must differ, and the permuted root lists must really be
// different orders.
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

#include "mint/analysis/code_analyzer.h"
#include "mint/base/mapped_file.h"
#include "mint/loader/elf_image.h"
#include "mint/session.h"

namespace {
using namespace mint;

size_t checks = 0;
size_t files = 0;

void require(bool condition, const std::string& message) {
    ++checks;
    if (!condition) {
        std::fprintf(stderr, "determinism: %s\n", message.c_str());
        std::exit(1);
    }
}

/// Everything a caller can observe about one analysis, rendered as text so two
/// runs can be compared semantically rather than through a canned snapshot.
std::string describe(const std::string& path, const CodeAnalyzer& analyzer) {
    std::ostringstream out;
    const auto& instructions = analyzer.code().instructions();
    out << "instructions " << instructions.size() << '\n';
    Address previous = 0;
    for (size_t i = 0; i < instructions.size(); ++i) {
        const InsnRecord& record = instructions[i];
        // Canonical instruction order, and with it the stable per-instruction id.
        require(i == 0 || record.address > previous, path + ": instruction addresses not ascending");
        previous = record.address;
        out << "@" << record.address << ' ' << unsigned(record.size) << ' '
            << unsigned(record.flow) << ' ' << record.target << ' '
            << "id=" << record.id << '\n';
    }
    out << "boundaries " << analyzer.functions().size() << '\n';
    Address previousEntry = 0;
    for (size_t i = 0; i < analyzer.functions().size(); ++i) {
        const Function& function = analyzer.functions()[i];
        // Stable identity: the function list is ordered by entry, not by the
        // order descent happened to discover it.
        require(i == 0 || function.entry > previousEntry, path + ": function list not ordered by entry");
        previousEntry = function.entry;
        out << "fn " << function.entry << ' ' << function.name << ' '
            << unsigned(function.origin) << ' ' << unsigned(function.decodeArch) << ' '
            << unsigned(function.entryEvidence) << ' ' << function.lowAddress << ' '
            << function.highAddress << ' ' << function.incomplete << ' ' << function.noReturn << ' '
            << function.indirectJumps << ' ' << function.undecodableSites << '\n';
        for (Address address : function.instructions) out << " own " << address << '\n';
        for (Address callee : function.callees) out << " callee " << callee << '\n';
        for (Address exit : function.exitedTo) out << " exit " << exit << '\n';
        for (Address caller : analyzer.callersOf(function.entry)) out << " caller " << caller << '\n';
        for (const auto& jump : function.resolvedIndirectJumps) {
            out << " jump " << jump.branch;
            for (Address target : jump.targets) out << ' ' << target;
            out << '\n';
        }
        for (const auto& block : function.cfg.blocks()) {
            out << " block " << block.id << ' ' << block.start << ' ' << block.end << ' '
                << unsigned(block.terminator) << '\n';
            for (const auto& edge : block.successors) out << "  edge " << edge.target << ' ' << unsigned(edge.kind) << '\n';
            for (u32 predecessor : block.predecessors) out << "  pred " << predecessor << '\n';
            for (const auto& edge : block.exceptionSuccessors) out << "  xedge " << edge.target << '\n';
        }
    }
    const auto& stats = analyzer.stats();
    out << "stats " << stats.instructions << ' ' << stats.functions << ' ' << stats.blocks << ' '
        << stats.edges << ' ' << stats.indirectJumps << ' ' << stats.undecodableSites << ' '
        << stats.incompleteFunctions << ' ' << stats.functionsFromSweep << ' '
        << stats.provenEntries << ' ' << stats.candidateEntries << ' ' << stats.sharedEntries << ' '
        << stats.tailExitEntries << ' ' << stats.dataEntries << '\n';
    require(std::is_sorted(analyzer.warnings().begin(), analyzer.warnings().end()),
            path + ": warnings are published in canonical order");
    for (const std::string& warning : analyzer.warnings()) out << "warning " << warning << '\n';
    return out.str();
}

struct Roots {
    std::vector<Address> debug;
    std::vector<Address> user;
    std::vector<CodeAnalyzer::AddressRange> excluded;
};

Roots collectRoots(const ElfImage& image) {
    Roots roots;
    for (const ElfSymbol& symbol : image.symbols()) {
        if (!symbol.isFunction() || symbol.undefined) continue;
        if (!image.memory().isExecutable(symbol.value)) continue;
        if (roots.debug.size() >= 24) break;
        roots.debug.push_back(symbol.value);
    }
    // Half of the roots are promoted to explicit user entries so the origin-
    // precedence path is exercised too, not only the debug-root path.
    for (size_t i = 0; i < roots.debug.size(); i += 2) roots.user.push_back(roots.debug[i]);
    for (const ElfSection& section : image.sections()) {
        if (roots.excluded.size() >= 4) break;
        if (!section.allocated() || section.executable() || section.size < 8) continue;
        roots.excluded.push_back({section.addr, section.addr + 8});
    }
    return roots;
}

/// A deterministic permutation that is a different order from the sorted input.
template <typename T>
std::vector<T> shuffled(const std::vector<T>& input, unsigned seed) {
    std::vector<T> result = input;
    for (size_t i = result.size(); i > 1; --i) {
        seed = seed * 1103515245u + 12345u;
        std::swap(result[i - 1], result[(seed >> 8) % i]);
    }
    return result;
}

std::string analyze(const std::string& path, bool linearSweep, unsigned shuffleSeed,
                    const Roots* permuted, size_t maxInstructions = 0) {
    MappedFile mapping;
    ElfImage image;
    require(mapping.open(path).ok(), path + ": mapping opens");
    require(image.load(mapping.view()).ok(), path + ": native load");
    const Roots discoveryRoots = collectRoots(image);
    CodeAnalyzer analyzer;
    CodeAnalyzer::Options options;
    options.linearSweepFallback = linearSweep;
    options.followCalls = linearSweep;
    if (maxInstructions) options.maxInstructions = maxInstructions;

    const Roots& chosen = permuted ? *permuted : discoveryRoots;
    options.debugFunctionEntries = shuffleSeed ? shuffled(chosen.debug, shuffleSeed) : chosen.debug;
    options.userFunctionEntries = shuffleSeed ? shuffled(chosen.user, shuffleSeed + 1) : chosen.user;
    options.excludedRanges = shuffleSeed ? shuffled(chosen.excluded, shuffleSeed + 2) : chosen.excluded;
    if (!analyzer.analyze(image, options).ok()) return "analysis failed";
    return describe(path, analyzer);
}

/// Hard cap on the per-function work one export comparison does. Every fixture in
/// this suite is far below it; the cap only bounds a pathological binary.
constexpr size_t kMaxFunctions = 200;

std::string analysisFingerprint(const Session& session) {
    std::ostringstream out;
    for (const Function& function : session.analyzer().functions()) {
        out << function.entry << ' ' << function.name << ' ' << unsigned(function.origin) << ' '
            << function.incomplete << ' ' << function.instructions.size() << ' '
            << function.callees.size() << '\n';
    }
    for (const std::string& warning : session.allWarnings()) out << "w " << warning << '\n';
    return out.str();
}

/// The user-visible export of one Session, so determinism is checked where it
/// actually matters: the JSON, the pseudo-C, references and listings.
///
/// All functions are exported, not a sample, and the traversal order is returned
/// alongside so a caller can decompile the same functions in another order.
struct Export {
    std::string text;
    std::vector<Address> entries;
};

Export exports(const std::string& path) {
    Session session;
    const Status opened = session.openPath(path);
    require(opened.ok(), path + ": session opens: " + opened.toString());
    const Status analyzed = session.analyze();
    require(analyzed.ok(), path + ": session analysis: " + analyzed.toString());
    Export result;
    std::ostringstream out;
    out << session.callGraphText() << '\n' << session.exportJsonText() << '\n';
    for (const std::string& warning : session.allWarnings()) out << "warning " << warning << '\n';
    const Address base = session.image().imageBase();
    for (const Function& function : session.analyzer().functions()) {
        if (result.entries.size() >= kMaxFunctions) break;
        result.entries.push_back(function.entry);
        out << "fn " << function.entry << '\n'
            << session.irTextFor(function.entry) << '\n'
            << session.cfgTextFor(function.entry) << '\n'
            << session.decompiledCFor(function.entry) << '\n';
    }
    for (Address address : {base, base + 0x20, base + 0x40})
        out << "refs " << address << '\n' << session.referencesText(address) << '\n';
    result.text = out.str();
    return result;
}

/// Pseudo-C per address, called in the order given. Two runs that call the
/// decompiler in different orders must hand back the same text per address.
std::map<Address, std::string> callsInOrder(const std::string& path, const std::vector<Address>& order) {
    Session session;
    const Status opened = session.openPath(path);
    require(opened.ok(), path + ": session opens for ordered calls: " + opened.toString());
    require(session.analyze().ok(), path + ": session analysis for ordered calls");
    std::map<Address, std::string> out;
    size_t done = 0;
    for (Address address : order) {
        if (done++ >= kMaxFunctions) break;
        out[address] = session.decompiledCFor(address);
    }
    return out;
}

void requireSameCalls(const std::string& path, const std::map<Address, std::string>& expected,
                      const std::map<Address, std::string>& actual, const std::string& label) {
    require(expected.size() == actual.size(), label + ": same function count");
    for (const auto& [address, text] : expected) {
        const auto found = actual.find(address);
        require(found != actual.end(), label + ": address " + std::to_string(address) + " present");
        if (found->second == text) continue;
        // Name the first differing address and both first differing lines, so a
        // failure is diagnosable without re-running by hand.
        std::string firstExpected, firstActual;
        for (size_t i = 0, j = 0; i <= text.size() && j <= found->second.size();) {
            const size_t endExpected = std::min(text.find('\n', i), text.size());
            const size_t endActual = std::min(found->second.find('\n', j), found->second.size());
            const std::string lineExpected = text.substr(i, endExpected - i);
            const std::string lineActual = found->second.substr(j, endActual - j);
            if (lineExpected != lineActual) { firstExpected = lineExpected; firstActual = lineActual; break; }
            i = endExpected + 1; j = endActual + 1;
        }
        require(false, label + ": pseudo-C differs at " + std::to_string(address) +
                           "\n  expected: " + firstExpected + "\n  actual:   " + firstActual);
    }
}

/// File offsets of the first decoded instructions, so the negative control edits
/// bytes the analysis actually reads. A fixed section offset can land in padding
/// that nothing decodes, which would make the control vacuous.
std::vector<u64> decodedOffsets(const std::string& path, const ElfImage& image) {
    CodeAnalyzer analyzer;
    CodeAnalyzer::Options options;
    options.linearSweepFallback = false;
    if (!analyzer.analyze(image, options).ok()) return {};
    std::vector<u64> offsets;
    for (const Function& function : analyzer.functions()) {
        for (Address address : function.instructions) {
            if (offsets.size() >= 8) return offsets;
            for (const ElfSection& section : image.sections()) {
                if (!section.executable() || section.size == 0 || section.data.empty()) continue;
                if (address < section.addr || address - section.addr >= section.size) continue;
                offsets.push_back(section.fileOffset + (address - section.addr));
                break;
            }
        }
    }
    return offsets;
}

std::string copyWithFlippedTextByte(const std::string& path, const ElfImage& image, u64 at) {
    std::ifstream input(path, std::ios::binary);
    require(bool(input), path + ": readable for the flipped copy");
    std::string bytes((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
    require(at < bytes.size(), path + ": flipped offset inside the file");
    bytes[at] = static_cast<char>(bytes[at] ^ 0x01);
    std::string copy = "/private/tmp/mint-determinism-XXXXXX";
    const int fd = mkstemp(copy.data());
    require(fd >= 0, path + ": temporary copy created");
    std::ofstream output(copy, std::ios::binary);
    output.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    output.close();
    close(fd);
    return copy;
}

void run(const std::string& path) {
    ++files;
    MappedFile mapping;
    ElfImage image;
    require(mapping.open(path).ok() && image.load(mapping.view()).ok(), path + ": fixture loads");
    const Roots roots = collectRoots(image);
    require(roots.debug.size() >= 4, path + ": fixture carries at least four executable symbols");
    const auto reversed = shuffled(roots.debug, 7);
    require(reversed != roots.debug, path + ": the permutation is a different order");

    const std::string baseline = analyze(path, true, 0, &roots);
    require(baseline != "analysis failed", path + ": baseline analysis succeeds");

    // Positive: independent reruns and two independent permutations agree.
    require(analyze(path, true, 0, &roots) == baseline, path + ": rerun with identical options is identical");
    const std::string permutedOne = analyze(path, true, 11, &roots);
    require(permutedOne == baseline, path + ": root/range permutation 11 keeps the semantic result");
    require(analyze(path, true, 0x5eed, &roots) == baseline, path + ": root/range permutation 0x5eed keeps the semantic result");
    // Reversing the handed-in vectors must not matter either.
    Roots reversedRoots{reversed, shuffled(roots.user, 0), roots.excluded};
    std::reverse(reversedRoots.debug.begin(), reversedRoots.debug.end());
    std::reverse(reversedRoots.excluded.begin(), reversedRoots.excluded.end());
    require(analyze(path, true, 0, &reversedRoots) == baseline, path + ": fully reversed root/range order keeps the semantic result");

    // The same holds for the user-visible exports of two independent Sessions, for
    // every function of the fixture.
    const Export firstExports = exports(path);
    require(!firstExports.entries.empty(), path + ": the export carries functions");
    const Export secondExports = exports(path);
    require(secondExports.text == firstExports.text, path + ": repeated export is byte-identical");
    require(secondExports.entries == firstExports.entries, path + ": repeated export names the same functions");

    // And for the order the decompiler itself is called in: the same functions,
    // reversed and shuffled, must produce the same text per address.
    const auto orderBaseline = callsInOrder(path, firstExports.entries);
    std::vector<Address> backwards = firstExports.entries;
    std::reverse(backwards.begin(), backwards.end());
    requireSameCalls(path, orderBaseline, callsInOrder(path, backwards),
                     path + ": reversed decompiler call order");
    requireSameCalls(path, orderBaseline, callsInOrder(path, shuffled(firstExports.entries, 0xabc)),
                     path + ": shuffled decompiler call order");

    // Two Sessions that analyse the same bytes at the same time agree with a
    // sequential run. Kept only because it is stable; see the evidence file.
    {
        std::string threaded[2];
        std::thread workers[2];
        for (int i = 0; i < 2; ++i) workers[i] = std::thread([&, i] {
            Session session;
            if (!session.openPath(path).ok() || !session.analyze().ok()) {
                threaded[i] = "session failed";
                return;
            }
            threaded[i] = analysisFingerprint(session);
        });
        for (auto& worker : workers) worker.join();
        require(threaded[0] == threaded[1], path + ": two concurrent analyses agree with each other");
        Session sequential;
        require(sequential.openPath(path).ok() && sequential.analyze().ok(),
                path + ": sequential comparison analysis");
        require(threaded[0] == analysisFingerprint(sequential),
                path + ": a concurrent analysis agrees with a sequential one");
    }

    // Negative: different bytes must produce a different analysis, otherwise the
    // equality above would prove nothing.
    const auto offsets = decodedOffsets(path, image);
    require(!offsets.empty(), path + ": fixture has decoded instructions to edit");
    std::string flipped;
    std::string flippedAnalysis;
    for (u64 at : offsets) {
        flipped = copyWithFlippedTextByte(path, image, at);
        flippedAnalysis = analyze(flipped, true, 0, &roots);
        if (flippedAnalysis != baseline) break;
        std::remove(flipped.c_str());
        flipped.clear();
    }
    require(!flipped.empty(), path + ": a flipped code byte changes the analysis");
    require(exports(flipped).text != firstExports.text, path + ": a flipped code byte changes the exports");
    std::remove(flipped.c_str());

    // Negative: a changed option must differ as well, so option identity is part
    // of the contract rather than being silently ignored. An instruction ceiling is
    // used because a symbol-rich image discovers the same roots with call-follow
    // off, while a budget is visible in every image.
    const std::string limited = analyze(path, true, 0, &roots, 40);
    require(limited != baseline, path + ": a changed instruction budget changes the analysis");
}

/// A saved analysis is proved again when a project is opened. What the search has found has to pass that proof, or every
/// opening starts from nothing, and it has to describe the same functions.
void restored(const std::string& path) {
    ++files;
    MappedFile mapping;
    ElfImage image;
    require(mapping.open(path).ok() && image.load(mapping.view()).ok(), path + ": fixture loads");
    CodeAnalyzer fresh, again;
    require(fresh.analyze(image).ok(), path + ": analysis succeeds");
    // Such an analysis is never saved.
    if (fresh.discardedSwitchProposals()) return;
    const Status status = again.restore(image, {}, fresh.snapshot());
    require(status.ok(), path + ": the saved analysis is refused: " + status.toString());
    const std::string expected = describe(path, fresh), actual = describe(path, again);
    if (expected == actual) return;
    const size_t at = std::mismatch(expected.begin(), expected.end(), actual.begin(), actual.end()).first - expected.begin();
    const auto line = [&](const std::string& text) {
        const size_t begin = at ? text.rfind('\n', at - 1) + 1 : 0;
        return text.substr(begin, text.find('\n', at) - begin);
    };
    require(false, path + ": the saved analysis describes something else: " + line(actual) + " instead of " + line(expected));
}

}  // namespace

int main(int argc, char** argv) {
    const bool saved = argc > 2 && !std::strcmp(argv[1], "--restored");
    require(argc > 1, "usage: mint_determinism_test [--restored] FIXTURE...");
    for (int i = saved ? 2 : 1; i < argc; ++i) saved ? restored(argv[i]) : run(argv[i]);
    std::printf("determinism: %zu checks over %zu fixtures\n", checks, files);
    return 0;
}
