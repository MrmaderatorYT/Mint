#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>
#include <unistd.h>

#include "mint/session.h"
#include "mint/loader/elf_types.h"
#include "mint/version/version_tracking.h"
#include "session_edit_test_hook.h"

using namespace mint;
namespace {
size_t checks = 0;
void require(bool good, const char* message) {
    ++checks;
    if (!good) { std::fprintf(stderr, "version tracking: %s\n", message); std::exit(1); }
}
void success(const Status& status, const char* message) {
    if (!status.ok()) std::fprintf(stderr, "%s\n", status.toString().c_str());
    require(status.ok(), message);
}
struct Files {
    std::vector<std::string> paths;
    ~Files() { for (const auto& path : paths) { ::unlink(path.c_str()); ::unlink((path + ".analysis").c_str()); } }
    std::string make(const std::vector<u8>& bytes, bool absent = false) {
        std::string path = "/private/tmp/mint-version-test-XXXXXX";
        const int fd = ::mkstemp(path.data()); require(fd >= 0, "create unique temporary file"); paths.push_back(path);
        size_t at = 0;
        while (at < bytes.size()) {
            const ssize_t count = ::write(fd, bytes.data() + at, bytes.size() - at);
            if (count < 0 && errno == EINTR) continue;
            require(count > 0, "write fixture"); at += static_cast<size_t>(count);
        }
        require(::close(fd) == 0, "close fixture");
        if (absent) require(::unlink(path.c_str()) == 0, "reserve fresh destination");
        return path;
    }
};
std::vector<u8> contents(const std::string& path) {
    std::ifstream input(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}
std::vector<u8> fixture(Arch arch, unsigned first, unsigned second) {
    std::vector<u8> bytes(40, 0);
    for (unsigned index = 0; index < 2; ++index) {
        const unsigned value = index ? second : first, at = index * 16;
        if (arch == Arch::kAArch64) {
            const u32 mov = 0xd2800000u | (value << 5), ret = 0xd65f03c0;
            for (unsigned i = 0; i < 4; ++i) { bytes[at+i] = static_cast<u8>(mov >> (i*8)); bytes[at+4+i] = static_cast<u8>(ret >> (i*8)); }
        } else { bytes[at] = 0xb8; bytes[at+1] = static_cast<u8>(value); bytes[at+5] = 0xc3; }
    }
    return bytes;
}
void open(Session* session, Files* files, Arch arch, Address base, unsigned first, unsigned second) {
    success(session->openRawPath(files->make(fixture(arch, first, second)), arch, base, base), "open native fixture");
    success(session->attachProject(files->make({}, true)), "attach new project");
    success(session->analyze(), "analyze fixture");
    success(session->editAnnotation(base+16, "function", "code"), "create authoritative second function");
    require(session->analyzer().functions().size() == 2, "two function roots");
}
void tests(Arch arch) {
    Files files; Session source, target, changed, duplicatesLeft, duplicatesRight;
    open(&source, &files, arch, 0x1000, 7, 11); open(&target, &files, arch, 0x2000, 7, 11);
    open(&changed, &files, arch, 0x3000, 9, 11);
    success(source.editAnnotation(0x1000,"name","original_name"), "source user name");
    success(target.editAnnotation(0x2000,"name","target_keeps_name"), "target name has precedence");
    BinaryDiff diff;
    success(compareBinaries(source,target,&diff), "compare shifted functions");
    require(diff.matches.size()==2 && diff.ambiguous.empty(), "shifted and renamed functions match by code");
    for(const auto& pair:diff.matches) require(pair.target-pair.source==0x1000 && pair.kind!=FunctionMatchKind::kSymbolChanged, "content match preserves identity despite user rename");
    success(compareBinaries(source,changed,&diff), "compare differing constants");
    require(diff.matches.size()==1 && diff.matches[0].source==0x1010 && diff.unmatchedSource.size()==1, "different scalar constants are not normalized away");
    open(&duplicatesLeft,&files,arch,0x4000,7,7); open(&duplicatesRight,&files,arch,0x5000,7,7);
    success(compareBinaries(duplicatesLeft,duplicatesRight,&diff), "compare duplicate bodies");
    require(diff.matches.empty() && !diff.ambiguous.empty() && diff.unmatchedSource.size()==2, "duplicate body ambiguity is explicit, never arbitrary");

    success(source.editAnnotation(0x1000,"comment","function comment"), "source comment");
    success(source.editAnnotation(0x1001,"bookmark","inside instruction"), "source instruction-byte bookmark");
    success(source.editAnnotation(0x1010,"prototype","uint64_t(void)"), "source prototype");
    success(source.editAnnotation(0x1024,"comment","unowned raw data"), "source unowned annotation");
    TrackingState state;
    success(confirmFunctionMatch(source,target,0x1000,0x2000,&state), "manually confirm first match");
    success(confirmFunctionMatch(source,target,0x1010,0x2010,&state), "manually confirm second match");
    const auto savedCount = state.confirmed.size();
    require(!confirmFunctionMatch(source,target,0x1000,0x2010,&state).ok() && state.confirmed.size()==savedCount, "one-to-one confirmation rejects conflict atomically");
    require(!confirmFunctionMatch(source,target,0x1001,0x2000,&state).ok(), "nonentry manual match rejected");
    const auto tracking = files.make({},true);
    success(saveTracking(source,target,state,tracking), "persist confirmed tracking state");
    TrackingState restored;
    success(loadTracking(source,target,tracking,&restored), "load pinned tracking state");
    require(restored.confirmed.size()==2 && restored.sourceIdentity==state.sourceIdentity, "portable roundtrip");
    const auto bytes=contents(tracking);
    require(!saveTracking(source,target,state,tracking).ok() && contents(tracking)==bytes, "existing tracking file never overwritten");
    const auto input = files.make(fixture(arch,7,11)); const auto inputBytes=contents(input);
    require(!saveTracking(source,target,state,input).ok() && contents(input)==inputBytes, "source bytes cannot be overwritten");
    auto corrupt=bytes; corrupt.back()^=1;
    require(!loadTracking(source,target,files.make(corrupt),&restored).ok() && restored.confirmed.size()==2, "checksum rejects corruption without replacing output");
    for(size_t size : {size_t(0),size_t(23),bytes.size()-1}) {
        require(!loadTracking(source,target,files.make(std::vector<u8>(bytes.begin(),bytes.begin()+size)),&restored).ok(), "truncated state rejected");
    }
    require(!loadTracking(source,changed,tracking,&restored).ok(), "other target/configuration rejected");

    TransferPlan plan;
    success(planAnnotationTransfer(source,target,state,&plan), "plan explicitly confirmed annotation transfer");
    require(plan.edits.size()==3 && plan.skipped.empty() && plan.conflicts.size()==2, "only mapped nonconflicting rows apply");
    require(plan.conflicts[0].kind=="name" && plan.conflicts[0].reasonKind==TransferConflictKind::kOccupiedTarget && plan.conflicts[0].existing=="target_keeps_name", "the target name is an occupied conflict that keeps its value");
    require(plan.conflicts[1].source==0x1024 && plan.conflicts[1].reasonKind==TransferConflictKind::kUnprovenIdentity, "an unowned address is an unproven identity, not a guess");
    auto forged=plan; forged.edits[0].target=0x2024; TransferResult result;
    require(!applyAnnotationTransfer(source,&target,forged,&result).ok() && target.annotation(0x2000,"comment").empty(), "crafted transfer cannot escape confirmed instruction mapping");
    auto duplicate=plan; duplicate.edits.push_back(duplicate.edits.front());
    require(!applyAnnotationTransfer(source,&target,duplicate,&result).ok(), "duplicate transfer rejected before mutation");
    success(applyAnnotationTransfer(source,&target,plan,&result), "apply confirmed transfer");
    require(result.applied==3 && target.annotation(0x2000,"name")=="target_keeps_name" && target.annotation(0x2000,"comment")=="function comment" && target.annotation(0x2001,"bookmark")=="inside instruction" && target.annotation(0x2010,"prototype")=="uint64_t(void)", "annotations remap and target name survives");
    require(target.annotation(0x2024,"comment").empty() && target.annotation(0x2000,"patch").empty(), "gaps and patches not transferred");
    require(!validateTracking(source,target,state).ok(), "prototype configuration change invalidates old pins");
    const auto report=transferPlanText(plan);
    require(binaryDiffText(diff).find("ambiguity")!=std::string::npos && trackingText(state).find("manual")!=std::string::npos, "usable reports explain confidence");
    require(report.find("identity: 0x1000 -> 0x2000 [proven]")!=std::string::npos && report.find("occupied target")!=std::string::npos && report.find("never do")!=std::string::npos, "transfer preview names the binding, the conflict and the type/patch rule");

    Session stale; open(&stale,&files,arch,0x6000,7,11); TrackingState staleState;
    success(confirmFunctionMatch(source,stale,0x1000,0x6000,&staleState), "confirm stale-plan fixture");
    success(planAnnotationTransfer(source,stale,staleState,&plan), "prepare plan before target edit");
    success(stale.editAnnotation(0x6000,"comment","later target edit"), "target edits after planning");
    require(!applyAnnotationTransfer(source,&stale,plan,&result).ok() && stale.annotation(0x6000,"comment")=="later target edit", "target changes are preserved and stale plan rejected atomically");
}
std::string annotationSet(const Session& session) {
    std::string text;
    for (const auto& entry : session.program().annotations()) text += std::to_string(entry.address) + " " + entry.kind + " = " + entry.value + "\n";
    return text;
}
// One function per 16-byte slot: `mov eax, value` then `ret`, padded with nops.
std::vector<u8> blocks(const std::vector<unsigned>& values) {
    std::vector<u8> bytes(values.size() * 16, 0x90);
    for (size_t i = 0; i < values.size(); ++i) {
        const size_t at = i * 16;
        bytes[at] = 0xb8; bytes[at + 1] = static_cast<u8>(values[i]); bytes[at + 5] = 0xc3;
    }
    return bytes;
}
void raw(Session* session, Files* files, Address base, const std::vector<u8>& bytes) {
    success(session->openRawPath(files->make(bytes), Arch::kX86_64, base, base), "open raw fixture");
    success(session->attachProject(files->make({}, true)), "attach raw project");
    success(session->analyze(), "analyze raw fixture");
}
void roots(Session* session, Address base, size_t count) {
    for (size_t i = 1; i < count; ++i) success(session->editAnnotation(base + i * 16, "function", "code"), "seed function root");
}
const AnnotationTransfer* find(const TransferPlan& plan, const std::string& kind) {
    for (const auto& edit : plan.edits) if (edit.kind == kind) return &edit;
    return nullptr;
}
// DIFF-02: preview, identity binding, conflicts and atomic apply/undo, and the
// per-class contract that keeps types and patches off an approximate match.
void transferContract() {
    Files files; TransferResult result;
    // ---- approximate pair: a name is offered, the type on the same pair is not
    Session fuzzySource, fuzzyTarget;
    raw(&fuzzySource, &files, 0x1000, {0xb8, 7, 0, 0, 0, 0xc3});
    raw(&fuzzyTarget, &files, 0x2000, {0xb8, 9, 0, 0, 0, 0xc3});
    success(fuzzySource.editAnnotation(0x1000, "name", "moved_name"), "approximate source name");
    success(fuzzySource.editAnnotation(0, "type-library", fuzzySource.program().types().serialize()), "approximate source types");
    success(fuzzySource.editAnnotation(0x1000, "patch", "b8 2a 00 00 00"), "approximate source patch");
    TrackingState fuzzy; success(confirmFunctionMatch(fuzzySource, fuzzyTarget, 0x1000, 0x2000, &fuzzy), "confirm approximate pair");
    TransferPlan offer; success(planAnnotationTransfer(fuzzySource, fuzzyTarget, fuzzy, &offer), "preview approximate pair");
    require(offer.edits.empty() && offer.candidates.size() == 1, "an approximate pair offers, never applies");
    require(offer.candidates[0].kind == "name" && offer.candidates[0].binding == TransferBinding::kManualCandidate &&
                offer.candidates[0].sourceMatch == 0x1000 && offer.candidates[0].targetMatch == 0x2000,
            "the offer keeps its identity binding");
    require(offer.conflicts.size() == 2 && offer.conflicts[0].kind == "type-library" && offer.conflicts[0].reasonKind == TransferConflictKind::kUnprovenIdentity &&
                offer.conflicts[1].kind == "patch" && offer.conflicts[1].reasonKind == TransferConflictKind::kUnprovenIdentity,
            "the type and the patch on the same approximate pair are conflicts, not offers");
    const auto offerText = transferPlanText(offer);
    require(offerText.find("offered as") != std::string::npos && offerText.find("manual candidate") != std::string::npos &&
                offerText.find("unproven identity") != std::string::npos,
            "the preview explains the offer and the type conflict");
    success(applyAnnotationTransfer(fuzzySource, &fuzzyTarget, offer, &result), "apply an offer-only plan");
    require(result.applied == 0 && fuzzyTarget.annotation(0x2000, "name").empty() && fuzzyTarget.annotation(0, "type-library").empty(),
            "an unaccepted offer moves nothing");
    TransferPlan accepted; accepted.acceptCandidates = true;
    success(planAnnotationTransfer(fuzzySource, fuzzyTarget, fuzzy, &accepted), "accept the name candidate");
    require(accepted.edits.size() == 1 && accepted.edits[0].binding == TransferBinding::kManualCandidate && accepted.candidates.size() == 1,
            "an accepted candidate becomes an applicable row");
    require(accepted.conflicts.size() == 2 && accepted.conflicts[0].kind == "type-library" && accepted.conflicts[1].kind == "patch", "neither the type nor the patch follows the approximate pair");
    auto unreconciled = accepted; unreconciled.acceptCandidates = false; unreconciled.edits = accepted.candidates;
    require(!applyAnnotationTransfer(fuzzySource, &fuzzyTarget, unreconciled, &result).ok(), "a candidate row without acceptance is refused");
    success(applyAnnotationTransfer(fuzzySource, &fuzzyTarget, accepted, &result), "apply the accepted candidate");
    require(result.applied == 1 && fuzzyTarget.annotation(0x2000, "name") == "moved_name" &&
                fuzzyTarget.annotation(0, "type-library").empty() && fuzzyTarget.annotation(0x2000, "comment").empty(),
            "the name follows the manual pair while the type and the patch stay behind");
    require(fuzzyTarget.annotation(0x2000, "patch").empty(), "the refused patch leaves the target instruction untouched");
    require(transferReceiptText(result.receipt).find("manual candidate") != std::string::npos, "the receipt records the binding class");
    success(undoAnnotationTransfer(&fuzzyTarget, result.receipt), "undo the candidate transfer");
    require(fuzzyTarget.annotation(0x2000, "name").empty(), "undo removes the transferred name");

    // ---- exact identity: every class applies, an occupied target stays a conflict
    Session source, target;
    raw(&source, &files, 0x1000, {0xb8, 7, 0, 0, 0, 0xc3});
    raw(&target, &files, 0x2000, {0xb8, 7, 0, 0, 0, 0xc3});
    const auto types = source.program().types().serialize();
    success(source.editAnnotation(0x1000, "name", "proven_name"), "exact source name");
    success(source.editAnnotation(0x1000, "prototype", "uint64_t(void)"), "exact source prototype");
    success(source.editAnnotation(0x1001, "comment", "exact comment"), "exact source comment");
    success(source.editAnnotation(0, "type-library", types), "exact source types");
    success(target.editAnnotation(0x2000, "name", "target_name"), "occupied target name");
    TrackingState state; success(confirmFunctionMatch(source, target, 0x1000, 0x2000, &state), "confirm exact pair");
    TransferPlan plan; success(planAnnotationTransfer(source, target, state, &plan), "preview exact pair");
    require(plan.candidates.empty() && plan.edits.size() == 3, "exact proof needs no candidate");
    for (const auto& edit : plan.edits) require(edit.binding == TransferBinding::kProvenIdentity && edit.evidence.size() > 10, "every applicable row is proven and explained");
    const auto* typeRow = find(plan, "type-library"); const auto* commentRow = find(plan, "comment");
    require(typeRow && typeRow->sourceMatch == kNoAddress && typeRow->evidence.find("project-level") != std::string::npos, "the project-level type row names its whole-plan binding");
    require(commentRow && commentRow->targetMatch == 0x2000 && commentRow->evidence.find("exact") != std::string::npos, "the comment row names its instruction anchor");
    require(plan.conflicts.size() == 1 && plan.conflicts[0].reasonKind == TransferConflictKind::kOccupiedTarget &&
                plan.conflicts[0].existing == "target_name" && plan.conflicts[0].incoming == "proven_name",
            "the occupied target keeps both the existing and the incoming value");
    const auto beforeExact = annotationSet(target);
    success(applyAnnotationTransfer(source, &target, plan, &result), "apply the proven transfer");
    require(result.applied == 3 && target.annotation(0x2000, "name") == "target_name", "the target name survives and all rows applied");
    require(target.annotation(0x2001, "comment") == "exact comment" && target.annotation(0x2000, "prototype") == "uint64_t(void)" &&
                !target.annotation(0, "type-library").empty(),
            "comment, prototype and types land on their proven targets");
    const auto applied = annotationSet(target);
    success(undoAnnotationTransfer(&target, result.receipt), "undo the proven transfer");
    require(annotationSet(target) == beforeExact, "undo restores exactly the pre-apply annotation set");
    require(target.annotation(0x2001, "comment").empty() && target.annotation(0, "type-library").empty(), "every transferred row is gone");
    success(applyAnnotationTransfer(source, &target, plan, &result), "re-apply for the staleness check");
    success(target.editAnnotation(0x2001, "comment", "later user change"), "user edits a transferred row");
    require(!undoAnnotationTransfer(&target, result.receipt).ok() && target.annotation(0x2001, "comment") == "later user change",
            "undo refuses after the target changed and leaves it untouched");

    // ---- one transaction: an injected failure mid-apply rolls every row back
    Session atomicSource, atomicTarget;
    raw(&atomicSource, &files, 0x1000, {0xb8, 7, 0, 0, 0, 0xc3});
    raw(&atomicTarget, &files, 0x2000, {0xb8, 7, 0, 0, 0, 0xc3});
    const auto atomicTypes = atomicSource.program().types().serialize();
    success(atomicSource.editAnnotation(0x1001, "comment", "atomic comment"), "atomic source comment");
    success(atomicSource.editAnnotation(0x1000, "prototype", "uint64_t(void)"), "atomic source prototype");
    success(atomicSource.editAnnotation(0, "type-library", atomicTypes), "atomic source types");
    TrackingState atomicState; success(confirmFunctionMatch(atomicSource, atomicTarget, 0x1000, 0x2000, &atomicState), "confirm atomic pair");
    TransferPlan atomic; success(planAnnotationTransfer(atomicSource, atomicTarget, atomicState, &atomic), "preview atomic transfer");
    require(atomic.edits.size() == 3, "three rows to interrupt");
    const auto beforeAtomic = annotationSet(atomicTarget);
    size_t edits = 0;
    testing::setSessionEditHooks({[&](const std::string& stage) { return stage != "edit" || ++edits != 2; }});
    const Status failed = applyAnnotationTransfer(atomicSource, &atomicTarget, atomic, &result);
    testing::setSessionEditHooks({});
    require(!failed.ok() && result.rolledBack && result.applied == 0, "a mid-apply failure reports a rolled-back transfer");
    require(annotationSet(atomicTarget) == beforeAtomic, "the rollback restores exactly the pre-apply annotation set");
    require(atomicTarget.analyzed() && atomicTarget.annotation(0x2000, "prototype").empty(), "the target stays analyzed and free of partial rows");
    success(applyAnnotationTransfer(atomicSource, &atomicTarget, atomic, &result), "retry after the injected failure");
    require(result.applied == 3, "the retried transfer applies");
    success(undoAnnotationTransfer(&atomicTarget, result.receipt), "undo the retried transfer");
    require(annotationSet(atomicTarget) == beforeAtomic, "undo after a retry restores the pre-apply set");

    // ---- a patch needs its own proof: an anchored neighbour and the same original bytes
    // Two blocks, so the patched block keeps a proved anchor in the other one. The jump tests what the caller gives.
    const std::vector<u8> branchy = {0xb8, 7, 0, 0, 0, 0x85, 0xff, 0x74, 1, 0xc3, 0xc3};
    Session patchSource, patchTarget;
    raw(&patchSource, &files, 0x1000, branchy);
    raw(&patchTarget, &files, 0x2000, branchy);
    require(patchSource.editAnnotation(0x1000, "patch", "b8 2a 00 00 00").ok(), "source patch");
    TrackingState patchState; success(confirmFunctionMatch(patchSource, patchTarget, 0x1000, 0x2000, &patchState), "confirm the patched pair");
    TransferPlan patchPlan; success(planAnnotationTransfer(patchSource, patchTarget, patchState, &patchPlan), "preview the patched pair");
    const auto* patchRow = find(patchPlan, "patch");
    require(patchRow && patchRow->target == 0x2000 && patchRow->binding == TransferBinding::kProvenIdentity &&
                patchRow->evidence.find("identical original file bytes") != std::string::npos,
            "the patch is proven by its neighbour and the identical original bytes");
    success(applyAnnotationTransfer(patchSource, &patchTarget, patchPlan, &result), "apply the proven patch");
    require(patchTarget.annotation(0x2000, "patch") == "b8 2a 00 00 00", "the patch lands on the proved address");
    require(patchTarget.programListing(0x2000, 1).front().text.find("0x2a") != std::string::npos, "the patched instruction is the effective one");
    success(undoAnnotationTransfer(&patchTarget, result.receipt), "undo the proven patch");
    require(patchTarget.annotation(0x2000, "patch").empty() && patchTarget.programListing(0x2000, 1).front().text.find("0x2a") == std::string::npos,
            "undo restores the original instruction");

    // ---- ambiguity and an empty preview
    Session ambiguousSource, ambiguousTarget, spareTarget;
    raw(&ambiguousSource, &files, 0x1000, blocks({7, 7, 11, 13}));
    roots(&ambiguousSource, 0x1000, 4);
    raw(&ambiguousTarget, &files, 0x2000, blocks({7, 7, 11, 13}));
    roots(&ambiguousTarget, 0x2000, 4);
    raw(&spareTarget, &files, 0x2000, blocks({7, 7, 11}));
    roots(&spareTarget, 0x2000, 3);
    success(ambiguousSource.editAnnotation(0x1000, "name", "duplicate_name"), "ambiguous source name");
    success(ambiguousSource.editAnnotation(0x1030, "name", "nowhere"), "unmatched source name");
    TrackingState ambiguousState; success(confirmFunctionMatch(ambiguousSource, ambiguousTarget, 0x1020, 0x2020, &ambiguousState), "confirm the distinct pair");
    TransferPlan ambiguous; success(planAnnotationTransfer(ambiguousSource, ambiguousTarget, ambiguousState, &ambiguous), "preview ambiguous pair");
    require(ambiguous.edits.empty() && ambiguous.candidates.empty(), "an unconfirmed duplicate pair moves nothing");
    require(ambiguous.ambiguous.size() == 1 && ambiguous.ambiguous[0].sources.size() == 2 && ambiguous.ambiguous[0].targets.size() == 2,
            "the ambiguity is reported instead of guessed");
    std::vector<Address> listed = ambiguous.ambiguous[0].targets;
    require(std::find(listed.begin(), listed.end(), 0x2000) != listed.end() && std::find(listed.begin(), listed.end(), 0x2010) != listed.end(),
            "the ambiguity lists both candidate targets");
    const auto ambiguousText = transferPlanText(ambiguous);
    require(ambiguousText.find("Ambiguous pair group") != std::string::npos && ambiguousText.find("0x2000") != std::string::npos &&
                ambiguousText.find("0x2010") != std::string::npos,
            "the preview shows both ambiguous candidates");
    for (const auto& issue : ambiguous.skipped) require(issue.kind != "name" || issue.reason.find("no confirmed pair") != std::string::npos, "an unmatched name is skipped with its reason");
    Session unmatchedSource;
    raw(&unmatchedSource, &files, 0x1000, blocks({7, 7, 11, 13}));
    roots(&unmatchedSource, 0x1000, 4);
    success(unmatchedSource.editAnnotation(0x1030, "name", "nowhere"), "unmatched name");
    TrackingState unmatchedState; success(confirmFunctionMatch(unmatchedSource, spareTarget, 0x1020, 0x2020, &unmatchedState), "confirm the only overlapping pair");
    TransferPlan empty; success(planAnnotationTransfer(unmatchedSource, spareTarget, unmatchedState, &empty), "preview without a match");
    require(empty.edits.empty() && empty.candidates.empty() && empty.skipped.empty(), "no match gives an empty applicable preview");
    require(empty.conflicts.size() == 1 && empty.conflicts[0].reasonKind == TransferConflictKind::kUnprovenIdentity, "the unmatched name is explained instead of guessed");
    require(transferPlanText(empty).find("0 applicable") != std::string::npos, "the empty preview says so");
}
// One executable segment, no symbols. The addresses deliberately differ
// between builds, so a linker name or equal file offset cannot settle a pair.
std::vector<u8> scalarElf(Arch arch, Address entry, const std::vector<u8>& text) {
    elf::Ehdr header{};
    const u8 ident[] = {0x7f, 'E', 'L', 'F', 2, 1, 1};
    std::memcpy(header.ident, ident, sizeof(ident));
    header.type = elf::kEtDyn;
    header.machine = arch == Arch::kAArch64 ? 183 : 62;
    header.version = 1;
    header.entry = entry;
    header.ehsize = header.phoff = sizeof(header);
    header.phnum = 1;
    header.phentsize = sizeof(elf::Phdr);
    elf::Phdr segment{};
    segment.type = elf::kPtLoad;
    segment.flags = elf::kPfR | elf::kPfX;
    segment.offset = entry == 0x1000 ? 0x100 : 0x200;
    segment.vaddr = entry;
    segment.filesz = segment.memsz = text.size();
    segment.align = 1;
    std::vector<u8> bytes(segment.offset, 0);
    std::memcpy(bytes.data(), &header, sizeof(header));
    std::memcpy(bytes.data() + sizeof(header), &segment, sizeof(segment));
    bytes.insert(bytes.end(), text.begin(), text.end());
    return bytes;
}

// DIFF-01. These are tiny straight-line integer leaves, analyzed only as data.
void scalarCandidates() {
    Files files;
    auto check = [&](Arch arch, const std::vector<u8>& a, const std::vector<u8>& b, bool expected, const char* why) {
        Session left, right;
        success(left.openPath(files.make(scalarElf(arch, 0x1000, a))), "open scalar source");
        success(right.openPath(files.make(scalarElf(arch, 0x2000, b))), "open scalar target");
        success(left.analyze(), "discover scalar source");
        success(right.analyze(), "discover scalar target");
        BinaryDiff diff;
        success(compareBinaries(left, right, &diff), "compare scalar leaves");
        if (!expected) {
            require(diff.matches.empty() && diff.ambiguous.empty() &&
                    diff.unmatchedSource.size() == 1 && diff.unmatchedTarget.size() == 1, why);
            return;
        }
        require(diff.matches.size() == 1 && diff.matches[0].kind == FunctionMatchKind::kScalarCandidate &&
                diff.matches[0].source == 0x1000 && diff.matches[0].target == 0x2000 && diff.ambiguous.empty(), why);
        require(diff.sourceFunctions[0].normalizedCode != diff.targetFunctions[0].normalizedCode,
                "a scalar hint does not rewrite the decoded fingerprint");
        const auto first = binaryDiffText(diff);
        success(compareBinaries(left, right, &diff), "repeat comparison");
        require(binaryDiffText(diff) == first && first.find("[scalar return candidate]") != std::string::npos,
                "repeat comparison is deterministic and visibly tentative");
    };
    const std::vector<u8> x86a{0x89,0xf9, 0x01,0xf1, 0x89,0xc8, 0xc3}; // ecx = edi + esi, eax = ecx
    const std::vector<u8> x86b{0x41,0x89,0xf2, 0x41,0x01,0xfa, 0x44,0x89,0xd0, 0xc3}; // r10d = esi + edi
    const std::vector<u8> direct{0x89,0xf8, 0x01,0xf0, 0xc3}; // eax = edi + esi
    check(Arch::kX86_64, x86a, x86b, true, "x86 scratch allocation and commuted add");
    check(Arch::kX86_64, x86a, direct, true, "x86 copy elimination");
    check(Arch::kX86_64, direct, {0x90,0x89,0xf8,0x01,0xf0,0xc3}, true, "inserted NOP");
    check(Arch::kX86_64, direct, {0x48,0x89,0xf8,0x48,0x01,0xf0,0xc3}, false, "64-bit add differs from 32-bit add");
    check(Arch::kX86_64, direct, {0x89,0xf8,0x01,0xd0,0xc3}, false, "a different input is significant");
    check(Arch::kX86_64, direct, {0x89,0xf8,0x01,0xf0,0x89,0x07,0xc3}, false, "an additional memory store rejects the hint");
    check(Arch::kX86_64, direct, {0x89,0xf8,0x01,0xf0,0xc2,0x08,0x00}, false, "ret with extra stack cleanup is different");
    check(Arch::kX86_64, {0x89,0xf8,0x29,0xf0,0xc3}, {0x89,0xf0,0x29,0xf8,0xc3}, false, "subtraction is ordered");
    const std::vector<u8> arm{8,0,1,0x0b, 0xe0,3,8,0x2a, 0xc0,3,0x5f,0xd6}; // w8 = w0 + w1, w0 = w8
    check(Arch::kAArch64, arm, {0x29,0,0,0x0b, 0xe0,3,9,0x2a, 0xc0,3,0x5f,0xd6},
          true, "AArch64 scratch register w9 and commuted add");
    check(Arch::kAArch64, arm, {0,0,1,0x0b, 0xc0,3,0x5f,0xd6}, true, "AArch64 eliminated copy");
    check(Arch::kAArch64, arm, {0,0,1,0x8b, 0xc0,3,0x5f,0xd6}, false, "AArch64 64-bit result differs");
    check(Arch::kAArch64, arm, {0,0,1,0x4b, 0xc0,3,0x5f,0xd6}, false, "a different opcode is significant");

    auto two = x86a;
    two.resize(16, 0x90);
    two.insert(two.end(), direct.begin(), direct.end());
    Session duplicate, target;
    raw(&duplicate, &files, 0x1000, two);
    roots(&duplicate, 0x1000, 2);
    raw(&target, &files, 0x2000, x86b);
    BinaryDiff tied;
    success(compareBinaries(duplicate, target, &tied), "compare two scalar expressions with a single target");
    require(tied.matches.empty() && tied.ambiguous.size() == 1 &&
            tied.ambiguous[0].sources == std::vector<Address>{0x1000, 0x1010} &&
            tied.ambiguous[0].targets == std::vector<Address>{0x2000}, "a many-to-one hint stays ambiguous");
    success(compareBinaries(target, duplicate, &tied), "compare the same pair in reverse");
    require(tied.matches.empty() && tied.ambiguous.size() == 1 && tied.ambiguous[0].targets.size() == 2,
            "one-to-many hint never breaks a tie by address");

    Session workspace;
    raw(&workspace, &files, 0x1000, x86a);
    success(workspace.editAnnotation(0x1000, "comment", "keep on source"), "annotate candidate");
    success(workspace.openComparison(files.make(x86b), files.make({}, true), Arch::kX86_64, 0x2000, 0x2000), "open comparison");
    std::string text;
    success(workspace.comparisonCommand("diff", 0, 0, "", &text), "get the UI comparison report");
    require(text.find("0x1000 -> 0x2000 [scalar return candidate]") != std::string::npos, "the facade reports the hint");
    success(workspace.comparisonCommand("preview", 0, 0, "", &text), "preview before confirmation");
    require(text.find("no confirmed function pairs") != std::string::npos, "comparison grants no transfer authority");
    success(workspace.comparisonCommand("confirm", 0x1000, 0x2000, "", &text), "explicitly bind the pair");
    require(text.find("0x1000 -> 0x2000 [manual") != std::string::npos, "confirmation is distinct from a candidate");
    success(workspace.comparisonCommand("preview", 0, 0, "", &text), "check instruction-level proof after confirmation");
    require(text.find("0 applicable") != std::string::npos, "a scalar match cannot authorize a changed instruction");
}

void insertedInstructions(){
    Files files;Session source,target;const std::vector<u8> a={0xb8,7,0,0,0,0xc3},b={0x90,0xb8,7,0,0,0,0xc3};
    success(source.openRawPath(files.make(a),Arch::kX86_64,0x1000,0x1000),"open correspondence source");success(source.attachProject(files.make({},true)),"attach correspondence source project");success(source.analyze(),"analyze correspondence source");
    success(target.openRawPath(files.make(b),Arch::kX86_64,0x2000,0x2000),"open inserted instruction target");success(target.attachProject(files.make({},true)),"attach correspondence target project");success(target.analyze(),"analyze inserted instruction target");
    std::vector<InstructionCorrespondence> pairs;success(correspondInstructions(source,target,0x1000,0x2000,&pairs),"decode instruction correspondence");
    require(pairs.size()==2&&pairs[0].source==0x1000&&pairs[0].target==0x2001&&pairs[1].target==0x2006,"inserted nop preserves exact semantic instruction anchors");
    success(source.editAnnotation(0x1001,"comment","immediate byte"),"comment inside moved instruction");TrackingState tracking;success(confirmFunctionMatch(source,target,0x1000,0x2000,&tracking),"authorize inserted function pair");TransferPlan plan;success(planAnnotationTransfer(source,target,tracking,&plan),"plan inserted instruction transfer");require(plan.edits.size()==1&&plan.edits[0].target==0x2002,"inside-instruction annotation follows exact instruction not old offset");
    TransferResult result;success(applyAnnotationTransfer(source,&target,plan,&result),"apply inserted instruction transfer");require(target.annotation(0x2002,"comment")=="immediate byte"&&target.annotation(0x2001,"comment").empty(),"moved annotation uses width-correct byte offset");
}
void movedBlocks(){
    Files files;Session source,target,changed;
    // `test edi, edi`: what the code itself puts into the register would decide the jump.
    const std::vector<u8> a={0xb8,0,0,0,0,0x85,0xff,0x74,6,0xb8,11,0,0,0,0xc3,0xb8,7,0,0,0,0xc3};
    std::vector<u8> b(31,0);const std::vector<u8> taken={0xb8,7,0,0,0,0xc3},entry={0xb8,0,0,0,0,0x85,0xff,0x74,0xe7,0xb8,11,0,0,0,0xc3};std::copy(taken.begin(),taken.end(),b.begin());std::copy(entry.begin(),entry.end(),b.begin()+16);
    success(source.openRawPath(files.make(a),Arch::kX86_64,0x1000,0x1000),"open moved-CFG source");success(source.attachProject(files.make({},true)),"attach moved-CFG source");success(source.analyze(),"analyze moved-CFG source");
    success(target.openRawPath(files.make(b),Arch::kX86_64,0x2000,0x2010),"open block-reordered target");success(target.attachProject(files.make({},true)),"attach block-reordered target");success(target.analyze(),"analyze block-reordered target");
    std::vector<InstructionCorrespondence> pairs;success(correspondInstructions(source,target,0x1000,0x2010,&pairs),"correspond actual reordered CFG");
    require(pairs.size()==7,"all exact instructions survive physical basic-block permutation");
    bool takenMapped=false,branchMapped=false;for(const auto& pair:pairs){if(pair.source==0x100f&&pair.target==0x2000)takenMapped=true;if(pair.source==0x1007&&pair.target==0x2017)branchMapped=true;}require(takenMapped&&branchMapped,"direct branch remains authorized only when its relocated target maps exactly");
    success(source.editAnnotation(0x1010,"comment","taken immediate"),"annotate moved basic block");TrackingState state;success(confirmFunctionMatch(source,target,0x1000,0x2010,&state),"confirm reordered function pair");TransferPlan plan;success(planAnnotationTransfer(source,target,state,&plan),"plan reordered-block annotation transfer");require(plan.edits.size()==1&&plan.edits[0].target==0x2001,"annotation follows reordered block rather than instruction ordinal");
    auto altered=b;altered[1]=9;success(changed.openRawPath(files.make(altered),Arch::kX86_64,0x2000,0x2010),"open changed-block target");success(changed.analyze(),"analyze changed-block target");success(correspondInstructions(source,changed,0x1000,0x2010,&pairs),"derive partial changed-CFG correspondence");
    bool changedTakenMapped=false,changedBranchMapped=false;for(const auto& pair:pairs){if(pair.source==0x100f)changedTakenMapped=true;if(pair.source==0x1007)changedBranchMapped=true;}require(!changedTakenMapped&&!changedBranchMapped,"changed arithmetic block and branch-to-unproven target remain untransferable");
}
} // namespace
int main() { scalarCandidates(); tests(Arch::kAArch64); tests(Arch::kX86_64);insertedInstructions();movedBlocks();transferContract(); std::printf("version tracking: %zu checks passed\n",checks); return 0; }
