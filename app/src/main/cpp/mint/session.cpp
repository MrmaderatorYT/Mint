#include "mint/session.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <cstdio>
#include <map>
#include <set>
#include <unordered_map>

#include <sys/stat.h>

#include "mint/analysis/jump_table_recovery.h"
#include "mint/analysis/callee_cleanup.h"
#include "mint/analysis/no_return.h"
#include "mint/ir/tail_exits.h"
#include "mint/base/log.h"
#include "mint/base/analysis_budget.h"
#include "mint/base/utf8.h"
#include "mint/ir/lifter_dalvik.h"
#include "mint/loader/image_text.h"
#include "mint/ir/registers.h"
#include "mint/obfuscation/deobfuscator.h"

namespace mint {

Session::~Session(){plugins_.noteCleanExit();}

namespace {
constexpr size_t artifactIndex(invalidation::Artifact artifact) { return static_cast<size_t>(artifact); }
}

void Session::trimDerivedMemory() {
    renderedIr_.clear();
    renderedCfg_.clear();
    renderedReports_.clear();
    typeHeader_ = {};
    dropDerivedBodies();
}

void Session::beginOpen() {
    cancel_.store(false, std::memory_order_relaxed);
    pluginEventWarnings_.clear();
    externalDebugDigest_.clear();
    // Opening replaces the file mapping. Never carry a project/cache identity or
    // borrowed memory blocks over to a different source, even after a failed open.
    loaded_=false;analyzed_=false;program_=Program{};programReport_={};
    interrupted_.clear();
    // Explicitly trusted extensions belong to this Session, not its current
    // Program. Fresh Sessions never auto-load plugins from a project. Keeping
    // these here also allows decoder plugins to be loaded before raw import.
    debugger_.disconnect();comparison_.reset();tracking_={};
    prototypeEvidence_={};prototypeEvidenceBuilt_=false;
    signatures_=SignatureLibrary{};
    analysisCachePath_.clear();analysisCacheDiagnostic_.clear();
    analysisMode_="none";analysisReason_.clear();analysisFunctionsUpdated_=0;
    artifactEpoch_.fill(1);artifactStale_.fill(false);artifactStaleAt_.fill(0);
    artifactBuiltAt_.fill(0);for(auto& cause:artifactCause_)cause.clear();
    artifactBuilds_.fill(0);
    trimDerivedMemory();
    analysisOverrides_.clear();
    allowCacheRestore_=true;detectorFindings_.clear();debugInfo_={};referenceGroupsUpdated_=0;
    analysisPhase_.store(AnalysisPhase::kIdle, std::memory_order_relaxed);
    progress_.store(0);kind_=InputKind::kElf;image_=ElfImage{};
}

Status Session::openPath(const std::string& path, const cancellation::Probe& stop) try {
    beginOpen();
    cancellation::Scope scope(cancel_, stop);
    cancellation::checkpoint();
    Status status = file_.open(path);
    if (!status.ok()) return status;
    return finishOpen();
} catch (const cancellation::Stopped&) {
    return Status::error(ErrorCode::kCancelled, "open cancelled");
}

Status Session::openFd(int fd, const cancellation::Probe& stop) try {
    beginOpen();
    cancellation::Scope scope(cancel_, stop);
    cancellation::checkpoint();
    Status status = file_.openFd(fd);
    if (!status.ok()) return status;
    return finishOpen();
} catch (const cancellation::Stopped&) {
    return Status::error(ErrorCode::kCancelled, "open cancelled");
}

Status Session::finishOpen() {
    const ByteView data = file_.view();
    if (data.size() >= 4 && std::memcmp(data.data(), "dex\n", 4) == 0) {
        Status status = dex_.load(data);
        if (!status.ok()) return status;
        kind_ = InputKind::kDex;
        cancellation::checkpoint();
        loaded_ = true;
        return Status::success();
    }

    if (data.size() >= 4 && data.data()[0] == 'P' && data.data()[1] == 'K') {
        Status status = zip_.open(data);
        if (!status.ok()) return status;
        status = zip_.extract("classes.dex", &dexStorage_);
        if (status.code() == ErrorCode::kTooLarge) return status;
        if (!status.ok()) return Status::error(
            ErrorCode::kBadFormat, "APK has no readable classes.dex: " + status.toString());
        status = dex_.load(ByteView(dexStorage_.data(), dexStorage_.size()));
        if (!status.ok()) return status;
        kind_ = InputKind::kApk;
        cancellation::checkpoint();
        loaded_ = true;
        return Status::success();
    }

    Status status = image_.load(data);
    if (!status.ok()) return status;

    // The renderer is opened here rather than lazily so a failure to get a
    // decoder surfaces at open time, when there is still a sensible error to
    // show, instead of as a blank listing later.
    status = renderer_.open(image_.arch());
    if (!status.ok()) return status;
    // A decoder plugin need not supply lifting semantics; listing remains usable.
    if(lifter_.ready() && lifter_.arch()!=image_.arch())lifter_.open(image_.arch());
    loadDebugInfo();
    cancellation::checkpoint();
    loaded_ = true;
    return Status::success();
}

namespace {
constexpr size_t kMaxSuggestionName = 512;
constexpr size_t kMaxSuggestions = 8;
constexpr size_t kMaxCompDirRows = 512;
constexpr size_t kMaxCompDirs = 2;

std::string suggestionParent(const std::string& path) {
    const auto slash = path.find_last_of('/');
    if (slash == std::string::npos) return std::string();
    return slash == 0 ? std::string("/") : path.substr(0, slash);
}
bool driveAbsolute(const std::string& name) {
    return name.size() > 1 && name[1] == ':' && std::isalpha(static_cast<unsigned char>(name[0]));
}
// Lexical, allocation-bounded normalisation of an untrusted name. `.` and empty
// components are dropped and `..` pops, so a name can never silently point at a
// different file than it looks like. No symlink is resolved and no path is
// stat'ed here.
void normalizeLexical(const std::string& directory, const std::string& name, std::string* out, bool* escaped) {
    const bool rooted = !name.empty() && name[0] == '/';
    // An absolute name keeps its own root; otherwise the directory anchors the
    // result and its leading slash must survive the component split.
    const bool anchored = rooted || (!directory.empty() && directory[0] == '/');
    std::vector<std::string> parts;
    size_t base = 0, popped = 0;
    const auto split = [&](const std::string& text) {
        size_t begin = 0;
        for (;;) {
            const size_t end = text.find('/', begin);
            const std::string piece = text.substr(begin, end == std::string::npos ? std::string::npos : end - begin);
            if (piece == "..") {
                if (parts.size() > base) parts.pop_back();
                else { ++popped; if (!parts.empty()) parts.pop_back(); }
            } else if (!piece.empty() && piece != ".") parts.push_back(piece);
            if (end == std::string::npos) break;
            begin = end + 1;
        }
    };
    if (!rooted) split(directory);
    // Only `..` inside the *name* can leave the input's own directory.
    base = parts.size(); popped = 0;
    split(name);
    *escaped = popped > 0 || parts.empty();
    out->clear();
    if (anchored) out->push_back('/');
    for (const auto& part : parts) {
        if (!out->empty() && out->back() != '/') out->push_back('/');
        out->append(part);
    }
}
std::string buildIdName(const std::vector<u8>& id) {
    static const char hex[] = "0123456789abcdef";
    std::string text;
    for (const u8 byte : id) { text.push_back(hex[byte >> 4]); text.push_back(hex[byte & 15]); }
    if (text.size() < 4) return text;
    return text.substr(0, 2) + "/" + text.substr(2) + ".debug";
}
}  // namespace

std::vector<Session::PathSuggestion> Session::debugPathSuggestions() const {
    std::vector<PathSuggestion> out;
    if (!loaded_ || isDexLike()) return out;
    const std::string directory = suggestionParent(file_.path());
    const bool unanchored = directory.empty();

    const auto add = [&](PathSuggestion::Kind kind, const std::string& raw, const char* debugRoot = nullptr) {
        if (out.size() >= kMaxSuggestions) return;
        for (const auto& kept : out) if (kept.name == raw) return;
        PathSuggestion suggestion;
        suggestion.kind = kind;
        suggestion.name = raw;
        if (raw.empty()) { suggestion.reason = "empty name"; out.push_back(std::move(suggestion)); return; }
        if (raw.size() > kMaxSuggestionName) {
            suggestion.reason = "name exceeds " + std::to_string(kMaxSuggestionName) + " bytes and was not resolved";
            out.push_back(std::move(suggestion));
            return;
        }
        if (debugRoot) {
            // A layout that is neither next to the input nor decided by the file:
            // the canonical spelling helps a user who has a debug directory.
            suggestion.absolute = true;
            bool ignored = false;
            normalizeLexical(std::string(), std::string(debugRoot) + raw, &suggestion.resolved, &ignored);
            suggestion.reason = "canonical layout under the debug directory, not next to the input";
        } else if ((suggestion.absolute = raw[0] == '/' || driveAbsolute(raw))) {
            bool ignored = false;
            normalizeLexical(std::string(), raw, &suggestion.resolved, &ignored);
            suggestion.reason = "absolute path from the file; the input directory plays no part";
        } else {
            normalizeLexical(directory, raw, &suggestion.resolved, &suggestion.escaped);
            if (suggestion.escaped) suggestion.reason = "climbs above the input directory; anchor it explicitly";
            else if (unanchored) suggestion.reason = "the input has no directory (descriptor import); candidate is process-relative";
        }
        if (!suggestion.resolved.empty()) {
            struct stat info {};
            suggestion.exists = ::stat(suggestion.resolved.c_str(), &info) == 0 && S_ISREG(info.st_mode);
        }
        out.push_back(std::move(suggestion));
    };

    const auto section = [&](const char* name) { return image_.findSection(name); };
    if (const auto* link = section(".gnu_debuglink")) {
        std::string name;
        if (link->data.cString(0, &name, 4096)) add(PathSuggestion::Kind::kDebuglink, name);
    }
    if (const auto* note = section(".note.gnu.build-id")) {
        // ElfImage validates the note while loading; re-use its descriptor limits.
        u32 nameSize = 0, descriptorSize = 0;
        if (note->data.read(0, &nameSize) && note->data.read(4, &descriptorSize) &&
            descriptorSize >= 8 && descriptorSize <= 64 && nameSize < 64) {
            const u64 at = 12 + ((u64(nameSize) + 3) & ~u64(3));
            const ByteView descriptor = note->data.subview(at, descriptorSize);
            if (descriptor.size() == descriptorSize)
                add(PathSuggestion::Kind::kBuildId,
                    buildIdName(std::vector<u8>(descriptor.data(), descriptor.data() + descriptor.size())),
#if defined(__ANDROID__)
                    "/system/lib64/debug/.build-id/");
#else
                    "/usr/lib/debug/.build-id/");
#endif
        }
    }
    for (const auto& record : image_.peCodeViewRecords()) add(PathSuggestion::Kind::kPdb, record.path);
    for (const auto& library : image_.neededLibraries()) add(PathSuggestion::Kind::kNeeded, library);
    // DW_AT_comp_dir is already folded into the parsed source rows, so the
    // compile directory is read from text Mint owns rather than re-walked.
    std::vector<std::string> directories;
    for (size_t row = 0; row < debugInfo_.sources.size() && row < kMaxCompDirRows && directories.size() < kMaxCompDirs; ++row) {
        const std::string& file = debugInfo_.sources[row].file;
        const std::string parent = suggestionParent(file);
        if (parent.empty() || parent == "." || parent == "/") continue;
        if (std::find(directories.begin(), directories.end(), parent) == directories.end()) directories.push_back(parent);
    }
    for (const auto& parent : directories) add(PathSuggestion::Kind::kCompDir, parent);
    return out;
}

Status Session::analyze(const cancellation::Probe& stop) {
    return analyzeImpl(stop, false);
}

Status Session::reanalyzeCurrent(const cancellation::Probe& stop) {
    if (!analyzed_) return reanalyze();

    // The mapped bytes, debug model, Program and history are unchanged. Retain
    // discovery by move so cancellation can restore it without another scan.
    analysisPhase_.store(AnalysisPhase::kIdle);
    progress_.store(0);
    CodeAnalyzer previous;
    previous.adoptState(std::move(analyzer_));
    auto findings = std::move(detectorFindings_);
    const auto mode = analysisMode_, reason = analysisReason_, cacheNote = analysisCacheDiagnostic_;
    const auto updated = analysisFunctionsUpdated_;
    invalidateAllArtifacts("reanalyze");
    prototypeEvidence_ = {};
    prototypeEvidenceBuilt_ = false;
    programReport_ = {};
    program_.invalidateReferences();
    analysisCacheDiagnostic_.clear();
    analyzed_ = false;
    const auto status = analyzeImpl(stop, true);
    if (status.ok()) return status;

    analyzer_.adoptState(std::move(previous));
    detectorFindings_ = std::move(findings);
    analysisMode_ = mode;
    analysisReason_ = reason;
    analysisFunctionsUpdated_ = updated;
    analysisCacheDiagnostic_ = cacheNote;
    clearCancel();
    invalidateAllArtifacts("reanalyze rollback");
    markAnalysisArtifactsCurrent();
    analyzed_ = true;
    progress_.store(100);
    analysisPhase_.store(AnalysisPhase::kReady);
    return status;
}

Status Session::analyzeImpl(const cancellation::Probe& stop, bool refreshCurrent) try {
    if (!loaded_) {
        return Status::error(ErrorCode::kInternalError, "session has no open file");
    }
    if (analyzed_) return Status::success();
    dropDerivedBodies();
    cancellation::Scope scope(cancel_, stop);
    cancellation::checkpoint();
    progress_.store(10, std::memory_order_relaxed);

    if (isDexLike()) {
        analyzed_ = true;
        markAnalysisArtifactsCurrent();
        progress_.store(100, std::memory_order_relaxed);
        analysisPhase_.store(AnalysisPhase::kReady, std::memory_order_relaxed);
        return Status::success();
    }

    const bool cacheAvailable = !analysisCachePath_.empty() &&
        static_cast<u8>(image_.arch()) < static_cast<u8>(Arch::kPluginFirst);
    const auto options=analysisOptions();
    bool restored = false;
    if (cacheAvailable && allowCacheRestore_ && !refreshCurrent) {
        analysisPhase_.store(AnalysisPhase::kRestoringCache, std::memory_order_relaxed);
        restored = restoreAnalysisCache(options);
        cancellation::checkpoint();
    }
    if(!restored) {
        analysisPhase_.store(AnalysisPhase::kDiscovering, std::memory_order_relaxed);
        Status status=analyzer_.analyze(image_,options);
        cancellation::checkpoint();
        if(!status.ok()) return status;
        analysisMode_="full";analysisFunctionsUpdated_=analyzer_.functions().size();
        analysisReason_="full native discovery";
    }
    analysisPhase_.store(AnalysisPhase::kFinalizing, std::memory_order_relaxed);
    // Existing detectors remain available for ELF, but never drive the program model.
    if (image_.format()==ImageFormat::kElf64) detectorFindings_ = runDetectors(image_);
    cancellation::checkpoint();
    program_.bindMemory(image_.memory());
    analyzed_ = true;
    // The run just produced discovery, references, summaries, bindings and case
    // tables for this revision; the lazily rendered artifacts stay stale.
    markAnalysisArtifactsCurrent();
    if (!restored && cacheAvailable) {
        if (!analyzer_.discardedSwitchProposals()) {
            analysisPhase_.store(AnalysisPhase::kSavingCache, std::memory_order_relaxed);
        }
        saveAnalysisCache();
    }
    // Carrying legacy names over can rewrite the overlay. A manual refresh
    // of a ready project replaces derived state only.
    if (!refreshCurrent) carryOverNames();
    cancellation::checkpoint();
    scope.finish();
    notifyPluginEvent(MINT_EVENT_ANALYSIS_COMPLETED,image_.entryPoint(),restored?"restored analysis":"native discovery");
    analysisPhase_.store(AnalysisPhase::kReady, std::memory_order_relaxed);
    return Status::success();
} catch (const cancellation::Stopped&) {
    // A stop during cache serialization must not leave a ready candidate.
    analyzed_ = false;
    cancel_.store(true, std::memory_order_relaxed);
    progress_.store(0, std::memory_order_relaxed);
    analysisPhase_.store(AnalysisPhase::kIdle, std::memory_order_relaxed);
    return Status::error(ErrorCode::kCancelled, "analysis cancelled");
}

bool Session::renderInstruction(Address addr, DecodedInsn* out) {
    if (!loaded_) return false;
    const auto mode=architectureAt(addr);
    if(renderer_.arch()!=mode && !renderer_.open(mode).ok())return false;
    addr=image_.canonicalAddress(addr);
    ByteView bytes = image_.memory().viewAt(addr, renderer_.maxInstructionSize());
    if (bytes.empty()) return false;
    return renderer_.decodeVerbose(addr, bytes, out);
}

std::string Session::commentFor(const InsnRecord& record) const {
    if (record.neverTaken()) return "never taken";
    if (record.decided) {
        const std::string name = commentFor(record.undecided());
        return "always taken" + (name.empty() ? name : "; " + name);
    }
    if (!record.hasKnownTarget()) {
        if (record.flow != FlowKind::kIndirectCall && !isIndirectJump(record.flow)) return {};
        const Function* owner = analyzer_.functionContaining(record.address);
        if (owner == nullptr) return {};
        const Address slot = analyzer_.importSlot(image_, owner->entry, record);
        const Address target = slot != kNoAddress ? slot : leavesFor(owner->entry, record.address);
        return target == kNoAddress ? std::string{} : nameAt(target);
    }
    std::string name = nameAt(record.target);
    if (name.empty()) return {};

    switch (record.flow) {
        case FlowKind::kCall:
            return name;
        case FlowKind::kJump:
        case FlowKind::kCondJump:
            // A branch inside the same function is noise in the comment column —
            // the target address is already on the line, and the graph view is
            // where intra-function flow belongs.
            if (analyzer_.functionContaining(record.target) ==
                analyzer_.functionContaining(record.address)) {
                return {};
            }
            return name;
        default:
            return name;
    }
}

std::string Session::irTextFor(Address address, RenderUse use) {
    if (!analyzed_) return {};
    const auto* function = analyzer_.functionContaining(address);
    const Address owner = function ? function->entry : address;
    constexpr auto artifact = invalidation::Artifact::kIr;
    if (!artifactStaleFor(artifact, owner)) {
        if (const auto* hit = renderedIr_.get({address, owner}, artifactEpoch(artifact), use)) return *hit;
    }
    std::string text = renderIr(address);
    renderedIr_.put({address, owner}, artifactEpoch(artifact), use, text);
    ++artifactBuilds_[artifactIndex(invalidation::Artifact::kIr)];
    markArtifactCurrent(invalidation::Artifact::kIr, owner);
    return text;
}

std::string Session::renderIr(Address address) {
    if (isDexLike()) {
        const u32 index = dexMethodIndex(address);
        if (index >= dex_.methods().size()) return {};
        IrFunction ir;
        const Status status = liftDalvik(dex_.methods()[index], &ir);
        return status.ok() ? ir.toText() : "Dalvik lifting failed: " + status.toString();
    }

    const Function* function = analyzer_.functionContaining(address);
    if (function == nullptr) function = analyzer_.functionAt(address);
    if (function == nullptr) return {};

    if (!lifter_.ready()) {
        const Status status = lifter_.open(image_.arch());
        if (!status.ok()) return "no lifter for " + std::string(archName(image_.arch()));
    }

    IrFunction ir;
    const Status status = lifter_.liftFunction(*function, image_.memory(), &ir);
    if (!status.ok()) return "lifting failed: " + status.toString();

    JumpTableRecovery recovery;
    recoverJumpTables(image_, ir, &recovery);
    augmentIrCfg(&ir, recovery);
    std::string out = ir.toText();

    // The verifier's findings belong in the UI, not just in tests: IR that fails
    // structural checks is a lifter bug, and anything shown above it — a
    // decompilation, an emulation result — should be read with that in mind.
    const std::vector<std::string> problems = ir.verify();
    if (!problems.empty()) {
        out += "\n! this IR failed " + std::to_string(problems.size()) +
               " structural checks; treat anything derived from it as unreliable\n";
        for (const std::string& problem : problems) out += "!   " + problem + "\n";
    }
    return out;
}

std::string Session::decompiledCFor(Address address, RenderUse use) {
    auto result = decompileReportFor(address, use);
    if (!result.cSource.empty()) return std::move(result.cSource);
    return result.diagnostics.empty() ? std::string{} : result.diagnostics.front().reason;
}

DecompileReport Session::decompileReportFor(Address address, RenderUse use) {
    const auto* function = analyzer_.functionContaining(address);
    const Address owner = function ? function->entry : address;
    constexpr auto artifact = invalidation::Artifact::kPseudoC;
    if (analyzed_ && !artifactStaleFor(artifact, owner)) {
        if (const auto* hit = renderedReports_.get({address, owner}, artifactEpoch(artifact), use)) {
            // Copy before observers can re-enter the session. They see one
            // notification pair on both the cold and warm paths.
            auto result = *hit;
            notifyPluginEvent(MINT_EVENT_BEFORE_DECOMPILE, address, "requested pseudo-C");
            notifyPluginEvent(MINT_EVENT_AFTER_DECOMPILE, address, "pseudo-C available");
            return result;
        }
    }
    auto report = renderReport(address);
    // A stop request withholds every callee body, so this evidence is weaker than
    // its inputs allow. Storing it would serve it to requests nobody cancelled.
    if (analyzed_ && cancel_.load(std::memory_order_relaxed)) {
        report.note(DecompileStatus::kPartial, "Stopped: callee memory and type evidence was not collected",
                    owner, "decompile");
        renderedReports_.erase({address, owner});
        return report;
    }
    if (analyzed_) {
        renderedReports_.put({address, owner}, artifactEpoch(artifact), use, report);
        ++artifactBuilds_[artifactIndex(invalidation::Artifact::kPseudoC)];
        markArtifactCurrent(invalidation::Artifact::kPseudoC, owner);
    }
    return report;
}

DecompileReport Session::renderReport(Address address) {
    const auto failure = [this, address](const Status& status, const char* description,
                                         const char* analysis = "decompile") {
        DecompileReport report;
        report.stampScope(completenessScope("decompile"));
        report.noteFailure(status, description, address, analysis);
        return report;
    };
    if (!analyzed_) {
        if (cancel_.load(std::memory_order_relaxed))
            return failure(Status::error(ErrorCode::kCancelled, "analysis cancelled"), "Decompilation");
        return failure(Status::error(ErrorCode::kNotFound, "analysis is unavailable"), "Decompilation");
    }
    notifyPluginEvent(MINT_EVENT_BEFORE_DECOMPILE,address,"requested pseudo-C");

    if (isDexLike()) {
        const u32 index = dexMethodIndex(address);
        if (index >= dex_.methods().size())
            return failure(Status::error(ErrorCode::kNotFound, "no analyzed method at this address"), "Decompilation");
        IrFunction ir;
        Status status = liftDalvik(dex_.methods()[index], &ir);
        if (!status.ok()) return failure(status, "decompiler lifting failed", "ir");
        DecompileResult result;
        const DeobfuscationResult obfuscation = deobfuscate(&ir);
        status = decompileIr(ir, &result, [this](Address method) { return nameOfDexMethod(method); });
        if (!status.ok()) {
            // A boundary rejection already named its stage and the safer level that
            // is still available; keep that instead of collapsing it to "failed".
            if (result.report.diagnostics.empty()) return failure(status, "decompiler failed");
            result.report.stampScope(completenessScope("decompile"));
            return std::move(result.report);
        }
        const auto sourceBytes = result.cSource.size();
        result.report.stampScope(completenessScope("decompile"));
        result.report.note(DecompileStatus::kPartial, "Dalvik lifting models only selected instructions", address);
        if (!ir.exceptionDiagnostic.empty()) result.report.note(DecompileStatus::kPartial, "Exception handlers are not shown", address);
        result.cSource = controlFlowComment(obfuscation.findings) + result.cSource;
        if (result.cSource.size() > budget::limits().outputBytes)
            return failure(budget::Exceeded{"pseudo-C bytes", budget::limits().outputBytes}.status(), "C emission", "output");
        result.report.sourcePrefixBytes = result.cSource.size() - sourceBytes;
        result.report.cSource = std::move(result.cSource);
        return std::move(result.report);
    }

    const Function* function = analyzer_.functionAt(address);
    if (function == nullptr) function = analyzer_.functionContaining(address);
    if (function == nullptr) {
        const auto discovery = exportCompleteness();
        if (discovery.state == DecompileStatus::kBudgetExhausted && image_.memory().isExecutable(address))
            return failure(Status::error(ErrorCode::kTooLarge, discovery.reason), "Decompilation", "discovery");
        return failure(Status::error(ErrorCode::kNotFound, "no analyzed function at this address"), "Decompilation");
    }
    if (function->instructions.empty() && analyzer_.stats().reachedInstructionLimit)
        return failure(Status::error(ErrorCode::kTooLarge, "function discovery instruction limit reached"),
                       "Decompilation", "discovery");
    if (!lifter_.ready()) {
        const Status status = lifter_.open(image_.arch());
        if (!status.ok()) return failure(status, "decompiler: no lifter", "ir");
    }
    IrFunction ir;
    Status status = lifter_.liftFunction(*function, image_.memory(), &ir);
    if (!status.ok()) return failure(status, "decompiler lifting failed", "ir");
    // At this stage the lifter has bound only CFG dispatches. Import slots
    // and other computed exits enter the same map in lowerExits().
    const bool guardDispatch = image_.memory().guardDispatchSlot() != kNoAddress && !ir.computedTargets.empty();
    JumpTableRecovery recovery;
    recoverJumpTables(image_, ir, &recovery);
    augmentIrCfg(&ir, recovery);
    lowerExits(&ir);
    DecompileResult result;
    const DeobfuscationResult obfuscation = deobfuscate(&ir);
    ir.name = nameAt(ir.entry);
    const auto memoryFunctions = decompilerMemoryFunctions();
    status = decompileIr(
        ir, &result,
        [this](Address target) { return calleeNameAt(target); },
        [this](Address data) { return stringAt(data); },
        [this](Address base) { return offsetTableText(base); },
        [this](Address target) { return declarationAt(target); },
        [this](const std::string& type,DataTypeLayout* layout) {return program_.types().resolve(type,layout);},
        [this](Address entry) {return program_.locals(entry);},
        memoryFunctions,
        [this](Address entry) {return debugLocals(entry);},
        decompilerMemoryModel(memoryFunctions),
        [this](Address entry) {return analyzer_.everyCallerOf(entry);},
        callSignatures());
    if (!status.ok()) {
        if (result.report.diagnostics.empty()) return failure(status, "decompiler failed");
        result.report.stampScope(completenessScope("decompile"));
        return std::move(result.report);
    }
    result.report.stampScope(completenessScope("decompile"));
    if (function->incomplete) {
        if (analyzer_.stats().reachedInstructionLimit) {
            result.report.note(DecompileStatus::kBudgetExhausted,
                "Function is incomplete and discovery reached its instruction limit", function->entry,
                "discovery", DecompileAction::kUseListingOrIr);
        } else if (function->undecodableSites) {
            result.report.note(DecompileStatus::kPartial, "Discovery encountered undecodable bytes",
                               function->entry, "discovery", DecompileAction::kInspectListing);
        } else {
            result.report.note(DecompileStatus::kPartial,
                "Discovery could not follow every control-flow path", function->entry,
                "discovery", DecompileAction::kInspectCfg);
        }
    }
    std::set<Address> imports;
    const Address linked = image_.linkedFunction(function->entry);
    if (const auto found = analyzer_.indirectFlowReports().find(function->entry);
        found != analyzer_.indirectFlowReports().end()) {
        for (const auto& site : found->second.sites) {
            if (site.importSlot != kNoAddress) { imports.insert(site.importSlot); continue; }
            if (site.complete || site.reason.empty() || (site.pointerExit && linked != kNoAddress)) continue;
            // Without the target of a call the text is still whole. Behind a branch there can be more code.
            const bool call = site.call || site.pointerExit, cut = !found->second.converged && !call;
            result.report.note(cut ? DecompileStatus::kBudgetExhausted : DecompileStatus::kPartial,
                (call ? "Indirect call target unproven: " : "Indirect branch target unproven: ") + site.reason,
                site.address, "discovery", cut ? DecompileAction::kUseListingOrIr : DecompileAction::kInspectCfg);
        }
    }
    for (const IrInsn& insn : ir.insns)
        if (insn.stackBehind == StackBehindCall::kOpen)
            result.report.note(DecompileStatus::kPartial,
                "Nothing shows how many bytes this callee takes off the stack, so what is read from the stack behind the call can be wrong",
                insn.address, "abi", DecompileAction::kReviewPrototype);
    const auto sourceBytes = result.cSource.size();
    if (guardDispatch)
        result.cSource = "/* Control Flow Guard dispatch uses the callback in rax. The runtime check is implicit. */\n" + result.cSource;
    if (!imports.empty()) {
        constexpr size_t kShown = 32;
        size_t shown = 0;
        std::string list;
        for (const Address slot : imports) {
            if (++shown > kShown) { list += ", ..."; break; }
            char place[32];
            std::snprintf(place, sizeof(place), " (slot 0x%llx)", static_cast<unsigned long long>(slot));
            list += (list.empty() ? "" : ", ") + nameAt(slot) + place;
        }
        size_t at = 0; while ((at = list.find("*/", at)) != std::string::npos) { list.replace(at, 2, "* /"); at += 3; }
        result.cSource = "/* Imports the loader binds: " + list + ". It decides what these calls reach. */\n" + result.cSource;
    } else if (linked != kNoAddress) {
        result.cSource = "/* The loader binds this stub to " + insideComment(nameAt(linked)) + ". Another library can replace that function. */\n" + result.cSource;
    }
    if (const auto& decided = function->cfg.decidedJumps(); !decided.empty())
        result.cSource = "/* Jumps whose condition never changes: " + decidedJumpsText(decided, 32) +
                         ". The code right before them decides that, and their other way is not followed. */\n" + result.cSource;
    const std::string userComment=program_.get(function->entry,"comment");
    if (!userComment.empty()) result.cSource="/* User comment: "+insideComment(userComment)+" */\n"+result.cSource;
    result.cSource = controlFlowComment(obfuscation.findings) + result.cSource;
    if(image_.format()==ImageFormat::kPe64)result.cSource="/* PE: authoritative prototypes use explicit target ABI storage; undeclared signatures remain uncertain. Unmodeled instructions and exception semantics require listing/IR verification. */\n"+result.cSource;
    else if(image_.format()==ImageFormat::kMachO64)result.cSource="/* EXPERIMENTAL Mach-O: dyld fixups and platform exception/ABI metadata are incomplete. */\n"+result.cSource;
    const auto source=sourceLocationText(function->entry);
    if(!source.empty()) {
        std::string safe=source;size_t at=0;
        while((at=safe.find("*/",at))!=std::string::npos){safe.replace(at,2,"* /");at+=3;}
        result.cSource="/* DWARF source: "+safe+" */\n"+result.cSource;
    }
    if(const auto& types=program_.types();!types.empty()) {
        if(typeHeader_.types!=types.content()) {
            typeHeader_={types.content(),{}};typeHeader_.valid=types.cHeader(&typeHeader_.text).ok();
        }
        if(typeHeader_.valid)result.cSource=typeHeader_.text+'\n'+result.cSource;
        else result.cSource="/* C type export unavailable; consult the Data Type Manager. */\n"+result.cSource;
    }
    if (result.cSource.size() > budget::limits().outputBytes)
        return failure(budget::Exceeded{"pseudo-C bytes", budget::limits().outputBytes}.status(), "C emission", "output");
    notifyPluginEvent(MINT_EVENT_AFTER_DECOMPILE,address,"pseudo-C available");
    result.report.sourcePrefixBytes = result.cSource.size() - sourceBytes;
    result.report.cSource = std::move(result.cSource);
    return std::move(result.report);
}

void Session::lowerExits(IrFunction* ir) const {
    bindImports(ir, [&](Address site) { return importSlotAt(ir->entry, site); });
    bindJumps(ir, [&](Address site) { return leavesFor(ir->entry, site); });
    endBlocksAtNoReturnCalls(ir, [&](Address target, Address site) { return neverReturns(ir->entry, site, target); });
    cleanUpBehindCalls(ir);
    // A tail transfer whose two prototypes have a typed contract keeps its stronger form.
    // Everything else is a call and a return, with the arguments a call takes.
    const UserPrototype caller = prototypeAt(ir->entry);
    const AbiTypeResolver layouts = [this](const std::string& type, DataTypeLayout* layout) {
        return program_.types().resolve(type, layout);
    };
    lowerTailExits(ir, [&](Address target) {
                       ImportBinding import;
                       return (analyzer_.functionAt(target) != nullptr || image_.importBehind(target, &import)) &&
                              tailTransferForwards(ir->arch, ir->byteOrder, caller, prototypeAt(target), layouts);
                   },
                   [&](Address target) {
                       TailCallContract contract;
                       return caller.valid() && buildTailCallContract(ir->arch, ir->byteOrder, caller, prototypeAt(target),
                                                                      layouts, &contract).ok();
                   }, [this](Address target) { return removedArguments(target); },
                   [&](Address site) { return analyzer_.leavesThroughPointer(ir->entry, site); });
    unbindJumps(ir);
}

Address Session::importSlotAt(Address function, Address site) const {
    const InsnRecord* record = analyzer_.code().find(site);
    return record == nullptr ? kNoAddress : analyzer_.importSlot(image_, function, *record);
}

Address Session::leavesFor(Address function, Address site) const {
    const Function* body = analyzer_.functionAt(function);
    const Address known = body == nullptr ? kNoAddress : body->leavesFor(site);
    return known == kNoAddress && analyzer_.leavesThroughPointer(function, site) ? image_.linkedFunction(function) : known;
}

Arch Session::architectureAt(Address address) const {
    const Function* owner = analyzer_.functionContaining(image_.canonicalAddress(address));
    return owner == nullptr ? image_.architectureAt(address) : owner->decodeArch;
}

bool Session::neverReturns(Address function, Address site, Address target) const {
    const Function* callee = analyzer_.functionAt(target);
    return callee != nullptr ? callee->noReturn : importNeverReturns(image_, target) || analyzer_.endsProcess(function, site);
}

std::string Session::cfgTextFor(Address address, RenderUse use) {
    if (!analyzed_) return {};
    const auto* function = analyzer_.functionContaining(address);
    const Address owner = function ? function->entry : address;
    constexpr auto artifact = invalidation::Artifact::kCfg;
    if (!artifactStaleFor(artifact, owner)) {
        if (const auto* hit = renderedCfg_.get({address, owner}, artifactEpoch(artifact), use)) return *hit;
    }
    std::string text = renderCfg(address);
    renderedCfg_.put({address, owner}, artifactEpoch(artifact), use, text);
    ++artifactBuilds_[artifactIndex(invalidation::Artifact::kCfg)];
    markArtifactCurrent(invalidation::Artifact::kCfg, owner);
    return text;
}

std::string Session::renderCfg(Address address) {
    IrFunction ir;
    if (isDexLike()) {
        const u32 index = dexMethodIndex(address);
        if (index >= dex_.methods().size()) return {};
        const Status status = liftDalvik(dex_.methods()[index], &ir);
        if (!status.ok()) return "CFG lifting failed: " + status.toString();
    } else {
        const Function* function = analyzer_.functionContaining(address);
        if (function == nullptr) function = analyzer_.functionAt(address);
        if (function == nullptr) return {};
        if (!lifter_.ready()) {
            const Status status = lifter_.open(image_.arch());
            if (!status.ok()) return "CFG: no lifter for " + std::string(archName(image_.arch()));
        }
        const Status status = lifter_.liftFunction(*function, image_.memory(), &ir);
        if (!status.ok()) return "CFG lifting failed: " + status.toString();
        JumpTableRecovery recovery;
        recoverJumpTables(image_, ir, &recovery);
        augmentIrCfg(&ir, recovery);
    }

    std::string out;
    for (const IrBlock& block : ir.blocks) {
        out += std::to_string(block.id) + " " + std::to_string(block.start) + " " +
               std::to_string(block.end);
        for (u32 successor : block.successors) out += " " + std::to_string(successor);
        out += "\n";
    }
    return out;
}

namespace {

/// One written slot: a byte offset from some base, its width, and how many store
/// instructions land on it.
struct WriteSlot {
    i64 offset = 0;
    u8 width = 0;
    u32 count = 0;
};

/// A density bar. Five levels rather than a number, because the point of the map is
/// to be scanned rather than read: the eye finds the tall bar before it finds the
/// largest integer in a column.
const char* densityBar(u32 count, u32 busiest) {
    if (busiest == 0) return "";
    // Bars are relative to the busiest slot in the group, so with no variation
    // there is nothing to show. Normalising anyway would draw every slot at full
    // height and make a uniform function look like a hot spot.
    if (busiest < 2) return "#";
    const u32 step = (count * 5 + busiest - 1) / busiest;
    switch (step) {
        case 0:
        case 1: return "#";
        case 2: return "##";
        case 3: return "###";
        case 4: return "####";
        default: return "#####";
    }
}

}  // namespace

/// Functions the whole-program pass will lift before it stops.
///
/// A cap because this runs while the user waits, and a large library is thousands
/// of functions. Whatever is skipped gets said out loud — a report that quietly
/// covers half a program reads as covering all of it.
static constexpr size_t kProgramReportLimit = 1500;

void Session::buildProgramReport() {
    if (programReport_.built) return;
    programReport_.built = true;
    if (!analyzed_ || isDexLike()) return;
    if (!lifter_.ready() && !lifter_.open(image_.arch()).ok()) return;

    const std::vector<Function>& functions = analyzer_.functions();
    const size_t examined = std::min(functions.size(), kProgramReportLimit);

    u64 machineInsns = 0;
    u64 intrinsics = 0;
    size_t fullyModelled = 0;
    size_t liftFailures = 0;
    // Count plus one example address per opcode: the id alone cannot be turned
    // back into a mnemonic, so the report decodes a real instruction to name it.
    std::map<u16, std::pair<u32, Address>> unmodelled;

    // name, slots, bytes — collected per function so the busiest writers can be
    // ranked without keeping every slot in memory.
    struct Writer {
        const Function* function;
        u32 slots;
        u64 bytes;
    };
    std::vector<Writer> writers;

    for (size_t i = 0; i < examined; ++i) {
        const Function& function = functions[i];
        IrFunction ir;
        if (!lifter_.liftFunction(function, image_.memory(), &ir).ok()) {
            ++liftFailures;
            continue;
        }
        machineInsns += function.instructionCount();
        intrinsics += ir.intrinsicCount;
        if (ir.intrinsicCount == 0) ++fullyModelled;
        for (const IrInsn& insn : ir.insns) {
            if (insn.op != MintOp::kIntrinsic) continue;
            auto& entry = unmodelled[insn.intrinsicId];
            ++entry.first;
            if (entry.second == 0) entry.second = insn.address;
        }

        u32 slots = 0;
        u64 bytes = 0;
        for (const IrInsn& insn : ir.insns) {
            if (insn.op != MintOp::kStore) continue;
            ++slots;
            bytes += insn.b.size;
        }
        if (slots != 0) writers.push_back(Writer{&function, slots, bytes});
    }

    char line[256];
    const auto note = [&](std::string& out) {
        if (examined < functions.size()) {
            std::snprintf(line, sizeof(line),
                          "\n/* covers the first %zu of %zu functions */\n", examined,
                          functions.size());
            out += line;
        }
        if (liftFailures != 0) {
            std::snprintf(line, sizeof(line), "/* %zu function(s) failed to lift */\n",
                          liftFailures);
            out += line;
        }
    };

    // ---- coverage, for the IR pane
    {
        std::string& out = programReport_.coverage;
        out = "/* lifter coverage */\n\n";
        std::snprintf(line, sizeof(line), "%-26s %12llu\n", "machine instructions",
                      static_cast<unsigned long long>(machineInsns));
        out += line;
        std::snprintf(line, sizeof(line), "%-26s %12llu\n", "lifted to intrinsics",
                      static_cast<unsigned long long>(intrinsics));
        out += line;
        std::snprintf(line, sizeof(line), "%-26s %11.2f%%\n", "of machine instructions",
                      machineInsns == 0 ? 0.0
                                        : 100.0 * double(intrinsics) / double(machineInsns));
        out += line;
        std::snprintf(line, sizeof(line), "%-26s %6zu / %zu\n", "fully modelled functions",
                      fullyModelled, examined);
        out += line;

        // The analysis counters live here rather than in a separate overview: how
        // many blocks were found, and how many functions the descent could not
        // finish, are the same question as coverage — how much of the program the
        // engine actually understood.
        const CodeAnalyzer::Stats& stats = analyzer_.stats();
        out += "\n/* analysis */\n";
        const auto counter = [&](const char* label, size_t value) {
            std::snprintf(line, sizeof(line), "%-26s %12zu\n", label, value);
            out += line;
        };
        counter("functions", stats.functions);
        counter("basic blocks", stats.blocks);
        counter("CFG edges", stats.edges);
        counter("indirect jumps", stats.indirectJumps);
        counter("undecodable sites", stats.undecodableSites);
        counter("incomplete functions", stats.incompleteFunctions);
        counter("found by sweep", stats.functionsFromSweep);
        // Entry evidence as five buckets, not one "functions" number: a proved
        // entry, a heuristic candidate, shared code, a fall-through tail exit and
        // a control-transfer-free run are different answers about the same entry.
        counter("proved entries", stats.provenEntries);
        counter("candidate roots", stats.candidateEntries);
        counter("shared entry code", stats.sharedEntries);
        counter("tail-exit entries", stats.tailExitEntries);
        counter("reads like data", stats.dataEntries);

        std::vector<std::pair<u16, std::pair<u32, Address>>> ranked(unmodelled.begin(),
                                                                     unmodelled.end());
        std::sort(ranked.begin(), ranked.end(), [](const auto& a, const auto& b) {
            return a.second.first > b.second.first;
        });
        if (!ranked.empty()) {
            out += "\n/* what is left, by payoff */\n";
            const size_t shown = std::min<size_t>(ranked.size(), 15);
            for (size_t i = 0; i < shown; ++i) {
                DecodedInsn decoded;
                const std::string name =
                    renderInstruction(ranked[i].second.second, &decoded)
                        ? decoded.mnemonic
                        : "id " + std::to_string(ranked[i].first);
                std::snprintf(line, sizeof(line), "  %5u  %s\n", ranked[i].second.first,
                              name.c_str());
                out += line;
            }
            std::snprintf(line, sizeof(line), "  (%zu distinct opcodes)\n", ranked.size());
            out += line;
        } else if (machineInsns != 0) {
            out += "\nEvery instruction in this program was modelled.\n";
        }
        note(out);
    }

    // ---- write ranking, for the Writes pane
    {
        std::string& out = programReport_.writes;
        std::sort(writers.begin(), writers.end(),
                  [](const Writer& a, const Writer& b) { return a.bytes > b.bytes; });
        u64 totalSlots = 0;
        u64 totalBytes = 0;
        for (const Writer& writer : writers) {
            totalSlots += writer.slots;
            totalBytes += writer.bytes;
        }

        out = "/* what this program writes */\n\n";
        std::snprintf(line, sizeof(line), "%-26s %12zu\n", "functions that write",
                      writers.size());
        out += line;
        std::snprintf(line, sizeof(line), "%-26s %12llu\n", "store sites",
                      static_cast<unsigned long long>(totalSlots));
        out += line;
        std::snprintf(line, sizeof(line), "%-26s %12llu\n", "bytes written per pass",
                      static_cast<unsigned long long>(totalBytes));
        out += line;

        if (writers.empty()) {
            out += "\nNo function in this program writes memory.\n";
        } else {
            out += "\n/* busiest writers */\n";
            const size_t shown = std::min<size_t>(writers.size(), 20);
            for (size_t i = 0; i < shown; ++i) {
                const Writer& writer = writers[i];
                std::string name = writer.function->name;
                if (name.empty()) {
                    char fallback[32];
                    std::snprintf(fallback, sizeof(fallback), "sub_%llx",
                                  static_cast<unsigned long long>(writer.function->entry));
                    name = fallback;
                }
                std::snprintf(line, sizeof(line), "  %-26.26s %4u sites %6llu B\n",
                              name.c_str(), writer.slots,
                              static_cast<unsigned long long>(writer.bytes));
                out += line;
            }
            out += "\nOpen a function to see the byte offsets it writes.\n";
        }
        note(out);
    }
}

/// Prototypes are capped lower than the other reports because each one costs a full
/// decompilation, not just a lift.
static constexpr size_t kPrototypeLimit = 400;

void Session::buildPrototypes() {
    if (programReport_.prototypesBuilt) return;
    programReport_.prototypesBuilt = true;
    if (!analyzed_ || isDexLike()) return;
    if (!lifter_.ready() && !lifter_.open(image_.arch()).ok()) return;

    const std::vector<Function>& functions = analyzer_.functions();
    const size_t examined = std::min(functions.size(), kPrototypeLimit);

    std::string& out = programReport_.prototypes;
    char line[128];
    std::snprintf(line, sizeof(line), "/* %s — %zu functions */\n\n",
                  image_.soname().empty() ? "program" : image_.soname().c_str(),
                  functions.size());
    out = line;

    // A parameter that a function only passes on is known from the function it calls.
    const CallSignatureOptions signatures = callSignatures();
    size_t recovered = 0;
    for (size_t i = 0; i < examined; ++i) {
        const Function& function = functions[i];
        IrFunction ir;
        if (!lifter_.liftFunction(function, image_.memory(), &ir).ok()) continue;
        lowerExits(&ir);
        ir.name = nameAt(function.entry);

        DecompileResult result;
        const Status status = decompileIr(
            ir, &result, [this](Address target) { return calleeNameAt(target); }, {}, {},
            [this](Address target) { return prototypeAt(target); }, {}, {}, {}, {}, {}, {}, signatures);
        if (!status.ok()) continue;

        // The emitter's first line is the signature followed by " {". Reusing it
        // rather than rebuilding one from the recovered types keeps the header and
        // the bodies from ever disagreeing about a function's shape.
        const size_t brace = result.cSource.find('{');
        if (brace == std::string::npos) continue;
        // Only the line the brace sits on. Everything before it is the emitter's
        // per-function banner, which repeated once per prototype and buried the
        // header it was supposed to be.
        size_t begin = result.cSource.rfind('\n', brace);
        begin = begin == std::string::npos ? 0 : begin + 1;
        std::string signature = result.cSource.substr(begin, brace - begin);
        while (!signature.empty() &&
               (signature.back() == ' ' || signature.back() == '\n')) {
            signature.pop_back();
        }
        if (signature.empty()) continue;
        out += signature;
        out += ";\n";
        ++recovered;
    }

    if (recovered == 0) {
        out += "No function could be decompiled far enough to give a signature.\n";
    }
    if (examined < functions.size()) {
        std::snprintf(line, sizeof(line),
                      "\n/* first %zu of %zu functions; open one for its body */\n",
                      examined, functions.size());
        out += line;
    } else {
        out += "\n/* open a function for its body */\n";
    }
}

std::string Session::programPrototypesText() {
    if (!analyzed_) return {};
    if (isDexLike()) return "Prototypes are not available for DEX input yet.\n";
    buildPrototypes();
    return programReport_.prototypes.empty() ? "No functions were decompiled.\n"
                                             : programReport_.prototypes;
}

std::string Session::programCoverageText() {
    if (!analyzed_) return {};
    if (isDexLike()) return "Lifter coverage is not available for DEX input yet.\n";
    buildProgramReport();
    return programReport_.coverage.empty() ? "No functions were lifted.\n"
                                           : programReport_.coverage;
}

std::string Session::programWriteSummaryText() {
    if (!analyzed_) return {};
    if (isDexLike()) return "Write summaries are not available for DEX input yet.\n";
    buildProgramReport();
    return programReport_.writes.empty() ? "No functions were lifted.\n"
                                         : programReport_.writes;
}

std::string Session::writeMapText(Address address) {
    if (!analyzed_) return {};
    if (isDexLike()) return "Write maps are not available for DEX input yet.\n";

    const Function* function = analyzer_.functionContaining(address);
    if (function == nullptr) function = analyzer_.functionAt(address);
    if (function == nullptr) return {};
    if (!lifter_.ready()) {
        const Status opened = lifter_.open(image_.arch());
        if (!opened.ok()) return "no lifter for " + std::string(archName(image_.arch()));
    }

    IrFunction ir;
    Status status = lifter_.liftFunction(*function, image_.memory(), &ir);
    if (!status.ok()) return "lifting failed: " + status.toString();
    JumpTableRecovery recovery;
    recoverJumpTables(image_, ir, &recovery);
    augmentIrCfg(&ir, recovery);
    lowerExits(&ir);

    // Reuses the decompiler's path rather than calling buildSsa directly. Raw lifted
    // IR contains overlapping register windows that SSA construction rejects, and
    // normalisation is what removes them — building SSA straight off the lifter
    // failed on most real functions. Going through decompileIr costs one wasted C
    // emission and buys the guarantee that this cannot drift from the pipeline the
    // rest of the app uses.
    DecompileResult prepared;
    status = decompileIr(ir, &prepared);
    if (!status.ok()) return "analysis failed: " + status.toString();
    const SsaFunction& ssa = prepared.ssa;

    // Grouped by the SSA value the address is computed from, so writes through one
    // pointer collect together however far apart they are in the listing.
    std::map<SsaId, std::vector<WriteSlot>> byBase;
    u32 unresolved = 0;

    for (const SsaInsn& insn : ssa.insns) {
        if (insn.op != MintOp::kStore) continue;
        const SsaId addressValue = insn.use[0];
        const SsaId stored = insn.use[1];
        if (addressValue == kNoValue || addressValue >= ssa.values.size()) continue;

        SsaId base = addressValue;
        i64 offset = 0;
        const SsaValue& value = ssa.values[addressValue];
        if (value.def == SsaDef::kInsn && value.defIndex < ssa.insns.size()) {
            const SsaInsn& compute = ssa.insns[value.defIndex];
            if (compute.op == MintOp::kAdd || compute.op == MintOp::kSub) {
                SsaId candidate = compute.use[0];
                SsaId constant = compute.use[1];
                if (candidate < ssa.values.size() &&
                    ssa.values[candidate].storage.space == Space::kConstant) {
                    std::swap(candidate, constant);
                }
                if (constant < ssa.values.size() &&
                    ssa.values[constant].storage.space == Space::kConstant) {
                    base = candidate;
                    const auto raw = static_cast<i64>(ssa.values[constant].storage.offset);
                    offset = compute.op == MintOp::kSub ? -raw : raw;
                } else {
                    // A run-time index. Counted and reported rather than dropped: a
                    // map that silently omits the writes it could not place reads as
                    // a complete list of what the function touches.
                    ++unresolved;
                    continue;
                }
            }
        }

        const u8 width = stored < ssa.values.size() ? ssa.values[stored].storage.size : 0;
        std::vector<WriteSlot>& slots = byBase[base];
        auto found = std::find_if(slots.begin(), slots.end(), [&](const WriteSlot& slot) {
            return slot.offset == offset;
        });
        if (found == slots.end()) {
            slots.push_back(WriteSlot{offset, width, 1});
        } else {
            ++found->count;
            if (width > found->width) found->width = width;
        }
    }

    if (byBase.empty()) {
        return unresolved == 0
                   ? "This function writes no memory.\n"
                   : "This function's " + std::to_string(unresolved) +
                         " writes all use run-time indices, so none could be placed.\n";
    }

    std::string out = "/* memory written by this function */\n";
    char line[192];
    for (auto& group : byBase) {
        std::vector<WriteSlot>& slots = group.second;
        std::sort(slots.begin(), slots.end(),
                  [](const WriteSlot& a, const WriteSlot& b) { return a.offset < b.offset; });

        u32 busiest = 0;
        u64 bytes = 0;
        for (const WriteSlot& slot : slots) {
            busiest = std::max(busiest, slot.count);
            bytes += slot.width;
        }

        const SsaValue& baseValue = ssa.values[group.first];
        std::string label;
        if (baseValue.storage.space == Space::kConstant) {
            std::snprintf(line, sizeof(line), "absolute 0x%llx",
                          static_cast<unsigned long long>(baseValue.storage.offset));
            label = line;
        } else if (baseValue.storage.isRegister()) {
            label = "via " + registerName(ssa.arch, baseValue.storage.offset,
                                          baseValue.storage.size);
        } else {
            label = "via value " + std::to_string(group.first);
        }

        std::snprintf(line, sizeof(line), "\n  %s — %zu slots, %llu bytes\n",
                      label.c_str(), slots.size(),
                      static_cast<unsigned long long>(bytes));
        out += line;
        for (const WriteSlot& slot : slots) {
            std::snprintf(line, sizeof(line), "    %+-8lld %2u  %-5s %u\n",
                          static_cast<long long>(slot.offset), unsigned(slot.width),
                          densityBar(slot.count, busiest), slot.count);
            out += line;
        }
    }
    if (unresolved != 0) {
        std::snprintf(line, sizeof(line),
                      "\n  %u store%s used a run-time index and could not be placed.\n",
                      unresolved, unresolved == 1 ? "" : "s");
        out += line;
    }
    return out;
}

namespace {

/// Escapes a string for JSON. Symbol names carry characters a bare copy would
/// break the document with — quotes and backslashes appear in mangled C++ names.
std::string jsonString(const std::string& value) {
    std::string out = "\"";
    const auto* bytes = reinterpret_cast<const u8*>(value.data());
    for (size_t at = 0, width = 1; at < value.size(); at += width) {
        const u32 c = utf8Character(bytes + at, value.size() - at, &width);
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buffer[8];
                    std::snprintf(buffer, sizeof(buffer), "\\u%04x", c);
                    out += buffer;
                } else if (c == kNoCharacter || (c >= 0xd800 && c <= 0xdfff)) {
                    // Symbols and annotations can originate in byte-oriented files.
                    out += "\\ufffd";
                } else {
                    out.append(value, at, width);
                }
        }
    }
    out += '"';
    return out;
}

}  // namespace

namespace {

/// Profile table mirrored from docs/production/support-matrix.json. First match
/// wins where two profiles share a loader shape (arm base/vfp, raw-x64-win).
/// A test cross-checks the mirror against the JSON so drift is caught.
struct ContractProfile {
    ImageFormat format;
    Arch arch;
    ByteOrder order;
    const char* profile;
    const char* contract;
    const char* decompileCell;
    const char* listingCell;
};
constexpr ContractProfile kContractProfiles[] = {
    {ImageFormat::kElf64, Arch::kAArch64, ByteOrder::kLittle, "elf64-a64-le", "production", "elf64_scalar_decompile", "elf64_listing"},
    {ImageFormat::kElf64, Arch::kX86_64, ByteOrder::kLittle, "elf64-x64", "production", "elf64_scalar_decompile", "elf64_listing"},
    {ImageFormat::kElf64, Arch::kAArch64, ByteOrder::kBig, "elf64-a64-be", "production", "a64_be_decompile", "a64_be_listing"},
    {ImageFormat::kElf64, Arch::kRiscV64, ByteOrder::kLittle, "elf64-riscv64", "production", "rv64_decompile", "rv64_listing"},
    {ImageFormat::kPe64, Arch::kX86_32, ByteOrder::kLittle, "pe32-x86", "production", "pe32_decompile", "pe32_listing"},
    {ImageFormat::kPe64, Arch::kX86_64, ByteOrder::kLittle, "pe32plus-x64", "production", "pe64_x64_decompile", "pe64_x64_listing"},
    {ImageFormat::kPe64, Arch::kAArch64, ByteOrder::kLittle, "pe32plus-a64", "experimental", "native_c", "native_listing"},
    {ImageFormat::kMachO64, Arch::kAArch64, ByteOrder::kLittle, "macho64-aarch64", "production", "macho64_a64_decompile", "macho64_a64_listing"},
    {ImageFormat::kMachO64, Arch::kX86_64, ByteOrder::kLittle, "macho64-x86-64", "production", "macho64_x64_decompile", "macho64_x64_listing"},
    {ImageFormat::kMachO64, Arch::kArm32, ByteOrder::kLittle, "macho32-arm", "experimental", "native_c", "native_listing"},
    {ImageFormat::kMachO64, Arch::kX86_32, ByteOrder::kLittle, "macho32-x86-32", "production", "macho32_x86_decompile", "macho32_x86_listing"},
    {ImageFormat::kRaw, Arch::kAArch64, ByteOrder::kLittle, "raw-a64-le", "production", "raw_core_decompile", "raw_core_listing"},
    {ImageFormat::kRaw, Arch::kAArch64, ByteOrder::kBig, "raw-a64-be", "experimental", "native_c", "native_listing"},
    {ImageFormat::kRaw, Arch::kX86_64, ByteOrder::kLittle, "raw-x64", "production", "raw_core_decompile", "raw_core_listing"},
    {ImageFormat::kRaw, Arch::kX86_32, ByteOrder::kLittle, "raw-x86", "experimental", "native_c", "native_listing"},
    {ImageFormat::kRaw, Arch::kArm32, ByteOrder::kLittle, "raw-arm", "experimental", "native_c", "native_listing"},
    {ImageFormat::kRaw, Arch::kThumb, ByteOrder::kLittle, "raw-thumb", "experimental", "native_c", "native_listing"},
    {ImageFormat::kRaw, Arch::kRiscV32, ByteOrder::kLittle, "raw-riscv32", "experimental", "native_c", "native_listing"},
    {ImageFormat::kRaw, Arch::kRiscV64, ByteOrder::kLittle, "raw-riscv64", "experimental", "native_c", "native_listing"},
    {ImageFormat::kElf32, Arch::kArm32, ByteOrder::kLittle, "elf32-arm-base", "production", "arm32_decompile", "arm32_listing"},
    {ImageFormat::kElf32, Arch::kThumb, ByteOrder::kLittle, "elf32-thumb-base", "production", "thumb32_decompile", "thumb32_listing"},
    {ImageFormat::kElf32, Arch::kX86_32, ByteOrder::kLittle, "elf32-x86", "production", "x86_32_decompile", "x86_32_listing"},
    {ImageFormat::kElf32, Arch::kRiscV32, ByteOrder::kLittle, "elf32-riscv32", "production", "rv32_decompile", "rv32_listing"},
};

const char* contractCellFor(const ContractProfile& profile, const std::string& analysis) {    if (analysis == "decompile") return profile.decompileCell;
    if (analysis == "discovery") return profile.listingCell;
    return "unlisted";
}

/// Discovery completeness of one function, from the cheap facts the export
/// already holds. Deliberately not the decompiler verdict: an export must say
/// which analysis it is talking about, and this one never decompiled anything.
const char* discoveryStateName(const Function& function, const CodeAnalyzer::Stats& stats) {
    if (!function.incomplete) return "complete";
    return stats.reachedInstructionLimit ? "budget-exhausted" : "partial";
}

}  // namespace

std::string Session::contractProfilesText() {
    // Derived from the profile id where the loader enum cannot say it: kPe64 and
    // kMachO64 cover both widths, and the JSON names the universal container.
    const auto format = [](const std::string& profile) {
        if (profile.rfind("elf64-", 0) == 0) return "ELF64";
        if (profile.rfind("elf32-", 0) == 0) return "ELF32";
        if (profile.rfind("pe32plus-", 0) == 0) return "PE32+";
        if (profile.rfind("pe32-", 0) == 0) return "PE32";
        if (profile.rfind("macho-fat-", 0) == 0) return "Mach-O-universal";
        if (profile.rfind("macho32-", 0) == 0) return "Mach-O32";
        if (profile.rfind("macho64-", 0) == 0) return "Mach-O64";
        return "raw";
    };
    const auto isa = [](Arch arch) {
        switch (arch) {
            case Arch::kAArch64: return "aarch64";
            case Arch::kX86_64: return "x86-64";
            case Arch::kArm32: return "arm";
            case Arch::kThumb: return "thumb";
            case Arch::kX86_32: return "x86-32";
            case Arch::kRiscV32: return "riscv32";
            case Arch::kRiscV64: return "riscv64";
            default: return "unknown";
        }
    };
    std::string out;
    for (const auto& profile : kContractProfiles) {
        out += format(profile.profile);
        out += ' '; out += isa(profile.arch);
        out += ' '; out += profile.order == ByteOrder::kBig ? "big" : "little";
        out += ' '; out += profile.profile;
        out += ' '; out += profile.contract;
        out += ' '; out += profile.decompileCell;
        out += ' '; out += profile.listingCell;
        out += '\n';
    }
    return out;
}

CompletenessScope Session::completenessScope(const std::string& analysis) const {
    CompletenessScope scope;
    scope.analysis = analysis;
    if (isDexLike()) {
        scope.profile = kind_ == InputKind::kApk ? "apk-dalvik" : "dex-dalvik";
        scope.contract = "outside-1.0";
        scope.cell = analysis == "decompile" ? "dalvik_c"
            : analysis == "discovery" ? "dalvik_list" : "unlisted";
        return scope;
    }
    const ByteOrder order = image_.memory().byteOrder();
    for (const auto& profile : kContractProfiles) {
        if (profile.format != image_.format() || profile.arch != image_.arch() ||
            profile.order != order) continue;
        scope.profile = profile.profile;
        scope.contract = profile.contract;
        scope.cell = contractCellFor(profile, analysis);
        return scope;
    }
    return scope;
}

std::string Session::completenessJsonText(Address address) {
    const auto report = decompileReportFor(address);
    const auto grouped = report.completions();
    std::string out = "{\"schema\": " + std::to_string(kJsonSchema) +
                      ", \"address\": " + std::to_string(address) + ", \"state\": ";
    out += jsonString(decompileStatusName(report.status));
    out += ", \"usable\": ";
    out += report.usable() ? "true" : "false";
    out += ", \"analysis\": " + jsonString(report.scope.analysis) +
           ", \"profile\": " + jsonString(report.scope.profile) +
           ", \"cell\": " + jsonString(report.scope.cell) +
           ", \"contract\": " + jsonString(report.scope.contract) +
           ", \"entries\": [";
    for (size_t index = 0; index < grouped.size(); ++index) {
        if (index != 0) out += ", ";
        out += "{\"state\": " + jsonString(decompileStatusName(grouped[index].state)) +
               ", \"analysis\": " + jsonString(grouped[index].analysis) +
               ", \"profile\": " + jsonString(grouped[index].profile) +
               ", \"cell\": " + jsonString(grouped[index].cell) +
               ", \"contract\": " + jsonString(grouped[index].contract) +
               ", \"reason\": " + jsonString(grouped[index].reason) + "}";
    }
    out += "]}\n";
    return out;
}

Completeness Session::exportCompleteness() const {
    const auto scope = completenessScope(isDexLike() ? "export-json" : "discovery");
    Completeness verdict;
    verdict.analysis = scope.analysis;
    verdict.profile = scope.profile;
    verdict.cell = scope.cell;
    verdict.contract = scope.contract;
    verdict.reason = "no limitation recorded";
    if (!analyzed_) {
        verdict.state = DecompileStatus::kError;
        verdict.reason = "analysis is unavailable";
        return verdict;
    }
    if (isDexLike()) {
        // The container opens and summarizes, but the export has no DEX shape yet.
        verdict.state = DecompileStatus::kUnsupported;
        verdict.cell = "unlisted";
        verdict.reason = "JSON export does not cover DEX/APK methods yet";
        return verdict;
    }
    if (analyzer_.stats().reachedInstructionLimit) {
        verdict.state = DecompileStatus::kBudgetExhausted;
        verdict.reason = "Discovery instruction budget exhausted after " +
            std::to_string(analyzer_.stats().instructions) + " instructions";
        return verdict;
    }
    for (const auto* warnings : {&image_.warnings(), &analyzer_.warnings()}) {
        for (const auto& warning : *warnings) {
            if (warning.rfind(budget::prefix, 0) != 0) continue;
            verdict.state = DecompileStatus::kBudgetExhausted;
            verdict.reason = warning;
            return verdict;
        }
    }
    size_t limited = 0;
    size_t total = 0;
    for (const Function& function : analyzer_.functions()) {
        ++total;
        const auto state = std::string(discoveryStateName(function, analyzer_.stats()));
        if (state == "complete") continue;
        ++limited;
        if (state == "budget-exhausted") verdict.state = DecompileStatus::kBudgetExhausted;
        else if (verdict.state == DecompileStatus::kComplete) verdict.state = DecompileStatus::kPartial;
    }
    if (limited != 0) {
        verdict.reason = std::to_string(limited) + " of " + std::to_string(total) +
            " discovered functions are limited in this analysis";
    }
    return verdict;
}

std::string Session::exportJsonText() {
    Completeness outcome;
    return budget::exportJson(*this, outcome);
}

std::string budget::exportJson(const Session& session, Completeness& verdict) {
    verdict = session.exportCompleteness();
    if (!session.analyzed()) return {};
    const auto discovery = session.completenessScope("discovery");
    const auto errorReport = [&](const char* code, const std::string& error) {
        return "{\"schema\":" + std::to_string(Session::kJsonSchema) + ",\"completeness\":{\"state\": " + jsonString(decompileStatusName(verdict.state)) +
               ", \"analysis\": " + jsonString(verdict.analysis) +
               ", \"profile\": " + jsonString(verdict.profile) +
               ", \"cell\": " + jsonString(verdict.cell) +
               ", \"contract\": " + jsonString(verdict.contract) +
               ", \"reason\": " + jsonString(verdict.reason) + "}, \"error_code\": " + jsonString(code) +
               ", \"error\": " + jsonString(error) + "}\n";
    };
    if (session.isDexLike()) return errorReport("unsupported", "DEX export is not supported yet");
    const auto overLimit = [&] {
        verdict.state = DecompileStatus::kBudgetExhausted;
        verdict.analysis = "export-json";
        verdict.cell = "unlisted";
        verdict.reason = "JSON output byte budget exhausted (limit " + std::to_string(limits().outputBytes) + ")";
        return errorReport("too-large", verdict.reason);
    };

    const std::vector<Function>& functions = session.analyzer().functions();
    std::unordered_map<Address, u32> position;
    position.reserve(functions.size() * 2);
    for (u32 i = 0; i < functions.size(); ++i) position.emplace(functions[i].entry, i);

    // Top-level verdict of this analysis only. A complete export says "discovery
    // finished"; it never claims the decompiler succeeded for every function.
    const std::string worst = decompileStatusName(verdict.state);
    const std::string& reason = verdict.reason;

    std::string out;
    const auto cap = limits().outputBytes;
    out.reserve(std::min(cap, functions.size() * 96));
    char line[192];
    std::snprintf(line, sizeof(line), "{\n  \"schema\": %d,\n  \"arch\": ",
                  Session::kJsonSchema);
    out += line;
    out += jsonString(architectureName(session.image().arch()));
    out += ",\n  \"data_byte_order\": "+jsonString(session.image().memory().byteOrder()==ByteOrder::kBig?"big":"little");
    out += ",\n  \"format\": "+jsonString(session.image().formatName())+",\n  \"revision\": "+std::to_string(session.program().revision());
    out += ",\n  \"completeness\": {\"state\": "+jsonString(worst)+", \"analysis\": "
           "\"discovery\", \"profile\": "+jsonString(discovery.profile)+", \"cell\": "+
           jsonString(discovery.cell)+", \"contract\": "+jsonString(discovery.contract)+
           ", \"reason\": "+jsonString(reason)+"}";
    out += ",\n  \"functions\": [\n";

    for (u32 i = 0; i < functions.size(); ++i) {
        if (out.size() > cap) return overLimit();
        const Function& function = functions[i];
        std::snprintf(line, sizeof(line),
                      "    {\"index\": %u, \"entry\": %llu, \"size\": %llu,"
                      " \"instructions\": %zu, \"blocks\": %zu, \"incomplete\": %s,"
                      " \"name\": ",
                      i, static_cast<unsigned long long>(function.entry),
                      static_cast<unsigned long long>(
                          function.highAddress - function.lowAddress),
                      function.instructionCount(), function.cfg.blocks().size(),
                      function.incomplete ? "true" : "false");
        out += line;
        out += jsonString(session.nameAt(function.entry));
        out += ", \"displayName\": "+jsonString(session.displayNameAt(function.entry))+", \"origin\": "+jsonString(functionOriginName(function.origin));
        out += ", \"entryEvidence\": "+jsonString(entryEvidenceName(function.entryEvidence));
        out += ", \"completeness\": {\"state\": "+jsonString(discoveryStateName(function, session.analyzer().stats()))+
               ", \"analysis\": \"discovery\", \"profile\": "+jsonString(discovery.profile)+
               ", \"cell\": "+jsonString(discovery.cell)+", \"contract\": "+jsonString(discovery.contract)+"}";
        out += ", \"exitsTo\": [";
        for (size_t exit = 0; exit < function.exitedTo.size(); ++exit) {
            if (out.size() > cap) return overLimit();
            if (exit != 0) out += ", ";
            out += std::to_string(function.exitedTo[exit]);
        }
        out += "], \"calls\": [";
        bool first = true;
        for (const Address callee : function.callees) {
            if (out.size() > cap) return overLimit();
            const auto found = position.find(callee);
            if (found == position.end()) continue;
            if (!first) out += ", ";
            out += std::to_string(found->second);
            first = false;
        }
        out += "]}";
        if (i + 1 < functions.size()) out += ',';
        out += '\n';
    }
    out += "  ],\n  \"userAnnotations\": [";
    bool firstAnnotation=true;
    for (const auto& entry : session.program().annotations()) {
        if (out.size() > cap || entry.value.size() > cap - out.size()) return overLimit();
        if (!firstAnnotation) out += ',';
        firstAnnotation=false;
        out += "\n    {\"address\": "+std::to_string(entry.address)+", \"kind\": "+jsonString(entry.kind)+", \"value\": "+jsonString(entry.value)+"}";
    }
    out += "\n  ]\n}\n";
    if (out.size() > cap) return overLimit();
    return out;
}

std::string Session::xrefsText(Address address) {
    if (!analyzed_) return {};
    if (isDexLike()) return "Cross-references are not available for DEX input yet.\n";

    const Function* target = analyzer_.functionContaining(address);
    if (target == nullptr) target = analyzer_.functionAt(address);
    if (target == nullptr) return {};

    const auto label = [this](const Function& function) {
        const auto name = nameAt(function.entry);
        if (!name.empty()) return name;
        char buffer[32];
        std::snprintf(buffer, sizeof(buffer), "sub_%llx",
                      static_cast<unsigned long long>(function.entry));
        return std::string(buffer);
    };

    std::string out = "/* cross-references for " + label(*target) + " */\n";
    char line[192];

    // Callers, with the call site. Function::callees holds targets but not the
    // instruction that jumped there, so the site comes from walking the caller's own
    // instructions — the only place that pairing exists.
    const CodeMap& code = analyzer_.code();
    size_t callerCount = 0;
    std::string callers;
    for (const Function& candidate : analyzer_.functions()) {
        bool calls = false;
        for (const Address callee : candidate.callees) {
            if (callee == target->entry) { calls = true; break; }
        }
        if (!calls) continue;
        ++callerCount;
        size_t sitesHere = 0;
        for (const Address at : candidate.instructions) {
            const InsnRecord* record = code.find(at);
            if (record == nullptr) continue;
            const bool computed = isIndirectJump(record->flow) && candidate.leavesFor(at) == target->entry;
            if (record->target != target->entry && !computed) continue;
            // Not only kCall. A branch straight to another function's entry is a
            // tail call: the descent counts it as an edge, but its flow is a jump,
            // and matching on kCall alone found no site for most callers on AArch64,
            // where the compiler emits tail calls constantly. The kind is printed
            // rather than flattened, because a tail call does not return here.
            const char* kind = nullptr;
            switch (record->flow) {
                case FlowKind::kCall: kind = "call"; break;
                case FlowKind::kJump: case FlowKind::kIndirectJump: kind = "tail call"; break;
                case FlowKind::kCondJump: case FlowKind::kCondIndirectJump: kind = "conditional tail call"; break;
                default: continue;
            }
            // Built by concatenation, not into a fixed buffer. A mangled C++ name
            // runs to hundreds of characters, and snprintf into 192 bytes silently
            // cut the caller's name off the end of its own xref line.
            std::snprintf(line, sizeof(line), "  %08llx  %-21s in ",
                          static_cast<unsigned long long>(at), kind);
            callers += line;
            callers += label(candidate);
            callers += '\n';
            ++sitesHere;
        }
        // A caller with no site is not dropped. The edge came from the descent, so
        // something reaches this function from there — through a stub, or from a
        // relocation — and saying "0 callers" would be a stronger claim than the
        // analysis supports.
        if (sitesHere == 0) {
            callers += "  ????????  edge without a branch  in ";
            callers += label(candidate);
            callers += '\n';
        }
    }

    std::snprintf(line, sizeof(line), "\n/* called from %zu function(s) */\n", callerCount);
    out += line;
    out += callers.empty() ? "  no direct caller found\n" : callers;

    // Callees, so the pane answers both directions from one place.
    std::string callees;
    size_t calleeCount = 0;
    for (const Address callee : target->callees) {
        const Function* function = analyzer_.functionAt(callee);
        ++calleeCount;
        if (function != nullptr) {
            std::snprintf(line, sizeof(line), "  %08llx  %s\n",
                          static_cast<unsigned long long>(callee), label(*function).c_str());
        } else {
            const std::string named = image_.describeAddress(callee);
            std::snprintf(line, sizeof(line), "  %08llx  %s\n",
                          static_cast<unsigned long long>(callee),
                          named.empty() ? "(outside the function list)" : named.c_str());
        }
        callees += line;
    }
    // Imports it reaches through the pointers the loader fills.
    std::set<Address> imports;
    std::set<Address> knownJumps;
    for (const auto& jump : target->resolvedIndirectJumps) if (jump.targetsProven) knownJumps.insert(jump.branch);
    for (const Address at : target->instructions) {
        const InsnRecord* record = code.find(at);
        const Address slot = record == nullptr ? kNoAddress : analyzer_.importSlot(image_, target->entry, *record);
        if (slot == kNoAddress) continue;
        imports.insert(slot);
        if (isIndirectJump(record->flow)) knownJumps.insert(at);
    }
    for (const Address slot : imports) {
        ++calleeCount;
        std::snprintf(line, sizeof(line), "  %08llx  ", static_cast<unsigned long long>(slot));
        callees += line + nameAt(slot) + "  (import)\n";
    }
    std::snprintf(line, sizeof(line), "\n/* calls %zu target(s) */\n", calleeCount);
    out += line;
    out += callees.empty() ? "  calls nothing directly\n" : callees;

    // An indirect call reaches a target this cannot see, so say how many there are:
    // "no callers" means something different in a function full of vtable dispatch.
    if (target->indirectJumps > knownJumps.size()) {
        std::snprintf(line, sizeof(line),
                      "\n/* %zu indirect branch(es) here; their targets are not in the"
                      " list above */\n",
                      target->indirectJumps - knownJumps.size());
        out += line;
    }
    return out;
}

std::string Session::stringsText(Address functionAddress) {
    if (!analyzed_) return {};
    if (isDexLike()) return "String listing is not available for DEX input yet.\n";

    // How many to list before stopping. A large library holds tens of thousands, and
    // past a few thousand the list stops being something anyone reads.
    constexpr size_t kLimit = 4000;

    std::string out;
    char line[64];
    size_t shown = 0;
    size_t total = 0;

    if (functionAddress != 0) {
        // Only what this function refers to. Constants in its IR are the addresses it
        // could be pointing at; the same strictness as everywhere else decides which
        // of them actually hold text.
        const Function* function = analyzer_.functionContaining(functionAddress);
        if (function == nullptr) function = analyzer_.functionAt(functionAddress);
        if (function == nullptr) return {};
        if (!lifter_.ready() && !lifter_.open(image_.arch()).ok()) {
            return "no lifter for " + std::string(archName(image_.arch()));
        }
        IrFunction ir;
        if (!lifter_.liftFunction(*function, image_.memory(), &ir).ok()) {
            return "lifting failed\n";
        }
        std::map<Address, std::string> found;
        for (const IrInsn& insn : ir.insns) {
            for (unsigned slot = 0; slot < 3; ++slot) {
                const Varnode& node = insn.source(slot);
                if (!node.isConstant()) continue;
                const std::string text = stringAt(node.offset);
                if (!text.empty()) found.emplace(node.offset, text);
            }
        }
        out = "/* strings referenced by this function */\n\n";
        for (const auto& entry : found) {
            std::snprintf(line, sizeof(line), "  %08llx  ",
                          static_cast<unsigned long long>(entry.first));
            out += line;
            out += entry.second;
            out += '\n';
            ++shown;
        }
        if (shown == 0) out += "  none\n";
        return out;
    }

    out = "/* strings in this image */\n";
    std::string lastSection;
    // Code is skipped rather than filtered afterwards: printable runs inside instruction
    // bytes are coincidences, and listing them would bury the real strings in noise.
    for (const MemorySegment& segment : image_.dataSegments()) {
        forEachText(image_.memory(), segment, [&](Address at, const std::string& literal) {
            ++total;
            if (shown >= kLimit) return;
            // Named by section, not by segment. Program headers carry no
            // names, so segments come out as "seg1" — which fails to answer
            // the only question a strings list raises about location: is
            // this .rodata, or something less interesting.
            std::string where = "unnamed";
            for (const ElfSection& section : image_.sections()) {
                if (section.addr == 0 || section.size == 0) continue;
                if (at >= section.addr && at < section.addr + section.size) {
                    where = section.name;
                    break;
                }
            }
            if (where != lastSection) {
                out += "\n/* " + where + " */\n";
                lastSection = where;
            }
            std::snprintf(line, sizeof(line), "  %08llx  ", static_cast<unsigned long long>(at));
            out += line + literal + "\n";
            ++shown;
        });
    }

    if (total == 0) return "/* strings in this image */\n\n  none found\n";
    std::snprintf(line, sizeof(line), "\n/* %zu of %zu */\n", shown, total);
    out += line;
    return out;
}

std::string Session::offsetTableText(Address base) const {
    // 64 is well past any switch a human wrote and bounds the scan on a base that
    // only looks like a table.
    constexpr unsigned kMaxEntries = 64;
    const MemoryMap& memory = image_.memory();
    if (base == 0 || !image_.holdsData(base)) return {};

    std::string out;
    char line[64];
    unsigned found = 0;
    for (unsigned i = 0; i < kMaxEntries; ++i) {
        i32 offset = 0;
        if (!memory.readInt(base + i * 4, &offset)) break;
        // An entry leads somewhere on purpose, so a short text counts: "elf" and "apk" are perfectly real.
        const Address at = static_cast<Address>(base + offset);
        const std::string text = canHoldText(at) ? byteTextAt(memory, at, 1).literal : std::string();
        if (text.empty()) break;
        std::snprintf(line, sizeof(line), "     *   %u -> ", i);
        out += line + insideComment(text) + '\n';
        ++found;
    }
    // One entry is a coincidence; a table is at least two.
    return found >= 2 ? out : std::string();
}

bool Session::canHoldText(Address address) const {
    // Text in code is almost always a coincidence.
    if (address == 0 || !image_.holdsData(address)) return false;
    // Only the loader reads the tables of the file. A number that is also an address in one stays a number.
    const std::vector<ContainerRegion>& tables = image_.metadataRegions();
    return std::none_of(tables.begin(), tables.end(), [&](const ContainerRegion& region) { return address >= region.start && address < region.end; });
}

std::string Session::stringAt(Address address) const {
    if (!canHoldText(address)) return {};
    std::string text = byteTextAt(image_.memory(), address).literal;
    return text.empty() ? wideTextAt(image_.memory(), address).literal : text;
}

std::string Session::callGraphText() const {
    if (!analyzed_) return {};
    const std::vector<Function>& functions = analyzer_.functions();
    if (functions.empty()) return {};

    // Entry address to position, so a callee address can be turned into the index
    // the caller understands. Linear search per callee would be quadratic in the
    // function count, which a stripped library makes felt immediately.
    std::unordered_map<Address, u32> position;
    position.reserve(functions.size() * 2);
    for (u32 i = 0; i < functions.size(); ++i) {
        position.emplace(functions[i].entry, i);
    }

    std::string out;
    out.reserve(functions.size() * 24);
    for (u32 i = 0; i < functions.size(); ++i) {
        out += std::to_string(i);
        out += ' ';
        out += std::to_string(functions[i].entry);
        for (const Address callee : functions[i].callees) {
            const auto found = position.find(callee);
            // A call that lands outside the function list — a PLT thunk, or an
            // address the descent never promoted to a function — is dropped rather
            // than turned into a dangling edge.
            if (found == position.end()) continue;
            out += ' ';
            out += std::to_string(found->second);
        }
        out += '\n';
    }
    return out;
}

std::vector<std::string> Session::allWarnings() const {
    std::vector<std::string> all;
    for(const auto& warning:pluginEventWarnings_)all.push_back(warning);
    if(analyzed_) all.push_back("program: "+analysisStatusText());
    for (const std::string& warning : image_.warnings()) {
        all.push_back("loader: " + warning);
    }
    for (const std::string& warning : analyzer_.warnings()) {
        all.push_back("analysis: " + warning);
    }
    for(const auto& warning:debugInfo_.warnings)if(all.size()<256)all.push_back("DWARF: "+warning);
    for (const DetectorFinding& finding : detectorFindings_) {
        if (all.size() >= 256) break;
        all.push_back("detector: " + std::string(findingKindName(finding.kind)) +
                      " 0x" + [&] { char buffer[32]; std::snprintf(buffer, sizeof(buffer), "%llx", static_cast<unsigned long long>(finding.address)); return std::string(buffer); }() +
                      " " + finding.name + " (" + finding.detail + ")");
    }
    return all;
}

}  // namespace mint
