#include "mint/session.h"
#include "mint/base/analysis_budget.h"
#include "mint/db/analysis_cache.h"
#include "mint_analysis_engine_id.h"
#ifdef MINT_HOST_TEST_SESSION_EDIT
#include "session_edit_test_hook.h"
#endif

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <map>
#include <sstream>
#include <set>
#include <tuple>
#include <unistd.h>

namespace mint {
namespace {
size_t patchSize(const std::string& text) {
    std::istringstream input(text); std::string token; size_t size=0;
    while(input>>token) ++size;
    return size;
}
constexpr size_t artifactIndex(invalidation::Artifact artifact) { return static_cast<size_t>(artifact); }
}

CodeAnalyzer::Options Session::analysisOptions() {
    CodeAnalyzer::Options options;
    options.maxInstructions=budget::limits().instructions;
    options.maxFunctions=budget::limits().functions;
    options.cancel=&cancel_;
    options.progress=&progress_;
    options.followCalls=analysisOption("follow-calls");
    options.linearSweepFallback=analysisOption("linear-sweep");
    for(const auto& function:debugInfo_.functions) {
        cancellation::tick();
        if(!function.declaration && function.entry!=kNoAddress && image_.memory().isExecutable(function.entry))
            options.debugFunctionEntries.push_back(function.entry);
    }
    for(const auto& entry:program_.annotations()) {
        if(entry.kind=="function" && entry.value=="code") options.userFunctionEntries.push_back(entry.address);
        if(entry.kind=="data") {
            const auto size=dataSize(entry.address,entry.value,program_.types());
            if(size) options.excludedRanges.push_back({entry.address,entry.address+size});
        }
    }
    return options;
}

bool Session::analysisOption(const std::string& name) const {
    const auto found=analysisOverrides_.find(name);
    if(found!=analysisOverrides_.end()) return found->second;
    if(name=="follow-calls") return true;
    if(name=="linear-sweep") return true;
    return false;
}

Status Session::setAnalysisOption(const std::string& name, bool enabled) {
    if(name!="follow-calls" && name!="linear-sweep")
        return Status::error(ErrorCode::kUnsupported,"unknown analysis option: "+name);
    const auto found=analysisOverrides_.find(name);
    if(found!=analysisOverrides_.end() && found->second==enabled) return Status::success();
    if(!loaded_) return Status::error(ErrorCode::kInternalError,"session has no open file");
    analysisOverrides_[name]=enabled;
    // Options are not overlay state, so there is no file commit to roll back to;
    // the transaction here is only the derived half.
    invalidateArtifacts("option");
    // An option can drop (or add) discovered functions, and a kept reference group
    // of a function discovery no longer reaches is a stale candidate that no later
    // incremental refresh dirties. The index is rebuilt from the new analysis
    // instead of being retained.
    program_.invalidateReferences();
    if(artifactStale(invalidation::Artifact::kPseudoC) || artifactStale(invalidation::Artifact::kSummaries))
        programReport_={};
    if(artifactStale(invalidation::Artifact::kSummaries) || artifactStale(invalidation::Artifact::kTypeBindings)) {
        prototypeEvidence_={};prototypeEvidenceBuilt_=false;
    }
    analyzed_=false;cancel_.store(false);
    const bool previous=allowCacheRestore_;allowCacheRestore_=false;
    const auto status=analyze();
    allowCacheRestore_=previous;
    if(status.ok()) analysisReason_="analysis option "+name+" changed; full discovery";
    return status;
}

void Session::invalidateArtifacts(const std::string& kind, Address address, size_t patchLength) {
    auto edit=invalidation::classify(kind);
    std::vector<Address> functions;
    if(address!=kNoAddress) {
        if(const auto* containing=analyzer_.functionContaining(address)) functions.push_back(containing->entry);
        if(const auto* at=analyzer_.functionAt(address)) functions.push_back(at->entry);
        // Include every owner of a shared tail and every function overlapped by
        // a patch, including edits that begin in the middle of an instruction.
        for(const auto& candidate:analyzer_.functions()) {
            if(address<candidate.highAddress &&
               (candidate.lowAddress<=address || candidate.lowAddress-address<patchLength))
                functions.push_back(candidate.entry);
        }
        std::sort(functions.begin(),functions.end());
        functions.erase(std::unique(functions.begin(),functions.end()),functions.end());
    }
    if(edit==invalidation::EditClass::kCodePatch && address!=kNoAddress) {
        // Data between instructions may feed recovered jump tables anywhere in
        // the program, including when the same patch also changes code.
        const auto& code=analyzer_.code();
        const Address end=address+patchLength;
        Address covered=address;
        while(code.finalized() && covered<end) {
            const auto* instruction=code.covering(covered);
            if(!instruction || instruction->next()<=covered) break;
            covered=instruction->next();
        }
        if(functions.empty() || covered<end) edit=invalidation::EditClass::kTablePatch;
    }
    for(size_t i=0;i<invalidation::kArtifactCount;++i) {
        const auto artifact=static_cast<invalidation::Artifact>(i);
        const auto extent=invalidation::extentOf(edit,artifact);
        if(extent==invalidation::Extent::kNone) continue;
        // These are found again when a text needs them, so nothing old is ever left.
        if(artifact==invalidation::Artifact::kCalleeFacts) {dropDerivedBodies();continue;}
        artifactStale_[i]=true;
        artifactCause_[i]=invalidation::row(edit).name;
        artifactStaleAt_[i]=program_.revision();
        if(extent==invalidation::Extent::kProgram || functions.empty()) {
            if(artifact==invalidation::Artifact::kIr) renderedIr_.clear();
            if(artifact==invalidation::Artifact::kPseudoC) renderedReports_.clear();
            if(artifact==invalidation::Artifact::kCfg) renderedCfg_.clear();
            ++artifactEpoch_[i];
            artifactStaleFunctions_[i].clear();
            continue;
        }
        // A rebuild clears the stale flag for the owner, so every cached
        // address for that owner must independently miss on its next read.
        if(artifact==invalidation::Artifact::kIr) renderedIr_.eraseOwners(functions);
        if(artifact==invalidation::Artifact::kPseudoC) renderedReports_.eraseOwners(functions);
        if(artifact==invalidation::Artifact::kCfg) renderedCfg_.eraseOwners(functions);
        auto& stale=artifactStaleFunctions_[i];
        for(const Address function:functions)
            if(std::find(stale.begin(),stale.end(),function)==stale.end()) stale.push_back(function);
    }
}

void Session::markArtifactCurrent(invalidation::Artifact artifact, Address function) {
    const auto i=artifactIndex(artifact);
    auto& stale=artifactStaleFunctions_[i];
    if(function==kNoAddress) stale.clear();
    else {
        stale.erase(std::remove(stale.begin(),stale.end(),function),stale.end());
        // One function read does not clear the artifact for the others.
        if(!stale.empty()) return;
    }
    artifactStale_[i]=false;
    artifactBuiltAt_[i]=program_.revision();
}

void Session::invalidateAllArtifacts(const std::string& cause) {
    for(size_t i=0;i<invalidation::kArtifactCount;++i) {
        artifactStaleFunctions_[i].clear();
        ++artifactEpoch_[i];
        artifactStale_[i]=true;
        artifactCause_[i]=cause;
        artifactStaleAt_[i]=program_.revision();
    }
    trimDerivedMemory();
    markArtifactCurrent(invalidation::Artifact::kCalleeFacts);
}

void Session::markAnalysisArtifactsCurrent() {
    markArtifactCurrent(invalidation::Artifact::kDiscovery);
    // SSA has no session-level cache; it is rebuilt from the analysis on demand,
    // so a finished run makes it current together with discovery.
    markArtifactCurrent(invalidation::Artifact::kSsa);
    markArtifactCurrent(invalidation::Artifact::kReferences);
    markArtifactCurrent(invalidation::Artifact::kSummaries);
    markArtifactCurrent(invalidation::Artifact::kTypeBindings);
    markArtifactCurrent(invalidation::Artifact::kCaseTables);
}

Session::ArtifactState Session::artifactState(invalidation::Artifact artifact) const {
    const auto i=artifactIndex(artifact);
    ArtifactState state;
    state.current=!artifactStale_[i];
    state.builtRevision=artifactBuiltAt_[i];
    state.staleRevision=artifactStaleAt_[i];
    state.cause=artifactCause_[i];
    return state;
}

std::string Session::derivedStatusText() const {
    std::ostringstream out;
    out<<"revision="<<program_.revision();
    if(invalidation::disabled()) out<<" invalidation=disabled";
    out<<'\n';
    out<<"renders ir="<<artifactBuilds(invalidation::Artifact::kIr)
       <<" pseudo-c="<<artifactBuilds(invalidation::Artifact::kPseudoC)
       <<" cfg="<<artifactBuilds(invalidation::Artifact::kCfg)<<'\n';
    const auto effects=memoryBodies_.known?memoryBodies_.known->effectStatistics():CalleeCache::Statistics{};
    const auto types=memoryBodies_.known?memoryBodies_.known->typeStatistics():CalleeCache::Statistics{};
    out<<"callees bodies="<<memoryBodies_.functions.size()<<" signatures="<<signatureFacts_.size()<<" effects="<<effects.solved<<'+'<<effects.reused
       <<" types="<<types.solved<<'+'<<types.reused<<'\n';
    for(size_t i=0;i<invalidation::kArtifactCount;++i) {
        const auto artifact=static_cast<invalidation::Artifact>(i);
        const auto state=artifactState(artifact);
        out<<invalidation::artifactName(artifact)<<' ';
        if(state.current) out<<"current built@"<<state.builtRevision<<"\n";
        else out<<"STALE by "<<state.cause<<" at revision "<<state.staleRevision
               <<" built@"<<state.builtRevision<<"\n";
    }
    out<<"table:\n"<<invalidation::tableText();
    return out.str();
}

std::string Session::analysisDependencyKey() const {
    // Version the engine/loader contract independently of the user overlay.
    // These hashes guard accidental staleness; they do not authenticate files.
    u64 model=14695981039346656037ull;
    auto byte=[&](u8 value){model^=value;model*=1099511628211ull;};
    auto number=[&](u64 value){for(unsigned i=0;i<8;++i)byte(static_cast<u8>(value>>(i*8)));};
    auto string=[&](const std::string& value){
        number(value.size());
        for(unsigned char c:value) { cancellation::tick(); byte(c); }
    };
    string(externalDebugDigest_);
    for(const auto& entry:program_.annotations()) if(invalidation::invalidatesReferences(entry.kind)) {
        number(entry.address);string(entry.kind);string(entry.value);
    }
    for(const auto& block:image_.memory().segments()) {
        number(block.start);number(block.size);number(block.flags);number(block.data.size());string(block.name);
    }
    const auto& limits=budget::limits();
    // The effective values, not the defaults: an option the session overrides has
    // to change the key or a cache written under the other value would restore.
    number(analysisOption("follow-calls"));number(analysisOption("linear-sweep"));
    number(budget::elfLimits().symbols);number(budget::elfLimits().relocations);
    number(limits.instructions);number(limits.functions);number(limits.edges);
    number(limits.discoveryIterations);number(limits.ssaLinks);number(limits.ssaIterations);
    number(limits.livenessBytes);number(limits.typeDepth);number(limits.typeIterations);
    std::ostringstream key;
    key<<"mint-native-analysis-1|"<<MINT_ANALYSIS_ENGINE_ID<<"|"<<program_.get(0,"source")<<"|"<<std::hex<<model;
    return key.str();
}

bool Session::restoreAnalysisCache(const CodeAnalyzer::Options& options) {
    if(analysisCachePath_.empty() || !allowCacheRestore_) return false;
    if(static_cast<u8>(image_.arch())>=static_cast<u8>(Arch::kPluginFirst))return false;
    CachedAnalysis cached;
    cancellation::checkpoint();
    auto status=AnalysisCache::load(analysisCachePath_,analysisDependencyKey(),&cached);
    if(!status.ok()) {analysisCacheDiagnostic_="cache not used: "+status.toString();return false;}
    // References are derived, never authoritative user state. Reject impossible
    // source addresses before adopting any part of a cached snapshot.
    for(const auto& reference:cached.references) {
        cancellation::tick();
        if(!image_.memory().isMapped(reference.from) || reference.kind.empty()) {
            analysisCacheDiagnostic_="cache not used: invalid reference source";return false;
        }
    }
    status=analyzer_.restore(image_,options,cached.analysis);
    if(!status.ok()) {analysisCacheDiagnostic_="cache not used: "+status.toString();return false;}
    // A group must belong to this snapshot and every retained dependency must
    // remain mapped. A bad dependency cache is a miss, not trusted user state.
    std::set<Address> owners;std::vector<Program::Reference> flattened;
    flattened.reserve(cached.references.size());
    for(const auto& group:cached.referenceGroups) {
        cancellation::tick();
        if(group.owner!=kNoAddress && !analyzer_.functionAt(group.owner))return false;
        owners.insert(group.owner);
        for(const auto& range:group.dependencies) {
            cancellation::tick();
            const auto* segment=image_.memory().segmentAt(range.start);
            if(!segment || range.end>segment->end())return false;
        }
        for (const auto& reference : group.references) {
            cancellation::tick();
            if (!image_.memory().isMapped(reference.from)) return false;
            flattened.push_back(reference);
        }
    }
    if(cached.referencesReady && !cached.referenceGroups.empty()) {
        if(!owners.count(kNoAddress))return false;
        for (const auto& function : analyzer_.functions()) {
            cancellation::tick();
            if (!owners.count(function.entry)) return false;
        }
        auto key=[](const auto& reference){
            cancellation::tick();
            return std::tie(reference.from,reference.to,reference.kind);
        };
        std::sort(flattened.begin(),flattened.end(),[&](const auto& a,const auto& b){return key(a)<key(b);});
        flattened.erase(std::unique(flattened.begin(),flattened.end(),[&](const auto& a,const auto& b){return key(a)==key(b);}),flattened.end());
        if(flattened.size()!=cached.references.size())return false;
        for(size_t i=0;i<flattened.size();++i)if(key(flattened[i])!=key(cached.references[i]))return false;
    }
    if(cached.referencesReady && !cached.referenceGroups.empty())program_.setReferenceGroups(std::move(cached.referenceGroups));
    else if(cached.referencesReady) program_.setReferences(std::move(cached.references));
    else program_.invalidateReferences();
    analysisMode_="restored";analysisFunctionsUpdated_=0;
    analysisReason_="validated source/model/version snapshot";
    analysisCacheDiagnostic_.clear();
    progress_.store(100,std::memory_order_relaxed);
    return true;
}

void Session::saveAnalysisCache() {
    if(analysisCachePath_.empty() || !analyzed_ || isDexLike() || cancel_.load()) return;
    if(static_cast<u8>(image_.arch())>=static_cast<u8>(Arch::kPluginFirst))return;
    if (analyzer_.discardedSwitchProposals()) {
        // Replay re-proves switch candidates. A conservative fallback that
        // discarded provisional edges is not a useful replay snapshot.
        return;
    }
    CachedAnalysis cached;
    cancellation::checkpoint();
    cached.analysis=analyzer_.snapshot();
    cancellation::checkpoint();
    cached.referencesReady=program_.referencesReady();
    if (cached.referencesReady) {
        const auto copy = [](const auto& source, auto& target) {
            target.reserve(source.size());
            for (const auto& item : source) {
                cancellation::tick();
                target.push_back(item);
            }
        };
        copy(program_.references(), cached.references);
        cached.referenceGroups.reserve(program_.referenceGroups().size());
        for (const auto& group : program_.referenceGroups()) {
            cancellation::tick();
            auto& target = cached.referenceGroups.emplace_back();
            target.owner = group.owner;
            target.conservative = group.conservative;
            copy(group.dependencies, target.dependencies);
            copy(group.references, target.references);
        }
    }
    const auto status=AnalysisCache::save(analysisCachePath_,analysisDependencyKey(),cached);
    if(!status.ok()) analysisCacheDiagnostic_="derived cache could not be saved: "+status.toString();
}

Status Session::discardDerivedCache() {
    if(analysisCachePath_.empty() || isDexLike())
        return Status::error(ErrorCode::kUnsupported,"derived cache discard requires a native Program with a project");
    // Only derived state: the overlay, its revision and the analysis in memory
    // stay valid for this revision. The file is the dependency of the next open,
    // and its absence is what makes that open a full analysis.
    if(::unlink(analysisCachePath_.c_str())!=0 && errno!=ENOENT)
        return Status::error(ErrorCode::kIoError,
            std::string("derived cache discard: ")+std::strerror(errno));
    analysisCacheDiagnostic_="derived cache discarded; the next analysis is a full one";
    return Status::success();
}

std::string Session::analysisStatusText() const {
    std::string out="mode="+analysisMode_+" functions="+std::to_string(analysisFunctionsUpdated_)+" reason="+analysisReason_+"\n";
    const auto& limits=budget::limits();
    const auto stats=isDexLike()?CodeAnalyzer::Stats{}:analyzer_.stats();
    const auto usage=[](size_t used,size_t maximum) { return std::to_string(used)+"/"+std::to_string(maximum); };
    size_t edges=stats.edges;
    if (!isDexLike()) for (const auto& function:analyzer_.functions())
        if (!function.exceptionRegions.empty()) edges+=function.cfg.exceptionEdgeCount();
    out+="Analysis budgets (used/limit): mapped bytes "+usage(file_.size(),limits.mappedBytes)+
        ", extracted bytes "+usage(dexStorage_.size(),limits.extractedBytes)+
        ", functions "+usage(stats.functions,limits.functions)+", instructions "+usage(stats.instructions,limits.instructions)+
        ", CFG edges "+usage(edges,limits.edges)+"\n";
    if (!isDexLike() && (image_.format()==ImageFormat::kElf32 || image_.format()==ImageFormat::kElf64)) {
        const auto& elf=budget::elfLimits();
        out+="ELF symbols "+usage(image_.symbols().size(),elf.symbols)+
            ", ELF relocations "+usage(image_.relocations().size(),elf.relocations)+"\n";
    }
    out+="Stage limits: discovery iterations "+std::to_string(limits.discoveryIterations)+
        ", SSA links "+std::to_string(limits.ssaLinks)+", liveness bytes "+std::to_string(limits.livenessBytes)+
        ", SSA iterations "+std::to_string(limits.ssaIterations)+", type depth "+std::to_string(limits.typeDepth)+
        ", type iterations "+std::to_string(limits.typeIterations)+", JSON or pseudo-C bytes "+std::to_string(limits.outputBytes)+
        ", DWARF bytes "+std::to_string(std::min(budget::dwarfBytes,limits.extractedBytes))+
        ", Mach-O names bytes "+std::to_string(std::min(budget::machNamesBytes,limits.extractedBytes))+"\n";
    if (stats.reachedInstructionLimit) out+="Discovery budget exhausted: instructions\n";
    if (!isDexLike()) for (const auto* warnings : {&image_.warnings(), &analyzer_.warnings()})
        for (const auto& warning : *warnings)
            if (warning.rfind(budget::prefix,0)==0) out+=warning+"\n";
    out+="Derived references: "+std::string(program_.referencesReady()?"ready":"lazy / not built")+"; groups updated="+std::to_string(referenceGroupsUpdated_)+"\n";
    if(!analysisCacheDiagnostic_.empty()) out+=analysisCacheDiagnostic_+"\n";
    if (analyzed_ && !analysisCachePath_.empty() && analyzer_.discardedSwitchProposals()) {
        out += "derived cache not written: switch case discovery remained incomplete\n";
    }
    return out;
}

Status Session::updateAfterEdit(const std::vector<ProgramAnnotation>& before,ElfImage* prepared) {
    using Key=std::pair<Address,std::string>;
    std::map<Key,std::pair<std::string,std::string>> changes;
    for(const auto& entry:before) changes[{entry.address,entry.kind}].first=entry.value;
    for(const auto& entry:program_.annotations()) changes[{entry.address,entry.kind}].second=entry.value;
    bool structural=false,onlyPatches=true,changed=false;
    std::string cause;
    std::vector<CodeAnalyzer::AddressRange> dirty;
    for(const auto& change:changes) {
        if(change.second.first==change.second.second) continue;
        changed=true;
        const auto& kind=change.first.second;
        const auto edit=invalidation::classify(kind);
        if(cause.empty()) cause=invalidation::row(edit).name;
        if(invalidation::invalidatesDiscovery(kind)) structural=true;
        if(!invalidation::retainsReferenceGroups(kind)) onlyPatches=false;
        const auto size=edit==invalidation::EditClass::kCodePatch
            ?std::max(patchSize(change.second.first),patchSize(change.second.second)):0;
        if(size) dirty.push_back({change.first.first,change.first.first+size});
        invalidateArtifacts(kind,change.first.first,size);
    }
    if(!changed) return Status::success();
    signatures_=SignatureLibrary{};const auto signatureText=program_.get(0,"signature-library");
    if(!signatureText.empty()){const auto status=signatures_.deserialize(signatureText);if(!status.ok())return status;}
    // The two whole-program reports and the prototype evidence are exactly the
    // artifacts the table names; an edit whose row does not reach them keeps them.
    if(artifactStale(invalidation::Artifact::kPseudoC) || artifactStale(invalidation::Artifact::kSummaries))
        programReport_={};
    if(artifactStale(invalidation::Artifact::kSummaries) || artifactStale(invalidation::Artifact::kTypeBindings)) {
        prototypeEvidence_={};prototypeEvidenceBuilt_=false;
    }
    if(!structural) {
        analysisMode_="metadata";analysisFunctionsUpdated_=0;
        analysisReason_=cause+" edited; discovery and references preserved by the invalidation table";
        return Status::success();
    }
    const auto discoveryCause=artifactCause_[artifactIndex(invalidation::Artifact::kDiscovery)];
    const bool hadAnalysis=analyzed_;
    ElfImage trial;
    if(!prepared) {
        auto status=prepareUserImage(program_.annotations(),program_.types(),&trial);
        if(!status.ok()) return status;
        prepared=&trial;
    }
    image_=std::move(*prepared);program_.bindMemory(image_.memory());
    program_.invalidateReferences(onlyPatches);analyzed_=false;
    analysisCacheDiagnostic_.clear();
    // Retain the old state by move, only when discovery is about to replace
    // it. A user stop must not trigger another full discovery during rollback.
    CodeAnalyzer previousAnalysis;
    auto previousFindings=std::move(detectorFindings_);
    const auto previousMode=analysisMode_, previousReason=analysisReason_;
    const auto previousUpdated=analysisFunctionsUpdated_;
    const auto reject=[&](Status failure) {
        if(previousAnalysis.hasState_) analyzer_.adoptState(std::move(previousAnalysis));
        detectorFindings_=std::move(previousFindings);
        analysisMode_=previousMode;analysisReason_=previousReason;analysisFunctionsUpdated_=previousUpdated;
        // A reference group may already contain results for the abandoned edit.
        program_.invalidateReferences();referenceGroupsUpdated_=0;
        analyzed_=hadAnalysis;
        clearCancel();
        progress_.store(0);analysisPhase_.store(AnalysisPhase::kIdle);
        return failure;
    };
    if(hadAnalysis && onlyPatches && !dirty.empty()) {
        CodeAnalyzer::IncrementalResult result;
        try {
#ifdef MINT_HOST_TEST_SESSION_EDIT
            cancellation::Scope scope(cancel_,testing::sessionEditHooks().stopRefresh);
#else
            cancellation::Scope scope(cancel_);
#endif
            progress_.store(0);analysisPhase_.store(AnalysisPhase::kDiscovering);
            cancellation::checkpoint();
            const auto status=analyzer_.reanalyzeForEdit(image_,analysisOptions(),dirty,&result,&previousAnalysis);
            cancellation::checkpoint();
            if(!status.ok()) return reject(status);
            analysisPhase_.store(AnalysisPhase::kFinalizing);
            analyzed_=true;analysisMode_=result.used?"incremental":"full";
            analysisFunctionsUpdated_=result.functionsReanalyzed;analysisReason_=result.reason;
            if(result.used) refreshReferences(dirty);
            else {
                // Full discovery can change functions outside the dirty ranges.
                invalidateAllArtifacts(discoveryCause);
                program_.invalidateReferences();
            }
            cancellation::checkpoint();
            if(image_.format()==ImageFormat::kElf64) detectorFindings_=runDetectors(image_);
            cancellation::checkpoint();
            markAnalysisArtifactsCurrent();
            if(!analysisCachePath_.empty() && !analyzer_.discardedSwitchProposals())
                analysisPhase_.store(AnalysisPhase::kSavingCache);
            saveAnalysisCache();
            cancellation::checkpoint();
            scope.finish();
            analysisPhase_.store(AnalysisPhase::kReady);
            return Status::success();
        } catch(const cancellation::Stopped&) {
            const std::string message=!result.used && !result.reason.empty()
                ? "full fallback cancelled: "+result.reason : "patch reanalysis cancelled";
            return reject(Status::error(ErrorCode::kCancelled,message));
        }
    }
    invalidateAllArtifacts(discoveryCause);
    if(hadAnalysis) previousAnalysis.adoptState(std::move(analyzer_));
    const bool previous=allowCacheRestore_;allowCacheRestore_=false;
    auto status=analyze();allowCacheRestore_=previous;
    if(!status.ok()) return reject(status);
    analysisReason_=cause+" changed the code, boundaries or type model; full discovery";
    return status;
}
Status Session::rollbackEdit(const Program::Checkpoint& checkpoint,Status cause) {
    // The overlay is restored first and on disk, so even a crash during recovery
    // leaves the previous valid revision rather than the half-published one.
    const auto restored=program_.restore(checkpoint);
    // Everything the failed revision may have written into derived state goes.
    programReport_={};prototypeEvidence_={};prototypeEvidenceBuilt_=false;
    if(!restored.ok()) {
        // The overlay could not be written back, so the abandoned annotation
        // stays in memory but its derived revision does not. Reporting the
        // session unanalyzed is the only way to keep stale functions,
        // references or pseudo-C from being read as current.
        analyzed_=false;analysisPhase_.store(AnalysisPhase::kIdle);
        invalidateAllArtifacts("rollback");
        analysisMode_="unavailable";
        analysisReason_="edit failed and the previous revision could not be restored: "+restored.toString();
        return Status::error(ErrorCode::kInternalError,
            cause.message()+"; previous revision not restored: "+restored.message());
    }
    // applyUserModel rebuilds the image and the signature library from the
    // restored overlay, which is exactly the pair editAnnotation prepared for
    // the failed revision.
    auto recovery=applyUserModel();
    analysisCacheDiagnostic_.clear();
    if(recovery.ok() && analyzed_ && analysisPhase()==AnalysisPhase::kIdle) {
        // The pre-edit analysis is usable again only after both the Program
        // and the mapped image refer to the previous revision.
        invalidateAllArtifacts("rollback");
        markAnalysisArtifactsCurrent();
        progress_.store(100);analysisPhase_.store(AnalysisPhase::kReady);
    } else if(recovery.ok() && !analyzed_ && cause.code()!=ErrorCode::kCancelled) {
        // The failed revision had already invalidated the analysis (or replaced
        // the image). Recompute the previous one from scratch: a restored
        // overlay next to the analyzer state of the failed revision is the
        // mixture this transaction exists to prevent. The cache is not restored
        // because it may have been written for the abandoned revision.
        const bool previous=allowCacheRestore_;allowCacheRestore_=false;
        cancel_.store(false);
        recovery=analyze();
        allowCacheRestore_=previous;
    }
    if(recovery.ok()) {
        analysisReason_+="; previous revision restored after a failed edit";
        return Status::error(cause.code(),cause.message()+"; edit rolled back, previous revision preserved");
    }
    analyzed_=false;analysisPhase_.store(AnalysisPhase::kIdle);
    invalidateAllArtifacts("rollback");
    analysisMode_="unavailable";
    analysisReason_="previous revision restored but analysis failed: "+recovery.toString();
    return Status::error(ErrorCode::kInternalError,
        cause.message()+"; edit rolled back and previous revision restored, but analysis failed: "+recovery.toString());
}
} // namespace mint
